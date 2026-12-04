#!/usr/bin/env python3
import argparse
import json
import re
import ssl
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values
import httpx

import pandas as pd


OUTPUT_COLUMNS = [
    "ATT&CK Technique ID",
    "ATT&CK Technique Name",
    "STIX ID",
    "Technique Implementation",
    "Implementation Step Number",
    "Implementation Step",
    "System Interaction",
    "Detection Observable",
    "Confidence Score",
]
DEFAULT_MODEL = "openai/gpt-oss-120b"


def parse_bool(value: str) -> bool:
    """Parse True or False without treating nonempty strings as true."""
    normalized = value.lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise argparse.ArgumentTypeError("expected True or False (case-insensitive)")


def row_validation_error(fields: list[str]) -> str | None:
    """Return a reason a row is unsafe to place in the fixed output schema."""
    if len(fields) != len(OUTPUT_COLUMNS):
        return f"has {len(fields)} fields; expected {len(OUTPUT_COLUMNS)}"
    if any(not field for field in fields):
        return "has empty field(s); use -- instead"
    if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", fields[0]):
        return "has an invalid ATT&CK Technique ID"
    if not re.fullmatch(r"(?:attack-pattern--[0-9a-f-]{36}|--)", fields[2]):
        return "has an invalid STIX ID"
    if not re.fullmatch(r"[1-9]\d*", fields[4]):
        return "has an invalid Implementation Step Number"
    try:
        confidence = float(fields[8])
    except ValueError:
        return "has a non-numeric Confidence Score"
    if not 0 <= confidence <= 100:
        return "has a Confidence Score outside 0-100"
    return None


def repair_row(fields: list[str]) -> tuple[list[str] | None, str | None]:
    """Conservatively repair only rows with one unambiguous delimiter mistake."""
    if row_validation_error(fields) is None:
        return fields, None

    candidates: list[list[str]] = []
    missing_fields = len(OUTPUT_COLUMNS) - len(fields)
    if missing_fields in (1, 2):
        for positions in combinations(range(len(OUTPUT_COLUMNS)), missing_fields):
            candidate = list(fields)
            for position in positions:
                candidate.insert(position, "--")
            if row_validation_error(candidate) is None:
                candidates.append(candidate)
    elif len(fields) == len(OUTPUT_COLUMNS) + 1:
        for position in range(len(fields) - 1):
            candidate = (
                fields[:position]
                + [f"{fields[position]} | {fields[position + 1]}"]
                + fields[position + 2:]
            )
            if row_validation_error(candidate) is None:
                candidates.append(candidate)

    unique_candidates = {tuple(candidate) for candidate in candidates}
    if len(unique_candidates) == 1:
        return list(unique_candidates.pop()), "unambiguous delimiter repair"
    return None, None


def parse_llm_table(
    response: str, expected_technique_ids: set[str] | None = None
) -> pd.DataFrame:
    """Validate and conservatively repair a fixed-width LLM table."""
    lines = [line.strip() for line in response.splitlines() if line.strip()]
    if not lines:
        raise ValueError("Empty LLM response; no workbook written.")
    if any(line.startswith("```") for line in lines):
        raise ValueError("LLM response contains a Markdown code fence; no workbook written.")

    header = [field.strip() for field in lines[0].split("||")]
    start_line = 1
    repairs: list[str] = []
    if header != OUTPUT_COLUMNS:
        repaired_first_row, repair = repair_row(header)
        if repaired_first_row is None:
            raise ValueError(
                "Invalid output header; expected exactly: " + " || ".join(OUTPUT_COLUMNS)
            )
        start_line = 0
        repairs.append("missing header inferred from the first valid data row")

    rows: list[list[str]] = []
    errors: list[str] = []
    for line_number, line in enumerate(lines[start_line:], start=start_line + 1):
        fields = [field.strip() for field in line.split("||")]
        repaired_fields, repair = repair_row(fields)
        if repaired_fields is None:
            errors.append(f"line {line_number} {row_validation_error(fields)}")
            continue
        if repair:
            repairs.append(f"line {line_number}: {repair}")
        rows.append(repaired_fields)

    if errors:
        preview = "; ".join(errors[:5])
        remaining = len(errors) - 5
        suffix = f"; plus {remaining} more error(s)" if remaining > 0 else ""
        raise ValueError(f"Malformed LLM table; no workbook written: {preview}{suffix}")
    if not rows:
        raise ValueError("LLM response contains no data rows; no workbook written.")

    if expected_technique_ids is not None:
        output_technique_ids = {row[0] for row in rows}
        missing_ids = sorted(expected_technique_ids - output_technique_ids)
        unexpected_ids = sorted(output_technique_ids - expected_technique_ids)
        coverage_errors = []
        if missing_ids:
            coverage_errors.append(f"missing input technique ID(s): {', '.join(missing_ids)}")
        if unexpected_ids:
            coverage_errors.append(f"unexpected technique ID(s): {', '.join(unexpected_ids)}")
        if coverage_errors:
            raise ValueError(
                "Incomplete technique coverage; no workbook written: "
                + "; ".join(coverage_errors)
            )

    dataframe = pd.DataFrame(rows, columns=OUTPUT_COLUMNS)
    dataframe.attrs["repairs"] = repairs
    return dataframe


def write_error_report(errors: list[dict[str, str]]) -> None:
    """Persist enough detail to rerun failed techniques after a long job."""
    if not errors:
        return
    timestamp = datetime.now(timezone.utc).isoformat()
    report = {"generated_at": timestamp, "errors": errors}
    Path("error_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    failed_tids = list(dict.fromkeys(entry["technique_id"] for entry in errors if entry.get("technique_id")))
    Path("TID_failed.txt").write_text(" ".join(failed_tids) + "\n", encoding="utf-8")
    lines = [f"Run failed at {timestamp}", "", "Failed techniques:"]
    lines.extend(f"- {entry['technique_id']}: {entry['reason']}" for entry in errors if entry.get("technique_id"))
    if failed_tids:
        lines.extend(["", "Copy-ready failed TIDs:", " ".join(failed_tids)])
    Path("error.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def validate_workbook_for_merge(dataframe: pd.DataFrame, source: Path) -> None:
    """Reject existing workbooks that cannot be safely combined."""
    if list(dataframe.columns) != OUTPUT_COLUMNS:
        raise ValueError(
            f"{source.name} has an invalid header; expected exactly the {len(OUTPUT_COLUMNS)} catalog columns"
        )

    errors: list[str] = []
    for row_number, row in enumerate(dataframe.itertuples(index=False, name=None), start=2):
        fields = ["" if pd.isna(value) else str(value).strip() for value in row]
        if len(fields) != len(OUTPUT_COLUMNS) or any(not field for field in fields):
            errors.append(f"row {row_number} has missing field(s)")
            continue
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", fields[0]):
            errors.append(f"row {row_number} has an invalid ATT&CK Technique ID")
            continue
        if not re.fullmatch(r"(?:attack-pattern--[0-9a-f-]{36}|--)", fields[2]):
            errors.append(f"row {row_number} has an invalid STIX ID")
            continue
        try:
            step_number = float(fields[4])
            confidence = float(fields[8])
        except ValueError:
            errors.append(f"row {row_number} has a non-numeric step number or confidence score")
            continue
        if not step_number.is_integer() or step_number < 1:
            errors.append(f"row {row_number} has an invalid Implementation Step Number")
            continue
        if not 0 <= confidence <= 100:
            errors.append(f"row {row_number} has a Confidence Score outside 0-100")
            continue

    if errors:
        preview = "; ".join(errors[:5])
        remaining = len(errors) - 5
        suffix = f"; plus {remaining} more error(s)" if remaining > 0 else ""
        raise ValueError(f"{source.name} is malformed: {preview}{suffix}")

def construct_user_content(user_template: str, tid: str):
    """Insert the technique JSONL into the user prompt template."""
    content = user_template
    has_desc_ph = "<JSON HERE>" in content
    if has_desc_ph:
        base_dir = Path.cwd()
        path = base_dir / f"{tid}.jsonl"
        jsonlines = ""
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}. Run attack_techniques_export.py with the corresponding T-code first")
        with path.open("r", encoding="utf-8") as f:
            jsonlines = f.read()
            content = content.replace("<JSON HERE>", jsonlines or "")
    return content


def input_technique_ids(tid: str) -> set[str]:
    """Read the exact technique IDs that the LLM must represent in its output."""
    path = Path(f"{tid}.jsonl")
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}. Run attack_techniques_export.py first")
    technique_ids: set[str] = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            technique_id = str(json.loads(line)["technique_id"]).strip().upper()
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ValueError(f"Invalid JSONL record at {path}:{line_number}: {exc}") from exc
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id):
            raise ValueError(f"Invalid technique ID at {path}:{line_number}: {technique_id}")
        technique_ids.add(technique_id)
    if not technique_ids:
        raise ValueError(f"No technique IDs found in {path}")
    return technique_ids

def call_llm(
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    verify: ssl.SSLContext | bool,
    base_url: str,
    ) -> str:
    
    # Use the resolved CA bundle for every LLM request. A separate connection
    # timeout fails unavailable endpoints quickly, while the 10-minute default
    # allows the model sufficient time to generate a full catalog response.
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise RuntimeError("Install requirements.txt to enable live LLM calls (missing openai SDK)") from exc
    timeout = httpx.Timeout(600.0, connect=30.0)
    with httpx.Client(verify=verify, timeout=timeout, trust_env=False) as http_client:
        client = OpenAI(
            base_url=base_url,
            api_key=api_key,
            http_client=http_client,
        )
        resp = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
        )
    if not resp.choices or not resp.choices[0].message or not resp.choices[0].message.content:
        raise RuntimeError("No choices returned from LLM")
    response = resp.choices[0].message.content.strip()
    return response

def merge_excel(out: str, require_coverage_audits: bool = False):
    """Merge only per-technique workbooks, excluding lock files and this output."""
    current_directory = Path(".")
    output_path = Path(out).resolve()
    all_files = sorted(
        file
        for file in current_directory.glob("*.xlsx")
        if re.fullmatch(r"T\d{4}(?:\.\d{3})?\.xlsx", file.name)
        and not file.name.startswith("~$")
        and file.resolve() != output_path
    )
    if not all_files:
        raise ValueError("No per-technique T-code workbooks available to merge.")
    if require_coverage_audits:
        for workbook in all_files:
            report = workbook.with_suffix(".source_coverage.json")
            if not report.is_file():
                raise ValueError(f"Required source-coverage audit missing: {report}")
            audit = json.loads(report.read_text(encoding="utf-8"))
            if audit.get("status") != "verified":
                raise ValueError(f"Coverage audit is not verified: {report}")
    
    df_list = []
    invalid_workbooks: list[str] = []
    for file in all_files:
        try:
            df = pd.read_excel(file)
            validate_workbook_for_merge(df, file)
        except (ValueError, OSError) as exc:
            invalid_workbooks.append(str(exc))
            continue
        df_list.append(df)
    if invalid_workbooks:
        preview = "; ".join(invalid_workbooks[:5])
        remaining = len(invalid_workbooks) - 5
        suffix = f"; plus {remaining} more invalid workbook(s)" if remaining > 0 else ""
        raise ValueError(
            f"Combined workbook not written because {len(invalid_workbooks)} input workbook(s) failed validation: "
            f"{preview}{suffix}"
        )
    combined_results = pd.concat(df_list, ignore_index=True)
    combined_results.to_excel(out, index=False)
    print(f"Wrote {out}")
    

# Two-pass, evidence-grounded catalog generation. All source command text is
# analyzed as data; this program never executes test commands or payloads.

SOURCE_PREFIXES = ("procedure_examples", "atomic_tests")
COVERAGE_DISPOSITIONS = {
    "retained", "equivalent_variant", "conditional_variant", "out_of_scope", "unresolved"
}


def load_input_records(jsonl_path: Path) -> list[dict]:
    """Load legacy flattened or newer nested technique JSONL, without dropping fields."""
    if not jsonl_path.is_file():
        raise FileNotFoundError(f"Missing {jsonl_path}; run attack_techniques_export.py first")
    records = []
    for line_no, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSONL record {jsonl_path}:{line_no}: {exc}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"{jsonl_path}:{line_no} is not a JSON object")
        tid = str(record.get("technique_id", "")).strip().upper()
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", tid):
            raise ValueError(f"Invalid technique_id at {jsonl_path}:{line_no}: {tid}")
        record["technique_id"] = tid
        records.append(record)
    if not records:
        raise ValueError(f"No technique records in {jsonl_path}")
    tids = [r["technique_id"] for r in records]
    if len(set(tids)) != len(tids):
        raise ValueError(f"Duplicate technique records in {jsonl_path}")
    return records


def _source_items(record: dict, field: str) -> list[dict]:
    """Read source lists from either flattened keys or nested arrays."""
    if isinstance(record.get(field), list):
        return record[field]
    result: dict[int, dict] = defaultdict(dict)
    pattern = re.compile(rf"^{re.escape(field)}\.(\d+)\.(.+)$")
    for key, value in record.items():
        match = pattern.match(key)
        if match:
            result[int(match.group(1))][match.group(2)] = value
    return [result[idx] for idx in sorted(result)]


def source_inventory(record: dict) -> list[dict]:
    """Deterministic inventory; every input source must have a disposition."""
    tid = record["technique_id"]
    inventory = []
    if record.get("description"):
        inventory.append({
            "source_id": f"{tid}:description", "source_type": "technique_description",
            "label": f"{tid} ATT&CK technique description", "description": record["description"],
            "source_url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
        })
    for idx, item in enumerate(_source_items(record, "procedure_examples"), 1):
        token = item.get("relationship_stix_id") or str(idx)
        inventory.append({
            **item, "source_id": f"{tid}:procedure:{token}",
            "source_type": "attack_procedure"
        })
    for idx, item in enumerate(_source_items(record, "atomic_tests"), 1):
        token = item.get("external_id") or item.get("atomic_test_number") or idx
        inventory.append({
            **item, "source_id": f"{tid}:atomic:{token}",
            "source_type": "atomic_test"
        })
    source_ids = [item["source_id"] for item in inventory]
    if len(source_ids) != len(set(source_ids)):
        raise ValueError(f"Duplicate source IDs in {tid}; verify the exporter output")
    if not inventory:
        raise ValueError(f"No source descriptions/procedures/tests found for {tid}")
    atomic_status = record.get("atomic_source") or record.get("atomic_source.status")
    if isinstance(atomic_status, dict):
        atomic_status = atomic_status.get("status")
    if atomic_status == "fetch_error":
        raise ValueError(f"Atomic source fetch failed for {tid}; cannot claim complete source coverage")
    return inventory


def parse_llm_json(response: str) -> dict:
    """JSON only; don't silently recover partial/truncated model output."""
    stripped = response.strip()
    if stripped.startswith("```json") and stripped.endswith("```"):
        stripped = stripped[7:-3].strip()
    elif stripped.startswith("```") and stripped.endswith("```"):
        stripped = stripped[3:-3].strip()
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ValueError(f"LLM did not return complete valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("LLM response must be a JSON object")
    return parsed


def validate_source_coverage(discovery: dict, inventory: list[dict], tid: str,
                             allow_unresolved: bool = False) -> dict:
    """Validate actual source IDs, candidate references and dispositions, not counts alone."""
    errors = []
    if discovery.get("technique_id") != tid:
        errors.append("Discovery technique_id does not match input")
    expected = {item["source_id"] for item in inventory}
    candidates = discovery.get("candidate_implementations")
    if not isinstance(candidates, list) or not candidates:
        errors.append("No candidate_implementations")
        candidates = []
    candidate_ids = [str(c.get("candidate_id", "")) for c in candidates if isinstance(c, dict)]
    if any(not cid for cid in candidate_ids) or len(candidate_ids) != len(candidates):
        errors.append("Every candidate must have a nonempty candidate_id")
    if len(set(candidate_ids)) != len(candidate_ids):
        errors.append("Duplicate candidate IDs")
    candidate_set = set(candidate_ids)
    matrix = discovery.get("source_coverage_matrix")
    if not isinstance(matrix, list):
        errors.append("source_coverage_matrix must be a list")
        matrix = []
    given = [entry.get("source_id") for entry in matrix if isinstance(entry, dict)]
    if len(given) != len(matrix):
        errors.append("Malformed source coverage entries")
    if len(set(given)) != len(given):
        errors.append("Duplicate source coverage entries")
    missing = sorted(expected - set(given))
    unknown = sorted(set(given) - expected)
    if missing:
        errors.append(f"Uncovered sources: {missing}")
    if unknown:
        errors.append(f"Unknown source IDs: {unknown}")
    unresolved = []
    referenced_candidates = set()
    mapped_sources: dict[str, set[str]] = defaultdict(set)
    for entry in matrix:
        if not isinstance(entry, dict):
            continue
        sid = entry.get("source_id")
        status = entry.get("disposition")
        links = entry.get("candidate_ids", [])
        if status not in COVERAGE_DISPOSITIONS:
            errors.append(f"Invalid source disposition for {sid}: {status}")
        if not isinstance(links, list):
            errors.append(f"candidate_ids must be a list for {sid}")
            links = []
        if status in {"retained", "equivalent_variant", "conditional_variant"} and not links:
            errors.append(f"Missing candidate links for {sid}")
        if status in {"retained", "equivalent_variant", "conditional_variant"} and not str(entry.get("mechanism_summary", "")).strip():
            errors.append(f"Missing per-source mechanism_summary for {sid}")
        if status == "out_of_scope" and links:
            errors.append(f"Out-of-scope source {sid} must not map to a retained candidate")
        if not str(entry.get("rationale", "")).strip():
            errors.append(f"Missing classification rationale for {sid}")
        for cid in links:
            if cid not in candidate_set:
                errors.append(f"Unknown candidate {cid} for {sid}")
            else:
                referenced_candidates.add(cid)
                mapped_sources[cid].add(sid)
        if status == "unresolved":
            unresolved.append(sid)
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        cid = candidate.get("candidate_id")
        supporting = candidate.get("source_ids", [])
        if not isinstance(supporting, list) or not supporting:
            errors.append(f"Candidate {cid} lacks supporting source_ids")
        else:
            for sid in supporting:
                if sid not in expected:
                    errors.append(f"Candidate {cid} references unknown source {sid}")
        if cid not in referenced_candidates:
            errors.append(f"Candidate {cid} not represented in source_coverage_matrix")
        if isinstance(supporting, list) and set(supporting) != mapped_sources.get(cid, set()):
            errors.append(f"Candidate {cid} source_ids do not match source_coverage_matrix memberships")
        if not str(candidate.get("execution_mechanism", "")).strip():
            errors.append(f"Candidate {cid} missing execution_mechanism")
    if unresolved and not allow_unresolved:
        errors.append(f"Unresolved sources require review (or --allow-unresolved): {unresolved}")
    return {
        "technique_id": tid, "status": "verified" if not errors else "failed",
        "total_sources": len(expected), "covered_sources": len(expected - set(missing)),
        "candidate_count": len(candidate_set), "unresolved_source_ids": unresolved,
        "errors": errors,
    }


def validate_final_catalog(catalog: dict, discovery: dict, tid: str, stix_id: str) -> list[str]:
    """Verify every candidate is retained or merged, and rows preserve 9-column semantics."""
    errors = []
    if catalog.get("technique_id") != tid:
        errors.append("Catalog technique_id does not match input")
    mappings = catalog.get("implementation_mappings")
    rows = catalog.get("rows")
    if not isinstance(mappings, list) or not mappings:
        errors.append("Missing implementation_mappings")
        mappings = []
    if not isinstance(rows, list) or not rows:
        errors.append("Missing catalog rows")
        rows = []
    expected_candidates = {c["candidate_id"] for c in discovery["candidate_implementations"]}
    referenced: list[str] = []
    names: list[str] = []
    for mapping in mappings:
        if not isinstance(mapping, dict):
            errors.append("Malformed implementation mapping")
            continue
        name = str(mapping.get("implementation_name", "")).strip()
        ids = mapping.get("candidate_ids", [])
        if not name:
            errors.append("Implementation mapping missing name")
        names.append(name)
        if not isinstance(ids, list) or not ids:
            errors.append(f"Mapping {name!r} has no candidate_ids")
            continue
        referenced.extend(ids)
        if len(ids) > 1 and not str(mapping.get("merge_rationale", "")).strip():
            errors.append(f"Mapping {name!r} merges candidates without justification")
    if len(names) != len(set(names)):
        errors.append("Duplicate final implementation mappings")
    if len(referenced) != len(set(referenced)):
        errors.append("Candidate mapped more than once")
    missing = sorted(expected_candidates - set(referenced))
    extra = sorted(set(referenced) - expected_candidates)
    if missing:
        errors.append(f"Unmapped candidate implementations: {missing}")
    if extra:
        errors.append(f"Unexpected candidate IDs in catalog: {extra}")
    step_numbers: dict[str, list[int]] = defaultdict(list)
    for idx, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            errors.append(f"Row {idx} must be an object with the nine catalog field names")
            continue
        fields = [str(row.get(col, "")).strip() for col in OUTPUT_COLUMNS]
        problem = row_validation_error(fields)
        if problem:
            errors.append(f"Row {idx} {problem}")
            continue
        if fields[0] != tid:
            errors.append(f"Row {idx} has wrong technique ID")
        if fields[2] != (stix_id or "--"):
            errors.append(f"Row {idx} has wrong STIX ID")
        name = fields[3]
        if name not in names:
            errors.append(f"Row {idx} uses untracked implementation {name!r}")
        step_numbers[name].append(int(fields[4]))
    for name in names:
        steps = step_numbers.get(name, [])
        if not steps:
            errors.append(f"No output rows for implementation {name!r}")
        elif steps != list(range(1, len(steps) + 1)):
            errors.append(f"Step numbering is not consecutive from 1 for {name!r}: {steps}")
    return errors


def _load_prompt(path: Path, label: str) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"Required {label} missing: {path}")
    prompt = path.read_text(encoding="utf-8").strip()
    if not prompt:
        raise ValueError(f"Empty {label}: {path}")
    return prompt


def _user_message(template: str, payload: dict, placeholder: str) -> str:
    """Always provide JSON input, even if an operator removes the placeholder."""
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    if placeholder in template:
        return template.replace(placeholder, serialized)
    return template.rstrip() + "\n\nREQUIRED INPUT DATA (JSON):\n" + serialized


def _request_json(api_key, model, system_prompt, user_prompt, verify, base_url,
                  validator, retries=1):
    response = call_llm(api_key, model, system_prompt, user_prompt, verify, base_url)
    for attempt in range(retries + 1):
        try:
            result = parse_llm_json(response)
            problems = validator(result)
            if not problems:
                return result, response
        except ValueError as exc:
            problems = [str(exc)]
        if attempt >= retries:
            raise ValueError("LLM output failed validation: " + "; ".join(problems[:12]))
        repair_message = (
            user_prompt + "\n\nYour previous response was invalid. Correct it and output the COMPLETE JSON "
            "with all original source IDs and evidence represented. Errors:\n"
            + "\n".join(f"- {x}" for x in problems)
            + "\n\nPREVIOUS RESPONSE:\n" + response
        )
        response = call_llm(api_key, model, system_prompt, repair_message, verify, base_url)
    raise AssertionError("Unreachable")


def _write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def analyze_record(record: dict, *, api_key, model, verify, base_url, prompts: dict,
                   audit_dir: Path, allow_unresolved=False, retries=1) -> tuple[list[dict], dict]:
    """Two independent LLM passes per technique record, with validation at each gate."""
    tid = record["technique_id"]
    inventory = source_inventory(record)
    payload = {"technique_record": record, "source_inventory": inventory}
    discovery_user = _user_message(prompts["discovery_user"], payload, "<SOURCE DATA HERE>")
    discovery, _ = _request_json(
        api_key, model, prompts["discovery_system"], discovery_user, verify, base_url,
        lambda doc: validate_source_coverage(doc, inventory, tid, allow_unresolved)["errors"],
        retries=retries,
    )
    discovery_path = audit_dir / f"{tid}.discovery.json"
    _write_json(discovery_path, discovery)
    coverage = validate_source_coverage(discovery, inventory, tid, allow_unresolved)
    _write_json(audit_dir / f"{tid}.source_coverage.json", coverage)
    stage2_payload = {
        "technique_record": {
            "technique_id": tid, "name": record.get("name", ""),
            "stix_id": record.get("stix_id", "")
        },
        "source_inventory": inventory,
        "validated_discovery": discovery,
    }
    catalog_user = _user_message(prompts["catalog_user"], stage2_payload, "<DISCOVERY DATA HERE>")
    catalog, _ = _request_json(
        api_key, model, prompts["catalog_system"], catalog_user, verify, base_url,
        lambda doc: validate_final_catalog(doc, discovery, tid, record.get("stix_id", "")),
        retries=retries,
    )
    _write_json(audit_dir / f"{tid}.catalog.json", catalog)
    return catalog["rows"], coverage


def _get_ca_verify(ca_bundle: str | None, config: dict, project_dir: Path):
    ca_path = ca_bundle if ca_bundle is not None else (config.get("LLM_CA_BUNDLE") or "")
    if not ca_path:
        return True
    bundle_path = Path(ca_path).expanduser()
    if not ca_bundle and not bundle_path.is_absolute():
        bundle_path = project_dir / bundle_path
    if not bundle_path.is_file():
        raise ValueError(f"CA bundle does not exist: {bundle_path}")
    return ssl.create_default_context(cafile=str(bundle_path))


def main() -> int:
    project_dir = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description="Two-pass, source-audited ATT&CK Implementation Catalog generator")
    ap.add_argument("techniques", nargs="+", help="Technique IDs or ALL for all matching JSONL files")
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--out", default="attack-analysis.xlsx", help="Combined output path")
    ap.add_argument("--ca-bundle", default=None)
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--write-by-technique", type=parse_bool, default=True)
    ap.add_argument("--combined-output", type=parse_bool, default=False)
    ap.add_argument("--write-csv", action="store_true", help="Optionally export catalog CSV next to XLSX")
    ap.add_argument("--allow-unresolved", action="store_true", help="Allow explicitly unresolved source examples (reported in audit)")
    ap.add_argument("--retries", type=int, default=1, help="Validation repair attempts per stage (default 1)")
    ap.add_argument("--audit-dir", default="catalog-audits", help="Directory for discovery and coverage JSON")
    ap.add_argument("--discovery-system-prompt", default=str(project_dir / "discovery-system-prompt.txt"))
    ap.add_argument("--discovery-user-prompt", default=str(project_dir / "discovery-analysis-prompt.txt"))
    ap.add_argument("--catalog-system-prompt", default=str(project_dir / "system-prompt.txt"))
    ap.add_argument("--catalog-user-prompt", default=str(project_dir / "analysis-prompt.txt"))
    args = ap.parse_args()
    if args.retries < 0 or args.retries > 3:
        ap.error("--retries must be between 0 and 3")

    env_path = project_dir / ".env"
    if not env_path.is_file():
        ap.error(f"Missing {env_path}; copy .env-sample to .env")
    config = dotenv_values(env_path, interpolate=False)
    api_key = (config.get("LLM_API_KEY") or "").strip()
    base_url = (args.base_url or config.get("LLM_BASE_URL") or "").strip()
    model = (args.model or config.get("LLM_MODEL") or DEFAULT_MODEL).strip()
    if not api_key:
        ap.error("LLM_API_KEY not configured")
    try:
        parsed_url = urlsplit(base_url)
        valid_url = parsed_url.scheme in ("http", "https") and bool(parsed_url.hostname) and parsed_url.username is None and parsed_url.password is None and not parsed_url.query and not parsed_url.fragment
        parsed_url.port
    except ValueError:
        valid_url = False
    if not valid_url:
        ap.error("LLM_BASE_URL must be a valid HTTP(S) URL without credentials")
    try:
        verify = _get_ca_verify(args.ca_bundle, config, project_dir)
        prompts = {
            "discovery_system": _load_prompt(Path(args.discovery_system_prompt), "discovery system prompt"),
            "discovery_user": _load_prompt(Path(args.discovery_user_prompt), "discovery user prompt"),
            "catalog_system": _load_prompt(Path(args.catalog_system_prompt), "catalog system prompt"),
            "catalog_user": _load_prompt(Path(args.catalog_user_prompt), "catalog user prompt"),
        }
    except (OSError, ValueError) as exc:
        ap.error(str(exc))
    if any(t.upper() == "ALL" for t in args.techniques):
        tids = sorted({p.stem.upper() for p in Path.cwd().glob("T*.jsonl") if re.fullmatch(r"T\d{4}(?:\.\d{3})?", p.stem.upper())})
    else:
        tids = list(dict.fromkeys(t.upper().strip() for t in args.techniques))
    errors = []
    for request_tid in tids:
        audit_dir = Path(args.audit_dir) / request_tid
        try:
            records = load_input_records(Path(f"{request_tid}.jsonl"))
            rows, audits = [], []
            for record in records:
                if args.debug:
                    print(f"[Discovery+Catalog] {record['technique_id']}", file=sys.stderr)
                record_rows, audit = analyze_record(
                    record, api_key=api_key, model=model, verify=verify, base_url=base_url,
                    prompts=prompts, audit_dir=audit_dir,
                    allow_unresolved=args.allow_unresolved, retries=args.retries
                )
                rows.extend(record_rows)
                audits.append(audit)
            df = pd.DataFrame(rows, columns=OUTPUT_COLUMNS)
            validate_workbook_for_merge(df, Path(f"{request_tid}.xlsx"))
            audit_summary = {
                "technique_id": request_tid,
                "status": "verified", "techniques": audits,
                "total_sources": sum(a["total_sources"] for a in audits),
                "total_candidates": sum(a["candidate_count"] for a in audits),
                "total_implementations": len(df[["ATT&CK Technique ID", "Technique Implementation"]].drop_duplicates()),
                "unresolved_sources": [s for a in audits for s in a["unresolved_source_ids"]],
            }
            _write_json(Path(f"{request_tid}.source_coverage.json"), audit_summary)
            if args.write_by_technique:
                df.to_excel(f"{request_tid}.xlsx", index=False)
                print(f"Wrote {request_tid}.xlsx ({audit_summary['total_implementations']} implementations)")
            if args.write_csv:
                df.to_csv(f"{request_tid}.csv", index=False)
        except Exception as exc:
            print(f"[Error] {request_tid}: {exc}", file=sys.stderr)
            _write_json(Path(f"{request_tid}.source_coverage.json"), {
                "technique_id": request_tid, "status": "failed", "error": str(exc)
            })
            errors.append({"technique_id": request_tid, "reason": str(exc)})
    if args.combined_output:
        try:
            merge_excel(args.out, require_coverage_audits=True)
        except Exception as exc:
            errors.append({"technique_id": "", "reason": f"combined workbook: {exc}"})
    if errors:
        write_error_report(errors)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
