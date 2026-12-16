# Changes from the uploaded catalog pipeline

## Source extraction
- Replaced section-dropping Atomic Markdown splitting with per-test extraction retaining source Markdown and meaningful subsections.
- Added source IDs, ATT&CK procedure relationship identifiers, and URLs.
- Avoided silent Atomic source failures and stale JSONL lookup across other directories.
- Kept flattened JSONL as the default; added optional nested JSONL.

## LLM analysis
- Added explicit discovery before normalization, with per-example mechanism summaries and dispositions.
- Added deterministic audits for input source coverage, candidate linkage, and final catalog coverage.
- Added limited automatic repair of invalid responses.
- Changed LLM pass-2 transport to JSON so source-to-final-catalog mappings are auditable; retained the nine-column XLSX interface.
- Added optional `--write-csv` and `--allow-unresolved` controls.

## Combination
- Added optional strict coverage audit enforcement when merging workbooks.

## Verification
- Offline regression suite with mocked HTTP/model responses and XLSX round-trip checks.
