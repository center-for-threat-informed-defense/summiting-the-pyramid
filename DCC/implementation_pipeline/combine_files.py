#!/usr/bin/env python3
"""Merge per-technique catalog workbooks without making any LLM requests."""
import argparse
from analyze_techniques_llm import merge_excel


def main() -> None:
    parser = argparse.ArgumentParser(description="Combine validated ATT&CK per-technique workbooks")
    parser.add_argument("--out", default="attack-analysis.xlsx", help="Combined workbook path")
    parser.add_argument("--require-coverage-audits", action="store_true", help="Reject missing or failed source-coverage audits")
    args = parser.parse_args()
    merge_excel(args.out, require_coverage_audits=args.require_coverage_audits)


if __name__ == "__main__":
    main()
