package com.aucorp.pocketsec.data.packages

/**
 * Bundled Python standard-library CLI runner installed to `/usr/local/bin/pocketsec-searchsploit`
 * for the lightweight `searchsploit` (`python_dataset`) module.
 *
 * Imports strictly from Python's stdlib (`argparse`, `csv`, `os`, `re`, `sys`) with zero
 * subprocesses, dynamic execution, or network calls.
 */
object SearchSploitRunnerScript {

    const val DEFAULT_CSV_CONTAINER_PATH: String =
        "/usr/local/share/pocketsec/searchsploit/files_exploits.csv"

    const val SCRIPT_CONTENT: String = """#!/usr/bin/python3
import argparse
import csv
import os
import re
import sys

DEFAULT_CSV = "/usr/local/share/pocketsec/searchsploit/files_exploits.csv"
CODE_SPLIT_RE = re.compile(r"[;,\s]+")


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="pocketsec-searchsploit",
        description="Lightweight offline Exploit-DB CSV index reader.",
    )
    parser.add_argument("--csv", default=DEFAULT_CSV, help="Path to files_exploits.csv")
    parser.add_argument("--query", default="", help="Space-separated keywords (AND match)")
    parser.add_argument("--title-only", action="store_true", help="Match --query only against title")
    parser.add_argument("--cve", default="", help="Filter by CVE identifier")
    parser.add_argument("--edb-id", default="", help="Lookup by exact Exploit-DB numeric ID")
    parser.add_argument("--platform", default="", help="Filter by target platform")
    parser.add_argument("--type", dest="exploit_type", default="", help="Filter by exploit type")
    parser.add_argument("--exclude", default="", help="Exclude entries matching whitespace-separated terms")
    parser.add_argument("--limit", type=int, default=30, help="Maximum entries to show (1..200)")
    parser.add_argument("--www", action="store_true", help="Print Exploit-DB reference URLs")
    return parser.parse_args(argv)


def format_verified(raw_value):
    normalized = (raw_value or "").strip().lower()
    return "True" if normalized in ("1", "true", "yes") else "False"


def matches_cve(row, target_cve_lower):
    codes = row.get("codes") or ""
    for token in CODE_SPLIT_RE.split(codes):
        if token.strip().lower() == target_cve_lower:
            return True
    description = (row.get("description") or "").lower()
    return target_cve_lower in description


def row_haystack(row, title_only):
    if title_only:
        return (row.get("description") or "").lower()
    fields = (
        row.get("description") or "",
        row.get("file") or "",
        row.get("codes") or "",
        row.get("platform") or "",
        row.get("type") or "",
        row.get("tags") or "",
        row.get("aliases") or "",
    )
    return " ".join(fields).lower()


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])

    csv_path = args.csv
    if not os.path.isfile(csv_path):
        sys.stderr.write(f"Error: Exploit-DB CSV index not found at {csv_path}\n")
        return 1

    query_terms = [t.lower() for t in (args.query or "").split() if t.strip()]
    exclude_terms = [t.lower() for t in (args.exclude or "").split() if t.strip()]
    target_cve = (args.cve or "").strip().lower()
    target_edb_id = (args.edb_id or "").strip()
    target_platform = (args.platform or "").strip().lower()
    target_type = (args.exploit_type or "").strip().lower()
    limit = max(1, min(200, args.limit))

    total_matches = 0
    shown = []

    try:
        with open(csv_path, mode="r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                edb_id = (row.get("id") or "").strip()
                if target_edb_id and edb_id != target_edb_id:
                    continue

                platform = (row.get("platform") or "").strip().lower()
                if target_platform and platform != target_platform:
                    continue

                exploit_type = (row.get("type") or "").strip().lower()
                if target_type and exploit_type != target_type:
                    continue

                if target_cve and not matches_cve(row, target_cve):
                    continue

                full_haystack = row_haystack(row, title_only=False)
                if query_terms:
                    search_target = row_haystack(row, title_only=args.title_only)
                    if not all(term in search_target for term in query_terms):
                        continue

                if exclude_terms and any(term in full_haystack for term in exclude_terms):
                    continue

                total_matches += 1
                if len(shown) < limit:
                    shown.append(row)
    except OSError as exc:
        sys.stderr.write(f"Error reading Exploit-DB CSV: {exc}\n")
        return 1

    if total_matches == 0:
        print("No matching exploits found.")
        return 0

    print(f"Found {total_matches} matching exploit(s) (showing {len(shown)}):")
    print("")
    for row in shown:
        edb_id = (row.get("id") or "").strip()
        description = (row.get("description") or "").strip()
        platform = (row.get("platform") or "").strip() or "-"
        exploit_type = (row.get("type") or "").strip() or "-"
        verified = format_verified(row.get("verified"))
        codes = (row.get("codes") or "").strip()
        rel_file = (row.get("file") or "").strip()

        print(f"[EDB-{edb_id}] {description}")
        print(f"  Platform: {platform} | Type: {exploit_type} | Verified: {verified}")
        if codes:
            print(f"  Codes: {codes}")
        if rel_file:
            print(f"  Path: {rel_file}")
        if args.www and edb_id:
            print(f"  URL: https://www.exploit-db.com/exploits/{edb_id}")

    if total_matches > len(shown):
        remaining = total_matches - len(shown)
        print(f"\n... {remaining} more result(s) omitted (increase --limit or refine filters).")

    return 0


if __name__ == "__main__":
    sys.exit(main())
"""
}
