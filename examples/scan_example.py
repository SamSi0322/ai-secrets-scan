"""Programmatic usage example for ai-secrets-scan.

Shows how to use the scanner as a Python library rather than via CLI.
"""

import json
import os
import sys

# Adjust path so we can import the package without installing
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ai_secrets_scan import SecretScanner, Reporter


def main():
    # 1. Basic scan of a directory
    scanner = SecretScanner(show_fix=True)
    findings = scanner.scan_path(
        os.path.join(os.path.dirname(__file__), "vulnerable_project")
    )

    # 2. Print human-readable report
    reporter = Reporter(show_fix=True, fmt="text")
    reporter.report(
        findings,
        files_scanned=scanner.files_scanned,
        elapsed=0.0,
        scan_path="examples/vulnerable_project",
    )

    # 3. Or get structured data
    print("\n--- JSON output ---\n")
    reporter_json = Reporter(show_fix=True, fmt="json")
    reporter_json.report(
        findings,
        files_scanned=scanner.files_scanned,
        elapsed=0.0,
        scan_path="examples/vulnerable_project",
    )

    # 4. Filter by severity
    print("\n--- Critical only ---\n")
    critical = [f for f in findings if f.severity == "critical"]
    for f in critical:
        print(f"  {f.file}:{f.line}  {f.pattern_name}")

    # 5. Scan specific file
    print("\n--- Single file scan ---\n")
    single = scanner.scan_file(
        os.path.join(os.path.dirname(__file__),
                     "vulnerable_project", "app.py")
    )
    for f in single:
        print(f"  Line {f.line}: {f.pattern_name} ({f.severity})")

    # 6. Scan MCP configs on this machine
    print("\n--- MCP config scan ---\n")
    mcp_findings = scanner.scan_mcp_configs()
    if mcp_findings:
        for f in mcp_findings:
            print(f"  {f.file}:{f.line}  {f.pattern_name}")
    else:
        print("  No MCP config issues found (or no MCP configs present).")


if __name__ == "__main__":
    main()
