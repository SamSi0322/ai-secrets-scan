"""SARIF (Static Analysis Results Interchange Format) output.

Generates SARIF v2.1.0 compliant output that integrates with:
  - GitHub Code Scanning / Security tab
  - Azure DevOps
  - Visual Studio / VS Code
  - Any SARIF-compatible viewer

Reference: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""

import json
import os


SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "warning",
    "medium": "note",
    "low": "note",
}


def findings_to_sarif(findings: list, tool_version: str = "0.2.0",
                      scan_path: str = ".") -> dict:
    """Convert a list of Finding objects to a SARIF document.

    Returns a dict that can be serialized to JSON.
    """
    rules = {}
    results = []

    for finding in findings:
        rule_id = _make_rule_id(finding.pattern_name, finding.provider)

        # Register the rule if we haven't seen it
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.pattern_name,
                "shortDescription": {
                    "text": finding.pattern_name
                },
                "fullDescription": {
                    "text": f"Detected {finding.pattern_name} ({finding.provider}) in source code."
                },
                "defaultConfiguration": {
                    "level": SEVERITY_TO_SARIF_LEVEL.get(finding.severity, "note")
                },
                "properties": {
                    "severity": finding.severity,
                    "provider": finding.provider,
                    "tags": ["security", "secrets", f"provider/{finding.provider}"],
                },
            }

        # Build the result
        try:
            relpath = os.path.relpath(finding.file, os.path.abspath(scan_path))
        except ValueError:
            relpath = finding.file

        # Normalize path separators for SARIF (always forward slashes)
        uri = relpath.replace("\\", "/")

        result = {
            "ruleId": rule_id,
            "level": SEVERITY_TO_SARIF_LEVEL.get(finding.severity, "note"),
            "message": {
                "text": f"{finding.pattern_name} detected. {finding.suggestion}" if finding.suggestion else f"{finding.pattern_name} detected."
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": finding.line,
                            "startColumn": 1,
                        },
                    }
                }
            ],
        }

        if finding.suggestion:
            result["fixes"] = [
                {
                    "description": {
                        "text": finding.suggestion
                    }
                }
            ]

        results.append(result)

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ai-secrets-scan",
                        "version": tool_version,
                        "informationUri": "https://github.com/ai-secrets-scan/ai-secrets-scan",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }

    return sarif


def sarif_to_json(sarif: dict, indent: int = 2) -> str:
    """Serialize a SARIF document to a JSON string."""
    return json.dumps(sarif, indent=indent)


def _make_rule_id(pattern_name: str, provider: str) -> str:
    """Generate a stable rule ID from pattern name and provider."""
    slug = pattern_name.lower().replace(" ", "-").replace("_", "-")
    return f"ASS-{provider}-{slug}"
