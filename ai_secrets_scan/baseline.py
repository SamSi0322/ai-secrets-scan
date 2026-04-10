"""Baseline / allowlist management for incremental scanning.

Allows saving current findings as a baseline so subsequent scans
only report NEW secrets. Essential for adopting the scanner in
existing projects that already have known (accepted) findings.

Usage:
    # Save current findings as baseline
    ai-secrets-scan ./project --baseline-save .secrets-baseline.json

    # Only show new findings
    ai-secrets-scan ./project --baseline .secrets-baseline.json
"""

import hashlib
import json
import os
from datetime import datetime, timezone


def _finding_fingerprint(finding) -> str:
    """Generate a stable fingerprint for a finding.

    Uses file path (relative), pattern name, and a hash of the matched text.
    This way, if the line number changes but the secret is the same,
    it's still recognized as a known finding.
    """
    text_hash = hashlib.sha256(finding.matched_text.encode()).hexdigest()[:16]
    return f"{finding.pattern_name}:{text_hash}"


def _finding_to_entry(finding, root: str = "") -> dict:
    """Convert a Finding to a baseline entry."""
    relpath = finding.file
    if root:
        try:
            relpath = os.path.relpath(finding.file, root)
        except ValueError:
            pass
    return {
        "fingerprint": _finding_fingerprint(finding),
        "file": relpath,
        "line": finding.line,
        "pattern_name": finding.pattern_name,
        "severity": finding.severity,
        "provider": finding.provider,
    }


def save_baseline(findings: list, output_path: str, root: str = "") -> int:
    """Save findings as a baseline JSON file.

    Returns the number of entries saved.
    """
    entries = []
    seen = set()
    for f in findings:
        fp = _finding_fingerprint(f)
        if fp not in seen:
            seen.add(fp)
            entries.append(_finding_to_entry(f, root))

    data = {
        "version": 1,
        "created": datetime.now(timezone.utc).isoformat(),
        "count": len(entries),
        "entries": entries,
    }

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fp:
        json.dump(data, fp, indent=2)

    return len(entries)


def load_baseline(path: str) -> set[str]:
    """Load a baseline file and return the set of fingerprints.

    Returns an empty set if the file doesn't exist or is invalid.
    """
    if not os.path.isfile(path):
        return set()

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return set()

    entries = data.get("entries", [])
    return {e["fingerprint"] for e in entries if "fingerprint" in e}


def filter_new_findings(findings: list, baseline_path: str) -> list:
    """Filter out findings that are in the baseline.

    Returns only findings whose fingerprint is NOT in the baseline.
    """
    known = load_baseline(baseline_path)
    if not known:
        return findings
    return [f for f in findings if _finding_fingerprint(f) not in known]
