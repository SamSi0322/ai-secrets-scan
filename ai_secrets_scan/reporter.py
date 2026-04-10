"""Output formatting for scan results.

Supports human-readable (ANSI-coloured), JSON, and SARIF output modes.
Handles Windows console encoding gracefully.
"""

import json
import os
import sys
import time


# ---------------------------------------------------------------------------
# ANSI colour helpers (no external deps)
# ---------------------------------------------------------------------------

def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        return os.environ.get("TERM_PROGRAM") is not None or "WT_SESSION" in os.environ or True
    return True


def _supports_emoji() -> bool:
    try:
        "\U0001f534".encode(sys.stdout.encoding or "utf-8")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


_COLOR = _supports_color()
_EMOJI = _supports_emoji()


def _c(code: str, text: str) -> str:
    if not _COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def red(t: str) -> str:
    return _c("91", t)

def yellow(t: str) -> str:
    return _c("93", t)

def green(t: str) -> str:
    return _c("92", t)

def cyan(t: str) -> str:
    return _c("96", t)

def bold(t: str) -> str:
    return _c("1", t)

def dim(t: str) -> str:
    return _c("2", t)

def magenta(t: str) -> str:
    return _c("95", t)


if _EMOJI:
    _SEV_STYLE = {
        "critical": (red, "\U0001f534 CRITICAL"),
        "high":     (yellow, "\U0001f7e0 HIGH"),
        "medium":   (yellow, "\U0001f7e1 MEDIUM"),
        "low":      (green, "\U0001f7e2 LOW"),
    }
    _ICON_SEARCH = "\U0001f50d "
    _ICON_ENTROPY = "\U0001f9ea "
    _LINE_CHAR = "\u2501"
    _ARROW = "\u2192"
else:
    _SEV_STYLE = {
        "critical": (red, "[!] CRITICAL"),
        "high":     (yellow, "[*] HIGH"),
        "medium":   (yellow, "[-] MEDIUM"),
        "low":      (green, "[.] LOW"),
    }
    _ICON_SEARCH = "[*] "
    _ICON_ENTROPY = "[E] "
    _LINE_CHAR = "="
    _ARROW = "->"


def _severity_label(severity: str) -> str:
    _, label = _SEV_STYLE.get(severity, (dim, f"  {severity.upper()}"))
    return label


def _severity_color(severity: str, text: str) -> str:
    fn, _ = _SEV_STYLE.get(severity, (dim, ""))
    return fn(text)


def _safe_write(out, text: str) -> None:
    try:
        out.write(text)
    except UnicodeEncodeError:
        enc = getattr(out, "encoding", "ascii") or "ascii"
        out.write(text.encode(enc, errors="replace").decode(enc, errors="replace"))


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def redact(value: str, show_start: int = 4, show_end: int = 2) -> str:
    """Show first *show_start* and last *show_end* chars, mask the rest."""
    if len(value) <= show_start + show_end + 2:
        return "*" * len(value)
    return value[:show_start] + "****..." + value[-show_end:]


# ---------------------------------------------------------------------------
# Reporter
# ---------------------------------------------------------------------------

class Reporter:
    """Formats and prints scan results."""

    def __init__(self, *, show_fix: bool = False, fmt: str = "text",
                 out=None):
        self.show_fix = show_fix
        self.fmt = fmt
        self.out = out or sys.stdout

    def report(self, findings: list, *, files_scanned: int = 0,
               elapsed: float = 0.0, scan_path: str = ".") -> None:
        if self.fmt == "json":
            self._report_json(findings, files_scanned, elapsed, scan_path)
        elif self.fmt == "sarif":
            self._report_sarif(findings, scan_path)
        else:
            self._report_text(findings, files_scanned, elapsed, scan_path)

    # -- text output --

    def _report_text(self, findings, files_scanned, elapsed, scan_path):
        w = lambda t: _safe_write(self.out, t)
        from . import __version__

        w(f"\n{_ICON_SEARCH}{bold('AI Secrets Scanner')} v{__version__}\n")
        w(_LINE_CHAR * 40 + "\n\n")
        w(f"Scanning: {scan_path} ({files_scanned} files)\n\n")

        if not findings:
            w(green("No secrets found. Looking clean!\n"))
            w("\n" + _LINE_CHAR * 40 + "\n")
            w(f"Files scanned: {files_scanned} | Time: {elapsed:.1f}s\n\n")
            return

        from .patterns import SEVERITY_ORDER
        findings_sorted = sorted(
            findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99)
        )

        for f in findings_sorted:
            sev = _severity_label(f.severity)

            # Use relative path for cleaner output
            try:
                base = os.path.dirname(os.path.abspath(scan_path))
                relpath = os.path.relpath(f.file, base)
            except ValueError:
                relpath = f.file
            location = f"{relpath}:{f.line}"

            # Show entropy badge for entropy-detected findings
            source_badge = ""
            if getattr(f, "source", "pattern") == "entropy":
                source_badge = f" {_ICON_ENTROPY}" if _EMOJI else " [entropy]"

            w(f"{sev}  {dim(location)}{source_badge}\n")
            w(f"   {f.pattern_name}: {redact(f.matched_text)}\n")
            if self.show_fix and f.suggestion:
                w(f"   {dim(_ARROW)} {f.suggestion}\n")
            w("\n")

        # Summary
        w(_LINE_CHAR * 40 + "\n")
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        entropy_count = sum(1 for f in findings if getattr(f, "source", "") == "entropy")

        w(f"Results: {bold(str(len(findings)))} secrets found")
        if entropy_count:
            w(f" ({entropy_count} via entropy analysis)")
        w("\n")

        parts = []
        for sev in ("critical", "high", "medium", "low"):
            if sev in counts:
                icon = _SEV_STYLE[sev][1].split()[0]
                parts.append(f"{icon} {sev.capitalize()}: {counts[sev]}")
        w("  " + "  ".join(parts) + "\n\n")
        w(f"Files scanned: {files_scanned} | Time: {elapsed:.1f}s\n\n")

    # -- JSON output --

    def _report_json(self, findings, files_scanned, elapsed, scan_path):
        from . import __version__
        data = {
            "version": __version__,
            "scan_path": scan_path,
            "files_scanned": files_scanned,
            "elapsed_seconds": round(elapsed, 3),
            "total_findings": len(findings),
            "findings": [
                {
                    "file": f.file,
                    "line": f.line,
                    "pattern_name": f.pattern_name,
                    "severity": f.severity,
                    "provider": f.provider,
                    "matched_text": redact(f.matched_text),
                    "suggestion": f.suggestion or "",
                    "source": getattr(f, "source", "pattern"),
                }
                for f in findings
            ],
        }
        _safe_write(self.out, json.dumps(data, indent=2) + "\n")

    # -- SARIF output --

    def _report_sarif(self, findings, scan_path):
        from .sarif import findings_to_sarif, sarif_to_json
        from . import __version__
        sarif = findings_to_sarif(findings, tool_version=__version__,
                                  scan_path=scan_path)
        _safe_write(self.out, sarif_to_json(sarif) + "\n")
