"""Core scanning engine for AI Secrets Scanner.

Walks directories, delegates to parsers, runs pattern matching,
performs entropy analysis, manages baselines, and collects findings
with redacted output and fix suggestions.
"""

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .patterns import PATTERNS, SEVERITY_ORDER, AI_CONTEXT_KEYWORDS, compile_patterns
from .parsers import parse_file, get_mcp_config_paths, is_safe_python_assignment
from .fixer import get_suggestion
from .entropy import scan_line_entropy

# ---------------------------------------------------------------------------
# Default excludes
# ---------------------------------------------------------------------------

DEFAULT_EXCLUDES = {
    "node_modules",
    ".git",
    "__pycache__",
    "venv",
    ".venv",
    ".tox",
    "dist",
    "build",
    ".eggs",
    "*.egg-info",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}

# File extensions to always skip (binary / large media)
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".flac", ".ogg",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".bin",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".pptx",
    ".pyc", ".pyo", ".class", ".jar",
    ".sqlite", ".db", ".sqlite3",
    ".lock",
    ".map",  # source maps
    ".min.js", ".min.css",  # minified assets
}

# Supported scan types (for --types filter)
SCAN_TYPES = {
    "env": {".env"},
    "mcp": {".json"},
    "python": {".py"},
    "yaml": {".yaml", ".yml"},
    "notebook": {".ipynb"},
    "json": {".json"},
    "toml": {".toml"},
    "config": {".cfg", ".conf", ".ini", ".properties"},
    "docker": {"Dockerfile", "docker-compose.yml", "docker-compose.yaml"},
    "terraform": {".tf", ".tfvars"},
}


# ---------------------------------------------------------------------------
# Finding dataclass
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """A single detected secret."""
    file: str
    line: int
    pattern_name: str
    severity: str
    provider: str
    matched_text: str
    suggestion: str = ""
    file_type: str = ""
    line_text: str = ""
    source: str = "pattern"  # "pattern" or "entropy"

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "pattern_name": self.pattern_name,
            "severity": self.severity,
            "provider": self.provider,
            "matched_text": self.matched_text,
            "suggestion": self.suggestion,
            "source": self.source,
        }


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class SecretScanner:
    """Main scanning engine."""

    def __init__(self, patterns=None, min_severity: str = "low",
                 file_types: list[str] | None = None,
                 show_fix: bool = True,
                 enable_entropy: bool = True):
        self.compiled = compile_patterns(patterns or PATTERNS)
        self.min_severity = min_severity
        self.min_severity_idx = SEVERITY_ORDER.get(min_severity, 3)
        self.file_types = file_types
        self.show_fix = show_fix
        self.enable_entropy = enable_entropy
        self.files_scanned = 0
        self._gitignore_patterns: list[re.Pattern] = []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan_path(self, path: str, recursive: bool = True,
                  exclude: set[str] | None = None) -> list[Finding]:
        """Scan a file or directory for secrets."""
        self.files_scanned = 0
        path = os.path.abspath(path)
        excl = (exclude or set()) | DEFAULT_EXCLUDES

        self._load_gitignore(path if os.path.isdir(path) else os.path.dirname(path))

        if os.path.isfile(path):
            self.files_scanned = 1
            return self.scan_file(path)

        findings: list[Finding] = []
        for filepath in self._walk(path, recursive, excl):
            self.files_scanned += 1
            findings.extend(self.scan_file(filepath))

        return findings

    def scan_file(self, filepath: str) -> list[Finding]:
        """Scan a single file for secrets."""
        filepath = os.path.abspath(filepath)

        ext = os.path.splitext(filepath)[1].lower()
        if ext in SKIP_EXTENSIONS:
            return []

        if self.file_types and not self._matches_type_filter(filepath):
            return []

        parsed = parse_file(filepath)
        if parsed is None:
            return []

        findings: list[Finding] = []
        seen: set[tuple[int, str]] = set()

        for line_num, line_text in parsed.lines:
            stripped = line_text.strip()
            if parsed.file_type == "python" and stripped.startswith("#"):
                continue
            if parsed.file_type == "python" and is_safe_python_assignment(line_text):
                continue

            # --- Pattern-based detection ---
            for pat in self.compiled:
                sev_idx = SEVERITY_ORDER.get(pat["severity"], 99)
                if sev_idx > self.min_severity_idx:
                    continue

                if pat.get("context_required"):
                    if not self._has_ai_context(line_text, parsed, line_num):
                        continue

                match = pat["re"].search(line_text)
                if not match:
                    continue

                key = (line_num, pat["name"])
                if key in seen:
                    continue

                matched = match.group(0)
                if self._is_false_positive(matched, pat, line_text, parsed):
                    continue

                seen.add(key)

                suggestion = ""
                if self.show_fix:
                    suggestion = get_suggestion(
                        file_type=parsed.file_type,
                        pattern_name=pat["name"],
                        provider=pat["provider"],
                        filepath=filepath,
                        line_text=line_text,
                    )

                findings.append(Finding(
                    file=filepath,
                    line=line_num,
                    pattern_name=pat["name"],
                    severity=pat["severity"],
                    provider=pat["provider"],
                    matched_text=matched,
                    suggestion=suggestion,
                    file_type=parsed.file_type,
                    line_text=line_text,
                    source="pattern",
                ))

            # --- Entropy-based detection ---
            if self.enable_entropy:
                entropy_findings = scan_line_entropy(line_num, line_text)
                for ef in entropy_findings:
                    ent_key = (line_num, f"entropy:{ef.variable_name}")
                    if ent_key in seen:
                        continue
                    # Don't flag if a pattern already caught this line
                    if any(k[0] == line_num for k in seen):
                        continue
                    seen.add(ent_key)

                    suggestion = ""
                    if self.show_fix:
                        suggestion = (
                            f'High-entropy string (entropy={ef.entropy:.2f}) in '
                            f'variable "{ef.variable_name}". '
                            f'Replace with os.environ.get("{ef.variable_name.upper()}")'
                        )

                    findings.append(Finding(
                        file=filepath,
                        line=line_num,
                        pattern_name=f"High-Entropy Secret ({ef.variable_name})",
                        severity="medium",
                        provider="entropy",
                        matched_text=ef.candidate,
                        suggestion=suggestion,
                        file_type=parsed.file_type,
                        line_text=line_text,
                        source="entropy",
                    ))

        findings = self._deduplicate(findings)
        return findings

    def scan_mcp_configs(self) -> list[Finding]:
        """Scan known MCP config locations on this machine."""
        findings: list[Finding] = []
        paths = get_mcp_config_paths()
        for p in paths:
            self.files_scanned += 1
            findings.extend(self.scan_file(p))
        return findings

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _walk(self, root: str, recursive: bool,
              exclude: set[str]) -> list[str]:
        """Collect files to scan, respecting excludes and .gitignore."""
        files: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames
                if d not in exclude
                and not any(d.endswith(s) for s in (".egg-info",))
                and not self._gitignore_match(os.path.join(dirpath, d), root)
            ]
            if not recursive and dirpath != root:
                continue

            for fname in filenames:
                fpath = os.path.join(dirpath, fname)
                is_secret_file = (
                    fname.lower().startswith(".env")
                    or fname.lower() in (
                        "claude_desktop_config.json", "mcp.json",
                        "mcp_config.json",
                    )
                )
                if is_secret_file or not self._gitignore_match(fpath, root):
                    files.append(fpath)
        return files

    def _matches_type_filter(self, filepath: str) -> bool:
        if not self.file_types:
            return True
        basename = os.path.basename(filepath).lower()
        ext = os.path.splitext(basename)[1]
        for t in self.file_types:
            t = t.strip().lower()
            if t == "env" and (basename.startswith(".env") or ext == ".env"):
                return True
            if t == "mcp" and "mcp" in basename and ext == ".json":
                return True
            allowed_exts = SCAN_TYPES.get(t, set())
            if ext in allowed_exts:
                return True
        return False

    def _has_ai_context(self, line_text: str, parsed, line_num: int,
                        window: int = 5) -> bool:
        if AI_CONTEXT_KEYWORDS.search(line_text):
            return True
        for ln, lt in parsed.lines:
            if abs(ln - line_num) <= window and AI_CONTEXT_KEYWORDS.search(lt):
                return True
        basename = os.path.basename(parsed.filepath).lower()
        if AI_CONTEXT_KEYWORDS.search(basename):
            return True
        return False

    def _is_false_positive(self, matched: str, pattern: dict,
                           line_text: str, parsed) -> bool:
        name = pattern["name"]

        if pattern.get("context_required") and len(matched) < 20:
            return True

        # More specific pattern takes precedence
        if name == "OpenAI API Key" and matched.startswith("sk-ant-"):
            return True
        if name == "OpenAI API Key" and matched.startswith("sk-proj-"):
            return True
        if name == "OpenAI API Key" and matched.startswith("sk-or-v1-"):
            return True

        # Variable references, not actual values
        if matched.startswith("${") or matched.startswith("$"):
            return True
        if matched.startswith("%(") and matched.endswith(")s"):
            return True

        # Common false positives: hash algorithms, encoding names
        if name in ("Cohere API Key",) and matched in (
            "sha256", "sha384", "sha512", "base64", "utf-8",
        ):
            return True

        return False

    def _deduplicate(self, findings: list[Finding]) -> list[Finding]:
        by_line: dict[tuple[str, int], list[Finding]] = {}
        for f in findings:
            key = (f.file, f.line)
            by_line.setdefault(key, []).append(f)

        result: list[Finding] = []
        for key, group in by_line.items():
            if len(group) == 1:
                result.append(group[0])
                continue

            # Prefer pattern-based over entropy-based
            group.sort(key=lambda f: (
                0 if f.source == "pattern" else 1,
                SEVERITY_ORDER.get(f.severity, 99),
                -len(f.pattern_name),
            ))

            seen_names: set[str] = set()
            for f in group:
                is_subset = False
                for existing in result:
                    if (existing.file == f.file and existing.line == f.line
                            and f.matched_text in existing.matched_text
                            and f.pattern_name != existing.pattern_name):
                        is_subset = True
                        break
                if not is_subset and f.pattern_name not in seen_names:
                    # Skip entropy finding if a pattern already matched
                    if f.source == "entropy" and any(
                        e.file == f.file and e.line == f.line and e.source == "pattern"
                        for e in result
                    ):
                        continue
                    seen_names.add(f.pattern_name)
                    result.append(f)

        return result

    def _load_gitignore(self, dirpath: str) -> None:
        self._gitignore_patterns = []
        search = dirpath
        while True:
            gi = os.path.join(search, ".gitignore")
            if os.path.isfile(gi):
                try:
                    with open(gi, "r", encoding="utf-8") as f:
                        for raw in f:
                            line = raw.strip()
                            if not line or line.startswith("#"):
                                continue
                            pattern = self._gitignore_to_regex(line)
                            if pattern:
                                self._gitignore_patterns.append(pattern)
                except OSError:
                    pass
                break
            parent = os.path.dirname(search)
            if parent == search:
                break
            search = parent

    @staticmethod
    def _gitignore_to_regex(pattern: str) -> Optional[re.Pattern]:
        negated = pattern.startswith("!")
        if negated:
            return None

        pattern = pattern.rstrip("/")
        escaped = ""
        i = 0
        while i < len(pattern):
            c = pattern[i]
            if c == "*":
                if i + 1 < len(pattern) and pattern[i + 1] == "*":
                    escaped += ".*"
                    i += 2
                    if i < len(pattern) and pattern[i] == "/":
                        i += 1
                    continue
                else:
                    escaped += "[^/]*"
            elif c == "?":
                escaped += "[^/]"
            elif c in r"\.+^${}()|[]":
                escaped += "\\" + c
            else:
                escaped += c
            i += 1

        try:
            return re.compile(escaped)
        except re.error:
            return None

    def _gitignore_match(self, filepath: str, root: str) -> bool:
        if not self._gitignore_patterns:
            return False
        relpath = os.path.relpath(filepath, root).replace("\\", "/")
        basename = os.path.basename(filepath)
        for pat in self._gitignore_patterns:
            if pat.search(relpath) or pat.search(basename):
                return True
        return False
