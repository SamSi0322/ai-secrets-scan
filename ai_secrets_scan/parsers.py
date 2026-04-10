"""File-type specific parsers for AI project configurations.

Each parser extracts lines and context from a specific file format so the
scanner engine can run pattern matching against them.
"""

import json
import os
import re

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_ENV_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)"
)

_SAFE_VALUE_RE = re.compile(
    r"^['\"]?\s*(?:your[_-]?(?:api[_-]?)?key(?:[_-]?here)?|"
    r"changeme|xxx+|TODO|REPLACE_ME|<[^>]+>|"
    r"\$\{[^}]+\}|\$[A-Z_]+|)\s*['\"]?$",
    re.IGNORECASE,
)

_SAFE_PYTHON_RHS = re.compile(
    r"^\s*(?:os\.environ|os\.getenv|environ\.get|environ\[|"
    r"getenv\(|settings\.|config\.|None|True|False|[0-9]+)\b"
)


def _is_placeholder(value: str) -> bool:
    """Return True if a value looks like a placeholder, not a real secret."""
    stripped = value.strip().strip("'\"")
    if not stripped:
        return True
    return bool(_SAFE_VALUE_RE.match(stripped))


def _is_binary(filepath: str, chunk_size: int = 8192) -> bool:
    """Quick heuristic: if the first chunk contains null bytes it is binary."""
    try:
        with open(filepath, "rb") as f:
            chunk = f.read(chunk_size)
        return b"\x00" in chunk
    except (OSError, IOError):
        return True


def _read_text(filepath: str) -> str | None:
    """Read a text file, returning None on failure."""
    if _is_binary(filepath):
        return None
    for enc in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            with open(filepath, "r", encoding=enc) as f:
                return f.read()
        except (UnicodeDecodeError, UnicodeError):
            continue
        except (OSError, IOError):
            return None
    return None


# ---------------------------------------------------------------------------
# Line-oriented representation used by the scanner
# ---------------------------------------------------------------------------

class ParsedFile:
    """Holds file content broken into numbered lines with optional metadata."""

    __slots__ = ("filepath", "lines", "file_type", "metadata")

    def __init__(self, filepath: str, lines: list[tuple[int, str]],
                 file_type: str, metadata: dict | None = None):
        self.filepath = filepath
        self.lines = lines  # [(line_number, text), ...]
        self.file_type = file_type
        self.metadata = metadata or {}

    def __repr__(self):
        return f"<ParsedFile {self.file_type} {self.filepath} ({len(self.lines)} lines)>"


# ---------------------------------------------------------------------------
# 1. MCP Config Parser
# ---------------------------------------------------------------------------

def parse_mcp_config(filepath: str) -> ParsedFile | None:
    """Parse MCP server configuration JSON (Claude Desktop, Cursor, etc.)."""
    text = _read_text(filepath)
    if text is None:
        return None

    lines = []
    raw_lines = text.splitlines()
    for i, line in enumerate(raw_lines, 1):
        lines.append((i, line))

    return ParsedFile(filepath, lines, "mcp", {"raw": text})


def get_mcp_config_paths() -> list[str]:
    """Return a list of known MCP config file paths for the current OS."""
    paths = []
    home = os.path.expanduser("~")

    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "")
        localappdata = os.environ.get("LOCALAPPDATA", "")
        candidates = [
            os.path.join(appdata, "Claude", "claude_desktop_config.json"),
            os.path.join(appdata, "Cursor", "User", "globalStorage",
                         "cursor.mcp", "mcp.json"),
            os.path.join(localappdata, "Claude", "claude_desktop_config.json"),
            os.path.join(home, ".claude", "mcp_config.json"),
            os.path.join(home, ".cursor", "mcp.json"),
        ]
    else:
        candidates = [
            os.path.join(home, "Library", "Application Support", "Claude",
                         "claude_desktop_config.json"),
            os.path.join(home, ".config", "claude", "claude_desktop_config.json"),
            os.path.join(home, ".claude", "mcp_config.json"),
            os.path.join(home, ".cursor", "mcp.json"),
            os.path.join(home, ".config", "cursor", "mcp.json"),
        ]

    for p in candidates:
        if os.path.isfile(p):
            paths.append(p)
    return paths


# ---------------------------------------------------------------------------
# 2. .env Parser
# ---------------------------------------------------------------------------

def parse_env_file(filepath: str) -> ParsedFile | None:
    """Parse .env / .env.local / etc. files."""
    text = _read_text(filepath)
    if text is None:
        return None

    basename = os.path.basename(filepath).lower()
    is_example = "example" in basename or "sample" in basename or "template" in basename

    lines = []
    for i, raw in enumerate(text.splitlines(), 1):
        m = _ENV_LINE_RE.match(raw)
        if m:
            value = m.group(2).strip()
            # Skip placeholders in example files
            if is_example and _is_placeholder(value):
                continue
            # Skip empty values
            if not value or value in ('""', "''"):
                continue
        lines.append((i, raw))

    return ParsedFile(filepath, lines, "env", {"is_example": is_example})


# ---------------------------------------------------------------------------
# 3. YAML Config Parser
# ---------------------------------------------------------------------------

def parse_yaml_file(filepath: str) -> ParsedFile | None:
    """Parse YAML config files (LiteLLM, LangChain, agent configs)."""
    text = _read_text(filepath)
    if text is None:
        return None

    lines = []
    for i, raw in enumerate(text.splitlines(), 1):
        lines.append((i, raw))

    return ParsedFile(filepath, lines, "yaml")


# ---------------------------------------------------------------------------
# 4. Jupyter Notebook Parser
# ---------------------------------------------------------------------------

def parse_notebook(filepath: str) -> ParsedFile | None:
    """Parse .ipynb notebook JSON, extracting code cell source lines."""
    text = _read_text(filepath)
    if text is None:
        return None

    try:
        nb = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None

    lines = []
    line_counter = 1
    cells = nb.get("cells", [])
    for cell in cells:
        if cell.get("cell_type") != "code":
            continue
        source = cell.get("source", [])
        if isinstance(source, str):
            source = source.splitlines()
        for src_line in source:
            lines.append((line_counter, src_line.rstrip("\n")))
            line_counter += 1

    return ParsedFile(filepath, lines, "notebook")


# ---------------------------------------------------------------------------
# 5. Python File Parser
# ---------------------------------------------------------------------------

def parse_python_file(filepath: str) -> ParsedFile | None:
    """Parse .py files, keeping all lines but annotating safe patterns."""
    text = _read_text(filepath)
    if text is None:
        return None

    lines = []
    for i, raw in enumerate(text.splitlines(), 1):
        lines.append((i, raw))

    return ParsedFile(filepath, lines, "python", {"raw": text})


def is_safe_python_assignment(line: str) -> bool:
    """Return True if a Python line assigns a key from a safe source."""
    # Look for assignment to a key-like variable
    m = re.match(r"(?i).*(?:api[_-]?key|secret|token|password)\s*=\s*(.*)", line)
    if not m:
        return False
    rhs = m.group(1).strip()
    return bool(_SAFE_PYTHON_RHS.match(rhs))


# ---------------------------------------------------------------------------
# 6. Generic text parser (JSON, TOML, conf, etc.)
# ---------------------------------------------------------------------------

def parse_generic(filepath: str) -> ParsedFile | None:
    """Fallback parser: read as plain text lines."""
    text = _read_text(filepath)
    if text is None:
        return None

    lines = []
    for i, raw in enumerate(text.splitlines(), 1):
        lines.append((i, raw))

    ext = os.path.splitext(filepath)[1].lower()
    file_type = {
        ".json": "json",
        ".toml": "toml",
        ".cfg": "config",
        ".conf": "config",
        ".ini": "config",
        ".properties": "config",
    }.get(ext, "text")

    return ParsedFile(filepath, lines, file_type)


# ---------------------------------------------------------------------------
# Router: choose parser by file extension / name
# ---------------------------------------------------------------------------

_EXT_MAP = {
    ".env": parse_env_file,
    ".ipynb": parse_notebook,
    ".py": parse_python_file,
    ".yaml": parse_yaml_file,
    ".yml": parse_yaml_file,
    ".json": parse_generic,   # MCP configs get special handling in scanner
    ".toml": parse_generic,
    ".cfg": parse_generic,
    ".conf": parse_generic,
    ".ini": parse_generic,
    ".properties": parse_generic,
}

# Names (without extension) that should use the env parser
_ENV_NAMES = {".env", ".env.local", ".env.development", ".env.production",
              ".env.staging", ".env.test", ".env.example", ".env.sample"}


def parse_file(filepath: str) -> ParsedFile | None:
    """Auto-detect file type and return parsed content, or None if
    the file is binary / unreadable / unsupported."""
    basename = os.path.basename(filepath).lower()
    _, ext = os.path.splitext(basename)

    # .env files (may have compound extensions like .env.local)
    if basename in _ENV_NAMES or basename.startswith(".env"):
        return parse_env_file(filepath)

    # MCP config detection by name
    if basename in ("claude_desktop_config.json", "mcp.json", "mcp_config.json"):
        return parse_mcp_config(filepath)
    # Also catch files with "mcp" in the name that are JSON
    if "mcp" in basename and ext == ".json":
        return parse_mcp_config(filepath)

    parser = _EXT_MAP.get(ext)
    if parser:
        return parser(filepath)

    # For unknown extensions, try generic if file is small enough
    try:
        size = os.path.getsize(filepath)
    except OSError:
        return None
    if size < 512_000:  # 500 KB limit for unknown files
        return parse_generic(filepath)

    return None
