"""Project-level configuration via .ai-secrets-scan.yml.

Supports custom patterns, excludes, severity overrides, and allowlists
without requiring CLI flags on every invocation.

Config file search order:
  1. .ai-secrets-scan.yml in the scan target directory
  2. .ai-secrets-scan.yaml in the scan target directory
  3. .ai-secrets-scan in the scan target directory (YAML format)

Example .ai-secrets-scan.yml:
    ---
    min_severity: medium
    exclude:
      - vendor
      - third_party
      - "*.generated.py"
    allowlist:
      - fingerprint: "OpenAI API Key:abc123..."
        reason: "Test fixture, not a real key"
    custom_patterns:
      - name: "Internal Service Token"
        regex: "svc_[a-zA-Z0-9]{32}"
        severity: critical
        provider: internal
    file_types:
      - env
      - python
      - mcp
      - yaml
"""

import os
import re

# We parse YAML manually to avoid requiring PyYAML as a dependency.
# This is a simplified parser that handles the config file format.

CONFIG_FILENAMES = [
    ".ai-secrets-scan.yml",
    ".ai-secrets-scan.yaml",
    ".ai-secrets-scan",
]


def find_config(scan_path: str) -> str | None:
    """Find a config file in or above the scan path."""
    if os.path.isfile(scan_path):
        scan_path = os.path.dirname(scan_path)

    search = os.path.abspath(scan_path)
    while True:
        for name in CONFIG_FILENAMES:
            candidate = os.path.join(search, name)
            if os.path.isfile(candidate):
                return candidate
        parent = os.path.dirname(search)
        if parent == search:
            break
        search = parent
    return None


def load_config(path: str) -> dict:
    """Load and parse a config file. Returns a dict with config values.

    Since we avoid external dependencies, we parse a subset of YAML
    that covers our config format: scalars, lists of scalars,
    and lists of dicts (for patterns/allowlist).
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return {}

    return _parse_simple_yaml(text)


def _parse_simple_yaml(text: str) -> dict:
    """Parse a simplified YAML subset sufficient for our config format.

    Handles:
      - key: scalar
      - key:
          - item1
          - item2
      - key:
          - nested_key: value
            nested_key2: value2
    """
    result = {}
    lines = text.splitlines()
    i = 0

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Skip empty lines, comments, document markers
        if not stripped or stripped.startswith("#") or stripped == "---":
            i += 1
            continue

        # Top-level key: value
        m = re.match(r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.*)", line)
        if not m:
            i += 1
            continue

        key = m.group(1)
        value = m.group(2).strip()

        if value and not value.startswith("#"):
            # Inline value — strip quotes
            result[key] = _parse_scalar(value)
            i += 1
        else:
            # Block value — check next lines for list items
            items, i = _parse_block(lines, i + 1)
            result[key] = items

    return result


def _parse_block(lines: list[str], start: int) -> tuple:
    """Parse a YAML block (list of items or list of dicts)."""
    items = []
    i = start

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        # Check if this is a list item
        if not stripped.startswith("- ") and stripped != "-":
            break

        item_value = stripped[2:].strip() if stripped.startswith("- ") else ""

        # Check if the list item has nested keys (dict)
        if ":" in item_value and not item_value.startswith('"'):
            # This is a dict item — parse key: value pairs
            d = {}
            k, v = item_value.split(":", 1)
            d[k.strip()] = _parse_scalar(v.strip())
            i += 1

            # Check for continuation lines at deeper indent
            while i < len(lines):
                next_line = lines[i]
                next_stripped = next_line.strip()
                if not next_stripped or next_stripped.startswith("#"):
                    i += 1
                    continue
                # Must be indented more than the "- " line and be a key: value
                indent = len(next_line) - len(next_line.lstrip())
                if indent <= 2 and (next_stripped.startswith("- ") or ":" in next_stripped and indent == 0):
                    break
                km = re.match(r"^\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.*)", next_line)
                if km:
                    d[km.group(1)] = _parse_scalar(km.group(2).strip())
                    i += 1
                else:
                    break

            items.append(d)
        else:
            # Simple scalar list item
            items.append(_parse_scalar(item_value))
            i += 1

    return items, i


def _parse_scalar(value: str) -> str:
    """Parse a YAML scalar value (unquote strings, handle booleans)."""
    if not value:
        return ""

    # Remove trailing comments
    if " #" in value:
        value = value[:value.index(" #")].strip()

    # Unquote
    if (value.startswith('"') and value.endswith('"')) or \
       (value.startswith("'") and value.endswith("'")):
        return value[1:-1]

    return value


def merge_config(args, config: dict) -> None:
    """Merge config file values into argparse args (CLI takes precedence).

    Modifies args in-place. Only sets values that weren't explicitly
    provided on the command line.
    """
    if "min_severity" in config and args.min_severity == "low":
        args.min_severity = config["min_severity"]

    if "exclude" in config and not args.exclude:
        if isinstance(config["exclude"], list):
            args.exclude = ",".join(config["exclude"])

    if "file_types" in config and not args.types:
        if isinstance(config["file_types"], list):
            args.types = ",".join(config["file_types"])
