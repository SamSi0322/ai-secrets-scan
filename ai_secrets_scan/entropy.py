"""Entropy-based secret detection.

Uses Shannon entropy to find high-randomness strings that are likely
secrets, even when they don't match any known pattern. This catches
novel API key formats, randomly generated tokens, and other credentials
that pattern-based detection misses.
"""

import math
import re
from dataclasses import dataclass


# Thresholds calibrated against real-world secrets vs normal strings.
# Shannon entropy of uniformly random base64 is ~5.95 bits/char.
# English text averages ~4.0-4.5. API keys typically score 4.5-5.5+.
HEX_ENTROPY_THRESHOLD = 3.0       # hex strings (0-9a-f) have max ~4.0
BASE64_ENTROPY_THRESHOLD = 4.5    # base64 strings have max ~5.95
GENERAL_ENTROPY_THRESHOLD = 4.2   # general mixed strings
MIN_SECRET_LENGTH = 16            # ignore strings shorter than this

# Patterns that extract candidate strings from key=value assignments
_ASSIGNMENT_RE = re.compile(
    r"""(?i)"""
    r"""(?:api[_-]?key|secret[_-]?key|access[_-]?key|auth[_-]?token|"""
    r"""api[_-]?token|access[_-]?token|private[_-]?key|client[_-]?secret|"""
    r"""password|passwd|pwd|credential|bearer|authorization|"""
    r"""(?:[a-z_]*(?:key|token|secret|password|credential)))"""
    r"""\s*[=:]\s*"""
    r"""['\"]?([a-zA-Z0-9_\-+/=.]{"""
    + str(MIN_SECRET_LENGTH)
    + r""",})['\"]?"""
)

# Known safe high-entropy strings to ignore
_SAFE_PATTERNS = re.compile(
    r"(?i)"
    r"(?:your[_-]?api[_-]?key|changeme|password|xxx+|TODO|REPLACE|CHANGE_ME|"
    r"placeholder|example|sample|test|dummy|fake|mock|"
    r"sk-[x]{10,}|sk-your|sk-xxxx)"
)

# Variable reference patterns that are not secrets
_VAR_REF_RE = re.compile(
    r"(?:\$\{|\$\(|%\(|os\.environ|os\.getenv|process\.env|"
    r"System\.getenv|Environment\.)"
)


@dataclass
class EntropyFinding:
    """A high-entropy string that may be a secret."""
    line_num: int
    line_text: str
    candidate: str
    entropy: float
    variable_name: str


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    length = len(data)
    freq = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def _is_hex(s: str) -> bool:
    """Check if string is hexadecimal."""
    return bool(re.fullmatch(r"[0-9a-fA-F]+", s))


def _is_base64(s: str) -> bool:
    """Check if string looks like base64."""
    return bool(re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s))


def _get_threshold(candidate: str) -> float:
    """Pick the right entropy threshold based on the character set."""
    if _is_hex(candidate):
        return HEX_ENTROPY_THRESHOLD
    if _is_base64(candidate):
        return BASE64_ENTROPY_THRESHOLD
    return GENERAL_ENTROPY_THRESHOLD


def scan_line_entropy(line_num: int, line_text: str) -> list[EntropyFinding]:
    """Scan a single line for high-entropy strings in key assignments.

    Only checks strings assigned to key/token/secret-like variable names
    to avoid flagging encoded data, hashes, etc. that are not secrets.
    """
    findings = []

    # Skip extremely long lines to avoid regex performance issues
    if len(line_text) > 10_000:
        return findings

    # Skip lines that are references to env vars, not actual values
    if _VAR_REF_RE.search(line_text):
        return findings

    for match in _ASSIGNMENT_RE.finditer(line_text):
        candidate = match.group(1)

        if len(candidate) < MIN_SECRET_LENGTH:
            continue

        # Skip known safe/placeholder values
        if _SAFE_PATTERNS.search(candidate):
            continue

        entropy = shannon_entropy(candidate)
        threshold = _get_threshold(candidate)

        if entropy >= threshold:
            # Extract variable name from the match context
            var_start = max(0, match.start() - 50)
            prefix = line_text[var_start:match.start()]
            var_match = re.search(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*[=:]?\s*$", prefix)
            var_name = var_match.group(1) if var_match else "unknown"

            findings.append(EntropyFinding(
                line_num=line_num,
                line_text=line_text,
                candidate=candidate,
                entropy=entropy,
                variable_name=var_name,
            ))

    return findings
