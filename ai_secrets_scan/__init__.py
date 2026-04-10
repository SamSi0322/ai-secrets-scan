"""AI Secrets Scanner — find exposed secrets in AI project configurations.

Detects 50+ secret types across AI/ML providers, vector databases,
cloud platforms, and observability tools. Features entropy-based
detection, baseline management, pre-commit hooks, and SARIF output.

Usage:
    from ai_secrets_scan import SecretScanner

    scanner = SecretScanner()
    findings = scanner.scan_path("./my-project")
    for f in findings:
        print(f"{f.severity}: {f.pattern_name} in {f.file}:{f.line}")
"""

__version__ = "0.2.0"
__author__ = "AI Secrets Scan Contributors"

from .scanner import SecretScanner, Finding
from .patterns import PATTERNS, SEVERITY_ORDER
from .reporter import Reporter
from .fixer import Fixer
from .baseline import save_baseline, load_baseline, filter_new_findings
from .entropy import shannon_entropy

__all__ = [
    "SecretScanner",
    "Finding",
    "PATTERNS",
    "SEVERITY_ORDER",
    "Reporter",
    "Fixer",
    "save_baseline",
    "load_baseline",
    "filter_new_findings",
    "shannon_entropy",
    "__version__",
]
