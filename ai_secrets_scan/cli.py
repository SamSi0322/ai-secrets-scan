"""Command-line interface for AI Secrets Scanner."""

import argparse
import os
import sys
import time

from . import __version__
from .scanner import SecretScanner
from .reporter import Reporter
from .patterns import SEVERITY_ORDER


def _add_scan_args(p: argparse.ArgumentParser) -> None:
    """Add common scan arguments to a parser."""
    p.add_argument(
        "path", nargs="?", default=".",
        help="File or directory to scan (default: current directory)",
    )
    p.add_argument(
        "--mcp", action="store_true",
        help="Scan known MCP config locations (Claude Desktop, Cursor, etc.)",
    )
    p.add_argument(
        "--min-severity", choices=["critical", "high", "medium", "low"],
        default="low", help="Minimum severity level to report (default: low)",
    )
    p.add_argument(
        "--format", choices=["text", "json", "sarif"], default="text",
        dest="output_format", help="Output format (default: text)",
    )
    p.add_argument(
        "--types", type=str, default=None,
        help="Comma-separated file types to scan: env,mcp,python,yaml,notebook,json,toml,config",
    )
    p.add_argument(
        "--fix", action="store_true",
        help="Show fix suggestions for each finding",
    )
    p.add_argument(
        "--exclude", type=str, default=None,
        help="Comma-separated paths/dirs to exclude (added to defaults)",
    )
    p.add_argument(
        "--no-recursive", action="store_true",
        help="Do not scan subdirectories",
    )
    p.add_argument(
        "--no-entropy", action="store_true",
        help="Disable entropy-based secret detection",
    )
    p.add_argument(
        "--baseline", type=str, default=None, metavar="FILE",
        help="Only report findings NOT in the baseline file",
    )
    p.add_argument(
        "--baseline-save", type=str, default=None, metavar="FILE",
        help="Save current findings as a baseline file",
    )
    p.add_argument(
        "--config", type=str, default=None, metavar="FILE",
        help="Path to config file (default: auto-detect .ai-secrets-scan.yml)",
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ai-secrets-scan",
        description=(
            "Scan AI project configurations for exposed secrets, "
            "API keys, and credentials."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  ai-secrets-scan scan ./my-project\n"
            "  ai-secrets-scan scan ./my-project --min-severity high --fix\n"
            "  ai-secrets-scan scan --mcp\n"
            "  ai-secrets-scan scan ./my-project --format sarif > results.sarif\n"
            "  ai-secrets-scan scan ./my-project --baseline .secrets-baseline.json\n"
            "  ai-secrets-scan hook --install\n"
            "  ai-secrets-scan ci --github\n"
            "  ai-secrets-scan init\n"
        ),
    )

    p.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}",
    )

    sub = p.add_subparsers(dest="command")

    # -- scan subcommand (also the default) --
    scan_p = sub.add_parser("scan", help="Scan for secrets (default command)")
    _add_scan_args(scan_p)

    # -- hook subcommand --
    hook_p = sub.add_parser("hook", help="Manage pre-commit hooks")
    hook_group = hook_p.add_mutually_exclusive_group(required=True)
    hook_group.add_argument("--install", action="store_true", help="Install git pre-commit hook")
    hook_group.add_argument("--uninstall", action="store_true", help="Remove git pre-commit hook")
    hook_group.add_argument("--generate", action="store_true", help="Print pre-commit framework config")

    # -- ci subcommand --
    ci_p = sub.add_parser("ci", help="Generate CI/CD pipeline configs")
    ci_group = ci_p.add_mutually_exclusive_group(required=True)
    ci_group.add_argument("--github", action="store_true", help="Generate GitHub Actions workflow")
    ci_group.add_argument("--gitlab", action="store_true", help="Generate GitLab CI config")
    ci_p.add_argument("--output", "-o", type=str, default=None, help="Write to file instead of stdout")

    # -- init subcommand --
    sub.add_parser("init", help="Create sample .ai-secrets-scan.yml config")

    return p


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns 0 if clean, 1 if secrets found, 2 on error."""
    parser = build_parser()

    # If no subcommand given, default to "scan"
    args_list = argv if argv is not None else sys.argv[1:]
    if args_list and args_list[0] not in ("scan", "hook", "ci", "init", "-h", "--help", "--version"):
        args_list = ["scan"] + list(args_list)
    elif not args_list:
        args_list = ["scan"]

    args = parser.parse_args(args_list)

    if args.command == "hook":
        return _cmd_hook(args)
    if args.command == "ci":
        return _cmd_ci(args)
    if args.command == "init":
        return _cmd_init(args)

    # Default: scan
    return _cmd_scan(args)


def _cmd_scan(args) -> int:
    """Run the secret scanner."""
    from .config import find_config, load_config, merge_config

    config_path = args.config or find_config(args.path)
    if config_path:
        config = load_config(config_path)
        merge_config(args, config)

    file_types = None
    if args.types:
        file_types = [t.strip() for t in args.types.split(",") if t.strip()]

    extra_excludes: set[str] = set()
    if args.exclude:
        extra_excludes = {e.strip() for e in args.exclude.split(",") if e.strip()}

    scanner = SecretScanner(
        min_severity=args.min_severity,
        file_types=file_types,
        show_fix=args.fix or args.output_format != "text",
        enable_entropy=not args.no_entropy,
    )

    reporter = Reporter(
        show_fix=args.fix,
        fmt=args.output_format,
    )

    t0 = time.time()
    findings: list = []

    try:
        if args.mcp:
            findings = scanner.scan_mcp_configs()
            scan_path = "MCP configs"
            if args.path != ".":
                findings.extend(scanner.scan_path(
                    args.path, recursive=not args.no_recursive,
                    exclude=extra_excludes,
                ))
                scan_path = args.path
        else:
            target = os.path.abspath(args.path)
            if not os.path.exists(target):
                sys.stderr.write(f"Error: path not found: {target}\n")
                return 2
            findings = scanner.scan_path(
                target, recursive=not args.no_recursive,
                exclude=extra_excludes,
            )
            scan_path = args.path
    except KeyboardInterrupt:
        sys.stderr.write("\nScan interrupted.\n")
        return 2
    except Exception as exc:
        sys.stderr.write(f"Error during scan: {exc}\n")
        return 2

    elapsed = time.time() - t0

    if args.baseline_save:
        from .baseline import save_baseline
        count = save_baseline(findings, args.baseline_save,
                              root=os.path.abspath(args.path))
        sys.stderr.write(f"Baseline saved: {count} entries -> {args.baseline_save}\n")

    if args.baseline:
        from .baseline import filter_new_findings
        original_count = len(findings)
        findings = filter_new_findings(findings, args.baseline)
        filtered = original_count - len(findings)
        if filtered > 0:
            sys.stderr.write(
                f"Baseline: {filtered} known finding(s) filtered out.\n"
            )

    reporter.report(
        findings,
        files_scanned=scanner.files_scanned,
        elapsed=elapsed,
        scan_path=scan_path,
    )

    return 1 if findings else 0


def _cmd_hook(args) -> int:
    from .hooks import install_git_hook, uninstall_git_hook, generate_pre_commit_config

    if args.install:
        ok, msg = install_git_hook()
        print(msg)
        return 0 if ok else 1
    elif args.uninstall:
        ok, msg = uninstall_git_hook()
        print(msg)
        return 0 if ok else 1
    elif args.generate:
        print(generate_pre_commit_config())
        return 0
    return 2


def _cmd_ci(args) -> int:
    from .ci import generate_github_actions, generate_gitlab_ci

    if args.github:
        content = generate_github_actions(getattr(args, "output", None))
        if not getattr(args, "output", None):
            print(content)
        else:
            print(f"GitHub Actions workflow written to {args.output}")
    elif args.gitlab:
        content = generate_gitlab_ci(getattr(args, "output", None))
        if not getattr(args, "output", None):
            print(content)
        else:
            print(f"GitLab CI config written to {args.output}")
    return 0


def _cmd_init(args) -> int:
    config_content = """\
# AI Secrets Scanner configuration
# Place this file at the root of your project.
---

# Minimum severity to report: critical, high, medium, low
min_severity: low

# Directories to exclude (added to defaults: node_modules, .git, __pycache__, venv)
exclude:
  - vendor
  - third_party

# File types to scan (omit to scan all supported types)
# file_types:
#   - env
#   - python
#   - mcp
#   - yaml
#   - notebook
#   - json

# Custom patterns (in addition to built-in patterns)
# custom_patterns:
#   - name: "Internal Service Token"
#     regex: "svc_[a-zA-Z0-9]{32}"
#     severity: critical
#     provider: internal
"""
    target = ".ai-secrets-scan.yml"
    if os.path.exists(target):
        print(f"Config file already exists: {target}")
        return 1

    with open(target, "w", encoding="utf-8") as f:
        f.write(config_content)
    print(f"Created {target}")
    print("Edit this file to customize scanning behavior.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
