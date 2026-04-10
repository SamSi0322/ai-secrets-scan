"""Pre-commit hook generation and installation.

Provides one-command setup to prevent secrets from ever being committed.
Supports both:
  - Direct git hook installation (hooks/pre-commit)
  - pre-commit framework config (.pre-commit-config.yaml)
"""

import os
import stat

# The hook script that runs ai-secrets-scan on staged files
GIT_HOOK_SCRIPT = r'''#!/bin/sh
# AI Secrets Scanner pre-commit hook
# Prevents committing files that contain exposed secrets.
# Install: ai-secrets-scan hook --install
# Remove:  ai-secrets-scan hook --uninstall

# Get list of staged files
STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACMR)
if [ -z "$STAGED_FILES" ]; then
    exit 0
fi

# Create temp dir for staged content
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

# Copy staged files to temp dir
for FILE in $STAGED_FILES; do
    DEST="$TMPDIR/$FILE"
    mkdir -p "$(dirname "$DEST")"
    git show ":$FILE" > "$DEST" 2>/dev/null || continue
done

# Run the scanner on staged content
if command -v ai-secrets-scan >/dev/null 2>&1; then
    SCANNER="ai-secrets-scan"
elif command -v python >/dev/null 2>&1; then
    SCANNER="python -m ai_secrets_scan"
elif command -v python3 >/dev/null 2>&1; then
    SCANNER="python3 -m ai_secrets_scan"
elif command -v py >/dev/null 2>&1; then
    SCANNER="py -m ai_secrets_scan"
else
    echo "[ai-secrets-scan] WARNING: Scanner not found. Skipping secret check."
    exit 0
fi

$SCANNER "$TMPDIR" --min-severity medium --no-recursive 2>/dev/null
RESULT=$?

if [ $RESULT -eq 1 ]; then
    echo ""
    echo "╔══════════════════════════════════════════════════════╗"
    echo "║  COMMIT BLOCKED: Secrets detected in staged files   ║"
    echo "║                                                     ║"
    echo "║  Fix the issues above, then try committing again.   ║"
    echo "║  To bypass (NOT recommended):  git commit --no-verify║"
    echo "╚══════════════════════════════════════════════════════╝"
    exit 1
fi

exit 0
'''

PRE_COMMIT_CONFIG = """# AI Secrets Scanner - pre-commit hook
# Add this to your .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: ai-secrets-scan
        name: AI Secrets Scanner
        entry: ai-secrets-scan
        args: ["--min-severity", "medium"]
        language: python
        types: [text]
        stages: [pre-commit]
"""


def install_git_hook(repo_path: str = ".") -> tuple[bool, str]:
    """Install the pre-commit hook directly into .git/hooks/.

    Returns (success, message).
    """
    git_dir = os.path.join(os.path.abspath(repo_path), ".git")
    if not os.path.isdir(git_dir):
        return False, f"Not a git repository: {os.path.abspath(repo_path)}"

    hooks_dir = os.path.join(git_dir, "hooks")
    os.makedirs(hooks_dir, exist_ok=True)

    hook_path = os.path.join(hooks_dir, "pre-commit")

    # Check for existing hook
    if os.path.isfile(hook_path):
        with open(hook_path, "r", encoding="utf-8") as f:
            content = f.read()
        if "ai-secrets-scan" in content:
            return True, f"Hook already installed at {hook_path}"
        return False, (
            f"A pre-commit hook already exists at {hook_path}.\n"
            "To replace it, remove the existing hook first:\n"
            f"  rm {hook_path}\n"
            "Then re-run: ai-secrets-scan hook --install"
        )

    with open(hook_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(GIT_HOOK_SCRIPT)

    # Make executable (Unix)
    if os.name != "nt":
        st = os.stat(hook_path)
        os.chmod(hook_path, st.st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    return True, f"Pre-commit hook installed at {hook_path}"


def uninstall_git_hook(repo_path: str = ".") -> tuple[bool, str]:
    """Remove the ai-secrets-scan pre-commit hook.

    Returns (success, message).
    """
    git_dir = os.path.join(os.path.abspath(repo_path), ".git")
    hook_path = os.path.join(git_dir, "hooks", "pre-commit")

    if not os.path.isfile(hook_path):
        return True, "No pre-commit hook found."

    with open(hook_path, "r", encoding="utf-8") as f:
        content = f.read()

    if "ai-secrets-scan" not in content:
        return False, "Pre-commit hook exists but was not installed by ai-secrets-scan."

    os.remove(hook_path)
    return True, f"Pre-commit hook removed from {hook_path}"


def generate_pre_commit_config() -> str:
    """Return the .pre-commit-config.yaml snippet."""
    return PRE_COMMIT_CONFIG
