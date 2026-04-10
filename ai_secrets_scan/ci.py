"""CI/CD pipeline generation.

Generates workflow configurations for popular CI systems to run
ai-secrets-scan automatically on pull requests and pushes.

Supported:
  - GitHub Actions (with SARIF upload to GitHub Security tab)
  - GitLab CI
"""

GITHUB_ACTIONS_WORKFLOW = r'''# AI Secrets Scanner - GitHub Actions Workflow
# Place this file at .github/workflows/secrets-scan.yml
#
# Scans for exposed secrets in AI project configurations on every push
# and pull request. Results appear in the GitHub Security tab.

name: AI Secrets Scan

on:
  push:
    branches: [main, master, develop]
  pull_request:
    branches: [main, master, develop]

permissions:
  security-events: write  # Required for SARIF upload
  contents: read

jobs:
  secrets-scan:
    name: Scan for exposed secrets
    runs-on: ubuntu-latest

    steps:
      - name: Checkout code
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install AI Secrets Scanner
        run: pip install ai-secrets-scan

      - name: Run secrets scan
        run: |
          ai-secrets-scan . \
            --min-severity medium \
            --format sarif \
            --exclude node_modules,venv,.git \
            > results.sarif 2>&1 || true

      - name: Upload SARIF results
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
          category: ai-secrets-scan

      - name: Fail on critical secrets
        run: |
          ai-secrets-scan . \
            --min-severity critical \
            --format json \
            --exclude node_modules,venv,.git \
            > /dev/null 2>&1
'''

GITLAB_CI_CONFIG = r'''# AI Secrets Scanner - GitLab CI Configuration
# Add this to your .gitlab-ci.yml

secrets-scan:
  stage: test
  image: python:3.11-slim
  before_script:
    - pip install ai-secrets-scan
  script:
    - ai-secrets-scan . --min-severity medium --exclude node_modules,venv,.git
  allow_failure: false
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == "main"'
    - if: '$CI_COMMIT_BRANCH == "master"'
'''


def generate_github_actions(output_path: str | None = None) -> str:
    """Generate a GitHub Actions workflow file.

    If output_path is provided, writes to that file.
    Returns the workflow content.
    """
    if output_path:
        import os
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(GITHUB_ACTIONS_WORKFLOW)
    return GITHUB_ACTIONS_WORKFLOW


def generate_gitlab_ci(output_path: str | None = None) -> str:
    """Generate a GitLab CI configuration snippet.

    If output_path is provided, writes to that file.
    Returns the config content.
    """
    if output_path:
        import os
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(GITLAB_CI_CONFIG)
    return GITLAB_CI_CONFIG
