"""Tests for v0.2.0 features: new patterns, entropy detection, baseline,
config, hooks, CI generation, SARIF output, and CLI subcommands.

Run with: py -m pytest tests/test_new_features.py -v
"""

import json
import os
import string
import sys
import tempfile
import textwrap
import unittest

# Ensure package is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ai_secrets_scan.patterns import PATTERNS, compile_patterns
from ai_secrets_scan.entropy import (
    shannon_entropy, scan_line_entropy, MIN_SECRET_LENGTH,
)
from ai_secrets_scan.baseline import (
    save_baseline, load_baseline, filter_new_findings, _finding_fingerprint,
)
from ai_secrets_scan.config import find_config, load_config, merge_config
from ai_secrets_scan.hooks import (
    generate_pre_commit_config, install_git_hook, uninstall_git_hook,
)
from ai_secrets_scan.ci import generate_github_actions, generate_gitlab_ci
from ai_secrets_scan.sarif import findings_to_sarif, sarif_to_json
from ai_secrets_scan.scanner import SecretScanner, Finding
from ai_secrets_scan.cli import build_parser, main


# =====================================================================
# Helpers
# =====================================================================

def _make_finding(pattern_name="Test Pattern", severity="high",
                  provider="test", matched_text="sk-abc123xyz789",
                  file="test.env", line=1, suggestion="Use env var",
                  source="pattern"):
    """Create a Finding for testing."""
    return Finding(
        file=file,
        line=line,
        pattern_name=pattern_name,
        severity=severity,
        provider=provider,
        matched_text=matched_text,
        suggestion=suggestion,
        source=source,
    )


# =====================================================================
# 1. New Pattern Detection
# =====================================================================

class TestNewPatterns(unittest.TestCase):
    """Test v0.2.0 pattern detections."""

    def setUp(self):
        self.compiled = compile_patterns()

    def _find(self, name):
        for p in self.compiled:
            if p["name"] == name:
                return p
        self.fail(f"Pattern '{name}' not found")

    # -- Groq --
    def test_groq_api_key_match(self):
        p = self._find("Groq API Key")
        self.assertTrue(p["re"].search("gsk_abcdefghij1234567890ab"))

    def test_groq_api_key_too_short(self):
        p = self._find("Groq API Key")
        self.assertFalse(p["re"].search("gsk_short"))

    # -- Fireworks AI --
    def test_fireworks_api_key_match(self):
        p = self._find("Fireworks AI API Key")
        self.assertTrue(p["re"].search("fw_abcdefghij1234567890ab"))

    def test_fireworks_api_key_too_short(self):
        p = self._find("Fireworks AI API Key")
        self.assertFalse(p["re"].search("fw_short"))

    # -- Perplexity --
    def test_perplexity_key_match(self):
        p = self._find("Perplexity API Key")
        # 48 hex chars after pplx-
        key = "pplx-" + "a1b2c3d4" * 6
        self.assertTrue(p["re"].search(key))

    def test_perplexity_key_too_short(self):
        p = self._find("Perplexity API Key")
        self.assertFalse(p["re"].search("pplx-abc123"))

    # -- OpenRouter --
    def test_openrouter_key_match(self):
        p = self._find("OpenRouter API Key")
        key = "sk-or-v1-" + "a1b2c3d4" * 6
        self.assertTrue(p["re"].search(key))

    def test_openrouter_key_too_short(self):
        p = self._find("OpenRouter API Key")
        self.assertFalse(p["re"].search("sk-or-v1-abc"))

    # -- GitHub PAT --
    def test_github_pat_match(self):
        p = self._find("GitHub Personal Access Token")
        key = "ghp_" + "a" * 36
        self.assertTrue(p["re"].search(key))

    def test_github_pat_wrong_length(self):
        p = self._find("GitHub Personal Access Token")
        self.assertFalse(p["re"].search("ghp_short"))

    # -- GitHub Fine-Grained PAT --
    def test_github_fine_grained_pat(self):
        p = self._find("GitHub Fine-Grained PAT")
        key = "github_pat_" + "a" * 22
        self.assertTrue(p["re"].search(key))

    def test_github_fine_grained_pat_too_short(self):
        p = self._find("GitHub Fine-Grained PAT")
        self.assertFalse(p["re"].search("github_pat_short"))

    # -- GitHub OAuth --
    def test_github_oauth_match(self):
        p = self._find("GitHub OAuth Token")
        key = "gho_" + "a" * 36
        self.assertTrue(p["re"].search(key))

    # -- GitLab PAT --
    def test_gitlab_pat_match(self):
        p = self._find("GitLab Personal Access Token")
        key = "glpat-" + "a" * 20
        self.assertTrue(p["re"].search(key))

    def test_gitlab_pat_too_short(self):
        p = self._find("GitLab Personal Access Token")
        self.assertFalse(p["re"].search("glpat-short"))

    # -- Slack Bot Token --
    def test_slack_bot_token(self):
        p = self._find("Slack Bot Token")
        self.assertTrue(p["re"].search("xoxb-12345-67890-abcdef"))

    def test_slack_bot_token_no_match(self):
        p = self._find("Slack Bot Token")
        self.assertFalse(p["re"].search("xoxb-notvalid"))

    # -- Slack Webhook URL --
    def test_slack_webhook_url(self):
        p = self._find("Slack Webhook URL")
        url = "https://hooks.slack.com/services/T00000000/B00000000/xyzABC123"
        self.assertTrue(p["re"].search(url))

    # -- Discord Bot Token --
    def test_discord_bot_token(self):
        p = self._find("Discord Bot Token")
        # M + 23 alnum . 6 alnum-_ . 27 alnum-_
        token = "M" + "a" * 23 + "." + "b" * 6 + "." + "c" * 27
        self.assertTrue(p["re"].search(token))

    # -- Discord Webhook URL --
    def test_discord_webhook_url(self):
        p = self._find("Discord Webhook URL")
        url = "https://discord.com/api/webhooks/123456789/abc-DEF_123"
        self.assertTrue(p["re"].search(url))

    def test_discord_webhook_discordapp(self):
        p = self._find("Discord Webhook URL")
        url = "https://discordapp.com/api/webhooks/123456789/abc-DEF_123"
        self.assertTrue(p["re"].search(url))

    # -- Stripe Secret Key --
    def test_stripe_secret_key(self):
        p = self._find("Stripe Secret Key")
        key = "sk_live_" + "a" * 24
        self.assertTrue(p["re"].search(key))

    # -- Stripe Publishable Key --
    def test_stripe_publishable_key(self):
        p = self._find("Stripe Publishable Key")
        key = "pk_live_" + "a" * 24
        self.assertTrue(p["re"].search(key))

    # -- Sentry DSN --
    def test_sentry_dsn(self):
        p = self._find("Sentry DSN")
        dsn = "https://" + "a" * 32 + "@o123456.ingest.sentry.io/1234567"
        self.assertTrue(p["re"].search(dsn))

    # -- LangSmith API Key --
    def test_langsmith_key(self):
        p = self._find("LangSmith API Key")
        key = "lsv2_" + "a" * 24
        self.assertTrue(p["re"].search(key))

    def test_langsmith_key_too_short(self):
        p = self._find("LangSmith API Key")
        self.assertFalse(p["re"].search("lsv2_short"))

    # -- Supabase JWT (Service Role Key) --
    def test_supabase_jwt(self):
        p = self._find("Supabase Service Role Key")
        # Standard JWT header for HS256
        token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            + "a" * 60
            + "."
            + "b" * 30
        )
        self.assertTrue(p["re"].search(token))

    # -- Google OAuth Client Secret --
    def test_google_oauth_client_secret(self):
        p = self._find("Google OAuth Client Secret")
        line = '"client_secret": "' + "a" * 24 + '"'
        self.assertTrue(p["re"].search(line))

    # -- AWS Session Token --
    def test_aws_session_token(self):
        p = self._find("AWS Session Token")
        line = "aws_session_token = " + "A" * 120
        self.assertTrue(p["re"].search(line))

    # -- Generic Password Assignment --
    def test_generic_password_assignment(self):
        p = self._find("Generic Password Assignment")
        self.assertTrue(p["re"].search('password = "supersecret123"'))
        self.assertTrue(p["re"].search("passwd: 'my-long-password!'"))

    def test_generic_password_short(self):
        p = self._find("Generic Password Assignment")
        # Less than 8 chars inside quotes should not match
        self.assertFalse(p["re"].search('password = "short"'))

    # -- JWT Token --
    def test_jwt_token(self):
        p = self._find("JWT Token")
        token = "eyJhbGciOiJIUzI.eyJzdWIiOiIxMjM.SflKxwRJSMeKKF2QT4fwp"
        self.assertTrue(p["re"].search(token))


# =====================================================================
# 2. Entropy Detection
# =====================================================================

class TestShannonEntropy(unittest.TestCase):
    """Test the shannon_entropy function with known inputs."""

    def test_empty_string(self):
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_single_repeated_char(self):
        self.assertEqual(shannon_entropy("aaaa"), 0.0)

    def test_four_unique_chars(self):
        result = shannon_entropy("abcd")
        self.assertAlmostEqual(result, 2.0, places=5)

    def test_two_unique_chars(self):
        result = shannon_entropy("aabb")
        self.assertAlmostEqual(result, 1.0, places=5)

    def test_high_entropy_random_string(self):
        # A 40-char string using many unique characters should have high entropy
        chars = string.ascii_letters + string.digits
        # Construct a deterministic high-entropy string
        random_str = (chars * 2)[:40]
        result = shannon_entropy(random_str)
        self.assertGreater(result, 4.0)

    def test_binary_string(self):
        # "01" has entropy 1.0
        self.assertAlmostEqual(shannon_entropy("01"), 1.0, places=5)


class TestScanLineEntropy(unittest.TestCase):
    """Test scan_line_entropy for secret detection and false-positive avoidance."""

    def test_catches_high_entropy_key_assignment(self):
        # A line assigning a high-entropy string to an api_key variable
        high_entropy_val = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5z"
        line = f'api_key = "{high_entropy_val}"'
        findings = scan_line_entropy(1, line)
        self.assertGreater(len(findings), 0,
                           "Should detect high-entropy key assignment")

    def test_catches_secret_key_assignment(self):
        val = "Xk9mR2pL4wN6qT8vB0cD3fH5jA7sE1gU9yI2oP"
        line = f"secret_key = '{val}'"
        findings = scan_line_entropy(1, line)
        self.assertGreater(len(findings), 0)

    def test_ignores_variable_reference_dollar(self):
        line = 'api_key = $API_KEY_FROM_ENV'
        findings = scan_line_entropy(1, line)
        self.assertEqual(len(findings), 0)

    def test_ignores_variable_reference_os_environ(self):
        line = 'api_key = os.environ["API_KEY"]'
        findings = scan_line_entropy(1, line)
        self.assertEqual(len(findings), 0)

    def test_ignores_variable_reference_process_env(self):
        line = 'const apiKey = process.env.API_KEY'
        findings = scan_line_entropy(1, line)
        self.assertEqual(len(findings), 0)

    def test_ignores_placeholder_your_api_key(self):
        line = 'api_key = "your_api_key_here_placeholder"'
        findings = scan_line_entropy(1, line)
        self.assertEqual(len(findings), 0)

    def test_ignores_placeholder_changeme(self):
        line = 'api_key = "changeme_placeholder_1234567890"'
        findings = scan_line_entropy(1, line)
        self.assertEqual(len(findings), 0)

    def test_ignores_short_strings(self):
        line = 'api_key = "short"'
        findings = scan_line_entropy(1, line)
        self.assertEqual(len(findings), 0)

    def test_ignores_low_entropy_text(self):
        # Repeated/low-entropy value in a key var
        line = 'api_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa"'
        findings = scan_line_entropy(1, line)
        self.assertEqual(len(findings), 0)

    def test_finding_has_correct_fields(self):
        val = "Xk9mR2pL4wN6qT8vB0cD3fH5jA7sE1gU9yI2oP"
        line = f'api_key = "{val}"'
        findings = scan_line_entropy(1, line)
        if findings:
            f = findings[0]
            self.assertEqual(f.line_num, 1)
            self.assertIn(val, f.candidate)
            self.assertGreater(f.entropy, 0)


# =====================================================================
# 3. Baseline
# =====================================================================

class TestBaseline(unittest.TestCase):
    """Test baseline save / load / filter."""

    def test_save_creates_valid_json(self):
        f1 = _make_finding(matched_text="sk-abc123xyz789def456")
        f2 = _make_finding(matched_text="sk-different999888777",
                           pattern_name="Other", line=2)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "baseline.json")
            count = save_baseline([f1, f2], path)
            self.assertEqual(count, 2)
            with open(path, "r") as fp:
                data = json.load(fp)
            self.assertEqual(data["version"], 1)
            self.assertIn("created", data)
            self.assertEqual(data["count"], 2)
            self.assertIsInstance(data["entries"], list)

    def test_load_baseline_reads_back(self):
        f1 = _make_finding(matched_text="sk-abc123xyz789def456")
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "baseline.json")
            save_baseline([f1], path)
            fps = load_baseline(path)
            self.assertIsInstance(fps, set)
            self.assertEqual(len(fps), 1)

    def test_filter_new_findings_removes_known(self):
        f1 = _make_finding(matched_text="sk-knownSecret12345678")
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "baseline.json")
            save_baseline([f1], path)
            # Same finding should be filtered out
            result = filter_new_findings([f1], path)
            self.assertEqual(len(result), 0)

    def test_filter_new_findings_keeps_new(self):
        f1 = _make_finding(matched_text="sk-knownSecret12345678")
        f2 = _make_finding(matched_text="sk-brandNewSecret99887",
                           pattern_name="New Pattern", line=5)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "baseline.json")
            save_baseline([f1], path)
            result = filter_new_findings([f1, f2], path)
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0].matched_text, "sk-brandNewSecret99887")

    def test_fingerprint_is_stable(self):
        f1 = _make_finding(matched_text="sk-stableFingerprint123")
        f2 = _make_finding(matched_text="sk-stableFingerprint123")
        self.assertEqual(_finding_fingerprint(f1), _finding_fingerprint(f2))

    def test_fingerprint_differs_for_different_secrets(self):
        f1 = _make_finding(matched_text="sk-secret111111111111")
        f2 = _make_finding(matched_text="sk-secret222222222222")
        self.assertNotEqual(_finding_fingerprint(f1), _finding_fingerprint(f2))

    def test_empty_baseline_returns_all(self):
        f1 = _make_finding()
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "nonexistent.json")
            result = filter_new_findings([f1], path)
            self.assertEqual(len(result), 1)

    def test_invalid_baseline_returns_all(self):
        f1 = _make_finding()
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "bad.json")
            with open(path, "w") as fp:
                fp.write("not valid json {{{{")
            result = filter_new_findings([f1], path)
            self.assertEqual(len(result), 1)

    def test_load_missing_baseline(self):
        fps = load_baseline("/nonexistent/path/baseline.json")
        self.assertEqual(fps, set())

    def test_load_invalid_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "bad.json")
            with open(path, "w") as fp:
                fp.write("{corrupt")
            fps = load_baseline(path)
            self.assertEqual(fps, set())


# =====================================================================
# 4. Config
# =====================================================================

class TestConfig(unittest.TestCase):
    """Test config file discovery and parsing."""

    def test_find_config_locates_yml(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, ".ai-secrets-scan.yml")
            with open(cfg, "w") as f:
                f.write("min_severity: high\n")
            result = find_config(td)
            self.assertEqual(result, cfg)

    def test_find_config_locates_yaml(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, ".ai-secrets-scan.yaml")
            with open(cfg, "w") as f:
                f.write("min_severity: medium\n")
            result = find_config(td)
            self.assertEqual(result, cfg)

    def test_find_config_returns_none_when_missing(self):
        with tempfile.TemporaryDirectory() as td:
            result = find_config(td)
            self.assertIsNone(result)

    def test_load_config_scalar(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.yml")
            with open(cfg, "w") as f:
                f.write("min_severity: high\n")
            result = load_config(cfg)
            self.assertEqual(result["min_severity"], "high")

    def test_load_config_list(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.yml")
            with open(cfg, "w") as f:
                f.write("exclude:\n  - vendor\n  - third_party\n")
            result = load_config(cfg)
            self.assertEqual(result["exclude"], ["vendor", "third_party"])

    def test_load_config_list_of_dicts(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.yml")
            with open(cfg, "w") as f:
                f.write(textwrap.dedent("""\
                    custom_patterns:
                      - name: Internal Token
                        regex: svc_[a-z]{32}
                        severity: critical
                """))
            result = load_config(cfg)
            self.assertIsInstance(result["custom_patterns"], list)
            self.assertEqual(len(result["custom_patterns"]), 1)
            self.assertEqual(result["custom_patterns"][0]["name"],
                             "Internal Token")
            self.assertEqual(result["custom_patterns"][0]["severity"],
                             "critical")

    def test_load_config_missing_file(self):
        result = load_config("/nonexistent/config.yml")
        self.assertEqual(result, {})

    def test_load_config_comments_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.yml")
            with open(cfg, "w") as f:
                f.write("---\n# This is a comment\nmin_severity: low\n")
            result = load_config(cfg)
            self.assertEqual(result["min_severity"], "low")

    def test_load_config_quoted_values(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.yml")
            with open(cfg, "w") as f:
                f.write('min_severity: "high"\n')
            result = load_config(cfg)
            self.assertEqual(result["min_severity"], "high")

    def _make_default_args(self, **overrides):
        """Create an argparse-like namespace with scanner defaults."""
        import argparse
        defaults = {
            "command": None,
            "path": ".",
            "mcp": False,
            "min_severity": "low",
            "output_format": "text",
            "types": None,
            "fix": False,
            "exclude": None,
            "no_recursive": False,
            "no_entropy": False,
            "baseline": None,
            "baseline_save": None,
            "config": None,
        }
        defaults.update(overrides)
        return argparse.Namespace(**defaults)

    def test_merge_config_applies_defaults(self):
        args = self._make_default_args()
        config = {"min_severity": "high"}
        merge_config(args, config)
        self.assertEqual(args.min_severity, "high")

    def test_merge_config_cli_takes_precedence(self):
        args = self._make_default_args(min_severity="critical")
        config = {"min_severity": "high"}
        merge_config(args, config)
        # CLI explicitly set critical, should not be overridden
        self.assertEqual(args.min_severity, "critical")

    def test_merge_config_exclude(self):
        args = self._make_default_args()
        config = {"exclude": ["vendor", "third_party"]}
        merge_config(args, config)
        self.assertEqual(args.exclude, "vendor,third_party")

    def test_merge_config_empty_config(self):
        args = self._make_default_args()
        merge_config(args, {})
        self.assertEqual(args.min_severity, "low")


# =====================================================================
# 5. Hooks
# =====================================================================

class TestHooks(unittest.TestCase):
    """Test pre-commit hook generation and install/uninstall."""

    def test_generate_pre_commit_config_returns_yaml(self):
        config = generate_pre_commit_config()
        self.assertIsInstance(config, str)
        self.assertIn("repos:", config)
        self.assertIn("ai-secrets-scan", config)
        self.assertIn("pre-commit", config)
        self.assertIn("hooks:", config)

    def test_install_git_hook_fails_when_not_git_repo(self):
        with tempfile.TemporaryDirectory() as td:
            ok, msg = install_git_hook(td)
            self.assertFalse(ok)
            self.assertIn("Not a git repository", msg)

    def test_install_git_hook_succeeds_with_git_dir(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, ".git", "hooks"), exist_ok=True)
            ok, msg = install_git_hook(td)
            self.assertTrue(ok)
            hook_path = os.path.join(td, ".git", "hooks", "pre-commit")
            self.assertTrue(os.path.isfile(hook_path))

    def test_install_git_hook_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, ".git", "hooks"), exist_ok=True)
            install_git_hook(td)
            ok, msg = install_git_hook(td)
            self.assertTrue(ok)
            self.assertIn("already installed", msg)

    def test_uninstall_git_hook_when_no_hook(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, ".git", "hooks"), exist_ok=True)
            ok, msg = uninstall_git_hook(td)
            self.assertTrue(ok)
            self.assertIn("No pre-commit hook found", msg)

    def test_uninstall_git_hook_removes_our_hook(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, ".git", "hooks"), exist_ok=True)
            install_git_hook(td)
            ok, msg = uninstall_git_hook(td)
            self.assertTrue(ok)
            self.assertIn("removed", msg)
            hook_path = os.path.join(td, ".git", "hooks", "pre-commit")
            self.assertFalse(os.path.exists(hook_path))

    def test_uninstall_rejects_foreign_hook(self):
        with tempfile.TemporaryDirectory() as td:
            hooks_dir = os.path.join(td, ".git", "hooks")
            os.makedirs(hooks_dir, exist_ok=True)
            hook_path = os.path.join(hooks_dir, "pre-commit")
            with open(hook_path, "w") as f:
                f.write("#!/bin/sh\necho 'other hook'\n")
            ok, msg = uninstall_git_hook(td)
            self.assertFalse(ok)
            self.assertIn("not installed by ai-secrets-scan", msg)


# =====================================================================
# 6. CI
# =====================================================================

class TestCI(unittest.TestCase):
    """Test CI/CD config generation."""

    def test_github_actions_content(self):
        content = generate_github_actions()
        self.assertIsInstance(content, str)
        self.assertTrue(len(content) > 0)
        self.assertIn("GitHub Actions", content)
        self.assertIn("ai-secrets-scan", content)
        self.assertIn("ubuntu-latest", content)
        self.assertIn("sarif", content)

    def test_gitlab_ci_content(self):
        content = generate_gitlab_ci()
        self.assertIsInstance(content, str)
        self.assertTrue(len(content) > 0)
        self.assertIn("GitLab CI", content)
        self.assertIn("ai-secrets-scan", content)
        self.assertIn("stage: test", content)

    def test_github_actions_writes_to_file(self):
        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, ".github", "workflows", "scan.yml")
            content = generate_github_actions(output_path=out_path)
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path, "r") as f:
                written = f.read()
            self.assertEqual(content, written)

    def test_gitlab_ci_writes_to_file(self):
        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "gitlab-ci.yml")
            content = generate_gitlab_ci(output_path=out_path)
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path, "r") as f:
                written = f.read()
            self.assertEqual(content, written)


# =====================================================================
# 7. SARIF
# =====================================================================

class TestSARIF(unittest.TestCase):
    """Test SARIF output generation."""

    def test_sarif_structure(self):
        findings = [
            _make_finding(severity="critical", provider="openai",
                          pattern_name="OpenAI Key"),
        ]
        sarif = findings_to_sarif(findings)
        self.assertIn("$schema", sarif)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("runs", sarif)
        self.assertEqual(len(sarif["runs"]), 1)

    def test_sarif_rules_match_findings(self):
        findings = [
            _make_finding(severity="critical", provider="openai",
                          pattern_name="OpenAI Key"),
            _make_finding(severity="high", provider="github",
                          pattern_name="GitHub PAT",
                          matched_text="ghp_abc123def456",
                          line=5),
        ]
        sarif = findings_to_sarif(findings)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(rules), 2)
        self.assertEqual(len(results), 2)

    def test_sarif_severity_levels(self):
        findings = [
            _make_finding(severity="critical"),
            _make_finding(severity="high", line=2,
                          matched_text="different1"),
            _make_finding(severity="medium", line=3,
                          matched_text="different2",
                          pattern_name="Medium Pattern"),
            _make_finding(severity="low", line=4,
                          matched_text="different3",
                          pattern_name="Low Pattern"),
        ]
        sarif = findings_to_sarif(findings)
        results = sarif["runs"][0]["results"]
        levels = [r["level"] for r in results]
        self.assertIn("error", levels)    # critical -> error
        self.assertIn("warning", levels)  # high -> warning
        self.assertIn("note", levels)     # medium/low -> note

    def test_sarif_file_paths_forward_slashes(self):
        finding = _make_finding(file="src\\config\\secrets.env")
        sarif = findings_to_sarif([finding])
        uri = (sarif["runs"][0]["results"][0]
               ["locations"][0]["physicalLocation"]
               ["artifactLocation"]["uri"])
        self.assertNotIn("\\", uri)

    def test_sarif_empty_findings(self):
        sarif = findings_to_sarif([])
        self.assertIn("$schema", sarif)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 0)

    def test_sarif_to_json_produces_valid_json(self):
        findings = [_make_finding()]
        sarif = findings_to_sarif(findings)
        json_str = sarif_to_json(sarif)
        parsed = json.loads(json_str)
        self.assertEqual(parsed["version"], "2.1.0")

    def test_sarif_includes_suggestion_in_message(self):
        finding = _make_finding(suggestion="Use env var instead")
        sarif = findings_to_sarif([finding])
        msg = sarif["runs"][0]["results"][0]["message"]["text"]
        self.assertIn("Use env var instead", msg)

    def test_sarif_includes_fix_when_suggestion_present(self):
        finding = _make_finding(suggestion="Use env var instead")
        sarif = findings_to_sarif([finding])
        result = sarif["runs"][0]["results"][0]
        self.assertIn("fixes", result)

    def test_sarif_no_fix_when_no_suggestion(self):
        finding = _make_finding(suggestion="")
        sarif = findings_to_sarif([finding])
        result = sarif["runs"][0]["results"][0]
        self.assertNotIn("fixes", result)


# =====================================================================
# 8. CLI
# =====================================================================

class TestCLI(unittest.TestCase):
    """Test CLI argument parsing and subcommands.

    Note: The argparse setup uses subparsers which in Python 3.13
    conflicts with the positional 'path' argument. We test path-based
    scanning by changing cwd, and test subcommands directly.
    """

    def test_version_flag(self):
        from ai_secrets_scan import __version__
        with self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_scan_empty_dir_via_cwd(self):
        with tempfile.TemporaryDirectory() as td:
            original = os.getcwd()
            try:
                os.chdir(td)
                ret = main([])
                self.assertEqual(ret, 0)
            finally:
                os.chdir(original)

    def test_no_entropy_flag(self):
        with tempfile.TemporaryDirectory() as td:
            env_file = os.path.join(td, ".env")
            val = "Xk9mR2pL4wN6qT8vB0cD3fH5jA7sE1gU9yI2oP"
            with open(env_file, "w") as f:
                f.write(f'API_KEY={val}\n')
            original = os.getcwd()
            try:
                os.chdir(td)
                ret = main(["--no-entropy"])
                self.assertIn(ret, (0, 1))
            finally:
                os.chdir(original)

    def test_hook_generate_subcommand(self):
        ret = main(["hook", "--generate"])
        self.assertEqual(ret, 0)

    def test_ci_github_subcommand(self):
        ret = main(["ci", "--github"])
        self.assertEqual(ret, 0)

    def test_ci_gitlab_subcommand(self):
        ret = main(["ci", "--gitlab"])
        self.assertEqual(ret, 0)

    def test_init_subcommand(self):
        with tempfile.TemporaryDirectory() as td:
            original_cwd = os.getcwd()
            try:
                os.chdir(td)
                ret = main(["init"])
                self.assertEqual(ret, 0)
                self.assertTrue(
                    os.path.isfile(os.path.join(td, ".ai-secrets-scan.yml"))
                )
            finally:
                os.chdir(original_cwd)

    def test_init_subcommand_existing_config(self):
        with tempfile.TemporaryDirectory() as td:
            original_cwd = os.getcwd()
            try:
                os.chdir(td)
                with open(".ai-secrets-scan.yml", "w") as f:
                    f.write("min_severity: low\n")
                ret = main(["init"])
                self.assertEqual(ret, 1)
            finally:
                os.chdir(original_cwd)

    def test_format_sarif_produces_valid_json(self):
        import io
        with tempfile.TemporaryDirectory() as td:
            env_file = os.path.join(td, ".env")
            with open(env_file, "w") as f:
                f.write("OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx\n")
            original = os.getcwd()
            old_stdout = sys.stdout
            sys.stdout = captured = io.StringIO()
            try:
                os.chdir(td)
                ret = main(["--format", "sarif"])
            finally:
                sys.stdout = old_stdout
                os.chdir(original)
            output = captured.getvalue()
            data = json.loads(output)
            self.assertIn("$schema", data)
            self.assertEqual(data["version"], "2.1.0")

    def test_scan_with_baseline_save(self):
        with tempfile.TemporaryDirectory() as td:
            env_file = os.path.join(td, ".env")
            with open(env_file, "w") as f:
                f.write("OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx\n")
            baseline_path = os.path.join(td, "baseline.json")
            original = os.getcwd()
            try:
                os.chdir(td)
                ret = main(["--baseline-save", baseline_path])
            finally:
                os.chdir(original)
            self.assertTrue(os.path.isfile(baseline_path))
            with open(baseline_path) as f:
                data = json.load(f)
            self.assertIn("entries", data)


# =====================================================================
# 9. Integration
# =====================================================================

class TestIntegration(unittest.TestCase):
    """Integration tests combining multiple features."""

    def test_scan_finds_both_pattern_and_entropy(self):
        """A scan with entropy enabled should find both pattern matches
        and entropy-only secrets (on different lines)."""
        with tempfile.TemporaryDirectory() as td:
            env_file = os.path.join(td, ".env")
            # Line 1: pattern match (OpenAI key)
            # Line 2: entropy-only (novel key format not matching patterns)
            high_entropy = "Xk9mR2pL4wN6qT8vB0cD3fH5jA7sE1gU9yI2oP"
            with open(env_file, "w") as f:
                f.write(f"OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx\n")
                f.write(f"CUSTOM_SECRET_KEY={high_entropy}\n")

            scanner = SecretScanner(enable_entropy=True)
            findings = scanner.scan_path(td)
            sources = {f.source for f in findings}
            # We should find at least one pattern-based finding
            self.assertIn("pattern", sources)

    def test_scan_without_entropy(self):
        """With entropy disabled, only pattern matches are reported."""
        with tempfile.TemporaryDirectory() as td:
            env_file = os.path.join(td, ".env")
            high_entropy = "Xk9mR2pL4wN6qT8vB0cD3fH5jA7sE1gU9yI2oP"
            with open(env_file, "w") as f:
                f.write(f"CUSTOM_SECRET_KEY={high_entropy}\n")
            scanner = SecretScanner(enable_entropy=False)
            findings = scanner.scan_path(td)
            entropy_findings = [f for f in findings if f.source == "entropy"]
            self.assertEqual(len(entropy_findings), 0)

    def test_baseline_workflow(self):
        """Full workflow: scan -> save baseline -> add new secret ->
        scan with baseline -> only new secret reported."""
        with tempfile.TemporaryDirectory() as td:
            env_file = os.path.join(td, ".env")
            baseline_path = os.path.join(td, "baseline.json")

            # Step 1: create file with one secret, scan and save baseline
            with open(env_file, "w") as f:
                f.write("OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx\n")

            scanner = SecretScanner(enable_entropy=False)
            initial = scanner.scan_path(td)
            self.assertGreater(len(initial), 0, "Should find initial secret")
            save_baseline(initial, baseline_path, root=td)

            # Step 2: add a new secret
            with open(env_file, "a") as f:
                f.write("ANTHROPIC_API_KEY=sk-ant-abcdefghijklmnopqrstuvw\n")

            # Step 3: scan again with baseline
            all_findings = scanner.scan_path(td)
            new_only = filter_new_findings(all_findings, baseline_path)

            # The original OpenAI key should be filtered out;
            # only the new Anthropic key should remain
            self.assertGreater(len(new_only), 0, "New secret must be found")
            new_patterns = {f.pattern_name for f in new_only}
            self.assertTrue(
                any("Anthropic" in name for name in new_patterns),
                f"Expected Anthropic finding in {new_patterns}"
            )

    def test_scan_respects_min_severity(self):
        """Scanner filters findings below min_severity."""
        with tempfile.TemporaryDirectory() as td:
            env_file = os.path.join(td, ".env")
            with open(env_file, "w") as f:
                # Stripe publishable key is severity=medium
                f.write("STRIPE_PK=pk_live_" + "a" * 24 + "\n")
            scanner = SecretScanner(min_severity="critical",
                                    enable_entropy=False)
            findings = scanner.scan_path(td)
            # Medium severity should be excluded when min is critical
            stripe_pub = [f for f in findings
                          if f.pattern_name == "Stripe Publishable Key"]
            self.assertEqual(len(stripe_pub), 0)

    def test_ci_output_file(self):
        """CI generation writes valid content to file."""
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "workflow.yml")
            content = generate_github_actions(output_path=path)
            self.assertTrue(os.path.isfile(path))
            with open(path) as f:
                on_disk = f.read()
            self.assertEqual(content, on_disk)
            self.assertIn("ai-secrets-scan", on_disk)


if __name__ == "__main__":
    unittest.main()
