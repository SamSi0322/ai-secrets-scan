"""Unit tests for ai-secrets-scan.

Run with: python -m pytest tests/ -v
    or:   python -m unittest tests.test_scanner -v
"""

import json
import os
import sys
import tempfile
import textwrap
import unittest

# Ensure the package is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ai_secrets_scan.scanner import SecretScanner, Finding
from ai_secrets_scan.patterns import PATTERNS, compile_patterns, SEVERITY_ORDER
from ai_secrets_scan.parsers import (
    parse_file, parse_env_file, parse_mcp_config, parse_yaml_file,
    parse_python_file, parse_notebook, is_safe_python_assignment,
    _is_placeholder,
)
from ai_secrets_scan.reporter import redact, Reporter
from ai_secrets_scan.fixer import get_suggestion, Fixer


class TestPatterns(unittest.TestCase):
    """Test that regex patterns match expected inputs."""

    def setUp(self):
        self.compiled = compile_patterns()

    def _find_pattern(self, name):
        for p in self.compiled:
            if p["name"] == name:
                return p
        self.fail(f"Pattern '{name}' not found")

    def test_openai_api_key(self):
        p = self._find_pattern("OpenAI API Key")
        self.assertTrue(p["re"].search("sk-abcdef1234567890abcdefgh"))
        self.assertFalse(p["re"].search("sk-short"))

    def test_openai_project_key(self):
        p = self._find_pattern("OpenAI Project Key")
        self.assertTrue(p["re"].search("sk-proj-abcdef1234567890abcdefgh"))
        self.assertFalse(p["re"].search("sk-proj-short"))

    def test_anthropic_key(self):
        p = self._find_pattern("Anthropic API Key")
        self.assertTrue(p["re"].search("sk-ant-abcdef1234567890abcdefgh"))
        self.assertFalse(p["re"].search("sk-ant-short"))

    def test_google_ai_key(self):
        p = self._find_pattern("Google AI API Key")
        self.assertTrue(p["re"].search("AIzaSyA1234567890abcdefghijklmnopqrstuv"))
        self.assertFalse(p["re"].search("AIzaShort"))

    def test_google_service_account(self):
        p = self._find_pattern("Google Cloud Service Account JSON")
        self.assertTrue(p["re"].search('"type": "service_account"'))
        self.assertTrue(p["re"].search('"type" : "service_account"'))
        self.assertFalse(p["re"].search('"type": "user"'))

    def test_aws_access_key(self):
        p = self._find_pattern("AWS Access Key")
        self.assertTrue(p["re"].search("AKIAIOSFODNN7EXAMPLE"))
        self.assertFalse(p["re"].search("AKIA123"))  # too short

    def test_aws_secret_key(self):
        p = self._find_pattern("AWS Secret Key")
        line = "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        self.assertTrue(p["re"].search(line))
        line2 = 'AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        self.assertTrue(p["re"].search(line2))

    def test_huggingface_token(self):
        p = self._find_pattern("HuggingFace Token")
        self.assertTrue(p["re"].search("hf_abcdefghijklmnopqrstuvwxyz12345678"))
        self.assertFalse(p["re"].search("hf_short"))

    def test_pinecone_key(self):
        p = self._find_pattern("Pinecone API Key")
        self.assertTrue(p["re"].search("pcsk_abcdef1234567890abcdefgh"))
        self.assertFalse(p["re"].search("pcsk_short"))

    def test_replicate_token(self):
        p = self._find_pattern("Replicate API Token")
        self.assertTrue(p["re"].search("r8_abcdef1234567890abcdefgh"))
        self.assertFalse(p["re"].search("r8_short"))

    def test_bearer_token(self):
        p = self._find_pattern("Bearer Token")
        self.assertTrue(p["re"].search("Bearer eyJhbGciOiJIUzI1NiJ9.test"))
        self.assertTrue(p["re"].search("bearer abc12345678901234567890"))
        self.assertFalse(p["re"].search("Bearer short"))

    def test_database_connection_string(self):
        p = self._find_pattern("Database Connection String")
        self.assertTrue(p["re"].search("postgres://user:pass@host:5432/db"))
        self.assertTrue(p["re"].search("mongodb://admin:secret@mongo.example.com/"))
        self.assertTrue(p["re"].search("redis://default:mypass@redis.io:6379/"))

    def test_private_key(self):
        p = self._find_pattern("Private Key")
        self.assertTrue(p["re"].search("-----BEGIN RSA PRIVATE KEY-----"))
        self.assertTrue(p["re"].search("-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(p["re"].search("-----BEGIN EC PRIVATE KEY-----"))

    def test_generic_api_key_assignment(self):
        p = self._find_pattern("Generic API Key Assignment")
        self.assertTrue(p["re"].search('api_key = "abcdef1234567890ab"'))
        self.assertTrue(p["re"].search("secret_key: 'abcdef1234567890ab'"))
        self.assertTrue(p["re"].search('access_token = "abcdef1234567890ab"'))

    def test_wandb_key(self):
        p = self._find_pattern("WandB API Key")
        line = "WANDB_API_KEY=abcdef0123456789abcdef0123456789abcdef01"
        self.assertTrue(p["re"].search(line))
        line2 = "wandb_key = 'abcdef0123456789abcdef0123456789abcdef01'"
        self.assertTrue(p["re"].search(line2))

    def test_severity_values(self):
        for p in PATTERNS:
            self.assertIn(p["severity"], SEVERITY_ORDER,
                          f"Pattern '{p['name']}' has invalid severity")


class TestRedact(unittest.TestCase):
    """Test secret redaction."""

    def test_normal_redaction(self):
        self.assertEqual(redact("sk-ant-abc1234567890xyz"), "sk-a****...yz")

    def test_short_string(self):
        result = redact("short")
        self.assertNotIn("short", result)
        self.assertEqual(result, "*****")

    def test_custom_widths(self):
        result = redact("abcdefghijklmnop", show_start=2, show_end=3)
        self.assertEqual(result, "ab****...nop")


class TestPlaceholder(unittest.TestCase):
    """Test placeholder detection."""

    def test_empty(self):
        self.assertTrue(_is_placeholder(""))

    def test_placeholder_values(self):
        self.assertTrue(_is_placeholder("your-api-key-here"))
        self.assertTrue(_is_placeholder("changeme"))
        self.assertTrue(_is_placeholder("REPLACE_ME"))
        self.assertTrue(_is_placeholder("xxx"))
        self.assertTrue(_is_placeholder("<YOUR_KEY>"))
        self.assertTrue(_is_placeholder("${OPENAI_API_KEY}"))
        self.assertTrue(_is_placeholder("TODO"))

    def test_real_values(self):
        self.assertFalse(_is_placeholder("sk-ant-abc1234567890"))
        self.assertFalse(_is_placeholder("AKIAIOSFODNN7EXAMPLE"))


class TestSafePythonAssignment(unittest.TestCase):
    """Test detection of safe vs unsafe Python key assignments."""

    def test_safe_environ(self):
        self.assertTrue(is_safe_python_assignment('api_key = os.environ["KEY"]'))
        self.assertTrue(is_safe_python_assignment("api_key = os.environ.get('KEY')"))
        self.assertTrue(is_safe_python_assignment("api_key = os.getenv('KEY')"))

    def test_safe_config(self):
        self.assertTrue(is_safe_python_assignment("api_key = settings.API_KEY"))
        self.assertTrue(is_safe_python_assignment("api_key = config.get('key')"))

    def test_safe_none(self):
        self.assertTrue(is_safe_python_assignment("api_key = None"))

    def test_unsafe(self):
        # These contain key-like variables but assign string literals,
        # so they should NOT be flagged as safe
        self.assertFalse(is_safe_python_assignment('api_key = "sk-abc123"'))


class TestEnvParser(unittest.TestCase):
    """Test .env file parsing."""

    def test_parse_env(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env",
                                         delete=False, encoding="utf-8") as f:
            f.write("OPENAI_KEY=sk-test12345\n")
            f.write("# comment line\n")
            f.write("EMPTY=\n")
            f.write('QUOTED="value"\n')
            path = f.name
        try:
            parsed = parse_env_file(path)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed.file_type, "env")
            # EMPTY line should be skipped (empty value)
            texts = [t for _, t in parsed.lines]
            # The "EMPTY=" line has empty value so is excluded
            self.assertTrue(any("OPENAI_KEY" in t for t in texts))
        finally:
            os.unlink(path)

    def test_example_file_skips_placeholders(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env.example",
                                         delete=False, encoding="utf-8") as f:
            f.write("OPENAI_KEY=your-api-key-here\n")
            f.write("REAL_KEY=sk-actual12345678901234\n")
            path = f.name
        try:
            parsed = parse_env_file(path)
            texts = [t for _, t in parsed.lines]
            # Placeholder should be excluded in example files
            self.assertFalse(any("your-api-key-here" in t for t in texts))
            # But real-looking values remain
            self.assertTrue(any("sk-actual" in t for t in texts))
        finally:
            os.unlink(path)


class TestMCPConfigParser(unittest.TestCase):
    """Test MCP config JSON parsing."""

    def test_parse_mcp(self):
        config = json.dumps({
            "mcpServers": {
                "test": {
                    "command": "node",
                    "env": {
                        "API_KEY": "sk-ant-testkey12345678901234"
                    }
                }
            }
        }, indent=2)
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json",
                                         delete=False, encoding="utf-8",
                                         prefix="mcp_config") as f:
            f.write(config)
            path = f.name
        try:
            parsed = parse_mcp_config(path)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed.file_type, "mcp")
            combined = " ".join(t for _, t in parsed.lines)
            self.assertIn("sk-ant-testkey", combined)
        finally:
            os.unlink(path)


class TestNotebookParser(unittest.TestCase):
    """Test Jupyter notebook parsing."""

    def test_parse_ipynb(self):
        nb = {
            "cells": [
                {
                    "cell_type": "code",
                    "source": [
                        "import openai\n",
                        'openai.api_key = "sk-fakekey12345678901234"\n',
                    ],
                    "metadata": {},
                    "outputs": [],
                },
                {
                    "cell_type": "markdown",
                    "source": ["# Notes"],
                    "metadata": {},
                },
            ],
            "metadata": {},
            "nbformat": 4,
            "nbformat_minor": 5,
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".ipynb",
                                         delete=False, encoding="utf-8") as f:
            json.dump(nb, f)
            path = f.name
        try:
            parsed = parse_notebook(path)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed.file_type, "notebook")
            # Should only include code cells
            self.assertEqual(len(parsed.lines), 2)
            combined = " ".join(t for _, t in parsed.lines)
            self.assertIn("sk-fakekey", combined)
            self.assertNotIn("Notes", combined)
        finally:
            os.unlink(path)


class TestPythonParser(unittest.TestCase):
    """Test Python file parsing."""

    def test_parse_py(self):
        code = textwrap.dedent('''\
            import os
            api_key = "sk-test1234567890abcdefgh"
            safe = os.environ.get("KEY")
        ''')
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                         delete=False, encoding="utf-8") as f:
            f.write(code)
            path = f.name
        try:
            parsed = parse_python_file(path)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed.file_type, "python")
            self.assertEqual(len(parsed.lines), 3)
        finally:
            os.unlink(path)


class TestYAMLParser(unittest.TestCase):
    """Test YAML config parsing."""

    def test_parse_yaml(self):
        yaml_content = textwrap.dedent('''\
            llm:
              provider: openai
              api_key: "sk-fake1234567890abcdefghijklmnop"
        ''')
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml",
                                         delete=False, encoding="utf-8") as f:
            f.write(yaml_content)
            path = f.name
        try:
            parsed = parse_yaml_file(path)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed.file_type, "yaml")
        finally:
            os.unlink(path)


class TestScanner(unittest.TestCase):
    """Test the main SecretScanner engine."""

    def setUp(self):
        self.scanner = SecretScanner(show_fix=True)

    def test_scan_file_with_secrets(self):
        code = textwrap.dedent('''\
            import openai
            key = "sk-proj-fake1234567890abcdefghijklmnop"
        ''')
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                         delete=False, encoding="utf-8") as f:
            f.write(code)
            path = f.name
        try:
            findings = self.scanner.scan_file(path)
            self.assertTrue(len(findings) > 0)
            names = [f.pattern_name for f in findings]
            self.assertTrue(
                any("OpenAI" in n for n in names),
                f"Expected OpenAI pattern, got: {names}"
            )
        finally:
            os.unlink(path)

    def test_scan_file_safe_python(self):
        code = textwrap.dedent('''\
            import os
            api_key = os.environ.get("OPENAI_API_KEY")
            secret = os.getenv("SECRET")
        ''')
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                         delete=False, encoding="utf-8") as f:
            f.write(code)
            path = f.name
        try:
            findings = self.scanner.scan_file(path)
            self.assertEqual(len(findings), 0,
                             f"Should be clean, but found: {[f.pattern_name for f in findings]}")
        finally:
            os.unlink(path)

    def test_scan_env_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env",
                                         delete=False, encoding="utf-8") as f:
            f.write("OPENAI_API_KEY=sk-proj-fake1234567890abcdefghijklmnop\n")
            f.write("SAFE_VAR=not-a-secret\n")
            path = f.name
        try:
            findings = self.scanner.scan_file(path)
            self.assertTrue(len(findings) > 0)
            self.assertTrue(any("OpenAI" in f.pattern_name for f in findings))
        finally:
            os.unlink(path)

    def test_scan_mcp_config(self):
        config = json.dumps({
            "mcpServers": {
                "test": {
                    "command": "node",
                    "env": {
                        "API_KEY": "sk-ant-testkey1234567890abcdefghij"
                    }
                }
            }
        }, indent=2)
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json",
                                         delete=False, encoding="utf-8",
                                         prefix="mcp_config") as f:
            f.write(config)
            path = f.name
        try:
            findings = self.scanner.scan_file(path)
            self.assertTrue(len(findings) > 0)
            self.assertTrue(any("Anthropic" in f.pattern_name for f in findings))
        finally:
            os.unlink(path)

    def test_scan_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a .env file
            env_path = os.path.join(tmpdir, ".env")
            with open(env_path, "w", encoding="utf-8") as f:
                f.write("OPENAI_KEY=sk-proj-fake1234567890abcdefghijklmnop\n")
            # Create a Python file
            py_path = os.path.join(tmpdir, "app.py")
            with open(py_path, "w", encoding="utf-8") as f:
                f.write('key = "sk-ant-fake1234567890abcdefghijklmn"\n')
            # Scan
            findings = self.scanner.scan_path(tmpdir)
            self.assertTrue(len(findings) >= 2)
            self.assertTrue(self.scanner.files_scanned >= 2)

    def test_severity_filter(self):
        scanner = SecretScanner(min_severity="critical", show_fix=False, enable_entropy=False)
        code = textwrap.dedent('''\
            # critical: Anthropic key
            key = "sk-ant-fake1234567890abcdefghijklmn"
            # medium: generic assignment
            api_key = "some_generic_key_value_1234567890"
        ''')
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                         delete=False, encoding="utf-8") as f:
            f.write(code)
            path = f.name
        try:
            findings = scanner.scan_file(path)
            for f in findings:
                self.assertEqual(f.severity, "critical",
                                 f"Got non-critical finding: {f.pattern_name} ({f.severity})")
        finally:
            os.unlink(path)

    def test_excludes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create excluded dir
            excl = os.path.join(tmpdir, "node_modules")
            os.makedirs(excl)
            with open(os.path.join(excl, "leaked.py"), "w", encoding="utf-8") as f:
                f.write('key = "sk-ant-fake1234567890abcdefghijklmn"\n')
            # Create non-excluded file
            with open(os.path.join(tmpdir, "app.py"), "w", encoding="utf-8") as f:
                f.write('key = "sk-ant-fake1234567890abcdefghijklmn"\n')
            findings = self.scanner.scan_path(tmpdir)
            files = {f.file for f in findings}
            self.assertFalse(
                any("node_modules" in f for f in files),
                "node_modules should be excluded"
            )

    def test_binary_skip(self):
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(b"\x00\x01\x02sk-ant-fake1234567890abcdefghijklmn")
            path = f.name
        try:
            findings = self.scanner.scan_file(path)
            self.assertEqual(len(findings), 0)
        finally:
            os.unlink(path)

    def test_type_filter(self):
        scanner = SecretScanner(file_types=["python"], show_fix=False)
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, ".env"), "w", encoding="utf-8") as f:
                f.write("KEY=sk-proj-fake1234567890abcdefghijklmnop\n")
            with open(os.path.join(tmpdir, "app.py"), "w", encoding="utf-8") as f:
                f.write('key = "sk-ant-fake1234567890abcdefghijklmn"\n')
            findings = scanner.scan_path(tmpdir)
            # Should only find the .py file secret
            for f in findings:
                self.assertTrue(f.file.endswith(".py"),
                                f"Unexpected file: {f.file}")


class TestFixer(unittest.TestCase):
    """Test fix suggestion generation."""

    def test_env_suggestion(self):
        s = get_suggestion("env", "OpenAI API Key", "openai", "/tmp/.env")
        self.assertIn(".gitignore", s)

    def test_mcp_suggestion(self):
        s = get_suggestion("mcp", "Anthropic API Key", "anthropic")
        self.assertIn("${", s)
        self.assertIn("ANTHROPIC_API_KEY", s)

    def test_python_suggestion(self):
        s = get_suggestion("python", "OpenAI API Key", "openai")
        self.assertIn("os.environ", s)

    def test_notebook_suggestion(self):
        s = get_suggestion("notebook", "OpenAI API Key", "openai")
        self.assertIn("dotenv", s)

    def test_yaml_suggestion(self):
        s = get_suggestion("yaml", "Pinecone API Key", "pinecone")
        self.assertIn("${", s)

    def test_fixer_class(self):
        f = Finding(
            file="/tmp/test.py",
            line=1,
            pattern_name="OpenAI API Key",
            severity="critical",
            provider="openai",
            matched_text="sk-test",
            file_type="python",
        )
        suggestion = Fixer.suggest(f)
        self.assertIn("os.environ", suggestion)


class TestReporter(unittest.TestCase):
    """Test output formatting."""

    def test_text_output(self):
        import io
        buf = io.StringIO()
        reporter = Reporter(show_fix=True, fmt="text", out=buf)
        findings = [
            Finding(
                file="/tmp/test.py",
                line=5,
                pattern_name="OpenAI API Key",
                severity="critical",
                provider="openai",
                matched_text="sk-proj-abcdef1234567890",
                suggestion="Use os.environ",
                file_type="python",
            ),
        ]
        reporter.report(findings, files_scanned=1, elapsed=0.1,
                        scan_path="/tmp")
        output = buf.getvalue()
        self.assertIn("CRITICAL", output)
        self.assertIn("OpenAI API Key", output)
        self.assertIn("secrets found", output)

    def test_json_output(self):
        import io
        buf = io.StringIO()
        reporter = Reporter(show_fix=True, fmt="json", out=buf)
        findings = [
            Finding(
                file="/tmp/test.py",
                line=5,
                pattern_name="OpenAI API Key",
                severity="critical",
                provider="openai",
                matched_text="sk-proj-abcdef1234567890",
                suggestion="Use os.environ",
                file_type="python",
            ),
        ]
        reporter.report(findings, files_scanned=1, elapsed=0.1,
                        scan_path="/tmp")
        data = json.loads(buf.getvalue())
        self.assertEqual(data["total_findings"], 1)
        self.assertEqual(data["findings"][0]["severity"], "critical")
        # matched_text should be redacted
        self.assertIn("****", data["findings"][0]["matched_text"])

    def test_no_findings(self):
        import io
        buf = io.StringIO()
        reporter = Reporter(fmt="text", out=buf)
        reporter.report([], files_scanned=10, elapsed=0.05, scan_path=".")
        output = buf.getvalue()
        self.assertIn("No secrets found", output)


class TestFinding(unittest.TestCase):
    """Test the Finding dataclass."""

    def test_to_dict(self):
        f = Finding(
            file="/tmp/test.py",
            line=1,
            pattern_name="Test",
            severity="high",
            provider="test",
            matched_text="secret123",
            suggestion="fix it",
        )
        d = f.to_dict()
        self.assertEqual(d["file"], "/tmp/test.py")
        self.assertEqual(d["line"], 1)
        self.assertEqual(d["severity"], "high")


class TestVulnerableProject(unittest.TestCase):
    """Integration test: scan the bundled vulnerable project."""

    def test_scan_vulnerable_project(self):
        project_dir = os.path.join(
            os.path.dirname(__file__), "..", "examples", "vulnerable_project"
        )
        if not os.path.isdir(project_dir):
            self.skipTest("Vulnerable project directory not found")

        scanner = SecretScanner(show_fix=True)
        findings = scanner.scan_path(project_dir)

        # Should find multiple secrets
        self.assertTrue(len(findings) >= 5,
                        f"Expected >= 5 findings, got {len(findings)}")

        # Should find critical ones
        critical = [f for f in findings if f.severity == "critical"]
        self.assertTrue(len(critical) >= 3,
                        f"Expected >= 3 critical, got {len(critical)}")

        # Check providers detected
        providers = {f.provider for f in findings}
        self.assertIn("openai", providers)
        self.assertIn("anthropic", providers)

        # All findings should have suggestions
        for f in findings:
            self.assertTrue(f.suggestion,
                            f"Finding '{f.pattern_name}' missing suggestion")


class TestContextRequired(unittest.TestCase):
    """Test context_required patterns only fire near AI keywords."""

    def test_uuid_without_context(self):
        """UUID-like strings should NOT match without AI context."""
        scanner = SecretScanner(show_fix=False)
        code = textwrap.dedent('''\
            # Just a random UUID, nothing AI-related
            request_id = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        ''')
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                         delete=False, encoding="utf-8") as f:
            f.write(code)
            path = f.name
        try:
            findings = scanner.scan_file(path)
            pinecone_findings = [f for f in findings
                                 if f.pattern_name == "Pinecone Legacy Key (UUID)"]
            self.assertEqual(len(pinecone_findings), 0,
                             "UUID should not match without AI context")
        finally:
            os.unlink(path)

    def test_uuid_with_context(self):
        """UUID-like strings SHOULD match near AI keywords."""
        scanner = SecretScanner(show_fix=False)
        code = textwrap.dedent('''\
            import pinecone
            pinecone_key = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        ''')
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                         delete=False, encoding="utf-8") as f:
            f.write(code)
            path = f.name
        try:
            findings = scanner.scan_file(path)
            pinecone_findings = [f for f in findings
                                 if f.pattern_name == "Pinecone Legacy Key (UUID)"]
            self.assertTrue(len(pinecone_findings) > 0,
                            "UUID should match near pinecone context")
        finally:
            os.unlink(path)


class TestEdgeCases(unittest.TestCase):
    """Test edge cases and error handling."""

    def test_nonexistent_file(self):
        scanner = SecretScanner()
        findings = scanner.scan_file("/nonexistent/path/file.py")
        self.assertEqual(len(findings), 0)

    def test_empty_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                         delete=False, encoding="utf-8") as f:
            f.write("")
            path = f.name
        try:
            scanner = SecretScanner()
            findings = scanner.scan_file(path)
            self.assertEqual(len(findings), 0)
        finally:
            os.unlink(path)

    def test_encoding_error(self):
        """Binary content in a .py extension should be handled gracefully."""
        with tempfile.NamedTemporaryFile(suffix=".py", delete=False) as f:
            f.write(b"\x80\x81\x82\x83" * 100)
            path = f.name
        try:
            scanner = SecretScanner()
            # Should not raise
            findings = scanner.scan_file(path)
        finally:
            os.unlink(path)

    def test_very_long_line(self):
        """Scanner should handle very long lines without issues."""
        long_line = "x" * 100_000 + " sk-ant-fake1234567890abcdefghijklmn " + "y" * 100_000
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                         delete=False, encoding="utf-8") as f:
            f.write(long_line + "\n")
            path = f.name
        try:
            scanner = SecretScanner()
            findings = scanner.scan_file(path)
            self.assertTrue(len(findings) > 0)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
