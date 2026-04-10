"""Auto-fix suggestions for detected secrets.

Generates contextual remediation advice based on the file type,
the provider, and the kind of secret found.
"""

import os


def get_suggestion(file_type: str, pattern_name: str, provider: str,
                   filepath: str = "", line_text: str = "") -> str:
    """Return a human-readable fix suggestion for a finding."""
    # ----- .env files -----
    if file_type == "env":
        gitignore_hint = _check_gitignore(filepath)
        base = "Move to a secrets manager or ensure .env is in .gitignore"
        if gitignore_hint:
            return base + f" ({gitignore_hint})"
        return base

    # ----- MCP configs -----
    if file_type == "mcp":
        env_var = _suggest_env_var_name(provider, pattern_name)
        return f"Use environment variable reference: ${{{env_var}}}"

    # ----- Python files -----
    if file_type == "python":
        env_var = _suggest_env_var_name(provider, pattern_name)
        return f'Replace with os.environ.get("{env_var}")'

    # ----- Jupyter notebooks -----
    if file_type == "notebook":
        return (
            "Use python-dotenv: "
            "`from dotenv import load_dotenv; load_dotenv()` "
            "then `os.environ.get('KEY_NAME')`"
        )

    # ----- YAML configs -----
    if file_type in ("yaml", "yml"):
        env_var = _suggest_env_var_name(provider, pattern_name)
        return f"Replace with environment variable reference: ${{{env_var}}}"

    # ----- JSON configs -----
    if file_type == "json":
        env_var = _suggest_env_var_name(provider, pattern_name)
        return f"Move secret to environment variable: {env_var}"

    # ----- Database connection strings -----
    if "database" in pattern_name.lower() or provider == "database":
        return (
            "Use environment variable for connection string; "
            "never embed credentials in config files"
        )

    # ----- Private keys -----
    if "private key" in pattern_name.lower():
        return (
            "Store private keys in a secure vault or encrypted file; "
            "never commit to source control"
        )

    # ----- Fallback -----
    env_var = _suggest_env_var_name(provider, pattern_name)
    return f"Replace with environment variable reference: {env_var}"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_PROVIDER_ENV_PREFIXES = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "google": "GOOGLE_API_KEY",
    "aws": "AWS_ACCESS_KEY_ID",
    "azure": "AZURE_OPENAI_API_KEY",
    "cohere": "COHERE_API_KEY",
    "huggingface": "HF_TOKEN",
    "pinecone": "PINECONE_API_KEY",
    "replicate": "REPLICATE_API_TOKEN",
    "wandb": "WANDB_API_KEY",
    "database": "DATABASE_URL",
    "groq": "GROQ_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "together": "TOGETHER_API_KEY",
    "fireworks": "FIREWORKS_API_KEY",
    "perplexity": "PERPLEXITY_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "stability": "STABILITY_API_KEY",
    "elevenlabs": "ELEVENLABS_API_KEY",
    "langsmith": "LANGSMITH_API_KEY",
    "langchain": "LANGCHAIN_API_KEY",
    "supabase": "SUPABASE_KEY",
    "weaviate": "WEAVIATE_API_KEY",
    "qdrant": "QDRANT_API_KEY",
    "github": "GITHUB_TOKEN",
    "gitlab": "GITLAB_TOKEN",
    "stripe": "STRIPE_SECRET_KEY",
    "slack": "SLACK_BOT_TOKEN",
    "discord": "DISCORD_BOT_TOKEN",
    "telegram": "TELEGRAM_BOT_TOKEN",
    "datadog": "DD_API_KEY",
    "sentry": "SENTRY_DSN",
    "neptune": "NEPTUNE_API_TOKEN",
    "arize": "ARIZE_API_KEY",
}


def _suggest_env_var_name(provider: str, pattern_name: str) -> str:
    """Suggest an environment variable name for a provider/pattern."""
    if provider in _PROVIDER_ENV_PREFIXES:
        return _PROVIDER_ENV_PREFIXES[provider]
    name = pattern_name.upper().replace(" ", "_").replace("-", "_")
    return name


def _check_gitignore(filepath: str) -> str:
    """Check whether the directory has a .gitignore that covers .env files."""
    dirpath = os.path.dirname(os.path.abspath(filepath))
    gitignore_path = os.path.join(dirpath, ".gitignore")
    if not os.path.isfile(gitignore_path):
        parent = os.path.dirname(dirpath)
        while parent != dirpath:
            gitignore_path = os.path.join(parent, ".gitignore")
            if os.path.isfile(gitignore_path):
                break
            dirpath = parent
            parent = os.path.dirname(parent)
        else:
            return "WARNING: no .gitignore found"

    if os.path.isfile(gitignore_path):
        try:
            with open(gitignore_path, "r", encoding="utf-8") as f:
                content = f.read()
            if ".env" in content:
                return ".env is listed in .gitignore"
            else:
                return "WARNING: .env is NOT in .gitignore"
        except OSError:
            pass
    return ""


class Fixer:
    """Wrapper that generates fix suggestions for a list of findings."""

    @staticmethod
    def suggest(finding) -> str:
        return get_suggestion(
            file_type=getattr(finding, "file_type", "unknown"),
            pattern_name=finding.pattern_name,
            provider=finding.provider,
            filepath=finding.file,
            line_text=getattr(finding, "line_text", ""),
        )

    @staticmethod
    def suggest_all(findings: list) -> list[str]:
        return [Fixer.suggest(f) for f in findings]
