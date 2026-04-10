"""Secret detection patterns for AI ecosystem configurations.

Covers 50+ secret types across AI/ML providers, cloud platforms,
vector databases, observability tools, and generic credentials.

Each pattern is a dict with:
  name             - Human-readable name of the secret type
  regex            - Regular expression to match
  severity         - critical | high | medium | low
  provider         - Which service/vendor this belongs to
  context_required - If True, only flag when near AI/LLM-related keywords
"""

import re

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Keywords that indicate AI/LLM context (used for context_required patterns)
AI_CONTEXT_KEYWORDS = re.compile(
    r"(?i)"
    r"(?:openai|anthropic|claude|gpt|llm|langchain|litellm|bedrock|"
    r"azure[\s_-]*openai|cohere|hugging\s*face|replicate|pinecone|"
    r"weaviate|qdrant|chroma|vector|embedding|completion|chat|"
    r"api[_\s-]*key|model|inference|transformer|ai[_\s-]*key|"
    r"wandb|weights.*biases|mlflow|sagemaker|vertex|"
    r"groq|mistral|together|fireworks|perplexity|deepseek|"
    r"stability|elevenlabs|langsmith|openrouter|"
    r"milvus|zilliz|supabase|neon|"
    r"agent|rag|retrieval|generation|prompt|token)"
)

PATTERNS = [
    # ==================================================================
    # AI / LLM PROVIDERS
    # ==================================================================

    # ---- OpenAI ----
    {
        "name": "OpenAI API Key",
        "regex": r"sk-[a-zA-Z0-9]{20,}",
        "severity": "critical",
        "provider": "openai",
    },
    {
        "name": "OpenAI Project Key",
        "regex": r"sk-proj-[a-zA-Z0-9_-]{20,}",
        "severity": "critical",
        "provider": "openai",
    },
    {
        "name": "OpenAI Org ID",
        "regex": r"org-[a-zA-Z0-9]{20,}",
        "severity": "medium",
        "provider": "openai",
    },

    # ---- Anthropic ----
    {
        "name": "Anthropic API Key",
        "regex": r"sk-ant-[a-zA-Z0-9_-]{20,}",
        "severity": "critical",
        "provider": "anthropic",
    },

    # ---- Google AI / Vertex ----
    {
        "name": "Google AI API Key",
        "regex": r"AIza[a-zA-Z0-9_-]{35}",
        "severity": "critical",
        "provider": "google",
    },
    {
        "name": "Google Cloud Service Account JSON",
        "regex": r'"type"\s*:\s*"service_account"',
        "severity": "critical",
        "provider": "google",
    },
    {
        "name": "Google OAuth Client Secret",
        "regex": r'"client_secret"\s*:\s*"[a-zA-Z0-9_-]{20,}"',
        "severity": "critical",
        "provider": "google",
    },

    # ---- Mistral AI ----
    {
        "name": "Mistral API Key",
        "regex": r"(?i)(?:mistral|MISTRAL)[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?[a-zA-Z0-9]{32,}",
        "severity": "critical",
        "provider": "mistral",
    },

    # ---- Groq ----
    {
        "name": "Groq API Key",
        "regex": r"gsk_[a-zA-Z0-9]{20,}",
        "severity": "critical",
        "provider": "groq",
    },

    # ---- Together AI ----
    {
        "name": "Together AI API Key",
        "regex": r"(?i)(?:together|TOGETHER)[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?[a-f0-9]{64}",
        "severity": "critical",
        "provider": "together",
    },

    # ---- Fireworks AI ----
    {
        "name": "Fireworks AI API Key",
        "regex": r"fw_[a-zA-Z0-9]{20,}",
        "severity": "critical",
        "provider": "fireworks",
    },

    # ---- Perplexity ----
    {
        "name": "Perplexity API Key",
        "regex": r"pplx-[a-f0-9]{48}",
        "severity": "critical",
        "provider": "perplexity",
    },

    # ---- OpenRouter ----
    {
        "name": "OpenRouter API Key",
        "regex": r"sk-or-v1-[a-f0-9]{48,}",
        "severity": "critical",
        "provider": "openrouter",
    },

    # ---- DeepSeek ----
    {
        "name": "DeepSeek API Key",
        "regex": r"(?i)(?:deepseek|DEEPSEEK)[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?sk-[a-f0-9]{32,}",
        "severity": "critical",
        "provider": "deepseek",
    },

    # ---- Stability AI ----
    {
        "name": "Stability AI API Key",
        "regex": r"sk-[a-zA-Z0-9]{40,60}",
        "severity": "high",
        "provider": "stability",
        "context_required": True,
    },

    # ---- ElevenLabs ----
    {
        "name": "ElevenLabs API Key",
        "regex": r"(?i)(?:eleven\s*labs?|ELEVENLABS?)[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?[a-f0-9]{32}",
        "severity": "high",
        "provider": "elevenlabs",
    },

    # ---- Cohere ----
    {
        "name": "Cohere API Key",
        "regex": r"[a-zA-Z0-9]{40}",
        "severity": "low",
        "provider": "cohere",
        "context_required": True,
    },

    # ---- HuggingFace ----
    {
        "name": "HuggingFace Token",
        "regex": r"hf_[a-zA-Z0-9]{34,}",
        "severity": "high",
        "provider": "huggingface",
    },

    # ---- Replicate ----
    {
        "name": "Replicate API Token",
        "regex": r"r8_[a-zA-Z0-9]{20,}",
        "severity": "high",
        "provider": "replicate",
    },

    # ==================================================================
    # CLOUD PROVIDERS (AI-relevant services)
    # ==================================================================

    # ---- AWS (Bedrock, SageMaker) ----
    {
        "name": "AWS Access Key",
        "regex": r"AKIA[A-Z0-9]{16}",
        "severity": "critical",
        "provider": "aws",
    },
    {
        "name": "AWS Secret Key",
        "regex": r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}",
        "severity": "critical",
        "provider": "aws",
    },
    {
        "name": "AWS Session Token",
        "regex": r"(?i)aws_session_token\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{100,}",
        "severity": "critical",
        "provider": "aws",
    },

    # ---- Azure OpenAI ----
    {
        "name": "Azure API Key",
        "regex": r"[a-f0-9]{32}",
        "severity": "low",
        "provider": "azure",
        "context_required": True,
    },

    # ==================================================================
    # VECTOR DATABASES
    # ==================================================================

    # ---- Pinecone ----
    {
        "name": "Pinecone API Key",
        "regex": r"pcsk_[a-zA-Z0-9_-]{20,}",
        "severity": "high",
        "provider": "pinecone",
    },
    {
        "name": "Pinecone Legacy Key (UUID)",
        "regex": r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
        "severity": "low",
        "provider": "pinecone",
        "context_required": True,
    },

    # ---- Weaviate ----
    {
        "name": "Weaviate API Key",
        "regex": r"(?i)(?:weaviate|WEAVIATE)[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?[a-zA-Z0-9]{20,}",
        "severity": "high",
        "provider": "weaviate",
    },

    # ---- Qdrant ----
    {
        "name": "Qdrant API Key",
        "regex": r"(?i)(?:qdrant|QDRANT)[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?[a-zA-Z0-9_-]{20,}",
        "severity": "high",
        "provider": "qdrant",
    },

    # ---- Supabase (pgvector) ----
    {
        "name": "Supabase Service Role Key",
        "regex": r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_-]{50,}\.[a-zA-Z0-9_-]{20,}",
        "severity": "critical",
        "provider": "supabase",
    },
    {
        "name": "Supabase Anon Key",
        "regex": r"(?i)(?:supabase|SUPABASE)[_\s]*(?:anon[_\s]*)?key\s*[=:]\s*['\"]?eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",
        "severity": "high",
        "provider": "supabase",
    },

    # ==================================================================
    # ML OBSERVABILITY & EXPERIMENT TRACKING
    # ==================================================================

    # ---- Weights & Biases ----
    {
        "name": "WandB API Key",
        "regex": r"(?i)wandb[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?[a-f0-9]{40}",
        "severity": "high",
        "provider": "wandb",
    },

    # ---- LangSmith / LangChain ----
    {
        "name": "LangSmith API Key",
        "regex": r"lsv2_[a-zA-Z0-9_-]{20,}",
        "severity": "high",
        "provider": "langsmith",
    },
    {
        "name": "LangChain API Key",
        "regex": r"ls__[a-f0-9]{32,}",
        "severity": "high",
        "provider": "langchain",
    },

    # ---- Neptune.ai ----
    {
        "name": "Neptune API Token",
        "regex": r"(?i)neptune[_\s]*(?:api[_\s]*)?token\s*[=:]\s*['\"]?[a-zA-Z0-9_-]{36,}",
        "severity": "high",
        "provider": "neptune",
    },

    # ---- Arize ----
    {
        "name": "Arize Space/API Key",
        "regex": r"(?i)(?:arize|ARIZE)[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?[a-zA-Z0-9_-]{20,}",
        "severity": "high",
        "provider": "arize",
    },

    # ==================================================================
    # COMMUNICATION (agent notifications)
    # ==================================================================

    # ---- Slack ----
    {
        "name": "Slack Bot Token",
        "regex": r"xoxb-[0-9]+-[0-9]+-[a-zA-Z0-9]+",
        "severity": "critical",
        "provider": "slack",
    },
    {
        "name": "Slack Webhook URL",
        "regex": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+",
        "severity": "high",
        "provider": "slack",
    },
    {
        "name": "Slack User Token",
        "regex": r"xoxp-[0-9]+-[0-9]+-[0-9]+-[a-f0-9]+",
        "severity": "critical",
        "provider": "slack",
    },

    # ---- Discord ----
    {
        "name": "Discord Bot Token",
        "regex": r"[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9-_]{6}\.[A-Za-z0-9-_]{27,}",
        "severity": "critical",
        "provider": "discord",
    },
    {
        "name": "Discord Webhook URL",
        "regex": r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+",
        "severity": "high",
        "provider": "discord",
    },

    # ---- Telegram ----
    {
        "name": "Telegram Bot Token",
        "regex": r"[0-9]{8,10}:[A-Za-z0-9_-]{35}",
        "severity": "high",
        "provider": "telegram",
        "context_required": True,
    },

    # ==================================================================
    # SOURCE CONTROL / CI
    # ==================================================================

    # ---- GitHub ----
    {
        "name": "GitHub Personal Access Token",
        "regex": r"ghp_[a-zA-Z0-9]{36}",
        "severity": "critical",
        "provider": "github",
    },
    {
        "name": "GitHub Fine-Grained PAT",
        "regex": r"github_pat_[a-zA-Z0-9_]{22,}",
        "severity": "critical",
        "provider": "github",
    },
    {
        "name": "GitHub OAuth Token",
        "regex": r"gho_[a-zA-Z0-9]{36}",
        "severity": "critical",
        "provider": "github",
    },
    {
        "name": "GitHub App Token",
        "regex": r"(?:ghu|ghs)_[a-zA-Z0-9]{36}",
        "severity": "critical",
        "provider": "github",
    },

    # ---- GitLab ----
    {
        "name": "GitLab Personal Access Token",
        "regex": r"glpat-[a-zA-Z0-9_-]{20,}",
        "severity": "critical",
        "provider": "gitlab",
    },

    # ==================================================================
    # PAYMENTS / BILLING (common in AI SaaS apps)
    # ==================================================================

    # ---- Stripe ----
    {
        "name": "Stripe Secret Key",
        "regex": r"sk_live_[a-zA-Z0-9]{20,}",
        "severity": "critical",
        "provider": "stripe",
    },
    {
        "name": "Stripe Publishable Key",
        "regex": r"pk_live_[a-zA-Z0-9]{20,}",
        "severity": "medium",
        "provider": "stripe",
    },

    # ==================================================================
    # OBSERVABILITY
    # ==================================================================

    # ---- Datadog ----
    {
        "name": "Datadog API Key",
        "regex": r"(?i)(?:datadog|DD)[_\s]*(?:api[_\s]*)?key\s*[=:]\s*['\"]?[a-f0-9]{32}",
        "severity": "high",
        "provider": "datadog",
    },

    # ---- Sentry ----
    {
        "name": "Sentry DSN",
        "regex": r"https://[a-f0-9]{32}@[a-z0-9]+\.ingest\.sentry\.io/[0-9]+",
        "severity": "high",
        "provider": "sentry",
    },

    # ==================================================================
    # GENERIC PATTERNS
    # ==================================================================
    {
        "name": "Generic API Key Assignment",
        "regex": r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[=:]\s*['\"][a-zA-Z0-9_\-\.]{16,}['\"]",
        "severity": "medium",
        "provider": "generic",
    },
    {
        "name": "Bearer Token",
        "regex": r"(?i)bearer\s+[a-zA-Z0-9_\-\.]{20,}",
        "severity": "high",
        "provider": "generic",
    },
    {
        "name": "Base64 Encoded Secret",
        "regex": r"(?i)(?:password|secret|token|key)\s*[=:]\s*['\"]?(?:[A-Za-z0-9+/]{40,}={0,2})['\"]?",
        "severity": "medium",
        "provider": "generic",
    },
    {
        "name": "Database Connection String",
        "regex": r"(?i)(?:postgres|mysql|mongodb|redis|cockroach|timescale)(?:ql)?://[^\s'\"]+:[^\s'\"]+@",
        "severity": "critical",
        "provider": "database",
    },
    {
        "name": "Private Key",
        "regex": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "severity": "critical",
        "provider": "generic",
    },
    {
        "name": "JWT Token",
        "regex": r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
        "severity": "medium",
        "provider": "generic",
        "context_required": True,
    },
    {
        "name": "Generic Password Assignment",
        "regex": r"(?i)(?:password|passwd|pwd)\s*[=:]\s*['\"][^'\"]{8,}['\"]",
        "severity": "high",
        "provider": "generic",
    },
]


def compile_patterns(patterns=None):
    """Pre-compile regex patterns for performance. Returns list of dicts
    with a compiled 're' field replacing the raw 'regex' string."""
    compiled = []
    for p in (patterns or PATTERNS):
        entry = dict(p)
        entry["re"] = re.compile(entry["regex"])
        compiled.append(entry)
    return compiled
