"""Example Python file with intentional security issues for testing."""

import openai

# Bad practice - hardcoded key
client = openai.OpenAI(api_key="sk-proj-fake1234567890abcdefghijklmnop")

# Also bad - assigning secret to a variable
ANTHROPIC_KEY = "sk-ant-fake1234567890abcdefghijklmn"

# This is fine - using environment variable
import os
safe_key = os.environ.get("OPENAI_API_KEY")
also_safe = os.getenv("ANTHROPIC_API_KEY")

# Bad - database connection string with credentials
db_url = "postgres://user:p4ssw0rd@db.internal.company.com:5432/production"

# Bad - AWS keys
aws_access = "AKIAIOSFODNN7EXAMPLE"

# Fine - placeholder
placeholder_key = "your-api-key-here"

# Fine - loaded from config
config_key = settings.API_KEY
