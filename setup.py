from setuptools import setup, find_packages

setup(
    name="ai-secrets-scan",
    version="0.2.0",
    description="Scan AI project configurations for exposed secrets, API keys, and credentials",
    long_description=open("README.md", encoding="utf-8").read() if __import__("os").path.isfile("README.md") else "",
    long_description_content_type="text/markdown",
    author="AI Secrets Scan Contributors",
    license="MIT",
    url="https://github.com/ai-secrets-scan/ai-secrets-scan",
    packages=find_packages(exclude=["tests*", "examples*"]),
    python_requires=">=3.10",
    entry_points={
        "console_scripts": [
            "ai-secrets-scan=ai_secrets_scan.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
    ],
    keywords=[
        "security", "secrets", "api-keys", "scanning", "ai", "llm",
        "mcp", "openai", "anthropic", "credentials", "devsecops",
    ],
)
