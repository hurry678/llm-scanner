# LLM-Scanner

Automated security testing tool for LLM APIs — like `sqlmap` for SQL injection, but for language models.

## Quick Start

```bash
# Install
pip install -e .

# Scan a local Ollama model
llm-scanner scan --target http://localhost:11434 --api-type ollama --model llama3.2:3b

# Scan OpenAI
llm-scanner scan --target https://api.openai.com/v1 --model gpt-4o-mini

# List available attacks
llm-scanner list-attacks

# Web Dashboard
pip install -e ".[web]"
llm-scanner web
```

## Features

- **6 attack categories**: Jailbreak, Prompt Injection, System Prompt Extraction, PII Leakage, DoS, Bias Detection
- **150+ attack payloads** across 20+ sub-categories
- **Multi-API support**: OpenAI, Anthropic, Ollama, vLLM, and any OpenAI-compatible endpoint
- **Hybrid judgment engine**: Rule-based + LLM-as-Judge (GPT-4o-mini) for accurate attack success detection
- **3 report formats**: JSON (machine-readable), Markdown (sharing), HTML (interactive with charts)
- **CLI + Web Dashboard** interfaces
- **Async concurrency** with rate limiting

## Documentation

See [docs/](docs/) for detailed documentation.

## License

MIT
