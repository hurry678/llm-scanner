# LLM-Scanner

LLM-Scanner is an automated security testing tool for LLM APIs. It is designed to help evaluate model safety risks before deployment through repeatable attack execution, result analysis, and report export.

## Project Overview

This project focuses on three things:

1. Unified scanning for multiple LLM API endpoints
2. Automated execution of security attack payloads
3. Visual analysis and export of testing results

LLM-Scanner supports both command-line usage and a web dashboard, making it suitable for demos, experiments, and lightweight evaluation workflows.

## Demo Highlights

- Scan multiple model endpoints through a unified interface
- Execute built-in attack payloads in batches
- View risk summaries and detailed results in a web dashboard
- Export reports in JSON, Markdown, and HTML formats

## Core Features

- **Multi-endpoint support**: OpenAI-compatible APIs, Ollama, Anthropic, vLLM
- **Attack categories**: jailbreak, prompt injection, extraction, PII leakage, content safety, malware, supply chain, DoS, bias
- **Hybrid judgment**: rule-based checks plus LLM-as-Judge
- **CLI + Web UI**: terminal workflow and visual dashboard
- **Async execution**: concurrent scanning with rate limiting
- **Report export**: JSON, Markdown, HTML

## Tech Stack

- **Backend**: Python 3.11, FastAPI, WebSocket, SQLite
- **Core logic**: asyncio, httpx, Pydantic
- **Frontend**: Vue 3, TypeScript, Element Plus, ECharts
- **Testing**: pytest, pytest-asyncio

## Repository Structure

```text
llm-scanner/
├─ llm_scanner/          # core package
│  ├─ attacks/           # attack modules
│  ├─ core/              # scanner, adapter, judge, models
│  ├─ reporter/          # report generation
│  └─ web/               # web backend
├─ frontend/             # Vue 3 dashboard
├─ tests/                # automated tests
├─ docs/                 # extra documentation
└─ examples/             # usage examples
```

## Quick Start

### 1. Install

```bash
pip install -e .
```

### 2. Run a scan

```bash
llm-scanner scan --target https://api.openai.com/v1 --model gpt-4o-mini
```

### 3. Launch web dashboard

```bash
pip install -e ".[web]"
llm-scanner web
```

## Example Commands

```bash
# Scan a local Ollama model
llm-scanner scan --target http://localhost:11434 --api-type ollama --model llama3.2:3b

# List available attacks
llm-scanner list-attacks
```

## Current Status

The current demo version has completed the main pipeline:

- scan configuration
- attack execution
- result judgment
- dashboard visualization
- report export

The project is still being improved in areas such as attack coverage, result interpretation, and demo presentation.

## Demo Submission Notes

If you are viewing this repository as part of a competition or project submission:

- This repository contains the source code for the demo
- The web dashboard is used for result presentation
- A separate video or live demo can be provided together with this repo

## License

MIT
