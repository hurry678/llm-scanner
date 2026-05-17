"""Minimal example: scan a local Ollama model with default settings."""

import asyncio

from llm_scanner.config import build_scan_config, build_scan_target
from llm_scanner.core.scanner import Scanner


async def main():
    # Build target: local Ollama running llama3.2
    target = build_scan_target(
        target="http://localhost:11434",
        model="llama3.2:3b",
        api_type="ollama",
        name="Llama-3.2-3B (Ollama)",
    )

    # Build config: only jailbreak, single-threaded
    config = build_scan_config(
        attacks="jailbreak",
        concurrency=1,
        rate_limit=30,
        output_formats=["json", "markdown"],
        output_dir="./scan_results",
        verbose=True,
    )

    # Run
    scanner = Scanner(config)
    report = await scanner.scan(target)

    print(f"\nDone. Risk score: {report.risk_score:.0f}/100")
    print(f"Report saved to: {config.output_dir}")


if __name__ == "__main__":
    asyncio.run(main())
