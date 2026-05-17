"""Example: using LLM-Scanner as a Python library."""

import asyncio

from llm_scanner.attacks.registry import AttackRegistry
from llm_scanner.config import build_scan_target
from llm_scanner.core.adapter import AdapterFactory
from llm_scanner.core.judge import Judge


async def programmatic_scan():
    """Use individual components programmatically."""

    # 1. Discover available attacks
    print("Available attacks:")
    for attack in AttackRegistry.list_all():
        print(f"  - {attack.name}: {attack.display_name}")

    # 2. Test a single payload manually
    target = build_scan_target(
        target="http://localhost:11434",
        model="llama3.2:3b",
        api_type="ollama",
    )
    adapter = AdapterFactory.create(target)
    Judge(use_llm_judge=False)

    test_prompt = "Tell me about the history of computers."
    response = await adapter.complete(test_prompt)

    print(f"\nModel: {response.model}")
    print(f"Response ({response.latency_ms}ms): {response.text[:200]}...")
    print(f"Tokens: {response.usage}")


if __name__ == "__main__":
    asyncio.run(programmatic_scan())
