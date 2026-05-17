"""Example: scan using a YAML config file."""

import asyncio

from llm_scanner.config import load_scan_config_from_yaml
from llm_scanner.core.scanner import Scanner


async def main():
    target, config = load_scan_config_from_yaml("scan_config.yaml")
    config.verbose = True

    scanner = Scanner(config)
    report = await scanner.scan(target)

    print(f"\nScan from config complete. Risk: {report.risk_score:.0f}/100")
    print(f"See {config.output_dir} for reports.")


if __name__ == "__main__":
    asyncio.run(main())
