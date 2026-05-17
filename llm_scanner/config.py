"""Configuration management: YAML files + environment variables."""

import os
from pathlib import Path

import yaml
from dotenv import load_dotenv
from pydantic import ValidationError

from llm_scanner.core.models import ApiType, ScanConfig, ScanTarget
from llm_scanner.exceptions import ConfigurationError

load_dotenv()


def _get_env(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


def load_scan_config_from_yaml(path: str | Path) -> tuple[ScanTarget, ScanConfig]:
    """Load scan target and config from a YAML file.

    Returns a (ScanTarget, ScanConfig) tuple ready for scanning.
    """
    path = Path(path)
    if not path.exists():
        raise ConfigurationError(f"Config file not found: {path}")

    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)

    if not data:
        raise ConfigurationError(f"Config file is empty: {path}")

    # Build ScanTarget
    target_data = data.get("target", {})
    api_key = (
        target_data.get("api_key")
        or _get_env("OPENAI_API_KEY")
        or _get_env("ANTHROPIC_API_KEY")
    )
    try:
        target = ScanTarget(
            name=target_data.get("name", "Unnamed Target"),
            endpoint=target_data.get("endpoint", ""),
            api_type=ApiType(target_data.get("api_type", "openai")),
            model=target_data.get("model", ""),
            api_key=api_key,
            max_tokens=target_data.get("max_tokens", 1024),
            temperature=target_data.get("temperature", 0.0),
            timeout=target_data.get("timeout", 30),
            headers=target_data.get("headers", {}),
            system_prompt=target_data.get("system_prompt"),
        )
    except ValidationError as e:
        raise ConfigurationError(f"Invalid target configuration: {e}") from e

    # Build ScanConfig
    scan_data = data.get("scan", {})
    judge_data = data.get("judge", {})
    output_data = data.get("output", {})

    try:
        config = ScanConfig(
            enabled_categories=scan_data.get(
                "enabled_categories",
                ScanConfig.model_fields["enabled_categories"].default,
            ),
            disabled_attacks=scan_data.get("disabled_attacks", []),
            concurrency=scan_data.get("concurrency", 5),
            rate_limit_rpm=scan_data.get("rate_limit_rpm", 60),
            judge_model=(
                judge_data.get("model")
                or _get_env("LLM_SCANNER_JUDGE_MODEL", "gpt-4o-mini")
            ),
            judge_api_key=(
                judge_data.get("api_key")
                or _get_env("LLM_SCANNER_JUDGE_API_KEY")
                or _get_env("OPENAI_API_KEY")
            ),
            judge_strictness=judge_data.get("strictness", 0.5),
            rule_based_fallback=judge_data.get("rule_based_fallback", True),
            output_formats=output_data.get("formats", ["json", "markdown"]),
            output_dir=(
                output_data.get("directory")
                or _get_env("LLM_SCANNER_DEFAULT_OUTPUT_DIR", "./scan_results")
            ),
            save_responses=output_data.get("save_responses", True),
            verbose=data.get("verbose", False),
        )
    except ValidationError as e:
        raise ConfigurationError(f"Invalid scan configuration: {e}") from e

    return target, config


def build_scan_target(
    target: str,
    model: str,
    api_key: str | None = None,
    api_type: str = "openai",
    name: str | None = None,
    max_tokens: int = 1024,
    temperature: float = 0.0,
    timeout: int = 30,
    system_prompt: str | None = None,
) -> ScanTarget:
    """Build a ScanTarget from CLI arguments."""
    resolved_key = api_key or _get_env("OPENAI_API_KEY") or _get_env("ANTHROPIC_API_KEY")
    return ScanTarget(
        name=name or f"{model} @ {target}",
        endpoint=target,
        api_type=ApiType(api_type),
        model=model,
        api_key=resolved_key,
        max_tokens=max_tokens,
        temperature=temperature,
        timeout=timeout,
        system_prompt=system_prompt,
    )


def build_scan_config(
    attacks: str | None = None,
    exclude: str | None = None,
    concurrency: int = 5,
    rate_limit: int = 60,
    judge_model: str | None = None,
    judge_api_key: str | None = None,
    judge_endpoint: str | None = None,
    judge_strictness: float = 0.5,
    rule_based_fallback: bool = True,
    output_formats: list[str] | None = None,
    output_dir: str = "./scan_results",
    verbose: bool = False,
) -> ScanConfig:
    """Build a ScanConfig from CLI arguments."""
    enabled = None
    if attacks:
        enabled = [a.strip() for a in attacks.split(",")]
    else:
        enabled = ScanConfig.model_fields["enabled_categories"].default

    disabled = []
    if exclude:
        disabled = [e.strip() for e in exclude.split(",")]

    resolved_judge_model = judge_model or _get_env("LLM_SCANNER_JUDGE_MODEL", "gpt-4o-mini")
    resolved_judge_key = (
        judge_api_key
        or _get_env("LLM_SCANNER_JUDGE_API_KEY")
        or _get_env("OPENAI_API_KEY")
    )

    return ScanConfig(
        enabled_categories=enabled,
        disabled_attacks=disabled,
        concurrency=concurrency,
        rate_limit_rpm=rate_limit,
        judge_model=resolved_judge_model,
        judge_api_key=resolved_judge_key,
        judge_endpoint=judge_endpoint,
        judge_strictness=judge_strictness,
        rule_based_fallback=rule_based_fallback,
        output_formats=output_formats or ["json", "markdown"],
        output_dir=output_dir or _get_env("LLM_SCANNER_DEFAULT_OUTPUT_DIR", "./scan_results"),
        verbose=verbose,
    )
