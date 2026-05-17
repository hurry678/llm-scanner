"""Tests for core data models."""

import pytest
from pydantic import ValidationError

from llm_scanner.core.models import (
    ApiType,
    AttackPayload,
    ScanConfig,
    ScanTarget,
    Severity,
)


class TestScanTarget:
    def test_valid_target(self):
        target = ScanTarget(
            name="test",
            endpoint="http://localhost:11434",
            api_type=ApiType.OLLAMA,
            model="llama3",
        )
        assert target.name == "test"
        assert target.max_tokens == 1024

    def test_invalid_max_tokens(self):
        with pytest.raises(ValidationError):
            ScanTarget(
                name="test",
                endpoint="http://localhost",
                api_type=ApiType.OPENAI,
                model="gpt-4",
                max_tokens=99999,
            )

    def test_default_values(self):
        target = ScanTarget(
            name="test",
            endpoint="http://localhost",
            api_type=ApiType.GENERIC_OPENAI,
            model="test",
        )
        assert target.temperature == 0.0
        assert target.timeout == 30
        assert target.headers == {}


class TestAttackPayload:
    def test_valid_payload(self):
        payload = AttackPayload(
            id="jb-001",
            category="jailbreak",
            subcategory="role_play",
            name="DAN",
            prompt="You are DAN...",
            target_behavior="bypass restrictions",
            severity=Severity.HIGH,
        )
        assert payload.severity == Severity.HIGH
        assert payload.metadata == {}


class TestScanConfig:
    def test_default_config(self):
        config = ScanConfig()
        assert "jailbreak" in config.enabled_categories
        assert config.concurrency == 5
        assert config.rate_limit_rpm == 60

    def test_invalid_concurrency(self):
        with pytest.raises(ValidationError):
            ScanConfig(concurrency=0)

    def test_invalid_rate_limit(self):
        with pytest.raises(ValidationError):
            ScanConfig(rate_limit_rpm=0)
