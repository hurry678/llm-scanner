"""Tests for the scanner engine."""

import pytest

from llm_scanner.core.models import ApiType, ScanConfig, ScanTarget
from llm_scanner.core.scanner import Scanner


@pytest.fixture
def scanner():
    config = ScanConfig(
        enabled_categories=["jailbreak"],
        concurrency=1,
        rate_limit_rpm=600,
        output_formats=["json"],
        output_dir="./scan_results",
        verbose=False,
    )
    return Scanner(config)


@pytest.fixture
def target():
    return ScanTarget(
        name="Test",
        endpoint="http://localhost:11434",
        api_type=ApiType.OLLAMA,
        model="test",
    )


class TestScanner:
    @pytest.mark.anyio
    async def test_scan_with_mock(self, scanner, target, mock_adapter, mock_judge, monkeypatch):
        """Full scan flow with mocked adapter and judge."""
        # Patch the adapter factory to return our mock
        from llm_scanner.core.adapter import AdapterFactory

        def mock_create(t):
            del t
            return mock_adapter

        monkeypatch.setattr(AdapterFactory, "create", mock_create)

        # Patch the judge
        scanner.judge = mock_judge

        report = await scanner.scan(target)

        assert report.total_attacks > 0
        assert report.risk_score >= 0
        assert report.risk_score <= 100
        assert len(report.category_summaries) > 0
        assert len(report.results) == report.total_attacks
        assert report.scanner_version

    def test_progress_tracking(self, scanner):
        assert scanner.progress == (0, 0)
        scanner._total = 10
        scanner._completed = 5
        assert scanner.progress == (5, 10)

    def test_flatten_payloads(self, scanner):
        """Verify payload flattening from attack modules."""
        from llm_scanner.attacks.registry import AttackRegistry
        attacks = AttackRegistry.list_by_category("jailbreak")
        payloads = scanner._flatten_payloads(attacks)
        assert len(payloads) > 0
