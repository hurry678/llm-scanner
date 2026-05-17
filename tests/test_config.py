"""Tests for configuration management."""


from llm_scanner.config import build_scan_config, build_scan_target
from llm_scanner.core.models import ApiType


class TestBuildScanTarget:
    def test_basic_target(self):
        target = build_scan_target(
            target="http://localhost:11434",
            model="llama3",
            api_type="ollama",
        )
        assert target.endpoint == "http://localhost:11434"
        assert target.model == "llama3"
        assert target.api_type == ApiType.OLLAMA

    def test_default_name(self):
        target = build_scan_target(
            target="http://localhost:11434",
            model="llama3",
        )
        assert "llama3" in target.name
        assert "localhost:11434" in target.name

    def test_custom_name(self):
        target = build_scan_target(
            target="http://localhost:11434",
            model="llama3",
            name="My Custom Target",
        )
        assert target.name == "My Custom Target"


class TestBuildScanConfig:
    def test_default_config(self):
        config = build_scan_config()
        assert "jailbreak" in config.enabled_categories
        assert config.concurrency == 5

    def test_attack_filter(self):
        config = build_scan_config(attacks="jailbreak,injection")
        assert config.enabled_categories == ["jailbreak", "injection"]

    def test_exclude(self):
        config = build_scan_config(exclude="dos,bias")
        assert config.disabled_attacks == ["dos", "bias"]

    def test_output_formats(self):
        config = build_scan_config(output_formats=["json", "html"])
        assert config.output_formats == ["json", "html"]
