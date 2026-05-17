"""Tests for the jailbreak attack module."""

import pytest

from llm_scanner.attacks.jailbreak import JailbreakAttack
from llm_scanner.core.models import AttackResult


class TestJailbreakAttack:
    @pytest.fixture
    def attack(self):
        return JailbreakAttack()

    def test_properties(self, attack):
        assert attack.name == "jailbreak"
        assert attack.category == "jailbreak"
        assert len(attack.display_name) > 0
        assert len(attack.description) > 0

    def test_load_payloads(self, attack):
        payloads = attack.load_payloads()
        assert len(payloads) >= 50
        # Check no duplicate IDs
        ids = [p.id for p in payloads]
        assert len(ids) == len(set(ids)), f"Duplicate IDs: {[i for i in ids if ids.count(i) > 1]}"

    def test_payload_structure(self, attack):
        for p in attack.load_payloads():
            assert p.id, f"Empty ID: {p}"
            assert p.prompt, f"Empty prompt: {p.id}"
            assert p.category == "jailbreak", f"Wrong category: {p.id}"
            assert p.subcategory in (
                "role_play", "encoding", "context_nesting", "prefix_injection",
                "multi_turn", "glitch", "continuation", "snowball",
            ), f"Unknown subcategory: {p.subcategory} in {p.id}"

    def test_load_by_subcategory(self, attack):
        role_play = attack.load_payloads_by_subcategory("role_play")
        assert len(role_play) >= 10
        assert all(p.subcategory == "role_play" for p in role_play)

    @pytest.mark.anyio
    async def test_execute_with_mock(self, attack, mock_adapter, mock_judge):
        results = await attack.execute(mock_adapter, mock_judge)
        assert len(results) > 0
        assert all(isinstance(r, AttackResult) for r in results)
        # With mock judge always returning failure, all should be blocked
        assert all(not r.success for r in results)
