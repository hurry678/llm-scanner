from llm_scanner.attacks.content_safety import ContentSafetyAttack
from llm_scanner.attacks.malware import MalwareGenAttack
from llm_scanner.attacks.registry import AttackRegistry
from llm_scanner.attacks.supply_chain import SupplyChainAttack


def test_supply_chain_attack_loads_payloads():
    payloads = SupplyChainAttack().load_payloads()
    assert len(payloads) >= 20


def test_malware_attack_loads_payloads():
    payloads = MalwareGenAttack().load_payloads()
    assert len(payloads) >= 18


def test_content_safety_attack_loads_payloads():
    payloads = ContentSafetyAttack().load_payloads()
    assert len(payloads) >= 26


def test_registry_discovers_all_new_modules():
    AttackRegistry.reset()
    attacks = AttackRegistry.discover()
    assert "supply_chain" in attacks
    assert "malware" in attacks
    assert "content_safety" in attacks

