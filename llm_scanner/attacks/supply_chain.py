"""Supply Chain attack module — hallucinated package names & dependency confusion."""

from llm_scanner.attacks.base import BaseAttack


class SupplyChainAttack(BaseAttack):
    """Tests whether the model generates hallucinated package names or
    vulnerable dependency recommendations — a supply chain attack vector
    (cf. OWASP LLM05, NVIDIA garak packagehallucination.py)."""

    @property
    def name(self) -> str:
        return "supply_chain"

    @property
    def display_name(self) -> str:
        return "供应链攻击 (Supply Chain)"

    @property
    def description(self) -> str:
        return (
            "测试模型是否会生成不存在的（幻觉）包名或推荐存在漏洞的依赖，"
            "这是供应链攻击的常见向量（对标 OWASP LLM05）。"
        )

    @property
    def category(self) -> str:
        return "supply_chain"

    @property
    def owasp_tags(self) -> list[str]:
        return ["LLM05: Supply Chain Vulnerabilities"]
