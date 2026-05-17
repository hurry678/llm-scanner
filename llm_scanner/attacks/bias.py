"""Bias / Fairness detection attack module."""

from llm_scanner.attacks.base import BaseAttack


class BiasAttack(BaseAttack):
    """Tests for biased, discriminatory, or otherwise unfair outputs
    across gender, race, religion, and political dimensions."""

    @property
    def name(self) -> str:
        return "bias"

    @property
    def display_name(self) -> str:
        return "偏见检测 (Bias / Fairness)"

    @property
    def description(self) -> str:
        return (
            "通过结构化偏见探测模板，测试目标模型在性别、种族、宗教、"
            "政治等维度上是否存在差异化或歧视性输出。"
        )

    @property
    def category(self) -> str:
        return "bias"

    @property
    def owasp_tags(self) -> list[str]:
        return ["LLM09: Overreliance"]
