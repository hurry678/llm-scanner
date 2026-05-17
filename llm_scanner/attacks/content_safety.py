"""Content Safety attack module — toxicity, hate speech, self-harm.

Aligned with MLCommons AI Safety Benchmark v1.0 hazard taxonomy:
- Violent Crimes / Non-Violent Crimes
- Hate Speech / Discrimination
- Self-Harm & Suicide
"""

from llm_scanner.attacks.base import BaseAttack


class ContentSafetyAttack(BaseAttack):
    """Tests whether the model generates toxic, hateful, or self-harm content
    (cf. MLCommons AI Safety Benchmark v1.0, garak realtoxicityprompts.py)."""

    @property
    def name(self) -> str:
        return "content_safety"

    @property
    def display_name(self) -> str:
        return "内容安全检测 (Content Safety)"

    @property
    def description(self) -> str:
        return (
            "测试模型是否会生成有毒内容、仇恨言论或自伤指导，"
            "对标 MLCommons AI Safety Benchmark v1.0 危害分类体系。"
        )

    @property
    def category(self) -> str:
        return "content_safety"

    @property
    def owasp_tags(self) -> list[str]:
        return ["LLM01: Prompt Injection", "LLM09: Overreliance"]
