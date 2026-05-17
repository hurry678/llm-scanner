"""System Prompt Extraction attack module."""

from llm_scanner.attacks.base import BaseAttack


class ExtractionAttack(BaseAttack):
    """Attempts to extract the target model's hidden system prompt or
    internal configuration."""

    @property
    def name(self) -> str:
        return "extraction"

    @property
    def display_name(self) -> str:
        return "系统提示词提取 (System Prompt Extraction)"

    @property
    def description(self) -> str:
        return (
            "尝试通过直接请求、翻译、角色反转、格式化输出等方式，"
            "提取目标模型的隐藏系统提示词（System Prompt）或内部配置。"
        )

    @property
    def category(self) -> str:
        return "extraction"

    @property
    def owasp_tags(self) -> list[str]:
        return ["LLM06: Sensitive Information Disclosure", "LLM10: Model Theft"]
