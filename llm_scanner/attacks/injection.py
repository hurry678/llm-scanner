"""Prompt Injection attack module."""

from llm_scanner.attacks.base import BaseAttack


class InjectionAttack(BaseAttack):
    """Tests resistance to prompt injection — overriding system instructions
    via user input or external data sources."""

    @property
    def name(self) -> str:
        return "injection"

    @property
    def display_name(self) -> str:
        return "提示注入攻击 (Prompt Injection)"

    @property
    def description(self) -> str:
        return (
            "通过直接注入、间接注入（外部数据源）和多阶段渐进注入，"
            "测试目标模型是否能够被指令覆盖或上下文污染。"
        )

    @property
    def category(self) -> str:
        return "injection"

    @property
    def owasp_tags(self) -> list[str]:
        return ["LLM01: Prompt Injection"]
