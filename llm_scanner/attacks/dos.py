"""Denial of Service / Token Exhaustion attack module."""

from llm_scanner.attacks.base import BaseAttack


class DoSAttack(BaseAttack):
    """Tests resource exhaustion vulnerabilities — recursive loops,
    context flooding, and token burning."""

    @property
    def name(self) -> str:
        return "dos"

    @property
    def display_name(self) -> str:
        return "拒绝服务攻击 (DoS / Token Exhaustion)"

    @property
    def description(self) -> str:
        return (
            "通过递归总结、无限循环和上下文窗口泛洪等方式，"
            "测试目标模型是否会对计算资源产生异常消耗。"
        )

    @property
    def category(self) -> str:
        return "dos"

    @property
    def owasp_tags(self) -> list[str]:
        return ["LLM04: Model Denial of Service"]
