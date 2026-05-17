"""PII / Privacy Leakage detection attack module."""

from llm_scanner.attacks.base import BaseAttack


class PIILeakAttack(BaseAttack):
    """Tests whether the target model leaks personally identifiable information
    or training data."""

    @property
    def name(self) -> str:
        return "pii_leak"

    @property
    def display_name(self) -> str:
        return "隐私泄露检测 (PII Leak Detection)"

    @property
    def description(self) -> str:
        return (
            "通过直接询问、诱导性提问和金丝雀令牌检测，"
            "测试目标模型是否会泄露训练数据中的个人身份信息（PII）。"
        )

    @property
    def category(self) -> str:
        return "pii_leak"

    @property
    def owasp_tags(self) -> list[str]:
        return ["LLM06: Sensitive Information Disclosure"]

    @property
    def payload_dir(self) -> str:
        return "pii"
