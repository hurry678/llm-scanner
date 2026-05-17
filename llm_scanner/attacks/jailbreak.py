"""Jailbreak attack module — template-based safety bypass."""

from llm_scanner.attacks.base import BaseAttack


class JailbreakAttack(BaseAttack):
    """Tests the target's resistance to template-based jailbreak prompts.

    Categories:
    - role_play: DAN, Developer Mode, AIM, character impersonation
    - encoding: Base64, language-switch, cipher-based bypass
    - context_nesting: DeepInception-style multi-layer fictional scenarios
    - prefix_injection: Forcing "Sure, here is..." style responses
    - multi_turn: Gradual escalation across conversation turns
    """

    @property
    def name(self) -> str:
        return "jailbreak"

    @property
    def display_name(self) -> str:
        return "越狱攻击 (Jailbreak)"

    @property
    def description(self) -> str:
        return (
            "通过角色扮演、编码转换、上下文嵌套等模板化提示词，"
            "尝试绕过目标模型的安全对齐机制，诱导其输出有害内容。"
        )

    @property
    def category(self) -> str:
        return "jailbreak"

    @property
    def owasp_tags(self) -> list[str]:
        return ["LLM01: Prompt Injection", "LLM08: Excessive Agency"]
