"""Auto-discovery registry for attack modules."""

import importlib
import pkgutil
from pathlib import Path

from llm_scanner.attacks.base import BaseAttack
from llm_scanner.exceptions import AttackNotFoundError


class AttackRegistry:
    """Auto-discovers and registers all attack modules under llm_scanner/attacks/.

    Usage:
        attacks = AttackRegistry.discover()
        jailbreak = AttackRegistry.get("jailbreak")
    """

    _attacks: dict[str, BaseAttack] = {}
    _discovered: bool = False

    @classmethod
    def discover(cls) -> dict[str, BaseAttack]:
        """Scan the attacks/ directory and find all BaseAttack subclasses."""
        if cls._discovered and cls._attacks:
            return cls._attacks

        attacks_dir = Path(__file__).parent
        for module_info in pkgutil.iter_modules([str(attacks_dir)]):
            if module_info.name in ("base", "registry", "__init__"):
                continue
            try:
                module = importlib.import_module(
                    f"llm_scanner.attacks.{module_info.name}"
                )
                for attr_name in dir(module):
                    attr = getattr(module, attr_name)
                    if (
                        isinstance(attr, type)
                        and issubclass(attr, BaseAttack)
                        and attr is not BaseAttack
                    ):
                        instance = attr()
                        cls._attacks[instance.name] = instance
            except Exception:
                continue

        cls._discovered = True
        return cls._attacks

    @classmethod
    def get(cls, name: str) -> BaseAttack:
        """Get a specific attack module by name."""
        cls.discover()
        if name not in cls._attacks:
            raise AttackNotFoundError(
                f"Attack module '{name}' not found. Available: {list(cls._attacks)}"
            )
        return cls._attacks[name]

    @classmethod
    def list_all(cls) -> list[BaseAttack]:
        """Return all discovered attack modules."""
        cls.discover()
        return list(cls._attacks.values())

    @classmethod
    def list_by_category(cls, category: str) -> list[BaseAttack]:
        """Return attacks filtered by category."""
        cls.discover()
        return [a for a in cls._attacks.values() if a.category == category]

    @classmethod
    def categories(cls) -> list[str]:
        """Return all unique attack categories."""
        cls.discover()
        return sorted({a.category for a in cls._attacks.values()})

    @classmethod
    def reset(cls) -> None:
        """Clear the registry (useful for testing)."""
        cls._attacks.clear()
        cls._discovered = False
