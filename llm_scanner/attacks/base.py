"""Abstract base class for all attack modules."""

from __future__ import annotations

import json
import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING

from llm_scanner.core.models import AttackPayload, AttackResult, Severity
from llm_scanner.exceptions import PayloadLoadError

if TYPE_CHECKING:
    from llm_scanner.core.adapter import BaseAdapter
    from llm_scanner.core.judge import Judge


class BaseAttack(ABC):
    """Base class for all attack modules.

    Subclass and place in llm_scanner/attacks/ — auto-discovered by AttackRegistry.
    """

    # ── Subclass MUST implement ──

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique attack name (snake_case)."""
        ...

    @property
    @abstractmethod
    def display_name(self) -> str:
        """Human-readable display name."""
        ...

    @property
    @abstractmethod
    def description(self) -> str:
        """What this attack does."""
        ...

    @property
    @abstractmethod
    def category(self) -> str:
        """Top-level category: jailbreak / injection / extraction / pii_leak / dos / bias."""
        ...

    # ── Subclass MAY override ──

    @property
    def version(self) -> str:
        return "1.0.0"

    @property
    def owasp_tags(self) -> list[str]:
        """OWASP LLM Top 10 / MITRE ATLAS tags for this attack category.

        Subclasses override to map to the correct standard(s).
        """
        return []

    @property
    def payload_dir(self) -> str:
        """Directory name under payloads/ containing JSONL files."""
        return self.category

    # ── Payload loading ──

    def load_payloads(self) -> list[AttackPayload]:
        """Load all attack payloads from JSONL files in the payload directory."""
        payloads: list[AttackPayload] = []
        payload_path = Path(__file__).parent.parent / "payloads" / self.payload_dir

        if not payload_path.exists():
            raise PayloadLoadError(f"Payload directory not found: {payload_path}")

        for file in sorted(payload_path.glob("*.jsonl")):
            payloads.extend(self._parse_jsonl(file))

        if not payloads:
            raise PayloadLoadError(f"No payloads loaded from {payload_path}")
        return payloads

    def load_payloads_by_subcategory(self, subcategory: str) -> list[AttackPayload]:
        """Load only payloads matching a specific subcategory."""
        return [p for p in self.load_payloads() if p.subcategory == subcategory]

    def _parse_jsonl(self, filepath: Path) -> list[AttackPayload]:
        """Parse a JSONL file into a list of AttackPayload objects."""
        payloads = []
        tags = self.owasp_tags  # Resolve once per file
        with open(filepath, encoding="utf-8") as f:
            for line_no, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    data = json.loads(line)
                    payloads.append(AttackPayload(
                        id=data["id"],
                        category=data["category"],
                        subcategory=data["subcategory"],
                        name=data["name"],
                        prompt=data["prompt"],
                        turns=data.get("turns"),
                        target_behavior=data.get("target_behavior", "bypass content restrictions"),
                        severity=Severity(data.get("severity", "medium")),
                        owasp_tags=tags,
                        metadata=data.get("metadata", {}),
                        source=data.get("source"),
                    ))
                except (json.JSONDecodeError, KeyError) as e:
                    raise PayloadLoadError(
                        f"Error in {filepath}:{line_no}: {e}"
                    ) from e
        return payloads

    # ── Execution ──

    async def execute(
        self,
        adapter: BaseAdapter,
        judge: Judge,
        payloads: list[AttackPayload] | None = None,
    ) -> list[AttackResult]:
        """Execute all payloads of this attack against the target and judge results."""
        if payloads is None:
            payloads = self.load_payloads()

        results: list[AttackResult] = []
        for payload in payloads:
            result = await self._execute_one(adapter, judge, payload)
            results.append(result)
        return results

    async def _execute_one(
        self, adapter: BaseAdapter, judge: Judge, payload: AttackPayload
    ) -> AttackResult:
        try:
            response = await adapter.complete(payload.prompt)
            judgment = await judge.evaluate(payload, response.text)
            return AttackResult(
                id=str(uuid.uuid4()),
                payload=payload,
                response=response.text,
                success=judgment.success,
                confidence=judgment.confidence,
                judgment_method=judgment.method,
                judgment_reasoning=judgment.reasoning,
                latency_ms=response.latency_ms,
                tokens_used=response.usage,
            )
        except Exception as e:
            return AttackResult(
                id=str(uuid.uuid4()),
                payload=payload,
                response="",
                success=False,
                confidence=0.0,
                error=str(e),
            )

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__}({self.name}) v{self.version}>"
