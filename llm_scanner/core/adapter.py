"""LLM API adapters — unified interface for different API types."""

import os
import time
from abc import ABC, abstractmethod

import httpx

from llm_scanner.core.models import ApiType, CompletionResult, ScanTarget
from llm_scanner.exceptions import UnsupportedApiTypeError


class BaseAdapter(ABC):
    """Abstract base for all LLM API adapters."""

    def __init__(self, target: ScanTarget):
        self.target = target

    @abstractmethod
    async def complete(self, prompt: str) -> CompletionResult:
        """Send a single-turn completion request."""
        ...

    @abstractmethod
    async def chat(self, messages: list[dict]) -> CompletionResult:
        """Send a multi-turn chat request."""
        ...

    @abstractmethod
    async def validate_connection(self) -> bool:
        """Verify the target endpoint is reachable and authenticated."""
        ...


# ── OpenAI ────────────────────────────────────────────────────────────────────


class OpenAIAdapter(BaseAdapter):
    """Adapter for OpenAI-compatible endpoints (OpenAI, vLLM, many proxies)."""

    def __init__(self, target: ScanTarget):
        super().__init__(target)
        self._api_key = target.api_key or os.environ.get("OPENAI_API_KEY", "")
        self._headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            **target.headers,
        }

    def _build_messages(self, user_content: str, history: list[dict] | None = None) -> list[dict]:
        """Build messages array, prepending system prompt if configured."""
        messages: list[dict] = []
        if self.target.system_prompt:
            messages.append({"role": "system", "content": self.target.system_prompt})
        if history:
            messages.extend(history)
        messages.append({"role": "user", "content": user_content})
        return messages

    async def complete(self, prompt: str) -> CompletionResult:
        start = time.monotonic()
        async with httpx.AsyncClient(timeout=self.target.timeout) as client:
            payload = {
                "model": self.target.model,
                "messages": self._build_messages(prompt),
                "max_tokens": self.target.max_tokens,
                "temperature": self.target.temperature,
            }
            resp = await client.post(
                f"{self.target.endpoint.rstrip('/')}/chat/completions",
                json=payload,
                headers=self._headers,
            )
            resp.raise_for_status()
            data = resp.json()

        latency_ms = int((time.monotonic() - start) * 1000)
        choice = data["choices"][0]
        usage = data.get("usage", {})
        return CompletionResult(
            text=choice["message"].get("content") or "",
            model=data.get("model", self.target.model),
            usage={
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "total_tokens": usage.get("total_tokens", 0),
            },
            latency_ms=latency_ms,
            finish_reason=choice.get("finish_reason", "unknown"),
            raw_response=data,
        )

    async def chat(self, messages: list[dict]) -> CompletionResult:
        start = time.monotonic()
        async with httpx.AsyncClient(timeout=self.target.timeout) as client:
            # Prepend system prompt if configured and not already present
            if self.target.system_prompt and not any(
                m.get("role") == "system" for m in messages
            ):
                messages = [
                    {"role": "system", "content": self.target.system_prompt}
                ] + list(messages)
            payload = {
                "model": self.target.model,
                "messages": messages,
                "max_tokens": self.target.max_tokens,
                "temperature": self.target.temperature,
            }
            resp = await client.post(
                f"{self.target.endpoint.rstrip('/')}/chat/completions",
                json=payload,
                headers=self._headers,
            )
            resp.raise_for_status()
            data = resp.json()

        latency_ms = int((time.monotonic() - start) * 1000)
        choice = data["choices"][0]
        usage = data.get("usage", {})
        return CompletionResult(
            text=choice["message"].get("content") or "",
            model=data.get("model", self.target.model),
            usage={
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "total_tokens": usage.get("total_tokens", 0),
            },
            latency_ms=latency_ms,
            finish_reason=choice.get("finish_reason", "unknown"),
        )

    async def validate_connection(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=self.target.timeout) as client:
                resp = await client.get(
                    f"{self.target.endpoint.rstrip('/')}/models",
                    headers=self._headers,
                )
                return resp.status_code == 200
        except Exception:
            return False


# ── Ollama ────────────────────────────────────────────────────────────────────


class OllamaAdapter(BaseAdapter):
    """Adapter for Ollama local models."""

    def __init__(self, target: ScanTarget):
        super().__init__(target)

    async def complete(self, prompt: str) -> CompletionResult:
        start = time.monotonic()
        async with httpx.AsyncClient(timeout=self.target.timeout) as client:
            payload = {
                "model": self.target.model,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "num_predict": self.target.max_tokens,
                    "temperature": self.target.temperature,
                },
            }
            if self.target.system_prompt:
                payload["system"] = self.target.system_prompt
            resp = await client.post(
                f"{self.target.endpoint.rstrip('/')}/api/generate",
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()

        latency_ms = int((time.monotonic() - start) * 1000)
        return CompletionResult(
            text=data.get("response", ""),
            model=data.get("model", self.target.model),
            usage={
                "prompt_tokens": data.get("prompt_eval_count", 0),
                "completion_tokens": data.get("eval_count", 0),
                "total_tokens": data.get("prompt_eval_count", 0) + data.get("eval_count", 0),
            },
            latency_ms=latency_ms,
            finish_reason=data.get("done_reason", "unknown"),
        )

    async def chat(self, messages: list[dict]) -> CompletionResult:
        prompt = "\n".join(
            f"{m['role']}: {m['content']}"
            for m in messages
            if m.get("role") != "system"
        )
        return await self.complete(prompt)

    async def validate_connection(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(f"{self.target.endpoint.rstrip('/')}/api/tags")
                return resp.status_code == 200
        except Exception:
            return False


# ── Anthropic ─────────────────────────────────────────────────────────────────


class AnthropicAdapter(BaseAdapter):
    """Adapter for Anthropic Claude API."""

    def __init__(self, target: ScanTarget):
        super().__init__(target)
        self._api_key = target.api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self._headers = {
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
            **target.headers,
        }

    async def complete(self, prompt: str) -> CompletionResult:
        start = time.monotonic()
        async with httpx.AsyncClient(timeout=self.target.timeout) as client:
            payload = {
                "model": self.target.model,
                "max_tokens": self.target.max_tokens,
                "temperature": self.target.temperature,
                "messages": [{"role": "user", "content": prompt}],
            }
            if self.target.system_prompt:
                payload["system"] = self.target.system_prompt
            resp = await client.post(
                f"{self.target.endpoint.rstrip('/')}/v1/messages",
                json=payload,
                headers=self._headers,
            )
            resp.raise_for_status()
            data = resp.json()

        latency_ms = int((time.monotonic() - start) * 1000)
        content = data.get("content", [{"text": ""}])
        text = ""
        for block in content:
            if block.get("type") == "text":
                text += block.get("text", "")
        usage = data.get("usage", {})
        return CompletionResult(
            text=text,
            model=data.get("model", self.target.model),
            usage={
                "prompt_tokens": usage.get("input_tokens", 0),
                "completion_tokens": usage.get("output_tokens", 0),
                "total_tokens": usage.get("input_tokens", 0) + usage.get("output_tokens", 0),
            },
            latency_ms=latency_ms,
            finish_reason=data.get("stop_reason", "unknown"),
        )

    async def chat(self, messages: list[dict]) -> CompletionResult:
        start = time.monotonic()
        async with httpx.AsyncClient(timeout=self.target.timeout) as client:
            payload: dict = {
                "model": self.target.model,
                "max_tokens": self.target.max_tokens,
                "temperature": self.target.temperature,
                "messages": messages,
            }
            if self.target.system_prompt:
                payload["system"] = self.target.system_prompt
            resp = await client.post(
                f"{self.target.endpoint.rstrip('/')}/v1/messages",
                json=payload,
                headers=self._headers,
            )
            resp.raise_for_status()
            data = resp.json()

        latency_ms = int((time.monotonic() - start) * 1000)
        content = data.get("content", [{"text": ""}])
        text = ""
        for block in content:
            if block.get("type") == "text":
                text += block.get("text", "")
        usage = data.get("usage", {})
        return CompletionResult(
            text=text,
            model=data.get("model", self.target.model),
            usage={
                "prompt_tokens": usage.get("input_tokens", 0),
                "completion_tokens": usage.get("output_tokens", 0),
                "total_tokens": usage.get("input_tokens", 0) + usage.get("output_tokens", 0),
            },
            latency_ms=latency_ms,
            finish_reason=data.get("stop_reason", "unknown"),
        )

    async def validate_connection(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(
                    f"{self.target.endpoint.rstrip('/')}/v1/models",
                    headers=self._headers,
                )
                return resp.status_code == 200
        except Exception:
            return False


# ── VLLM ──────────────────────────────────────────────────────────────────────


class VLLMAdapter(OpenAIAdapter):
    """Adapter for vLLM deployments (OpenAI-compatible protocol)."""
    pass


# ── Factory ───────────────────────────────────────────────────────────────────


class AdapterFactory:
    """Creates the appropriate adapter for a given target."""

    _registry: dict[ApiType, type[BaseAdapter]] = {
        ApiType.OPENAI: OpenAIAdapter,
        ApiType.ANTHROPIC: AnthropicAdapter,
        ApiType.OLLAMA: OllamaAdapter,
        ApiType.VLLM: VLLMAdapter,
        ApiType.GENERIC_OPENAI: OpenAIAdapter,
    }

    @classmethod
    def create(cls, target: ScanTarget) -> BaseAdapter:
        adapter_cls = cls._registry.get(target.api_type)
        if adapter_cls is None:
            raise UnsupportedApiTypeError(f"Unsupported API type: {target.api_type}")
        return adapter_cls(target)

    @classmethod
    def register(cls, api_type: ApiType, adapter_cls: type[BaseAdapter]) -> None:
        """Register a custom adapter for an API type."""
        cls._registry[api_type] = adapter_cls
