"""Token-bucket rate limiter for respecting API rate limits."""

import asyncio
import time


class RateLimiter:
    """Token-bucket algorithm rate limiter.

    Ensures we don't exceed the target API's rate limit. Tokens refill at a
    constant rate and each request consumes one token.
    """

    def __init__(self, requests_per_minute: int):
        if requests_per_minute < 1:
            raise ValueError("requests_per_minute must be >= 1")
        self.rate = requests_per_minute / 60.0
        self.tokens = float(requests_per_minute)
        self.max_tokens = float(requests_per_minute)
        self.last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    @property
    def available_tokens(self) -> float:
        """Current number of available tokens (for monitoring)."""
        now = time.monotonic()
        elapsed = now - self.last_refill
        return min(self.max_tokens, self.tokens + elapsed * self.rate)

    async def acquire(self) -> None:
        """Acquire one token, waiting if necessary."""
        async with self._lock:
            self._refill()
            if self.tokens < 1:
                wait = (1 - self.tokens) / self.rate
                await asyncio.sleep(wait)
                self._refill()
            self.tokens -= 1

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self.last_refill
        self.tokens = min(self.max_tokens, self.tokens + elapsed * self.rate)
        self.last_refill = now
