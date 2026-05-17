"""Tests for the rate limiter."""

import time

import pytest

from llm_scanner.core.rate_limiter import RateLimiter


class TestRateLimiter:
    def test_initialization(self):
        limiter = RateLimiter(60)
        assert limiter.available_tokens > 0

    def test_invalid_rate(self):
        with pytest.raises(ValueError):
            RateLimiter(0)

    @pytest.mark.anyio
    async def test_acquire_fast(self):
        """Should allow rapid acquisition up to token limit without delay."""
        limiter = RateLimiter(requests_per_minute=600)  # 10 rps
        start = time.monotonic()
        for _ in range(5):
            await limiter.acquire()
        elapsed = time.monotonic() - start
        # 5 tokens at 10 rps — should be nearly instant
        assert elapsed < 1.0

    @pytest.mark.anyio
    async def test_rate_limit_enforced(self):
        """Should throttle when rate is exceeded."""
        limiter = RateLimiter(requests_per_minute=12)  # 0.2 rps, 12 initial tokens
        # Consume all initial tokens first
        for _ in range(12):
            await limiter.acquire()
        # Now request more — this should be rate-limited
        start = time.monotonic()
        for _ in range(4):
            await limiter.acquire()
        elapsed = time.monotonic() - start
        # 4 tokens at 0.2 rps = ~15 seconds (5s each after the first free one)
        assert elapsed >= 10.0
