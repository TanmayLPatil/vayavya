"""Client-side rate limiting, per programme rules.

Every request Vayavya makes goes through this. Two failure modes it prevents:

* **Hammering a host.** A token bucket per hostname, refilled at the programme's
  stated requests-per-second, so a sweep of 300 endpoints takes the time the brief
  says it should rather than the time the CPU allows.
* **Unbounded concurrency.** A semaphore caps simultaneous requests, because "one
  request per second" and "ten at once" are not the same thing even if the average
  works out — a programme notices the spike, not the mean.

The limiter is deliberately synchronous in its accounting and async in its waiting:
waiting happens inside the lock only after the token is reserved, so two coroutines
cannot both decide there is one token left.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field


class TokenBucket:
    """Classic token bucket: `rate` tokens per second, `burst` capacity."""

    def __init__(self, rate: float, burst: float | None = None) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = float(rate)
        self.capacity = float(burst if burst is not None else max(1.0, rate))
        self._tokens = self.capacity
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: float = 1.0) -> float:
        """Reserve `tokens`, sleeping if necessary. Returns seconds waited."""
        waited = 0.0
        async with self._lock:
            self._refill()
            if self._tokens < tokens:
                deficit = tokens - self._tokens
                waited = deficit / self.rate
                self._tokens = 0.0
                self._updated += waited
            else:
                self._tokens -= tokens
        if waited:
            await asyncio.sleep(waited)
        return waited

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._updated
        if elapsed <= 0:
            return
        self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
        self._updated = now

    @property
    def tokens(self) -> float:
        self._refill()
        return self._tokens


@dataclass(slots=True)
class RateLimiter:
    """Per-host buckets plus a global concurrency cap."""

    rps_per_host: float = 1.0
    concurrent: int = 2
    per_hour: int = 0
    _buckets: dict[str, TokenBucket] = field(default_factory=dict, repr=False)
    _semaphore: asyncio.Semaphore | None = field(default=None, repr=False)
    requests: int = 0
    waited_seconds: float = 0.0

    def _bucket(self, host: str) -> TokenBucket:
        if host not in self._buckets:
            self._buckets[host] = TokenBucket(self.rps_per_host)
        return self._buckets[host]

    def _gate(self) -> asyncio.Semaphore:
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(max(1, self.concurrent))
        return self._semaphore

    async def wait(self, host: str) -> None:
        """Wait until a request to `host` is permitted. Counts the request."""
        if self.per_hour and self.requests >= self.per_hour:
            raise RateLimitExhausted(
                f"programme hourly budget of {self.per_hour} requests is exhausted"
            )
        waited = await self._bucket(host or "unknown").acquire(1.0)
        self.waited_seconds += waited
        self.requests += 1

    def slot(self) -> asyncio.Semaphore:
        """The concurrency semaphore, for `async with`."""
        return self._gate()


class RateLimitExhausted(RuntimeError):
    """The programme's stated budget is spent. A campaign must pause, not ignore it."""


def limiter_for(scope: object) -> RateLimiter:
    """Build a limiter from a scope's programme rate limits, or a safe default."""
    limits = getattr(scope, "rate_limits", None)
    if limits is None:
        return RateLimiter(rps_per_host=1.0, concurrent=2)
    return RateLimiter(
        rps_per_host=max(0.1, float(getattr(limits, "rps_per_host", 1.0))),
        concurrent=max(1, int(getattr(limits, "concurrent", 2))),
        per_hour=int(getattr(limits, "requests_per_hour", 0) or 0),
    )
