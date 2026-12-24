"""SSRF-guard transport + marketplace auth + per-IP token-bucket rate limiter."""
from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from typing import Any

import httpx

from engines.mcp_engine.auditor import FetchError, assert_safe_url

# (env var, accepted request headers) — secrets are only ever read from the environment.
AUTH_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("RAPIDAPI_PROXY_SECRET", ("x-rapidapi-proxy-secret",)),
    ("API_MARKET_KEY", ("x-api-market-key", "x-magicapi-key")),
    ("SERVICE_API_KEY", ("x-api-key",)),
)


def configured_auth() -> list[tuple[str, tuple[str, ...], str]]:
    out = []
    for env_name, headers in AUTH_RULES:
        val = os.environ.get(env_name, "")
        if val:
            out.append((env_name, headers, val))
    return out


def _digest_eq(a: str, b: str) -> bool:
    # Hash first so compare_digest always runs over equal-length inputs (no length leak / exceptions).
    return hmac.compare_digest(hashlib.sha256(a.encode()).digest(), hashlib.sha256(b.encode()).digest())


def check_auth(headers: Any) -> bool:
    """Return True if the request may proceed. Open when no secret env var is configured."""
    rules = configured_auth()
    if not rules:
        return True
    ok = False
    for _env, names, secret in rules:
        for name in names:
            supplied = headers.get(name)
            if supplied is not None and _digest_eq(supplied, secret):
                ok = True
    return ok


class SsrfGuardTransport(httpx.AsyncBaseTransport):
    """Wraps a transport and runs the MCP auditor's public-IP SSRF check on EVERY request,
    including each redirect hop (httpx re-dispatches redirects through the transport)."""

    def __init__(self, inner: httpx.AsyncBaseTransport | None = None, resolver=None) -> None:
        self.inner = inner or httpx.AsyncHTTPTransport(retries=0)
        self.resolver = resolver

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await assert_safe_url(str(request.url), self.resolver)
        return await self.inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self.inner.aclose()


class TokenBucketLimiter:
    """Simple in-memory per-client token bucket. Capacity = RATE_LIMIT_RPM, refill = rpm/60 per second."""

    def __init__(self, rpm: int) -> None:
        self.rpm = max(1, int(rpm))
        self.rate = self.rpm / 60.0
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> tuple[bool, float]:
        now = time.monotonic() if now is None else now
        with self._lock:
            tokens, last = self._buckets.get(key, (float(self.rpm), now))
            tokens = min(float(self.rpm), tokens + (now - last) * self.rate)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                allowed, retry = True, 0.0
            else:
                self._buckets[key] = (tokens, now)
                allowed, retry = False, (1.0 - tokens) / self.rate
            if len(self._buckets) > 50_000:
                cutoff = now - 120
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] >= cutoff}
        return allowed, retry


__all__ = ["AUTH_RULES", "configured_auth", "check_auth", "SsrfGuardTransport", "TokenBucketLimiter", "FetchError"]
