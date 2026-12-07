"""Sliding-window in-memory rate limiter middleware for FastAPI."""

from collections import deque
import threading
import time
from typing import Deque, Dict, Tuple

from fastapi import Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from sentinel_server.config import get_settings


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window request rate limiter."""

    def __init__(self) -> None:
        self._buckets: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, max_requests: int, window_seconds: int) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Applies general and stricter auth-route rate limits per client IP."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if not path.startswith("/api/"):
            return await call_next(request)

        settings = get_settings()
        client_ip = request.client.host if request.client else "unknown"

        if path.startswith("/api/v1/auth/login") or path.startswith("/api/v1/auth/signup"):
            bucket_key = f"auth:{client_ip}"
            allowed, retry_after = rate_limiter.allow(
                bucket_key,
                settings.auth_rate_limit_requests,
                settings.auth_rate_limit_window_seconds,
            )
        else:
            bucket_key = f"api:{client_ip}"
            allowed, retry_after = rate_limiter.allow(
                bucket_key,
                settings.rate_limit_requests,
                settings.rate_limit_window_seconds,
            )

        if not allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Please retry shortly."},
                headers={"Retry-After": str(retry_after)},
            )

        return await call_next(request)
