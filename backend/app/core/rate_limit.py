import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window rate limiter middleware (in-memory, with optional Redis support)."""

    def __init__(self, app, max_requests_per_minute: int = 120):
        super().__init__(app)
        self.max_requests = max_requests_per_minute
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._auth_buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._redis = None
        if settings.REDIS_ENABLED:
            try:
                import redis

                self._redis = redis.from_url(settings.REDIS_URL, decode_responses=True, socket_timeout=1.0)
                self._redis.ping()
            except Exception:
                self._redis = None

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path.endswith("/health"):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        window_start = now - 60.0

        if request.url.path.endswith(("/auth/login", "/auth/register")):
            auth_bucket = self._auth_buckets[client_ip]
            while auth_bucket and auth_bucket[0] < window_start:
                auth_bucket.popleft()
            if len(auth_bucket) >= settings.AUTH_RATE_LIMIT_REQUESTS_PER_MINUTE:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Authentication rate limit exceeded. Please retry later."},
                )
            auth_bucket.append(now)

        if self._redis is not None:
            try:
                key = f"panoptes:rl:{client_ip}"
                pipe = self._redis.pipeline()
                pipe.zremrangebyscore(key, 0, window_start)
                pipe.zadd(key, {f"{now}": now})
                pipe.zcard(key)
                pipe.expire(key, 65)
                _, _, count, _ = pipe.execute()
                if count > self.max_requests:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": "Rate limit exceeded. Please retry later."},
                    )
                return await call_next(request)
            except Exception:
                # Fall back to in-memory limiter if Redis momentarily disconnects
                pass

        bucket = self._buckets[client_ip]
        while bucket and bucket[0] < window_start:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Please retry later."},
            )

        bucket.append(now)
        return await call_next(request)
