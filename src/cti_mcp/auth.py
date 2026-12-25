from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import time
from collections import deque

from starlette.responses import JSONResponse


class BearerKeyMiddleware:
    """Bearer-key gate with a per-key in-process request limit."""

    def __init__(
        self,
        app,
        valid_keys: frozenset[str],
        max_requests_per_minute: int = 120,
    ):
        self.app = app
        self.valid_keys = valid_keys
        self.max_requests_per_minute = max(1, max_requests_per_minute)
        self.requests: dict[str, deque[float]] = {}
        self.lock = asyncio.Lock()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path == "/healthz" and scope.get("method") == "GET":
            await self.app(scope, receive, send)
            return

        if not self.valid_keys:
            response = JSONResponse(
                {"error": "HTTP authentication is not configured"},
                status_code=503,
            )
            await response(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        scheme, _, supplied = authorization.partition(" ")
        supplied = supplied.strip()
        valid = scheme.lower() == "bearer" and bool(supplied) and any(
            hmac.compare_digest(supplied, key) for key in self.valid_keys
        )
        if not valid:
            response = JSONResponse(
                {"error": "A valid bearer token is required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        fingerprint = hashlib.sha256(supplied.encode("utf-8")).hexdigest()
        now = time.monotonic()
        cutoff = now - 60.0
        async with self.lock:
            recent = self.requests.setdefault(fingerprint, deque())
            while recent and recent[0] <= cutoff:
                recent.popleft()
            if len(recent) >= self.max_requests_per_minute:
                retry_after = max(1, math.ceil(60.0 - (now - recent[0])))
                limited = True
            else:
                recent.append(now)
                retry_after = 0
                limited = False

        if limited:
            response = JSONResponse(
                {"error": "Request rate limit exceeded", "retry_after_seconds": retry_after},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
