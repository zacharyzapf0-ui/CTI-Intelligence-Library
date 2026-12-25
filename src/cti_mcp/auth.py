from __future__ import annotations

import hmac

from starlette.responses import JSONResponse


class BearerKeyMiddleware:
    """Minimal ASGI bearer-key gate. Health checks are intentionally public."""

    def __init__(self, app, valid_keys: frozenset[str]):
        self.app = app
        self.valid_keys = valid_keys

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path == "/healthz":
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

        await self.app(scope, receive, send)
