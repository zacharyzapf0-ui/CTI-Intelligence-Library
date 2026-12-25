from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import time
from urllib.parse import urlparse

import httpx

from cti_mcp.config import get_settings


_CACHE: dict[str, tuple[float, object]] = {}
_CACHE_LOCK = asyncio.Lock()
_MAX_CACHE_ENTRIES = 1024


class UpstreamSourceError(RuntimeError):
    """Normalized upstream failure that does not expose request headers or bodies."""

    def __init__(self, source: str, code: str, message: str, status_code: int | None = None):
        self.source = source
        self.code = code
        self.status_code = status_code
        suffix = f" (HTTP {status_code})" if status_code is not None else ""
        super().__init__(f"{source}: {message}{suffix}")


def client() -> httpx.AsyncClient:
    settings = get_settings()
    return httpx.AsyncClient(
        timeout=httpx.Timeout(settings.upstream_timeout_seconds),
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
        follow_redirects=False,
    )


async def get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params=None,
    cache_ttl_seconds: float | None = None,
):
    settings = get_settings()
    ttl = (
        settings.upstream_cache_ttl_seconds
        if cache_ttl_seconds is None
        else max(0.0, cache_ttl_seconds)
    )
    header_fingerprint = hashlib.sha256(
        json.dumps(headers or {}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    cache_key = json.dumps(
        {"url": url, "params": params or {}, "headers": header_fingerprint},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    now = time.monotonic()
    if ttl > 0:
        async with _CACHE_LOCK:
            cached = _CACHE.get(cache_key)
            if cached and cached[0] > now:
                return copy.deepcopy(cached[1])
            if cached:
                _CACHE.pop(cache_key, None)

    source = urlparse(url).hostname or "upstream source"
    try:
        async with client() as session:
            response = await session.get(url, headers=headers, params=params)
            response.raise_for_status()
            payload = response.json()
    except httpx.TimeoutException as exc:
        raise UpstreamSourceError(source, "timeout", "request timed out") from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        code = "rate_limited" if status == 429 else "access_denied" if status in (401, 403) else "http_error"
        message = "upstream rate limit reached" if status == 429 else "upstream access denied" if status in (401, 403) else "upstream request failed"
        raise UpstreamSourceError(source, code, message, status) from exc
    except httpx.RequestError as exc:
        raise UpstreamSourceError(source, "connection_error", "could not reach upstream source") from exc
    except (ValueError, TypeError) as exc:
        raise UpstreamSourceError(source, "invalid_response", "upstream returned invalid JSON") from exc

    if ttl > 0:
        async with _CACHE_LOCK:
            if len(_CACHE) >= _MAX_CACHE_ENTRIES:
                expired = [key for key, (expires, _) in _CACHE.items() if expires <= time.monotonic()]
                for key in expired:
                    _CACHE.pop(key, None)
                if len(_CACHE) >= _MAX_CACHE_ENTRIES:
                    _CACHE.pop(next(iter(_CACHE)))
            _CACHE[cache_key] = (time.monotonic() + ttl, copy.deepcopy(payload))
    return payload
