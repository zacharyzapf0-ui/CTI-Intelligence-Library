from __future__ import annotations

import httpx

from cti_mcp.config import get_settings


def client() -> httpx.AsyncClient:
    settings = get_settings()
    return httpx.AsyncClient(
        timeout=httpx.Timeout(settings.upstream_timeout_seconds),
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
        follow_redirects=False,
    )


async def get_json(url: str, *, headers: dict[str, str] | None = None, params=None):
    async with client() as session:
        response = await session.get(url, headers=headers, params=params)
        response.raise_for_status()
        return response.json()
