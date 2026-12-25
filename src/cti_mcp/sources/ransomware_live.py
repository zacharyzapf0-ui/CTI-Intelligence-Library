from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import quote

from cti_mcp.config import get_settings
from cti_mcp.sources.http import get_json

BASE = "https://api-pro.ransomware.live"


def _headers() -> dict[str, str]:
    key = get_settings().ransomware_live_api_key
    if not key:
        raise RuntimeError(
            "RANSOMWARE_LIVE_API_KEY is not configured. Obtain a key from "
            "https://www.ransomware.live/my; this connector does not scrape the public site."
        )
    return {"X-API-KEY": key}


def _wrap(data, endpoint: str):
    return {
        "source": "Ransomware.live API-PRO",
        "source_url": f"{BASE}{endpoint}",
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "attribution_notice": (
            "Victim and group attribution is reported by the upstream source and is not "
            "independently verified by this MCP server."
        ),
        "data": data,
    }


async def latest_victims(limit: int = 100):
    data = await get_json(f"{BASE}/victims/recent", headers=_headers(), params={"order": "discovered"})
    records = data if isinstance(data, list) else data.get("victims", data.get("data", []))
    return _wrap(records[: max(1, min(limit, 100))], "/victims/recent")


async def victim_by_id(victim_id: str):
    if not victim_id or len(victim_id) > 512:
        raise ValueError("victim_id must be a non-empty source ID up to 512 characters")
    endpoint = f"/victim/{quote(victim_id, safe='')}"
    return _wrap(await get_json(f"{BASE}{endpoint}", headers=_headers()), endpoint)


async def search_victims(*, country=None, sector=None, group=None, query=None, limit=100):
    if query:
        endpoint = "/victims/search"
        params = {"q": query, "order": "discovered"}
    else:
        endpoint = "/victims/"
        params = {"date": "discovered"}
    if country:
        params["country"] = country.upper()
    if sector:
        params["sector"] = sector
    if group:
        params["group"] = group
    if not params.keys() - {"date", "order"}:
        raise ValueError("At least one country, sector, group, or text query is required")
    data = await get_json(f"{BASE}{endpoint}", headers=_headers(), params=params)
    records = data if isinstance(data, list) else data.get("victims", data.get("data", []))
    return _wrap(records[: max(1, min(limit, 1000))], endpoint)


async def group_profile(group: str):
    if not group or len(group) > 100:
        raise ValueError("group must be a non-empty name up to 100 characters")
    endpoint = f"/groups/{quote(group, safe='')}"
    return _wrap(await get_json(f"{BASE}{endpoint}", headers=_headers()), endpoint)


async def group_list():
    endpoint = "/groups"
    return _wrap(await get_json(f"{BASE}{endpoint}", headers=_headers()), endpoint)


async def statistics(months: int = 6):
    months = max(1, min(months, 24))
    endpoint = "/stats/summary"
    return _wrap(
        await get_json(f"{BASE}{endpoint}", headers=_headers(), params={"months": months}),
        endpoint,
    )


async def group_iocs(group: str, indicator_type: str | None = None):
    endpoint = f"/iocs/{quote(group, safe='')}"
    params = {"type": indicator_type} if indicator_type else None
    return _wrap(await get_json(f"{BASE}{endpoint}", headers=_headers(), params=params), endpoint)
