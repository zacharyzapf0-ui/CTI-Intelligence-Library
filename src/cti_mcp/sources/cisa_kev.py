from __future__ import annotations

from datetime import datetime, timezone

from cti_mcp.sources.http import get_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


async def load_kev():
    payload = await get_json(KEV_URL)
    return payload.get("vulnerabilities", [])


async def search_kev(query: str = "", limit: int = 50):
    rows = await load_kev()
    needle = query.casefold().strip()
    if needle:
        rows = [
            row for row in rows
            if needle in " ".join(str(value) for value in row.values()).casefold()
        ]
    return {
        "source": "CISA Known Exploited Vulnerabilities Catalog",
        "source_url": KEV_URL,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "catalog_version": "upstream",
        "count": len(rows),
        "data": rows[: max(1, min(limit, 200))],
    }


async def get_kev_by_cve(cve_id: str):
    normalized = cve_id.upper().strip()
    if not normalized.startswith("CVE-") or len(normalized) > 32:
        raise ValueError("Provide a valid-looking CVE identifier, e.g. CVE-2024-3400")
    rows = await load_kev()
    match = next((row for row in rows if row.get("cveID", "").upper() == normalized), None)
    return {
        "source": "CISA Known Exploited Vulnerabilities Catalog",
        "source_url": KEV_URL,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "data": match,
    }
