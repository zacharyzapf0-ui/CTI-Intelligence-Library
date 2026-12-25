from __future__ import annotations

from datetime import datetime, timezone

from cti_mcp.sources.http import get_json

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
_CACHE: dict | None = None


async def _objects():
    global _CACHE
    if _CACHE is None:
        payload = await get_json(ATTACK_URL)
        _CACHE = payload.get("objects", [])
    return _CACHE


def _record(obj):
    return {
        "id": obj.get("id"),
        "external_id": next(
            (
                ref.get("external_id")
                for ref in obj.get("external_references", [])
                if ref.get("source_name") == "mitre-attack"
            ),
            None,
        ),
        "name": obj.get("name"),
        "description": obj.get("description"),
        "url": next(
            (
                ref.get("url")
                for ref in obj.get("external_references", [])
                if ref.get("source_name") == "mitre-attack"
            ),
            None,
        ),
        "modified": obj.get("modified"),
        "revoked": obj.get("revoked", False),
        "deprecated": obj.get("x_mitre_deprecated", False),
        "platforms": obj.get("x_mitre_platforms", []),
        "kill_chain_phases": obj.get("kill_chain_phases", []),
        "aliases": obj.get("aliases", []),
    }


async def search_techniques(query: str, limit: int = 25):
    needle = query.casefold().strip()
    if not needle:
        raise ValueError("query is required")
    objects = await _objects()
    matches = [
        _record(obj)
        for obj in objects
        if obj.get("type") == "attack-pattern"
        and not obj.get("revoked")
        and (
            needle in obj.get("name", "").casefold()
            or needle in obj.get("description", "").casefold()
            or needle in str(obj.get("external_references", [])).casefold()
        )
    ]
    return {
        "source": "MITRE ATT&CK Enterprise STIX 2.1",
        "source_url": ATTACK_URL,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "count": len(matches),
        "data": matches[: max(1, min(limit, 100))],
    }


async def get_technique(technique_id: str):
    wanted = technique_id.upper().strip()
    objects = await _objects()
    match = next(
        (
            obj for obj in objects
            if obj.get("type") == "attack-pattern"
            and any(
                ref.get("source_name") == "mitre-attack"
                and ref.get("external_id", "").upper() == wanted
                for ref in obj.get("external_references", [])
            )
        ),
        None,
    )
    return {
        "source": "MITRE ATT&CK Enterprise STIX 2.1",
        "source_url": ATTACK_URL,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "data": _record(match) if match else None,
    }


async def search_groups(query: str, limit: int = 25):
    needle = query.casefold().strip()
    if not needle:
        raise ValueError("query is required")
    objects = await _objects()
    matches = [
        _record(obj)
        for obj in objects
        if obj.get("type") == "intrusion-set"
        and not obj.get("revoked")
        and (
            needle in obj.get("name", "").casefold()
            or needle in obj.get("description", "").casefold()
            or any(needle in alias.casefold() for alias in obj.get("aliases", []))
        )
    ]
    return {
        "source": "MITRE ATT&CK Enterprise STIX 2.1",
        "source_url": ATTACK_URL,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "count": len(matches),
        "data": matches[: max(1, min(limit, 100))],
    }
