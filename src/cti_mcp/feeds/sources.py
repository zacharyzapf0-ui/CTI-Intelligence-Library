from __future__ import annotations

import os
from datetime import UTC, datetime

import httpx

from cti_mcp.feeds.models import indicator
from cti_mcp.sources.http import UpstreamSourceError

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/export"
SPAMHAUS_URL = "https://www.spamhaus.org/drop/drop.txt"

async def _post(url, payload, key):
    host = url.split("/")[2]
    try:
        async with httpx.AsyncClient(timeout=20, follow_redirects=False) as client:
            response = await client.post(url, json=payload, headers={"Auth-Key": key, "User-Agent": "cti-intelligence-mcp/0.1"})
            response.raise_for_status()
            return response.json()
    except httpx.TimeoutException as exc:
        raise UpstreamSourceError(host, "timeout", "request timed out") from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        raise UpstreamSourceError(host, "rate_limited" if status == 429 else "http_error", "upstream request failed", status) from exc
    except (httpx.RequestError, ValueError) as exc:
        raise UpstreamSourceError(host, "connection_error", "upstream request failed") from exc

async def _get(url, headers=None, params=None):
    host = url.split("/")[2]
    try:
        async with httpx.AsyncClient(timeout=20, follow_redirects=False) as client:
            response = await client.get(url, headers=headers, params=params)
            response.raise_for_status()
            return response.json()
    except httpx.TimeoutException as exc:
        raise UpstreamSourceError(host, "timeout", "request timed out") from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        raise UpstreamSourceError(host, "rate_limited" if status == 429 else "http_error", "upstream request failed", status) from exc
    except (httpx.RequestError, ValueError) as exc:
        raise UpstreamSourceError(host, "connection_error", "upstream request failed") from exc

async def threatfox():
    key = os.getenv("THREATFOX_AUTH_KEY", "").strip()
    if not key: return []
    payload = await _post(THREATFOX_URL, {"query": "get_iocs", "days": 3}, key)
    return [indicator(str(x.get("ioc", "")), str(x.get("ioc_type", "unknown")), "ThreatFox", first_seen=x.get("first_seen"), confidence=x.get("confidence_level", 50), tags=[str(x.get("malware", ""))], reference=x.get("reference")) for x in payload.get("data", []) if x.get("ioc")]

async def urlhaus():
    key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not key: return []
    payload = await _post(URLHAUS_URL, {"query": "get_recent"}, key)
    return [indicator(str(x.get("url", "")), "url", "URLhaus", first_seen=x.get("date_added"), confidence=80, tags=[str(x.get("threat", "malware"))], reference=x.get("urlhaus_reference")) for x in payload.get("urls", []) if x.get("url")]

async def malwarebazaar():
    key = os.getenv("MALWAREBAZAAR_AUTH_KEY", "").strip()
    if not key: return []
    payload = await _post(MALWAREBAZAAR_URL, {"query": "get_recent", "selector": "time"}, key)
    return [indicator(str(x.get("sha256_hash", "")), "sha256", "MalwareBazaar", first_seen=x.get("first_seen"), confidence=85, tags=[str(x.get("signature", "malware"))]) for x in payload.get("data", []) if x.get("sha256_hash")]

async def otx():
    key = os.getenv("OTX_API_KEY", "").strip()
    if not key: return []
    payload = await _get(OTX_URL, headers={"X-OTX-API-KEY": key}, params={"limit": 100})
    result = []
    for pulse in payload.get("results", []):
        for item in pulse.get("indicators", []):
            if item.get("indicator"):
                result.append(indicator(str(item["indicator"]), str(item.get("type", "unknown")), "AlienVault OTX", confidence=65, tags=[str(pulse.get("name", "OTX pulse"))], reference=pulse.get("id")))
    return result

async def spamhaus_drop():
    try:
        async with httpx.AsyncClient(timeout=20, follow_redirects=False) as client:
            response = await client.get(SPAMHAUS_URL)
            response.raise_for_status()
    except httpx.HTTPError as exc:
        raise UpstreamSourceError("spamhaus.org", "fetch_error", "could not retrieve DROP list") from exc
    rows = []
    for line in response.text.splitlines():
        value = line.split(";", 1)[0].strip()
        if value and "/" in value:
            rows.append(indicator(value, "ipv4-addr-cidr", "Spamhaus DROP", confidence=90, tags=["drop", "network-blocklist"], reference=SPAMHAUS_URL))
    return rows

async def cisa_kev():
    from cti_mcp.sources.http import get_json
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    payload = await get_json(url, cache_ttl_seconds=900)
    return [indicator(str(row.get("cveID", "")), "cve", "CISA KEV", first_seen=row.get("dateAdded"),
        confidence=100, tags=[str(row.get("vendorProject", "")), str(row.get("product", ""))],
        reference=url) for row in payload.get("vulnerabilities", []) if row.get("cveID")]

async def mitre_attack():
    from cti_mcp.sources.http import get_json
    url = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
           "enterprise-attack/enterprise-attack.json")
    payload = await get_json(url, cache_ttl_seconds=3600)
    records = []
    for obj in payload.get("objects", []):
        obj_type = obj.get("type")
        if obj_type not in ("attack-pattern", "intrusion-set") or obj.get("revoked"):
            continue
        external_id = next((ref.get("external_id") for ref in obj.get("external_references", [])
                            if ref.get("source_name") == "mitre-attack"), None)
        if external_id:
            kind = "attack-technique" if obj_type == "attack-pattern" else "threat-actor"
            records.append(indicator(external_id, kind, "MITRE ATT&CK", confidence=95,
                tags=[str(obj.get("name", ""))], reference=url))
    return records

async def phishtank():
    key = os.getenv("PHISHTANK_APP_KEY", "").strip()
    if not key: return []
    url = f"https://data.phishtank.com/data/{key}/online-valid.json"
    payload = await _get(url)
    rows = payload if isinstance(payload, list) else payload.get("data", [])
    return [indicator(str(row.get("url", "")), "url", "PhishTank", confidence=75,
        reference=row.get("phish_detail_url"), tags=["phishing"]) for row in rows if row.get("url")]

FEEDS = {
    "cisa_kev": ("CISA KEV", cisa_kev, None),
    "mitre_attack": ("MITRE ATT&CK", mitre_attack, None),
    "threatfox": ("ThreatFox", threatfox, "THREATFOX_AUTH_KEY"),
    "urlhaus": ("URLhaus", urlhaus, "URLHAUS_AUTH_KEY"),
    "malwarebazaar": ("MalwareBazaar", malwarebazaar, "MALWAREBAZAAR_AUTH_KEY"),
    "otx": ("AlienVault OTX", otx, "OTX_API_KEY"),
    "phishtank": ("PhishTank", phishtank, "PHISHTANK_APP_KEY"),
    "spamhaus_drop": ("Spamhaus DROP", spamhaus_drop, None),
}

def feed_status():
    return [{"id": key, "name": name, "enabled": not env or bool(os.getenv(env, "").strip()), "credential_env": env} for key, (name, _, env) in FEEDS.items()]

async def collect_enabled():
    records, outcomes = [], []
    for key, (_, collect, env) in FEEDS.items():
        if env and not os.getenv(env, "").strip():
            outcomes.append({"feed": key, "status": "skipped", "reason": "optional API key not configured"})
            continue
        try:
            rows = await collect()
            records.extend(rows)
            outcomes.append({"feed": key, "status": "ok", "records": len(rows)})
        except (UpstreamSourceError, ValueError, TypeError, KeyError) as exc:
            outcomes.append({"feed": key, "status": "error", "error": type(exc).__name__})
    unique = {row["id"]: row for row in records}
    return {"retrieved_at": datetime.now(UTC).isoformat(), "feed_results": outcomes, "count": len(unique), "data": list(unique.values())}

async def circl_vulnerability():
    url = "https://vulnerability.circl.lu/api/vulnerability/recent"
    payload = await _get(url, params={"per_page": 100})
    rows = payload if isinstance(payload, list) else payload.get("data", [])
    return [indicator(str(row.get("id", "")), "cve", "CIRCL Vulnerability-Lookup",
        confidence=80, tags=[str(row.get("source", "vulnerability"))], reference=url)
        for row in rows if row.get("id")]

async def misp():
    base = os.getenv("MISP_URL", "").strip().rstrip("/")
    key = os.getenv("MISP_API_KEY", "").strip()
    if not base or not key:
        return []
    if not base.startswith("https://"):
        raise ValueError("MISP_URL must use HTTPS so the API key is not sent in clear text")
    endpoint = f"{base}/attributes/restSearch"
    try:
        async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
            response = await client.post(endpoint,
                headers={"Authorization": key, "Accept": "application/json"},
                json={"returnFormat": "json", "to_ids": True, "last": "7d", "limit": 500, "page": 1})
            response.raise_for_status()
            payload = response.json()
    except httpx.TimeoutException as exc:
        raise UpstreamSourceError("MISP", "timeout", "request timed out") from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        raise UpstreamSourceError("MISP", "access_denied" if status in (401, 403) else "http_error",
            "MISP request failed", status) from exc
    except (httpx.RequestError, ValueError) as exc:
        raise UpstreamSourceError("MISP", "connection_error", "MISP request failed") from exc
    attributes = payload.get("response", {}).get("Attribute", [])
    return [indicator(str(row.get("value", "")), str(row.get("type", "unknown")), "MISP",
        first_seen=row.get("timestamp"), confidence=70,
        tags=[str(tag.get("name", "")) for tag in row.get("Tag", [])],
        reference=f"{base}/events/view/{row.get('event_id')}" if row.get("event_id") else base)
        for row in attributes if row.get("value")]

FEEDS.update({
    "circl_vulnerability": ("CIRCL Vulnerability-Lookup", circl_vulnerability, None),
    "misp": ("MISP instance", misp, "MISP_API_KEY"),
})
