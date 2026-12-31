from __future__ import annotations

import argparse
from datetime import UTC, datetime

import uvicorn
from fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from cti_mcp.auth import BearerKeyMiddleware
from cti_mcp.config import get_settings
from cti_mcp.feeds import sources as feed_sources
from cti_mcp.integrations import obsidian, telegram
from cti_mcp.sources import cisa_kev, mitre_attack, ransomware_live

mcp = FastMCP("CTI Intelligence MCP", instructions=(
    "Read-only defensive cyber threat intelligence. Preserve source attribution and "
    "distinguish reported claims from verified facts. Delivery tools are explicit actions."
))

@mcp.tool
async def get_latest_victims(limit: int = 100) -> dict:
    """Return the latest ransomware victim listings (maximum 100)."""
    return await ransomware_live.latest_victims(limit)

@mcp.tool
async def get_victim_by_id(victim_id: str) -> dict:
    """Retrieve enriched details for a victim using its source-provided ID."""
    return await ransomware_live.victim_by_id(victim_id)

@mcp.tool
async def search_by_country(country: str, limit: int = 100) -> dict:
    """Search ransomware victim listings by ISO-3166 alpha-2 country code."""
    if len(country.strip()) != 2 or not country.isalpha():
        raise ValueError("country must be a two-letter ISO-3166 alpha-2 code")
    return await ransomware_live.search_victims(country=country, limit=limit)

@mcp.tool
async def search_by_sector(sector: str, limit: int = 100) -> dict:
    """Search ransomware victim listings by exact sector name."""
    if not sector.strip():
        raise ValueError("sector is required")
    return await ransomware_live.search_victims(sector=sector.strip(), limit=limit)

@mcp.tool
async def search_by_group(group: str, limit: int = 100) -> dict:
    """Search ransomware victim listings attributed to a named group."""
    if not group.strip():
        raise ValueError("group is required")
    return await ransomware_live.search_victims(group=group.strip(), limit=limit)

@mcp.tool
async def search_text(query: str, limit: int = 100) -> dict:
    """Search victim names and website domains by case-insensitive substring."""
    if len(query.strip()) < 2 or len(query) > 200:
        raise ValueError("query must contain 2-200 characters")
    return await ransomware_live.search_victims(query=query.strip(), limit=limit)

@mcp.tool
async def get_top_groups(months: int = 6, limit: int = 25) -> dict:
    """Return ransomware groups ranked by victim activity over 1-24 months."""
    result = await ransomware_live.statistics(months)
    payload = result.get("data", {})
    groups = payload.get("groups", []) if isinstance(payload, dict) else []
    result["data"] = {"months": max(1, min(months, 24)), "groups": groups[:max(1, min(limit, 100))]}
    return result

@mcp.tool
async def get_group_profile(group: str) -> dict:
    """Get a ransomware group's reported profile, TTPs, CVEs, tools and activity."""
    return await ransomware_live.group_profile(group)

@mcp.tool
async def get_ransomware_statistics(months: int = 6) -> dict:
    """Get ransomware source totals and group, sector, country and monthly summaries."""
    return await ransomware_live.statistics(months)

@mcp.tool
async def search_kev(query: str = "", limit: int = 50) -> dict:
    """Search CISA's authoritative Known Exploited Vulnerabilities catalog."""
    return await cisa_kev.search_kev(query, limit)

@mcp.tool
async def get_kev_by_cve(cve_id: str) -> dict:
    """Look up one CVE in CISA's Known Exploited Vulnerabilities catalog."""
    return await cisa_kev.get_kev_by_cve(cve_id)

@mcp.tool
async def search_attack_techniques(query: str, limit: int = 25) -> dict:
    """Search MITRE ATT&CK Enterprise techniques and sub-techniques."""
    return await mitre_attack.search_techniques(query, limit)

@mcp.tool
async def get_attack_technique(technique_id: str) -> dict:
    """Retrieve an ATT&CK Enterprise technique by ID."""
    return await mitre_attack.get_technique(technique_id)

@mcp.tool
async def search_attack_groups(query: str, limit: int = 25) -> dict:
    """Search MITRE ATT&CK intrusion-set records by name, alias or description."""
    return await mitre_attack.search_groups(query, limit)

@mcp.tool
async def get_group_iocs(group: str, indicator_type: str = "") -> dict:
    """Retrieve defensive IOC metadata for a ransomware group."""
    return await ransomware_live.group_iocs(group, indicator_type or None)

@mcp.tool
async def get_feed_status() -> dict:
    """Show enabled feed adapters without revealing credential values."""
    return {"feeds": feed_sources.feed_status()}

@mcp.tool
async def collect_open_feeds() -> dict:
    """Collect enabled community feeds; keyed sources are skipped without keys."""
    return await feed_sources.collect_enabled()

@mcp.tool
async def export_obsidian_report(records: list[dict]) -> dict:
    """Write a Markdown report inside the configured local Obsidian vault."""
    return obsidian.export_markdown(records)

@mcp.tool
async def send_telegram_alert(message: str) -> dict:
    """Explicitly send a Telegram message using configured bot credentials."""
    return await telegram.send_alert(message)

async def healthz(_: Request) -> JSONResponse:
    settings = get_settings()
    return JSONResponse({"status": "ok", "service": "cti-intelligence-mcp",
        "timestamp": datetime.now(UTC).isoformat(),
        "ransomware_live_configured": bool(settings.ransomware_live_api_key),
        "http_auth_configured": bool(settings.api_keys)})

async def feeds_status(_: Request) -> JSONResponse:
    return JSONResponse({"feeds": feed_sources.feed_status()})

async def feeds_collect(_: Request) -> JSONResponse:
    return JSONResponse(await feed_sources.collect_enabled())

async def obsidian_export(request: Request) -> JSONResponse:
    payload = await request.json()
    records = payload.get("records", []) if isinstance(payload, dict) else []
    if not isinstance(records, list):
        return JSONResponse({"error": "records must be a list"}, status_code=400)
    return JSONResponse(obsidian.export_markdown(records))

async def telegram_alert(request: Request) -> JSONResponse:
    payload = await request.json()
    message = payload.get("message", "") if isinstance(payload, dict) else ""
    if not isinstance(message, str) or not message.strip():
        return JSONResponse({"error": "message is required"}, status_code=400)
    return JSONResponse(await telegram.send_alert(message))


def create_http_app():
    settings = get_settings()
    mcp_app = mcp.http_app(path="/mcp", transport="http", stateless_http=True)
    return Starlette(routes=[
        Route("/healthz", healthz, methods=["GET"]),
        Route("/api/feeds/status", feeds_status, methods=["GET"]),
        Route("/api/feeds/collect", feeds_collect, methods=["POST"]),
        Route("/api/exports/obsidian", obsidian_export, methods=["POST"]),
        Route("/api/alerts/telegram", telegram_alert, methods=["POST"]),
        Mount("/", app=mcp_app),
    ], middleware=[Middleware(BearerKeyMiddleware, valid_keys=settings.api_keys,
        max_requests_per_minute=settings.requests_per_minute)], lifespan=mcp_app.lifespan)


def main():
    parser = argparse.ArgumentParser(description="CTI Intelligence MCP server")
    parser.add_argument("--transport", choices=("stdio", "http"), default="http",
        help="stdio for local MCP clients; http for remote Streamable HTTP clients")
    args = parser.parse_args()
    if args.transport == "stdio":
        mcp.run(transport="stdio")
        return
    settings = get_settings()
    uvicorn.run(create_http_app(), host=settings.host, port=settings.port,
        proxy_headers=True, forwarded_allow_ips="*", log_level="info")

if __name__ == "__main__":
    main()
