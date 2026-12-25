# CTI Intelligence MCP

A defensive, source-attributed threat-intelligence MCP server with a DarkFeed-compatible seven-tool interface and additional ransomware, CISA KEV, and MITRE ATT&CK tools.

> Independent implementation. It does not access, proxy, or reproduce DarkFeed's proprietary data, code, credentials, or paid endpoint. Coverage depends on independently configured sources.

## Compatibility tools

| Tool | Behavior |
|---|---|
| `get_latest_victims` | Latest ransomware victim listings |
| `get_victim_by_id` | Enriched details for a source victim ID |
| `search_by_country` | Victims filtered by ISO-3166 alpha-2 country |
| `search_by_sector` | Victims filtered by sector |
| `search_by_group` | Victims filtered by ransomware group |
| `search_text` | Search victim names and website domains |
| `get_top_groups` | Ranked group activity from source statistics |

## Extended tools

- `get_group_profile`, `get_ransomware_statistics`, `get_group_iocs`
- `search_kev`, `get_kev_by_cve` — CISA Known Exploited Vulnerabilities
- `search_attack_techniques`, `get_attack_technique`, `search_attack_groups` — MITRE ATT&CK Enterprise STIX

## Sources

- Ransomware.live API-PRO: https://api-pro.ransomware.live (API key required).
- CISA KEV JSON: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- MITRE ATT&CK STIX 2.1: official MITRE ATT&CK GitHub dataset.

Only public/authorized metadata is queried. This service does not crawl Tor, access criminal forums, download stolen files, retrieve negotiation chats, or expose ransom-note contents. Never use this data for victim contact, extortion, or retaliation.

## Local run

Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
# Set RANSOMWARE_LIVE_API_KEY and CTI_MCP_API_KEYS in .env.
cti-mcp --transport http
```

Use `cti-mcp --transport stdio` for local MCP clients. HTTP exposes `/mcp` and a public liveness endpoint at `/healthz`. Every MCP HTTP request requires `Authorization: Bearer <key>`; configure comma-separated keys in `CTI_MCP_API_KEYS` and use TLS at the hosting edge. The HTTP bearer-key gate enforces an in-process per-key request limit (default 120/minute); configure `CTI_MCP_REQUESTS_PER_MINUTE` to change it. This limit is per process and is not a distributed quota. OAuth 2.0 is not implemented in this version.

Successful upstream JSON responses are cached in process. Default cache TTL is 60 seconds; CISA KEV uses 15 minutes and MITRE ATT&CK uses 1 hour. Set `UPSTREAM_CACHE_TTL_SECONDS=0` to disable the default cache. Upstream HTTP, timeout, and invalid-response failures are normalized without echoing response bodies or request headers.

## Deployment status

`render.yaml` is a preparation blueprint only. No service has been deployed, no database schema has been created, and no external integrations or paid accounts have been activated.

Every returned record includes source attribution and retrieval time. Ransomware victim listings and group attribution are upstream claims, not independently verified facts. CISA KEV is a prioritization catalog, not a complete vulnerability database. ATT&CK mappings do not prove compromise.

Review each source's terms, limits, and licensing before operational use. Do not redistribute source data or embed it in third-party products without permission from the relevant provider.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
pytest
```

See [SECURITY.md](SECURITY.md).
