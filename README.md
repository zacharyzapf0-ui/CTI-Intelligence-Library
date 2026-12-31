# CTI Intelligence MCP

A defensive, source-attributed threat-intelligence MCP server with a DarkFeed-compatible seven-tool interface and optional zero-cost community feed adapters.

> Independent implementation. It does not access, proxy, or reproduce DarkFeed's proprietary data, code, credentials, or paid endpoint. Coverage depends on independently configured sources.

## CTI feed layer

Indicators are normalized with source, type, value, first-seen time, confidence, reference, retrieval time and TLP marking. Duplicate records are removed by deterministic ID. Keyed sources are opt-in and skipped when credentials are absent.

| Feed | Access | Configuration |
|---|---|---|
| CISA KEV | Public JSON | No key |
| MITRE ATT&CK | Public STIX 2.1 | No key |
| Spamhaus DROP | Public list; check terms | No key |
| ThreatFox | Community API; key required | THREATFOX_AUTH_KEY |
| URLhaus | Community API; key required | URLHAUS_AUTH_KEY |
| MalwareBazaar | Community API; key required | MALWAREBAZAAR_AUTH_KEY |
| AlienVault OTX | Community API; key required | OTX_API_KEY |
| PhishTank | Application key required | PHISHTANK_APP_KEY |
| CIRCL Vulnerability-Lookup | Public API | No key |
| MISP | User-managed instance/API key | MISP_URL, MISP_API_KEY |

PhishTank is opt-in. Shadowserver is not automatically ingested because access is eligibility-based. MISP is provider-specific and requires separate endpoint, source and redistribution review. Paid Ransomware.live API-PRO is excluded from the zero-cost profile.

## New MCP tools and HTTP endpoints

MCP tools: get_feed_status, collect_open_feeds, export_obsidian_report, send_telegram_alert. Delivery tools are explicit actions, not automatic background sends.

Bearer-authenticated HTTP endpoints: GET /api/feeds/status; POST /api/feeds/collect; POST /api/exports/obsidian with JSON records; POST /api/alerts/telegram with a message. Only /healthz is public.

## n8n and Obsidian

Import the inactive templates in n8n/. They contain no credentials and do not activate automatically. The collector template polls every 30 minutes when activated and exports the result to the configured Obsidian vault path. The alert router filters high-priority payloads and calls the authenticated Telegram endpoint. Existing n8n workflows are not modified. Obsidian export writes to OBSIDIAN_VAULT_PATH on the machine running the MCP service; a cloud service cannot write to a phone vault unless a filesystem mount or sync bridge exists.

## Local run

Python 3.11+; install the project with its dev extras, copy .env.example to .env, configure CTI_MCP_API_KEYS, then run cti-mcp --transport http. Use cti-mcp --transport stdio for local MCP clients.

HTTP exposes /mcp and /healthz. Set CTI_MCP_API_KEYS to a long random value and use TLS at the hosting edge. Request limiting is per process, not a distributed quota. OAuth 2.0 is not implemented.

## Safety, licensing and deployment

Source-reported threat listings are not independently verified facts. Never block, attribute, or contact a target solely from a community feed. Review provider terms and rate limits before operational use; do not redistribute source data without permission. render.yaml is a preparation blueprint only. No deployment, database schema change, paid service activation or external notification is included.

## Development

Run ruff check src tests and pytest after installing the dev extras.
