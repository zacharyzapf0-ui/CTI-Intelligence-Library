from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    ransomware_live_api_key: str
    api_keys: frozenset[str]
    host: str
    port: int
    upstream_timeout_seconds: float
    upstream_cache_ttl_seconds: float
    requests_per_minute: int
    user_agent: str


def get_settings() -> Settings:
    raw_keys = os.getenv("CTI_MCP_API_KEYS", "")
    keys = frozenset(item.strip() for item in raw_keys.split(",") if item.strip())
    return Settings(
        ransomware_live_api_key=os.getenv("RANSOMWARE_LIVE_API_KEY", "").strip(),
        api_keys=keys,
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8000")),
        upstream_timeout_seconds=float(os.getenv("UPSTREAM_TIMEOUT_SECONDS", "20")),
        upstream_cache_ttl_seconds=max(
            0.0, float(os.getenv("UPSTREAM_CACHE_TTL_SECONDS", "60"))
        ),
        requests_per_minute=max(1, int(os.getenv("CTI_MCP_REQUESTS_PER_MINUTE", "120"))),
        user_agent=os.getenv("USER_AGENT", "cti-intelligence-mcp/0.1.0"),
    )
