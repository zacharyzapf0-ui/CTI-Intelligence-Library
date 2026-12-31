from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256


def indicator(value: str, kind: str, source: str, *, first_seen=None, confidence=50, tags=None, reference=None):
    value = value.strip()
    return {"id": sha256(f"{source}|{kind}|{value}".encode()).hexdigest(), "type": kind, "value": value,
            "source": source, "first_seen": first_seen, "last_seen": None,
            "retrieved_at": datetime.now(UTC).isoformat(), "confidence": max(0, min(int(confidence), 100)),
            "tags": tags or [], "reference": reference, "tlp": "TLP:CLEAR",
            "attribution_note": "Source-reported intelligence; validate before operational action."}
