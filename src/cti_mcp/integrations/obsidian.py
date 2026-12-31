from __future__ import annotations

import os
import re
from datetime import UTC, datetime
from pathlib import Path


def export_markdown(records: list[dict]) -> dict:
    configured = os.getenv("OBSIDIAN_VAULT_PATH", "").strip()
    if not configured:
        return {"status": "skipped", "reason": "OBSIDIAN_VAULT_PATH is not configured"}
    root = Path(configured).expanduser().resolve()
    target = (root / "CTI" / "Daily-Reports").resolve()
    if root not in target.parents:
        raise ValueError("export path must remain inside the configured vault")
    target.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    stamp = re.sub(r"[^A-Za-z0-9_-]", "-", now.strftime("%Y-%m-%dT%H-%MZ"))
    path = target / f"Darkfeed-{stamp}.md"
    lines = ["---", "type: cti-daily-report", "source: CTI Intelligence Library", f"created: {now.isoformat()}", f"records: {len(records)}", "---", "", "# CTI collection report", "", "> Source-reported indicators are not proof of compromise. Validate before action.", "", "| Type | Indicator | Source | Confidence | First seen |", "|---|---|---|---:|---|"]
    for row in records:
        value = str(row.get("value", "")).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {row.get('type', '')} | {value} | {row.get('source', '')} | {row.get('confidence', 0)} | {row.get('first_seen') or ''} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"status": "written", "file": str(path), "records": len(records)}
