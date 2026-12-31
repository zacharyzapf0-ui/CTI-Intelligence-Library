from __future__ import annotations

import os

import httpx


async def send_alert(message: str) -> dict:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        return {"status": "skipped", "reason": "Telegram credentials are not configured"}
    if not message.strip() or len(message) > 4000:
        raise ValueError("message must contain 1-4000 characters")
    async with httpx.AsyncClient(timeout=15, follow_redirects=False) as client:
        response = await client.post(f"https://api.telegram.org/bot{token}/sendMessage", json={"chat_id": chat_id, "text": message, "disable_web_page_preview": True})
        response.raise_for_status()
        payload = response.json()
    return {"status": "sent" if payload.get("ok") else "error", "message_id": payload.get("result", {}).get("message_id")}
