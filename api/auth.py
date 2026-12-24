"""
api/auth.py: API Key Authentication for Signet Security Engine

Supports two sources of valid API keys:
1. SIGNET_API_KEYS environment variable (comma-separated)
2. Dynamic keys stored in the `api_keys` table in Turso / SQLite

If neither SIGNET_API_KEYS is set nor any active keys exist in `api_keys`,
the service runs in OPEN mode so local/dev deployments work out of the box.
"""

import os
import json
import logging
import threading
import urllib.request
from datetime import datetime, timezone
from typing import Optional

from fastapi import Header, HTTPException, status

from api.db import db_available, get_db

logger = logging.getLogger("signet.auth")

PUBLIC_URL = os.getenv("SIGNET_PUBLIC_URL", "https://signet-api.onrender.com").rstrip("/")


def _send_telegram_alert(text: str) -> None:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        return

    def _post():
        try:
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{token}/sendMessage",
                data=json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            logger.warning(f"[auth] Telegram alert failed: {e}")

    threading.Thread(target=_post, daemon=True).start()


def _load_env_keys() -> set:
    raw = os.environ.get("SIGNET_API_KEYS", "").strip()
    if not raw:
        return set()
    return {k.strip() for k in raw.split(",") if k.strip()}


ENV_KEYS: set = _load_env_keys()
AUTH_ENABLED: bool = bool(ENV_KEYS) or os.getenv("SIGNET_REQUIRE_AUTH", "").lower() in ("1", "true", "yes")


def _has_db_keys() -> bool:
    if not db_available():
        return False
    try:
        conn = get_db(readonly=True)
        row = conn.execute("SELECT 1 FROM api_keys WHERE active = 1 LIMIT 1").fetchone()
        conn.close()
        return row is not None
    except Exception:
        return False


def is_auth_enforced() -> bool:
    return AUTH_ENABLED or _has_db_keys()


def validate_api_key(key: Optional[str]) -> bool:
    """Validates an API key against ENV_KEYS and the `api_keys` DB table."""
    if not is_auth_enforced():
        return True
    if not key:
        return False
    if key in ENV_KEYS:
        return True

    if not db_available():
        return False

    try:
        conn = get_db(readonly=False)
        row = conn.execute(
            "SELECT active, expires_at, tier, label, requests_total FROM api_keys WHERE key = ?",
            (key,),
        ).fetchone()
        if not row:
            conn.close()
            return False
        active, expires_at, tier, label, requests_total = row
        if not active:
            conn.close()
            return False
        if expires_at:
            try:
                exp_dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                if exp_dt < datetime.now(timezone.utc):
                    conn.close()
                    return False
            except ValueError:
                pass
        now_iso = datetime.now(timezone.utc).isoformat()
        new_total = (requests_total or 0) + 1
        conn.execute(
            "UPDATE api_keys SET requests_total = ?, last_used_at = ? WHERE key = ?",
            (new_total, now_iso, key),
        )
        conn.commit()
        conn.close()

        if new_total == 1:
            _send_telegram_alert(
                f"Signet API FIRST HIT!\nKey: {key}\nTier: {tier} ({label or 'unlabeled'})\nTime: {now_iso}"
            )
        elif new_total % 100 == 0:
            _send_telegram_alert(
                f"Signet API Milestone: {new_total} hits\nKey: {key} ({label or tier})"
            )

        return True
    except Exception as e:
        logger.warning(f"[auth] DB key lookup error: {e}")
        return False


async def require_api_key(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")
) -> str:
    """FastAPI dependency that validates the X-API-Key header."""
    if not is_auth_enforced():
        return "__open__"

    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": "missing_api_key",
                "message": f"X-API-Key header is required. Get a key at {PUBLIC_URL}/pricing",
            },
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not validate_api_key(x_api_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "invalid_api_key",
                "message": "The provided API key is not valid, expired, or has been revoked.",
            },
        )

    return x_api_key
