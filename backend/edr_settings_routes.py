"""EDR deployment settings / overview routes (BE-15 split from edr_api)."""
from __future__ import annotations

from fastapi import APIRouter, Body, Query, Request

from .edr_session_routes import _audit, _require_admin, _require_user

router = APIRouter()

SERVER_URL_META_KEY = "edr_server_url"


def _meta_get(key: str) -> str:
    from . import agent_protocol
    agent_protocol.ensure_db()
    with agent_protocol._lock:
        conn = agent_protocol._connect()
        try:
            row = conn.execute("SELECT value FROM agent_meta WHERE key=?", (key,)).fetchone()
            return str(row["value"] or "") if row else ""
        finally:
            conn.close()


def _meta_set(key: str, value: str) -> None:
    from . import agent_protocol
    agent_protocol.ensure_db()
    with agent_protocol._lock:
        conn = agent_protocol._connect()
        try:
            conn.execute(
                """INSERT INTO agent_meta(key, value) VALUES(?,?)
                   ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
                (key, value),
            )
            conn.commit()
        finally:
            conn.close()


@router.get("/api/edr/settings")
def edr_settings_get(request: Request):
    _require_user(request)
    from .agent_public_url import deployment_address_status
    configured = _meta_get(SERVER_URL_META_KEY)
    return {"agent_server_url": configured, **deployment_address_status(configured)}


@router.get("/api/edr/overview")
def api_edr_overview(request: Request, online_within_sec: int = Query(45)):
    _require_user(request)
    from .edr_overview import get_overview
    return get_overview(online_within_sec=max(12, min(int(online_within_sec or 45), 3600)))


@router.put("/api/edr/settings")
def edr_settings_set(request: Request, data: dict = Body(...)):
    user = _require_admin(request)
    from .agent_public_url import normalize_server_url, deployment_address_status
    url = normalize_server_url((data or {}).get("agent_server_url") or "")
    _meta_set(SERVER_URL_META_KEY, url)
    _audit("edr_settings", user, detail=f"agent_server_url={url}")
    return {"ok": True, "agent_server_url": url, **deployment_address_status(url)}