"""Agent group admin routes (BE-15 split from edr_api)."""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, Request

from .edr_session_routes import _require_admin, _require_user

router = APIRouter()


@router.get("/api/agent/groups")
def api_agent_groups_list(request: Request):
    _require_user(request)
    from . import agent_edr
    return agent_edr.list_groups()


@router.put("/api/agent/groups")
def api_agent_groups_upsert(request: Request, payload: dict = Body(...)):
    _require_admin(request)
    from . import agent_edr
    p = payload or {}
    return agent_edr.upsert_group(
        str(p.get("id") or ""), str(p.get("name") or ""),
        list(p.get("agent_ids") or []), note=str(p.get("note") or ""),
    )


@router.post("/api/agent/groups/assign")
def api_agent_groups_assign(request: Request, payload: dict = Body(...)):
    """终端列表：把主机移入某一分组（或清空为未分组）。在线/离线均可。"""
    _require_admin(request)
    from . import agent_edr
    p = payload or {}
    out = agent_edr.assign_agent_to_group(str(p.get("agent_id") or ""), str(p.get("group_id") or ""))
    if not out.get("ok"):
        from fastapi import HTTPException
        code = 404 if out.get("error") in ("group_not_found",) else 400
        raise HTTPException(status_code=code, detail=out.get("error") or "assign failed")
    return out


@router.delete("/api/agent/groups/{gid}")
def api_agent_groups_delete(request: Request, gid: str):
    _require_admin(request)
    from . import agent_edr
    out = agent_edr.delete_group(gid)
    if not out.get("ok"):
        from fastapi import HTTPException
        raise HTTPException(status_code=404 if out.get("error") == "not_found" else 400, detail=out.get("error") or "delete failed")
    return out