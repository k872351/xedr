"""Agent whitelist / allow-candidate routes (BE-15 split from edr_api)."""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, Request

from .edr_session_routes import _require_admin, _require_user

router = APIRouter()


@router.get("/api/agent/whitelist")
def api_agent_whitelist_list(request: Request):
    _require_user(request)
    from . import agent_edr
    return agent_edr.list_whitelist()


@router.post("/api/agent/whitelist")
def api_agent_whitelist_add(request: Request, payload: dict = Body(...)):
    user = _require_admin(request)
    from . import agent_edr
    p = payload or {}
    try:
        src_eid = int(p.get("source_event_id") or 0)
    except (TypeError, ValueError):
        src_eid = 0
    # 未显式传 apply_existing 时默认 True：路径加白后立刻压制已有未处置告警
    apply_existing = True if "apply_existing" not in p else bool(p.get("apply_existing"))
    out = agent_edr.add_whitelist(
        str(p.get("kind") or ""), str(p.get("value") or ""), note=str(p.get("note") or ""),
        agent_id=str(p.get("agent_id") or ""),
        rule=str(p.get("rule") or ""),
        created_by=str(user.get("username") or ""),
        source_event_id=src_eid,
        apply_existing=apply_existing,
    )
    if not out.get("ok"):
        raise HTTPException(400, detail=out.get("error") or "添加失败")
    return out


@router.patch("/api/agent/whitelist/{wid}")
def api_agent_whitelist_patch(wid: str, request: Request, payload: dict = Body(...)):
    _require_admin(request)
    from . import agent_edr
    p = payload or {}
    kwargs = {}
    for key in ("kind", "value", "note", "rule", "agent_id"):
        if key in p:
            kwargs[key] = p.get(key)
    if "enabled" in p:
        kwargs["enabled"] = bool(p.get("enabled"))
    if p.get("apply_existing"):
        kwargs["apply_existing"] = True
    if not kwargs:
        raise HTTPException(400, detail="无更新字段")
    # 仅启停时走原路径语义；有其它字段则统一 update
    if set(kwargs.keys()) == {"enabled"}:
        out = agent_edr.set_whitelist_enabled(wid, bool(kwargs["enabled"]))
    else:
        out = agent_edr.update_whitelist(wid, **kwargs)
    if not out.get("ok"):
        code = 404 if out.get("error") == "不存在" else 400
        raise HTTPException(code, detail=out.get("error") or "更新失败")
    return out


@router.get("/api/agent/events/{event_id}/allow-candidates")
def api_agent_event_allow_candidates(event_id: int, request: Request):
    _require_user(request)
    from . import alert_allow
    from .agent_protocol import get_event
    r = get_event(event_id)
    if not r.get("ok"):
        raise HTTPException(404, r.get("error") or "事件不存在")
    ev = r["item"]
    items = alert_allow.candidates(ev)
    return {
        "ok": True,
        "items": items,
        "default_picks": alert_allow.default_allow_pick_indices(items, ev),
        "rule_prefix": alert_allow.rule_prefix(ev.get("title") or ""),
        "agent_id": ev.get("agent_id") or "",
        "hostname": ev.get("hostname") or "",
    }


@router.delete("/api/agent/whitelist/{wid}")
def api_agent_whitelist_del(wid: str, request: Request):
    _require_admin(request)
    from . import agent_edr
    out = agent_edr.delete_whitelist(wid)
    if not out.get("ok"):
        raise HTTPException(404, detail=out.get("error") or "删除失败")
    return out