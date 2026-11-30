"""Agent policy + driver key admin routes (BE-15 split from edr_api)."""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from .edr_session_routes import _actor, _audit, _require_admin, _require_user

router = APIRouter()


@router.get("/api/agent/policy")
def api_agent_policy_get(request: Request, scope: str = Query("global")):
    _require_user(request)
    from . import agent_edr
    return agent_edr.get_policy(scope)


@router.put("/api/agent/policy")
def api_agent_policy_set(request: Request, payload: dict = Body(...)):
    user = _require_admin(request)
    from . import agent_edr
    p = payload or {}
    out = agent_edr.set_policy(
        str(p.get("scope") or "global"),
        p.get("policy") if isinstance(p.get("policy"), dict) else {},
        actor=_actor(user),
        note=str(p.get("note") or "")[:200],
    )
    if not out.get("ok"):
        raise HTTPException(400, detail=out.get("error") or "保存失败")
    return out


@router.get("/api/agent/driver-keys")
def api_driver_keys_status(request: Request):
    _require_admin(request)
    from . import xedr_keys
    out = xedr_keys.status()
    out["encryption_enabled"] = xedr_keys.encryption_enabled()
    return out


@router.post("/api/agent/driver-keys/rotate")
def api_driver_keys_rotate(request: Request):
    user = _require_admin(request)
    from . import xedr_keys
    out = xedr_keys.rotate(_actor(user))
    if not out.get("ok"):
        raise HTTPException(400, detail=out.get("error") or "轮换失败")
    return out


@router.post("/api/agent/driver-keys/export")
def api_driver_keys_export(request: Request):
    # 托管导出：xedr-decrypt -keys 的输入；POST 避免被预取/缓存，且记审计
    user = _require_admin(request)
    from . import xedr_keys
    if not xedr_keys.status().get("keys"):
        xedr_keys.ensure_active_key(_actor(user))
    return JSONResponse(xedr_keys.export_keys(_actor(user)), headers={"Cache-Control": "no-store"})


@router.get("/api/agent/policy/history")
def api_agent_policy_history(request: Request, scope: str = Query("global"), limit: int = Query(50, ge=1, le=200)):
    _require_user(request)
    from . import agent_edr
    return agent_edr.list_policy_history(scope, limit=limit)


@router.post("/api/agent/policy/rollback")
def api_agent_policy_rollback(request: Request, payload: dict = Body(...)):
    user = _require_admin(request)
    from . import agent_edr
    p = payload or {}
    try:
        rev = int(p.get("rev") or 0)
    except (TypeError, ValueError):
        rev = 0
    out = agent_edr.rollback_policy(str(p.get("scope") or "global"), rev, actor=_actor(user))
    if not out.get("ok"):
        raise HTTPException(400, detail=out.get("error") or "回滚失败")
    _audit("policy_rollback", user, detail=f"to rev {rev} -> new rev {out.get('rev')}")
    return out


@router.get("/api/agent/policy/rollout")
def api_agent_policy_rollout(request: Request, scope: str = Query("global")):
    _require_user(request)
    from . import agent_edr
    return agent_edr.policy_rollout(scope)