"""Agent credential / enroll-key admin routes (BE-15 split from edr_api)."""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException, Request

from .agent_auth import _agent_auth
from .edr_session_routes import _audit, _require_admin

router = APIRouter()


@router.post("/api/agent/credential/rotate")
def api_agent_credential_rotate(request: Request, payload: dict = Body(default={})):
    """Agent 自助轮换凭据（须用现有独立凭据调用）。"""
    who = _agent_auth(request, str((payload or {}).get("agent_id") or ""))
    if who.get("cred") != "secret":
        raise HTTPException(403, detail="仅持有独立凭据的 Agent 可轮换")
    from .agent_protocol import rotate_agent_secret
    out = rotate_agent_secret(who["agent_id"])
    if not out.get("ok"):
        raise HTTPException(400, detail=out.get("error") or "轮换失败")
    return out


@router.post("/api/agent/{agent_id}/revoke")
def api_agent_revoke(agent_id: str, request: Request, payload: dict = Body(default={})):
    """管理员吊销/恢复某 Agent：吊销后其凭据与共享密钥都无法再接入。"""
    user = _require_admin(request)
    from .agent_protocol import set_agent_revoked
    revoked = bool((payload or {}).get("revoked", True))
    out = set_agent_revoked(agent_id, revoked)
    if not out.get("ok"):
        raise HTTPException(404, detail=out.get("error") or "失败")
    _audit("agent_revoke" if revoked else "agent_restore", user, agent_id=agent_id)
    return out


@router.get("/api/agent/credentials")
def api_agent_credentials(request: Request):
    _require_admin(request)
    from .agent_protocol import credential_summary
    return {"ok": True, **credential_summary()}


@router.post("/api/agent/credentials/policy")
def api_agent_credentials_policy(request: Request, payload: dict = Body(...)):
    """是否仍接受共享接入密钥访问已注册 Agent 的业务端点（register 始终允许）。"""
    user = _require_admin(request)
    from .agent_protocol import credential_summary, set_shared_key_allowed
    allowed = bool((payload or {}).get("allow_shared_key", True))
    set_shared_key_allowed(allowed)
    _audit("agent_shared_key_policy", user, detail=f"allow_shared_key={allowed}")
    return {"ok": True, **credential_summary()}


@router.post("/api/agent/enroll-key/rotate")
def api_agent_enroll_rotate(request: Request):
    """轮换接入密钥（已装 Agent 需重新下载安装包）。"""
    user = _require_admin(request)
    from .agent_protocol import get_or_create_enroll_key
    key = get_or_create_enroll_key(rotate=True)
    _audit("agent_enroll_rotate", user)
    return {"ok": True, "rotated": True, "hint": key[:6] + "…" + key[-4:]}
