"""EDR console account and session routes."""
from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response

from . import edr_auth
from .http_security import client_ip, request_url_scheme

router = APIRouter()


def _private_json(content: dict) -> JSONResponse:
    """Session and account information must not be stored by intermediaries."""
    return JSONResponse(content, headers={"Cache-Control": "no-store, private", "Pragma": "no-cache"})


def _token(request: Request) -> str:
    return edr_auth.token_from_request(
        request.headers.get("cookie") or "", request.headers.get("authorization") or ""
    )


def _require_user(request: Request, *, allow_must_change: bool = False) -> Dict[str, Any]:
    user = edr_auth.me(_token(request))
    if not user:
        raise HTTPException(401, detail="未登录或会话已过期")
    if user.get("must_change") and not allow_must_change:
        raise HTTPException(403, detail="首次登录请先修改密码")
    return user


def _require_admin(request: Request) -> Dict[str, Any]:
    user = _require_user(request)
    if user.get("role") != "admin":
        raise HTTPException(403, detail="需要管理员权限")
    return user


def _actor(user: Dict[str, Any]) -> str:
    return str(user.get("username") or "admin")


def _validate_account_fields(data: dict, *, booleans=(), strings=()) -> None:
    # Reject ambiguous JSON types before applying account-state changes.
    for field in booleans:
        if field in data and type(data[field]) is not bool:
            raise HTTPException(422, detail=f"{field} must be a boolean")
    for field in strings:
        if field in data and not isinstance(data[field], str):
            raise HTTPException(422, detail=f"{field} must be a string")


def _audit(
    action: str,
    user: Optional[Dict[str, Any]] = None,
    *,
    detail: str = "",
    agent_id: str = "",
    ip: str = "",
    username: str = "",
) -> None:
    actor = _actor(user or {}) if user else (str(username or "").strip() or "")
    try:
        from . import agent_edr
        agent_edr.ensure()
        agent_edr._audit(action, agent_id=agent_id, detail=detail, actor=actor)
    except Exception as e:
        print("[edr-audit]", e)
    try:
        from .audit import write_audit
        write_audit(
            action,
            user=user,
            username=username,
            target=agent_id,
            detail=detail,
            ip=ip,
        )
    except Exception as e:
        print("[audit]", e)


def _clear_session_cookie(resp: Response, request: Request) -> None:
    secure = request_url_scheme(request) == "https"
    resp.delete_cookie(edr_auth.COOKIE_NAME, path="/", secure=secure, samesite="strict")


def _set_cookie(resp: Response, request: Request, token: str) -> None:
    secure = request_url_scheme(request) == "https"
    resp.set_cookie(
        edr_auth.COOKIE_NAME, token, max_age=edr_auth.SESSION_TTL,
        httponly=True, samesite="strict", path="/", secure=secure,
    )


# ---------- EDR 自身：登录 / 账号 ----------

@router.post("/api/edr/auth/login")
def edr_login(request: Request, data: dict = Body(...)):
    from .ratelimit import check_login_allowed, record_login_failure, record_login_success
    ip = client_ip(request)
    uname = str((data or {}).get("username") or "").strip()
    rl_key = "edr:" + uname
    try:
        check_login_allowed(ip, rl_key)
    except ValueError as e:
        raise HTTPException(429, detail=str(e))
    try:
        out = edr_auth.login(uname, str((data or {}).get("password") or ""), ip=ip)
    except ValueError as e:
        record_login_failure(ip, rl_key)
        _audit("edr_login_failed", None, detail=f"@ {ip}", ip=ip, username=uname)
        msg = str(e)
        raise HTTPException(400, detail=msg if "禁用" in msg else "用户名或密码错误")
    if out.get("mfa_required"):
        # Password accepted; MFA challenge is not a finished login.
        return _private_json({"mfa_required": True, "mfa_token": out["mfa_token"], "user": out.get("user")})
    record_login_success(ip, rl_key)
    _audit("edr_login", out["user"], detail=f"@ {ip}", ip=ip)
    resp = _private_json({"user": out["user"], "mfa_required": False})
    _set_cookie(resp, request, out["token"])
    return resp


@router.post("/api/edr/auth/mfa")
def edr_mfa_verify(request: Request, data: dict = Body(...)):
    from .ratelimit import check_login_allowed, record_login_failure, record_login_success
    ip = client_ip(request)
    d = data or {}
    mfa_token = str(d.get("mfa_token") or "")
    code = str(d.get("code") or "")
    rl_key = "edr-mfa:" + (mfa_token[:16] or ip)
    try:
        check_login_allowed(ip, rl_key)
    except ValueError as e:
        raise HTTPException(429, detail=str(e))
    try:
        out = edr_auth.verify_mfa(mfa_token, code, ip=ip)
    except ValueError as e:
        record_login_failure(ip, rl_key)
        _audit("edr_login_failed", None, detail=f"mfa @ {ip}", ip=ip)
        raise HTTPException(400, detail=str(e))
    record_login_success(ip, rl_key)
    _audit("edr_login", out["user"], detail=f"mfa @ {ip}", ip=ip)
    resp = _private_json({"user": out["user"]})
    _set_cookie(resp, request, out["token"])
    return resp


@router.post("/api/edr/auth/mfa/setup")
def edr_mfa_setup_begin(request: Request):
    user = _require_user(request, allow_must_change=True)
    try:
        out = edr_auth.begin_mfa_setup(user["id"])
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("edr_mfa_setup_begin", user, ip=client_ip(request))
    return _private_json(out)


@router.post("/api/edr/auth/mfa/confirm")
def edr_mfa_setup_confirm(request: Request, data: dict = Body(...)):
    user = _require_user(request, allow_must_change=True)
    _validate_account_fields(data or {}, strings=("code",))
    try:
        out = edr_auth.confirm_mfa_setup(user["id"], str((data or {}).get("code") or ""))
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("edr_mfa_enabled", user, ip=client_ip(request))
    return _private_json({"user": out})


@router.post("/api/edr/auth/mfa/disable")
def edr_mfa_disable(request: Request, data: Optional[dict] = Body(None)):
    user = _require_user(request, allow_must_change=True)
    payload = data or {}
    _validate_account_fields(payload, strings=("password",))
    try:
        out = edr_auth.disable_mfa(user["id"], password=str(payload.get("password") or ""))
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("edr_mfa_disabled", user, ip=client_ip(request))
    return _private_json({"user": out})


@router.post("/api/edr/auth/logout")
def edr_logout(request: Request):
    tok = _token(request)
    user = edr_auth.me(tok)
    edr_auth.logout(tok)
    ip = client_ip(request)
    if user:
        _audit("edr_logout", user, ip=ip)
    resp = _private_json({"ok": True})
    _clear_session_cookie(resp, request)
    return resp


@router.get("/api/edr/auth/session")
def edr_session(request: Request):
    user = _require_user(request, allow_must_change=True)
    return _private_json({"user": user})


@router.post("/api/edr/auth/change-password")
def edr_change_password(request: Request, data: dict = Body(...)):
    user = _require_user(request, allow_must_change=True)
    _validate_account_fields(data or {}, strings=("current_password", "new_password"))
    try:
        edr_auth.change_own_password(
            user["id"],
            str((data or {}).get("current_password") or ""),
            str((data or {}).get("new_password") or ""),
            keep_token=_token(request),
        )
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("edr_change_password", user, ip=client_ip(request))
    return _private_json({"ok": True, "user": edr_auth.me(_token(request))})


@router.get("/api/edr/users")
def edr_users_list(request: Request):
    _require_admin(request)
    return _private_json({"items": edr_auth.list_users(), "roles": edr_auth.ROLE_LABELS})


@router.post("/api/edr/users")
def edr_users_create(request: Request, data: dict = Body(...)):
    user = _require_admin(request)
    d = data or {}
    _validate_account_fields(d, booleans=("must_change",), strings=("username", "password", "role", "display_name"))
    try:
        out = edr_auth.create_user(
            str(d.get("username") or ""), str(d.get("password") or ""),
            role=str(d.get("role") or "analyst"), display_name=str(d.get("display_name") or ""),
            must_change=bool(d.get("must_change", True)),
        )
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("edr_user_create", user, detail=f"{out['username']} ({out['role']})", ip=client_ip(request))
    return _private_json(out)


@router.patch("/api/edr/users/{uid}")
def edr_users_update(uid: str, request: Request, data: dict = Body(...)):
    user = _require_admin(request)
    d = data or {}
    _validate_account_fields(d, booleans=("enabled",), strings=("role", "display_name"))
    if uid == user["id"] and (d.get("enabled") is False or (d.get("role") and d.get("role") != "admin")):
        raise HTTPException(400, detail="不能禁用或降级自己")
    try:
        out = edr_auth.update_user(
            uid,
            role=d.get("role"),
            enabled=d.get("enabled") if "enabled" in d else None,
            display_name=d.get("display_name"),
        )
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit(
        "edr_user_update",
        user,
        detail=f"{out['username']} role={out['role']} enabled={out['enabled']}",
        ip=client_ip(request),
    )
    return _private_json(out)


@router.post("/api/edr/users/{uid}/reset-password")
def edr_users_reset(uid: str, request: Request, data: dict = Body(...)):
    user = _require_admin(request)
    _validate_account_fields(data or {}, strings=("password",))
    try:
        edr_auth.reset_password(uid, str((data or {}).get("password") or ""), must_change=True)
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("edr_user_reset_password", user, detail=uid, ip=client_ip(request))
    return _private_json({"ok": True})


@router.delete("/api/edr/users/{uid}")
def edr_users_delete(uid: str, request: Request):
    user = _require_admin(request)
    if uid == user["id"]:
        raise HTTPException(400, detail="不能删除自己")
    try:
        edr_auth.delete_user(uid)
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("edr_user_delete", user, detail=uid, ip=client_ip(request))
    return _private_json({"ok": True})


@router.get("/api/edr/audit/logs")
def edr_central_audit_list(
    request: Request,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    action: str = Query(""),
    username: str = Query(""),
    q: str = Query(""),
):
    _require_admin(request)
    from .audit import list_audit

    return _private_json(list_audit(limit=limit, offset=offset, action=action, username=username, q=q))


@router.get("/api/edr/audit/export")
def edr_central_audit_export(
    request: Request,
    action: str = Query(""),
    username: str = Query(""),
    q: str = Query(""),
):
    user = _require_admin(request)
    from .audit import export_audit_csv

    blob, name, rows = export_audit_csv(action=action, username=username, q=q)
    _audit("edr_audit_export", user, detail=f"rows={rows} file={name}", ip=client_ip(request))
    return Response(
        content=blob,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Cache-Control": "no-store, private",
            "Pragma": "no-cache",
        },
    )

