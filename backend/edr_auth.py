"""EDR 后台独立账号体系：用户、会话与分析平台完全隔离。

用户库：reports/edr_users.db（不复用分析平台 users.db）
会话：SQLite 只存 token 的 SHA256；浏览器拿 HttpOnly Cookie `edr_sid`
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import config

COOKIE_NAME = "edr_sid"
ROLES = ("admin", "analyst", "readonly")
ROLE_LABELS = {"admin": "管理员", "analyst": "分析员", "readonly": "只读"}

SESSION_TTL = int(os.environ.get("EDR_SESSION_TTL_HOURS") or "12") * 3600
SESSION_IDLE = int(os.environ.get("EDR_SESSION_IDLE_MINUTES") or "120") * 60
_PBKDF2_ROUNDS = 200_000
_TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")

_lock = threading.Lock()
_touch_at: Dict[str, float] = {}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS edr_users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT DEFAULT '',
    role TEXT NOT NULL DEFAULT 'analyst',
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    must_change INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    last_login_at REAL,
    last_login_ip TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS edr_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    ip TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_edr_sessions_user ON edr_sessions(user_id);
CREATE TABLE IF NOT EXISTS edr_mfa_pending (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    ip TEXT DEFAULT ''
);
"""

_MFA_PENDING_TTL = 300  # seconds


def db_path() -> Path:
    d = Path(getattr(config, "REPORTS_DIR", None) or (Path(config.ROOT) / "reports"))
    d.mkdir(parents=True, exist_ok=True)
    return d / "edr_users.db"


def _ensure_user_columns(conn: sqlite3.Connection) -> None:
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(edr_users)").fetchall()}
    if "mfa_secret" not in cols:
        conn.execute("ALTER TABLE edr_users ADD COLUMN mfa_secret TEXT DEFAULT ''")
    if "mfa_enabled" not in cols:
        conn.execute("ALTER TABLE edr_users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path()), timeout=30)
    try:
        conn.row_factory = sqlite3.Row
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        if str(mode).lower() != "wal":
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        if str(mode).lower() != "wal":
            raise sqlite3.OperationalError("Account database did not enter required WAL mode")
        conn.executescript(_SCHEMA)
        _ensure_user_columns(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _redis_sess_key(token_hash: str) -> str:
    from .redis_client import prefix
    return f"{prefix()}edr_sess:{token_hash}"


def _redis_put_session(token_hash: str, *, user_id: str, created_at: float, last_seen: float, ip: str = "") -> None:
    try:
        from .redis_client import is_available, rset
        import json
        if not is_available():
            return
        payload = json.dumps(
            {"user_id": user_id, "created_at": created_at, "last_seen": last_seen, "ip": str(ip or "")},
            ensure_ascii=False,
        )
        rset(_redis_sess_key(token_hash), payload, ex=int(SESSION_TTL))
    except Exception as e:
        print("[edr_auth] redis put session:", e)


def _redis_get_session(token_hash: str) -> Optional[Dict[str, Any]]:
    try:
        from .redis_client import is_available, rget
        import json
        if not is_available():
            return None
        raw = rget(_redis_sess_key(token_hash))
        return json.loads(raw) if raw else None
    except Exception:
        return None


def _redis_del_sessions(*token_hashes: str) -> None:
    try:
        from .redis_client import is_available, rdel
        if not is_available() or not token_hashes:
            return
        rdel(*(_redis_sess_key(th) for th in token_hashes if th))
    except Exception as e:
        print("[edr_auth] redis del session:", e)


# ---------- 密码 ----------

def _hash_password(password: str) -> str:
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), _PBKDF2_ROUNDS)
    return f"pbkdf2${_PBKDF2_ROUNDS}${salt}${dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds_s, salt, digest = str(stored or "").split("$", 3)
        if algo != "pbkdf2":
            return False
        rounds = int(rounds_s)
        if not 10_000 <= rounds <= 2_000_000:
            return False
        if len(salt) != 32 or len(digest) != 64:
            return False
        salt_b = bytes.fromhex(salt)
        digest_b = bytes.fromhex(digest)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_b, rounds)
        return hmac.compare_digest(dk, digest_b)
    except Exception:
        return False


def _check_password_strength(password: str, *, username: str = "") -> None:
    pw = password or ""
    if "\x00" in pw:
        raise ValueError("密码含非法字符")
    if len(pw) < 8:
        raise ValueError("密码至少 8 位")
    if len(pw) > 128:
        raise ValueError("密码过长")
    kinds = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if kinds < 2:
        raise ValueError("密码需包含字母、数字、符号中的至少两类")
    u = (username or "").strip().lower()
    if u and pw.lower() == u:
        raise ValueError("密码不能与用户名相同")


def _needs_password_rehash(stored: str) -> bool:
    try:
        algo, rounds_s, salt, digest = str(stored or "").split("$", 3)
        if algo != "pbkdf2" or len(salt) != 32 or len(digest) != 64:
            return True
        return int(rounds_s) < _PBKDF2_ROUNDS
    except Exception:
        return True


def _validate_username(username: str) -> str:
    u = (username or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.\-@]{2,64}", u):
        raise ValueError("用户名需 2-64 位，仅限字母、数字和 _ . - @")
    return u


def _validate_role(role: str) -> str:
    r = (role or "analyst").strip().lower()
    if r not in ROLES:
        raise ValueError("角色无效")
    return r


def _public(row: sqlite3.Row) -> Dict[str, Any]:
    keys = set(row.keys())
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"] or "",
        "role": row["role"],
        "role_label": ROLE_LABELS.get(row["role"], row["role"]),
        "enabled": bool(row["enabled"]),
        "must_change": bool(row["must_change"]),
        "mfa_enabled": bool(row["mfa_enabled"]) if "mfa_enabled" in keys else False,
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"],
        "last_login_ip": row["last_login_ip"] or "",
    }


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


# ---------- 用户 ----------

def list_users() -> List[Dict[str, Any]]:
    with _lock:
        conn = _connect()
        try:
            rows = conn.execute("SELECT * FROM edr_users ORDER BY created_at").fetchall()
            return [_public(r) for r in rows]
        finally:
            conn.close()


def _count_admins(conn: sqlite3.Connection, exclude_id: str = "") -> int:
    row = conn.execute(
        "SELECT COUNT(*) FROM edr_users WHERE role='admin' AND enabled=1 AND id<>?", (exclude_id,)
    ).fetchone()
    return int(row[0] or 0)


def create_user(username: str, password: str, *, role: str = "analyst",
                display_name: str = "", must_change: bool = True) -> Dict[str, Any]:
    username = _validate_username(username)
    role = _validate_role(role)
    _check_password_strength(password, username=username)
    now = time.time()
    uid = uuid.uuid4().hex
    password_hash = _hash_password(password)
    with _lock:
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM edr_users WHERE username=?", (username,)).fetchone():
                raise ValueError("用户名已存在")
            conn.execute(
                """INSERT INTO edr_users(id, username, display_name, role, password_hash, enabled,
                   must_change, created_at, updated_at) VALUES(?,?,?,?,?,1,?,?,?)""",
                (uid, username, str(display_name or "")[:64], role, password_hash,
                 1 if must_change else 0, now, now),
            )
            conn.commit()
            return _public(conn.execute("SELECT * FROM edr_users WHERE id=?", (uid,)).fetchone())
        finally:
            conn.close()


def update_user(user_id: str, *, role: Optional[str] = None, enabled: Optional[bool] = None,
                display_name: Optional[str] = None) -> Dict[str, Any]:
    with _lock:
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone()
            if not row:
                raise ValueError("用户不存在")
            new_role = _validate_role(role) if role is not None else row["role"]
            new_enabled = bool(enabled) if enabled is not None else bool(row["enabled"])
            if row["role"] == "admin" and (new_role != "admin" or not new_enabled):
                if _count_admins(conn, exclude_id=user_id) == 0:
                    raise ValueError("至少保留一个启用的管理员")
            conn.execute(
                "UPDATE edr_users SET role=?, enabled=?, display_name=?, updated_at=? WHERE id=?",
                (new_role, 1 if new_enabled else 0,
                 str(display_name if display_name is not None else row["display_name"] or "")[:64],
                 time.time(), user_id),
            )
            if not new_enabled or new_role != row["role"]:
                hashes = [r[0] for r in conn.execute("SELECT token_hash FROM edr_sessions WHERE user_id=?", (user_id,)).fetchall()]
                conn.execute("DELETE FROM edr_sessions WHERE user_id=?", (user_id,))
                _redis_del_sessions(*hashes)
            conn.commit()
            return _public(conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone())
        finally:
            conn.close()


def reset_password(user_id: str, new_password: str, *, must_change: bool = True) -> None:
    with _lock:
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT username FROM edr_users WHERE id=?", (user_id,)).fetchone()
            if not row:
                raise ValueError("用户不存在")
            _check_password_strength(new_password, username=str(row["username"] or ""))
            conn.execute(
                "UPDATE edr_users SET password_hash=?, must_change=?, updated_at=? WHERE id=?",
                (_hash_password(new_password), 1 if must_change else 0, time.time(), user_id),
            )
            hashes = [r[0] for r in conn.execute("SELECT token_hash FROM edr_sessions WHERE user_id=?", (user_id,)).fetchall()]
            conn.execute("DELETE FROM edr_sessions WHERE user_id=?", (user_id,))
            conn.commit()
            _redis_del_sessions(*hashes)
        finally:
            conn.close()


def delete_user(user_id: str) -> None:
    with _lock:
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone()
            if not row:
                raise ValueError("用户不存在")
            if row["role"] == "admin" and _count_admins(conn, exclude_id=user_id) == 0:
                raise ValueError("至少保留一个启用的管理员")
            hashes = [r[0] for r in conn.execute("SELECT token_hash FROM edr_sessions WHERE user_id=?", (user_id,)).fetchall()]
            conn.execute("DELETE FROM edr_sessions WHERE user_id=?", (user_id,))
            conn.execute("DELETE FROM edr_users WHERE id=?", (user_id,))
            conn.commit()
            _redis_del_sessions(*hashes)
        finally:
            conn.close()


def change_own_password(user_id: str, current: str, new_password: str, *, keep_token: str = "") -> None:
    if current == new_password:
        raise ValueError("新密码不能与当前密码相同")
    with _lock:
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone()
            if not row or not _verify_password(current or "", row["password_hash"]):
                raise ValueError("当前密码不正确")
            _check_password_strength(new_password, username=str(row["username"] or ""))
            conn.execute(
                "UPDATE edr_users SET password_hash=?, must_change=0, updated_at=? WHERE id=?",
                (_hash_password(new_password), time.time(), user_id),
            )
            # 其他会话全部下线，仅保留当前会话
            keep = _token_hash(keep_token) if _TOKEN_RE.fullmatch(keep_token or "") else ""
            drop = [r[0] for r in conn.execute(
                "SELECT token_hash FROM edr_sessions WHERE user_id=? AND token_hash<>?", (user_id, keep)
            ).fetchall()]
            conn.execute("DELETE FROM edr_sessions WHERE user_id=? AND token_hash<>?", (user_id, keep))
            conn.commit()
            _redis_del_sessions(*drop)
            scrub_bootstrap_credential_file()
        finally:
            conn.close()


def _issue_session(conn: sqlite3.Connection, user_id: str, *, ip: str = "") -> str:
    token = secrets.token_hex(32)
    now = time.time()
    th = _token_hash(token)
    conn.execute(
        "INSERT INTO edr_sessions(token_hash, user_id, created_at, last_seen, ip) VALUES(?,?,?,?,?)",
        (th, user_id, now, now, str(ip or "")[:64]),
    )
    conn.execute("DELETE FROM edr_sessions WHERE created_at<?", (now - SESSION_TTL,))
    conn.execute("DELETE FROM edr_mfa_pending WHERE created_at<?", (now - _MFA_PENDING_TTL,))
    _redis_put_session(th, user_id=user_id, created_at=now, last_seen=now, ip=ip)
    return token


# ---------- 会话 ----------

def login(username: str, password: str, *, ip: str = "") -> Dict[str, Any]:
    username = (username or "").strip()
    if not username or not password:
        raise ValueError("请输入用户名和密码")
    with _lock:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM edr_users WHERE username=?", (username,)).fetchone()
            # 用户不存在时也做一次哈希，避免按响应时间枚举用户名
            if not row:
                _verify_password(password, "pbkdf2$200000$" + "00" * 16 + "$" + "00" * 32)
                raise ValueError("用户名或密码错误")
            if not _verify_password(password, row["password_hash"]):
                raise ValueError("用户名或密码错误")
            rehash = _needs_password_rehash(row["password_hash"])
            if not row["enabled"]:
                raise ValueError("账号已禁用")
            # Recheck the verified account while holding the database write
            # transaction so concurrent password resets and account changes
            # cannot leave a newly issued session based on stale state.
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute("SELECT * FROM edr_users WHERE id=?", (row["id"],)).fetchone()
            if not current or not current["enabled"] or current["password_hash"] != row["password_hash"] or current["role"] != row["role"] or current["must_change"] != row["must_change"]:
                raise ValueError("Account state changed; please sign in again")
            now = time.time()
            if rehash:
                conn.execute(
                    "UPDATE edr_users SET password_hash=?, updated_at=? WHERE id=?",
                    (_hash_password(password), now, row["id"]),
                )
            mfa_on = bool(current["mfa_enabled"]) if "mfa_enabled" in current.keys() else False
            if mfa_on:
                pending = secrets.token_hex(32)
                conn.execute(
                    "INSERT INTO edr_mfa_pending(token_hash, user_id, created_at, ip) VALUES(?,?,?,?)",
                    (_token_hash(pending), row["id"], now, str(ip or "")[:64]),
                )
                conn.execute("DELETE FROM edr_mfa_pending WHERE created_at<?", (now - _MFA_PENDING_TTL,))
                conn.commit()
                return {
                    "mfa_required": True,
                    "mfa_token": pending,
                    "user": {"username": current["username"], "mfa_enabled": True},
                }
            conn.execute(
                "UPDATE edr_users SET last_login_at=?, last_login_ip=? WHERE id=?",
                (now, str(ip or "")[:64], row["id"]),
            )
            token = _issue_session(conn, row["id"], ip=ip)
            conn.commit()
            user = _public(conn.execute("SELECT * FROM edr_users WHERE id=?", (row["id"],)).fetchone())
            return {"token": token, "user": user, "mfa_required": False}
        finally:
            conn.close()


def verify_mfa(mfa_token: str, code: str, *, ip: str = "") -> Dict[str, Any]:
    """Complete MFA challenge and issue a normal session cookie token."""
    from .totp import verify_totp

    if not _TOKEN_RE.fullmatch(mfa_token or ""):
        raise ValueError("二次验证已过期，请重新登录")
    with _lock:
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            th = _token_hash(mfa_token)
            pending = conn.execute("SELECT * FROM edr_mfa_pending WHERE token_hash=?", (th,)).fetchone()
            if not pending or time.time() - pending["created_at"] > _MFA_PENDING_TTL:
                if pending:
                    conn.execute("DELETE FROM edr_mfa_pending WHERE token_hash=?", (th,))
                    conn.commit()
                raise ValueError("二次验证已过期，请重新登录")
            user = conn.execute("SELECT * FROM edr_users WHERE id=?", (pending["user_id"],)).fetchone()
            if not user or not user["enabled"] or not user["mfa_enabled"] or not (user["mfa_secret"] or ""):
                conn.execute("DELETE FROM edr_mfa_pending WHERE token_hash=?", (th,))
                conn.commit()
                raise ValueError("二次验证不可用")
            if not verify_totp(str(user["mfa_secret"]), code):
                raise ValueError("验证码错误")
            now = time.time()
            conn.execute(
                "UPDATE edr_users SET last_login_at=?, last_login_ip=? WHERE id=?",
                (now, str(ip or pending["ip"] or "")[:64], user["id"]),
            )
            conn.execute("DELETE FROM edr_mfa_pending WHERE token_hash=?", (th,))
            token = _issue_session(conn, user["id"], ip=ip or pending["ip"] or "")
            conn.commit()
            return {"token": token, "user": _public(conn.execute("SELECT * FROM edr_users WHERE id=?", (user["id"],)).fetchone())}
        finally:
            conn.close()


def begin_mfa_setup(user_id: str) -> Dict[str, Any]:
    from .totp import generate_secret, otpauth_uri

    with _lock:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone()
            if not row:
                raise ValueError("用户不存在")
            secret = generate_secret()
            conn.execute(
                "UPDATE edr_users SET mfa_secret=?, mfa_enabled=0, updated_at=? WHERE id=?",
                (secret, time.time(), user_id),
            )
            conn.commit()
            return {
                "secret": secret,
                "otpauth_url": otpauth_uri(secret, account=str(row["username"]), issuer="xedr"),
            }
        finally:
            conn.close()


def confirm_mfa_setup(user_id: str, code: str) -> Dict[str, Any]:
    from .totp import verify_totp

    with _lock:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone()
            if not row or not (row["mfa_secret"] or ""):
                raise ValueError("请先开始 MFA 绑定")
            if not verify_totp(str(row["mfa_secret"]), code):
                raise ValueError("验证码错误")
            conn.execute(
                "UPDATE edr_users SET mfa_enabled=1, updated_at=? WHERE id=?",
                (time.time(), user_id),
            )
            conn.commit()
            return _public(conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone())
        finally:
            conn.close()


def disable_mfa(user_id: str, *, password: str = "") -> Dict[str, Any]:
    with _lock:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone()
            if not row:
                raise ValueError("用户不存在")
            if password and not _verify_password(password, row["password_hash"]):
                raise ValueError("当前密码不正确")
            conn.execute(
                "UPDATE edr_users SET mfa_enabled=0, mfa_secret='', updated_at=? WHERE id=?",
                (time.time(), user_id),
            )
            conn.commit()
            return _public(conn.execute("SELECT * FROM edr_users WHERE id=?", (user_id,)).fetchone())
        finally:
            conn.close()


def logout(token: str) -> None:
    if not _TOKEN_RE.fullmatch(token or ""):
        return
    th = _token_hash(token)
    with _lock:
        conn = _connect()
        try:
            conn.execute("DELETE FROM edr_sessions WHERE token_hash=?", (th,))
            conn.commit()
        finally:
            conn.close()
    _redis_del_sessions(th)


def me(token: str) -> Optional[Dict[str, Any]]:
    if not _TOKEN_RE.fullmatch(token or ""):
        return None
    th = _token_hash(token)
    now = time.time()
    # SEC-12: Redis hit still validates against SQLite user state (enabled/role).
    cached = _redis_get_session(th)
    with _lock:
        conn = _connect()
        try:
            s = conn.execute("SELECT * FROM edr_sessions WHERE token_hash=?", (th,)).fetchone()
            if not s and cached:
                # Shared Redis session from another instance — hydrate local SQLite.
                if now - float(cached.get("created_at") or 0) > SESSION_TTL:
                    _redis_del_sessions(th)
                    return None
                if now - float(cached.get("last_seen") or 0) > SESSION_IDLE:
                    _redis_del_sessions(th)
                    return None
                conn.execute(
                    "INSERT OR REPLACE INTO edr_sessions(token_hash, user_id, created_at, last_seen, ip) VALUES(?,?,?,?,?)",
                    (
                        th,
                        str(cached.get("user_id") or ""),
                        float(cached.get("created_at") or now),
                        float(cached.get("last_seen") or now),
                        str(cached.get("ip") or "")[:64],
                    ),
                )
                conn.commit()
                s = conn.execute("SELECT * FROM edr_sessions WHERE token_hash=?", (th,)).fetchone()
            if not s:
                return None
            if now - s["created_at"] > SESSION_TTL or now - s["last_seen"] > SESSION_IDLE:
                conn.execute("DELETE FROM edr_sessions WHERE token_hash=?", (th,))
                conn.commit()
                _redis_del_sessions(th)
                return None
            u = conn.execute("SELECT * FROM edr_users WHERE id=?", (s["user_id"],)).fetchone()
            if not u or not u["enabled"]:
                conn.execute("DELETE FROM edr_sessions WHERE token_hash=?", (th,))
                conn.commit()
                _redis_del_sessions(th)
                return None
            # last_seen 每分钟最多写一次（进程内节流；多实例靠 Redis TTL + SQLite 行）
            if now - _touch_at.get(th, 0) > 60:
                _touch_at[th] = now
                conn.execute("UPDATE edr_sessions SET last_seen=? WHERE token_hash=?", (now, th))
                conn.commit()
                _redis_put_session(
                    th,
                    user_id=s["user_id"],
                    created_at=s["created_at"],
                    last_seen=now,
                    ip=s["ip"] or "",
                )
                if len(_touch_at) > 5000:
                    _touch_at.clear()
            elif not cached:
                _redis_put_session(
                    th,
                    user_id=s["user_id"],
                    created_at=s["created_at"],
                    last_seen=s["last_seen"],
                    ip=s["ip"] or "",
                )
            return _public(u)
        finally:
            conn.close()


def token_from_request(cookie_header: str, authorization: str = "") -> str:
    from http.cookies import SimpleCookie
    jar = SimpleCookie()
    try:
        jar.load(str(cookie_header or ""))
    except Exception:
        jar = SimpleCookie()
    m = jar.get(COOKIE_NAME)
    tok = str(m.value).strip() if m else ""
    if _TOKEN_RE.fullmatch(tok):
        return tok
    auth = str(authorization or "").strip()
    if auth.lower().startswith("bearer "):
        auth = auth[7:].strip()
    return auth if _TOKEN_RE.fullmatch(auth) else ""


# ---------- 初始化 ----------

def ensure_bootstrap_admin() -> None:
    """首次启动没有任何 EDR 账号时创建 admin。

    密码不写入日志：优先环境变量；否则写入权限受限的交付文件，仅打印路径。
    """
    with _lock:
        conn = _connect()
        try:
            n = int(conn.execute("SELECT COUNT(*) FROM edr_users").fetchone()[0] or 0)
        finally:
            conn.close()
    if n:
        return
    env_pwd = os.environ.get("EDR_BOOTSTRAP_ADMIN_PASSWORD") or ""
    if env_pwd:
        _check_password_strength(env_pwd, username="admin")
    pwd = env_pwd or (secrets.token_urlsafe(12) + "A1")
    create_user("admin", pwd, role="admin", display_name="EDR 管理员", must_change=True)
    if env_pwd:
        print("[edr-auth] bootstrap admin created from EDR_BOOTSTRAP_ADMIN_PASSWORD (password not logged)", file=sys.stderr)
        return
    try:
        out = bootstrap_credential_path()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            "username=admin\n"
            f"password={pwd}\n"
            "must_change=1\n"
            "note=首次登录后立即修改密码，并删除本文件\n",
            encoding="utf-8",
        )
        try:
            out.chmod(0o600)
        except Exception:
            pass
        print(f"[edr-auth] bootstrap admin credentials written to {out} (not logged)", file=sys.stderr)
    except Exception as e:
        print(f"[edr-auth] bootstrap admin created; credential file write failed: {e}", file=sys.stderr)


def bootstrap_credential_path() -> Path:
    root = Path(getattr(config, "DATA_ROOT", None) or getattr(config, "ROOT", Path(".")))
    return root / "data" / "bootstrap_admin.txt"


def scrub_bootstrap_credential_file() -> bool:
    """SEC-15: remove plaintext bootstrap password file after first successful use."""
    path = bootstrap_credential_path()
    try:
        if path.is_file():
            path.unlink()
            return True
    except OSError as e:
        print(f"[edr-auth] scrub bootstrap file failed: {e}", file=sys.stderr)
    return False


def reset_admin_cli() -> str:
    """命令行重置 admin 密码（忘记密码时用）。"""
    pwd = secrets.token_urlsafe(12) + "A1"
    with _lock:
        conn = _connect()
        try:
            row = conn.execute("SELECT id FROM edr_users WHERE username='admin'").fetchone()
        finally:
            conn.close()
    if row:
        reset_password(row["id"], pwd, must_change=True)
        update_user(row["id"], role="admin", enabled=True)
    else:
        create_user("admin", pwd, role="admin", display_name="EDR 管理员", must_change=True)
    return pwd
