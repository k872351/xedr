"""RFC 6238 TOTP helpers (stdlib only — SEC-10)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional


def generate_secret(nbytes: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")


def _secret_bytes(secret: str) -> bytes:
    raw = (secret or "").strip().upper()
    pad = "=" * ((8 - len(raw) % 8) % 8)
    return base64.b32decode(raw + pad, casefold=True)


def totp(secret: str, *, for_time: Optional[float] = None, step: int = 30, digits: int = 6) -> str:
    counter = int((time.time() if for_time is None else for_time) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(_secret_bytes(secret), msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def verify_totp(secret: str, code: str, *, window: int = 1, step: int = 30, digits: int = 6) -> bool:
    candidate = str(code or "").strip()
    if not candidate.isdigit() or len(candidate) != digits:
        return False
    now = time.time()
    for drift in range(-window, window + 1):
        if hmac.compare_digest(totp(secret, for_time=now + drift * step, step=step, digits=digits), candidate):
            return True
    return False


def otpauth_uri(secret: str, *, account: str, issuer: str = "xedr") -> str:
    from urllib.parse import quote

    label = quote(f"{issuer}:{account}")
    iss = quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss}&algorithm=SHA1&digits=6&period=30"
