import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import edr_auth


class PasswordSecurityTests(unittest.TestCase):
    def test_strength_rejects_weak_and_username_match(self):
        with self.assertRaises(ValueError):
            edr_auth._check_password_strength("short1")
        with self.assertRaises(ValueError):
            edr_auth._check_password_strength("alllowercase")
        with self.assertRaises(ValueError):
            edr_auth._check_password_strength("FixtureUser", username="fixtureuser")

    def test_verify_rejects_malformed_hash(self):
        self.assertFalse(edr_auth._verify_password("Secret12", "pbkdf2$200000$00$00"))
        self.assertFalse(edr_auth._verify_password("Secret12", "md5$1$deadbeef$cafe"))

    def test_login_rehashes_weaker_stored_rounds(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as tmp:
            with patch.object(edr_auth, "db_path", return_value=Path(tmp) / "accounts.db"), \
                 patch.object(edr_auth, "_touch_at", {}):
                user = edr_auth.create_user("rehash-user", "RehashPass1", must_change=False)
                weak = "pbkdf2$10000$" + ("ab" * 16) + "$" + (
                    __import__("hashlib").pbkdf2_hmac(
                        "sha256", b"RehashPass1", bytes.fromhex("ab" * 16), 10_000
                    ).hex()
                )
                conn = edr_auth._connect()
                try:
                    conn.execute(
                        "UPDATE edr_users SET password_hash=? WHERE id=?", (weak, user["id"])
                    )
                    conn.commit()
                finally:
                    conn.close()
                edr_auth.login("rehash-user", "RehashPass1")
                conn = edr_auth._connect()
                try:
                    row = conn.execute(
                        "SELECT password_hash FROM edr_users WHERE id=?", (user["id"],)
                    ).fetchone()
                    self.assertFalse(edr_auth._needs_password_rehash(row["password_hash"]))
                finally:
                    conn.close()

    def test_bootstrap_env_password_must_meet_policy(self):
        with patch.dict("os.environ", {"EDR_BOOTSTRAP_ADMIN_PASSWORD": "weak"}, clear=False):
            with patch.object(edr_auth, "db_path") as dbp:
                conn = sqlite3.connect(":memory:")
                conn.row_factory = sqlite3.Row
                conn.executescript(edr_auth._SCHEMA)
                dbp.return_value = Path("unused.db")
                with patch.object(edr_auth, "_connect", return_value=conn):
                    with self.assertRaises(ValueError):
                        edr_auth.ensure_bootstrap_admin()