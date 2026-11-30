from pathlib import Path

from backend import config, ioc_db


def test_preferred_path_uses_settings(tmp_path, monkeypatch):
    db = tmp_path / "custom_ioc.db"
    db.write_bytes(b"SQLite format 3\x00" + b"\x00" * 200)
    monkeypatch.delenv("FORENSIC_IOC_DB", raising=False)
    monkeypatch.setattr(config, "get_ioc_db_path_setting", lambda: str(db))
    assert ioc_db.preferred_ioc_db_path() == db.resolve()
    assert ioc_db.discover_ioc_db() == db.resolve()
    layout = ioc_db.source_layout()
    assert layout["source"] == "settings"
    assert layout["exists"] is True


def test_env_overrides_settings(tmp_path, monkeypatch):
    env_db = tmp_path / "env.db"
    env_db.write_bytes(b"SQLite format 3\x00" + b"\x00" * 200)
    settings_db = tmp_path / "settings.db"
    settings_db.write_bytes(b"SQLite format 3\x00" + b"\x00" * 200)
    monkeypatch.setenv("FORENSIC_IOC_DB", str(env_db))
    monkeypatch.setattr(config, "get_ioc_db_path_setting", lambda: str(settings_db))
    assert ioc_db.preferred_ioc_db_path() == env_db.resolve()
    assert ioc_db.source_layout()["source"] == "env"


def test_configure_rejects_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("FORENSIC_IOC_DB", raising=False)
    out = ioc_db.configure_ioc_db_path(str(tmp_path / "nope.db"))
    assert out["ok"] is False
    assert "不存在" in out["error"]
