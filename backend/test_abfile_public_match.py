"""Abfile rules must hit Public paths used in alerts."""

from backend.abnormal_files import _match_abfile_rules
from backend.agent_rules import _match_text, _normalize_path_prefix


def test_normalize_bare_drive_double_slash():
    assert _normalize_path_prefix("C:\\\\") == "C:\\"
    assert _normalize_path_prefix("C:\\") == "C:\\"
    assert _normalize_path_prefix("C:\\Users\\Public\\") == "C:\\Users\\Public\\"
    assert _normalize_path_prefix("C:\\Users\\Public\\\\") == "C:\\Users\\Public\\\\"


def test_bad_regex_falls_back_to_substring():
    blob = r"c:\users\public\evil.exe"
    assert _match_text(blob, [r"\Public\*"], "regex")  # invalid regex → literal Public


def test_abfile_rules_hit_public(monkeypatch):
    rules = [
        {
            "id": "ab-public",
            "title": "Public abfile",
            "category": "abfile",
            "abfile": True,
            "modules": ["file"],
            "fields": ["path", "name"],
            "patterns": ["*"],
            "file_exts": ["exe"],
            "path_prefixes": ["C:\\Users\\Public\\"],  # recursive (one trailing slash)
            "match": "substring",
            "enabled": True,
        }
    ]
    monkeypatch.setattr(
        "backend.agent_rules.list_rules",
        lambda enabled_only=True, include_sensor=False: rules,
    )
    hits = _match_abfile_rules(
        {"path": r"C:\Users\Public\vbs\1.exe", "name": "1.exe", "ext": "exe"}
    )
    assert hits and hits[0]["rule_id"] == "ab-public"
