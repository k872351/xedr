"""Regression: hidden_filter matching for file/dir snapshot items."""

from backend.agent_rules import (
    _hidden_allowed,
    _normalize_rule,
    match_snapshot,
)


def test_hidden_allowed_semantics():
    assert _hidden_allowed({"path": r"C:\Drivers"}, "") is True
    assert _hidden_allowed({"path": r"C:\Drivers"}, "any") is True
    assert _hidden_allowed({"path": r"C:\Drivers"}, "hidden") is False  # missing field
    assert _hidden_allowed({"path": r"C:\Drivers", "hidden": True}, "hidden") is True
    assert _hidden_allowed({"path": r"C:\Drivers", "hidden": False}, "hidden") is False
    assert _hidden_allowed({"path": r"C:\Drivers", "hidden": False}, "not_hidden") is True
    assert _hidden_allowed({"path": r"C:\Drivers", "hidden": True}, "not_hidden") is False


def test_normalize_allows_hidden_only_with_star_pattern():
    rule = _normalize_rule(
        {
            "title": "隐藏 Drivers 目录",
            "modules": ["file"],
            "path_prefixes": [r"C:\Drivers", "\\Drivers\\"],
            "hidden_filter": "hidden",
            "patterns": "*",
            "fields": "path,name",
            "match": "substring",
            "enabled": True,
        }
    )
    assert rule["hidden_filter"] == "hidden"
    assert rule["patterns"] == ["*"]


def test_normalize_hidden_without_patterns_gets_star():
    rule = _normalize_rule(
        {
            "title": "仅 Hidden",
            "modules": ["file"],
            "hidden_filter": "hidden",
            "path_prefixes": ["\\Drivers\\"],
            "fields": "path,name",
            "match": "substring",
            "enabled": True,
        }
    )
    assert rule["patterns"] == ["*"]


def test_match_snapshot_hits_hidden_dir(monkeypatch):
    rules = [
        {
            "id": "agent-hidden-drivers",
            "title": "隐藏 Drivers",
            "severity": "high",
            "modules": ["file"],
            "fields": ["path", "name"],
            "patterns": ["*"],
            "file_exts": [],
            "signed_filter": "",
            "hidden_filter": "hidden",
            "path_prefixes": ["\\Drivers\\"],
            "match": "substring",
            "enabled": True,
            "source": "custom",
        }
    ]
    monkeypatch.setattr("backend.agent_rules.list_rules", lambda enabled_only=True, include_sensor=True: rules)
    hits = match_snapshot(
        "file",
        [
            {
                "name": "Drivers",
                "path": "C:\\Drivers\\",
                "is_dir": True,
                "hidden": True,
            },
            {
                "name": "Windows",
                "path": "C:\\Windows\\",
                "is_dir": True,
                "hidden": False,
            },
        ],
    )
    assert len(hits) == 1
    assert hits[0]["rule_id"] == "agent-hidden-drivers"
    assert hits[0]["matched"] in ("hidden=true", "*")
    assert "Drivers" in str(hits[0].get("evidence") or "")
