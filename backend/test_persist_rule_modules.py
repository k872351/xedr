from backend.agent_edr import _etype_to_rule_modules
from backend.agent_rules import _path_prefix_allowed, has_scoped_module_rules, match_snapshot
from backend.sql_text_search import text_search_variants


def test_persist_service_maps_to_service_module():
    detail = {
        "label": "Services",
        "watch": "services",
        "value": r'cmd /c cd /d "C:\bstlog\s1FVIJ\4JR4b\oyQwAz\lPSK\" && start "" "C:\bstlog\s1FVIJ\4JR4b\oyQwAz\lPSK\mHrRIL.exe"',
        "key": r"HKLM\SYSTEM\CurrentControlSet\Services\p2tzwbQ\ImagePath",
    }
    mods = _etype_to_rule_modules("persist_add", detail)
    assert "service" in mods


def test_bstlog_path_prefix_matches_command_imagepath():
    item = {
        "path": 'cmd /c start "" "C:\\bstlog\\s1FVIJ\\4JR4b\\oyQwAz\\lPSK\\mHrRIL.exe"',
        "value": 'cmd /c start "" "C:\\bstlog\\s1FVIJ\\4JR4b\\oyQwAz\\lPSK\\mHrRIL.exe"',
    }
    assert _path_prefix_allowed(item, ["\\bstlog\\"]) is True
    assert _path_prefix_allowed(item, ["C:\\bstlog\\"]) is True


def test_search_variants_include_tail():
    vs = text_search_variants("C:\\bstlog")
    assert "C:\\bstlog" in vs
    assert "bstlog" in vs
    assert "C:\\\\bstlog" in vs


def test_match_snapshot_bstlog_service_rule(monkeypatch):
    rules = [
        {
            "id": "agent-5b1f3a00be",
            "title": "C盘可疑权限维持",
            "modules": ["service"],
            "fields": ["path", "command", "value"],
            "patterns": ["*"],
            "file_exts": [],
            "path_prefixes": ["C:\\bstlog\\", "\\bstlog\\"],
            "match": "substring",
            "enabled": True,
            "source": "custom",
        }
    ]
    monkeypatch.setattr(
        "backend.agent_rules.list_rules",
        lambda enabled_only=True, include_sensor=True: rules,
    )
    hits = match_snapshot(
        "service",
        [
            {
                "name": "p2tzwbQ",
                    "path": 'cmd /c "C:\\bstlog\\s1FVIJ\\4JR4b\\oyQwAz\\lPSK\\mHrRIL.exe"',
                }
            ],
        )
    assert hits and hits[0]["rule_id"] == "agent-5b1f3a00be"


def test_match_snapshot_bstlog_process_rule(monkeypatch):
    rules = [
        {
            "id": "agent-5b1f3a00be",
            "title": "C盘可疑权限维持",
            "modules": ["process"],
            "fields": ["path", "command_line", "name"],
            "patterns": ["*"],
            "file_exts": [],
            "path_prefixes": ["C:\\bstlog\\", "\\bstlog\\"],
            "match": "substring",
            "enabled": True,
            "source": "custom",
        }
    ]
    monkeypatch.setattr(
        "backend.agent_rules.list_rules",
        lambda enabled_only=True, include_sensor=True: rules,
    )
    hits = match_snapshot(
        "process",
        [{"name": "mHrRIL.exe", "path": "C:\\bstlog\\s1FVIJ\\4JR4b\\oyQwAz\\lPSK\\mHrRIL.exe"}],
    )
    assert hits and hits[0]["rule_id"] == "agent-5b1f3a00be"


def test_has_scoped_process_rules(monkeypatch):
    monkeypatch.setattr(
        "backend.agent_rules.list_rules",
        lambda enabled_only=True, include_sensor=True: [
            {
                "id": "x",
                "modules": ["process"],
                "path_prefixes": ["C:\\bstlog\\"],
                "enabled": True,
            }
        ],
    )
    assert has_scoped_module_rules("process") is True
