import json

from backend.agent_event_detail import fit_detail


def test_building_block_fit_keeps_structure():
    detail = {
        "building_block_upgrade": True,
        "etype": "building_block_upgrade",
        "distinct_rules": [f"elastic-{i}-linux.file_create" for i in range(12)],
        "tactics": ["execution"],
        "window_sec": 1800,
        "investigation": "same host multi bb",
        "matched": "1) a | 2) b",
        "related_hits": [
            {
                "event_id": 100 + i,
                "rule_id": f"elastic-{i}-linux.file_create",
                "title": f"Rule {i} " + ("x" * 80),
                "summary": "文件创建(Sysmon): demo.bin " + ("y" * 120),
                "path": r"C:\ProgramData\Packages\demo\file.exe " + ("z" * 200),
                "command_line": "cmd /c " + ("a" * 300),
                "process_name": "svchost.exe",
                "pid": 1100 + i,
                "severity": "medium",
            }
            for i in range(16)
        ],
    }
    out = fit_detail(detail)
    obj = json.loads(out)
    assert obj.get("building_block_upgrade") is True
    assert obj.get("etype") == "building_block_upgrade"
    assert isinstance(obj.get("related_hits"), list)
    assert len(obj["related_hits"]) >= 1
    assert "preview" not in obj or obj.get("truncated") is not True
