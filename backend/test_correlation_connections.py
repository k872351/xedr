from backend import correlation_engine as ce


def test_connection_brief_parses_summary_remote():
    ev = {
        "etype": "network_connect_etw",
        "summary": "ETW外联: rundll32.exe (1.2.3.4:443)",
        "detail": {"process_name": "rundll32.exe", "pid": 7324},
        "ts": "2026-11-26T12:00:00",
    }
    b = ce._connection_brief(ev)
    assert b["remote"] == "1.2.3.4:443"
    assert b["process_name"] == "rundll32.exe"
    assert b["pid"] == 7324


def test_emit_copies_network_fields(monkeypatch):
    captured = {}

    def fake_report(payload):
        captured["payload"] = payload
        return {"ok": True}

    monkeypatch.setattr(ce.agent_protocol, "report_event", fake_report)
    monkeypatch.setattr(ce.risk_scoring, "report", lambda *a, **k: None)
    ok = ce._emit(
        "aid",
        "host1",
        {"id": "corr.net.lolbin_connect_burst", "title": "LOLBin 多次外联", "severity": "medium", "building_block": True},
        {
            "etype": "network_connect_etw",
            "summary": "ETW外联: rundll32.exe (8.8.8.8:53)",
            "detail": {"process_name": "rundll32.exe", "pid": 1, "remote": "8.8.8.8:53"},
            "ts": "2026-11-26T12:00:00",
        },
        evidence="180s 窗口内第 3 次命中",
        extra={
            "hit_count": 3,
            "connections": [{"remote": "8.8.8.8:53", "process_name": "rundll32.exe"}],
            "remotes": ["8.8.8.8:53"],
        },
    )
    assert ok
    detail = captured["payload"]["detail"]
    assert detail["remote"] == "8.8.8.8:53"
    assert detail["process_name"] == "rundll32.exe"
    assert detail["connections"][0]["remote"] == "8.8.8.8:53"
