"""Regression: path search with backslashes (C:\\Drivers)."""

import sqlite3

from backend.sql_text_search import build_instr_clause, text_search_variants


def test_text_search_variants_double_backslash_for_json():
    variants = text_search_variants("C:\\Drivers")
    assert "C:\\Drivers" in variants
    assert "C:\\\\Drivers" in variants


def test_instr_finds_json_escaped_path():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE t (summary TEXT, detail_json TEXT)")
    conn.execute(
        "INSERT INTO t VALUES (?, ?)",
        ("file create", '{"path":"C:\\\\Drivers\\\\Ed9j\\\\1.exe"}'),
    )
    sql, args = build_instr_clause(("summary", "detail_json"), "C:\\Drivers")
    rows = conn.execute(f"SELECT 1 FROM t WHERE {sql}", args).fetchall()
    assert len(rows) == 1
    # bare LIKE with default escape would miss
    like_rows = conn.execute(
        "SELECT 1 FROM t WHERE detail_json LIKE ?",
        ("%C:\\Drivers%",),
    ).fetchall()
    assert len(like_rows) == 0


def test_exclude_patterns_in_match_snapshot(monkeypatch):
    from backend import agent_rules

    rules = [
        {
            "id": "r1",
            "title": "Drivers",
            "severity": "high",
            "modules": ["file"],
            "fields": ["path", "name"],
            "patterns": ["*"],
            "exclude_patterns": ["legit-allow"],
            "file_exts": [],
            "path_prefixes": ["\\Drivers\\"],
            "match": "substring",
            "enabled": True,
            "source": "custom",
        }
    ]
    monkeypatch.setattr(agent_rules, "list_rules", lambda enabled_only=True, include_sensor=True: rules)
    hits = agent_rules.match_snapshot(
        "file",
        [{"name": "a.exe", "path": "C:\\Drivers\\a.exe"}],
    )
    assert len(hits) == 1
    hits2 = agent_rules.match_snapshot(
        "file",
        [{"name": "a.exe", "path": "C:\\Drivers\\legit-allow\\a.exe"}],
    )
    assert len(hits2) == 0
