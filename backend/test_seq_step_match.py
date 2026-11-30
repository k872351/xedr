# -*- coding: utf-8 -*-
from backend.agent_edr import _step_match


def test_file_step_matches_fim_events():
    step = {"etype_contains": "file", "summary_contains": ".lnk"}
    assert _step_match(
        {"etype": "fim_add", "summary": "FIM新增: bait.lnk", "detail": {"path": r"C:\Users\k\Desktop\bait.lnk"}},
        step,
    )
    assert _step_match(
        {"etype": "fim_modify", "summary": "FIM修改: Microsoft Edge.lnk", "detail": {"path": r"C:\Users\k\Desktop\Microsoft Edge.lnk"}},
        step,
    )
    assert _step_match(
        {"etype": "file_create", "summary": "文件创建: drop.exe", "detail": {"path": r"C:\Users\Public\drop.exe", "name": "drop.exe"}},
        {"etype_contains": "file", "name_regex": r"(?i)\.exe$"},
    )


def test_process_step_skips_exit():
    step = {"etype_contains": "process", "name_regex": r"(?i)cmd\.exe"}
    assert not _step_match(
        {"etype": "process_exit", "summary": "进程退出: cmd.exe", "detail": {"name": "cmd.exe"}},
        step,
    )
    assert _step_match(
        {"etype": "process_create_etw", "summary": "进程创建: cmd.exe", "detail": {"name": "cmd.exe"}},
        step,
    )


def test_name_contains_comma_or():
    step = {"etype_contains": "process", "name_contains": "cmd, powershell, pwsh"}
    assert _step_match(
        {"etype": "process_create", "summary": "进程创建: powershell.exe", "detail": {"name": "powershell.exe"}},
        step,
    )
    assert not _step_match(
        {"etype": "process_create", "summary": "进程创建: notepad.exe", "detail": {"name": "notepad.exe"}},
        step,
    )
