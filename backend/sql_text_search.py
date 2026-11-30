# -*- coding: utf-8 -*-
"""SQLite 文本检索辅助：避免 LIKE 把 \\ 当转义，并兼容 JSON 中的双反斜杠路径。"""
from __future__ import annotations

from typing import List, Sequence, Tuple


def text_search_variants(q: str) -> List[str]:
    """Generate literal search variants for Windows paths in plain text and JSON."""
    raw = str(q or "").strip()
    if not raw:
        return []
    # 浏览器/脚本若把 \b 解析成退格，尽量还原常见盘符路径
    if "\b" in raw:
        raw = raw.replace("\b", "\\b")
    out: List[str] = [raw]
    if "\\" in raw:
        # detail_json / payload_json 里路径常为 C:\\bstlog
        out.append(raw.replace("\\", "\\\\"))
    if "/" in raw:
        slash = raw.replace("/", "\\")
        out.append(slash)
        out.append(slash.replace("\\", "\\\\"))
    elif "\\" in raw:
        out.append(raw.replace("\\", "/"))
    # 末段目录名：C:\bstlog → bstlog（兼容反斜杠被吞掉的检索）
    for sep in ("\\", "/"):
        if sep in raw:
            tail = raw.rstrip(sep).split(sep)[-1].strip()
            if len(tail) >= 3 and tail.lower() not in {x.lower() for x in out}:
                out.append(tail)
            break
    seen = set()
    uniq: List[str] = []
    for item in out:
        if item and item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq


def build_instr_clause(columns: Sequence[str], q: str) -> Tuple[str, List[str]]:
    """Build OR of INSTR(LOWER(col), ?) > 0 over query variants (case-insensitive)."""
    variants = text_search_variants(q)
    if not variants or not columns:
        return "1=1", []
    parts: List[str] = []
    args: List[str] = []
    for col in columns:
        col = str(col or "").strip()
        if not col:
            continue
        for v in variants:
            parts.append(f"INSTR(LOWER(IFNULL({col},'')), ?) > 0")
            args.append(v.lower())
    if not parts:
        return "1=1", []
    return "(" + " OR ".join(parts) + ")", args
