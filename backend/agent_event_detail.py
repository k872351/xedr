"""Bound and rank event detail payloads before persistence or display."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional


_DETAIL_MAX = 4000
_BB_DETAIL_MAX = 12000


def _shrink(obj: Any, cap: int) -> Any:
    if isinstance(obj, str):
        return obj if len(obj) <= cap else obj[:cap] + "…"
    if isinstance(obj, dict):
        return {k: _shrink(v, cap) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_shrink(v, cap) for v in obj[:50]]
    return obj


def _slim_related_hit(h: Any, *, path_cap: int = 160, cmd_cap: int = 180) -> Dict[str, Any]:
    if not isinstance(h, dict):
        return {}
    return {
        "event_id": h.get("event_id"),
        "rule_id": str(h.get("rule_id") or "")[:80],
        "title": str(h.get("title") or "")[:140],
        "summary": str(h.get("summary") or "")[:180],
        "matched": str(h.get("matched") or "")[:180],
        "etype": str(h.get("etype") or "")[:40],
        "module": str(h.get("module") or "")[:40],
        "process_name": str(h.get("process_name") or h.get("name") or "")[:80],
        "pid": h.get("pid"),
        "ppid": h.get("ppid"),
        "parent_name": str(h.get("parent_name") or "")[:80],
        "user": str(h.get("user") or "")[:80],
        "path": str(h.get("path") or "")[:path_cap],
        "command_line": str(h.get("command_line") or "")[:cmd_cap],
        "reg_key": str(h.get("reg_key") or "")[:180],
        "value_name": str(h.get("value_name") or "")[:80],
        "value": str(h.get("value") or "")[:120],
        "remote": str(h.get("remote") or "")[:80],
        "domain": str(h.get("domain") or "")[:120],
        "severity": str(h.get("severity") or "")[:16],
        "created_at": str(h.get("created_at") or "")[:32],
    }


def _slim_building_block(obj: Dict[str, Any], *, hit_n: int, path_cap: int, cmd_cap: int) -> Dict[str, Any]:
    slim = {
        "building_block_upgrade": True,
        "etype": "building_block_upgrade",
        "distinct_rules": [str(x)[:80] for x in (obj.get("distinct_rules") or [])[:16]],
        "tactics": [str(x)[:48] for x in (obj.get("tactics") or [])[:12]],
        "window_sec": obj.get("window_sec") or 1800,
        "related_count": int(obj.get("related_count") or len(obj.get("related_hits") or []) or 0),
        "matched": str(obj.get("matched") or "")[:800],
        "investigation": str(obj.get("investigation") or "")[:400],
        "risk_score": obj.get("risk_score"),
    }
    hits_in: List[Any] = list(obj.get("related_hits") or [])[:hit_n]
    slim["related_hits"] = [
        h for h in (_slim_related_hit(x, path_cap=path_cap, cmd_cap=cmd_cap) for x in hits_in) if h
    ]
    return slim


def _salvage_building_block_preview(prev: str) -> Optional[Dict[str, Any]]:
    """preview 被二次截断时，尽量捞出规则列表与完整子告警对象。"""
    import re

    s = str(prev or "")
    if "building_block_upgrade" not in s and "related_hits" not in s:
        return None
    out: Dict[str, Any] = {
        "building_block_upgrade": True,
        "etype": "building_block_upgrade",
        "distinct_rules": [],
        "related_hits": [],
        "tactics": [],
        "_was_truncated": True,
        "_partial": True,
    }
    m = re.search(r'"distinct_rules"\s*:\s*\[(.*?)\]', s, re.S)
    if m:
        out["distinct_rules"] = re.findall(r'"([^"]+)"', m.group(1))[:20]
    m = re.search(r'"tactics"\s*:\s*\[(.*?)\]', s, re.S)
    if m:
        out["tactics"] = re.findall(r'"([^"]+)"', m.group(1))[:12]
    m = re.search(r'"window_sec"\s*:\s*(\d+)', s)
    if m:
        out["window_sec"] = int(m.group(1))
    m = re.search(r'"investigation"\s*:\s*"((?:\\.|[^"\\])*)"', s)
    if m:
        try:
            out["investigation"] = json.loads(f'"{m.group(1)}"')[:400]
        except Exception:
            out["investigation"] = m.group(1)[:400]
    m = re.search(r'"matched"\s*:\s*"((?:\\.|[^"\\])*)"', s)
    if m:
        try:
            out["matched"] = json.loads(f'"{m.group(1)}"')[:800]
        except Exception:
            out["matched"] = m.group(1)[:800]
    # 扫描 related_hits 数组内完整 {...}
    idx = s.find('"related_hits"')
    if idx >= 0:
        bracket = s.find("[", idx)
        if bracket >= 0:
            i = bracket + 1
            n = len(s)
            while i < n and len(out["related_hits"]) < 16:
                while i < n and s[i] in " \r\n\t,":
                    i += 1
                if i >= n or s[i] != "{":
                    break
                depth = 0
                start = i
                in_str = False
                esc = False
                while i < n:
                    ch = s[i]
                    if in_str:
                        if esc:
                            esc = False
                        elif ch == "\\":
                            esc = True
                        elif ch == '"':
                            in_str = False
                    else:
                        if ch == '"':
                            in_str = True
                        elif ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                            if depth == 0:
                                chunk = s[start : i + 1]
                                try:
                                    hit = json.loads(chunk)
                                    if isinstance(hit, dict):
                                        out["related_hits"].append(_slim_related_hit(hit))
                                except Exception:
                                    pass
                                i += 1
                                break
                    i += 1
                else:
                    break
    out["related_count"] = len(out["related_hits"])
    if not out.get("matched") and out["related_hits"]:
        bits = []
        for i, h in enumerate(out["related_hits"][:8], 1):
            bits.append(f"{i}) {h.get('title') or h.get('rule_id') or ''}")
        out["matched"] = " | ".join(bits)
    if not out.get("investigation"):
        out["investigation"] = (
            f"详情曾被截断，已部分还原 {len(out['related_hits'])} 条子告警、"
            f"{len(out['distinct_rules'])} 条规则。请点击子告警打开完整详情。"
        )
    if out["distinct_rules"] or out["related_hits"]:
        return out
    return None


def unwrap_truncated_preview(obj: Any) -> Any:
    """把 {truncated, preview:\"{...}\"} 还原为内层 dict（完整或残片 salvage）。"""
    if not isinstance(obj, dict):
        return obj
    if not obj.get("truncated"):
        return obj
    prev = obj.get("preview")
    if not isinstance(prev, str) or not prev.lstrip().startswith("{"):
        return obj
    try:
        inner = json.loads(prev)
    except ValueError:
        salvaged = _salvage_building_block_preview(prev)
        return salvaged if salvaged else obj
    if isinstance(inner, dict) and (
        inner.get("building_block_upgrade")
        or inner.get("related_hits")
        or inner.get("etype")
        or len(inner) > 2
    ):
        out = dict(inner)
        out["_was_truncated"] = True
        return out
    salvaged = _salvage_building_block_preview(prev)
    return salvaged if salvaged else obj


def fit_detail(raw: Any) -> str:
    """告警详情统一存 JSON：dict/list 正常序列化，超长时逐级收缩字符串字段而不是硬截断（硬截断会破坏 JSON）。"""
    if raw is None or raw == "":
        return ""
    obj = raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s.startswith(("{", "[")):
            return json.dumps({"message": s[:_DETAIL_MAX - 40]}, ensure_ascii=False)
        try:
            obj = json.loads(s)
        except ValueError:
            return json.dumps({"message": s[:_DETAIL_MAX - 40], "truncated": True}, ensure_ascii=False)
    obj = unwrap_truncated_preview(obj)
    # 多阶段积木：优先保结构（related_hits），避免变成 truncated+preview 字符串墙
    if isinstance(obj, dict) and (
        obj.get("building_block_upgrade")
        or str(obj.get("etype") or "") == "building_block_upgrade"
        or isinstance(obj.get("related_hits"), list)
    ):
        for hit_n, path_cap, cmd_cap in (
            (12, 180, 200),
            (8, 140, 140),
            (6, 100, 100),
            (4, 80, 80),
        ):
            slim = _slim_building_block(obj, hit_n=hit_n, path_cap=path_cap, cmd_cap=cmd_cap)
            try:
                out = json.dumps(slim, ensure_ascii=False, default=str)
            except (TypeError, ValueError):
                break
            if len(out) <= _BB_DETAIL_MAX:
                return out
        # 最后保底仍返回结构化最小集
        slim = _slim_building_block(obj, hit_n=3, path_cap=60, cmd_cap=60)
        return json.dumps(slim, ensure_ascii=False, default=str)
    try:
        out = json.dumps(obj, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return json.dumps({"message": str(raw)[:_DETAIL_MAX - 40]}, ensure_ascii=False)
    for cap in (1500, 800, 300, 120):
        if len(out) <= _DETAIL_MAX:
            return out
        out = json.dumps(_shrink(obj, cap), ensure_ascii=False, default=str)
    if len(out) <= _DETAIL_MAX:
        return out
    return json.dumps({"truncated": True, "preview": out[:_DETAIL_MAX - 60]}, ensure_ascii=False)


def _detail_score(s: str) -> int:
    if not s:
        return 0
    try:
        o = json.loads(s) if s.lstrip().startswith(("{", "[")) else None
    except ValueError:
        return max(1, len(s) // 10)
    if not isinstance(o, dict):
        return max(1, len(s) // 10)
    # 只有 raw/etype 的截断残骸视为几乎无信息
    if "raw" in o and len(o) <= 2:
        return 1
    n = 0
    for k, v in o.items():
        if v in (None, "", [], {}):
            continue
        n += 2
        if isinstance(v, dict):
            n += sum(1 for x in v.values() if x not in (None, "", [], {}))
        elif isinstance(v, str) and len(v) > 20:
            n += 1
    return n


def _detail_richer(new: str, old: str) -> bool:
    return _detail_score(new) >= _detail_score(old) and bool(new)
