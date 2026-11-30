# -*- coding: utf-8 -*-
"""威胁事件 detail 从时间线回填 / 补全（PTM、EVM、SCA 等缺字段告警）。"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_CONFIG = Path(__file__).resolve().parent.parent / "config" / "agent_ptm_rules.json"
_PTM_RULES: Optional[Dict[str, Dict[str, Any]]] = None

_USEFUL = frozenset({
    "matched", "chain", "command_line", "path", "reg_key", "key", "remote", "remote_ip",
    "domain", "local", "process_name", "name", "value", "value_name", "source_summary",
    "checks",
})


def _fill_sequence_from_steps(d: Dict[str, Any]) -> bool:
    """sequence_hit：用 steps/chain_summary 补 matched 与展平字段。"""
    et = str(d.get("etype") or "")
    steps = d.get("steps") if isinstance(d.get("steps"), list) else []
    if et not in ("sequence_hit", "ptm_hit") and not steps:
        return False
    changed = False
    summary = str(d.get("chain_summary") or "").strip()
    if not summary and steps:
        summary = " → ".join(
            str(s.get("summary") or s.get("etype") or "") for s in steps if isinstance(s, dict)
        ).strip()
        if summary:
            d["chain_summary"] = summary
            changed = True
    if summary and not str(d.get("matched") or "").strip():
        d["matched"] = summary[:500]
        changed = True
    for s in steps:
        if not isinstance(s, dict):
            continue
        st = str(s.get("etype") or "").lower()
        sm = str(s.get("summary") or "")
        is_reg = (
            "registry" in st or "persist" in st or sm.startswith("注册表") or sm.startswith("持久化")
            or str(s.get("path") or "").upper().startswith(("HKLM", "HKCU", "HKCR", "HKU", "HKEY_"))
        )
        for k in ("pid", "ppid", "name", "process_name", "command_line", "user"):
            if s.get(k) not in (None, "") and d.get(k) in (None, ""):
                d[k] = s.get(k)
                changed = True
        if not is_reg:
            for k in ("path", "image"):
                p = s.get(k)
                if p not in (None, "") and d.get(k) in (None, ""):
                    if not str(p).upper().startswith(("HKLM", "HKCU", "HKCR", "HKU", "HKEY_")):
                        d[k] = p
                        changed = True
        else:
            rk = s.get("reg_key") or s.get("key") or s.get("path")
            if rk and d.get("reg_key") in (None, ""):
                d["reg_key"] = rk
                d.setdefault("key", rk)
                changed = True
        for k in ("remote", "remote_ip", "domain", "query", "local"):
            if s.get(k) not in (None, "") and d.get(k) in (None, ""):
                d[k] = s.get(k)
                changed = True
    if not d.get("name") and d.get("process_name"):
        d["name"] = d["process_name"]
        changed = True
    if et != "sequence_hit" and steps:
        d.setdefault("etype", "sequence_hit")
        changed = True
    return changed


def detail_is_thin(d: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(d, dict) or not d:
        return True
    if isinstance(d.get("failed"), list) and d["failed"] and not d.get("matched"):
        return True
    # 行为序列有 steps 但缺 matched / 展平字段 → 仍视为薄，走回填
    if str(d.get("etype") or "") == "sequence_hit" or (isinstance(d.get("steps"), list) and d.get("steps")):
        if not str(d.get("matched") or "").strip() or (
            not d.get("process_name") and not d.get("path") and not d.get("reg_key") and not d.get("remote")
        ):
            return True
    # 有实质证据字段则不算薄
    if d.get("chain") and isinstance(d["chain"], list) and d["chain"]:
        return False
    if d.get("matched") and len(str(d["matched"])) > 8:
        return False
    if any(d.get(k) for k in ("path", "reg_key", "key", "value", "value_name", "command_line", "remote", "remote_ip", "domain")):
        return False
    et = str(d.get("etype") or "")
    keys = {k for k, v in d.items() if v not in (None, "", [], {})}
    # summary / investigation 等说明字段不能单独撑起详情
    meta_only = keys <= {
        "etype", "rule_id", "rule_title", "title", "rule_source", "building_block",
        "count", "failed", "steps", "window_sec", "first", "entity_id", "parent_entity_id",
        "pid", "evm_rev", "source_etype", "event_ts", "summary", "investigation",
        "risk_score", "building_block_upgrade", "distinct_rules", "tactics", "correlation",
        "correlation_rule_id", "mitre", "elastic_rule_id", "chain_summary",
    }
    if et in ("ptm_hit", "evm_hit", "sequence_hit") and meta_only:
        return True
    if et.startswith("persist") or et.startswith("registry"):
        return True
    if str(d.get("module") or "") == "sca" or (d.get("failed") and not d.get("matched")):
        if isinstance(d.get("failed"), list) and d["failed"]:
            return True
    return meta_only and not d.get("path")


def _load_ptm_rules() -> Dict[str, Dict[str, Any]]:
    global _PTM_RULES
    if _PTM_RULES is not None:
        return _PTM_RULES
    out: Dict[str, Dict[str, Any]] = {}
    try:
        raw = json.loads(_CONFIG.read_text(encoding="utf-8"))
        for r in raw.get("rules") or []:
            if isinstance(r, dict) and r.get("id"):
                out[str(r["id"])] = r
    except Exception:
        pass
    _PTM_RULES = out
    return out


def _parse_detail(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.lstrip().startswith("{"):
        try:
            o = json.loads(raw)
            return o if isinstance(o, dict) else {}
        except ValueError:
            return {}
    return {}


def _timeline_evidence(row: sqlite3.Row) -> Dict[str, Any]:
    try:
        d = json.loads(row["detail_json"] or "{}")
    except Exception:
        d = {}
    if not isinstance(d, dict):
        d = {}
    out: Dict[str, Any] = {"etype": row["etype"], "summary": row["summary"]}
    try:
        if row["ts"]:
            out["ts"] = row["ts"]
    except (KeyError, IndexError, TypeError):
        pass
    for k in (
        "path", "key", "reg_key", "hive", "value", "value_name", "name", "process_name",
        "command_line", "command", "remote", "remote_ip", "domain", "local", "proto", "pid",
        "parent_name", "ppid", "operation", "image", "module_name", "entity_id",
        "process_path", "script_block", "payload",
        "job_name", "remote_url", "local_path", "owner", "payload_path",
        "signed", "signer", "sha256", "md5", "company", "user",
    ):
        if d.get(k) not in (None, ""):
            out[k] = d[k]
    if not out.get("reg_key") and out.get("key"):
        out["reg_key"] = out["key"]
    return out


def _step_match(step: Dict[str, Any], etype: str, summary: str, det: Dict[str, Any]) -> bool:
    if not step:
        return False
    want = str(step.get("etype") or "").strip().lower()
    if want and want != str(etype or "").lower():
        return False
    sub = str(step.get("summary_contains") or "")
    if sub and sub.lower() not in str(summary or "").lower():
        return False
    pr = str(step.get("path_regex") or "")
    if pr:
        path = str(det.get("path") or det.get("reg_key") or det.get("key") or "")
        try:
            if not re.search(pr, path, re.I):
                return False
        except re.error:
            return False
    return True


def _build_matched_from_chain(chain: List[Dict[str, Any]]) -> str:
    parts: List[str] = []
    for i, c in enumerate(chain[:8]):
        s = str(c.get("summary") or c.get("etype") or "").strip()
        rk = str(c.get("reg_key") or c.get("key") or "").strip()
        if rk:
            vn = str(c.get("value_name") or "")
            val = str(c.get("value") or "")
            if vn or val:
                s = f"{rk} → {vn}={val}".strip()
            else:
                s = rk
        elif c.get("remote") or c.get("remote_ip"):
            s = str(c.get("summary") or c.get("process_name") or "network")
            rm = str(c.get("remote") or c.get("remote_ip"))
            s = f"{s} → {rm}"
            if c.get("domain"):
                s += f" ({c['domain']})"
        if s:
            parts.append(f"{i + 1}) {s}")
    return " | ".join(parts)[:500]


def _sca_matched(d: Dict[str, Any]) -> str:
    """失败检查展示为「未通过：期望项」，避免把检查标题误读成已满足的特征。"""
    failed = d.get("failed")
    if not isinstance(failed, list):
        return ""
    names = []
    for x in failed:
        if isinstance(x, dict):
            t = str(x.get("title") or x.get("id") or "").strip()
            if t:
                names.append(f"未通过：{t}")
        elif x:
            names.append(f"未通过：{x}")
    return "；".join(names)[:500]


def _find_process_command(
    conn: sqlite3.Connection,
    agent_id: str,
    *,
    pid: int = 0,
    entity_id: str = "",
) -> Optional[Dict[str, Any]]:
    if pid:
        try:
            row = conn.execute(
                """SELECT command_line, path, name, ppid, parent_entity_id, user
                   FROM agent_processes WHERE agent_id=? AND pid=?
                   ORDER BY last_seen DESC LIMIT 1""",
                (agent_id, int(pid)),
            ).fetchone()
            if row and str(row["command_line"] or "").strip():
                return {
                    "command_line": str(row["command_line"]).strip(),
                    "path": row["path"] or "",
                    "name": row["name"] or "",
                    "process_name": row["name"] or "",
                    "ppid": row["ppid"],
                    "user": row["user"] or "",
                }
        except sqlite3.Error:
            pass
    args: List[Any] = [agent_id]
    clauses = [
        "agent_id=?",
        "etype IN ('process_create_etw','process_create_live','process_create')",
    ]
    if pid:
        clauses.append("(detail_json LIKE ? OR summary LIKE ?)")
        args.extend([f'%"pid": {pid}%', f" {pid} "])
    elif entity_id:
        clauses.append("detail_json LIKE ?")
        args.append(f"%{entity_id[:16]}%")
    else:
        return None
    sql = f"""SELECT etype, summary, detail_json FROM agent_timeline
              WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT 8"""
    try:
        rows = conn.execute(sql, tuple(args)).fetchall()
    except sqlite3.Error:
        return None
    for row in rows:
        ev = _timeline_evidence(row)
        cmd = str(ev.get("command_line") or ev.get("command") or "").strip()
        if cmd:
            return ev
    return None


def _apply_command_line_backfill(
    conn: sqlite3.Connection,
    agent_id: str,
    d: Dict[str, Any],
) -> bool:
    if str(d.get("command_line") or d.get("command") or "").strip():
        return False
    chain = d.get("chain")
    if isinstance(chain, list):
        for c in reversed(chain):
            if not isinstance(c, dict):
                continue
            cmd = str(c.get("command_line") or c.get("command") or "").strip()
            if cmd:
                d["command_line"] = cmd
                if not d.get("pid") and c.get("pid"):
                    d["pid"] = c["pid"]
                if not d.get("process_name") and c.get("process_name"):
                    d["process_name"] = c["process_name"]
                if not d.get("path") and (c.get("path") or c.get("image")):
                    d["path"] = c.get("path") or c.get("image")
                return True
    try:
        pid = int(d.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    eid = str(d.get("entity_id") or "")
    info = _find_process_command(conn, agent_id, pid=pid, entity_id=eid)
    if not info:
        return False
    cmd = str(info.get("command_line") or info.get("command") or "").strip()
    if not cmd:
        return False
    d["command_line"] = cmd
    for k in ("path", "name", "process_name", "ppid", "user", "parent_name"):
        if not d.get(k) and info.get(k):
            d[k] = info[k]
    return True


def _find_persist_evidence(
    conn: sqlite3.Connection,
    agent_id: str,
    *,
    pid: int = 0,
) -> Optional[Dict[str, Any]]:
    clauses = ["agent_id=?", "etype LIKE 'persist_%'"]
    args: List[Any] = [agent_id]
    if pid:
        clauses.append("detail_json LIKE ?")
        args.append(f'%"pid": {pid}%')
    sql = f"""SELECT etype, summary, detail_json, ts FROM agent_timeline
              WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT 5"""
    try:
        rows = conn.execute(sql, tuple(args)).fetchall()
    except sqlite3.Error:
        return None
    if not rows:
        rows = conn.execute(
            """SELECT etype, summary, detail_json, ts FROM agent_timeline
               WHERE agent_id=? AND etype LIKE 'persist_%' ORDER BY id DESC LIMIT 3""",
            (agent_id,),
        ).fetchall()
    if not rows:
        return None
    return _timeline_evidence(rows[0])


def _find_bits_evidence(
    conn: sqlite3.Connection,
    agent_id: str,
    *,
    around_ts: str = "",
    hint: str = "",
) -> Optional[Dict[str, Any]]:
    """回填 BITS 任务：job / URL / 本地路径。"""
    try:
        rows = conn.execute(
            """SELECT etype, summary, detail_json, ts FROM agent_timeline
               WHERE agent_id=? AND etype='win_bits' ORDER BY id DESC LIMIT 40""",
            (agent_id,),
        ).fetchall()
    except sqlite3.Error:
        return None
    if not rows:
        return None
    hint_l = str(hint or "").strip().lower()
    if hint_l.startswith("bits:"):
        hint_l = hint_l.split(":", 1)[1].strip()
    # 优先：任务名/URL 与告警匹配，且带 local_path / remote_url
    scored: List[Tuple[int, Dict[str, Any]]] = []
    for r in rows:
        ev = _timeline_evidence(r)
        score = 0
        job = str(ev.get("job_name") or "").lower()
        url = str(ev.get("remote_url") or "").lower()
        local = str(ev.get("local_path") or "").lower()
        summ = str(ev.get("summary") or "").lower()
        if hint_l and (hint_l in job or hint_l in url or hint_l in local or hint_l in summ or job in hint_l):
            score += 5
        if ev.get("remote_url"):
            score += 2
        if ev.get("local_path"):
            score += 2
        if ev.get("job_name"):
            score += 1
        if ev.get("owner"):
            score += 1
        if score:
            scored.append((score, ev))
    if scored:
        scored.sort(key=lambda x: x[0], reverse=True)
        return scored[0][1]
    # 兜底最近一条有内容的
    for r in rows:
        ev = _timeline_evidence(r)
        if ev.get("local_path") or ev.get("remote_url") or ev.get("job_name"):
            return ev
    return _timeline_evidence(rows[0]) if rows else None


def _find_network_evidence(
    conn: sqlite3.Connection,
    agent_id: str,
    *,
    pid: int = 0,
    entity_id: str = "",
    around_ts: str,
) -> Optional[Dict[str, Any]]:
    args: List[Any] = [agent_id]
    clauses = ["agent_id=?", "etype='network_connect_etw'"]
    if pid:
        clauses.append("(detail_json LIKE ? OR summary LIKE ?)")
        args.extend([f'%"pid": {pid}%', f"%({pid}%)%"])
    elif entity_id:
        clauses.append("detail_json LIKE ?")
        args.append(f'%{entity_id[:16]}%')
    sql = f"""SELECT etype, summary, detail_json, ts FROM agent_timeline
              WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT 20"""
    try:
        rows = conn.execute(sql, tuple(args)).fetchall()
    except sqlite3.Error:
        return None
    if not rows:
        rows = conn.execute(
            """SELECT etype, summary, detail_json, ts FROM agent_timeline
               WHERE agent_id=? AND etype='network_connect_etw' ORDER BY id DESC LIMIT 5""",
            (agent_id,),
        ).fetchall()
    if not rows:
        return None
    return _timeline_evidence(rows[0])


def _find_registry_chain(
    conn: sqlite3.Connection,
    agent_id: str,
    steps: List[Dict[str, Any]],
    *,
    limit: int = 8,
) -> List[Dict[str, Any]]:
    try:
        rows = conn.execute(
            """SELECT etype, summary, detail_json, ts FROM agent_timeline
               WHERE agent_id=? AND etype='registry_set' ORDER BY id DESC LIMIT ?""",
            (agent_id, max(limit * 3, 24)),
        ).fetchall()
    except sqlite3.Error:
        return []
    rows = list(reversed(rows))
    chain: List[Dict[str, Any]] = []
    step_i = 0
    for row in rows:
        if step_i >= len(steps):
            break
        try:
            det = json.loads(row["detail_json"] or "{}")
        except Exception:
            det = {}
        if not isinstance(det, dict):
            det = {}
        if _step_match(steps[step_i], row["etype"], row["summary"], det):
            chain.append(_timeline_evidence(row))
            step_i += 1
    if len(chain) >= 2:
        return chain
    # 宽松：最近 N 条 registry_set
    if len(rows) >= 2:
        return [_timeline_evidence(r) for r in rows[-2:]]
    return chain


def _find_generic_sequence_chain(
    conn: sqlite3.Connection,
    agent_id: str,
    steps: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    if not steps:
        return []
    etypes = list({str(s.get("etype") or "").strip() for s in steps if s.get("etype")})
    if not etypes:
        return []
    placeholders = ",".join("?" for _ in etypes)
    try:
        rows = conn.execute(
            f"""SELECT etype, summary, detail_json, ts FROM agent_timeline
                WHERE agent_id=? AND etype IN ({placeholders}) ORDER BY id DESC LIMIT 80""",
            (agent_id, *etypes),
        ).fetchall()
    except sqlite3.Error:
        return []
    rows = list(reversed(rows))
    chain: List[Dict[str, Any]] = []
    step_i = 0
    for row in rows:
        if step_i >= len(steps):
            break
        try:
            det = json.loads(row["detail_json"] or "{}")
        except Exception:
            det = {}
        if _step_match(steps[step_i], row["etype"], row["summary"], det or {}):
            chain.append(_timeline_evidence(row))
            step_i += 1
    return chain if len(chain) >= len(steps) else chain


def _normalize_bits_fields(d: Dict[str, Any], title: str = "") -> bool:
    """从 summary/matched/payload_path 推导 BITS 字段。返回是否有改动。"""
    changed = False
    et = str(d.get("etype") or "")
    t = str(title or "")
    is_bits = (
        et == "win_bits"
        or str(d.get("source_etype") or "") == "win_bits"
        or "BITS" in t.upper()
        or "bits" in str(d.get("rule_title") or "").lower()
    )
    if not is_bits:
        return False
    if not d.get("job_name"):
        for src in (d.get("summary"), d.get("source_summary"), d.get("matched")):
            s = str(src or "").strip()
            m = re.match(r"(?i)^BITS:\s*(.+)$", s)
            if m:
                d["job_name"] = m.group(1).strip()[:200]
                changed = True
                break
            if s and not s.lower().startswith("http") and "://" not in s and len(s) > 2:
                # matched 常直接是任务名
                if src is d.get("matched"):
                    d["job_name"] = s[:200]
                    changed = True
                    break
    if not d.get("remote_url"):
        for cand in (d.get("payload_path"), d.get("matched"), d.get("remote_url")):
            s = str(cand or "").strip()
            if s.lower().startswith("http"):
                d["remote_url"] = s[:500]
                changed = True
                break
    if not d.get("local_path"):
        pp = str(d.get("payload_path") or "").strip()
        if pp and not pp.lower().startswith("http"):
            d["local_path"] = pp[:400]
            changed = True
    if not d.get("matched"):
        hint = " · ".join(
            str(x) for x in (d.get("job_name"), d.get("remote_url"), d.get("local_path")) if x
        )
        if hint:
            d["matched"] = hint[:500]
            changed = True
    return changed


def _fill_bits_from_timeline(
    conn: sqlite3.Connection,
    agent_id: str,
    d: Dict[str, Any],
    *,
    title: str = "",
    created_at: str = "",
) -> bool:
    """缺 job/url/path/owner 时从时间线补齐。"""
    et = str(d.get("etype") or "")
    t = str(title or "")
    is_bits = (
        et == "win_bits"
        or str(d.get("source_etype") or "") == "win_bits"
        or "BITS" in t.upper()
        or "bits" in str(d.get("rule_title") or "").lower()
    )
    if not is_bits:
        return False
    changed = _normalize_bits_fields(d, title)
    missing = not (d.get("local_path") and d.get("remote_url") and d.get("job_name") and d.get("owner"))
    if not missing:
        return changed
    hint = str(d.get("job_name") or d.get("matched") or d.get("summary") or title or "")
    ev = _find_bits_evidence(
        conn, agent_id, around_ts=str(d.get("event_ts") or created_at), hint=hint,
    )
    if not ev:
        return changed
    for k, v in ev.items():
        if v not in (None, "") and not d.get(k):
            d[k] = v
            changed = True
    if not d.get("matched"):
        d["matched"] = " · ".join(
            str(x) for x in (d.get("job_name"), d.get("remote_url"), d.get("local_path")) if x
        ) or str(ev.get("summary") or "")[:500]
        changed = True
    d.setdefault("source_etype", "win_bits")
    if ev.get("summary") and not d.get("source_summary"):
        d["source_summary"] = ev["summary"]
        changed = True
    return changed


def _fill_correlation_connections(
    conn: sqlite3.Connection,
    agent_id: str,
    d: Dict[str, Any],
    *,
    title: str = "",
    created_at: str = "",
) -> bool:
    """频率外联类关联告警：补远程地址与 connections 列表。"""
    if not (d.get("correlation") or d.get("correlation_rule_id") or d.get("hit_count")):
        return False
    t = str(title or "")
    if "外联" not in t and "network" not in str(d.get("etype") or "").lower():
        return False
    if isinstance(d.get("connections"), list) and d["connections"] and (d.get("remote") or d.get("remote_ip")):
        return False
    pname = str(d.get("process_name") or d.get("name") or "").strip()
    pid = 0
    try:
        pid = int(d.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    win = max(60, min(int(d.get("window_sec") or 180), 3600))
    around = str(d.get("event_ts") or created_at or "")[:19]
    args: List[Any] = [agent_id]
    clauses = ["agent_id=?", "(etype LIKE 'network%' OR etype LIKE 'dns%' OR etype='http_request_etw')"]
    if pid > 0:
        clauses.append("(detail_json LIKE ? OR summary LIKE ?)")
        args.extend([f'%"pid": {pid}%', f"%({pid}%)%"])
    elif pname:
        clauses.append("(detail_json LIKE ? OR summary LIKE ?)")
        args.extend([f"%{pname}%", f"%{pname}%"])
    if around:
        clauses.append("ts<=?")
        args.append(around)
    sql = (
        f"SELECT etype, summary, detail_json, ts FROM agent_timeline "
        f"WHERE {' AND '.join(clauses)} ORDER BY ts DESC LIMIT 40"
    )
    try:
        rows = conn.execute(sql, tuple(args)).fetchall()
    except sqlite3.Error:
        return False
    if not rows:
        return False
    # 只取窗口内
    cutoff = ""
    if around:
        try:
            import datetime as _dt
            end = _dt.datetime.strptime(around, "%Y-%m-%dT%H:%M:%S")
            cutoff = (end - _dt.timedelta(seconds=win)).strftime("%Y-%m-%dT%H:%M:%S")
        except Exception:
            cutoff = ""
    instances: List[Dict[str, Any]] = []
    remotes: List[str] = []
    changed = False
    for row in rows:
        ts = str(row["ts"] or "")
        if cutoff and ts and ts < cutoff:
            continue
        ev = _timeline_evidence(row)
        if not ev:
            continue
        rem = str(ev.get("remote") or ev.get("remote_ip") or ev.get("domain") or "").strip()
        if not rem:
            m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})", str(row["summary"] or ""))
            if m:
                rem = m.group(1)
                ev["remote"] = rem
        if rem and rem not in remotes:
            remotes.append(rem)
        instances.append(ev)
        if len(instances) >= 12:
            break
    if not instances:
        return False
    d["connections"] = instances
    d["instances"] = instances
    d["remotes"] = remotes
    if remotes and not d.get("remote"):
        d["remote"] = remotes[0]
        d.setdefault("remote_ip", remotes[0].split(":")[0])
        changed = True
    for k in ("process_name", "name", "pid", "command_line", "path"):
        if not d.get(k) and instances[0].get(k) not in (None, ""):
            d[k] = instances[0].get(k)
            changed = True
    if not d.get("matched") and remotes:
        d["matched"] = f"{win}s 内外联 " + "、".join(remotes[:6])
        changed = True
    return True


def enrich_detail_from_timeline(
    conn: sqlite3.Connection,
    *,
    agent_id: str,
    title: str,
    detail: Dict[str, Any],
    created_at: str = "",
) -> Tuple[Dict[str, Any], bool]:
    """返回 (detail, changed)。"""
    d = dict(detail or {})
    changed = False
    if _apply_command_line_backfill(conn, agent_id, d):
        changed = True
    # BITS：即使已有 matched（任务名）也要补 job_name/url/path/owner
    if _fill_bits_from_timeline(conn, agent_id, d, title=title, created_at=created_at):
        changed = True
    if _fill_sequence_from_steps(d):
        changed = True
    if _fill_correlation_connections(conn, agent_id, d, title=title, created_at=created_at):
        changed = True

    if not detail_is_thin(d):
        if d.get("failed") and not d.get("matched"):
            m = _sca_matched(d)
            if m:
                d["matched"] = m
                d.setdefault("etype", "sca_fail")
                changed = True
        if changed and not d.get("matched") and d.get("command_line"):
            d["matched"] = str(d["command_line"])[:500]
        return d, changed

    et = str(d.get("etype") or "")
    t = str(title or "")

    if d.get("failed") and isinstance(d["failed"], list):
        m = _sca_matched(d)
        if m:
            d["matched"] = m
            d["etype"] = d.get("etype") or "sca_fail"
            return d, True

    if et == "sequence_hit" or (isinstance(d.get("steps"), list) and d.get("steps")) or t.startswith("行为序列"):
        if _fill_sequence_from_steps(d):
            changed = True
        if str(d.get("matched") or "").strip():
            return d, True

    if et == "evm_hit" or t.startswith("EVM") or t.startswith("EVM："):
        src_et = str(d.get("source_etype") or d.get("etype") or "")
        if src_et.startswith("network") or d.get("rule_id") == "sensor-etw-net":
            ev = _find_network_evidence(
                conn, agent_id,
                pid=int(d.get("pid") or 0),
                entity_id=str(d.get("entity_id") or ""),
                around_ts=str(d.get("event_ts") or created_at),
            )
            if ev:
                for k, v in ev.items():
                    if v not in (None, "") and not d.get(k):
                        d[k] = v
                d["matched"] = d.get("matched") or _build_matched_from_chain([ev])
                if not d.get("source_summary") and ev.get("summary"):
                    d["source_summary"] = ev["summary"]
                changed = True
        elif src_et in ("win_bits",) or "BITS" in t.upper() or "bits" in str(d.get("rule_title") or "").lower():
            if _fill_bits_from_timeline(conn, agent_id, d, title=t, created_at=created_at):
                changed = True
        elif src_et.startswith("registry") or "注册表" in t:
            chain = _find_registry_chain(conn, agent_id, [{"etype": "registry_set"}], limit=2)
            if chain:
                d["chain"] = chain
                d["matched"] = _build_matched_from_chain(chain)
                changed = True
        elif src_et.startswith("persist") or "持久化" in t:
            ev = _find_persist_evidence(conn, agent_id, pid=int(d.get("pid") or 0))
            if ev:
                for k, v in ev.items():
                    if v not in (None, "") and not d.get(k):
                        d[k] = v
                hint = str(ev.get("summary") or "")
                rk = str(ev.get("key") or ev.get("reg_key") or "")
                val = str(ev.get("value") or "")
                if rk and val:
                    hint = f"{rk} = {val}"
                elif rk:
                    hint = rk
                d["matched"] = d.get("matched") or hint[:500]
                if ev.get("summary"):
                    d["source_summary"] = ev["summary"]
                changed = True

    # 直接晋升的 persist_/registry_ 告警（无 EVM 前缀）也从时间线回填
    if (et.startswith("persist") or et.startswith("registry")) and not (d.get("key") or d.get("reg_key") or d.get("value")):
        ev = _find_persist_evidence(conn, agent_id, pid=int(d.get("pid") or 0))
        if ev:
            for k, v in ev.items():
                if v not in (None, "") and not d.get(k):
                    d[k] = v
            if not d.get("matched"):
                rk = str(ev.get("key") or ev.get("reg_key") or "")
                val = str(ev.get("value") or "")
                d["matched"] = (f"{rk} = {val}" if rk and val else (rk or str(ev.get("summary") or "")))[:500]
            changed = True

    if et == "ptm_hit" or t.startswith("PTM") or "PTM:" in t:
        rid = str(d.get("rule_id") or "")
        rule = _load_ptm_rules().get(rid) or {}
        steps = rule.get("steps") if isinstance(rule.get("steps"), list) else []
        n = int(d.get("steps") or len(steps) or 2)
        chain: List[Dict[str, Any]] = []
        if steps:
            if all(str(s.get("etype") or "") == "registry_set" for s in steps[:n]):
                chain = _find_registry_chain(conn, agent_id, steps[:n])
            else:
                chain = _find_generic_sequence_chain(conn, agent_id, steps[:n])
        if len(chain) < 2:
            chain = _find_registry_chain(conn, agent_id, [{"etype": "registry_set"}] * min(n, 2))
        if chain:
            d["chain"] = chain
            d["matched"] = _build_matched_from_chain(chain)
            if rule.get("title"):
                d.setdefault("rule_title", rule["title"])
            changed = True

    if _apply_command_line_backfill(conn, agent_id, d):
        changed = True
    if not str(d.get("matched") or "").strip() and str(d.get("command_line") or "").strip():
        d["matched"] = str(d["command_line"])[:500]
        changed = True
    return d, changed


def backfill_agent_events(
    conn: sqlite3.Connection,
    *,
    limit: int = 500,
    write: bool = True,
) -> Dict[str, Any]:
    rows = conn.execute(
        """SELECT id, agent_id, title, detail, created_at FROM agent_events
           ORDER BY id DESC LIMIT ?""",
        (int(limit),),
    ).fetchall()
    scanned = fixed = 0
    for row in rows:
        scanned += 1
        d = _parse_detail(row["detail"])
        title = str(row["title"] or "")
        is_bits = (
            str(d.get("etype") or "") == "win_bits"
            or "BITS" in title.upper()
            or "bits" in str(d.get("rule_title") or "").lower()
        )
        needs_bits = is_bits and not (
            d.get("job_name") and (d.get("remote_url") or d.get("local_path") or d.get("owner"))
        )
        has_cmd = bool(str(d.get("command_line") or d.get("command") or "").strip())
        if not detail_is_thin(d) and has_cmd and not needs_bits and not d.get("truncated"):
            continue
        new_d, changed = enrich_detail_from_timeline(
            conn,
            agent_id=str(row["agent_id"] or ""),
            title=str(row["title"] or ""),
            detail=d,
            created_at=str(row["created_at"] or ""),
        )
        if not changed:
            continue
        fixed += 1
        if write:
            from . import agent_protocol as ap
            payload = json.dumps(new_d, ensure_ascii=False, default=str)
            payload = ap.fit_detail(new_d) if hasattr(ap, "fit_detail") else payload[:4000]
            conn.execute(
                "UPDATE agent_events SET detail=?, updated_at=? WHERE id=?",
                (payload, time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()), int(row["id"])),
            )
    if write and fixed:
        conn.commit()
    return {"ok": True, "scanned": scanned, "fixed": fixed}
