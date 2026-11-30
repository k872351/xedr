#!/usr/bin/env python3
"""把已筛入 logrules/sigma 的 Windows Sigma 规则，转成 EVM 轻量规则写入 elastic_evm_import.json，
使其出现在控制台「检出规则 → Windows / Elastic」。"""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Set

import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGMA_ROOT = ROOT / "logrules" / "sigma"
EVM_PATH = ROOT / "config" / "elastic_evm_import.json"

CAT_ETYPE = {
    "process_creation": "process_create",
    "registry_set": "registry",
    "registry_delete": "registry",
    "registry_event": "registry",
    "file_event": "file_create",
    "file_access": "file_create",
    "file_rename": "file_create",
    "image_load": "image_load_etw",
    "dns_query": "dns_query",
    "network_connection": "network",
    "process_access": "process_access",
    "powershell_script": "process_create",
    "powershell_classic": "process_create",
    "wmi_event": "wmi",
    "security": "win_security",
    "taskscheduler": "win_task_create",
}

LEVEL_SEV = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
    "info": "info",
}

# 只导入我们这次增量写进的、带明确 EventID preamble 的高价值规则
FOCUS_NAME = re.compile(
    r"(amsi|defender|schtask|persist|service|credential|driver|temp|public|"
    r"programdata|wmi|powershell|unsigned|hijack|disable|bypass|masquerad|"
    r"renamed|dump|mimikatz|netexec|defendnot|clickfix|lolbin|rundll|mshta|"
    r"certutil|side.?load|suspicious|uac|bits)",
    re.I,
)


def _walk_strings(obj: Any, out: List[str], *, depth: int = 0) -> None:
    if depth > 8:
        return
    if isinstance(obj, str):
        s = obj.strip()
        if len(s) >= 3 and s.lower() not in {"true", "false", "null"}:
            out.append(s)
    elif isinstance(obj, list):
        for x in obj[:40]:
            _walk_strings(x, out, depth=depth + 1)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("eventid", "channel", "condition") or kl.endswith("|re"):
                continue
            # 字段名本身不收集；只收集值
            _walk_strings(v, out, depth=depth + 1)


def _clean_patterns(raw: List[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for s in raw:
        s = s.strip().strip("'\"")
        # 去掉路径前缀修饰残留
        if s.startswith("\\") and len(s) > 2:
            s2 = s.lstrip("\\")
            if s2.lower().endswith((".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs")):
                s = s2
        if len(s) < 3 or len(s) > 120:
            continue
        # 过泛
        if s.lower() in {"cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe", "svchost.exe"}:
            continue
        key = s.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
        if len(out) >= 16:
            break
    return out


def _category_of(path: Path, doc: dict) -> str:
    ls = doc.get("logsource") or {}
    cat = str(ls.get("category") or "").strip().lower()
    if cat:
        return cat
    parts = [p.lower() for p in path.parts]
    for k in CAT_ETYPE:
        if k in parts:
            return k
    return path.parent.name.lower()


def _sigma_id(doc: dict, path: Path) -> str:
    rid = str(doc.get("id") or "").strip()
    if rid:
        # 稳定短 id
        short = rid.replace("-", "")[:12]
        return f"sigma-{short}.evm"
    stem = re.sub(r"[^a-zA-Z0-9_]+", "-", path.stem)[:48].strip("-").lower()
    return f"sigma-{stem}.evm"


def convert_file(path: Path) -> Dict[str, Any] | None:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    level = str(doc.get("level") or "medium").lower()
    if level not in ("high", "critical", "medium"):
        return None
    status = str(doc.get("status") or "").lower()
    if status in ("deprecated", "unsupported"):
        return None
    title = str(doc.get("title") or path.stem).strip()
    blob = f"{path.name} {title} {doc.get('description') or ''}"
    if level == "medium" and not FOCUS_NAME.search(blob):
        return None
    # 只要 Windows product
    ls = doc.get("logsource") or {}
    product = str(ls.get("product") or "windows").lower()
    if product and product not in ("windows", "windows-security"):
        return None
    cat = _category_of(path, doc)
    etype = CAT_ETYPE.get(cat, "process_create")
    det = doc.get("detection") or {}
    if not isinstance(det, dict):
        return None
    raw_pats: List[str] = []
    for k, v in det.items():
        if k == "condition":
            continue
        # 跳过我们注入的 EventID/Channel preamble 块
        if isinstance(v, dict) and set(v.keys()) <= {"EventID", "Channel"}:
            continue
        _walk_strings(v, raw_pats)
    pats = _clean_patterns(raw_pats)
    if len(pats) < 1:
        return None
    sev = LEVEL_SEV.get(level, "medium")
    return {
        "id": _sigma_id(doc, path),
        "title": title[:120],
        "severity": sev,
        "etype": etype,
        "summary_contains": "",
        "patterns": pats,
        "match": "substring",
        "building_block": False,
        "enabled": True,
        "platform": "windows",
        "os": "windows",
        "note": f"Sigma Windows → EVM 近似 · {path.name}",
        "sigma_id": str(doc.get("id") or ""),
        "sigma_path": str(path.relative_to(SIGMA_ROOT)).replace("\\", "/"),
        "precision_score": 55 if sev == "medium" else 70,
    }


def _new_import_names(src_windows: Path) -> Set[str]:
    """复用 windows_delta 口径：源里有、按筛选应收、且落在 logrules 的「本次增量」文件名。
    通过内容标记识别：我们的导入脚本会写入 `note` 不含、但 detection 里带 Channel preamble，
    更稳的是对比「源文件 id」是否出现在一份清单；这里用源筛选 ∩ 磁盘存在，并要求
    文件正文含 `Channel: Microsoft-Windows-Sysmon` 或 `Channel: Security` 的注入块且
    `ruletype: Sigma`（hayabusa 旧规则也有 ruletype，故再要求无 `stp.` 旧标签或含我们写入的仿真剥离后字段缺失）。
    实际采用：读 scripts 落盘清单（若有），否则按源筛选文件名 ∩ mtime 最近写入。
    """
    manifest = ROOT / "scripts" / ".sigma_windows_delta_manifest.txt"
    if manifest.is_file():
        return {ln.strip().lower() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()}

    # 无清单时：源筛选名 ∩ logrules，且文件含我们 dump 时去掉的 simulation 残留或新建 preamble 组合
    if not src_windows.is_dir():
        return set()
    present = {p.name.lower(): p for p in SIGMA_ROOT.rglob("*.yml")}
    names: Set[str] = set()
    for p in src_windows.rglob("*.yml"):
        key = p.name.lower()
        hit = present.get(key)
        if not hit:
            continue
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        level = str(doc.get("level") or "").lower()
        status = str(doc.get("status") or "").lower()
        if status in ("deprecated", "unsupported") or level not in ("high", "critical", "medium"):
            continue
        blob = f"{p.name} {doc.get('title') or ''} {doc.get('description') or ''}"
        if level == "medium" and not FOCUS_NAME.search(blob):
            continue
        try:
            text = hit.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        # 我们的转换会注入 `and (` 包裹的 condition，且通常无 stp. 标签
        if " and (" not in text and " and(" not in text:
            continue
        names.add(key)
    return names


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--limit", type=int, default=280)
    ap.add_argument(
        "--from-source",
        type=Path,
        default=Path(r"D:\360极速浏览器X下载\rrules\sigma-master\rules\windows"),
        help="外部 Sigma windows 目录，用于限定只导入本次增量",
    )
    ap.add_argument("--write-manifest", action="store_true", help="先根据源筛选写出清单再转换")
    args = ap.parse_args()

    manifest = ROOT / "scripts" / ".sigma_windows_delta_manifest.txt"
    if args.write_manifest or not manifest.is_file():
        # 重建清单：源应收 ∩ 当前 logrules 存在；并验证为目标转换文件（含 and (）
        allow = _new_import_names(args.from_source)
        manifest.write_text("\n".join(sorted(allow)) + ("\n" if allow else ""), encoding="utf-8")
        print(f"manifest_written={len(allow)} -> {manifest}")
    allow = {ln.strip().lower() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()}
    print(f"delta_names={len(allow)}")

    # 用文件名去重（builtin/sysmon 双份取 sysmon）
    by_stem: Dict[str, Path] = {}
    for p in SIGMA_ROOT.rglob("*.yml"):
        key = p.name.lower()
        if allow and key not in allow:
            continue
        prev = by_stem.get(key)
        if prev is None or ("sysmon" in str(p).lower() and "sysmon" not in str(prev).lower()):
            by_stem[key] = p

    converted: List[Dict[str, Any]] = []
    for p in sorted(by_stem.values(), key=lambda x: x.name.lower()):
        rule = convert_file(p)
        if not rule:
            continue
        converted.append(rule)
        if len(converted) >= args.limit:
            break

    print(f"converted={len(converted)}")
    if args.dry_run:
        for r in converted[:20]:
            print(f"  DRY {r['id']} [{r['severity']}/{r['etype']}] {r['title']} pats={len(r['patterns'])}")
        if len(converted) > 20:
            print(f"  ... +{len(converted)-20}")
        return 0

    existing: List[Dict[str, Any]] = []
    if EVM_PATH.is_file():
        try:
            existing = list(json.loads(EVM_PATH.read_text(encoding="utf-8")).get("rules") or [])
        except Exception:
            existing = []
    by_id = {str(r.get("id")): r for r in existing if isinstance(r, dict) and r.get("id")}
    added = updated = 0
    for r in converted:
        rid = r["id"]
        if rid in by_id:
            # 保留人工 enabled 覆盖
            old = by_id[rid]
            if "enabled" in old:
                r["enabled"] = old.get("enabled") is not False
            by_id[rid] = r
            updated += 1
        else:
            by_id[rid] = r
            added += 1

    # 截断保护：优先保留非 sigma，再 sigma
    others = [r for r in by_id.values() if not str(r.get("id") or "").startswith("sigma-")]
    sigmas = [r for r in by_id.values() if str(r.get("id") or "").startswith("sigma-")]
    merged = others + sigmas
    if len(merged) > 1800:
        merged = merged[:1800]

    EVM_PATH.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "version": 1,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "rules": merged,
    }
    EVM_PATH.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {EVM_PATH} total={len(merged)} added={added} updated={updated}")
    try:
        import sys
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from backend import agent_sync, agent_protocol
        agent_sync.bump_sync("evm")
        agent_sync.bump_sync("rules")
        agent_protocol.bump_live("rules")
        print("sync bumped")
    except Exception as e:
        print("sync bump skipped:", e)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
