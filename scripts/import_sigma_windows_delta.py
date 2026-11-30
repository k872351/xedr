#!/usr/bin/env python3
"""从外部 Sigma HQ windows 规则集筛选缺失规则，转成项目 hayabusa 风格后写入 logrules/sigma。"""
from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DST = ROOT / "logrules" / "sigma"

FOCUS = re.compile(
    r"(service|schtask|scheduled|persist|registry|amsi|defender|driver|temp|public|"
    r"programdata|wmi|powershell|unsigned|lolbin|credential|mimikatz|dump|disable|"
    r"bypass|hijack|runkey|startup|image_load|side.?load|suspicious|masquerad|"
    r"renamed|uac|bits|certutil|mshta|rundll|regsvr|finger|netexec|defendnot)",
    re.I,
)

SKIP_STATUS = {"deprecated", "unsupported"}
SKIP_CAT = {
    "iis-configuration",
    "appxdeployment_server",
    "application_error",
    "applocker",
    "dns_client",
    "appxpackaging_om",
}

# logsource.category / 路径片段 → (相对目录, preamble_name, EventID, Channel, field_map)
# field_map: raw_field -> target_field（仅 builtin/Security 进程类需要）
CAT_MAP = {
    "process_creation": (
        "sysmon/process_creation",
        "process_creation",
        1,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "registry_set": (
        "sysmon/registry/registry_set",
        "registry_set",
        13,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "registry_delete": (
        "sysmon/registry/registry_delete",
        "registry_delete",
        14,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "registry_event": (
        "sysmon/registry/registry_event",
        "registry_event",
        13,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "file_event": (
        "sysmon/file/file_event",
        "file_event",
        11,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "file_access": (
        "sysmon/file/file_access",
        "file_access",
        11,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "file_rename": (
        "sysmon/file/file_rename",
        "file_rename",
        11,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "image_load": (
        "sysmon/image_load",
        "image_load",
        7,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "dns_query": (
        "sysmon/dns_query",
        "dns_query",
        22,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "network_connection": (
        "sysmon/network_connection",
        "network_connection",
        3,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "process_access": (
        "sysmon/process_access",
        "process_access",
        10,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "powershell_script": (
        "builtin/powershell/powershell_script",
        "ps_script",
        4104,
        "Microsoft-Windows-PowerShell/Operational",
        {},
    ),
    "wmi_event": (
        "sysmon/wmi_event",
        "wmi_event",
        19,
        "Microsoft-Windows-Sysmon/Operational",
        {},
    ),
    "security": (
        "builtin/security",
        "security",
        0,  # keep existing EventIDs inside rule if any
        "Security",
        {},
    ),
    "taskscheduler": (
        "builtin/taskscheduler",
        "taskscheduler",
        106,
        "Microsoft-Windows-TaskScheduler/Operational",
        {},
    ),
    "wmi": (
        "builtin/wmi",
        "wmi",
        0,
        "Microsoft-Windows-WMI-Activity/Operational",
        {},
    ),
    "ldap": (
        "builtin/ldap",
        "ldap",
        0,
        "Microsoft-Windows-LDAP-Client/Operational",
        {},
    ),
    "connectivity": (
        "builtin/smbserver/connectivity",
        "smb",
        0,
        "Microsoft-Windows-SMBServer/Security",
        {},
    ),
}

PROC_BUILTIN = (
    "builtin/process_creation",
    "process_creation",
    4688,
    "Security",
    {
        "Image": "NewProcessName",
        "ParentImage": "ParentProcessName",
        "User": "SubjectUserName",
        "OriginalFileName": "OriginalFileName",  # often absent; leave
    },
)


def _level(doc: dict) -> str:
    return str(doc.get("level") or "medium").lower()


def _status(doc: dict) -> str:
    return str(doc.get("status") or "").lower()


def _category(path: Path, doc: dict) -> str:
    ls = doc.get("logsource") or {}
    cat = str(ls.get("category") or "").strip().lower()
    if cat:
        return cat
    # fallback from path
    parts = [p.lower() for p in path.parts]
    for key in CAT_MAP:
        if key in parts:
            return key
    return path.parent.name.lower()


def _map_field_key(key: str, fmap: dict) -> str:
    if "|" in key:
        base, rest = key.split("|", 1)
        nb = fmap.get(base, base)
        return f"{nb}|{rest}"
    return fmap.get(key, key)


def _remap_detection(det: dict, fmap: dict) -> dict:
    if not fmap:
        return det
    out = {}
    for k, v in det.items():
        if k == "condition":
            out[k] = v
            continue
        if isinstance(v, dict):
            out[k] = {_map_field_key(fk, fmap): fv for fk, fv in v.items()}
        elif isinstance(v, list):
            nl = []
            for item in v:
                if isinstance(item, dict):
                    nl.append({_map_field_key(fk, fmap): fv for fk, fv in item.items()})
                else:
                    nl.append(item)
            out[k] = nl
        else:
            out[k] = v
    return out


def _inject_preamble(doc: dict, name: str, eid: int, channel: str, fmap: dict) -> dict:
    out = dict(doc)
    det = dict(out.get("detection") or {})
    cond = str(det.get("condition") or "selection").strip()
    det = _remap_detection(det, fmap)
    if eid > 0 and name not in det:
        det[name] = {"EventID": eid, "Channel": channel}
        # wrap condition
        if name not in cond.lower():
            det["condition"] = f"{name} and ({cond})"
        else:
            det["condition"] = cond
    elif channel and name not in det and eid == 0:
        # channel-only helper for builtin logs that already embed EventID in selections
        det[name] = {"Channel": channel}
        if name not in cond.lower():
            det["condition"] = f"{name} and ({cond})"
    out["detection"] = det
    tags = list(out.get("tags") or [])
    if "sysmon" in channel.lower() and "sysmon" not in tags:
        tags.append("sysmon")
    out["tags"] = tags
    out["ruletype"] = "Sigma"
    # drop simulation/regression noise
    out.pop("regression_tests_path", None)
    out.pop("simulation", None)
    return out


def _dump(doc: dict) -> str:
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=1000)


def convert_one(src: Path, doc: dict) -> list[tuple[Path, dict]]:
    cat = _category(src, doc)
    results: list[tuple[Path, dict]] = []
    if cat == "process_creation":
        # sysmon + security 双通道
        rel, name, eid, ch, fmap = CAT_MAP["process_creation"]
        results.append((DST / rel / src.name, _inject_preamble(doc, name, eid, ch, fmap)))
        rel2, name2, eid2, ch2, fmap2 = PROC_BUILTIN
        results.append((DST / rel2 / src.name, _inject_preamble(doc, name2, eid2, ch2, fmap2)))
        return results

    if cat in CAT_MAP:
        rel, name, eid, ch, fmap = CAT_MAP[cat]
        results.append((DST / rel / src.name, _inject_preamble(doc, name, eid, ch, fmap)))
        return results

    # path-based for nested builtin\*
    rel_parts = src.parts
    # find windows/...
    try:
        i = [p.lower() for p in rel_parts].index("windows")
        sub = Path(*rel_parts[i + 1 :])
    except ValueError:
        sub = Path(src.parent.name) / src.name
        results.append((DST / "sysmon" / sub, _inject_preamble(doc, "selection_channel", 0, "", {})))
        return results

    # builtin\security\... already under windows\builtin\...
    if str(sub).lower().startswith("builtin"):
        results.append((DST / sub, _inject_preamble(doc, "security_channel", 0, "Security", {})))
    else:
        results.append((DST / "sysmon" / sub, doc))
    return results


def should_take(path: Path, doc: dict) -> bool:
    if _status(doc) in SKIP_STATUS:
        return False
    lv = _level(doc)
    if lv not in ("high", "critical", "medium"):
        return False
    cat = _category(path, doc)
    if cat in SKIP_CAT or path.parent.name.lower() in SKIP_CAT:
        return False
    if lv == "medium":
        blob = f"{path.name} {cat} {doc.get('title','')} {doc.get('description','')}"
        if not FOCUS.search(blob):
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("src", type=Path, help="Sigma rules/windows 目录或 sigma-master 根")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    src = args.src
    if (src / "rules" / "windows").is_dir():
        src = src / "rules" / "windows"
    elif (src / "windows").is_dir() and src.name.lower() == "rules":
        src = src / "windows"
    if not src.is_dir():
        raise SystemExit(f"源目录不存在: {src}")

    existing = {p.name.lower() for p in DST.rglob("*.yml")}
    written = 0
    skipped = 0
    written_names: set[str] = set()
    for p in sorted(src.rglob("*.yml")):
        if p.name.lower() in existing:
            skipped += 1
            continue
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not should_take(p, doc):
            continue
        for out_path, out_doc in convert_one(p, doc):
            if out_path.name.lower() in existing and out_path.exists():
                continue
            if args.dry_run:
                print(f"DRY {out_path.relative_to(DST)}")
                written += 1
                written_names.add(out_path.name.lower())
                continue
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(_dump(out_doc), encoding="utf-8")
            existing.add(out_path.name.lower())
            written_names.add(out_path.name.lower())
            written += 1
            print(f"+ {out_path.relative_to(DST)}")

    man = Path(__file__).resolve().parent / ".sigma_windows_delta_manifest.txt"
    if written_names and not args.dry_run:
        man.write_text("\n".join(sorted(written_names)) + "\n", encoding="utf-8")
        print(f"manifest={man} names={len(written_names)}")
    print(f"done written={written} already_present_skipped={skipped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
