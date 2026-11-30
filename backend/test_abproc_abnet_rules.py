from backend import agent_rules


def test_normalize_abproc_and_abnet():
    proc = agent_rules._normalize_rule({
        "title": "可疑 powershell",
        "category": "abproc",
        "abproc": True,
        "patterns": ["powershell.exe", "-enc"],
        "severity": "high",
        "parent_name_contains": "winword.exe,excel.exe",
        "child_name_contains": "powershell.exe",
        "elevated_only": True,
    })
    assert proc["category"] == "abproc"
    assert proc["abproc"] is True
    assert proc["modules"] == ["process"]
    assert "command_line" in proc["fields"]
    assert proc["parent_name_contains"] == "winword.exe,excel.exe"
    assert proc["child_name_contains"] == "powershell.exe"
    assert proc["elevated_only"] is True

    net = agent_rules._normalize_rule({
        "title": "可疑端口",
        "category": "abnet",
        "abnet": True,
        "patterns": [":4444"],
        "severity": "medium",
        "remote_ports": "4444, 8080",
        "process_name_contains": "powershell.exe",
        "only_new": True,
        "only_overseas": True,
    })
    assert net["category"] == "abnet"
    assert net["abnet"] is True
    assert net["modules"] == ["network"]
    assert "remote_ip" in net["fields"]
    assert net["remote_ports"] == ["4444", "8080"]
    assert net["process_name_contains"] == "powershell.exe"
    assert net["only_new"] is True
    assert net["only_overseas"] is True


def test_match_category_rules_abproc_abnet():
    rules = [
        {
            "id": "p1", "title": "enc", "category": "abproc", "abproc": True,
            "fields": ["name", "command_line"], "patterns": ["-enc"], "match": "substring",
            "severity": "high", "enabled": True,
        },
        {
            "id": "n1", "title": "c2", "category": "abnet", "abnet": True,
            "fields": ["dest_key", "host"], "patterns": ["evil.test"], "match": "substring",
            "severity": "high", "enabled": True,
        },
    ]
    proc_hits = agent_rules.match_category_rules(
        "abproc",
        {"name": "powershell.exe", "command_line": "powershell -enc AAAA"},
        rules,
    )
    assert proc_hits and proc_hits[0]["rule_id"] == "p1"

    net_hits = agent_rules.match_category_rules(
        "abnet",
        {"host": "evil.test", "dest_key": "evil.test:443", "remote_ip": "1.2.3.4"},
        rules,
    )
    assert net_hits and net_hits[0]["rule_id"] == "n1"
    assert not agent_rules.match_category_rules("abnet", {"host": "safe.local"}, rules)


def test_match_abproc_parent_child_and_abnet_ports():
    rules = [
        {
            "id": "office-ps",
            "title": "Office 拉起 PS",
            "category": "abproc",
            "abproc": True,
            "fields": ["name", "command_line"],
            "patterns": ["*"],
            "parent_name_contains": "winword.exe,excel.exe",
            "child_name_contains": "powershell.exe,cmd.exe",
            "match": "substring",
            "severity": "high",
            "enabled": True,
        },
        {
            "id": "ps-4444",
            "title": "PS 非常用端口",
            "category": "abnet",
            "abnet": True,
            "fields": ["host", "dest_key"],
            "patterns": ["*"],
            "process_name_contains": "powershell.exe",
            "remote_ports": ["4444"],
            "only_new": True,
            "match": "substring",
            "severity": "high",
            "enabled": True,
        },
    ]
    hit = agent_rules.match_category_rules(
        "abproc",
        {
            "name": "WINWORD.EXE",
            "parent_name": "explorer.exe",
            "child_names": ["powershell.exe", "conhost.exe"],
            "command_line": "",
        },
        rules,
    )
    assert not hit  # 父进程不是 office

    hit = agent_rules.match_category_rules(
        "abproc",
        {
            "name": "WINWORD.EXE",
            "parent_name": "explorer.exe",
            "child_names": ["powershell.exe"],
        },
        [
            {
                **rules[0],
                "parent_name_contains": "explorer.exe",
            }
        ],
    )
    assert hit and hit[0]["rule_id"] == "office-ps"

    hit = agent_rules.match_category_rules(
        "abproc",
        {
            "name": "excel.exe",
            "parent_name": "explorer.exe",
            "child_names": ["notepad.exe"],
        },
        [
            {
                **rules[0],
                "parent_name_contains": "explorer.exe",
            }
        ],
    )
    assert not hit  # 无 powershell/cmd 子进程

    net_ok = agent_rules.match_category_rules(
        "abnet",
        {
            "process_name": "powershell.exe",
            "remote_port": "4444",
            "host": "1.2.3.4",
            "is_new": True,
        },
        rules,
    )
    assert net_ok and net_ok[0]["rule_id"] == "ps-4444"

    assert not agent_rules.match_category_rules(
        "abnet",
        {
            "process_name": "powershell.exe",
            "remote_port": "4444",
            "host": "1.2.3.4",
            "is_new": False,
        },
        rules,
    )
    assert not agent_rules.match_category_rules(
        "abnet",
        {
            "process_name": "chrome.exe",
            "remote_port": "4444",
            "host": "1.2.3.4",
            "is_new": True,
        },
        rules,
    )


def test_abproc_unsigned_module_and_abnet_internal_scan():
    proc_rule = agent_rules._normalize_rule({
        "title": "未签名模块血缘",
        "category": "abproc",
        "abproc": True,
        "require_unsigned_module": True,
        "patterns": ["*"],
        "severity": "high",
    })
    assert proc_rule["require_unsigned_module"] is True
    assert not agent_rules.match_category_rules(
        "abproc",
        {"name": "svchost.exe", "has_unsigned_module": False},
        [proc_rule],
    )
    hit = agent_rules.match_category_rules(
        "abproc",
        {
            "name": "malware.exe",
            "has_unsigned_module": True,
            "unsigned_modules": ["evil.dll"],
            "unsigned_module_count": 1,
        },
        [proc_rule],
    )
    assert hit and hit[0]["title"] == "未签名模块血缘"

    scan_rule = agent_rules._normalize_rule({
        "title": "内网扫描",
        "category": "abnet",
        "abnet": True,
        "internal_scan": True,
        "min_internal_hosts": 5,
        "patterns": ["*"],
        "severity": "high",
    })
    assert scan_rule["internal_scan"] is True
    assert scan_rule["min_internal_hosts"] == 5
    assert not agent_rules.match_category_rules(
        "abnet",
        {"process_name": "nmap.exe", "is_private": True, "remote_ip": "10.0.0.1"},
        [scan_rule],
    )
    ok = agent_rules.match_category_rules(
        "abnet",
        {
            "process_name": "nmap.exe",
            "is_internal_scan": True,
            "is_private": True,
            "internal_peer_count": 12,
            "internal_peers": [f"10.0.0.{i}" for i in range(12)],
            "summary": "nmap.exe 内网扫描 12 个主机",
        },
        [scan_rule],
    )
    assert ok and "internal_scan" in str(ok[0].get("matched") or "")

    from backend import network_awareness as na
    private = []
    for i in range(10):
        private.append({
            "agent_id": "a1",
            "hostname": "h1",
            "process_name": "nmap.exe",
            "process_path": "C:\\tools\\nmap.exe",
            "pid": 100,
            "entity_id": "e1",
            "remote_ip": f"10.1.1.{i}",
            "remote_port": "445",
            "is_private": True,
            "ts": f"2026-11-26T12:00:{i:02d}",
        })
    items = na._build_internal_scan_items(private, [scan_rule])
    assert items and items[0]["internal_peer_count"] == 10
    assert items[0]["rule_hit"] is True
