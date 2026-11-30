#!/usr/bin/env python3
"""Capture console module screenshots for FreeBuf article."""
from __future__ import annotations

import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "freebuf-assets"
BASE = "http://127.0.0.1:8100/"
USER = "admin"
# From: python edr_server.py --reset-admin
TEMP_PW = "FreeBufShot2026!"
NEW_PW = "FreeBufShot2026!"

# (filename, how to open)
# open via rail section click then optional submenu label
SHOTS = [
    ("01-login.png", "login"),
    ("02-overview.png", ("overview", None)),
    ("03-events.png", ("detect", "威胁事件")),
    ("04-malware.png", ("detect", "恶意文件")),
    ("05-behaviors.png", ("detect", "检出行为")),
    ("06-lineage.png", ("detect", "异常进程")),
    ("07-network.png", ("detect", "异常外联")),
    ("08-abfiles.png", ("detect", "异常文件")),
    ("09-timeline.png", ("detect", "主机时间线")),
    ("10-hunt.png", ("detect", "威胁狩猎")),
    ("11-dns.png", ("detect", "DNS 狩猎")),
    ("12-ioc.png", ("intel", "情报库与 IOC")),
    ("13-rules.png", ("rules", "Agent 规则")),
    ("14-seq.png", ("rules", "行为序列")),
    ("15-hosts.png", ("asset", "终端列表")),
    ("16-groups.png", ("asset", "终端分组")),
    ("17-deploy.png", ("deploy", "安装包下载")),
    ("18-upgrade.png", ("deploy", "灰度升级")),
    ("19-audit.png", ("deploy", "审计日志")),
    ("20-settings.png", ("config", "接入与模型")),
    ("21-policy.png", ("config", "EDR 策略")),
    ("22-notify.png", ("config", "通知渠道")),
    ("23-storage.png", ("config", "存储与保留")),
    ("24-accounts.png", ("config", "账号管理")),
]


def shot(page, name: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / name
    page.wait_for_timeout(600)
    page.screenshot(path=str(path), full_page=False)
    print(f"saved {path}")


def login_and_change(page) -> None:
    page.goto(BASE, wait_until="networkidle")
    page.wait_for_timeout(500)
    if page.get_by_placeholder("请输入用户名").count():
        shot(page, "01-login.png")
        page.get_by_placeholder("请输入用户名").fill(USER)
        page.get_by_placeholder("请输入密码").fill(NEW_PW)
        page.get_by_role("button", name="登 录").click()
        page.wait_for_timeout(1500)
    if page.get_by_placeholder("请输入用户名").count():
        raise RuntimeError("login failed — still on login page")


def click_rail(page, section: str) -> None:
    # rail buttons use title/aria or short labels
    mapping = {
        "overview": ["数据概览", "概览"],
        "detect": ["终端安全", "终端"],
        "intel": ["威胁情报", "情报"],
        "rules": ["规则管理", "规则"],
        "asset": ["终端资产", "资产"],
        "deploy": ["部署运营", "部署"],
        "config": ["平台配置", "配置"],
    }
    for label in mapping[section]:
        btn = page.get_by_role("button", name=label)
        if btn.count():
            btn.first.click()
            page.wait_for_timeout(400)
            return
        # sometimes link / div
        loc = page.locator(f"text={label}").first
        if loc.count():
            try:
                loc.click(timeout=1500)
                page.wait_for_timeout(400)
                return
            except Exception:
                pass
    raise RuntimeError(f"rail not found: {section}")


def click_menu(page, label: str) -> None:
    item = page.get_by_text(label, exact=True)
    if item.count():
        item.first.click()
        page.wait_for_timeout(900)
        return
    # fuzzy
    item = page.locator(f"text={label}")
    if item.count():
        item.first.click()
        page.wait_for_timeout(900)
        return
    raise RuntimeError(f"menu not found: {label}")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        login_and_change(page)

        # ensure console ready
        page.wait_for_timeout(800)
        for name, how in SHOTS:
            if how == "login":
                continue  # already captured if possible
            section, menu = how
            try:
                click_rail(page, section)
                if menu:
                    click_menu(page, menu)
                elif section == "overview":
                    # overview is direct
                    page.wait_for_timeout(500)
                shot(page, name)
            except Exception as e:
                print(f"FAIL {name}: {e}")
                try:
                    shot(page, name)
                except Exception:
                    pass

        # ATT&CK from overview header if present
        try:
            click_rail(page, "overview")
            btn = page.get_by_role("button", name="ATT&CK 看板")
            if btn.count():
                btn.first.click()
                page.wait_for_timeout(900)
                shot(page, "25-attck.png")
        except Exception as e:
            print(f"ATT&CK skip: {e}")

        browser.close()
    print("done", OUT)


if __name__ == "__main__":
    main()
