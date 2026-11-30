#!/usr/bin/env python3
"""High-quality FreeBuf screenshots: sharp, menu closed, content visible."""
from __future__ import annotations

from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "freebuf-assets"
BASE = "http://127.0.0.1:8100/"
USER = "admin"
PW = "FreeBufShot2026!"

# page_id navigated via localStorage — avoids secondary menu covering content
PAGES = [
    ("01-login.png", None, None),  # special
    ("02-overview.png", "overview", "overview"),
    ("03-events.png", "detect", "events"),
    ("03b-event-detail.png", "detect", "events-detail"),
    ("03c-threat-view.png", "detect", "threat-view"),
    ("04-malware.png", "detect", "malware"),
    ("05-behaviors.png", "detect", "behaviors"),
    ("06-lineage.png", "detect", "lineage-risk"),
    ("07-network.png", "detect", "network-awareness"),
    ("08-abfiles.png", "detect", "abnormal-files"),
    ("09-timeline.png", "detect", "timeline"),
    ("10-hunt.png", "detect", "hunt"),
    ("11-dns.png", "detect", "dns"),
    ("12-ioc.png", "intel", "ioc"),
    ("13-rules.png", "rules", "rules"),
    ("14-seq.png", "rules", "seq"),
    ("15-hosts.png", "asset", "hosts"),
    ("16-groups.png", "asset", "groups"),
    ("17-deploy.png", "deploy", "deploy"),
    ("18-upgrade.png", "deploy", "upgrade"),
    ("19-audit.png", "deploy", "audit"),
    ("20-settings.png", "config", "settings"),
    ("21-policy.png", "config", "policy"),
    ("22-notify.png", "config", "notify"),
    ("23-storage.png", "config", "storage"),
    ("24-accounts.png", "config", "accounts"),
    ("25-attck.png", "detect", "attck"),
    ("26-investigate.png", "detect", "investigate"),
]


def polish(page) -> None:
    """Hide overlays that hurt article screenshots; close secondary menu."""
    page.evaluate(
        """() => {
          // close secondary menu hover/pin
          try {
            const pin = [...document.querySelectorAll('button')].find(b => /已固定|固定/.test(b.textContent||''));
            if (pin && /已固定/.test(pin.textContent||'')) pin.click();
          } catch (e) {}
          // force-hide flyout if still visible
          const style = document.getElementById('fb-shot-style') || document.createElement('style');
          style.id = 'fb-shot-style';
          style.textContent = `
            .wm { display: none !important; opacity: 0 !important; }
            .nav-shell > aside.menu { display: none !important; visibility: hidden !important; pointer-events: none !important; }
            .workspace.menu-pinned { padding-left: 0 !important; }
            .wb.menu-open { left: 72px !important; }
          `;
          document.documentElement.appendChild(style);
          // click blank workspace to blur menus
          const ws = document.querySelector('.workspace') || document.querySelector('main') || document.body;
          if (ws) ws.dispatchEvent(new MouseEvent('click', { bubbles: true }));
        }"""
    )
    page.mouse.move(900, 400)
    page.wait_for_timeout(350)


def shot(page, name: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    polish(page)
    page.wait_for_timeout(500)
    path = OUT / name
    page.screenshot(path=str(path), full_page=False, type="png")
    print("saved", path.name, path.stat().st_size)


def set_nav(page, section: str, page_id: str) -> None:
    page.evaluate(
        """([section, pageId]) => {
          localStorage.setItem('edr_admin_nav', JSON.stringify({
            section, page: pageId,
            eventListReturnPage: null,
            threatEventId: null,
            rulesSection: 'detect'
          }));
        }""",
        [section, page_id],
    )
    page.reload(wait_until="networkidle")
    page.wait_for_timeout(1600)
    polish(page)


def login(page) -> None:
    page.goto(BASE, wait_until="networkidle")
    page.wait_for_timeout(600)
    if page.get_by_placeholder("请输入用户名").count():
        # clean login shot first
        page.screenshot(path=str(OUT / "01-login.png"), full_page=False, type="png")
        print("saved 01-login.png")
        page.get_by_placeholder("请输入用户名").fill(USER)
        page.get_by_placeholder("请输入密码").fill(PW)
        page.get_by_role("button", name="登 录").click()
        page.wait_for_timeout(1800)
    if page.get_by_placeholder("请输入用户名").count():
        raise RuntimeError("login failed")


def open_events_detail(page) -> None:
    """Click first event row so right detail panel shows."""
    set_nav(page, "detect", "events")
    page.wait_for_timeout(800)
    # try click first data row
    row = page.locator("tr.row-click, tbody tr").first
    if row.count():
        row.click(timeout=3000)
        page.wait_for_timeout(1000)
    shot(page, "03b-event-detail.png")


def open_threat_view(page) -> None:
    set_nav(page, "detect", "events")
    page.wait_for_timeout(800)
    # open threat view button
    btn = page.locator("button.op-ico.primary, button:has-text('威胁视图'), button:has-text('视')").first
    if btn.count():
        try:
            btn.click(timeout=3000)
            page.wait_for_timeout(1500)
            shot(page, "03c-threat-view.png")
            return
        except Exception as e:
            print("threat view click fail", e)
    # fallback: openEvent via first 视 button
    for sel in ["button[title='威胁视图']", "text=威胁视图 →", "text=打开威胁视图"]:
        loc = page.locator(sel).first
        if loc.count():
            try:
                loc.click(timeout=2000)
                page.wait_for_timeout(1500)
                shot(page, "03c-threat-view.png")
                return
            except Exception:
                pass
    print("WARN no threat view — skip 03c")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1680, "height": 1050},
            device_scale_factor=2,  # retina-sharp for FreeBuf
        )
        page = context.new_page()
        login(page)

        for name, section, pid in PAGES:
            if name == "01-login.png":
                continue
            if pid == "events-detail":
                open_events_detail(page)
                continue
            if pid == "threat-view":
                open_threat_view(page)
                continue
            try:
                set_nav(page, section, pid)
                # wait for page header or panel
                page.wait_for_timeout(900)
                shot(page, name)
            except Exception as e:
                print("FAIL", name, e)
                try:
                    shot(page, name)
                except Exception:
                    pass

        browser.close()
    print("done ->", OUT)


if __name__ == "__main__":
    main()
