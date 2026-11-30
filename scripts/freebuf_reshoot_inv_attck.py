"""Reshoot 日志调查 + ATT&CK 看板 with sharp, content-visible frames."""
from pathlib import Path
from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parents[1] / "docs" / "freebuf-assets"
BASE = "http://127.0.0.1:8100/"
USER, PW = "admin", "FreeBufShot2026!"


def polish(page):
    page.evaluate(
        """() => {
          const style = document.getElementById('fb-shot-style') || document.createElement('style');
          style.id = 'fb-shot-style';
          style.textContent = '.wm{display:none!important}.nav-shell>aside.menu{display:none!important}';
          document.documentElement.appendChild(style);
        }"""
    )
    page.mouse.move(980, 420)
    page.wait_for_timeout(250)


def goto_page(page, section, pid):
    page.evaluate(
        """([section, pageId]) => {
          localStorage.setItem('edr_admin_nav', JSON.stringify({
            section, page: pageId, eventListReturnPage: null,
            threatEventId: null, rulesSection: 'detect'
          }));
        }""",
        [section, pid],
    )
    page.reload(wait_until="networkidle")
    page.wait_for_timeout(1500)
    polish(page)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1680, "height": 1050},
            device_scale_factor=2,
        )
        page = context.new_page()
        page.goto(BASE, wait_until="networkidle")
        page.get_by_placeholder("请输入用户名").fill(USER)
        page.get_by_placeholder("请输入密码").fill(PW)
        page.get_by_role("button", name="登 录").click()
        page.wait_for_timeout(1600)

        # ---- 日志调查：时间范围切到近 7 天 / 全部，再查询 ----
        goto_page(page, "detect", "investigate")
        # time range select near 时间范围
        for sel in page.locator("select").all():
            try:
                html = sel.inner_html()
            except Exception:
                continue
            if "近 7 天" in html or "全部" in html and "今天" in html:
                try:
                    sel.select_option(value="7d")
                except Exception:
                    try:
                        sel.select_option(label="近 7 天")
                    except Exception:
                        pass
                break
        page.wait_for_timeout(400)
        for label in ("查询", "搜索", "开始查询", "运行", "刷新"):
            btn = page.get_by_role("button", name=label)
            if btn.count():
                try:
                    btn.first.click(timeout=1500)
                    page.wait_for_timeout(2000)
                    break
                except Exception:
                    pass
        try:
            page.wait_for_selector("table tbody tr, .inv-list .item, .inv-result", timeout=5000)
        except Exception:
            pass
        row = page.locator("tr.row-click, tbody tr").first
        if row.count():
            try:
                row.click(timeout=2000)
                page.wait_for_timeout(900)
            except Exception:
                pass
        polish(page)
        page.screenshot(path=str(OUT / "26-investigate.png"), full_page=False, type="png")
        print("saved 26-investigate.png", (OUT / "26-investigate.png").stat().st_size)

        # ---- ATT&CK 看板：切到「全部时间」再同步 ----
        goto_page(page, "detect", "attck")
        selects = page.locator("select.sev-filter, select.search, select")
        for i in range(selects.count()):
            sel = selects.nth(i)
            try:
                html = sel.inner_html()
            except Exception:
                continue
            if "全部时间" in html or "近 7 天" in html:
                try:
                    sel.select_option(label="全部时间")
                except Exception:
                    try:
                        sel.select_option(value="0")
                    except Exception:
                        pass
                break
        page.wait_for_timeout(800)
        sync = page.get_by_role("button", name="立即同步")
        if sync.count():
            sync.first.click()
            page.wait_for_timeout(2800)
        else:
            page.wait_for_timeout(1200)
        # 点一下战术热力，露出技术列表（若有）
        heat = page.locator(".attck-heat button, .attck-step, [class*='attck'] button").first
        if heat.count():
            try:
                heat.click(timeout=1500)
                page.wait_for_timeout(800)
            except Exception:
                pass
        polish(page)
        page.screenshot(path=str(OUT / "25-attck.png"), full_page=False, type="png")
        print("saved 25-attck.png", (OUT / "25-attck.png").stat().st_size)

        browser.close()
    print("done", OUT)


if __name__ == "__main__":
    main()
