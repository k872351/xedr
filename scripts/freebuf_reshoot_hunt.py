"""Reshoot threat hunt + DNS hunt with content visible."""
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
    page.wait_for_timeout(1400)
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

        # ---- 威胁狩猎：跑一次快捷搜索，尽量出结果 ----
        goto_page(page, "detect", "hunt")
        chip = page.get_by_role("button", name="powershell")
        if chip.count():
            chip.first.click()
        else:
            page.locator("input.search, input[placeholder*='SHA256']").first.fill("exe")
            page.get_by_role("button", name="搜索").click()
        page.wait_for_timeout(2200)
        polish(page)
        page.screenshot(path=str(OUT / "10-hunt.png"), full_page=False, type="png")
        print("saved 10-hunt.png", (OUT / "10-hunt.png").stat().st_size)

        # ---- DNS 狩猎：强制带离线终端数据（默认 online_only 会滤空）----
        def _dns_route(route):
            url = route.request.url
            if "online_only=1" in url:
                url = url.replace("online_only=1", "online_only=0")
            elif "online_only=" not in url:
                join = "&" if "?" in url else "?"
                url = f"{url}{join}online_only=0&limit=800"
            route.continue_(url=url)

        page.route("**/api/agent/dns*", _dns_route)
        goto_page(page, "detect", "dns")
        refresh = page.get_by_role("button", name="刷新")
        if refresh.count():
            refresh.first.click()
            page.wait_for_timeout(2200)
        query = page.get_by_role("button", name="查询")
        if query.count():
            query.first.click()
            page.wait_for_timeout(1800)
        # 等表格或统计出现
        try:
            page.wait_for_selector("table tbody tr, .dns-summary b", timeout=5000)
        except Exception:
            pass
        polish(page)
        page.evaluate(
            "() => { const el=document.querySelector('.dns-summary,.dns-page .panel'); if(el) el.scrollIntoView({block:'start'}); }"
        )
        page.wait_for_timeout(400)
        page.screenshot(path=str(OUT / "11-dns.png"), full_page=False, type="png")
        print("saved 11-dns.png", (OUT / "11-dns.png").stat().st_size)
        page.unroute("**/api/agent/dns*")

        browser.close()
    print("done", OUT)


if __name__ == "__main__":
    main()
