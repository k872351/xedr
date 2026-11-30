from pathlib import Path
from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parents[1] / "docs" / "freebuf-assets"
BASE = "http://127.0.0.1:8100/"
PAGES = [
    ("17-deploy.png", "deploy", "deploy"),
    ("02-overview.png", "overview", "overview"),
    ("15-hosts.png", "asset", "hosts"),
    ("12-ioc.png", "intel", "ioc"),
]


def polish(page):
    page.evaluate(
        """() => {
          const style = document.getElementById('fb-shot-style') || document.createElement('style');
          style.id = 'fb-shot-style';
          style.textContent = '.wm{display:none!important}.nav-shell>aside.menu{display:none!important}';
          document.documentElement.appendChild(style);
        }"""
    )
    page.wait_for_timeout(300)


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1680, "height": 1050}, device_scale_factor=2)
        page = context.new_page()
        page.goto(BASE, wait_until="networkidle")
        page.get_by_placeholder("请输入用户名").fill("admin")
        page.get_by_placeholder("请输入密码").fill("FreeBufShot2026!")
        page.get_by_role("button", name="登 录").click()
        page.wait_for_timeout(1500)
        for name, section, pid in PAGES:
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
            page.wait_for_timeout(1600)
            polish(page)
            page.screenshot(path=str(OUT / name), full_page=False, type="png")
            print("saved", name)
        browser.close()


if __name__ == "__main__":
    main()
