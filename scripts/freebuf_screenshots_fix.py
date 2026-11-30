from pathlib import Path
from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parents[1] / "docs" / "freebuf-assets"
BASE = "http://127.0.0.1:8100/"
USER, PW = "admin", "FreeBufShot2026!"

PAGES = [
    ("06-lineage.png", "detect", "lineage-risk"),
    ("08-abfiles.png", "detect", "abnormal-files"),
    ("25-attck.png", "detect", "attck"),
    ("26-investigate.png", "detect", "investigate"),
]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(BASE, wait_until="networkidle")
        page.get_by_placeholder("请输入用户名").fill(USER)
        page.get_by_placeholder("请输入密码").fill(PW)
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
            page.wait_for_timeout(1400)
            page.screenshot(path=str(OUT / name), full_page=False)
            print("saved", name)
        browser.close()


if __name__ == "__main__":
    main()
