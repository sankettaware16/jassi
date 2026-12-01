"""End-to-end smoke test of the Jassi web UI in a real headless browser.

Walks every page the way an operator would, exercises the main flows, captures console errors
and failed (4xx/5xx) network requests, and saves screenshots to docs/screenshots/.

Run (app must be up on :8080, admin credentials in ADMIN_CREDENTIALS.txt or JASSI_USER/JASSI_PASS):
    uvx --with playwright python frontend/e2e/smoke.py
Uses system Chrome (CHROME=/path) so no `playwright install` is needed. Exit code 1 on any problem.
Side effects: creates and deletes an allowlist entry (192.0.2.10) and an EDL token "e2e-smoke".
Never runs paid/limited connectors: the source "Test" button is pressed on a keyless feed only.
"""
from __future__ import annotations

import os
import re
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
BASE = os.environ.get("JASSI_URL", "http://localhost:8080")
SHOTS = ROOT / "docs" / "screenshots"
CHROME = os.environ.get("CHROME", "/usr/bin/google-chrome")
# Requests that legitimately fail: the session probe before login.
EXPECTED = [re.compile(r"401 GET .*/api/auth/me$")]


def creds() -> tuple[str, str]:
    if os.environ.get("JASSI_PASS"):
        return os.environ.get("JASSI_USER", "admin"), os.environ["JASSI_PASS"]
    text = (ROOT / "ADMIN_CREDENTIALS.txt").read_text()
    return re.search(r"username:\s*(\S+)", text).group(1), re.search(r"password:\s*(\S+)", text).group(1)


_page: Page | None = None
problems: list[str] = []
steps: list[str] = []


def check(cond: bool, what: str) -> None:
    (steps if cond else problems).append(("ok   " if cond else "FAIL ") + what)


def settle(page: Page, ms: int = 600) -> None:
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(ms)


def no_error_box(page: Page, where: str) -> None:
    body = page.inner_text("body")
    bad = [s for s in ("Something went wrong", "internal error", "Request failed", "Cannot reach Jassi") if s in body]
    check(not bad, f"{where}: no error message on page {bad or ''}")


def shot(page: Page, name: str) -> None:
    SHOTS.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=False)


def main() -> int:
    try:
        return run()
    except Exception as e:
        if _page:
            _page.screenshot(path=str(Path(os.environ.get("E2E_OUT", "/tmp")) / "jassi-e2e-failure.png"))
            print("failure screenshot:", Path(os.environ.get("E2E_OUT", "/tmp")) / "jassi-e2e-failure.png")  # report what passed so far
        print("\n".join(steps))
        print("\nPROBLEMS:\n" + "\n".join(dict.fromkeys(problems)))
        print(f"\nABORTED: {type(e).__name__}: {str(e).splitlines()[0]}")
        return 1


def run() -> int:
    user, pw = creds()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=["--headless=new"])
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="light")
        page = ctx.new_page()
        global _page
        _page = page
        page.on("console", lambda m: m.type == "error" and problems.append(f"CONSOLE {page.url} {m.text[:300]}"))
        page.on("pageerror", lambda e: problems.append(f"PAGEERROR {page.url} {e}"))

        def on_response(r):
            if r.status >= 400:
                line = f"{r.status} {r.request.method} {r.url}"
                if not any(rx.search(line) for rx in EXPECTED):
                    problems.append("HTTP " + line)

        page.on("response", on_response)
        page.set_default_timeout(10000)

        # --- first-run / setup wizard (admin exists → must not offer create-admin) ---
        page.goto(BASE + "/setup?step=2")
        settle(page)
        check("/setup" in page.url or "/login" in page.url, f"/setup?step=2 renders or redirects ({page.url})")

        # --- login ---
        page.goto(BASE + "/indicators")
        settle(page)
        check("/login" in page.url, "unauthenticated visit redirects to /login")
        page.fill("input[type=password]", "wrong-password-e2e")
        page.locator("input:not([type=password])").first.fill(user)
        page.keyboard.press("Enter")
        settle(page)
        check("/login" in page.url, "wrong password stays on login")
        page.fill("input[type=password]", pw)
        page.keyboard.press("Enter")
        page.wait_for_url(lambda u: "/login" not in u, timeout=15000)
        settle(page)
        check(page.url.rstrip("/").endswith("/indicators"), f"login returns to ?next page ({page.url})")
        # The failed login attempt is an expected 401.
        problems[:] = [x for x in problems if "/api/auth/login" not in x and "401 (Unauthorized)" not in x]

        # --- dashboard ---
        page.goto(BASE + "/")
        settle(page, 1500)
        check("Active indicators" in page.inner_text("main"), "dashboard shows totals")
        no_error_box(page, "dashboard")
        shot(page, "dashboard")

        # --- indicators: search, filters, open detail ---
        page.goto(BASE + "/indicators")
        settle(page)
        shot(page, "indicators")
        rows = page.locator("tbody tr")
        check(rows.count() > 0, "indicators table has rows")
        page.select_option("select[aria-label=Type]", "ip")
        page.select_option("select[aria-label=Severity]", "critical")
        settle(page)
        check("type=ip" in page.url and "severity=critical" in page.url, "filters go into the URL")
        check(rows.count() > 0, "ip+critical filter has rows")
        ip = rows.first.locator("a").first.inner_text().strip()
        page.fill("input[type=search]", ip)
        page.keyboard.press("Enter")
        settle(page)
        check(rows.count() >= 1 and ip in page.inner_text("tbody"), f"search finds {ip}")
        rows.first.locator("a").first.click()
        settle(page, 1500)
        check(re.search(r"/indicators/\d+$", page.url) is not None, "row opens detail page")
        main_text = page.inner_text("main")
        check(ip in main_text, "detail shows the value")
        check(re.search(r"score", main_text, re.I) is not None, "detail shows score breakdown")
        check(re.search(r"enrich|lookup", main_text, re.I) is not None, "detail shows enrichment panel")
        no_error_box(page, "indicator detail")
        page.wait_for_timeout(4000)  # let enrichment providers answer
        shot(page, "indicator-detail")

        # global search box in the top bar
        page.fill("input[aria-label='Search indicators']", ip)
        page.keyboard.press("Enter")
        settle(page)
        check("/indicators?q=" in page.url and ip in page.inner_text("tbody"), "top-bar search opens the indicator list")
        page.goto(BASE + "/indicators")
        settle(page)
        page.get_by_role("button", name=re.compile(r"Next|›|»")).last.click()
        settle(page)
        check("page=2" in page.url and rows.count() > 0, "pagination to page 2")
        page.get_by_role("button", name=re.compile(r"^Last seen")).click()
        settle(page)
        check("sort=" in page.url and rows.count() > 0, "sorting by a column")

        # --- sources ---
        page.goto(BASE + "/sources")
        settle(page)
        shot(page, "sources")
        card = page.locator("section, article, li, div").filter(has_text=re.compile(r"^Botvrij\.eu")).filter(
            has=page.get_by_role("button", name="Test", exact=True)).last
        if card.count():
            card.get_by_role("button", name="Test", exact=True).click()
            page.wait_for_timeout(5000)
            check(re.search(r"(?i)(ok|works|success|reachable|connected|fail)", page.inner_text("body")) is not None,
                  "source Test shows a result")
        else:
            check(False, "Botvrij.eu card with a Test button found")
        page.get_by_role("button", name=re.compile(r"Add source", re.I)).first.click()
        page.wait_for_timeout(800)
        check(page.locator("[role=dialog], dialog[open]").count() > 0, "add-source dialog opens")
        page.keyboard.press("Escape")
        page.wait_for_timeout(400)
        no_error_box(page, "sources")

        # --- destinations + EDL ---
        page.goto(BASE + "/destinations")
        settle(page)
        check("Elasticsearch" in page.inner_text("main"), "ES destination listed with status")
        shot(page, "destinations")
        page.fill("input[placeholder='e.g. HQ Palo Alto']", "e2e-smoke")
        page.get_by_role("button", name=re.compile(r"Create token", re.I)).click()
        settle(page, 1000)
        txt = page.inner_text("body")
        urls = re.findall(r"https?://[^\s\"']+/edl/[^\s\"']+\.txt[^\s\"']*", txt)
        if not urls:  # URLs may sit in inputs
            urls = [v for v in page.locator("input, textarea").evaluate_all("els => els.map(e => e.value)") if "/edl/" in v]
        check(bool(urls), f"EDL token shows URLs ({len(urls)})")
        ip_url = next((u for u in urls if "/ip.txt" in u), None)
        if ip_url:
            body = urllib.request.urlopen(ip_url.replace("http://localhost:8080", BASE), timeout=30).read().decode()
            lines = [ln for ln in body.splitlines() if ln and not ln.startswith("#")]
            check(bool(lines) and re.match(r"^\d+\.\d+\.\d+\.\d+$", lines[0]) is not None, f"EDL ip.txt returns IPs ({len(lines)})")
        # revoke the token again
        page.goto(BASE + "/destinations")
        settle(page)
        before = page.locator("tr, li").filter(has_text="e2e-smoke").count()
        tok_row = page.locator("tr, li").filter(has_text="e2e-smoke").last
        tok_row.get_by_role("button", name="Revoke").click()
        tok_row.get_by_role("button", name="Yes").click()
        settle(page)
        check(page.locator("tr, li").filter(has_text="e2e-smoke").count() == before - 1, "EDL token revoked")

        # --- allowlist add + delete ---
        page.goto(BASE + "/allowlist")
        settle(page)
        page.locator("form select").first.select_option("ip")
        page.fill("input[placeholder='203.0.113.10']", "192.0.2.10")
        page.fill("input[placeholder='e.g. our office egress IP']", "e2e smoke test")
        page.get_by_role("button", name="Add", exact=True).click()
        settle(page)
        check("192.0.2.10" in page.inner_text("main"), "allowlist entry added")
        row = page.locator("tr, li").filter(has_text="192.0.2.10").last
        row.get_by_role("button", name=re.compile(r"Delete|Remove", re.I)).click()
        row.get_by_role("button", name="Yes").click()
        settle(page)
        check("192.0.2.10" not in page.inner_text("main"), "allowlist entry deleted")

        # --- remaining pages ---
        for path, name, needle in [
            ("/darkwatch", "darkwatch", "DarkWatch"),
            ("/darkwatch/findings", None, "Findings"),
            ("/darkwatch/assets", None, "Assets"),
            ("/notifications", None, "Notifications"),
            ("/activity", None, "Job runs"),
            ("/settings", None, "Severity thresholds"),
        ]:
            page.goto(BASE + path)
            settle(page, 1000)
            check(needle in page.inner_text("main"), f"{path} renders")
            no_error_box(page, path)
            if name:
                shot(page, name)
        page.goto(BASE + "/activity")
        settle(page)
        page.get_by_role("tab", name="Audit log").or_(page.get_by_role("button", name="Audit log")).first.click()
        settle(page)
        check("auth.login" in page.inner_text("main") or "Signed in" in page.inner_text("main"), "audit log lists logins")
        page.goto(BASE + "/settings")
        settle(page)
        page.get_by_role("tab", name="Users").or_(page.get_by_role("button", name="Users")).first.click()
        settle(page)
        check(user in page.inner_text("main"), "settings → users lists admin")
        # setup wizard for a signed-in admin skips the create-admin step
        page.goto(BASE + "/setup")
        settle(page)
        body = page.inner_text("body")
        check("/setup" in page.url and "password" not in body.lower()[:2000], "signed-in /setup opens past the create-admin step")
        browser.close()

    print("\n".join(steps))
    if problems:
        print("\nPROBLEMS:")
        print("\n".join(dict.fromkeys(problems)))
        return 1
    print("\nALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
