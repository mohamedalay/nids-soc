"""Teste le parcours dans un vrai navigateur (Playwright) et produit les captures dans docs/screenshots.
Usage : python scripts/take_screenshots.py [url] [login] [motdepasse]   (le serveur doit tourner)
Prérequis : pip install playwright && playwright install chromium"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
USER = sys.argv[2] if len(sys.argv) > 2 else "admin"
PWD = sys.argv[3] if len(sys.argv) > 3 else "ChangezMoi!2026"
OUT = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
PAGES = ["", "live", "traffic", "intrusion", "alerts", "models", "performance", "history", "settings", "about"]
NAMES = ["01-dashboard", "02-live", "03-traffic", "04-intrusion", "05-alerts", "06-models", "07-performance", "08-history", "09-settings", "10-about"]

if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    problems = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        pg = ctx.new_page()
        pg.on("console", lambda m: problems.append(("console", pg.url, m.text)) if m.type == "error" else None)
        pg.on("pageerror", lambda e: problems.append(("pageerror", pg.url, str(e))))
        pg.on("response", lambda r: problems.append(("http", r.url, r.status)) if r.status >= 400 and "/login" not in r.url else None)
        pg.goto(URL + "/login"); pg.screenshot(path=str(OUT / "00-login.png"))
        pg.fill("#u", USER); pg.fill("#p", PWD); pg.click("button[type=submit]"); pg.wait_for_url(URL + "/")
        for path, name in zip(PAGES, NAMES):
            pg.goto(f"{URL}/{path}"); pg.wait_for_load_state("networkidle"); pg.wait_for_timeout(1500)
            if path == "live":  # démarre la simulation de laboratoire depuis l'interface
                pg.select_option("#scenario", "mixed"); pg.click("#startBtn"); pg.wait_for_timeout(9000)
            pg.screenshot(path=str(OUT / f"{name}.png"), full_page=True)
            print("OK", name)
        pg.goto(URL + "/"); pg.wait_for_timeout(2500); pg.screenshot(path=str(OUT / "01-dashboard.png"), full_page=True)
        pg.evaluate("fetch('/api/monitor/stop',{method:'POST',headers:{'X-CSRF-Token':document.body.dataset.csrf,'Content-Type':'application/json'},body:'{}'})")
        m = ctx.new_page(); m.set_viewport_size({"width": 390, "height": 844})
        m.goto(URL + "/"); m.wait_for_timeout(2500); m.screenshot(path=str(OUT / "11-mobile-dashboard.png"))
        b.close()
    print("PROBLEMES :", problems if problems else "aucun")
