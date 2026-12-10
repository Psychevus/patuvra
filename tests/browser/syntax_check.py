#!/usr/bin/env python3
"""Parse console/app.js in a real browser engine (no Node on the hosts). Exit 1 on syntax errors."""
import sys
from playwright.sync_api import sync_playwright
src = open(sys.argv[1]).read()
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(); pg.goto("about:blank")
    r = pg.evaluate("""(src) => { try { new Function(src); return "ok"; } catch (e) { return String(e); } }""", src)
    print(r); sys.exit(0 if r == "ok" else 1)
