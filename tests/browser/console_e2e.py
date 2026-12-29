#!/usr/bin/env python3
"""Browser journeys for Bridge (run inside the PoC VM, as root, after the acceptance suite).

    /opt/uitest/bin/python tests/browser/console_e2e.py --out /var/lib/paas-test/ui

Real data, real CSP (axe is injected through an init script, not by weakening the page).
Every journey step is isolated: a failure is recorded with a screenshot and the run continues.
Exit code is non-zero when any check fails.
"""
import argparse
import json
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--out", default="/var/lib/paas-test/ui")
ap.add_argument("--base", default="http://127.0.0.1:7070")
ap.add_argument("--proxy", default="http://127.0.0.1:8080")
ap.add_argument("--axe", default="/opt/uitest/axe.min.js")
args = ap.parse_args()
OUT = Path(args.out)
OUT.mkdir(parents=True, exist_ok=True)
results, errors = [], []
# two public images from Docker Hub: a web server that never runs as root, a cache that starts as root (it gets its own
# account here) with data in a volume, and a token that becomes a sealed secret
COMPOSE_E2E = """services:
  web:
    image: nginxinc/nginx-unprivileged:1.27-alpine
    ports: ["8080:8080"]
    environment:
      API_TOKEN: ${API_TOKEN}
      CACHE_HOST: cache
    depends_on: [cache]
  cache:
    image: redis:${REDIS_TAG}
    volumes: ["cache-data:/data"]
volumes:
  cache-data: {}
"""
COMPOSE_ENV = "REDIS_TAG=no-such-tag\nPORT=8080\n"          # its .env: a tag that does not exist, so the first import fails
TYPED = "typed-by-a-person-4711"


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + (f" - {detail}" if detail else ""), flush=True)


def step(page, name, fn):
    try:
        fn()
    except Exception as e:  # record, screenshot, continue with the next journey step
        slug = "fail-" + "".join(c if c.isalnum() else "-" for c in name)[:40]
        try:
            page.screenshot(path=str(OUT / f"{slug}.png"))
        except Exception:
            pass
        check(name, False, f"{type(e).__name__}: {str(e).splitlines()[0][:160]} (see {slug}.png)")
        # the gate keeps this log but not the screenshots: say where the page was and what it showed
        try:
            where = page.evaluate("""() => [location.hash, (document.querySelector('h1') || {}).textContent || '',
              ((document.querySelector('.stage') || document.querySelector('#app') || {}).innerText || '').slice(0, 400)]""")
            print(f"     at {where[0]} h1={where[1]!r}: " + " | ".join(x.strip() for x in where[2].splitlines() if x.strip()), flush=True)
        except Exception:
            pass
        for line in traceback.format_exc().strip().splitlines()[-6:]:
            print("     " + line, flush=True)


def token(role):
    out = subprocess.run(["pctl", "console", "--role", role], capture_output=True, text=True).stdout
    import re
    return re.search(r"#k=([A-Za-z0-9_-]+)", out).group(1)


def remove_launch(app):
    """Take an app a journey launched off this VM again: out of the state repository (a signed commit, as
    poc/realistic.sh removes earlier launches), destroyed, reconciled. The VM's memory budget (1.5 GB) holds the
    seeded apps, the Next.js app the wizard launched and one more launch, not all of them: in round 5 of the 0.23.0
    gate the ready-made app (384 MB) was still running when the Compose import asked for its own, Bridge rightly
    refused it for want of memory, and the release switch and the timers' deploys that came after had no room for a
    second copy either."""
    script = (f"cd /root/state && git pull -q; if [ -d apps/{app} ]; then git rm -rq apps/{app} && "
              f"git commit -qm 'remove the test launch {app}' && git push -q; fi; "
              f"pctl destroy {app} production --yes >/dev/null 2>&1; pctl reconcile >/dev/null 2>&1; "
              "systemctl reset-failed paas-reconcile.service 2>/dev/null; true")
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=600)
    # taken off = out of the desired state, no container of it left and no environment of it live. Its directory
    # under /var/lib/paas/apps stays: destroy keeps an environment's records (round 6 checked for the directory,
    # and failed although the app was gone)
    in_state = Path(f"/root/state/apps/{app}").exists()
    left = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=paas.app={app}"],
                          capture_output=True, text=True).stdout.split()
    live = sorted(str(p.parent.name) for p in Path(f"/var/lib/paas/apps/{app}").glob("*/active.json"))
    ok = not in_state and not left and not live
    return ok, ("" if ok else f"in the desired state: {in_state}, containers: {len(left)}, live: {live or 'none'}; "
                + (out.stdout + out.stderr).strip()[-200:].replace("\n", " | "))


def serious(findings):
    return sorted({f"{f['severity']}: {f['title']}" for f in findings if f["severity"] in ("critical", "high")})


def doctors_agree():
    """Bridge asks the doctor inside its broker's sandbox, where most of the server is mounted read-only and root's directories
    are not there: three healthy disks were called broken in Bridge and nowhere else, and no test compared the two."""
    root = json.loads(subprocess.run(["pctl", "--json", "doctor"], capture_output=True, text=True).stdout)
    req = urllib.request.Request(args.base + "/api/doctor", headers={"Authorization": f"Bearer {token('read')}"})
    bridge = json.loads(urllib.request.urlopen(req, timeout=60).read())["findings"]
    a, b = serious(root), serious(bridge)
    check("Bridge's doctor and root's name the same serious findings", a == b, f"only root: {sorted(set(a) - set(b))}; only Bridge: {sorted(set(b) - set(a))}")


def live_release(app, env):
    out = subprocess.run(["pctl", "--json", "releases", app, env], capture_output=True, text=True).stdout
    return json.loads(out)["active"]["release"]


def traffic(host, n=60):
    ok = 0
    for _ in range(n):
        try:
            urllib.request.urlopen(urllib.request.Request(args.proxy + "/", headers={"Host": host}), timeout=3).read()
            ok += 1
        except Exception:
            pass
    return ok


def section_shot(page, loc, name):
    """A section as it sits in the full page (a sticky top bar never covers it)."""
    loc.scroll_into_view_if_needed()
    b = loc.bounding_box()
    y = page.evaluate("window.scrollY")
    page.screenshot(path=str(OUT / f"{name}.png"), full_page=True,
                    clip={"x": b["x"], "y": b["y"] + y, "width": b["width"], "height": b["height"]})


def settled(fn, tries=4):
    """fn() again when the element it acts on was replaced meanwhile: pages re-render when their data arrives and
    every 10 s, and Playwright refuses an element that left the DOM during the action."""
    for i in range(tries):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - only "not attached" is retried
            if "not attached" not in str(e) or i == tries - 1:
                raise
            time.sleep(0.3)


def shot(page, name):
    page.wait_for_timeout(250)          # the 0.16 s page cross-fade: never two pages in one picture (round 14, 22-launch-source)
    page.screenshot(path=str(OUT / f"{name}.png"), full_page=True)


def axe(page, label):
    res = page.evaluate("""async () => { const r = await axe.run(document, {resultTypes: ['violations']});
        return r.violations.map(v => ({id: v.id, impact: v.impact, nodes: v.nodes.length, help: v.help,
                                        targets: v.nodes.slice(0, 3).map(n => n.target.join(' '))})); }""")
    serious = [v for v in res if v["impact"] in ("serious", "critical")]
    (OUT / f"axe-{label}.json").write_text(json.dumps(res, indent=1))
    check(f"a11y {label}: no serious/critical axe violations", not serious,
          "; ".join(f"{v['id']}({v['nodes']}: {v['targets']})" for v in serious) or f"{len(res)} minor")


def no_overflow(page, label):
    # compare with the configured viewport: on mobile emulation the layout viewport grows to fit overflow
    w = page.evaluate("document.documentElement.scrollWidth")
    vw = page.viewport_size["width"]
    check(f"layout {label}: no horizontal overflow", w <= vw + 1, f"scrollWidth={w} viewport={vw}")


def wire(ctx):
    ctx.add_init_script(path=args.axe)
    p = ctx.new_page()
    p.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    p.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    return p


with sync_playwright() as pw:
    browser = pw.chromium.launch()

    # ---- journey 0: no token -> connect screen explains how to get in
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = wire(ctx)

    def connect():
        page.goto(args.base + "/")
        page.wait_for_selector("text=Open a session")
        check("connect screen shown without token", True)
        shot(page, "00-connect")
    step(page, "connect screen", connect)
    ctx.close()

    # ---- journey 1: read-only session, light theme, desktop
    sent = traffic("hello.poc.test")
    tok_r = token("read")
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="light")
    page = wire(ctx)
    reqs = []
    page.on("requestfinished", lambda r: reqs.append(r))

    def overview():
        t0 = time.time()
        page.goto(f"{args.base}/#k={tok_r}")
        page.wait_for_selector(".strip")
        load_ms = (time.time() - t0) * 1000
        check("token removed from the address bar", "#k=" not in page.url, page.url)
        check("overview renders real data", page.locator(".apps-table tr.ar").count() >= 2, f"{page.locator('.apps-table tr.ar').count()} environments")
        page.wait_for_selector(".fl-route", timeout=15000)
        routes = page.locator(".fl-route")
        check("live traffic draws a stream for every public app environment", routes.count() >= 2,
              ", ".join(routes.nth(i).get_attribute("data-key") for i in range(routes.count())))
        hello = page.locator(".fl-route[data-key='hello/production'] .fl-rate")
        # the streams are drawn from the overview, their rates when /api/traffic answers ("–" until then): 0.24.0
        # gate round 1 read the rate before that answer, and the page drew 0/min for "no data yet"
        rate, t_end = None, time.time() + 15
        while time.time() < t_end:
            rate = hello.text_content() if hello.count() else None      # an SVG <text>: no innerText
            if rate not in (None, "–"):
                break
            time.sleep(0.5)
        check("the stream of the app that just had visitors shows them", rate not in (None, "0/min", "–"),
              f"{rate if rate is not None else 'no hello/production stream'} ({sent} of 60 requests answered)")
        nav = json.loads(page.evaluate("JSON.stringify(performance.getEntriesByType('navigation')[0])"))
        # everything the overview loads, the font included: summed once it has all arrived (round 4 of the 0.23.0
        # gate counted the font, round 3 summed before it came; tests/unit/test_console_ui_regressions.py too)
        page.evaluate("document.fonts.ready.then(() => true)")
        try:
            page.wait_for_load_state("networkidle", timeout=10000)
        except Exception:
            pass
        page.wait_for_timeout(300)
        files = {r.url.split("?")[0].rsplit("/", 1)[-1] or "/": (r.sizes() or {}).get("responseBodySize", 0)
                 for r in reqs if "/api/" not in r.url}
        static = sum(files.values())
        check("overview interactive < 1500 ms", load_ms < 1500,
              f"{load_ms:.0f} ms (DOMContentLoaded {nav['domContentLoadedEventEnd']:.0f} ms)")
        check("static assets < 120 KB", static < 120_000, f"{static / 1024:.1f} KB transferred ("
              + ", ".join(f"{k} {v / 1024:.1f}" for k, v in sorted(files.items(), key=lambda x: -x[1])) + ")")
        page.wait_for_timeout(300)
        shot(page, "01-overview-light")
        axe(page, "overview")
        no_overflow(page, "overview desktop")
    step(page, "overview", overview)

    def request_path_and_stories():
        page.goto(f"{args.base}/#/platform")
        page.wait_for_selector(".pathlens")
        lens = page.locator(".pathlens")
        check("request path lens shows the hops", lens.locator(".hop").count() >= 5, f"{lens.locator('.hop').count()} hops")
        lanes = lens.locator(".route-lane")
        check("every route has a lane with the address it is dialled by",
              lanes.count() >= 3 and all(":" in lanes.nth(i).locator("code").first.inner_text() for i in range(lanes.count())),
              f"{lanes.count()} lanes")
        lens.locator("details.hop").nth(1).locator("summary").click()          # the front door
        why = lens.locator("details.hop[open] p.why").inner_text()
        check("opening a hop explains why it survives Docker", "systemd" in why, why[:80])
        settled(lambda: lens.screenshot(path=str(OUT / "11-request-path.png")))   # the page re-renders as data arrives
        page.goto(f"{args.base}/#/")
        page.wait_for_selector(".ov-act .act-i")                               # 0.25: the overview's activity column
        st = page.locator(".ov-act .act-i")
        check("what happened is told as stories with evidence", st.count() >= 1 and st.first.locator("details.story-ev").count() == 1,
              f"{st.count()} stories; first: {st.first.locator('b').first.inner_text() if st.count() else '-'}")
        axe(page, "overview with lens and stories")
    step(page, "request path and stories", request_path_and_stories)

    def data_services():
        page.goto(f"{args.base}/#/data")
        page.wait_for_selector(".svc, .empty", timeout=15000)
        cards = page.locator("article.svc")
        check("data page shows each stateful service as a card", cards.count() >= 1, f"{cards.count()} services")
        if cards.count():
            chain = cards.first.locator(".proof-step")
            steps = [chain.nth(i).inner_text().split("\n")[0] for i in range(chain.count())]
            # PostgreSQL adds a fourth step since point-in-time recovery (0.20): any second recoverable
            want = ["Running", "Backed up", "Restore proven"] + (["Any second recoverable"] if len(steps) == 4 else [])
            check("every service tells its recovery as a proof chain: running, backed up, restore proven",
                  steps == want, " | ".join(steps))
            proven = page.locator("article.svc .proof-step.done").count()
            check("a proven restore shows rows matched and time taken",
                  page.locator("article.svc .proof-step:nth-child(3).done small").count() >= 1, f"{proven} proven steps")
        lv = page.locator("article.svc .proof-levels li.ok")
        if lv.count():
            check("a drill shows which recovery levels it proved", lv.count() >= 6, ", ".join(lv.all_inner_texts()))
        page.wait_for_timeout(300)
        shot(page, "31-data")
        axe(page, "data")
        no_overflow(page, "data desktop")
    step(page, "data services", data_services)

    def palette():
        page.keyboard.press("Control+k")
        page.wait_for_selector(".palette")
        page.keyboard.type("open hello prod")
        shot(page, "02-palette")
        page.keyboard.press("Enter")
        page.wait_for_selector(".live-card")
        check("palette opens app environment", "hello/production" in page.url, page.url)
        page.wait_for_timeout(600)
        shot(page, "03-app-rail")
        axe(page, "app")
        no_overflow(page, "app desktop")
    step(page, "palette", palette)

    def rail_compare():
        page.keyboard.press("[")
        page.wait_for_selector(".rail")
        page.wait_for_timeout(250)
        n = page.locator(".notch").count()
        check("[ opens Releases with the selection off the live release",
              "/history" in page.url and
              n >= 2 and page.locator(".notch.sel").count() == 1 and page.locator(".notch.active.sel").count() == 0,
              f"{n} releases on the rail")
        page.keyboard.press("c")
        page.wait_for_selector("h2:has-text('Comparison')")
        page.wait_for_timeout(900)
        check("c compares selected release with live", page.locator("table.table").count() >= 1)
        shot(page, "04-compare")
        no_overflow(page, "compare desktop")
        check("read-only session offers no rollback",
              page.locator("button:has-text('Roll back to')").count() == 0)
    step(page, "rail + compare", rail_compare)

    def logs_signals():
        page.keyboard.press("l")
        page.wait_for_selector(".logs div:not(.muted)")
        page.wait_for_timeout(500)
        shot(page, "05-logs")
        check("logs tab shows lines", page.locator(".logs div:not(.muted)").count() > 0)
        page.click("button[role=tab]:has-text('Signals')")
        page.wait_for_selector("text=Golden signals by release", timeout=60000)   # first fold after a reboot reads the whole window (risk 11)
        rows = page.locator("table.table tbody tr").count()
        check("signals table shows per-release traffic", rows >= 1, f"{rows} release rows after {sent} requests")
        shot(page, "06-signals")
    step(page, "logs + signals", logs_signals)

    def pages():
        for keys, title, name in (("gd", "Doctor", "07-doctor"), ("ga", "Activity", "08-activity"),
                                  ("gp", "Platform", "09-platform")):
            page.keyboard.press(keys[0])
            page.keyboard.press(keys[1])
            page.wait_for_selector(f"h1:has-text('{title}')")
            page.wait_for_timeout(400)
            shot(page, name)
            axe(page, title.lower())
            if title == "Platform":
                sw = page.locator("dt:has-text('Switching') + dd").inner_text()
                check("platform reports zero-reload switching", "Atomic route swap" in sw and "live" in sw, sw[:80])
                jobs = page.locator("h2:has-text('Background jobs') + .panel tbody tr")
                names = jobs.locator("td:first-child b").all_inner_texts()
                core = ["Reconcile", "Watchdog", "Metrics", "Backup", "Security audit", "Maintenance window", "Vault copy"]
                check("platform lists the background jobs by name, each with its state",
                      names[:7] == core and set(names[7:]) <= {"Automatic deploys", "Scheduled jobs", "Image collection", "Restore proof"}
                      and jobs.locator(".pill").count() == len(names), ", ".join(names))
        page.keyboard.press("?")
        page.wait_for_selector("text=Keyboard shortcuts")
        shot(page, "10-shortcuts")
        page.keyboard.press("Escape")
    step(page, "doctor / activity / platform", pages)
    step(page, "the same doctor in Bridge and for root", doctors_agree)

    def machine_and_network():
        page.goto(f"{args.base}/#/platform")
        page.wait_for_selector("section.network, section.machine", timeout=20000)   # no eval: the CSP forbids it
        page.wait_for_timeout(300)
        m = page.locator("section.machine")
        if m.count():
            check("the machine is shown as measured facts: a latency ruler with three p50/p99 rows",
                  m.locator(".lruler .lr-p50").count() == 3, m.locator(".machine-id b").inner_text())
            check("memory shows the safe budget and the configured budget",
                  m.locator(".membar .safe").count() == 1 and m.locator(".membar .budget-mark").count() == 1)
            check("the platform says what it does with the profile", m.locator(".adapts li").count() == 3)
            section_shot(page, m, "32-machine")
        lanes = page.locator("section.network .lane")
        check("network shows one lane per address family", lanes.count() == 2, " | ".join(lanes.nth(i).inner_text().split("\n")[0] for i in range(lanes.count())))
        v4 = page.locator("section.network .lane:not(.off)").first
        check("the IPv4 lane walks address, gateway, firewall, exposure and outbound", v4.locator(".hops li").count() == 5)
        off = page.locator("section.network .lane.off")
        if off.count():   # an IPv4-only machine: IPv6 is "not configured", never a problem
            check("an IPv4-only machine is reported as supported, not as a fault", "fully supported" in off.first.inner_text(), off.first.inner_text()[:80])
        nat = page.locator("section.network .hops span:has-text('behind NAT'), section.network .hops span:has-text('translates it (NAT)')")
        if nat.count():   # the test VM sits behind user-mode NAT on both families
            check("a private address behind NAT is explained, not reported as missing", nat.count() >= 1)
        section_shot(page, page.locator("section.network"), "33-network")
        axe(page, "platform with machine and network")
        no_overflow(page, "platform desktop")
    step(page, "machine and network", machine_and_network)

    def failure_states():
        try:
            states()
        finally:                                # a failed check must not leave the API blocked for the next journeys
            page.unroute("**/api/overview")

    def states():
        page.route("**/api/overview", lambda r: r.abort())
        page.goto(f"{args.base}/#/")
        page.reload()
        page.wait_for_selector(".banner.bad:has-text('Refresh failed'), .banner.bad:has-text('Unable to load')", timeout=15000)
        check("API failure shows a recoverable banner", page.locator(".banner.bad button:has-text('Retry')").count() == 1)
        shot(page, "11-error-banner")
        page.unroute("**/api/overview")
        page.route("**/api/overview", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({
            "host": {"mem_total": 4e9, "mem_available": 3e9, "load": [0.1, 0.1, 0.1], "disk_free": 2e10,
                     "committed_app_memory": 0, "memory_budget": 1.6e9}, "proxy": True, "ts": "2026-12-01T00:00:00Z",
            "apps": [], "capacity": {}, "events": [], "findings": [], "last_reconcile": None,
            "platform": {"version": "x", "domain": "poc.test", "signed_commits": True}})))
        page.click("button:has-text('Retry')")
        page.wait_for_selector("text=No apps on this server yet", timeout=15000)
        check("an empty platform says so, without an error", page.locator(".banner.bad").count() == 0)
        shot(page, "12-empty")
        page.unroute("**/api/overview")
    step(page, "error + empty states", failure_states)

    def getting_started():
        steps = [{"id": "state", "title": "Desired state has a home and a signing key", "done": True, "detail": "ok", "next": [], "waiting": False},
                 {"id": "visitors", "title": "Visitors can reach your apps over HTTPS", "done": False, "detail": "no path from the internet yet",
                  "next": ["sudo pctl ingress          # shows the plan and what it means", "sudo pctl ingress --apply"],
                  "or": "use a Cloudflare Tunnel instead", "waiting": False},
                 {"id": "automation", "title": "The server follows desired state by itself", "done": False, "needs": "state",
                  "detail": "timers are off", "next": [], "waiting": False},
                 {"id": "signin", "title": "Bridge opens in a browser without the SSH forward", "optional": True, "done": False,
                  "detail": "reachable over the SSH forward only", "next": [], "waiting": False}]
        page.route("**/api/guide", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(
            {"schema": "paas.guide/v1", "steps": steps, "next": "visitors", "done": 1, "total": 4, "ready": False})))
        page.goto(f"{args.base}/#/")
        page.reload()                           # the overview keeps the guide for a minute: start from a fresh page
        panel = page.locator("section.guide")
        panel.wait_for(timeout=15000)
        check("getting started shows on an unfinished install", "1 of 4 in place" in panel.inner_text())
        check("the next step has its command, without the comment", panel.locator(".guide-next code").first.inner_text() == "sudo pctl ingress")
        check("the next step offers the page for its alternative", panel.locator(".guide-next a[href='#/integrations']").count() == 1)
        check("only the next step is expanded", panel.locator(".guide-next").count() == 1)
        shot(page, "13-getting-started")
        axe(page, "getting started")
        no_overflow(page, "getting started")
        page.unroute("**/api/guide")
        page.route("**/api/guide", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(
            {"schema": "paas.guide/v1", "steps": steps, "next": None, "done": 4, "total": 4, "ready": True})))
        page.goto(f"{args.base}/#/apps")
        page.goto(f"{args.base}/#/")
        page.reload()
        page.wait_for_selector(".strip")
        page.wait_for_timeout(500)
        check("getting started is gone once everything is in place", page.locator("section.guide").count() == 0)
        page.unroute("**/api/guide")
    step(page, "getting started", getting_started)
    ctx.close()

    # ---- journey 2: dark theme, deploy-role session: roll back through the UI
    tok_w = token("deploy")
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark")
    page = wire(ctx)

    def rollback():
        page.goto(f"{args.base}/#k={tok_w}")
        page.wait_for_selector(".strip")
        page.wait_for_timeout(300)
        shot(page, "13-overview-dark")
        axe(page, "overview-dark")
        page.goto(f"{args.base}/#/apps/hello/production")
        page.wait_for_selector(".live-card")
        before = live_release("hello", "production")
        check("the live card names the live release and offers the way back",
              page.locator(".live-card").count() == 1 and page.locator(".live-actions button:has-text('Roll back to')").count() == 1)
        page.click("#tab-history")
        page.wait_for_selector(".rail")
        page.locator(".notch.retired").last.click()
        page.click("button:has-text('Roll back to this release')")
        page.wait_for_selector("input[aria-label^='Type']")
        page.wait_for_timeout(800)
        shot(page, "14-rollback-confirm-dark")
        check("confirm stays disabled until the environment is typed",
              page.locator(".modal button.primary").is_disabled())
        page.fill("input[aria-label^='Type']", "hello/production")
        page.click(".modal button.primary")
        page.wait_for_selector("text=Rollback complete", timeout=90000)
        after = live_release("hello", "production")
        check("rollback through the console changes the live release", after != before, f"{before[:8]} -> {after[:8]}")
        page.wait_for_timeout(500)
        shot(page, "15-rollback-done-dark")
    step(page, "rollback via console", rollback)
    subprocess.run(["pctl", "resume", "hello", "production"], capture_output=True)      # a rollback holds until then (0.26)
    subprocess.run(["pctl", "reconcile"], capture_output=True)

    def approval():
        """A change that says it cannot be undone waits for a person, and the person finds it in Bridge: until 0.26 only
        an app with a repository of its own had the button (Deployments), and nothing said why a release waits."""
        script = r"""set -e
        cd /root/state && git pull -q
        python3 - <<'PY'
import re, tomllib
p = "apps/hello/paas.toml"
s = open(p).read()
if "migration" in tomllib.loads(s):          # its app may declare one: written twice, the file is no TOML any more
    s = re.sub(r'(?ms)^\[migration\]\n.*?(?=^\[|\Z)', '[migration]\nkind = "irreversible"\n', s)
else:
    s = s.rstrip() + '\n\n[migration]\nkind = "irreversible"\n'
assert tomllib.loads(s)["migration"]["kind"] == "irreversible"
open(p, "w").write(s)
PY
        git commit -qam 'hello: a change that waits' && git push -q
        pctl reconcile"""
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"the change that waits was not made: {(r.stderr or r.stdout)[-400:]}")
        before = live_release("hello", "production")
        page.goto(f"{args.base}/#/")
        page.wait_for_selector(".strip")
        page.reload()
        page.get_by_role("link", name="Review", exact=True).first.click()
        page.wait_for_selector(".approve", timeout=15000)
        shot(page, "15b-approval")
        axe(page, "a release that waits")
        why = page.locator(".approve p").inner_text()
        check("the release that waits says why", "irreversible" in why.lower(), why)
        page.click(".approve button.primary")
        page.fill("input[aria-label^='Type']", "hello/production")
        page.click(".modal button.primary")
        page.wait_for_selector("text=Approved hello/production", timeout=60000)
        page.wait_for_timeout(3000)
        check("once approved, nothing asks again", page.locator(".approve").count() == 0)
        subprocess.run(["pctl", "reconcile"], capture_output=True, timeout=300)
        after = live_release("hello", "production")
        check("an approval in Bridge deploys the release", after != before, f"{before[:8]} -> {after[:8]}")
    step(page, "approval via console", approval)
    ctx.close()

    # ---- journey 4: admin session: integration center + launch an app end to end
    import os
    tok_a = token("admin")
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="light")
    page = wire(ctx)

    def integrations():
        page.goto(f"{args.base}/#k={tok_a}")
        page.wait_for_selector(".strip")
        page.goto(f"{args.base}/#/integrations")
        page.wait_for_selector(".features .feature")
        page.wait_for_timeout(300)
        # pctl/integrations.py FEATURES and PROVIDERS: 11 and 7 since what nothing did is gone (0.27)
        check("integration center lists the capability map and seven providers",
              page.locator(".feature").count() == 11 and page.locator(".provider").count() == 7,
              f"{page.locator('.feature').count()} features, {page.locator('.provider').count()} providers")
        shot(page, "20-integrations")
        axe(page, "integrations")
        page.click("#ig-ghcr button:has-text('Connect')")
        page.wait_for_selector(".modal.wide")
        shot(page, "21-connect-ghcr")
        page.click(".modal button:has-text('Test & save')")
        page.wait_for_selector(".modal .igerr")
        check("connect validates before contacting the provider", "required" in page.locator(".modal .igerr").inner_text())
        page.keyboard.press("Escape")
    step(page, "integrations", integrations)

    def recovery_domain():
        page.goto(f"{args.base}/#/recovery")
        page.wait_for_selector(".levels li", timeout=30000)
        page.wait_for_timeout(400)
        txt = page.locator(".stage, .page").first.inner_text()
        check("recovery page answers the host-loss question from facts",
              page.locator(".levels li").count() >= 4 and page.locator(".verdict").count() == 1, page.locator(".verdict").inner_text()[:100])
        vc = page.locator("h2:has-text('Vault copy') + .panel")
        check("recovery page shows the experimental vault copy and what it still needs",
              vc.count() == 1 and all(w in vc.inner_text() for w in ("experimental", "Encryption", "Encrypted to", "Your key proven", "Offline package")),
              vc.inner_text()[:90] if vc.count() else "missing")
        shot(page, "29-recovery")
        axe(page, "recovery")
        # situation: the six questions, from the engine's cache (written by a privileged run)
        page.goto(f"{args.base}/#/situation")
        page.wait_for_selector(".proofs .proof", timeout=30000)
        page.wait_for_timeout(300)
        heads = [x.strip() for x in page.locator(".page h2").all_inner_texts()]
        want = ["What could fail next", "What to do", "Can I recover?", "What changed", "What if a part stops"]
        check("situation answers the six questions", all(w in heads for w in want) and page.locator(".verdict").count() == 1,
              " | ".join(heads))
        check("every recovery question shows its proof line (proof age, changes since)",
              page.locator(".proof").count() >= 2 and page.locator(".proof .track").count() == page.locator(".proof").count(),
              page.locator(".proof .q b").first.inner_text())
        whens = page.locator(".trip .when").all_inner_texts()
        check("each tripwire names its trigger", len(whens) >= 1 and all(w.strip() for w in whens), " | ".join(whens)[:120])
        check("what-if rows say what stops, what waits and what keeps serving",
              page.locator(".whatif tbody tr").count() >= 4, f"{page.locator('.whatif tbody tr').count()} scenarios")
        shot(page, "30-situation")
        axe(page, "situation")
        page.goto(f"{args.base}/#/")
        page.wait_for_selector("a.ov-brief", timeout=20000)
        check("overview leads with the situation headline", page.locator("a.ov-brief").count() == 1,
              page.locator("a.ov-brief").inner_text()[:100])
        page.goto(f"{args.base}/#/integrations")
        page.wait_for_selector("#ig-domain")
        check("platform domain panel offers plan/apply/verify and needs Cloudflare first",
              page.locator("#ig-domain button:has-text('Plan')").is_disabled(), page.locator("#ig-domain").inner_text()[:80])
        page.locator("#ig-domain").scroll_into_view_if_needed()
        shot(page, "30-domain-panel")
    step(page, "recovery + domain", recovery_domain)

    def access_gate():
        # a request that claims to come through Cloudflare but carries no verified Access token is refused,
        # even with a valid console token; loopback without Cloudflare headers keeps working (recovery path)
        def call(headers):
            req = urllib.request.Request(args.base + "/api/session", headers={"Authorization": f"Bearer {tok_a}", **headers})
            try:
                return urllib.request.urlopen(req, timeout=5).status
            except urllib.error.HTTPError as e:
                return e.code
        cf, plain = call({"Cf-Ray": "8f00000000000000-CDG"}), call({})
        forged = call({"Cf-Access-Jwt-Assertion": "eyJhbGciOiJub25lIn0.eyJlbWFpbCI6ImFAYi5jIn0."})
        check("console refuses Cloudflare-path requests without a verified Access token", cf == 403 and forged == 403 and plain == 200,
              f"cf-ray={cf} forged-jwt={forged} loopback={plain}")
    step(page, "access gate", access_gate)

    def launch():
        img = os.environ.get("NEXTJS_IMAGE")
        page.goto(f"{args.base}/#/launch")
        page.wait_for_selector("input[aria-label='Repository address']")
        shot(page, "22-launch-source")
        if not img:
            check("launch journey (needs NEXTJS_IMAGE)", True, "skipped: no image built")
            return
        page.fill("input[aria-label='Repository address']", "/opt/platform/poc/apps/nextjs-realistic")
        page.click("button:has-text('Analyse')")
        page.wait_for_selector("h2:has-text(' found')", timeout=60000)
        found = page.locator(".claims").inner_text()
        check("analysis explains the app with evidence", "Next.js" in found and "/api/healthz" in found and "migrations" in found.lower(), found[:120].replace("\n", " | "))
        page.wait_for_timeout(300)
        shot(page, "23-launch-understand")
        axe(page, "launch-understand")
        page.click("button:has-text('Configure')")
        name = f"shop{int(time.time()) % 10000}"
        page.fill("input[aria-label='App name']", name)
        page.click("details.adv summary")
        page.fill("input[aria-label='Container image']", img)
        if page.locator("input[aria-label='SKIP_MIGRATIONS']").count():
            page.fill("input[aria-label='SKIP_MIGRATIONS']", "1")
        shot(page, "24-launch-configure")
        page.click("button:has-text('Review')")
        page.wait_for_selector("text=Launch risk", timeout=30000)
        check("proposal passes the platform policy", page.locator(".okline").count() >= 1, page.locator(".stage").inner_text()[:160].replace("\n", " | "))
        page.wait_for_timeout(300)
        shot(page, "25-launch-review")
        page.click("button:has-text('Continue')")
        page.wait_for_selector("text=Ready to launch")
        for el in page.locator(".stage input[type=password]").all():
            el.fill("postgres://app:test-only@db.invalid:5432/app")
        shot(page, "26-launch-ready")
        page.click(f"button:has-text('Launch {name}')")
        page.wait_for_selector(".lstages li", timeout=30000)
        page.wait_for_timeout(2500)
        shot(page, "27-launch-progress")
        page.locator(f"text={name} is live").or_(page.locator("button:has-text('Approve and continue')")).first.wait_for(timeout=300000)
        if page.locator("button:has-text('Approve and continue')").count():
            shot(page, "27b-launch-approval")
            check("risk gate hold is explained and approvable in the launch view", "launch risk" in page.locator(".stage").inner_text())
            page.click("button:has-text('Approve and continue')")
            page.wait_for_selector(f"text={name} is live", timeout=300000)
        page.wait_for_timeout(400)
        shot(page, "28-launch-live")
        check("launch goes live with a verified HTTP probe", page.locator(".okline").count() >= 1, page.locator(".okline").first.inner_text()[:120])
    step(page, "launch an app", launch)

    def fresh_launch():
        # the wizard keeps the launch that just finished (its page offers "Launch another"); a new one starts there
        page.goto(f"{args.base}/#/launch")
        page.locator(".srcpick").or_(page.locator("button:has-text('Launch another')")).first.wait_for(timeout=30000)
        if not page.locator(".srcpick").count():
            page.click("button:has-text('Launch another')")
            page.wait_for_selector(".srcpick")

    def ready_made():
        # a reviewed image, fetched into this server's registry with every part checked, launched private from Bridge
        fresh_launch()
        page.click("button.src:has-text('Ready-made app')")
        page.wait_for_selector(".catapp", timeout=30000)
        cards = page.locator(".catapp")
        check("launch offers the ready-made apps", cards.count() >= 2 and "Uptime Kuma" in page.locator(".catalog").inner_text(),
              " | ".join(cards.nth(i).locator("b").inner_text() for i in range(cards.count())))
        kuma = page.locator("#cat-uptime-kuma")
        kuma.scroll_into_view_if_needed()
        shot(page, "28b-ready-made")
        axe(page, "launch-ready-made")
        if os.environ.get("CATALOG_OFFLINE"):
            check("ready-made app journey (needs ghcr.io)", True, "skipped: CATALOG_OFFLINE")
            return
        if kuma.locator("button:has-text('Fetch'), button:has-text('Try again')").count():
            kuma.locator("button:has-text('Fetch'), button:has-text('Try again')").first.click()
            kuma.locator(".pill:has-text('fetching')").or_(kuma.locator("button:has-text('Launch')")).first.wait_for(timeout=30000)
            shot(page, "28c-ready-made-fetching")
        kuma.locator("button:has-text('Launch')").wait_for(timeout=600000)
        check("fetch ends with the image on this server", "on this server" in kuma.inner_text(), kuma.inner_text()[:120].replace("\n", " | "))
        kuma.locator("button:has-text('Launch')").click()
        page.wait_for_selector("h2:has-text(' found')", timeout=30000)
        check("a ready-made app explains itself like a repository", "pinned by digest" in page.locator(".claims").inner_text())
        page.click("button:has-text('Configure')")
        page.fill("input[aria-label='App name']", "kuma")
        priv = page.locator("input[aria-label='Private until I publish it']")
        check("a ready-made app starts private", priv.is_checked())
        shot(page, "28d-ready-made-configure")
        page.click("button:has-text('Review')")
        page.wait_for_selector("text=Launch risk", timeout=30000)
        files = page.locator(".stage").text_content()
        check("its proposal passes the policy and runs from this server's registry",
              page.locator(".okline").count() >= 1 and "127.0.0.1:5000/catalog/uptime-kuma@sha256:" in files and "private = true" in files,
              page.locator(".stage").inner_text()[:160].replace("\n", " | "))
        page.click("button:has-text('Continue')")
        page.wait_for_selector("text=Ready to launch")
        page.click("button:has-text('Launch kuma')")
        page.locator("text=kuma is live").or_(page.locator("button:has-text('Approve and continue')")).first.wait_for(timeout=300000)
        if page.locator("button:has-text('Approve and continue')").count():
            page.click("button:has-text('Approve and continue')")
            page.wait_for_selector("text=kuma is live", timeout=300000)
        shot(page, "28e-ready-made-live")
        check("a private launch goes live (the probe carries the pass)", page.locator(".okline").count() >= 1)
        req = urllib.request.Request(args.proxy + "/", headers={"Host": "kuma.poc.test"})
        try:
            code = urllib.request.urlopen(req, timeout=5).status
        except urllib.error.HTTPError as e:
            code = e.code
        check("without the pass the edge shows only the private page", code == 401, f"HTTP {code}")
        page.goto(f"{args.base}/#/apps/kuma/production")
        page.wait_for_selector("button:has-text('Open private app')", timeout=30000)
        check("the app page opens the private app", True)
    step(page, "launch a ready-made app", ready_made)
    check("the ready-made app is taken off again (room for the next launch)", *remove_launch("kuma"))

    def compose_import():
        # a Docker Compose file: read in the sandbox, every change shown, images copied here and pinned by digest,
        # the password sealed, a signed commit, deployed private
        fresh_launch()
        page.click("button.src:has-text('Docker Compose file')")
        page.wait_for_selector("#cx-text")
        page.fill("#cx-text", COMPOSE_E2E)
        page.fill("#cx-env", COMPOSE_ENV)
        page.fill("input[aria-label='App name']", "notes")
        shot(page, "28f-compose-file")
        page.click("button:has-text('Read the file')")
        page.wait_for_selector(".cx-svcs", timeout=60000)
        text = page.locator(".stage").inner_text()
        check("the import lists each service and what changes", "web" in text and "cache" in text and "What changes" in text,
              text[:160].replace("\n", " | "))
        check("the values of the .env file are filled in", "redis:no-such-tag" in text, text[:160].replace("\n", " | "))
        shot(page, "28g-compose-understand")
        axe(page, "launch-compose")
        page.click("button:has-text('Configure')")
        check("a token in the file becomes a secret", page.locator("input[aria-label='API_TOKEN is a secret']").is_checked())
        page.fill("input[aria-label='API_TOKEN']", TYPED)
        page.select_option("select[aria-label='Memory per service']", "128m")     # nginx and redis: 256 MB in all
        shot(page, "28h-compose-configure")
        page.click("button:has-text('Review')")
        page.wait_for_selector("text=Passes the platform policy", timeout=60000)
        files = page.locator(".stage").text_content()
        check("the reviewed files keep it private and the token out of Git", "private = true" in files and "secrets_env" in files
              and "API_TOKEN" in files and TYPED not in files, files[:160].replace("\n", " | "))
        shot(page, "28i-compose-review")
        if os.environ.get("CATALOG_OFFLINE"):
            check("Compose import journey (needs Docker Hub)", True, "skipped: CATALOG_OFFLINE")
            return
        def start():
            page.click("button:has-text('Continue')")
            page.wait_for_selector("text=Ready to import")
            page.click("button:has-text('Import notes')")
            page.wait_for_selector(".cx-imgs", timeout=30000)
        start()
        page.wait_for_selector("text=Importing notes failed", timeout=120000)
        said = page.locator(".igerr").inner_text()
        check("an import whose image does not exist commits nothing and says which", "Nothing was committed" in said and "no-such-tag" in said, said[:200].replace("\n", " | "))
        shot(page, "28i-compose-failed")
        page.click("button:has-text('Back to the review')")
        page.locator(".stage button", has_text="Back").first.click()
        page.wait_for_selector(".cx-vars")
        check("what was typed is still there after a failed import (R14-270)", page.input_value("input[aria-label='API_TOKEN']") == TYPED)
        page.fill("input[aria-label='REDIS_TAG']", "7.4-alpine")
        page.click("button:has-text('Review')")
        page.wait_for_selector("text=Passes the platform policy", timeout=60000)
        start()
        page.wait_for_timeout(3000)
        shot(page, "28j-compose-copying")
        page.locator("text=notes is live").or_(page.locator("button:has-text('Approve and continue')")).or_(
            page.locator("text=Importing notes failed")).first.wait_for(timeout=900000)
        if page.locator("text=Importing notes failed").count():
            check("the import copies, commits and deploys", False, page.locator(".stage").inner_text()[:300].replace("\n", " | "))
            return
        if page.locator("button:has-text('Approve and continue')").count():
            page.click("button:has-text('Approve and continue')")
            page.wait_for_selector("text=notes is live", timeout=300000)
        shot(page, "28k-compose-live")
        imgs = page.locator(".cx-imgs").inner_text()
        check("every image is pinned by digest and runs without root", imgs.count("pinned") == 2 and "runs as 0:" not in imgs,
              imgs[:200].replace("\n", " | "))
        check("the imported app goes live behind its pass", page.locator(".okline").count() >= 1)
        page.goto(f"{args.base}/#/apps/notes/production")
        page.wait_for_selector("button:has-text('Open private app')", timeout=30000)
        check("the imported app has its own page", True)
        stored = page.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])")
        check("the browser keeps nothing of the typed secret", TYPED not in stored)
    step(page, "import a Docker Compose file", compose_import)
    check("the imported app is taken off again (room for the release switch)", *remove_launch("notes"))
    ctx.close()

    # ---- journey 3: phone
    ctx = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True,
                              has_touch=True)
    page = wire(ctx)

    def phone():
        page.goto(f"{args.base}/#k={tok_r}")
        page.wait_for_selector(".strip")
        page.wait_for_timeout(300)
        shot(page, "16-mobile-overview")
        no_overflow(page, "overview mobile")
        page.goto(f"{args.base}/#/situation")
        page.wait_for_selector(".proofs .proof", timeout=30000)
        shot(page, "16b-mobile-situation")
        no_overflow(page, "situation mobile")
        page.goto(f"{args.base}/#/apps/hello/production")
        page.wait_for_selector(".live-card")
        page.wait_for_timeout(500)
        shot(page, "17-mobile-app")
        no_overflow(page, "app mobile")
        page.goto(f"{args.base}/#/integrations")
        page.wait_for_selector(".features .feature")
        page.wait_for_timeout(300)
        shot(page, "18-mobile-integrations")
        no_overflow(page, "integrations mobile")
        page.goto(f"{args.base}/#/launch")
        page.wait_for_selector(".rail-steps")
        shot(page, "19-mobile-launch")
        no_overflow(page, "launch mobile")
    step(page, "phone", phone)
    ctx.close()
    browser.close()

real = [e for e in errors if not any(s in e for s in ("ERR_FAILED", "Failed to fetch", "net::"))]
check("no JavaScript errors or CSP violations", not real, "; ".join(real[:3]))
fails = sum(1 for r in results if not r["ok"])
(OUT / "report.json").write_text(json.dumps({"results": results, "failed": fails}, indent=1))
print(f"=== {len(results) - fails}/{len(results)} UI checks passed ===")
sys.exit(1 if fails else 0)
