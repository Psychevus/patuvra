#!/usr/bin/env python3
"""Bridge asks the person again, in a real browser with a real passkey (Chromium's virtual authenticator).

    /opt/uitest/bin/python tests/browser/stepup_e2e.py [--axe FILE] [--chrome FILE] [--shots DIR]

Needs no installed server and no root: Bridge's own broker and the console's own files, on a state directory that is
thrown away. The browser believes that it is at https://panel.example.org (a passkey needs a secure page and a name);
Playwright hands what it asks for to this process. The rules themselves are tests/unit/test_stepup.py's: this is about
what a person sees and does. Prints one line per check; exit code 1 when one fails."""
import argparse
import json
import mimetypes
import os
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--axe", default="/opt/uitest/axe.min.js")
ap.add_argument("--chrome", help="another Chromium than Playwright's own")
ap.add_argument("--shots", help="a directory for pictures of the question")
args = ap.parse_args()
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
TMP = tempfile.TemporaryDirectory(prefix="stepup-")
CONF = Path(TMP.name) / "platform.toml"
CONF.write_text(f'[platform]\nstate_dir = "{TMP.name}/state"\nrun_dir = "{TMP.name}/run"\nmemory_budget = "1g"\ndomain = "poc.test"\n')
(Path(TMP.name) / "state").mkdir()
os.environ.update(PAAS_CONF=str(CONF), PAAS_DOCKER_DAEMON_JSON=f"{TMP.name}/none.json")

import console  # noqa: E402
import pctl  # noqa: E402
import users as us  # noqa: E402
import weblogin as wl  # noqa: E402

HOST = "panel.example.org"
us.STATE = Path(TMP.name) / "users" / "users.json"
STATE = {"host": HOST, "enabled": True, "role": "admin"}
BROKER = console.Broker(pctl, None, set(), wg_state=lambda: {}, web_state=lambda: STATE)
failed, asked = [], []


def check(name: str, ok, detail="") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f": {str(detail)[:300]}" if detail and not ok else ""), flush=True)
    if not ok:
        failed.append(name)


def serve(route) -> None:
    """What Bridge's front end does: /api to the broker, everything else from the console's directory."""
    u, r = urlsplit(route.request.url), route.request
    if u.path.startswith("/api/"):
        head = {k.title(): v for k, v in r.headers.items()} | {"Host": HOST, "Cf-Connecting-Ip": "198.51.100.7"}
        body = r.post_data or ""
        code, out = BROKER.handle({"method": r.method, "path": u.path, "query": dict(parse_qsl(u.query)), "headers": head,
                                   "body": body, "via": "tunnel"})
        if r.method == "POST":
            asked.append((u.path, json.loads(body or "{}"), code))
        return route.fulfill(status=code, content_type="application/json", body=out)
    f = ROOT / "console" / (u.path.lstrip("/") or "index.html")
    f = f if f.is_file() else ROOT / "console" / "index.html"
    route.fulfill(status=200, content_type=mimetypes.guess_type(f.name)[0] or "text/plain", body=f.read_bytes())


def invite(email: str, role: str) -> str:
    with us.edit() as db:
        return us.invite(db, email, role, "test")[0]


def invited() -> list:
    return sorted(i["email"] for i in us.load()["invites"].values())


def page_of(browser, key: bool, token: str | None = None):
    """A browser of its own, with or without an authenticator; `token`: a session somebody else signed in for."""
    ctx = browser.new_context(viewport={"width": 1280, "height": 900}, service_workers="block")
    ctx.route(f"https://{HOST}/**", serve)
    if token:
        ctx.add_init_script(f"sessionStorage.setItem('paas.token', {json.dumps(token)})")
    if Path(args.axe).is_file():
        ctx.add_init_script(path=args.axe)
    page = ctx.new_page()
    page.on("pageerror", lambda e: check(f"no script error ({e})", False))
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    if key:
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True, "automaticPresenceSimulation": True}})
    return page


def shot(page, name: str) -> None:
    if args.shots:
        Path(args.shots).mkdir(parents=True, exist_ok=True)
        page.wait_for_timeout(400)                              # it fades in
        page.screenshot(path=f"{args.shots}/{name}.png")


def ask_to_invite(page, email: str) -> None:
    page.goto(f"https://{HOST}/#/access")
    page.get_by_role("button", name="Invite someone").click()
    page.get_by_label("Email address").fill(email)
    page.get_by_role("button", name="Create link").click()
    page.get_by_role("dialog", name="Confirm that it is you").wait_for()


def journey(browser) -> None:
    # an admin who joined with a passkey
    page = page_of(browser, key=True)
    page.goto(f"https://{HOST}/#/invite/{invite('ada@example.com', 'admin')}")
    page.get_by_role("button", name="Create a passkey").click()
    page.wait_for_function("() => sessionStorage.getItem('paas.token')")
    token = page.evaluate("() => sessionStorage.getItem('paas.token')")
    ask_to_invite(page, "lee@example.com")
    box = page.get_by_role("dialog", name="Confirm that it is you")
    check("the question says what it is about", "inviting someone" in box.inner_text(), box.inner_text())
    check("nothing is done before the answer", invited() == [], invited())
    check("the passkey is one Enter away", page.evaluate("() => document.activeElement?.textContent") == "Use my passkey")
    shot(page, "passkey")
    if Path(args.axe).is_file():
        # a question that is still fading in has no colour of its own yet: on a busy machine axe read one half way
        page.evaluate("() => Promise.all(document.getAnimations().filter((a) => a.effect.getTiming().iterations !== Infinity).map((a) => a.finished))")
        bad = page.evaluate("async () => (await axe.run({ include: ['.modal'] })).violations.map((v) => v.id + ' ' + v.nodes.map((n) => n.target).join(','))")
        check("axe finds nothing in it, nor in the form under it", not bad, bad)
    else:
        check("axe is there", False, args.axe)
    page.get_by_role("button", name="Not now").click()
    page.get_by_text("it was not confirmed").first.wait_for()
    check("not now changes nothing and says so", invited() == [], invited())
    check("what was typed is still there", page.get_by_label("Email address").input_value() == "lee@example.com")
    page.get_by_role("button", name="Create link").click()
    page.get_by_role("dialog", name="Confirm that it is you").wait_for()
    page.keyboard.press("Enter")
    page.get_by_text("/#/invite/").first.wait_for()
    check("with the passkey the link is made", invited() == ["lee@example.com"], invited())
    sent = [b for p, b, c in asked if p == "/api/people/invite" and c == 200]
    check("the answer went with the same request", len(sent) == 1 and sent[0]["email"] == "lee@example.com" and
          set(sent[0]["again"]) == {"id", "credential"}, sent)

    # asked from a page that has not loaded the question's file yet
    page.goto("about:blank")
    page.goto(f"https://{HOST}/#/")
    page.get_by_role("heading", name="Overview").first.wait_for()
    page.wait_for_function("() => typeof api === 'function' && S.web")
    check("the overview does not carry the question", page.evaluate("() => typeof askAgain") == "undefined")
    page.evaluate("() => { api('/api/integrations/disconnect', { method: 'POST', body: JSON.stringify({ provider: 'r2', confirm: 'r2' }) }).catch(() => {}); }")
    page.get_by_role("dialog", name="Confirm that it is you").get_by_text("disconnecting a service").wait_for()
    page.get_by_role("button", name="Use my passkey").click()
    page.wait_for_timeout(1500)
    last = [b for p, b, c in asked if p == "/api/integrations/disconnect"]
    check("it is asked and answered there too", len(last) == 2 and "again" in last[1] and
          page.get_by_role("dialog", name="Confirm that it is you").count() == 0, last)

    # the same session in a browser that does not have the passkey
    thief = page_of(browser, key=False, token=token)
    ask_to_invite(thief, "eve@attacker.example")
    thief.get_by_role("button", name="Use my passkey").click(timeout=5000)
    thief.wait_for_timeout(1500)
    check("a stolen session gets no further", "eve@attacker.example" not in invited(), invited())
    shot(thief, "without")

    # an admin with a password and an authenticator app
    link = invite("max@example.com", "admin")
    with us.edit() as db:
        secret = us.enrol_totp(db, link)
        us.accept_password(db, link, "Max", "a long enough phrase", wl.code_at(secret, int(time.time() // 30)))
        uid = us.find(db, "max@example.com")["id"]
    page = page_of(browser, key=False, token=console.mint_token(BROKER.run_dir, "admin", 600, web=True, user=uid))
    ask_to_invite(page, "kai@example.com")
    code = page.get_by_label("next code of your authenticator app")
    check("the code's field is ready to type in", page.evaluate("() => document.activeElement?.autocomplete") == "one-time-code")
    code.fill("000000")
    page.keyboard.press("Enter")
    page.get_by_text("that code is not right").wait_for()
    check("a wrong code asks again and says why", "kai@example.com" not in invited(), invited())
    shot(page, "code")
    right = wl.code_at(secret, int(time.time() // 30) + 1)
    page.get_by_label("next code of your authenticator app").fill(f"{right[:3]} {right[3:]}")
    page.get_by_role("button", name="Confirm").click()
    page.get_by_text("/#/invite/").first.wait_for()
    check("the right one does it, as the app shows it", "kai@example.com" in invited(), invited())


with sync_playwright() as p:
    b = p.chromium.launch(args=["--host-resolver-rules=MAP * ~NOTFOUND", "--no-proxy-server"],      # nothing leaves this computer
                          **({"executable_path": args.chrome} if args.chrome else {}))
    try:
        journey(b)
    except Exception as e:  # noqa: BLE001 - said as a failed check: the gate reads the lines
        check("the journey reaches its end", False, f"{type(e).__name__}: {e}")
    b.close()
TMP.cleanup()
print(f"step-up checks: {len(failed)} failed" if failed else "step-up checks passed")
sys.exit(1 if failed else 0)
