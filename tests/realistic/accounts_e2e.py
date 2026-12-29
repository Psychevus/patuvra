#!/usr/bin/env python3
"""People on an installed server: the first admin invited over SSH, everybody after that in Bridge (R14-91, R14-92).

    sudo python3 tests/realistic/accounts_e2e.py [--host NAME]

What is real: Bridge as it is installed (its front, and its broker as its own user with its unit's restrictions), the
account file that root's commands and the broker both write, scrypt, one-time codes and a passkey's signatures. What
stands in for the browser is this program: requests on loopback with the web sign-in address as their Host, and the
software authenticator of the unit tests.

  invited         `pctl users invite` as the first thing anybody does with accounts: the link opens in Bridge
  joined          a password and a code make the account and a session
  again           signed out, and in again with the app's next code
  not_the_session the session alone invites nobody: Bridge asks the admin again, and a wrong code is no answer
  second_person   with the app's next code that admin invites somebody, who joins with a passkey
  passkey         and signs in with it
  lowered         root lowers a role: the open session has it with its next request
  both_write      Bridge changes the same account after root did, and root after Bridge
  disabled        root turns the account off: its session is over and it cannot sign in
  ai_client       an AI client registers, the admin lets it in on Bridge, and it asks a question over MCP (OAuth, PKCE)
  sent_away       root revokes it: its token is nothing any more
  reach           Bridge's own user reaches every file it is given (`pctl broker-access check`)

Web sign-in, the accounts and remote MCP (off, as it has to be before) are put back as they were. One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(ROOT / "tests" / "unit")]
import weblogin as wl  # noqa: E402
from test_team import Authenticator  # noqa: E402

BRIDGE = "http://127.0.0.1:7070"
KEYS = Path("/etc/paas/keys")
PHRASE = "a long enough phrase"
RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **({} if ok else detail)})
    print(json.dumps(RESULTS[-1]), flush=True)


def pctl(*args: str) -> str:
    r = subprocess.run(["pctl", *args], capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise RuntimeError(f"pctl {' '.join(args)}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout


class Stay(urllib.request.HTTPRedirectHandler):
    """Where a redirect leads is looked at, not followed."""

    def redirect_request(self, *a):
        return None


class Browser:
    """One person's: it sends what the page would, with the session it has. An AI client is none: no Origin."""

    def __init__(self, host: str, page: bool = True):
        self.host, self.origin, self.token = host, f"https://{host}" if page else None, None
        self.secret, self.used = "", 0                 # the authenticator app, and the last step whose code was typed

    def req(self, path: str, body: dict | None = None, form: bool = False) -> tuple[int, dict]:
        data = None if body is None else (urlencode(body) if form else json.dumps(body)).encode()
        r = urllib.request.Request(BRIDGE + path, data=data, headers={
            "Host": self.host, **({"Origin": self.origin} if self.origin else {}), "Accept": "application/json, text/event-stream",
            "Content-Type": "application/x-www-form-urlencoded" if form else "application/json",
            **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        try:
            with urllib.request.build_opener(Stay).open(r, timeout=60) as a:
                status, raw = a.status, a.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
            if e.headers.get("Location"):
                return status, {"location": e.headers["Location"]}
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, {"error": raw[:200].decode(errors="replace")}

    def next_code(self) -> str:
        """The first code of the app that was not used, as soon as the server takes it."""
        self.used = max(self.used + 1, int(time.time() // wl.PERIOD))
        time.sleep(max(0.0, (self.used - wl.SKEW) * wl.PERIOD - time.time() + 0.2))
        return wl.code_at(self.secret, self.used)

    def sure(self, path: str, body: dict) -> tuple[int, dict]:
        """A request that Bridge asks about, answered as the page and its person do."""
        got = self.req(path, body)
        return self.req(path, {**body, "again": {"code": self.next_code()}}) if (got[1].get("again") or {}).get("code") else got

    def signed_in(self, answer: tuple[int, dict]) -> bool:
        self.token = answer[1].get("token")
        return answer[0] == 200 and bool(self.token)

    def role(self) -> str | None:
        return self.req("/api/session")[1].get("role")


def ai_client(host: str, admin: Browser) -> None:
    """What Claude, Cursor and the others do, and what the person at the browser does for them."""
    name = "mcp." + host.split(".", 1)[1]
    if json.loads(pctl("--json", "mcp", "remote", "status"))["enabled"]:
        raise RuntimeError("remote MCP is on: this test turns it on for a name of its own")
    pctl("mcp", "remote", "on", "--host", name, "--bridge", f"https://{host}", "--no-route")
    c, back = Browser(name, page=False), "http://127.0.0.1:33418/callback"
    path = {k: urlsplit(str(v)).path for k, v in c.req("/.well-known/oauth-authorization-server")[1].items() if k.endswith("_endpoint")}
    st, me = c.req(path["registration_endpoint"], {"client_name": "Probe", "redirect_uris": [back], "response_types": ["code"],
                                                   "grant_types": ["authorization_code", "refresh_token"], "token_endpoint_auth_method": "none"})
    word = secrets.token_urlsafe(48)
    ask = {"response_type": "code", "client_id": me["client_id"], "redirect_uri": back, "code_challenge_method": "S256", "state": "s1",
           "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(word.encode()).digest()).rstrip(b"=").decode(),
           "scope": "read", "resource": f"https://{name}/mcp"}
    st, to = c.req(path["authorization_endpoint"] + "?" + urlencode(ask))
    waits = str(to.get("location", "")).rsplit("/", 1)[-1]
    st, yes = admin.sure("/api/mcp/decide", {"id": waits, "allow": True, "role": "read"})
    code_ = parse_qs(urlsplit(str(yes.get("redirect", ""))).query).get("code", [""])[0]
    st, got = c.req(path["token_endpoint"], {"grant_type": "authorization_code", "code": code_, "redirect_uri": back, "client_id": me["client_id"],
                                             "code_verifier": word, "resource": ask["resource"]}, form=True)
    c.token = got.get("access_token")
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "platform_status", "arguments": {}}}
    st, said = c.req("/mcp", call)
    check("ai_client", st == 200 and "proxy" in json.dumps(said.get("result", {})), sent_to=to, decided=yes, token=st, answer=said)
    pctl("mcp", "revoke", "all")
    st, said = c.req("/mcp", call)
    check("sent_away", st == 401, status=st, answer=said)


def people(host: str) -> None:
    ada, kim = Browser(host), Browser(host)
    link = re.search(r"#/invite/([\w-]+)", pctl("users", "invite", "ada@example.com", "--role", "admin")).group(1)
    st, inv = ada.req("/api/session/invite", {"token": link})
    check("invited", st == 200 and inv.get("email") == "ada@example.com", status=st, answer=inv)
    ada.secret = (inv.get("totp") or {}).get("secret") or wl.new_secret()
    got = ada.req("/api/session/invite/accept", {"token": link, "method": "password", "name": "Ada", "password": PHRASE, "code": ada.next_code()})
    check("joined", ada.signed_in(got) and ada.role() == "admin", answer=got)
    ada.req("/api/session/logout", {})
    # the app shows the code that joined until its half minute is over; then this one
    got = ada.req("/api/session/login", {"email": "ada@example.com", "password": PHRASE, "code": ada.next_code()})
    check("again", ada.signed_in(got), answer=got)

    kims = {"email": "kim@example.com", "role": "deploy"}
    alone, wrong = ada.req("/api/people/invite", kims), ada.req("/api/people/invite", {**kims, "again": {"code": "000000"}})
    check("not_the_session", all(st == 400 and out.get("again") for st, out in (alone, wrong)), alone=alone, wrong=wrong)
    st, out = ada.sure("/api/people/invite", kims)
    link = str(out.get("link", "")).rsplit("/", 1)[-1]
    st, inv = kim.req("/api/session/invite", {"token": link})
    key = Authenticator(host)
    ask = inv.get("passkey") or {}
    got = kim.req("/api/session/invite/accept", {
        "token": link, "method": "passkey", "name": "Kim", "id": ask.get("id", ""),
        "credential": key.create(ask["options"], origin=kim.origin) if ask else {}})
    check("second_person", kim.signed_in(got) and kim.role() == "deploy", invited=out, answer=got)

    def with_passkey() -> tuple[int, dict]:
        q = kim.req("/api/session/passkey/begin", {})[1]
        return kim.req("/api/session/passkey/finish", {"id": q.get("id", ""), "credential": key.get(q["options"], origin=kim.origin)
                                                       if "options" in q else {}})
    got = with_passkey()
    check("passkey", kim.signed_in(got) and kim.role() == "deploy", answer=got)

    pctl("users", "role", "kim@example.com", "read")
    check("lowered", kim.role() == "read", role=kim.role())
    uid = next((u["id"] for u in ada.req("/api/people")[1].get("users", []) if u.get("email") == "kim@example.com"), "")
    st, out = ada.req("/api/people/update", {"id": uid, "apps": {"nothing-of-theirs": "read"}})
    pctl("users", "apps", "kim@example.com")
    listed = pctl("users", "list")
    check("both_write", st == 200 and "kim@example.com" in listed and "nothing-of-theirs" not in listed, status=st, answer=out)
    back_in = kim.signed_in(with_passkey())                         # the change of its limits ended its sessions
    pctl("users", "disable", "kim@example.com")
    was, got = kim.req("/api/session"), with_passkey()
    check("disabled", back_in and was[0] == 401 and not kim.signed_in(got) and got[0] == 401, back_in=back_in, session=was, answer=got)
    ai_client(host, ada)
    r = subprocess.run(["pctl", "broker-access", "check"], capture_output=True, text=True, timeout=120)
    check("reach", r.returncode == 0 and "needs" not in r.stdout, said=(r.stdout + r.stderr)[-600:])


def with_accounts_of_its_own(host: str, fn) -> None:
    """fn(host) on a server where nobody has an account yet, with this name as its web sign-in address; all put back after."""
    users, web = KEYS / "users", KEYS / "weblogin.json"
    was = tempfile.mkdtemp(prefix="accounts-", dir="/root")
    shutil.copytree(users, f"{was}/users")
    if web.exists():
        shutil.copy2(web, f"{was}/weblogin.json")
    try:
        for f in users.iterdir():                          # as the installer leaves it: nobody has an account yet
            f.unlink()
        pctl("access", "web", "host", "--host", host)
        pctl("access", "web", "unlock")                    # failures of an earlier run count for an hour
        fn(host)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1200:])
    finally:
        for f in users.iterdir():
            f.unlink()
        for f in Path(was, "users").iterdir():
            shutil.copy(f, users / f.name)
        if Path(was, "weblogin.json").exists():
            shutil.copy(f"{was}/weblogin.json", web)
        else:
            web.unlink(missing_ok=True)
        subprocess.run(["pctl", "broker-access", "apply"], capture_output=True, timeout=120)
        subprocess.run(["pctl", "access", "web", "unlock"], capture_output=True, timeout=120)      # and this one's end with it
        shutil.rmtree(was)


def verdict(what: str, checks: int) -> int:
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(f"{what}: {len(RESULTS) - len(failed)} of {len(RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(RESULTS) < checks else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="bridge.accounts.test", help="the web sign-in address for the time of the test")
    args = ap.parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    try:
        with_accounts_of_its_own(args.host, people)
    finally:
        subprocess.run(["pctl", "mcp", "remote", "off", "--no-route"], capture_output=True, timeout=120)
    return verdict("accounts on an installed server", 12)


if __name__ == "__main__":
    sys.exit(main())
