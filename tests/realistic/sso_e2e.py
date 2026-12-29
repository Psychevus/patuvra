#!/usr/bin/env python3
"""Single sign-on on an installed server, with a provider played by this program (docs/team.md, R14-111).

    sudo python3 tests/realistic/sso_e2e.py [--host NAME]

What is real: `pctl users sso set`, Bridge as it is installed (its front, and its broker as its own user with its unit's
restrictions, which has to reach the provider itself), TLS against this server's own list of trusted authorities, the
code exchange with PKCE, and the ID token's checks with OpenSSL's RSA signatures. The provider is an HTTPS server on
loopback whose certificate is trusted for the time of the test.

  configured    the command reads the provider's discovery document; nothing it prints holds the client secret
  joined        a verified address at the organisation's own domain makes an account with the role chosen for that
  known         the same person with another address is the same account
  used_once     the answer's address opened again signs nobody in
  refused       another sign-in's nonce, another application, another issuer, an expired token, "none", another key
  not_invited   an address of another domain has no account here
  unverified    an address the provider does not vouch for opens nothing, also not the admin's account
  invited       an invitation is accepted with single sign-on, and only by the address it was sent to
  linked        the admin, who has a password, signs in with the organisation's provider too: the same account
  once_more     an account that has only this way in may invite right after signing in (it has no other proof to give)
  new_key       the provider changes its key: the next sign-in works
  hangs         the provider takes the question and says nothing: the admin's password still works meanwhile, and the
                person at the sign-in page is told in time
  gone          it is not there at all: told at once; neither is counted as somebody's failed sign-in
  disabled      root turned the account off: the provider's word opens nothing
  off           single sign-on is off: no button, no sign-in
  reach         Bridge's own user reaches every file it is given (`pctl broker-access check`)

The accounts, web sign-in and this server's trusted authorities are put back as they were. One line of JSON per check; exit
1 on any failure."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import accounts_e2e as acc  # noqa: E402

CLIENT, SECRET = "bridge-e2e", secrets.token_urlsafe(24)
TRUST = Path("/usr/local/share/ca-certificates/bridge-sso-e2e.crt")
CHECKS = 16
check, pctl, Browser = acc.check, acc.pctl, acc.Browser


def sh(*args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(args, input=data, capture_output=True, check=True, timeout=120).stdout


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Provider:
    """Discovery, keys and a token endpoint. What its token says is set per code; `mode` is how it behaves."""

    def __init__(self, d: Path):
        self.d, self.codes, self.mode, self.asked = d, {}, "well", []
        self.free = threading.Event()
        self.new_key("k1")
        cert, key = d / "cert.pem", d / "key.pem"
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext",
           "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(cert))
        self.cert = cert
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        me = self

        class H(BaseHTTPRequestHandler):
            timeout = 60

            def log_message(self, *a):
                pass

            def say(self, status: int, doc: dict) -> None:
                raw = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self.say(*me.get(self.path))

            def do_POST(self):
                form = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                me.asked.append(self.path)
                if me.mode == "hangs":
                    me.free.wait(60)
                    return
                self.say(*me.token(parse_qs(form), self.headers.get("Authorization", "")))
        self.tls, self.handler, self.port = tls, H, 0
        self.come()
        self.url = f"https://localhost:{self.port}"

    def come(self) -> None:
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), self.handler)
        self.srv.daemon_threads, self.port = True, self.srv.server_address[1]
        self.srv.socket = self.tls.wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def go(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def new_key(self, kid: str) -> None:
        self.kid, self.key = kid, self.d / f"{kid}.pem"
        sh("openssl", "genrsa", "-out", str(self.key), "2048")

    def get(self, path: str) -> tuple[int, dict]:
        if path == "/.well-known/openid-configuration":
            return 200, {"issuer": self.url, "authorization_endpoint": self.url + "/authorize", "token_endpoint": self.url + "/token",
                         "jwks_uri": self.url + "/keys", "response_types_supported": ["code"],
                         "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"],
                         "token_endpoint_auth_methods_supported": ["client_secret_basic"]}
        if path == "/keys":
            n = bytes.fromhex(sh("openssl", "rsa", "-in", str(self.key), "-noout", "-modulus").decode().strip().split("=")[1])
            return 200, {"keys": [{"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256", "e": "AQAB", "n": b64(n)}]}
        return 404, {"error": "not_found"}

    def token(self, form: dict, auth: str) -> tuple[int, dict]:
        name, _, word = base64.b64decode(auth.partition(" ")[2] or b"").decode().partition(":")
        if (unquote(name), unquote(word)) != (CLIENT, SECRET):
            return 401, {"error": "invalid_client"}
        rec = self.codes.pop((form.get("code") or [""])[0], None)
        verifier = (form.get("code_verifier") or [""])[0]
        if not rec or b64(hashlib.sha256(verifier.encode()).digest()) != rec["challenge"] or form.get("redirect_uri") != [rec["back"]]:
            return 400, {"error": "invalid_grant", "error_description": "that code is not good for this"}
        return 200, {"token_type": "Bearer", "access_token": "x", "id_token": self.signed(rec["claims"], **rec["how"])}

    def signed(self, claims: dict, alg: str = "RS256", key: Path | None = None) -> str:
        head = b64(json.dumps({"alg": alg, "kid": self.kid}).encode()) + "." + b64(json.dumps(claims).encode())
        sig = b"" if alg == "none" else sh("openssl", "dgst", "-sha256", "-sign", str(key or self.key), data=head.encode())
        return f"{head}.{b64(sig)}"


class Person(Browser):
    """The page, and what the person does at the provider's own page: it sends them back with a code."""

    def __init__(self, host: str, prov: Provider, sub: str, email: str):
        super().__init__(host)
        self.prov, self.sub, self.email = prov, sub, email

    def begin(self, invite: str | None = None, how: dict | None = None, **claims) -> dict:
        st, out = self.req("/api/session/sso/begin", {"invite": invite} if invite else {})
        if st != 200:
            return {"refused": (st, out)}
        q = {k: v[0] for k, v in parse_qs(urlsplit(out["url"]).query).items()}
        now, code = int(time.time()), secrets.token_urlsafe(16)
        self.prov.codes[code] = {"challenge": q["code_challenge"], "back": q["redirect_uri"], "how": how or {}, "claims": {
            "iss": self.prov.url, "aud": CLIENT, "sub": self.sub, "email": self.email, "email_verified": True, "name": self.sub.title(),
            "nonce": q["nonce"], "iat": now, "exp": now + 300, **claims}}
        return {"code": code, "state": q["state"]}

    def sso(self, invite: str | None = None, how: dict | None = None, **claims) -> tuple[int, dict]:
        back = self.begin(invite, how, **claims)
        return back.get("refused") or self.req("/api/session/sso/finish", back)


def account(email: str) -> dict:
    return next((u for u in json.loads(pctl("--json", "users", "list"))["users"] if u.get("email") == email), {})


def failures() -> int:
    return json.loads(pctl("--json", "access", "web", "status"))["limits"]["failures_last_hour"]


def first_admin(host: str) -> Browser:
    ada = Browser(host)
    link = re.search(r"#/invite/([\w-]+)", pctl("users", "invite", "ada@example.com", "--role", "admin")).group(1)
    inv = ada.req("/api/session/invite", {"token": link})[1]
    ada.secret = inv["totp"]["secret"]
    got = ada.req("/api/session/invite/accept", {"token": link, "method": "password", "name": "Ada", "password": acc.PHRASE, "code": ada.next_code()})
    if not ada.signed_in(got):
        raise RuntimeError(f"the first admin could not join: {got}")
    return ada


def wrong_answers(kim: Person, d: Path) -> None:
    sh("openssl", "genrsa", "-out", str(d / "other.pem"), "2048")
    let_in = {}
    for name, how, claims in (("nonce", {}, {"nonce": "another"}), ("audience", {}, {"aud": "someone-else"}), ("issuer", {}, {"iss": "https://sso.example.net"}),
                              ("expired", {}, {"exp": int(time.time()) - 120}), ("none", {"alg": "none"}, {}), ("key", {"key": d / "other.pem"}, {})):
        pctl("access", "web", "unlock")                                    # five wrong answers close an address
        got = kim.sso(how=how, **claims)
        if got[0] != 401 or got[1].get("token"):
            let_in[name] = got
    check("refused", not let_in, let_in=let_in)
    pctl("access", "web", "unlock")


def people(host: str, prov: Provider, d: Path) -> None:
    ada = first_admin(host)
    word = d / "client-secret"
    word.write_text(SECRET + "\n")
    said = pctl("users", "sso", "set", "--issuer", prov.url, "--client-id", CLIENT, "--secret-file", str(word), "--domain", "example.com",
                "--join-role", "read", "--label", "Example") + pctl("users", "sso") + pctl("--json", "users", "sso")
    check("configured", "Example is on" in said and "example.com join as read" in said and SECRET not in said, said=said)

    kim = Person(host, prov, "kim", "kim@example.com")
    back = kim.begin()
    got = kim.req("/api/session/sso/finish", back)
    check("joined", kim.signed_in(got) and kim.role() == "read" and account("kim@example.com").get("ways") == ["sso"], answer=got)
    uid, everybody = account("kim@example.com").get("id"), lambda: [u["id"] for u in json.loads(pctl("--json", "users", "list"))["users"]]
    were = everybody()                                                     # the first admin and Kim; "owner" too where web sign-in was on before
    again = kim.req("/api/session/sso/finish", back)
    check("used_once", again[0] == 401 and "used before" in str(again[1].get("error")), answer=again)
    got = kim.sso(email="kim.new@example.com")
    check("known", kim.signed_in(got) and uid in were and everybody() == were, answer=got, before=were, accounts=everybody())
    wrong_answers(kim, d)

    out = Person(host, prov, "eve", "eve@elsewhere.example").sso()
    check("not_invited", out[0] == 401 and "ask an admin for an invitation" in str(out[1].get("error")), answer=out)
    out = Person(host, prov, "eve", "ada@example.com").sso(email_verified=False)
    check("unverified", out[0] == 401 and account("ada@example.com").get("ways") == ["password"], answer=out)

    link = str(ada.sure("/api/people/invite", {"email": "sam@partner.example", "role": "deploy"})[1].get("link", "")).rsplit("/", 1)[-1]
    sam = Person(host, prov, "sam", "sam@partner.example")
    other = Person(host, prov, "eve", "eve@elsewhere.example").sso(invite=link)
    got = sam.sso(invite=link)
    check("invited", other[0] == 401 and sam.signed_in(got) and sam.role() == "deploy", other=other, answer=got)

    ada2 = Person(host, prov, "ada", "ada@example.com")
    got = ada2.sso()
    check("linked", ada2.signed_in(got) and ada2.role() == "admin" and account("ada@example.com").get("ways") == ["password", "sso"], answer=got)

    pctl("users", "role", "kim@example.com", "admin")
    signed = kim.signed_in(kim.sso())
    got = kim.req("/api/people/invite", {"email": "lee@example.com", "role": "read"})
    check("once_more", signed and got[0] == 200 and "/#/invite/" in str(got[1].get("link")), answer=got)
    pctl("access", "web", "unlock")

    prov.new_key("k2")
    time.sleep(61)                                                       # the keys are asked for again at most once a minute
    got = kim.sso()
    check("new_key", kim.signed_in(got), answer=got)
    away(ada, kim, prov)

    pctl("users", "disable", "kim@example.com")
    got = kim.sso()
    check("disabled", got[0] == 401 and "disabled" in str(got[1].get("error")), answer=got)
    pctl("users", "sso", "off")
    got, page = sam.sso(), Browser(host).req("/api/session")
    check("off", got[0] == 404 and "Example" not in json.dumps(page), answer=got, page=page)


def away(ada: Browser, kim: Person, prov: Provider) -> None:
    counted = failures()
    back, late, asked = kim.begin(), {}, len(prov.asked)
    prov.mode = "hangs"

    def wait() -> None:
        begun = time.monotonic()
        late.update(got=kim.req("/api/session/sso/finish", back), took=round(time.monotonic() - begun, 1))
    t = threading.Thread(target=wait)
    t.start()
    while len(prov.asked) == asked and t.is_alive():
        time.sleep(0.05)
    code, begun = ada.next_code(), time.monotonic()
    ada.req("/api/session/logout", {})
    got = ada.req("/api/session/login", {"email": "ada@example.com", "password": acc.PHRASE, "code": code})
    took, still = round(time.monotonic() - begun, 1), t.is_alive()
    t.join(90)
    prov.free.set()
    check("hangs", ada.signed_in(got) and took < 5 and still and late["got"][0] == 503 and late["took"] < 20
          and "sign in with a passkey or a password" in str(late["got"][1].get("error")), answer=got, took=took, hung_meanwhile=still, late=late)
    back = kim.begin()
    prov.go()
    begun = time.monotonic()
    got = kim.req("/api/session/sso/finish", back)
    took = round(time.monotonic() - begun, 1)
    check("gone", got[0] == 503 and took < 5 and failures() == counted, answer=got, took=took, counted=(counted, failures()))
    prov.mode = "well"
    prov.come()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="bridge.sso.test", help="the web sign-in address for the time of the test")
    args = ap.parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    d = Path(tempfile.mkdtemp(prefix="sso-", dir="/root"))
    prov = Provider(d)

    def told(host: str) -> None:
        shutil.copy(prov.cert, TRUST)
        TRUST.chmod(0o644)
        sh("update-ca-certificates")
        # a program reads that list when it first asks somebody
        sh("systemctl", "try-restart", "paas-console-broker.service")
        people(host, prov, d)
        r = subprocess.run(["pctl", "broker-access", "check"], capture_output=True, text=True, timeout=120)
        check("reach", r.returncode == 0 and "needs" not in r.stdout, said=(r.stdout + r.stderr)[-600:])
    try:
        acc.with_accounts_of_its_own(args.host, told)
    finally:
        TRUST.unlink(missing_ok=True)
        subprocess.run(["update-ca-certificates", "--fresh"], capture_output=True, timeout=120)
        subprocess.run(["systemctl", "try-restart", "paas-console-broker.service"], capture_output=True, timeout=120)
        shutil.rmtree(d)
    return acc.verdict("single sign-on on an installed server", CHECKS)


if __name__ == "__main__":
    sys.exit(main())
