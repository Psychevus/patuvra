"""The person again, before what outlives their session (docs/team.md, "It is you, once more").

A web session is a bearer token: whoever holds it is that person for as long as it lasts, an hour for an admin. What makes
a way in that lasts longer (a passkey, an invitation, more access, single sign-on, an MCP key), or changes what this
server is connected to, asks the person once more: a passkey of the account signs this very request, or the authenticator
app gives its next code. A session stolen a minute after the sign-in cannot do that; up to 0.26 it could, for ten minutes.

An account with neither (it signs in with single sign-on alone) needs a sign-in less than ten minutes old. A session bound
to a WireGuard device or a Cloudflare Access identity proves that with every request, and one on loopback is SSH's: they
are not asked."""
from __future__ import annotations

import hashlib
import json
import time

import users as us
import webauthn as wa
import weblogin as wl

RECENT_SIGN_IN = 600
RANK = {"read": 1, "deploy": 2, "admin": 3}
PURPOSE = "again"                              # webauthn.new_challenge: good for this and nothing else
# Bridge's requests that ask, and what each does in the words of the question
WAYS_IN = {"/api/account/passkey/begin": "adding a passkey", "/api/people/invite": "inviting someone",
           "/api/people/reset": "resetting someone's sign-in", "/api/people/update": "giving an account more access",
           "/api/org/invite": "inviting someone", "/api/org/person": "giving an account more access", "/api/org/change": "giving an organization more apps",
           "/api/people/sso": "setting up single sign-on", "/api/mcp/key": "making an MCP key",
           "/api/mcp/decide": "letting an MCP client in", "/api/laptop/decide": "letting a laptop in"}
SERVER = {"/api/integrations/connect": "connecting a service", "/api/integrations/disconnect": "disconnecting a service",
          "/api/platform/settings/apply": "changing the platform's settings"}
PATHS = {**WAYS_IN, **SERVER}


class Again(us.UserError):
    """Not refused: the browser asks the person, and sends the same request again with the answer (`again`)."""

    def __init__(self, what: str, ask: dict, said: str | None = None):
        super().__init__(said or f"{what} needs you once more: confirm with your passkey or your authenticator app's next code")
        self.answer = {"again": {"what": what, **ask, "said": said}}


class NotRecent(us.UserError):
    """Bridge offers to sign in again."""
    answer = {"sign_in_again": True}


def widens(u: dict, body: dict) -> bool:
    """Whether a change to an account gives it more than it has: a higher role, turning it on, more apps."""
    if body.get("role") and RANK.get(str(body["role"]), 0) > RANK.get(u.get("role"), 0):
        return True
    if body.get("active") is True and u.get("status", "active") != "active":
        return True
    if "apps" in body:
        old, new = dict(u.get("apps") or {}), dict(body.get("apps") or {})
        if not new:                                   # {} = every app
            return bool(old)
        if old and any(k not in old or RANK.get(str(v), 0) > RANK.get(str(old[k]), 0) for k, v in new.items()):
            return True
    return False


def asks(db: dict, path: str, body: dict) -> bool:
    """Lowering, turning off and declining never wait."""
    if path == "/api/people/update":
        return widens(db["users"].get(str(body.get("id") or "")) or {}, body)
    if path.startswith("/api/org/"):
        import orgapi
        return path in PATHS and orgapi.widens(db, path, body)
    if path in ("/api/mcp/decide", "/api/laptop/decide"):
        return bool(body.get("allow"))
    return path in PATHS


def _this(path: str, body: dict) -> str:
    return hashlib.sha256(json.dumps([path, body], sort_keys=True).encode()).hexdigest()


class _Question:
    """One request of one account: what it is asked, and whether an answer is this account's to this request."""

    def __init__(self, team, uid: str, u: dict, path: str, body: dict, host: str):
        self.team, self.uid, self.what, self.host = team, uid, PATHS[path], host
        self.keys = [k["id"] for k in u.get("passkeys") or []]
        self.secret = (u.get("totp") or {}).get("secret")
        self.bound = {"user": uid, "for": _this(path, body)}

    def ask(self, said: str | None = None) -> Again:
        key = None
        if self.keys:
            cid, ch = wa.new_challenge(self.team.b.run_dir, PURPOSE, self.bound)
            key = {"id": cid, "options": wa.request_options(self.host, ch, self.keys)}
        return Again(self.what, {"code": bool(self.secret), "key": key}, said)

    def by_key(self, given: dict) -> dict:
        cred = given["credential"]
        try:
            rec = wa.take_challenge(self.team.b.run_dir, str(given.get("id") or ""), PURPOSE)
            if rec.get("bound") != self.bound:
                return {"ok": False, "error": "this confirmation was given for something else"}
            with self.team._edit() as db:
                who, key = us.passkey_of(db, str(cred.get("id") or ""))
                if not who or who["id"] != self.uid:
                    return {"ok": False, "error": "this passkey is not one of your account's"}
                out = wa.verify_assertion(cred, key, rp_id=self.host, origin=self.team._origin(self.host), challenge=rec["challenge"])
                key.update(sign_count=out["sign_count"], backed_up=out["backed_up"], last_used=int(time.time()))
            return {"ok": True, "how": "passkey"}
        except wa.WebAuthnError as e:
            return {"ok": False, "error": str(e)}

    def by_code(self, given: dict, steps: dict) -> dict:
        step = wl.match_step(self.secret, str(given.get("code") or ""), time.time(), int(steps.get(self.uid, 0))) if self.secret else None
        if step is None:
            return {"ok": False, "error": "that code is not right, or it was used already: take the app's next one"}
        steps[self.uid] = step
        return {"ok": True, "how": "code"}

    def judge(self, given: dict, client: str) -> str:
        """Under the failure limits of the sign-in: a stolen session is no place to guess codes from."""
        key = isinstance(given.get("credential"), dict)
        res = wl.guarded(self.team.b.run_dir, client, lambda rt: self.by_key(given) if key else self.by_code(given, rt["steps"]),
                         guess=not key)
        if not res["ok"]:
            self.team.closed(res)
            self.team._event("console.confirm_failed", user=self.uid, what=self.what, reason=str(res.get("error", ""))[:80])
            raise us.UserError(res["error"]) if res.get("retry_after") else self.ask(res["error"])
        self.team._event("console.confirmed", user=self.uid, what=self.what, how=res["how"])
        return res["how"]


def prove(team, path: str, body: dict, given, meta: dict, host: str, client: str) -> str | None:
    """Raises Again, NotRecent or UserError unless this person has just said that they want `path` done with `body`.
    How they said it, or None where nobody is asked."""
    if path not in PATHS or not meta.get("web"):
        return None
    db = team._db()
    if not asks(db, path, body):
        return None
    uid = meta.get("user") or us.OWNER
    q = _Question(team, uid, db["users"].get(uid) or {}, path, body, host)
    if q.keys or q.secret:
        if not isinstance(given, dict):
            raise q.ask()
        return q.judge(given, client)
    if path in WAYS_IN and time.time() - float(meta.get("created") or 0) > RECENT_SIGN_IN:
        raise NotRecent(f"{q.what} needs a recent sign-in: sign out, sign in again, and do it within "
                        f"{RECENT_SIGN_IN // 60} minutes (it makes a way in that outlives this session)")
    return None
