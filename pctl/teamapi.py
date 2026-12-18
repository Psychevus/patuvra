"""Bridge's side of accounts (docs/team.md): signing in with a password and code, a passkey or single sign-on,
accepting an invitation, and the People and account screens. The broker (console.py) calls this after it has
checked the host, the listener, the JSON body and, for everything but signing in, the session and its role.

Every way of signing in runs under the web sign-in failure limits (weblogin.guarded): a wrong code, a passkey
that does not verify, an unknown invitation link and a refused single sign-on all count.
"""
from __future__ import annotations

import contextlib
import time

import oidc
import qr
import users as us
import webauthn as wa
import weblogin as wl

SESSION_PATHS = ("/api/session/login", "/api/session/passkey/begin", "/api/session/passkey/finish",
                 "/api/session/sso/begin", "/api/session/sso/finish", "/api/session/invite",
                 "/api/session/invite/accept")
PEOPLE_POST = ("/api/people/invite", "/api/people/update", "/api/people/remove", "/api/people/reset",
               "/api/people/revoke-invite", "/api/people/sso", "/api/people/sso-off")
ACCOUNT_POST = ("/api/account/passkey/begin", "/api/account/passkey/finish", "/api/account/passkey/remove",
                "/api/account/password", "/api/account/sessions/end-others")
SSO_CALLBACK = "/sso/callback"
# Whatever makes a way in that outlives the session asking (a passkey, an invitation or a reset link, single sign-on,
# more access for an account, an MCP key or client) needs a web session signed in this recently. Up to 0.24 any web
# session could, for its whole life (1 to 12 hours), so whoever held one made it a lasting way in: a passkey on its
# own account (R11-39), or, from an admin's or a deploy session, an account, a provider or an MCP client of their own
# (R11-40). Sessions bound to a WireGuard device or a Cloudflare Access identity prove that again at every request,
# and loopback ones are SSH's: the rule is for web sessions, which are a bearer token alone.
RECENT_SIGN_IN = 600
RANK = {"read": 1, "deploy": 2, "admin": 3}


def recent(meta: dict) -> bool:
    return not meta.get("web") or time.time() - float(meta.get("created") or 0) <= RECENT_SIGN_IN


def not_recent(what: str) -> str:
    return (f"{what} needs a recent sign-in: sign out, sign in again, and do it within {RECENT_SIGN_IN // 60} minutes "
            "(it makes a way in that outlives this session)")


class NotRecent(us.UserError):
    """Bridge offers to sign in again (the answer carries sign_in_again)."""


def need_recent(meta: dict, what: str) -> None:
    if not recent(meta):
        raise NotRecent(not_recent(what))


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


class Team:
    def __init__(self, broker):
        self.b = broker

    # ------------------------------------------------------------------------------------------ helpers
    @property
    def pctl(self):
        return self.b.pctl

    def _st(self) -> dict:
        return self.b._web_state()

    def _db(self) -> dict:
        return us.load(legacy=self._st())

    def _edit(self):
        return us.edit(legacy=self._st())

    def _event(self, name: str, **kw) -> None:
        with contextlib.suppress(Exception):
            self.pctl.Ctx().event(name, **kw)

    def _origin(self, host: str) -> str:
        return f"https://{host}"

    def _rp_name(self) -> str:
        with contextlib.suppress(Exception):
            return self.pctl.instance_identity(self.pctl.Ctx().p).get("name") or "Bridge"
        return "Bridge"

    def _client(self, headers: dict, via: str) -> str:
        return (headers.get("Cf-Connecting-Ip", "")[:64] or "unknown") if via == "tunnel" else "loopback"

    def _session(self, uid: str, how: str) -> tuple[int, bytes]:
        from console import mint_token
        st = self._st()
        ceiling = st.get("role", "admin")
        with self._edit() as db:
            role = us.role_now(db, uid, ceiling)
            u = db["users"].get(uid)
            if not role or not u:
                return self.b.js(403, {"error": "this account cannot sign in"})
            us.signed_in(u, how)
            email = u.get("email")
        ttl = wl.TTL.get(role, 3600)
        tok = mint_token(self.b.run_dir, role, ttl, web=True, user=uid)
        self._event("console.session", role=role, via="web", how=how, user=uid, **({"email": email} if email else {}))
        return self.b.js(200, {"token": tok, "role": role, "expires_in": ttl})

    def _refused(self, res: dict, how: str) -> tuple[int, bytes]:
        self.pctl.log("warn", "console: web sign-in refused", how=how, reason=str(res.get("error", ""))[:60],
                      **res.get("failures", {}))
        self._event("console.signin_failed", via="web", how=how, reason=str(res.get("error", ""))[:80],
                    closed=bool(res.get("closed")))
        out = {"error": res.get("error") or "refused", **({"retry_after": res["retry_after"]} if res.get("retry_after") else {})}
        return self.b.js(429 if res.get("retry_after") else 401, out)

    # ------------------------------------------------------------------------------------- signing in
    def methods(self) -> dict:
        return us.methods(self._db())

    def session_post(self, path: str, body: dict, headers: dict, claims: dict, via: str, host: str) -> tuple[int, bytes]:
        if not (claims and claims.get("web")):
            return self.b.js(404, {"error": "not found"})
        st = self._st()
        if path.startswith("/api/session/invite"):
            return self._invite(path, body, headers, via, host)
        if not wl.ready(st):
            return self.b.js(503, {"error": "web sign-in is not set up yet: run `pctl access web setup` over SSH"})
        client = self._client(headers, via)
        if path == "/api/session/login":
            found = {}

            def check(rt):
                r = us.check_password(self._db(), str(body.get("email") or ""), str(body.get("password") or ""),
                                      str(body.get("code") or ""), time.time(), rt["steps"])
                if not r:
                    return {"ok": False, "error": "wrong email, password or code"}
                rt["steps"][r[0]["id"]] = r[1]
                found["uid"] = r[0]["id"]
                return {"ok": True}
            res = wl.guarded(self.b.run_dir, client, check)
            return self._session(found["uid"], "password") if res["ok"] else self._refused(res, "password")
        if path == "/api/session/passkey/begin":
            cid, ch = wa.new_challenge(self.b.run_dir, "signin")
            return self.b.js(200, {"id": cid, "options": wa.request_options(host, ch)})
        if path == "/api/session/passkey/finish":
            found = {}

            def check(rt):
                try:
                    rec = wa.take_challenge(self.b.run_dir, str(body.get("id") or ""), "signin")
                    cred = body.get("credential") or {}
                    with self._edit() as db:
                        u, key = us.passkey_of(db, str(cred.get("id") or ""))
                        if not u or not us.active(u):
                            return {"ok": False, "error": "this passkey is not registered here"}
                        h = wa.user_handle_of(cred)
                        if h is not None and (not u.get("handle") or h != u["handle"].encode()):
                            return {"ok": False, "error": "this passkey belongs to another account"}
                        out = wa.verify_assertion(cred, key, rp_id=host, origin=self._origin(host), challenge=rec["challenge"])
                        key.update(sign_count=out["sign_count"], backed_up=out["backed_up"], last_used=int(time.time()))
                        found["uid"] = u["id"]
                    return {"ok": True}
                except wa.WebAuthnError as e:
                    return {"ok": False, "error": str(e)}
            res = wl.guarded(self.b.run_dir, client, check)
            return self._session(found["uid"], "passkey") if res["ok"] else self._refused(res, "passkey")
        if path == "/api/session/sso/begin":
            return self._sso_begin(body, host)
        if path == "/api/session/sso/finish":
            return self._sso_finish(body, client, host)
        return self.b.js(404, {"error": "not found"})

    # ---------------------------------------------------------------------------------- single sign-on
    def _sso_begin(self, body: dict, host: str) -> tuple[int, bytes]:
        conf = self._db()["sso"]
        if not conf.get("enabled"):
            return self.b.js(404, {"error": "single sign-on is off"})
        bound, hint = {}, None
        if body.get("invite"):
            try:
                h, inv = us.invitation(self._db(), str(body["invite"]))
            except us.UserError as e:
                return self.b.js(400, {"error": str(e)})
            bound["invite"], hint = h, inv["email"]
        verifier, challenge = oidc.pkce()
        state, nonce = wa.new_challenge(self.b.run_dir, "sso", {**bound, "verifier": verifier})
        return self.b.js(200, {"url": oidc.authorize_url(conf, self._origin(host) + SSO_CALLBACK, state, nonce,
                                                         challenge, hint)})

    def _sso_finish(self, body: dict, client: str, host: str) -> tuple[int, bytes]:
        found = {}

        def check(rt):
            try:
                rec = wa.take_challenge(self.b.run_dir, str(body.get("state") or ""), "sso")
                conf = self._db()["sso"]
                if not conf.get("enabled"):
                    return {"ok": False, "error": "single sign-on is off"}
                tok = oidc.exchange(conf, str(body.get("code") or ""), self._origin(host) + SSO_CALLBACK,
                                    rec["bound"]["verifier"])
                who = oidc.identity(conf, oidc.verify_id_token(conf, tok["id_token"], rec["challenge"]))
                with self._edit() as db:
                    u, how = us.sso_user(db, conf, who, rec["bound"].get("invite"))
                    found.update(uid=u["id"], how=how, email=u.get("email"))
                return {"ok": True}
            except (wa.WebAuthnError, oidc.OidcError, us.UserError) as e:
                return {"ok": False, "error": str(e)}
        res = wl.guarded(self.b.run_dir, client, check)
        if not res["ok"]:
            return self._refused(res, "sso")
        if found["how"] in ("invited", "joined"):
            self._event("user.joined", user=found["uid"], email=found["email"], how=f"sso:{found['how']}")
        return self._session(found["uid"], "sso")

    # ------------------------------------------------------------------------------------- invitations
    def _invite(self, path: str, body: dict, headers: dict, via: str, host: str) -> tuple[int, bytes]:
        st = self._st()
        if not wl.host(st):
            return self.b.js(403, {"error": "web sign-in is off on this console"})
        client, token = self._client(headers, via), str(body.get("token") or "")
        out = {}

        if path == "/api/session/invite":
            def check(rt):
                try:
                    with self._edit() as db:
                        h, inv = us.invitation(db, token)
                        secret = us.enrol_totp(db, token)
                        handle = us.invite_handle(db, token)
                        u = db["users"].get(inv.get("user") or "")
                        exclude = [k["id"] for k in (u or {}).get("passkeys") or []]
                        sso = db["sso"]
                    cid, ch = wa.new_challenge(self.b.run_dir, "invite", {"invite": h})
                    uri = wl.otpauth_uri(secret, inv["email"], self._rp_name())
                    out.update(email=inv["email"], role=inv["role"], name=inv.get("name") or "",
                               expires=inv["exp"], reset=bool(inv.get("user")), host=host,
                               totp={"secret": secret, "uri": uri, "qr": qr.data_uri(uri)},
                               passkey={"id": cid, "options": wa.creation_options(
                                   host, self._rp_name(), handle, inv["email"], inv.get("name") or inv["email"], ch, exclude)},
                               sso={"label": sso.get("label")} if sso.get("enabled") else None)
                    return {"ok": True}
                except us.UserError as e:
                    return {"ok": False, "error": str(e)}
            res = wl.guarded(self.b.run_dir, client, check)
            return self.b.js(200, out) if res["ok"] else self._refused(res, "invite")

        def accept(rt):
            try:
                method = body.get("method")
                with self._edit() as db:
                    h, inv = us.invitation(db, token)
                    if method == "password":
                        u = us.accept_password(db, token, str(body.get("name") or ""), str(body.get("password") or ""),
                                               str(body.get("code") or ""))
                        rt["steps"][u["id"]] = int(time.time() // wl.PERIOD) + wl.SKEW   # that code is used
                    elif method == "passkey":
                        rec = wa.take_challenge(self.b.run_dir, str(body.get("id") or ""), "invite")
                        if (rec.get("bound") or {}).get("invite") != h:
                            return {"ok": False, "error": "this passkey request belongs to another invitation"}
                        cred = wa.verify_registration(body.get("credential") or {}, rp_id=host, origin=self._origin(host),
                                                      challenge=rec["challenge"])
                        u = us.accept_passkey(db, token, str(body.get("name") or ""), cred, body.get("key_name"))
                    else:
                        return {"ok": False, "error": "choose a passkey, or a password with an authenticator app"}
                    out.update(uid=u["id"], email=u.get("email"), reset=bool(inv.get("user")), role=u["role"])
                return {"ok": True}
            except (us.UserError, wa.WebAuthnError) as e:
                return {"ok": False, "error": str(e)}
        res = wl.guarded(self.b.run_dir, client, accept)
        if not res["ok"]:
            return self._refused(res, "invite")
        self._event("user.reset_done" if out["reset"] else "user.joined", user=out["uid"], email=out["email"],
                    role=out["role"], how=body.get("method"))
        return self._session(out["uid"], str(body.get("method")))

    # ------------------------------------------------------------------------------------- People (admin)
    def people(self, meta: dict, host: str) -> dict:
        db, st = self._db(), self._st()
        now = time.time()
        return {"users": sorted((us.public(u) for u in db["users"].values()),
                                key=lambda u: (u["status"] != "active", -us.RANK[u["role"]], (u["email"] or u["id"]).lower())),
                "invites": sorted((us.public_invite(h, i) for h, i in db["invites"].items() if i.get("exp", 0) > now),
                                  key=lambda i: -(i["created"] or 0)),
                "sso": oidc.public(db["sso"]), "me": meta.get("user"),
                "web": {"on": bool(wl.host(st)), "host": wl.host(st) or st.get("host"), "role": st.get("role", "admin"),
                        "ready": wl.ready(st)},
                "callback": f"https://{wl.host(st) or st.get('host') or '<web sign-in host>'}{SSO_CALLBACK}"}

    def _link(self, token: str) -> str:
        st = self._st()
        h = wl.host(st)
        if not h:
            raise us.UserError("turn on web sign-in first: people accept invitations on its address "
                               "(pctl access web host --host panel.example.com)")
        return f"https://{h}/#/invite/{token}"

    def people_post(self, path: str, body: dict, meta: dict, who: str) -> dict:
        from console import list_tokens, revoke_tokens

        def end_sessions(uid: str) -> int:
            return sum(revoke_tokens(self.b.run_dir, t["id"]) for t in list_tokens(self.b.run_dir) if t.get("user") == uid)
        me = meta.get("user")
        if path == "/api/people/invite":
            need_recent(meta, "inviting someone")
            self._link("")                 # refuse early when there is no address to send people to
            with self._edit() as db:
                token, rec = us.invite(db, str(body.get("email") or ""), str(body.get("role") or "read"), who,
                                       int(body.get("days") or us.INVITE_DAYS), body.get("name"))
            self._event("user.invited", email=rec["email"], role=rec["role"], expires=rec["exp"], by=who)
            return {"invite": us.public_invite("", rec), "link": self._link(token)}
        if path == "/api/people/reset":
            need_recent(meta, "resetting someone's sign-in")
            self._link("")
            with self._edit() as db:
                token, rec, u = us.reset(db, str(body.get("id") or ""), who, int(body.get("days") or us.INVITE_DAYS))
            n = end_sessions(u["id"])
            self._event("user.reset", user=u["id"], email=u.get("email"), sessions_ended=n, by=who)
            return {"invite": us.public_invite("", rec), "link": self._link(token), "sessions_ended": n}
        if path == "/api/people/update":
            uid = str(body.get("id") or "")
            if uid == me and (body.get("active") is False or (body.get("role") and body["role"] != "admin")):
                raise us.UserError("you cannot lower or disable your own account here: ask another admin")
            if not recent(meta) and widens(self._db()["users"].get(uid) or {}, body):
                raise NotRecent(not_recent("giving an account more access"))         # lowering never waits
            with self._edit() as db:
                if body.get("role"):
                    u = us.set_role(db, uid, str(body["role"]))
                if body.get("active") is not None:
                    u = us.set_active(db, uid, bool(body["active"]))
                if "apps" in body:                 # {app: read|deploy}; {} = every app (appscope.py)
                    u = us.set_apps(db, uid, body.get("apps") or {})
                if not body.get("role") and body.get("active") is None and "apps" not in body:
                    raise us.UserError("nothing to change")
                pub = us.public(u)
            n = end_sessions(uid) if body.get("active") is False or "apps" in body else 0
            self._event("user.changed", user=uid, email=pub["email"], role=pub["role"], status=pub["status"], by=who,
                        sessions_ended=n)
            return {"user": pub, "sessions_ended": n}
        if path == "/api/people/remove":
            uid = str(body.get("id") or "")
            if uid == me:
                raise us.UserError("you cannot remove your own account: ask another admin")
            with self._edit() as db:
                u = us.remove(db, uid)
            n = end_sessions(uid)
            self._event("user.removed", user=uid, email=u.get("email"), by=who, sessions_ended=n)
            return {"removed": uid, "sessions_ended": n}
        if path == "/api/people/revoke-invite":
            with self._edit() as db:
                inv = us.revoke_invite(db, str(body.get("id") or ""))
            self._event("user.invite_revoked", email=inv["email"], by=who)
            return {"revoked": inv["id"]}
        if path == "/api/people/sso":
            need_recent(meta, "setting up single sign-on")
            cur = self._db()["sso"]
            secret = body.get("client_secret")
            if not secret and cur.get("enabled") and cur.get("issuer", "").rstrip("/") == str(body.get("issuer") or "").rstrip("/") \
                    and cur.get("client_id") == body.get("client_id"):
                secret = cur.get("client_secret")          # unchanged: the form does not show the stored secret
            conf = oidc.configure(str(body.get("issuer") or ""), str(body.get("client_id") or ""), secret or None,
                                  label=body.get("label"), domains=list(body.get("domains") or []),
                                  join_role=body.get("join_role") or None,
                                  allow_unverified_email=bool(body.get("allow_unverified_email")))
            conf.update(configured=int(time.time()), by=who)
            with self._edit() as db:
                db["sso"] = conf
            self._event("access.sso.on", issuer=conf["issuer"], domains=conf["domains"], join_role=conf["join_role"], by=who)
            return {"sso": oidc.public(conf)}
        if path == "/api/people/sso-off":
            with self._edit() as db:
                was = db["sso"].get("issuer")
                db["sso"] = {}
            self._event("access.sso.off", issuer=was, by=who)
            return {"sso": {"enabled": False}}
        raise us.UserError("not found")

    # ---------------------------------------------------------------------------------- my account
    def account(self, meta: dict) -> dict:
        uid = meta.get("user") or (us.OWNER if meta.get("web") else None)
        u = self._db()["users"].get(uid or "")
        return {"user": us.public(u) if u else None}

    def _end_other_sessions(self, uid: str, keep: str | None) -> int:
        """Every session of this account but the one asking (R11-38)."""
        from console import list_tokens, revoke_tokens
        return sum(revoke_tokens(self.b.run_dir, t["id"]) for t in list_tokens(self.b.run_dir)
                   if t.get("web") and t.get("user") == uid and t["id"] != keep)

    def account_post(self, path: str, body: dict, meta: dict, host: str, who: str) -> dict:
        uid = meta.get("user") or (us.OWNER if meta.get("web") else None)
        if not uid:
            raise us.UserError("only a person signed in on the web sign-in address has an account")
        if path in ("/api/account/passkey/begin", "/api/account/passkey/finish"):
            need_recent({**meta, "web": True}, "adding a passkey")
        if path == "/api/account/sessions/end-others":
            n = self._end_other_sessions(uid, meta.get("id"))
            self._event("console.revoked", sessions=n, actor=who, which="others", user=uid)
            return {"ended": n}
        if path == "/api/account/passkey/begin":
            with self._edit() as db:
                u = db["users"].get(uid)
                if not u:
                    raise us.UserError("no account")
                handle = us.handle(u)
                exclude = [k["id"] for k in u.get("passkeys") or []]
                name, email = u.get("name") or u.get("email") or uid, u.get("email") or uid
            cid, ch = wa.new_challenge(self.b.run_dir, "add-passkey", {"user": uid})
            return {"id": cid, "options": wa.creation_options(host, self._rp_name(), handle, email, name, ch, exclude)}
        if path == "/api/account/passkey/finish":
            rec = wa.take_challenge(self.b.run_dir, str(body.get("id") or ""), "add-passkey")
            if (rec.get("bound") or {}).get("user") != uid:
                raise us.UserError("this passkey request belongs to another account")
            cred = wa.verify_registration(body.get("credential") or {}, rp_id=host, origin=self._origin(host),
                                          challenge=rec["challenge"])
            with self._edit() as db:
                if any(us.passkey_of(db, cred["id"])):
                    raise us.UserError("this passkey is already registered")
                k = us.add_passkey(db["users"][uid], cred, body.get("name"))
            self._event("user.passkey_added", user=uid, passkey=k["name"], synced=bool(k.get("backed_up")), by=who)
            return {"passkey": {"id": k["id"], "name": k["name"]}}
        if path == "/api/account/passkey/remove":
            with self._edit() as db:
                k = us.remove_passkey(db["users"][uid], str(body.get("id") or ""))
            n = self._end_other_sessions(uid, meta.get("id"))     # a session the removed passkey opened ends with it
            self._event("user.passkey_removed", user=uid, passkey=k.get("name"), by=who, sessions_ended=n)
            return {"removed": k["id"], "sessions_ended": n}
        if path == "/api/account/password":
            with self._edit() as db:
                u = db["users"][uid]
                if not (u.get("password") and u.get("totp")):
                    raise us.UserError("this account signs in without a password")
                if not wl.verify_password(u["password"], str(body.get("current") or "")):
                    raise us.UserError("the current password is not right")
                why = wl.check_password_strength(str(body.get("password") or ""))
                if why:
                    raise us.UserError(f"new password: {why}")
                u["password"] = wl.hash_password(str(body["password"]))
            n = self._end_other_sessions(uid, meta.get("id"))
            self._event("user.password_changed", user=uid, by=who, sessions_ended=n)
            return {"ok": True, "sessions_ended": n}
        raise us.UserError("not found")
