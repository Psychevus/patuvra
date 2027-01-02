"""The commands about the platform itself and what it stands on: the edge, access, sign-in, backups, the server. One
function for each, called by cli.main() with the parsed arguments. What a command returns is its exit code; nothing is 0."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import secrets as _secrets
import shutil
import sys
import time
import tomllib
from pathlib import Path

from product import PRODUCT
from product import instance as instance_identity
import mcptools
import plainwords
import redaction
import safefs

pctl = None   # the pctl module, set by cli.main() before a command runs


def users_command(args, ctx, role: str, emit, who: str) -> None:
    """pctl users: accounts on the web sign-in address, invitations and single sign-on (docs/team.md)."""
    import oidc
    import users as us
    import weblogin as wl
    from console import list_tokens, revoke_tokens
    from words import plural
    a = args.action
    if a != "list" and not (a == "sso" and (args.target or "status") == "status") and pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError(f"pctl users {a} needs the admin role")
    st = wl.load()

    def link(token: str) -> str:
        h = wl.host(st)
        if not h:
            raise pctl.PctlError("turn on web sign-in first (pctl access web host --host panel.example.com): "
                            "people open their invitation on that address")
        return f"https://{h}/#/invite/{token}"

    def end_sessions(uid: str) -> int:
        return sum(revoke_tokens(ctx.run, t["id"]) for t in list_tokens(ctx.run) if t.get("user") == uid)

    def table(db: dict) -> str:
        rows = [f"{(u.get('email') or u['id']):<36} {u['role']:<7} {u.get('status', 'active'):<9} "
                f"{', '.join(us.ways(u)) or ('reset pending' if u.get('reset_pending') else 'no way in')}"
                for u in sorted(db["users"].values(), key=lambda u: (u.get("email") or u["id"]).lower())]
        inv = [f"  invited {i['email']} as {i['role']}, link ends {dt.datetime.fromtimestamp(i['exp'], dt.timezone.utc):%Y-%m-%d %H:%M} UTC (id {i['id']})"
               for i in db["invites"].values() if i["exp"] > time.time()]
        return "\n".join(rows or ["no accounts yet: pctl users invite you@example.com --role admin"]) + \
            ("\n" + "\n".join(inv) if inv else "")
    try:
        if a == "list":
            safefs.record(us.STATE)                    # damaged: said, and not "no accounts yet"
            db = us.load(legacy=st)
            emit({"users": [us.public(u) for u in db["users"].values()],
                  "invites": [us.public_invite(h, i) for h, i in db["invites"].items() if i["exp"] > time.time()],
                  "sso": oidc.public(db["sso"]), "web": wl.status(st)}, table(db))
            return
        if a == "invite":
            link("")
            with us.edit(legacy=st) as db:
                token, rec = us.invite(db, args.target or "", args.role or "read", who, args.days or us.INVITE_DAYS, args.name)
            ctx.event("user.invited", email=rec["email"], role=rec["role"], expires=rec["exp"], by=who)
            emit({"invite": us.public_invite("", rec), "link": link(token)},
                 f"Send this link to {rec['email']} ({rec['role']}). It works once, until "
                 f"{dt.datetime.fromtimestamp(rec['exp'], dt.timezone.utc):%Y-%m-%d %H:%M} UTC:\n  {link(token)}")
            return
        if a == "reset":
            link("")
            with us.edit(legacy=st) as db:
                token, rec, u = us.reset(db, args.target or "", who, args.days or us.INVITE_DAYS)
            n = end_sessions(u["id"])
            ctx.event("user.reset", user=u["id"], email=u.get("email"), sessions_ended=n, by=who)
            emit({"invite": us.public_invite("", rec), "link": link(token), "sessions_ended": n},
                 f"{u.get('email')}: every way to sign in is cleared and {plural(n, 'session')} ended. Send this link:\n  {link(token)}")
            return
        if a == "apps":
            import appscope
            words = [w for w in [args.value, *(args.pairs or [])] if w]
            try:
                lim = appscope.parse_pairs(words)
            except appscope.ScopeError as e:
                raise pctl.PctlError(str(e)) from None
            with us.edit(legacy=st) as db:
                u = us.set_apps(db, args.target or "", lim)
            n = end_sessions(u["id"])
            ctx.event("user.changed", user=u["id"], email=u.get("email"), apps=u.get("apps") or "all", by=who, sessions_ended=n)
            emit({"user": us.public(u), "sessions_ended": n},
                 f"{u.get('email')}: " + (", ".join(f"{k} ({v})" for k, v in (u.get("apps") or {}).items()) or "every app")
                 + f"; {plural(n, 'session')} ended (the next sign-in has the new access)")
            return
        if a in ("role", "disable", "enable", "remove", "set"):
            with us.edit(legacy=st) as db:
                if a == "role":
                    u = us.set_role(db, args.target or "", args.value or args.role or "")
                elif a == "remove":
                    u = us.remove(db, args.target or "")
                elif a == "set":
                    u = us.find(db, args.target or "")
                    if not u:
                        raise us.UserError(f"no account {args.target!r}")
                    if args.email:
                        us.set_email(db, u["id"], args.email)
                    if args.name is not None:
                        u["name"] = us.norm_name(args.name)
                else:
                    u = us.set_active(db, args.target or "", a == "enable")
                pub = us.public(u)
            n = end_sessions(u["id"]) if a in ("disable", "remove") else 0
            ctx.event("user.removed" if a == "remove" else "user.changed", user=u["id"], email=pub["email"],
                      role=pub["role"], status=pub["status"], by=who, sessions_ended=n)
            emit({"user": pub, "sessions_ended": n}, f"{pub['email'] or pub['id']}: "
                 + ("removed" if a == "remove" else f"{pub['role']}, {pub['status']}") + (f", {plural(n, 'session')} ended" if n else ""))
            return
        if a == "revoke-invite":
            with us.edit(legacy=st) as db:
                inv = us.revoke_invite(db, args.target or "")
            ctx.event("user.invite_revoked", email=inv["email"], by=who)
            emit({"revoked": inv["id"]}, f"the invitation to {inv['email']} no longer works")
            return
        if a == "sso":
            sub = args.target or "status"
            if sub == "status":
                conf = us.load(legacy=st)["sso"]
                pub = oidc.public(conf)
                emit(pub, "single sign-on: off" if not pub["enabled"] else
                     f"single sign-on: {pub['label']} ({pub['issuer']}), client {pub['client_id']}"
                     + (f"; {', '.join(pub['domains'])} join as {pub['join_role']}" if pub["join_role"] else "; invited people only")
                     + f"\nredirect URI: https://{wl.host(st) or '<web sign-in host>'}/sso/callback")
                return
            if sub == "off":
                with us.edit(legacy=st) as db:
                    was = db["sso"].get("issuer")
                    db["sso"] = {}
                ctx.event("access.sso.off", issuer=was, by=who)
                emit({"enabled": False}, "single sign-on: off")
                return
            if sub == "set":
                secret = None
                if args.secret_file:
                    secret = safefs.read_text(Path(args.secret_file)).strip()
                elif not args.no_secret:
                    import getpass
                    if not sys.stdin.isatty():
                        raise pctl.PctlError("give the client secret with --secret-file FILE (or --no-secret for a public client)")
                    secret = getpass.getpass("Client secret (input hidden): ").strip() or None
                conf = oidc.configure(args.issuer or "", args.client_id or "", secret, label=args.label, domains=args.domain,
                                      join_role=args.join_role, allow_unverified_email=args.allow_unverified_email)
                conf.update(configured=int(time.time()), by=who)
                with us.edit(legacy=st) as db:
                    db["sso"] = conf
                ctx.event("access.sso.on", issuer=conf["issuer"], domains=conf["domains"], join_role=conf["join_role"], by=who)
                emit(oidc.public(conf), f"single sign-on: {conf['label']} is on. The provider's redirect URI must be "
                     f"https://{wl.host(st) or '<web sign-in host>'}/sso/callback")
                return
            raise pctl.PctlError("pctl users sso status | set --issuer URL --client-id ID | off")
    except (us.UserError, oidc.OidcError) as e:
        raise pctl.PctlError(str(e)) from e
    raise pctl.PctlError(f"unknown action {a}")


def mcp_remote_human(r: dict) -> str:
    if "key" in r:
        return (f"Connection key for {r['url']} (shown once, store it now):\n\n  {r['key']}\n\n"
                f"Send it as the header  Authorization: Bearer <key>. It works for {r['expires_in_days']} days; "
                f"revoke it with: sudo pctl mcp revoke {r['id']}")
    if "revoked" in r:
        return f"disconnected {r['revoked']} client(s)"
    lines = []
    if "enabled" in r:
        lines.append(f"remote MCP: {'on at ' + r['url'] if r['enabled'] else 'off'}"
                     + (f" (sign-in on {r['bridge']}; at most {r['role']})" if r["enabled"] else ""))
    for g in r.get("grants", []):
        used = pctl.iso(g["last_used"]) if g.get("last_used") else "never used"
        lines.append(f"  {g['id']}  {g['client']}  {g['role']}  {g['kind']}  {used}")
    rt = r.get("route") or {}
    lines += [f"route: {d}" for d in rt.get("done", [])] + ([f"route: {rt['dns']}"] if rt.get("dns") else []) + \
             ([f"route: not set up ({rt['error']})"] if rt.get("error") else [])
    lines += [f"next: {n}" for n in r.get("next", [])]
    return "\n".join(lines) or "no connected clients"


def cmd_edge(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action == "tunnel-binary":     # paas-tunnel.service pre-start (root): no lock needed
        emit(pctl.tunnel_binary(ctx))
    elif args.action == "ingress-binary":  # paas-ingress.service pre-start (root)
        import ingress
        ingress.bound_queues()
        emit(pctl.ingress_binary(ctx))
    else:
        with pctl.locked(ctx):
            pctl.edge_up(ctx)
        emit({"edge": "up"})


def cmd_access(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action not in ("status", "devices") and pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError(f"pctl access {args.action} needs the admin role")
    res = pctl.access_action(ctx, args, pctl.caller()[1])
    if args.action == "add" and res.get("config"):
        emit(res, res["config"] + f"\n# device {res['device']} ({res['role']}) at {res['ip']}: paste the lines above "
             "into the tunnel your WireGuard app created, below its own PrivateKey")
    else:
        emit(res)


def cmd_vault(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action != "status" and pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError(f"pctl vault {args.action} needs the admin role")
    if args.action == "push" and (fence := pctl.fenced_now(ctx)):
        emit({"skipped": f"this server is fenced: {fence.get('why')}"})
        return 0
    res = pctl.vault_action(ctx, args, pctl.caller()[1])
    emit(res, pctl.vault_human(args.action, res))
    refused = args.action == "connect" and res.get("status") in ("invalid", "unreachable") or args.action == "check" and res.get("bad")
    return 1 if refused else 0       # a token nobody accepts, a copy that does not verify: no success to a script


def cmd_domain(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action != "status" and pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError("domain plan/apply/verify needs the admin role")
    emit(pctl.domain_action(ctx, args.action, args.domain or args.name, args.email, pctl.caller()[1]))


def cmd_context(ctx, args, emit, role: str, who: str) -> int | None:
    emit(mcptools.context(pctl, ctx, role))


def cmd_crypto(ctx, args, emit, role: str, who: str) -> int | None:
    import cryptoposture
    import farends
    d = pctl.crypto_posture(ctx, farends.measure(pctl, ctx, pctl.backup_facts(ctx).get("target")))
    emit(d, cryptoposture.human(d))


def cmd_docker_guard(ctx, args, emit, role: str, who: str) -> int | None:
    import dockerguard
    if args.action == "serve":
        return dockerguard.serve(idle=args.idle, state_dir=ctx.state)
    if args.action == "check":
        gd = dockerguard.Guard(None)
        res = dockerguard.precheck(gd, dockerguard.Policy.for_host(inspect=gd.inspect))
        emit(res, f"checked {res['checked']} containers; the guard would refuse to reach {len(res['refused'])}" +
             "".join(f"\n  {r['container']} ({r['state']}{', managed' if r['managed'] else ''}): {r['refused']}"
                     for r in res["refused"]))
        return 1 if res["refused"] else 0
    st = {"installed": dockerguard.installed(), "socket": dockerguard.GUARD_SOCKET,
          "docker_host": os.environ.get("DOCKER_HOST", ""), **dockerguard.stats(ctx.state),
          "bind_roots": list(dockerguard.Policy.for_host().bind_roots)}
    emit(st, f"Docker guard: {'installed' if st['installed'] else 'NOT installed'} ({st['socket']})\n"
             f"refused so far: {st.get('refused_total', 0)}\n" +
             "\n".join(f"  {pctl.iso(r['t']) if hasattr(pctl, 'iso') else r['t']}  {r['method']} {r['path']}: {r['reason']}"
                       for r in st.get("recent", [])[-10:]))


def cmd_registry_fence(ctx, args, emit, role: str, who: str) -> int | None:
    import egress
    import regfence
    import svcfence
    try:
        if args.action == "apply":
            res = regfence.apply()
            ctx.event("registry.fenced", uids=res["uids"], bridge=res["bridge"])
            # and the one between the apps of a data service. At the start of the server Docker waits for this command, and is not asked
            up = pctl.run(["systemctl", "show", "-p", "ActiveState", "--value", "docker.service"], check=False).stdout.strip() == "active"
            res["services"], res["egress"] = svcfence.keep(pctl, ctx, docker=up, again=True), egress.keep(pctl, ctx, docker=up, again=True)
            emit(res, f"registry fence loaded: port {regfence.PORT} answers uid {', '.join(map(str, res['uids']))} "
                      f"only (bridge {res['bridge']}); the one between the apps of a data service: {'loaded' if res['services'] else 'NOT loaded (pctl audit)'}"
                      + ("" if res["egress"] else "; the places that some apps may go to: NOT loaded (pctl audit)"))
            return 0
        if args.action == "remove":
            gone = regfence.remove()
            if gone:
                ctx.event("registry.unfenced")
            emit({"removed": gone}, "removed: " + (", ".join(gone) or "nothing (not loaded)"))
            return 0
    except regfence.FenceError as e:
        raise pctl.PctlError(str(e)) from None
    st = regfence.status()
    emit(st, ("registry fence: loaded and current" if st["current"] else f"registry fence: {st.get('why')}") +
         f" (uids {', '.join(map(str, st['uids']))}, bridge {st['bridge']})")
    return 0 if st["current"] else 1


def cmd_hostctl(ctx, args, emit, role: str, who: str) -> int | None:
    import hostctl          # root: an app's logs leave it redacted with the values only root may read
    import logfollow
    import logsearch
    return hostctl.serve(idle=args.idle, find=logsearch.finder(pctl, ctx), follow=logfollow.follower(pctl, ctx))


def cmd_bridge(ctx, args, emit, role: str, who: str) -> int | None:
    # Bridge's changes, as root units the broker starts (rootcall.py)
    import rootcall
    if os.environ.get("PAAS_SANDBOXED") == "1":
        raise pctl.PctlError("pctl bridge runs outside the broker, as its own unit")
    try:
        body = rootcall.read_payload(sys.stdin.buffer) if args.action in rootcall.PAYLOADS else None
        env_ = rootcall.execute(pctl, ctx, args.action, args.words, args.by,
                                {"to": args.to, "schema_changed_ok": args.schema_changed_ok,
                                 "memory": args.memory}, body)
    except rootcall.Refused as e:
        env_ = {"ok": False, "error": str(e)}
    print(pctl.redact(json.dumps(env_, default=str)), flush=True)     # one line: the broker reads it back
    return 0 if env_["ok"] else 1


def cmd_report(ctx, args, emit, role: str, who: str) -> int | None:
    r = pctl.environment_report(ctx)
    emit(r, json.dumps(r, indent=1))                  # meant to be pasted into an issue as it is


def cmd_guide(ctx, args, emit, role: str, who: str) -> int | None:
    import guide
    g = guide.steps(pctl, ctx, pctl.CONF_PATH)
    emit(g, guide.human(g, PRODUCT["name"]))


def cmd_ingress(ctx, args, emit, role: str, who: str) -> int | None:
    import ingress
    mod = pctl
    try:
        if (args.apply or args.off) and pctl.ROLES[role] < pctl.ROLES["admin"]:
            raise pctl.PctlError("switching direct HTTPS needs the admin role")
        if (args.email is not None or args.ca is not None or args.console is not None or args.intake is not None
                or args.intake_host is not None) and not args.apply:
            raise pctl.PctlError("--email, --ca, --console and --intake go with --apply")
        if args.intake_host is not None and args.intake is False:
            raise pctl.PctlError("--intake-host goes with --intake")
        if args.apply:
            with pctl.locked(ctx):
                r = ingress.apply(mod, ctx, pctl.CONF_PATH, who, args.email, args.ca, args.console,
                                  intake=True if args.intake_host else args.intake, intake_name=args.intake_host)
        elif args.off:
            with pctl.locked(ctx):
                r = ingress.off(mod, ctx, pctl.CONF_PATH, who)
        elif args.check:
            r = ingress.check(mod, ctx)
        else:
            r = ingress.plan(mod, ctx)
    except ingress.IngressError as e:
        raise pctl.PctlError(str(e)) from e
    emit(r, ingress.human(r))
    return 1 if args.check and not r["ok"] else 0            # a name without a valid certificate, or no name at all


def cmd_notify(ctx, args, emit, role: str, who: str) -> int | None:
    import alive
    import notify
    import unsent
    try:
        if (args.set or args.second or args.off or args.test or args.alive) and pctl.ROLES[role] < pctl.ROLES["admin"]:
            raise pctl.PctlError("changing or testing notifications needs the admin role")
        if args.format and not (args.set or args.second):
            raise pctl.PctlError("--format goes with --set or --second")
        name = instance_identity(ctx.p).get("name")
        if args.set or args.second or args.off or args.alive:
            r = _notify_set(ctx, args, who, alive, notify)
        elif args.test:
            conf = ctx.notify_conf()
            r = notify.status(conf)
            if not r["configured"] and not r["second"]["configured"]:
                raise pctl.PctlError("no notify_url is set: pctl notify --set URL")
            for n, to in notify.addresses(conf):
                said = notify.test(to, {"ts": pctl.iso(), "event": "notify.test", "by": who}, name, pctl.redact)
                (r["second"] if n else r).update(said)
                ctx.event("notify.tested", ok=said["ok"], by=who, **({"address": "second"} if n else {}))
        else:
            r = notify.status(ctx.notify_conf())
        works = [x for x in (r, r["second"]) if x.get("sent") is not None]
        if args.set or args.second or args.off or any(x["ok"] for x in works):          # to the new address, or now that one answers
            r["delivered_late"] = unsent.again(ctx, name, pctl.redact, pctl.log, force=True)
        r["waiting"], r["second"]["waiting"], r["alive"] = unsent.waiting(ctx), unsent.waiting(ctx, 1), alive.status(ctx)
    except notify.NotifyError as e:
        raise pctl.PctlError(str(e)) from e
    emit(r, notify.human(r) + ("" if args.test else "\n" + alive.human(r["alive"])))
    if not all(x["ok"] for x in works) or args.alive and (r["alive"].get("last") or {"ok": True})["ok"] is False:
        return 1


def cmd_telemetry(ctx, args, emit, role: str, who: str) -> int | None:
    import telemetry
    change = args.set or args.off or args.requests or args.events or args.traceparent or args.headers
    if (change or args.test) and pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError("changing or testing this needs the admin role")
    try:
        if change:
            telemetry.configure(pctl, ctx, args, who)
        r = telemetry.status(pctl, ctx)
        if args.test or args.set:
            if not r["configured"]:
                raise telemetry.TelemetryError("no address is set: pctl telemetry --set URL")
            r["test"] = telemetry.test(pctl, ctx)
    except telemetry.TelemetryError as e:
        raise pctl.PctlError(str(e)) from e
    emit(r, telemetry.human(r))
    return 0 if all(x["ok"] for x in r.get("test", {}).values()) else 1


def _notify_set(ctx, args, who: str, alive, notify) -> dict:
    fmt = "" if args.format in (None, "auto") else args.format
    new = {"url": None, "fmt": None, "alive": None, "second": None}
    if args.off:
        new.update(url="", fmt="", second=("", ""))
    elif args.set:
        new.update(url=notify.check_url(args.set), fmt=fmt)
        notify.format_for(new["url"], fmt or None)
    elif args.second:
        new["second"] = ("", "") if args.second == "off" else (notify.check_url(args.second), fmt)
        first = ctx.notify_conf().get("notify_url")
        if args.second != "off" and not first:
            raise pctl.PctlError("there is no first address yet: pctl notify --set URL")
        if new["second"][0] and new["second"][0] == first:
            raise pctl.PctlError("that is the first address: the second is for what the first does not take")
    else:
        new["alive"] = "" if args.alive == "off" else notify.check_url(args.alive)
    with pctl.locked(ctx):
        text, changed = notify.edit_conf(safefs.read_text(pctl.CONF_PATH), **new)
        if changed:
            pctl.write_atomic(pctl.CONF_PATH, text, mode=pctl.CONF_PATH.stat().st_mode & 0o777)
            ctx.p.update(tomllib.loads(text)["platform"])
            what = {"what": "sign of life"} if args.alive else {"what": "the second address"} if args.second else {}
            ctx.event("notify.configured", address=notify.shown(new["url"] or new["alive"] or (new["second"] or ("",))[0] or "") or "off", by=who, **what)
    if args.alive:
        alive.ping(ctx, pctl.redact, pctl.log, force=True)            # the first one, and whether it arrives
    return {**notify.status(ctx.notify_conf()), "changed": changed}


def cmd_ask(ctx, args, emit, role: str, who: str) -> int | None:
    import ask
    w = list(args.words)
    sub = w[0] if w and w[0] in ("status", "engine") else None
    try:
        if sub == "engine" and pctl.ROLES[role] < pctl.ROLES["admin"]:
            raise pctl.PctlError("pctl ask engine needs the admin role")
        if sub == "engine":
            if len(w) != 2:
                raise pctl.PctlError("pctl ask engine cloud|off")
            r = ask.set_engine(ctx, w[1], who)
        elif sub == "status" or not w:
            r = ask.status(ctx)
        else:
            conv = ask.Conversations(pctl)
            cid = conv.start(" ".join(w), None, f"cli:{who}")["id"]
            while (r := conv.get(cid))["status"] not in ("done", "error"):
                time.sleep(0.3)
            if r["status"] == "error":
                raise pctl.PctlError(r["error"])
    except ask.AskError as e:
        raise pctl.PctlError(str(e)) from e
    human = None
    if "text" in r:
        human = r["text"] + (f"\n\nPrepared: {r['proposal']['kind']} of {r['proposal']['app']}/{r['proposal']['env']}; "
                             f"confirm with: sudo pctl confirm {r['proposal']['id']}" if r.get("proposal") else "")
    emit(r, human)


def cmd_config(ctx, args, emit, role: str, who: str) -> int | None:
    import serversettings as ss
    mod = pctl
    try:
        if args.action == "show":
            r = ss.show(mod, ctx, safefs.read_text(pctl.CONF_PATH))
            emit(r, "\n".join(f"{x['key']:24} {x['value']!s:12} {'(platform.toml)' if x['set_in_file'] else '(default)'}  {x['label']}"
                              for x in r["settings"]))
        else:
            if pctl.ROLES[role] < pctl.ROLES["admin"]:
                raise pctl.PctlError("changing server settings needs the admin role")
            changes = {}
            for pair in args.pairs:
                k, sep, v = pair.partition("=")
                if not sep:
                    raise pctl.PctlError(f"{pair!r}: expected KEY=VALUE")
                changes[k.strip()] = v
            with pctl.locked(ctx):
                text = safefs.read_text(pctl.CONF_PATH)
                pl = ss.plan(mod, ctx, text, changes)
                if not pl["nothing"]:
                    pctl.write_atomic(pctl.CONF_PATH, pl["text"], mode=pctl.CONF_PATH.stat().st_mode & 0o777)
                    ctx.event("platform.settings_changed", by=who,
                              settings=[f"{x['key']}: {x['old']} -> {x['new']}" for x in pl["changes"]])
            unit = None
            if "build_isolation" in pl["values"]:
                unit = f"paas-build-setup-{_secrets.token_hex(3)}"
                pctl.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description",
                     "prepare builds after a settings change", shutil.which("pctl") or "/usr/local/sbin/pctl",
                     "build", "setup"], check=False)
            r = {"changed": pl["changes"], "notes": pl["notes"], "setup_unit": unit}
            emit(r, "nothing changed" if pl["nothing"] else "changed: " + ", ".join(
                f"{x['key']} {x['old']} -> {x['new']}" for x in pl["changes"]) + "".join(f"\n{n}" for n in pl["notes"]))
    except ss.ConfigError as e:
        raise pctl.PctlError(str(e)) from e


def cmd_import(ctx, args, emit, role: str, who: str) -> int | None:
    import composeimport as ci
    try:
        if args.action == "status":
            r = ci.status(ctx, args.target)
            emit(r, ci.result(args.target, r))
        elif args.action == "finish":
            ctx.actor = who
            r = ci.finish(pctl, ctx, args.target)
            emit(r, ci.result(args.target, r))
        else:
            text = sys.stdin.read() if args.target == "-" else safefs.read_text(Path(args.target))
            values = {}
            for pair in args.set:
                k, sep, v = pair.partition("=")
                if not sep:
                    raise pctl.PctlError(f"--set {pair!r}: VAR=VALUE expected")
                values[k.strip()] = v
            here = Path(args.target).parent if args.target != "-" else Path()
            env = {os.path.relpath(f, here): safefs.read_text(Path(f)) for f in args.env_file}     # by the names the Compose file has for them
            opts = {"name": args.name or "", "values": values, "env": env, "private": not args.public,
                    "kinds": {**{v: "secret" for v in args.secret}, **{v: "config" for v in args.plain}},
                    **({"hosts": {"production": [h.strip().lower() for h in args.host]}} if args.host else {}),
                    **({"route": args.route} if args.route else {}), **({"port": args.port} if args.port else {}),
                    **({"health_path": args.health} if args.health else {}), **({"memory": args.memory} if args.memory else {})}
            if args.out:
                r = ci.write_out(pctl, ctx, text, opts, Path(args.out))
                emit(r, r["text"])
            elif args.yes:
                ctx.actor = who
                name = ci.apply(pctl, ctx, text, opts, who, start=False)["app"]
                r = ci.finish(pctl, ctx, name)
                emit(r, ci.result(name, r))
                return 0 if r.get("state") == "live" else 1
            else:
                pl = ci.propose(pctl, ctx, text, opts)
                emit(ci.public(pl), ci.human(pl) + "\n\n" + ci.next_step(pl))
    except ci.ImportError_ as e:
        raise pctl.PctlError(str(e)) from e


def _hand_over(ctx, args, emit) -> int | None:
    import handover
    import terminal
    if args.undo:
        with pctl.locked(ctx), pctl.locked(ctx, "standby-ship"):
            r = handover.undo(pctl, ctx, args.confirm or "", gone=args.standby_is_gone)
    elif args.plan:
        r = handover.plan(pctl, ctx)
        r["note"] = "\n".join([f"  - {x}" for x in r["steps"]] + [f"  {v}  (of {whose})" for v, whose in r["volumes"].items()] + [f"BLOCKED: {x}" for x in r["blockers"]])
    else:
        r = handover.run(pctl, ctx, args.confirm or "", force=args.force, say=terminal.say)
    handover.standby.standbycare.tell_bridge(pctl, ctx)
    emit(r, r["note"])
    return 1 if not args.undo and not args.plan and not r["taken"] else 0


def cmd_standby(ctx, args, emit, role: str, who: str) -> int | None:
    import services as _svc
    import standby as sb
    try:
        a = args.action
        if a == "status":
            prim = sb.primary_status(pctl, ctx)
            here = sb.standby_status(_svc, pctl, ctx) if sb.INCOMING.is_dir() else None
            lines = []
            if prim.get("paired"):
                lines.append(f"primary: ships to {prim['host']}:{prim['port']}")
                lines += [f"  {k:30} {'ok ' if v['ok'] else 'FAILED'} " + (f"{v['age']} s ago" if v["age"] is not None else "never arrived")
                          + (f" ({v['error'].strip().splitlines()[0][:160]})" if (v.get("error") or "").strip() else "") for k, v in prim["streams"].items()]
            lines += [f"  [{x['severity']}] {x['title']}" for x in prim["findings"]]
            if here:
                hb = here["heartbeat"]
                lines.append("this server took over from another one, and is a server of its own" if (here["promotion"] or {}).get("status") == "done" else
                             f"standby: primary heard from {hb['age']} s ago (version {hb.get('version')})" if hb else
                             "standby: nothing has been received from a primary yet")
                lines += [f"  {k}: follows, " + (f"up to the write of {v['replayed_until']}" if v.get("replayed_until") else "no write since its base backup")
                          + (f", {v['waiting']} segments to go" if v.get("waiting") else "")
                          if v.get("in_recovery") and not v.get("strays") else f"  {k}: does NOT follow" + (f" ({v['why']})" if v.get("why") else "")
                          for k, v in here["services"].items() if not here["promotion"]]
                lines += [f"  {'directory' if v.startswith('/') else 'volume'} {v}" for v in here["volumes"]]
                lines += [f"  not covered: {x}" for x in here["not_covered"]]
                lines += [f"  [{x['severity']}] {x['title']}" for x in here["findings"]]
                pj = here.get("promotion")
                if pj:
                    lines.append(f"  PROMOTION {pj['status']} (generation {pj.get('generation')}, done: "
                                 f"{', '.join(pj.get('done') or []) or 'nothing'})"
                                 + (f"; stopped at {pj['failed']['step']}: {pj['failed']['error']}" if pj.get("failed") else "")
                                 + ("; run promote again to resume" if pj["status"] == "running" else ""))
            emit({"primary": prim, "standby": here}, "\n".join(lines) or
                 "no standby: on this server `pctl standby pair HOST`, on the standby `pctl standby accept`")
        elif a == "pair":
            if not args.host:
                raise pctl.PctlError("usage: pctl standby pair HOST [--port 22]")
            r = sb.pair(pctl, ctx, args.host, args.port)
            emit(r, f"paired with {r['host']}:{r['port']} (host key {r['host_key_fingerprint']})\n"
                    f"on the standby run:\n  {r['on_the_standby']}\nand check: {r['compare']}" + (f"\nNOTE: {r['note']}" if r.get("note") else ""))
        elif a == "accept":
            r = sb.accept(pctl, args.primary_key or "", args.from_addr or "", own=sb.own_work(pctl, ctx))
            emit(r, f"accepting from {r['from']} into {r['incoming']} (this host key: {r['host_key_fingerprint']})\n"
                    + ("" if r["warm"] else f"NOTE: {sb.standbycare.TIMER} did not start: nothing keeps the databases warm until it runs\n")
                    + r["next"])
        elif a == "ship":
            with pctl.locked(ctx, "standby-ship"):
                r = sb.ship(pctl, ctx, force=args.force)
            sb.standbycare.tell_bridge(pctl, ctx)
            emit(r, "nothing is copied: the standby took over (pctl standby status)" if r.get("took_over") else
                 f"shipped {', '.join(r['shipped']) or 'nothing due'}" + (f"; FAILED {', '.join(r['failed'])}" if r["failed"] else "")
                 + ("" if r["heartbeat"] else "; heartbeat FAILED"))
        elif a in ("lease", "fence-command", "unfence"):
            import fencing
            try:
                if a == "lease":
                    v = (args.host or "").strip()
                    if not (v == "off" or v.isdigit()):
                        raise pctl.PctlError("usage: pctl standby lease SECONDS|off (on the primary)")
                    r = fencing.set_lease(pctl, ctx, None if v == "off" else int(v))
                    emit(r, f"lease: {r['lease_seconds'] or 'off'} ({r['note']})")
                elif a == "fence-command":
                    run_ = [] if (args.run or []) == ["off"] else list(args.run or [])
                    r = fencing.set_fence_command(pctl, ctx, run_, args.check)
                    emit(r, "fence command: " + (" ".join(r["fence"]["command"]) if r["fence"] else "none")
                         + (f"\nNOTE: {r['note']}" if r.get("note") else ""))
                else:
                    with pctl.locked(ctx, "standby-ship"):
                        r = fencing.unfence(pctl, ctx, args.confirm or "", gone=args.standby_is_gone)
                    sb.standbycare.tell_bridge(pctl, ctx)
                    emit(r, r["note"])
            except fencing.FenceError as e:
                raise pctl.PctlError(str(e)) from e
        elif a == "hand-over":
            return _hand_over(ctx, args, emit)
        elif a == "unpair":
            import unpair
            with pctl.locked(ctx, "standby-ship"), pctl.locked(ctx, "standby-warm"):          # no copy and no replay meanwhile
                r = unpair.end(pctl, ctx, args.confirm or "", force=args.force)
            sb.standbycare.tell_bridge(pctl, ctx)
            emit(r, r["note"])
        elif a == "warm":
            def follow(rebuild=None):
                with pctl.locked(ctx, "standby-warm"):
                    out = sb.warm(_svc, pctl, ctx, rebuild=rebuild)
                sb.standbycare.tell_bridge(pctl, ctx)
                return out
            r = follow(args.rebuild)
            if sb.waiting():                        # not under the lock: a takeover does not wait for a slow registry, nor do the databases
                with sb.beating(follow):
                    sb.standbycare.fetch_images(pctl, sb.INCOMING, time.time())
            emit(r, "\n".join(f"{k}: {v['state']}" + (f", until {v.get('replayed_until')}" if v.get("replayed_until") else "")
                              + (f" (built again: {v['rebuilt']})" if v.get("rebuilt") else "") + (f": {v['why']}" if v.get("why") else "")
                              for k, v in r.items()) or "nothing to keep warm yet")
            return 1 if any(v["state"] in ("failed", "not in recovery") for v in r.values()) else 0
        else:
            import standbystores
            if args.reason and not args.force:
                raise pctl.PctlError("--reason says why --force is right: give both, or neither")
            if args.plan:
                r = sb.plan_promote(_svc, pctl, ctx, force=args.force)
                emit(r, "\n".join([f"heartbeat {r['heartbeat_age']} s ago; {r['outside']}"] + [f"  - {x}" for x in r["steps"]] +
                                  ["what comes, and how old it is:"] + [f"  {standbystores.line(x)}" for x in r["stores"]] +
                                  [f"BLOCKED: {x}" for x in r["blockers"]] + [f"not covered: {x}" for x in r["not_covered"]]))
            else:
                if args.when_handed_over:
                    import terminal
                    terminal.say(f"waiting for the other server's word: there, sudo {pctl.PRODUCT['cli']} standby hand-over --confirm HAND-OVER")
                    sb.wait_for_word(_svc, pctl, ctx, args.confirm or "")
                with pctl.locked(ctx), pctl.locked(ctx, "standby-warm"):   # no replay while it moves
                    r = sb.promote(_svc, pctl, ctx, args.confirm or "", force=args.force, who=who, reason=args.reason)
                sb.standbycare.tell_bridge(pctl, ctx)
                rd = r["ready"]
                emit(r, "\n".join([f"generation {r['generation']}" + (" (resumed)" if r["resumed"] else "") +
                                   f": promoted {r['promoted']} (fencing: {r.get('fencing')})",
                                   f"  data {'ok' if rd['data'] else 'NO'}, infrastructure "
                                   f"{'ok' if rd['infrastructure'] else 'NO'}, applications "
                                   f"{'ok' if rd['applications'] else 'NO'}, outside: {rd['external']}"]
                                  + ([f"  went past, for {r['override'].get('reason') or 'a reason that was not given'}: {x}" for x in
                                      r["override"]["risks"]] if r.get("override") else [])
                                  + r["steps"] + ["what came, and how old it is:"] + [f"  {standbystores.line(x)}" for x in r["stores"]] + ["next:"] + [f"  {x}" for x in r["next"]]))
                if not r["complete"]:
                    raise pctl.PctlError("the promotion is not complete (see above): run promote again once "
                                         "what failed is fixed")
    except sb.StandbyError as e:
        raise pctl.PctlError(str(e)) from e


def cmd_users(ctx, args, emit, role: str, who: str) -> int | None:
    users_command(args, ctx, role, emit, pctl.caller()[1])


def cmd_api_doc(ctx, args, emit, role: str, who: str) -> int | None:
    import apiv1
    print(json.dumps(apiv1.document(), indent=1, ensure_ascii=False))


def cmd_api_key(ctx, args, emit, role: str, who: str) -> int | None:
    import apikeys
    import console
    import laptop
    try:
        laptops = console.Broker(pctl, None, set()).laptops if args.action != "add" else None          # it knows what each person may do now
        if args.action == "list":
            rows, own = apikeys.listed(ctx), laptops.listed()
            day = lambda t: pctl.iso(t)[:10] if t else "never"  # noqa: E731
            emit({"keys": rows, "laptops": own}, "\n".join(f"{k['id']}  {k['name']:<24} {k['role']:<7} {'ended' if k['ended'] else 'until'} {day(k['exp'])}  last used {day(k['last_used'])}"
                                           + (f"  only {', '.join(sorted(k['apps']))}" if k["apps"] else "") for k in rows)
                 + (f"\n\nlaptops that people let in (docs/laptop.md):\n{laptop.in_words(own, day)}" if own else "")
                 or f"no keys. Make one: sudo {pctl.PRODUCT['cli']} api-key add NAME --role read")
        elif not args.name:
            raise pctl.PctlError(f"pctl api-key {args.action} {'NAME' if args.action == 'add' else 'ID|all'}")
        elif args.action == "add":
            k = apikeys.add(pctl, ctx, args.name, args.role, args.app, args.days, who)
            redaction.ours(k["key"])                                   # said this once: everywhere else it is taken out
            emit(k, f"{k['key']}\n\nthis key is shown once. {k['name']}: {k['role']}{' on ' + ', '.join(sorted(k['apps'])) if k['apps'] else ''}, until {pctl.iso(k['expires'])[:10]}\n"
                    f"take it back: sudo {pctl.PRODUCT['cli']} api-key revoke {k['id']}")
        else:
            n = apikeys.revoke(pctl, ctx, args.name, who) + laptops.end(args.name, who)
            if not n:
                raise pctl.PctlError(f"no key {args.name!r} (pctl api-key list)")
            emit({"revoked": n}, f"{n} key{'s' if n > 1 else ''} revoked: counts no more from now on")
    except apikeys.BadKey as e:
        raise pctl.PctlError(str(e)) from e


def cmd_catalog(ctx, args, emit, role: str, who: str) -> int | None:
    import catalog
    try:
        if args.action != "list" and pctl.ROLES[role] < pctl.ROLES["admin"]:
            raise pctl.PctlError(f"pctl catalog {args.action} needs the admin role")
        if args.action != "list" and not args.id:
            raise pctl.PctlError(f"pctl catalog {args.action} ID (pctl catalog lists them)")
        if args.action == "fetch":
            r = catalog.fetch(ctx, args.id)
            emit(r, f"{args.id}: {pctl.fmt_bytes(r['size'])} verified and stored as {r['image']}\n"
                    f"next: sudo pctl catalog launch {args.id}")
        elif args.action == "launch" and args.id == "welcome":       # made here, not fetched: a trial's first app
            import trial
            r = trial.welcome(pctl, ctx, who)
            emit(r, f"welcome: {'committed ' + r['commit'][:12] + ' and deploying' if r['changed'] else 'there already'}\n  host: {r['host']}")
        elif args.action == "launch":
            import onboarding as ob
            e = catalog.entry(args.id)
            name = args.name or args.id
            opts = {"name": name, "environments": ["production"], "private": not args.public,
                    **({"hosts": {"production": [args.host.strip().lower()]}} if args.host else {})}
            ctx.actor = who
            r = ob.apply(pctl, ctx, catalog.analysis(e), opts, {}, who)
            emit(r, f"{name}: committed {r['commit'][:12]} and deploying (unit {r['unit']})\n"
                    f"  host: {', '.join(r['hosts'].get('production') or [])}\n"
                    + ("  private: open it from Bridge (the app's 'Open private app' button)\n" if not args.public else "")
                    + f"  first step: {e['first_step']}")
        else:
            r = catalog.status(ctx)
            rows = [f"{a['id']:<14} {a['state']:<12} {a['title']} {a['version']} ({a['license']}): {a['about']}"
                    for a in r["apps"]]
            emit(r, "\n".join(rows + ["", "fetch: sudo pctl catalog fetch ID    launch: sudo pctl catalog launch ID"]))
    except (catalog.CatalogError, __import__("trial").TrialError) as e:
        raise pctl.PctlError(str(e)) from e


def cmd_setup(ctx, args, emit, role: str, who: str) -> int | None:
    import appsettings
    import standalone
    import trial
    try:
        if args.apply or args.move_signer:
            if pctl.ROLES[role] < pctl.ROLES["admin"]:
                raise pctl.PctlError("pctl setup --apply needs the admin role")
            r = (trial.move(pctl, ctx, pctl.CONF_PATH, args.domain, who, anyway=args.yes) if args.domain else
                 standalone.apply(pctl, ctx, pctl.CONF_PATH, only="signer" if args.move_signer else None))
        elif args.domain:
            r = trial.plan(pctl, ctx, args.domain)
        else:
            r = standalone.plan(pctl, ctx, pctl.CONF_PATH)
    except (standalone.SetupError, trial.TrialError, appsettings.SettingsError) as e:
        raise pctl.PctlError(str(e)) from e
    emit(r, (trial if args.domain else standalone).human(r))


def cmd_broker_access(ctx, args, emit, role: str, who: str) -> int | None:
    # root's files the broker's own user may reach
    import brokeraccess as ba
    if pctl.in_broker():
        raise pctl.PctlError("pctl broker-access runs as root, outside the broker")
    if args.action == "apply":
        r = ba.apply(ctx)
        # the doctor (Bridge's too) reads root's record of what the broker lacks, kept for an hour: up to
        # 0.23.0 it went on naming what this had just set right
        with contextlib.suppress(OSError):
            ba.record(ctx, pctl.write_atomic, pctl.now(), every=0)
        emit(r, r.get("why") or f"broker-access: {r['changed']} entries set"
                + (f"; no ACLs on {', '.join(r['unsupported'])}" if r["unsupported"] else ""))
    else:
        miss = ba.check(ctx)
        emit({"group": ba.gid(), "missing": miss},
             f"broker-access: no group {ba.USER}" if ba.gid() is None else
             "broker-access: the broker reaches everything it is given" if not miss else
             "\n".join(f"{m['path']}: needs {m['needs']} ({m['why']})" for m in miss))
        return 1 if miss else 0


def cmd_image_gc(ctx, args, emit, role: str, who: str) -> int | None:
    # images no release, rollback target or upload needs
    import imagegc
    caches: dict = {}
    try:
        if args.settle:
            r = imagegc.settle(pctl, ctx)
        else:
            if args.apply and not args.repository:      # the daily run also keeps the build caches in their limits
                import builder as bd
                caches = bd.tidy_caches(pctl, ctx)
            r = imagegc.collect(pctl, ctx, apply=args.apply, grace_days=args.grace_days,
                                only=set(args.repository) if args.repository else None)
            if caches:
                r["build_caches"] = caches
    except imagegc.GcError as e:
        raise pctl.PctlError(f"image-gc: {e}") from e
    emit(r, imagegc.said(r, "settle" if args.settle else "apply" if args.apply else "plan", caches))


def cmd_scan(ctx, args, emit, role: str, who: str) -> int | None:
    # known faults in the images that run here (docs/image-scan.md)
    import imagescan
    if args.accept:
        d = imagescan.accept(pctl, ctx, args.accept, args.reason, args.days, who)
    elif args.now or args.timer:
        if args.timer and not imagescan.due(pctl, ctx):
            return 0
        try:
            d = imagescan.run(pctl, ctx, args.app)
        except BlockingIOError:
            raise pctl.PctlError("a scan is running already") from None
    else:
        d = imagescan.load(pctl, ctx)
    if not args.timer:                      # its event says it in the journal
        emit(d, imagescan.words(d, args.app, ctx.p.get("image_scan") is True))
    return 1 if d.get("error") or imagescan.failed(d) else 0


def cmd_image_signatures(ctx, args, emit, role: str, who: str) -> int | None:
    # whose signature an image from outside needs (docs/image-signatures.md)
    import imagecheck
    import imagetrust
    if args.from_ and not args.fetch:
        raise pctl.PctlError("--from says where an app's image is from: pctl image-signatures --fetch APP --from REFERENCE")
    try:
        d = imagecheck.again(pctl, ctx, args.fetch, args.from_) if args.fetch else imagecheck.table(pctl, ctx)
    except imagetrust.SignError as e:
        raise pctl.PctlError(f"image-signatures: {e}") from e
    emit(d, imagecheck.words(d))
    return 0 if d["ok"] else 1


def cmd_integrations(ctx, args, emit, role: str, who: str) -> int | None:
    import integrations as ig
    if args.action == "list":
        emit(ig.overview(ctx, pctl.backups_judged(ctx)))
    elif pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError("changing or probing integrations needs the admin role")
    elif args.action == "rekey":         # bootstrap: the store to its own identity
        if pctl.in_broker():
            raise pctl.PctlError("pctl integrations rekey runs as root, outside the broker")
        r = ig.rekey(ctx)
        emit(r, r.get("skipped") or f"integrations: {len(r['rekeyed'])} re-encrypted to the store's own key, "
                f"{len(r['kept'])} already, {len(r['unreadable'])} unreadable")
    elif not args.provider and args.action not in ("verify-lock", "rekey"):
        raise pctl.PctlError(f"which provider? one of: {', '.join(ig.PROVIDERS)}")
    elif args.action == "check":
        try:
            emit(r := ig.check(pctl, ctx, args.provider))
            return 0 if r["status"] == "connected" else 1
        except ValueError as e:              # R2 is root's (backup.env), an unknown or unconnected provider
            raise pctl.PctlError(str(e)) from None
    elif args.action == "verify-lock":    # root, with backup.env's key; then the Cloudflare token's reach
        pctl.backup_lock_check(ctx)
        judged = pctl.backups_judged(ctx)
        ig.unlock_check(pctl, ctx, judged.get("target"))
        emit(next(p for p in ig.overview(ctx, judged)["providers"] if p["id"] == "r2")["status"] or {})
    elif args.action == "disconnect":
        try:
            emit(ig.disconnect(ctx, args.provider, pctl.caller()[1]))
        except ValueError as e:              # unknown, or not connected
            raise pctl.PctlError(str(e)) from None
    else:   # secrets never on the command line (auditd records argv): JSON on stdin
        if sys.stdin.isatty():
            raise pctl.PctlError("pipe the fields as JSON on stdin, or connect from Bridge > Integrations")
        try:
            import ask
            res = ask.connected(ctx, args.provider, ig.connect(pctl, ctx, args.provider, json.loads(sys.stdin.read(65536) or "{}"),
                                                               pctl.caller()[1]))
            emit(res)
            return 0 if res.get("saved", True) else 1       # refused by the provider: not a success to a script
        except ValueError as e:
            raise pctl.PctlError(str(e)) from None


def cmd_export(ctx, args, emit, role: str, who: str) -> int | None:
    import export as _export
    try:
        if args.check:
            info = _export.check(Path(args.check), Path(ctx.p["age_identity"]))
            emit({"path": args.check, "ok": True, "host": info["host"], "created": info["created"], "files": len(info["files"]), "failed": info.get("failed") or [],
                  "skipped": info.get("skipped") or []}, _export.checked)
            return 0
        res = _export.export(pctl, ctx, args.to, volumes=not args.no_volumes, pause_s=max(0, args.pause))
        emit(res, _export.words)
        return 0 if res["ok"] else 1
    except _export.ExportError as e:
        raise pctl.PctlError(str(e)) from e


def cmd_upgrade_list(ctx, args, emit, role: str, who: str) -> int | None:
    import upgradelist
    import upgradepoints
    if args.back_to:
        import wayback
        d = wayback.look(pctl, ctx, args.back_to)
        emit(d, wayback.words(d) if args.look else wayback.words)        # the installer reads it out where there is no terminal
        return 1 if d["rows"] else 0
    d = upgradelist.done(pctl, ctx, args.done, args.where, who) if args.done else \
        upgradelist.make(pctl, ctx, args.from_, keep=role == "admin" and not args.look and not pctl.in_broker())
    emit(d, upgradelist.words(d) if args.look else upgradelist.words)        # the installer reads it out where there is no terminal
    return 1 if upgradepoints.waiting(d["rows"]) else 0


def cmd_recovery_kit(ctx, args, emit, role: str, who: str) -> int | None:
    if args.confirm:
        import recoverykit
        emit(recoverykit.confirm(pctl, ctx, args.confirm))
    else:
        emit(pctl.recovery_kit(ctx, args.to, args.passphrase, args.out, args.drill))


def cmd_recovery(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action == "files":
        import filesback
        if args.put_back or args.new:
            if not args.point or args.to or args.new and (args.put_back or args.from_):
                raise pctl.PctlError("pctl recovery files APP/ENV/VOLUME --put-back [--from POINT], or --new")
            res = filesback.put_back(pctl, ctx, args.point, args.from_, who) if args.put_back else filesback.make_new(pctl, ctx, args.point, who)
            emit(res, filesback.said(res, pctl.fmt_bytes))
            return 0
        if bool(args.point) != bool(args.to):
            raise pctl.PctlError("pctl recovery files NAME --to /a/new/directory" + ("" if args.to else ": where to?"),
                                 hint="pctl recovery files   names what there is")
        res = filesback.take(pctl, ctx, args.point, args.to, args.from_, who) if args.point else filesback.listed(pctl, ctx, args.from_)
        emit(res, filesback.said(res, pctl.fmt_bytes))
        return 0
    if args.action == "images":
        import imagesback
        if args.point or args.to or args.put_back or args.new:
            raise pctl.PctlError("pctl recovery images [--from POINT]")
        res = imagesback.bring(pctl, ctx, args.from_, who)
        emit(res, imagesback.said(res))
        return 1 if res["nowhere"] else 0
    import hostrestore
    res, text, rc = hostrestore.command(pctl, ctx, args)
    emit(res, text)
    return rc


def cmd_automation(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action == "status":
        emit(pctl.automation(ctx), plainwords.automation)
    else:
        if pctl.ROLES[role] < pctl.ROLES["admin"]:
            raise pctl.PctlError("pausing or resuming background jobs needs the admin role")
        if not args.job:
            raise pctl.PctlError(f"which job? one of: {', '.join(pctl.AUTOMATION_JOBS)}")
        emit(pctl.automation_set(ctx, args.job, args.action == "pause", args.reason), plainwords.automation)


def cmd_backup(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action == "facts":
        # root's record of the backups, for Bridge; no lock:
        emit(pctl.record_backup_facts(ctx))              # a backup running meanwhile writes it again when it ends
    elif args.action == "status":
        # they change nothing: no wait for a running backup
        emit(pctl.backup_status(ctx), plainwords.backups)
    elif args.action == "recovery":
        emit(pctl.recovery_overview(ctx), plainwords.recovery)
    elif args.action == "lock-rules":
        emit(pctl.lock_rules(dt.date.today(), args.months, args.lock_days))
    elif args.action == "note-drill":
        import recovery
        if not args.result:
            raise pctl.PctlError("pctl backup note-drill --result FILE")
        emit(recovery.note_drill(pctl, ctx, args.result))
    elif args.action in ("run", "verify") and args.if_configured \
            and not Path(ctx.p["backup_env"]).exists():
        # a new install has no backup target until its owner sets one: the nightly unit then has nothing to do,
        # and the doctor says "Backups are not configured" (medium). It used to fail every night, which the
        # doctor and the owner's alerts called a failed job (high) (0.23.0 gate r3)
        pctl.log("info", "backups are not configured: nothing to do", backup_env=ctx.p["backup_env"])
        emit({"skipped": "backups are not configured", "backup_env": ctx.p["backup_env"]})
    elif args.action == "run" and (fence := pctl.fenced_now(ctx)):
        # the server that took over backs up to the same place: a night of this one's older data would be the newest point there
        pctl.log("info", "this server is fenced: nothing is backed up", why=fence.get("why"))
        emit({"skipped": f"this server is fenced: {fence.get('why')}"})
    else:
        with pctl.locked(ctx, "backup"):
            if args.action == "verify-lock":       # what tonight's backup checks, now
                rec = pctl.backup_lock_check(ctx)
                emit(rec or {"skipped": "deletion protection is checked for monthly repositories on S3 only: R2 at "
                                        "the bucket's root, or Object Lock (docs/runbooks/backup-restore.md)"})
                return 0 if rec and rec["state"] == "granted" else 1
            elif args.action == "run":
                if not args.verify:
                    emit(pctl.backup_run(ctx))
                else:                    # the nightly unit: the check runs after an incomplete run too, and
                    try:                 # the error of the run is what the command ends with
                        res = pctl.backup_run(ctx)
                    except pctl.PctlError:
                        if ((pctl.backup_record(ctx).get("run") or {}).get("status")) != "failed":
                            pctl.backup_verify(ctx)
                        raise
                    v = pctl.backup_verify(ctx)
                    emit({**res, "verify": v})
                    return 0 if v["ok"] else 1
            elif args.action == "verify":
                v = pctl.backup_verify(ctx, whole=args.all_data)
                emit(v)
                return 0 if v["ok"] else 1
            else:
                res = pctl.backup_restore_test(ctx)
                emit(res)
                return 0 if res["ok"] else 1


def cmd_metrics(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action == "export":
        import openmetrics
        sys.stdout.write(openmetrics.build(pctl, ctx))
    else:
        import samples
        rows = samples.collect(pctl, ctx)
        import aside
        with aside.part(pctl, ctx, "the metrics for Prometheus"):       # openmetrics.py: /run/paas-metrics/paas.prom
            import openmetrics
            openmetrics.write(pctl, ctx)
        with aside.part(pctl, ctx, "the apps' objectives"):              # what they promise their visitors, and whether they keep it
            import objectives
            objectives.look(pctl, ctx)
        with aside.part(pctl, ctx, "the channels' key exchange"):        # asked on the wire once a day, for Bridge
            import farends
            farends.record(pctl, ctx)
        if ctx.p.get("usage") is True:
            with aside.part(pctl, ctx, "what each app used"):
                import usage
                usage.tick(pctl, ctx)
                usage.send(pctl, ctx)
        if ctx.p.get("otlp_url"):
            with aside.part(pctl, ctx, "what is sent to your collector"):
                import telemetry
                telemetry.run(pctl, ctx)
        with aside.part(pctl, ctx, "the look from outside"):             # every 10 min
            pctl.external_watch(ctx)
        with aside.part(pctl, ctx, "the network check"):                 # firewall, exposure, egress
            pctl.network_intel(ctx)
        with aside.part(pctl, ctx, "the comparison with Git"):           # drift, where it can render as 'nobody' (5 min)
            pctl.drift_cached(ctx, 300) if ctx.repo.exists() else None
        with aside.part(pctl, ctx, "the security audit"):                # where the firewall can be read
            pctl.audit_cached(ctx, 600)
        with aside.part(pctl, ctx, "the situation briefing"):            # the one the console serves (5 min)
            pctl.situation_brief(ctx, refresh_after=270)
        with aside.part(pctl, ctx, "how the other servers are"):             # those of this Bridge, every 5 min (docs/servers.md)
            import servers
            servers.look_when_due(pctl, ctx)
        emit({"rows": rows})


def cmd_watch(ctx, args, emit, role: str, who: str) -> int | None:
    res = pctl.external_watch(ctx, force=args.now)
    emit(res, "\n".join(f"{'ok ' if r.get('ok') else 'BAD'} {r['host']:32} {r.get('status', '-')!s:>4} "
                         f"{r.get('ms', '-')!s:>5} ms  cert {r.get('cert_days', '-')} d  {'; '.join(r['problems'])}"
                         for r in res.get("results", [])) or "no public hostnames to watch")


def cmd_host(ctx, args, emit, role: str, who: str) -> int | None:
    prof = not args.measure and pctl.host_profile(ctx) or pctl.host_profile(ctx, measure=True)
    ch = prof["character"]
    m = ch["memory"]
    budget = pctl.parse_size(ctx.p["memory_budget"]) // (1 << 20)
    f = prof["facts"]
    d = f.get("disk") or {}
    svc_diff = []
    import services as _svc
    for sv in _svc.all_services(ctx):
        if sv["kind"] == "postgres" and (sv.get("planner") or {}) != prof["pg_hints"]:
            svc_diff.append(sv["name"])
    txt = [f"host: {f['vcpus']} vCPU {f['cpu_model']}, {m['total_mb']} MB, {d.get('device')} {d.get('driver')} "
           f"({d.get('queues')} queues, {d.get('size_gib')} GiB), kernel {f['kernel']} - profiled {prof['ts']}",
           f"  storage: {ch['storage']} - QD1 {prof['read_qd1']['iops']} IOPS (p50 {prof['read_qd1']['p50_ms']} ms), "
           f"16 readers {prof['read_parallel']['iops']} IOPS ({ch['queue_scaling']}x)",
           f"  durability: {ch['durable_commit']}",
           f"  cpu: {ch['cpu']}",
           f"  memory: safe app budget {m['safe_budget_mb']} MB = {m['total_mb']} total - {m['platform_mb']} platform - "
           f"{m.get('other_workloads_mb', 0)} other workloads - "
           f"{m['page_cache_floor_mb']} page cache - {m['jobs_headroom_mb']} jobs - {m['kernel_margin_mb']} kernel; configured {budget} MB",
           f"  postgres planner (new services): {prof['pg_hints']}" + (f"; differs on: {', '.join(svc_diff)}" if svc_diff else "")]
    if prof.get("changed_from"):
        txt.append(f"  changed since {prof['changed_from']['ts']}: " + "; ".join(prof["changed_from"]["changes"]))
    if open_ := [f"{k}: {v}" for k, v in (f.get("cpu_vulnerabilities_reported") or {}).items() if v.startswith("Vulnerable")]:
        txt.append("  cpu vulnerabilities reported by the guest kernel: " + "; ".join(open_))
    emit(prof, "\n".join(txt))


def cmd_net(ctx, args, emit, role: str, who: str) -> int | None:
    import netintel
    res = pctl.network_intel(ctx, force=True, probe=args.probe)
    txt = [netintel.summary(res["snapshot"])]
    for fam, r in ((res.get("probe") or {}).get("families") or {}).items():
        hs = r.get("https") or {}
        txt.append(f"  probe IPv{fam}: gateway {'ok' if (r.get('gateway_ping') or {}).get('ok') else 'NO'} · "
                   f"dns {sum(1 for d in r.get('dns', []) if d['ok'])}/{len(r.get('dns', []))} · "
                   f"https {'ok ' + str(hs.get('tls_ms')) + ' ms' if hs.get('ok') else 'FAIL ' + str(hs.get('error'))} · "
                   f"1500-byte packets {'pass' if (r.get('full_size_packets') or {}).get('ok') else 'LOST'} · src {r.get('source_address')}")
    if res.get("probe") and not args.probe:
        txt.append(f"  (probed at {res.get('probe_ts')}; now: pctl net --probe)")
    if (res.get("probe") or {}).get("dependencies"):
        txt.append(netintel.dependency_summary(res["probe"]["dependencies"]))
    txt += [f"  [{x['severity']}] {x['title']}: {x['detail']} -> {x['next']}" for x in res["findings"]] or ["  no findings"]
    emit(res, "\n".join(txt))
    return 1 if any(x["severity"] in ("critical", "high") for x in res["findings"]) else 0


def cmd_dashboard(ctx, args, emit, role: str, who: str) -> int | None:
    emit({"written": str(pctl.dashboard(ctx))})


def cmd_mcp(ctx, args, emit, role: str, who: str) -> int | None:
    if not args.words:
        return mcptools.serve(pctl, ctx, role)
    r = mcptools.remote_command(pctl, ctx, args, role, who)
    emit(r, mcp_remote_human(r))


def cmd_console(ctx, args, emit, role: str, who: str) -> int | None:
    import console
    if args.list or args.revoke:
        if pctl.ROLES[role] < pctl.ROLES["admin"]:
            raise pctl.PctlError("listing or revoking sessions needs the admin role")
        if args.revoke:
            n = console.revoke_tokens(ctx.run, args.revoke)
            if not n and args.revoke != "all":
                raise pctl.PctlError(f"no session {args.revoke!r}: nothing was ended", hint="pctl console --list")
            ctx.event("console.revoked", sessions=n, which=args.revoke)
            emit({"revoked": n}); return 0
        emit(console.list_tokens(ctx.run)); return 0
    if pctl.ROLES[role] < pctl.ROLES[args.role]:
        raise pctl.PctlError(f"a {args.role} console session needs the {args.role} role")
    tok = console.mint_token(ctx.run, args.role)
    ctx.event("console.session", role=args.role)
    lp = args.local_port or args.port
    alt = 17070 if lp == 7070 else lp + 10000
    print(f"{PRODUCT['console']} for {instance_identity(ctx.p)['name']} ({args.role} session, valid 12 h). On your computer, open a tunnel and keep it open:\n"
          f"  ssh -N -L {lp}:127.0.0.1:{args.port} <user>@<this-host>\n"
          f"Then open:\n  http://127.0.0.1:{lp}/#k={tok}\n"
          f"If ssh says 'cannot listen to port: {lp}' (taken or reserved on your computer, common on Windows),\n"
          f"use another local port, e.g. -L {alt}:127.0.0.1:{args.port}, and open http://127.0.0.1:{alt}/#k=... instead.")


def cmd_serve(ctx, args, emit, role: str, who: str) -> int | None:
    import console, intel
    cdir = pctl.LIB_DIR.parent / "console"
    hosts = {f"127.0.0.1:{args.port}", f"localhost:{args.port}"} | set(ctx.p.get("console_hosts", []))
    return console.serve(pctl, intel, port=args.port, idle=args.idle, console_dir=cdir, allowed_hosts=hosts)


def cmd_broker(ctx, args, emit, role: str, who: str) -> int | None:
    # root half of the console (paas-console-broker.service); the front is unprivileged
    import console, intel
    return console.serve_broker(pctl, intel, idle=args.idle,
                                allowed_hosts=set(ctx.p.get("console_hosts", [])))


def cmd_actions(ctx, args, emit, role: str, who: str) -> int | None:
    emit(pctl.list_actions(ctx), "\n".join(f"{a['id']}  {a['kind']} {a['app']}/{a['env']}  requested by {a['by']}  "
                                       f"{int(pctl.ACTION_TTL - (pctl.now() - a['ts']))}s left" for a in pctl.list_actions(ctx)) or "no pending actions")


def cmd_confirm(ctx, args, emit, role: str, who: str) -> int | None:
    with pctl.locked(ctx):
        emit(pctl.confirm_action(ctx, args.id))
