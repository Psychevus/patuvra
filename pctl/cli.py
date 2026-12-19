"""The command line: its arguments and help, and the dispatch from a parsed command to the platform's functions in
pctl.py. Nothing here keeps state or touches the system by itself: every action goes through the pctl module, so
that pctl.py stays the one place that does things (and tests can replace its functions). Who may run a command is
decided in roles.py before main() dispatches it. pctl.py keeps main(), build_parser() and the other names that
used to live there."""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import secrets as _secrets
import shutil
import signal
import sys
import time
import tomllib
from pathlib import Path

from product import PRODUCT, instance as instance_identity
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

pctl = None   # the pctl module (whichever name it was loaded under), set by bind() before anything here runs


def bind(module) -> None:
    global pctl
    pctl = module


def build_command(args, ctx: Ctx, role: str, mod, server: dict, emit) -> None:
    """pctl build: the builds of apps with [autodeploy] build = "server" (builder.py)."""
    import builder as bd
    if args.action == "status":
        st = bd.status(mod, ctx, sorted(server))
        emit(st, bd.human(st))
    elif args.action == "log":
        print(pctl.redact(bd.read_log(ctx, args.app, args.sha)))
    elif args.action == "recipe":
        cfg = server.get(args.app) or pctl.try_build_config(args.app, pctl.load_paas(ctx.repo, args.app), None)
        if args.eject and pctl.ROLES[role] < pctl.ROLES["admin"]:
            raise pctl.PctlError("pctl build recipe --eject writes files on this server: it needs the admin role "
                            "(without --eject the files are printed)")
        r = bd.recipe_for(ctx, args.app, cfg, args.ref)
        if args.eject:
            r["written"] = bd.write_eject(r, Path(args.eject))
        emit(r, bd.human_recipe(r) + (f"\nWritten: {', '.join(r['written'])}" if args.eject else ""))
    elif args.action == "setup" and pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError("preparing builds on this server (the build VM, or containers) needs the admin role")
    elif pctl.ROLES[role] < pctl.ROLES["deploy"]:
        raise pctl.PctlError(f"pctl build {args.action} needs the deploy role")
    elif args.action == "setup":
        emit(bd.setup(mod, ctx, refresh=args.refresh, log=lambda s: print(s, file=sys.stderr)))
    elif args.action == "work":
        emit(bd.work(mod, ctx, log=lambda s: print(s, file=sys.stderr)))
    elif args.action == "stop":
        bd.stop(ctx)
        emit({"stopped": True})
    elif args.action == "reset-cache":
        emit(bd.reset_cache(ctx, args.app))
    else:
        cfg = server.get(args.app)
        if cfg is None or args.dockerfile:          # try a server build before switching the app over
            cfg = pctl.try_build_config(args.app, pctl.load_paas(ctx.repo, args.app), args.dockerfile)
        rec = bd.run_once(mod, ctx, args.app, cfg, args.ref or cfg["branch"], log=lambda s: print(s, file=sys.stderr))
        emit(rec)
        if rec.get("state") != "ok":                # a failed try is a failed command, for scripts and CI alike
            raise SystemExit(1)


def users_command(args, ctx: Ctx, role: str, emit, who: str) -> None:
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


def repo_command(args, ctx: Ctx, role: str, emit) -> None:
    """pctl repo: an app's repository on any Git host, its deploy key and the SSH host keys this server trusts."""
    import autodeploy as ad
    import gitrepo as gr
    if args.action != "check" and pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError(f"pctl repo {args.action} needs the admin role")
    if args.action != "trust" and not pctl.NAME_RE.match(args.target):
        raise pctl.PctlError(f"invalid app name {args.target!r}")

    def configured(app: str) -> dict | None:
        with contextlib.suppress(pctl.PctlError, ad.AutodeployError):
            raw = (pctl.load_paas(ctx.repo, app).get("autodeploy") or {})
            return gr.parse(str(raw.get("repo", "")), raw.get("forge")) if raw.get("repo") else None
        return None
    try:
        if args.action == "connect":
            if not args.url:
                raise pctl.PctlError("pctl repo connect APP URL")
            r = gr.inspect(ctx, args.target, args.url, args.fingerprint)
            ctx.event("repo.connect", app=args.target, repo=r["repo"]["name"], state=r["state"])
            lines = [f"{r['repo']['name']} ({r['forge_name']}, {r['repo']['transport']})"]
            if r.get("key"):
                lines += [f"deploy key of {args.target}: {r['key']['fingerprint']}{' (new)' if r['key']['made'] else ''}",
                          f"  {r['key']['public_key']}"]
            if r["state"] == "host":
                lines += [f"this server does not know {r['host_key']} yet. Compare with what its admin publishes:",
                          *[f"  {k['type']:<22} {k['fingerprint']}" for k in r["keys"]],
                          f"then: pctl repo connect {args.target} {args.url} --fingerprint SHA256:..."]
            elif r["state"] == "key":
                lines += [f"not readable yet: {r['error']}", r["key"]["how"]] + \
                         ([f"  {r['key']['add_url']}"] if r["key"]["add_url"] else []) + \
                         [f"then: pctl repo connect {args.target} {args.url}"]
            else:
                lines += [f"readable: default branch {r.get('default_branch') or '?'}, "
                          f"{len(r.get('branches') or [])} branches",
                          f'[autodeploy] repo = "{r["repo"]["url"]}", build = "server"']
            emit(r, "\n".join(lines))
            if r["state"] != "ok":
                raise SystemExit(1)
        elif args.action == "key":
            k = gr.ensure_key(ctx, args.target, rotate=args.rotate)
            rp = configured(args.target)
            if k["made"]:
                ctx.event("repo.key_made", app=args.target, fingerprint=k["fingerprint"], rotated=bool(args.rotate))
            emit({**k, **({"add_url": gr.add_key_url(rp), "how": gr.how_to_add(rp)} if rp else {})},
                 f"{k['public_key']}\n{k['fingerprint']}{' (new)' if k['made'] else ''}"
                 + (f"\n{gr.how_to_add(rp)}" + (f"\n  {gr.add_key_url(rp)}" if gr.add_key_url(rp) else "") if rp else ""))
        elif args.action == "forget-key":
            gone = gr.remove_key(ctx, args.target)
            if gone:
                ctx.event("repo.key_removed", app=args.target)
            emit({"removed": gone}, f"{args.target}: deploy key {'removed' if gone else 'not found'}"
                                    + (": remove it from the repository too" if gone else ""))
        elif args.action == "trust":
            try:
                r = gr.trust(ctx, args.target, args.port, args.fingerprint)
            except gr.RepoError as e:
                raise pctl.PctlError(str(e)) from e
            ctx.event("repo.host_trusted", host=r["host"], fingerprints=r["fingerprints"], how=r["how"])
            emit(r, f"{r['host']}: trusted ({r['how']}): {', '.join(r['fingerprints'])}")
        else:
            rp = configured(args.target)
            if not rp:
                raise pctl.PctlError(f"{args.target} has no [autodeploy] repo")
            gr.ready(ctx, rp)
            r = {"app": args.target, "repo": rp["name"], **gr.heads(ctx, rp, args.target)}
            emit(r, f"{rp['name']}: readable, default branch {r['default_branch'] or '?'}, "
                    f"{len(r['branches'])} branches")
    except gr.RepoError as e:
        raise pctl.PctlError(str(e)) from e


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


HELP = {
    "version": "show versions",
    "status": "health, releases and memory of every app environment",
    "plan": "dry run: what reconcile would change, with risk scores (no side effects)",
    "deploy": "deploy what Git says for one app environment (health-gated blue/green)",
    "rollback": "switch back to a previously healthy release (works offline)",
    "approve": "approve a release that is waiting because of its risk score",
    "reconcile": "converge every app environment to the latest signed commit",
    "releases": "release history of one app environment",
    "diff": "compare two releases (default: previous -> live)",
    "logs": "recent logs of one service (secrets redacted)",
    "events": "unified audit trail of deploys, rollbacks, failures, backups; export --since T [--until T] [--out FILE]: from the journal, with who sent each event, compared with the events file (admin)",
    "doctor": "diagnose the platform: observations, likely causes, next steps",
    "situation": "what changed, why, what is affected, what could fail next, what to do, can I recover",
    "explain": "explain the last failed deploy of an app environment and how to recover",
    "signals": "golden signals (traffic, 5xx rate, latency) per release from proxy logs",
    "drift": "differences between Git desired state and what is running",
    "audit": "security audit: exposure, privileges, unmanaged containers, plaintext secrets",
    "capacity": "memory budget, commitments and growth forecast",
    "validate": "check an app manifest against the platform policy",
    "init": f"detect a project's framework and generate {PRODUCT['name']} manifests (no root needed)",
    "standby": "a warm standby server: pair and ship (on this server), accept, warm, status and promote (on the standby)",
    "env": "clone an app environment: the same settings under new host names, private by default; --secrets copy and --data copy its secrets and its databases and volumes (once, when the clone's first release creates them)",
    "convert": "read another platform's deploy file (fly.toml, render.yaml, app.json + Procfile, Kamal, Railway, netlify.toml) and show what it becomes here (no root needed; Launch uses it too)",
    "console": f"open the {PRODUCT['console']} console (prints a one-time link)",
    "serve": "run the console API server in one process (tests and development)",
    "broker": "run the root half of the console (paas-console-broker.socket; the HTTP front is unprivileged)",
    "routes": "refresh: re-address the releases being served after container restarts (paas-routes.service)",
    "watch": "outside-in check of public hostnames (DNS, HTTPS, certificate, provider failures)",
    "host": "what this machine really does: measured storage, flush latency, CPU, a safe memory budget (--measure)",
    "net": "network per address family: addresses, gateways, firewall parity, what is reachable (--probe: egress tests)",
    "service": "stateful services: list | show | create KIND NAME | backup | drill | start | stop | delete | resize NAME | check",
    "destroy": "remove an app environment (keeps volumes unless --purge-volumes)",
    "watchdog": "policy-driven self-healing pass (timer)",
    "boot": "restore edge and active releases after a host start",
    "edge": "start/reload the edge proxy",
    "backup": "encrypted backups: status | run | verify | restore-test | recovery | facts (root's record for Bridge)",
    "metrics": "collect a metrics sample (timer) | export (print the Prometheus/OpenMetrics snapshot)",
    "domain": "platform domain: status | plan | apply | verify  [--domain D] [--email owner@...] (plan/apply/verify: admin)",
    "access": "private access to Bridge: status | enable --host bridge.D | add DEVICE [--pubkey K] [--role R] | psk DEVICE | remove DEVICE | web setup|status|off"
              " | devices | dns | tls | disable  (WireGuard; SSH always works; changes: admin)",
    "vault": "experimental encrypted off-site copy in a private Telegram channel: status | connect | recipient add KEY | push | check"
             " | proof LINE | challenge [verify CODE] | package | cleanup",
    "crypto": "cryptographic posture per channel, measured on this host: post-quantum hybrid, symmetric, classical (docs/crypto.md)",
    "context": "one typed document for agents and new sessions: state, gaps, findings, trust, recovery, agent contract",
    "readiness": "production readiness from verified facts, with the next action for each gap",
    "guide": "getting started: what is set up on this server and the one next step (changes nothing)",
    "report": "this server's kind, versions and health counts for a bug or beta report, without names or addresses",
    "canary": "evidence-gated canaries (strategy = \"canary\"): status [APP] | promote APP ENV | abort APP ENV [--reason]",
    "release-step": "a release command that was cut off half way: status | rerun (run it again) | done (it completed)",
    "docker-guard": "the policy proxy in front of the Docker socket: status (refusals) | check (existing containers it would refuse) | serve",
    "registry-fence": "the image registry answers root and the intake only: status | apply (admin, also at boot) | remove (admin)",
    "bridge": "Bridge's changes to what runs and to the data (rollback, canary, confirmed requests, backups, services, vault push), started by its broker as root units",
    "hostctl": "the broker's only way to systemd: serve (paas-hostctl.socket; checks every systemctl/systemd-run)",
    "jobs": "scheduled jobs of live releases ([jobs.NAME] in paas.toml): list [APP] | history APP ENV JOB [-n N] | run APP ENV JOB"
            " (deploy) | tick (the timer, admin)",
    "notify": "where failures and approvals are sent (notify_url); --set URL, --off, --test (admin to change or test)",
    "ask": "Ask Bridge: status, engine cloud|off (admin), or ask a question (connect a provider in Integrations first)",
    "config": "server settings Bridge may change (memory budget, limits, risk gate, builds): show | set KEY=VALUE ... (set: admin)",
    "users": "people who sign in on the web sign-in address: list | invite EMAIL [--role R] [--days N] | role WHO ROLE | apps WHO [APP=read|deploy ...] | disable|enable|remove WHO | reset WHO | set WHO [--email E] [--name N] | revoke-invite ID | sso [status|set|off] (all but list: admin)",
    "repo": "where an app's code comes from: connect APP URL [--fingerprint FP] | key APP [--rotate] | check APP | trust HOST [--port N] [--fingerprint FP] | forget-key APP (all but check: admin)",
    "catalog": "ready-made apps: list | fetch ID (verified copy into this server's registry) | launch ID --name N [--host H] [--public] (admin)",
    "import": "an app from a Docker Compose file: compose FILE [--name N] (review; --yes imports, --out DIR writes the files) | status N | finish N (admin)",
    "ingress": "direct HTTPS without a tunnel: TLS on ports 80/443 of this server; shows the plan, --apply switches it on, --off off, --check verifies certificates (admin)",
    "setup": "standalone setup on this server: state repository, signing key and image registry; shows the plan, --apply does it (admin)",
    "integrations": "integration center: list | check P | connect P (JSON on stdin) | disconnect P | verify-lock | rekey (admin)",
    "broker-access": "what the console broker's own user may reach of root's files (ACLs): check | apply (admin; bootstrap runs it)",
    "image-gc": "images no release needs: what would go and why the rest stays | --apply removes them (admin; paas-image-gc.timer runs it daily) | --settle (admin)",
    "release-integrity": "stored releases root would refuse (changed after root wrote them): check | seal-legacy [--again] (admin; bootstrap runs it)",
    "recovery-kit": "encrypt the keys a restore needs (not in any backup) for the owner's offline storage",
    "export": "every app's configuration, databases and volumes in open formats, with where the data lives: --to NEW_DIR [--no-volumes] (admin)",
    "automation": "background jobs: status | pause JOB --reason TEXT | resume JOB (pause/resume: admin)",
    "autodeploy": "push-to-deploy from GitHub: status | run [APP] [--dry-run] [--retry]  (run: deploy role; the timer runs it every minute)",
    "build": "builds on this server (build = \"server\"): status | log APP [SHA] | run APP [--ref BRANCH] [--dockerfile PATH] | recipe APP [--ref BRANCH] [--eject DIR] | setup [--refresh] (admin) | stop | reset-cache APP",
    "dashboard": "render the static status page",
    "secrets": "encrypt a dotenv file for an app environment",
    "secrets-restore": "re-materialise secrets on tmpfs (docker.service pre-start)",
    "actions": "actions requested by AI agents that wait for a human",
    "confirm": "execute an action requested by an agent (human confirmation)",
    "mcp": "Model Context Protocol: on stdio, or remote over HTTPS with sign-in through Bridge (docs/mcp.md)",
}


EXAMPLES = """examples:
  pctl status                       what is running and is it healthy?
  pctl plan                         what would the next reconcile do?
  pctl deploy shop production       deploy what Git says, with progress
  pctl rollback shop production     back to the previous healthy release
  pctl explain shop production      why did the last deploy fail?
  pctl doctor                       everything that needs attention
  pctl init ./shop --name shop      generate manifests for a repository
  pctl console --role deploy        open the web console
add --json to any command for machine-readable output."""


def _record_peak() -> None:
    """The unit's memory peak for the footprint evidence; never the reason a run fails."""
    with contextlib.suppress(Exception):
        pctl.record_unit_peak(pctl.Ctx())


def _human_situation(d: dict) -> str:
    out = [d.get("headline", ""), ""]
    if d.get("pending"):
        return out[0]
    out.append(f"What changed (last 24 h: {d.get('changed_total', 0)})")
    out += [f"  {c['ts'][5:16].replace('T', ' ')}  {c['title']}" for c in d.get("changed", [])] or ["  nothing recorded"]
    out += ["", "What is affected"]
    for a in d.get("affected", []):
        out.append(f"  {a['label']} is {a['state']}" + (f" since {a['since'][5:16].replace('T', ' ')}" if a.get("since") else "")
                   + (f"; takes down {', '.join(a['takes_down'])}" if a["takes_down"] else ""))
        if a.get("kind") != "site" and a["state"] == "degraded" and a.get("detail"):
            out.append(f"    {a['detail']}")
        if a["blocks_later"]:
            out.append(f"    later blocks: {', '.join(a['blocks_later'])}")
        if a.get("at_risk"):
            out.append(f"    still working; if it fails: {', '.join(a['at_risk'])}")
        if a.get("kind") == "site":
            out.append(f"    {a['detail'] or 'not answering'}")
            continue
        out += [f"    suspect ({x.get('confidence', '?')}): {x['title']} ({x['before']} before)" for x in a["suspects"][:3]] or \
               ["    no recorded change upstream: look outside (provider, network, dependency)"]
        if (a.get("cleared") or {}).get("count"):
            out.append(f"    cleared: {a['cleared']['count']} other change(s), not upstream of it")
    if not d.get("affected"):
        out.append("  nothing: every component is serving")
    if d.get("caveats"):
        out.append(f"  could not read: {', '.join(d['caveats'])}")
    out += ["", "What could fail next"]
    for t in d.get("next", []):
        out.append(f"  [{t['severity']}] {t['title']}")
        out.append(f"      on {t['trigger']}; {t['why']}")
        if t["consequence"]:
            out.append(f"      affects: {', '.join(t['consequence'][:6])}")
    if not d.get("next"):
        out.append("  nothing armed")
    out += ["", "What to do"]
    out += [f"  {i}. {a['do']}" + ("  (owner)" if a["owner"] else "") + (f"  -> {a['runbook']}" if a.get("runbook") else "")
            for i, a in enumerate(d.get("actions", []), 1)] or ["  nothing"]
    out += ["", "Can I recover?"]
    for r in d.get("recover", []):
        out.append(f"  {r['question']}  {r['verdict']}")
        out += [f"      since: {x}" for x in r.get("debt_items", [])[-3:]]
    out += ["", "If ..."]
    for w in d.get("what_if", []):
        out.append(f"  {w['if']}: " + "; ".join(x for x in (
            f"stops {', '.join(w['stops_now'])}" if w["stops_now"] else "nothing stops",
            f"unreachable {', '.join(w['unreachable'])}" if w["unreachable"] else "",
            f"waits {', '.join(w['waits'])}" if w["waits"] else "") if x))
    return "\n".join(out)


def _human(c: str, data) -> str | None:
    """Readable renderings for the commands people run most. None -> JSON."""
    if c == "situation":
        return _human_situation(data)
    if c == "doctor":
        if not data:
            return "all checks passed"
        out = []
        for f in data:
            out.append(f"[{f['severity']}] {f['title']}  ({f['subject']})")
            out += [f"    observed: {o}" for o in f["observations"]]
            out += [f"    likely:   {h['text']} ({h['confidence']} confidence)" for h in f["hypotheses"]]
            out += [f"    next:     {a['command']}  [{a['risk']}]" for a in f["actions"]]
        return "\n".join(out)
    if c == "explain":
        if not data.get("failure"):
            return data["message"]
        f = data["failure"]
        return "\n".join([f"{data['app']}/{data['env']} release {data['release']} {data['result']} at {data['stage']} ({data['ts']})",
                          f"cause:    {f['title']} [{f['class']}, {f['confidence']} confidence]",
                          f"why:      {f['explanation']}", f"evidence: {f['evidence'][:400]}"]
                         + [f"next:     {a}" for a in f["actions"]])
    if c == "diff":
        if not data["changes"]:
            return f"{data['from']} -> {data['to']}: identical"
        return "\n".join([f"{data['from']} -> {data['to']}: {len(data['changes'])} changes"]
                         + [f"  {ch['area']:<12} {ch['field']:<28} {json.dumps(ch['before'])} -> {json.dumps(ch['after'])} {ch['note']}"
                            for ch in data["changes"]])
    if c == "events":
        return "\n".join(f"{e['ts']}  {e['event']:<26} {e.get('app', '')}{'/' if e.get('env') else ''}{e.get('env', '')}"
                         f"{'  ' + str(e.get('release', ''))[:8] if e.get('release') else ''}{'  by ' + e['actor'] if e.get('actor') else ''}"
                         f"{'  run ' + str(e['run'])[:12] if e.get('run') else ''}"
                         for e in data) or "no events"
    if c == "signals":
        if not data["releases"]:
            return f"no traffic observed for {data['app']}/{data['env']} in the last {data['minutes']} min"
        rows = [f"{'release':<18}{'req':>8}{'5xx':>8}{'p50':>9}{'p95':>9}{'p99':>9}"]
        for rid, s in data["releases"].items():
            mark = " live" if rid == data["current"] else ""
            rows.append(f"{rid:<18}{s['requests']:>8}{s['error_rate']:>8.2%}{s['p50_ms']:>7.0f}ms{s['p95_ms']:>7.0f}ms{s['p99_ms']:>7.0f}ms{mark}")
        if data["verdict"]:
            rows.append(f"verdict: {data['verdict']['verdict']} - {data['verdict']['reason']}")
        return "\n".join(rows)
    if c == "init":
        lines = [f"framework: {data.get('recipe') or data['framework']}  (port {data['port']}, memory {data['memory']}, "
                 f"health {data['health_path']})"]
        if data.get("recipe"):
            lines.append("build:     no Dockerfile, so the recipe's Dockerfile is written; it is yours to edit")
        lines += [f"evidence:  {e}" for e in data["evidence"]] + [f"warning:   {w}" for w in data["warnings"]]
        lines += [f"{'wrote' if data['written'] else 'would write'}: {f}" for f in data["files"]]
        if not data["written"]:
            lines.append("re-run with --write to create these files")
        return "\n".join(lines)
    return None


def build_parser() -> argparse.ArgumentParser:
    """Every command, its arguments and its help (pctl help)."""
    ap = argparse.ArgumentParser(prog="pctl", description=f"{PRODUCT['name']} control plane - GitOps platform for your own servers.",
                                 epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true", help="machine-readable output (stable keys, for scripts and AI agents)")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="command")
    def cmd(name, **kw):
        return sub.add_parser(name, help=HELP[name], description=HELP[name], **kw)
    def target(p, release=False):
        p.add_argument("app"); p.add_argument("env")
        if release:
            p.add_argument("release")
        return p
    cmd("version"); cmd("status"); cmd("drift"); cmd("audit"); cmd("capacity"); cmd("doctor"); cmd("watchdog"); cmd("boot")
    cmd("situation")
    cmd("dashboard"); cmd("secrets-restore")
    p = cmd("mcp"); p.add_argument("words", nargs="*", help="nothing: serve MCP on stdio | remote [status|on|off] | "
                                                           "grants | revoke ID|all | key NAME")
    p.add_argument("--host", help="remote on: the host name the MCP endpoint answers on (e.g. mcp.example.org)")
    p.add_argument("--bridge", help="remote on: the Bridge address people sign in on (https://bridge.example.org)")
    p.add_argument("--no-route", action="store_true", help="remote on/off: leave the tunnel and DNS alone (route the host yourself)")
    p.add_argument("--role", choices=["read", "deploy"], help="remote on: the most an agent may get; key: its role")
    p.add_argument("--days", type=int, default=90, help="key: how long the connection key works (1-365, default 90)")
    p = cmd("validate"); p.add_argument("app"); p.add_argument("--repo", help="state repo checkout (admin only)")
    p = cmd("plan"); p.add_argument("app", nargs="?"); p.add_argument("env", nargs="?")
    p = target(cmd("deploy")); p.add_argument("--approve", action="store_true", help="skip the risk gate (audited)")
    p.add_argument("--dry-run", action="store_true", help="show the plan for this app environment and exit")
    target(cmd("approve"), release=True)
    p = target(cmd("rollback")); p.add_argument("--to", metavar="RELEASE", help="specific previously active release id")
    p.add_argument("--dry-run", action="store_true", help="show what would change and exit")
    p.add_argument("--schema-changed-ok", action="store_true",
                   help="go back although a database changed since that release ran (docs/rollback.md)")
    p = cmd("reconcile"); p.add_argument("--retry-failed", action="store_true", help="also retry releases that failed before")
    target(cmd("releases")); target(cmd("explain"))
    p = target(cmd("diff")); p.add_argument("frm", nargs="?", metavar="FROM"); p.add_argument("to", nargs="?", metavar="TO")
    p = target(cmd("logs")); p.add_argument("--service", default="web"); p.add_argument("-n", type=int, default=100)
    p = target(cmd("signals")); p.add_argument("--minutes", type=int, default=60)
    p = cmd("events"); p.add_argument("action", nargs="?", default="list", choices=["list", "export"])
    p.add_argument("-n", type=int, default=50); p.add_argument("--since", help="export: from (journalctl time)")
    p.add_argument("--until", help="export: until"); p.add_argument("--out", help="export: a new file (0600)")
    p.add_argument("--run", help="list: only the events of one run (a Bridge action's root unit, one pctl command)")
    cmd("actions")
    p = cmd("confirm"); p.add_argument("id", help="action id printed by an agent's request")
    p = target(cmd("destroy")); p.add_argument("--purge-volumes", action="store_true"); p.add_argument("--yes", action="store_true")
    p = cmd("edge"); p.add_argument("action", choices=["up", "reload", "tunnel-binary", "ingress-binary"])
    cmd("guide")
    cmd("report")
    p = cmd("canary"); p.add_argument("action", nargs="?", default="status", choices=["status", "promote", "abort"])
    p.add_argument("words", nargs="*", metavar="APP [ENV]")
    p.add_argument("--reason", default="", help="abort: why (kept in the history)")
    p.add_argument("--schema-changed-ok", action="store_true",
                   help="abort: retreat although the database changed since the previous release ran")
    p = cmd("release-step"); p.add_argument("action", nargs="?", default="status", choices=["status", "rerun", "done"])
    p.add_argument("app"); p.add_argument("env")
    p.add_argument("--release", default=None, help="the release (default: the one whose command was cut off)")
    p = cmd("docker-guard"); p.add_argument("action", nargs="?", default="status", choices=["status", "check", "serve"])
    p.add_argument("--idle", type=int, default=0, help=argparse.SUPPRESS)
    p = cmd("registry-fence"); p.add_argument("action", nargs="?", default="status", choices=["status", "apply", "remove"])
    p = cmd("hostctl"); p.add_argument("action", choices=["serve"]); p.add_argument("--idle", type=int, default=600)
    import rootcall
    p = cmd("bridge"); p.add_argument("action", choices=list(rootcall.SHAPES))
    p.add_argument("words", nargs="*"); p.add_argument("--by", required=True); p.add_argument("--to")
    p.add_argument("--schema-changed-ok", action="store_true"); p.add_argument("--memory")
    p = cmd("jobs"); p.add_argument("action", nargs="?", default="list", choices=["list", "history", "run", "tick", "exec"])
    p.add_argument("words", nargs="*", metavar="APP [ENV JOB]")
    p.add_argument("-n", type=int, default=20, help="history: how many entries")
    p.add_argument("--slot", type=int, help=argparse.SUPPRESS)
    p.add_argument("--trigger", default="manual", help=argparse.SUPPRESS)
    p = cmd("repo"); p.add_argument("action", choices=["connect", "key", "check", "trust", "forget-key"])
    p.add_argument("target", help="the app (connect, key, check, forget-key) or the host (trust)")
    p.add_argument("url", nargs="?", help="connect: the repository's address (https, or git@host:owner/repo.git)")
    p.add_argument("--fingerprint", help="the SHA256 fingerprint of the host's key, as its admin publishes it")
    p.add_argument("--port", type=int, help="trust: the host's SSH port (default 22)")
    p.add_argument("--rotate", action="store_true", help="key: make a new key (the old one stops working)")
    p = cmd("catalog"); p.add_argument("action", nargs="?", default="list", choices=["list", "fetch", "launch"])
    p.add_argument("id", nargs="?", help="the ready-made app (pctl catalog lists them)")
    p.add_argument("--name", help="with launch: the app's name (default: the catalog id)")
    p.add_argument("--host", help="with launch: its host name (default: <name>.<domain>)")
    p.add_argument("--public", action="store_true", help="with launch: public at once instead of private until you publish it")
    p = cmd("import"); p.add_argument("action", choices=["compose", "status", "finish"])
    p.add_argument("target", help="compose: the Compose file (- for stdin); status, finish: the app name")
    p.add_argument("--name", help="the app's name")
    p.add_argument("--host", action="append", default=[], help="its host name (repeat for more; default <name>.<domain>)")
    p.add_argument("--route", help="the service that serves the web (default: the one that publishes a web port)")
    p.add_argument("--port", type=int, help="its port (default: the port it publishes)")
    p.add_argument("--health", help="the path the platform checks after a deploy (default /)")
    p.add_argument("--memory", help="memory for each service (default: the file's largest limit, else 512m)")
    p.add_argument("--set", action="append", default=[], metavar="VAR=VALUE", help="a value for a ${VAR} of the file")
    p.add_argument("--secret", action="append", default=[], metavar="VAR", help="treat this ${VAR} as a secret")
    p.add_argument("--plain", action="append", default=[], metavar="VAR", help="treat this ${VAR} as plain configuration")
    p.add_argument("--public", action="store_true", help="public at once instead of private until you publish it")
    p.add_argument("--yes", action="store_true", help="import now (copy the images, commit, deploy)")
    p.add_argument("--out", help="copy the images and write the app's files into this directory (to commit yourself)")
    p = cmd("config")
    p.add_argument("action", nargs="?", choices=["show", "set"], default="show")
    p.add_argument("pairs", nargs="*", metavar="KEY=VALUE", help="with set: the settings to change")
    p = cmd("notify"); g = p.add_mutually_exclusive_group()
    g.add_argument("--set", metavar="URL", help="send notifications to this address (https; ntfy, Slack, Mattermost, Discord or JSON)")
    g.add_argument("--off", action="store_true", help="stop sending notifications")
    g.add_argument("--test", action="store_true", help="send a test notification now and report what the address answered")
    p.add_argument("--format", choices=["json", "ntfy", "slack", "discord", "auto"], help="with --set: what the address expects (default: auto)")
    p = cmd("ask"); p.add_argument("words", nargs="*", help="status | engine cloud|off | a question in quotes")
    p = cmd("ingress"); g = p.add_mutually_exclusive_group()
    g.add_argument("--apply", action="store_true", help="switch direct HTTPS on: open 80/443 and start the TLS ingress (admin)")
    g.add_argument("--off", action="store_true", help="switch it off: stop the ingress and close both ports (admin)")
    g.add_argument("--check", action="store_true", help="order and verify the certificate of every routed name")
    p.add_argument("--console", action=argparse.BooleanOptionalAction, default=None,
                   help="with --apply: publish Bridge at the web sign-in host (needs pctl access web setup); --no-console stops it")
    p.add_argument("--intake", action=argparse.BooleanOptionalAction, default=None,
                   help="with --apply: let CI deliver images over direct HTTPS (/_paas/ of the intake address); --no-intake stops it")
    p.add_argument("--intake-host", metavar="NAME", help="with --apply --intake: the public name CI delivers to (becomes intake_audience)")
    p.add_argument("--email", help="contact address for the certificate authority (optional, with --apply)")
    p.add_argument("--ca", help='ACME directory URL, or "internal" for the proxy\'s own CA (with --apply; default Let\'s Encrypt)')
    p = cmd("backup"); p.add_argument("action", choices=["status", "run", "verify", "restore-test", "lock-rules", "recovery",
                                                         "facts", "verify-lock"])
    p.add_argument("--months", type=int, default=24); p.add_argument("--lock-days", type=int, default=45)
    p.add_argument("--if-configured", action="store_true",
                   help="run, verify: do nothing (exit 0) while backup_env does not exist (the nightly unit)")
    p = cmd("export"); p.add_argument("--to", required=True, help="a new directory (absolute path)")
    p.add_argument("--no-volumes", action="store_true", help="leave the volumes out")
    p = cmd("recovery-kit"); p.add_argument("--to", help="ssh-ed25519/age public key, or a .pub file")
    p.add_argument("--passphrase", action="store_true", help="ask for a passphrase on this terminal instead")
    p.add_argument("--out", type=Path); p.add_argument("--drill", action="store_true", help=argparse.SUPPRESS)
    p = cmd("metrics"); p.add_argument("action", choices=["collect", "export"])
    cmd("readiness"); cmd("context"); cmd("crypto")
    p = cmd("setup"); p.add_argument("--apply", action="store_true", help="carry out the plan (admin)")
    p.add_argument("--move-signer", action="store_true",
                   help="only the signing step: move signing to this server's standard key and stop trusting an older key on the host (admin)")
    p = cmd("access"); p.add_argument("action", choices=["status", "enable", "disable", "add", "remove", "psk", "devices", "dns", "tls",
                                                          "acme-auth", "acme-cleanup", "acme-deploy", "web"])
    p.add_argument("name", nargs="?", help="device name (add, remove); web: status | host | setup | off | on | unlock")
    p.add_argument("--pubkey", help="the device's own WireGuard public key")
    p.add_argument("--role", choices=["read", "deploy", "admin"], help="device role (default deploy); web: session role (default admin)")
    p.add_argument("--host", help="bridge host name; web: the sign-in host")
    p.add_argument("--net"); p.add_argument("--port", type=int); p.add_argument("--endpoint-v4"); p.add_argument("--endpoint-v6")
    p = cmd("users"); p.add_argument("action", nargs="?", default="list",
                                     choices=["list", "invite", "role", "disable", "enable", "remove", "reset", "set",
                                              "revoke-invite", "sso", "apps"])
    p.add_argument("target", nargs="?", help="an email address or account id (sso: status, set or off)")
    p.add_argument("value", nargs="?", help="role: read, deploy or admin")
    p.add_argument("pairs", nargs="*", default=[], help="apps: APP=read|deploy ... (none: lift the limit)")
    p.add_argument("--role", choices=["read", "deploy", "admin"], help="invite: the role (default read)")
    p.add_argument("--days", type=int, help="invite, reset: how long the link works (default 3, at most 14)")
    p.add_argument("--name", help="invite, set: the person's name"); p.add_argument("--email", help="set: the account's email")
    p.add_argument("--issuer", help="sso set: the provider's issuer URL"); p.add_argument("--client-id")
    p.add_argument("--secret-file", help="sso set: read the client secret from this file (default: ask in the terminal)")
    p.add_argument("--no-secret", action="store_true", help="sso set: a public client (PKCE only)")
    p.add_argument("--label", help="sso set: the button's name (default from the provider)")
    p.add_argument("--domain", action="append", default=[], help="sso set: the organisation's email domain (repeat)")
    p.add_argument("--join-role", choices=["read", "deploy", "admin"],
                   help="sso set: people with a verified address at --domain join with this role without an invitation")
    p.add_argument("--allow-unverified-email", action="store_true",
                   help="sso set: trust addresses the provider does not mark verified (only for your own directory)")
    p = cmd("vault"); p.add_argument("action", choices=["status", "connect", "recipient", "push", "check", "proof", "challenge",
                                                         "package", "cleanup"])
    p.add_argument("arg", nargs="*", help="recipient: add KEY|- | remove LABEL; proof: the PVPROOF1 line; challenge: [verify CODE]")
    p.add_argument("--file", help="recipient add: read the public key from this file"); p.add_argument("--out", help="challenge/package: output directory")
    p.add_argument("--delete", help="cleanup: GEN, delete a superseded generation (your decision; never automatic)")
    p.add_argument("--chat", help="channel id (connect; found automatically when omitted)"); p.add_argument("--label")
    p.add_argument("--all", action="store_true", help="check: download every volume"); p.add_argument("--if-configured", action="store_true")
    p.add_argument("--done", help="cleanup: GEN or all, after deleting the listed messages in Telegram")
    p = cmd("domain"); p.add_argument("action", choices=["status", "plan", "apply", "verify"])
    p.add_argument("--domain"); p.add_argument("--email", action="append", default=[])
    p = cmd("broker-access"); p.add_argument("action", nargs="?", choices=["check", "apply"], default="check")
    p = cmd("image-gc"); p.add_argument("--apply", action="store_true", help="remove what the plan lists (admin)")
    p.add_argument("--repository", action="append", metavar="NAME", help="only this repository of the registry (repeatable)")
    p.add_argument("--grace-days", type=float, metavar="N", help="instead of image_gc_grace_days, this once")
    p.add_argument("--settle", action="store_true",
                   help="only make the registry refuse deletes: one started before 0.24 is created again on its volume (admin; bootstrap)")
    p = cmd("release-integrity"); p.add_argument("action", nargs="?", choices=["check", "seal-legacy"], default="check")
    p.add_argument("--again", action="store_true", help="seal-legacy: record what is there now, after looking at what check lists")
    p = cmd("integrations"); p.add_argument("action", nargs="?", choices=["list", "check", "connect", "disconnect", "verify-lock", "rekey"], default="list")
    p.add_argument("provider", nargs="?")
    p = cmd("automation"); p.add_argument("action", nargs="?", choices=["status", "pause", "resume"], default="status")
    p.add_argument("job", nargs="?", choices=list(pctl.AUTOMATION_JOBS)); p.add_argument("--reason", default="")
    p = cmd("autodeploy"); p.add_argument("action", nargs="?", choices=["status", "run"], default="status")
    p.add_argument("app", nargs="?"); p.add_argument("--dry-run", action="store_true", help="check GitHub and GHCR, change nothing")
    p.add_argument("--retry", action="store_true", help="deploy the branch head again although its last attempt failed")
    p = cmd("build"); p.add_argument("action", nargs="?", choices=["status", "log", "run", "recipe", "setup", "work", "stop",
                                                                 "reset-cache"],
                                     default="status")
    p.add_argument("app", nargs="?"); p.add_argument("sha", nargs="?", help="log: which build (default: the latest)")
    p.add_argument("--ref", help="run: the branch to build (default: the app's deploy branch); it is not deployed")
    p.add_argument("--refresh", action="store_true", help="setup: prepare the base again (security updates)")
    p.add_argument("--dockerfile", help="run: try a server build of an app still built by CI, with this Dockerfile")
    p.add_argument("--eject", metavar="DIR", help="recipe: write the generated Dockerfile and its files into DIR, to "
                                                   "commit them to the repository (admin)")
    p = cmd("secrets"); p.add_argument("action", choices=["encrypt"]); p.add_argument("--recipients", required=True)
    p.add_argument("--out", required=True); p.add_argument("--scope", required=True, help="<app>/<env> the file is bound to")
    p = cmd("init"); p.add_argument("path", type=Path); p.add_argument("--name", required=True); p.add_argument("--write", action="store_true")
    p = cmd("standby"); p.add_argument("action", nargs="?", default="status",
                                        choices=["status", "pair", "accept", "ship", "warm", "promote", "lease",
                                                 "fence-command", "unfence"])
    p.add_argument("host", nargs="?", help="pair: the standby's host name or address; lease: SECONDS or off")
    p.add_argument("--run", nargs="+", metavar="ARG", help="fence-command: the command (absolute path, then its arguments) "
                   "that stops the old primary (a provider API call); `--run off` removes it")
    p.add_argument("--check", nargs="+", metavar="ARG", help="fence-command: a second command that confirms the fence held")
    p.add_argument("--port", type=int, default=22, help="pair: the standby's SSH port")
    p.add_argument("--primary-key", help="accept: the public key `pctl standby pair` printed on the primary")
    p.add_argument("--from", dest="from_addr", help="accept: the primary's address (only it may write here)")
    p.add_argument("--force", action="store_true", help="ship: everything now; promote: even though the primary was heard "
                   "from recently (only when you know it is down for good)")
    p.add_argument("--plan", action="store_true", help="promote: show the steps and blockers, change nothing")
    p.add_argument("--confirm", help="promote: type PROMOTE")
    p = cmd("env"); p.add_argument("action", choices=["clone"]); p.add_argument("app")
    p.add_argument("source", metavar="FROM", help="the environment to copy")
    p.add_argument("target", metavar="TO", help="the new environment's name (letters and digits)")
    p.add_argument("--host", action="append", dest="hosts", metavar="HOST",
                   help="a host name of the clone (repeat; default <app>-<to>.<platform domain>)")
    p.add_argument("--public", action="store_true", help="reachable by anyone (default: private, opened from the console)")
    p.add_argument("--secrets", choices=["none", "copy"], default="none",
                   help="copy: FROM's secrets resealed for the new environment (decrypted here, scope changed, encrypted again)")
    p.add_argument("--drop-secret", action="append", metavar="KEY", help="with --secrets copy: leave this key out "
                   "(live payment or mail keys); repeat for more")
    p.add_argument("--data", action="store_true", help="start the clone's databases and volumes as copies of FROM's")
    p.add_argument("--apply", action="store_true", help="commit it (standalone servers) and deploy")
    p = cmd("convert"); p.add_argument("path", type=Path, help="the repository folder")
    p.add_argument("--from", dest="source", choices=["fly", "render", "heroku", "kamal", "railway", "netlify"],
                   help="which deploy file to read when there are several (default: the first found)")
    p = cmd("console"); p.add_argument("--role", choices=["read", "deploy", "admin"], default="read"); p.add_argument("--port", type=int, default=7070)
    p.add_argument("--local-port", type=int, help="port of the SSH tunnel on your computer (default: same as --port)")
    p.add_argument("--list", action="store_true", help="list live console sessions"); p.add_argument("--revoke", metavar="ID|all")
    p = cmd("serve"); p.add_argument("--port", type=int, default=7070); p.add_argument("--idle", type=int, default=600)
    p = cmd("broker"); p.add_argument("--idle", type=int, default=600)
    p = cmd("watch"); p.add_argument("--now", action="store_true", help="check now instead of using the last result")
    p = cmd("host"); p.add_argument("--measure", action="store_true", help="run the ~12 s self-test now (storage, CPU, steal)")
    p = cmd("net"); p.add_argument("--probe", action="store_true", help="also test gateway, DNS, HTTPS and full-size packets per family")
    p = cmd("routes"); p.add_argument("action", choices=["refresh"])
    p = cmd("service"); p.add_argument("action", choices=["list", "show", "create", "backup", "drill", "start", "stop", "delete", "import", "import-login", "catch-up", "reset", "migrate", "jobs", "configure", "functions", "resize", "pitr", "check"])
    p.add_argument("args", nargs="*", help="create: KIND NAME; others: NAME")
    p.add_argument("--no-auth", action="store_true", help="create supabase: without the Auth component (Data API only)")
    p.add_argument("--storage", action="store_true", help="create supabase: with Supabase Storage (files on a backed-up volume)")
    p.add_argument("--functions", action="store_true", help="create supabase: with Edge Functions (prebuilt eszip bundles; "
                   "pctl service functions NAME --manifest F --dir BUNDLES deploys them)")
    p.add_argument("--manifest", help="functions: JSON manifest {name: {entrypoint, verify_jwt, env: {VAR: {vault: secret}}}}")
    p.add_argument("--egress-allow", action="append", default=None, metavar="HOST:PORT",
                   help="create/configure supabase: the only outbound destinations (pg_net callbacks), e.g. example.com:443; "
                        "adds the egress component")
    p.add_argument("--public-host", help="create/configure supabase: the plane's public name (e.g. api.example.com): bound apps "
                   "resolve it inside the host; the front door serves only --public-paths of it")
    p.add_argument("--public-paths", help="comma-separated path sets for the public host (default: auth,storage-public,storage-signed)")
    p.add_argument("--site-url", help="configure supabase: where Auth's e-mail links land (the app's https URL; default https://localhost)")
    p.add_argument("--redirect-urls", help="configure supabase: comma-separated other URLs a redirect_to may name (https; * and **)")
    p.add_argument("--smtp", metavar="HOST:PORT", help="configure supabase: Auth's mail relay (port 465 or 587), reached through "
                   "the egress component; without it Auth sends no e-mail (invitations, password resets)")
    p.add_argument("--smtp-user", help="configure supabase: the relay's login name")
    p.add_argument("--smtp-from", help="configure supabase: the From address of Auth's e-mails (a domain the relay may send for)")
    p.add_argument("--smtp-sender-name", help="configure supabase: the From display name")
    p.add_argument("--smtp-password-file", help="configure supabase: file holding the relay's password; '-' asks for it "
                   "without echo (or reads one line from a pipe). Sealed with age, never shown or logged")
    p.add_argument("--smtp-off", action="store_true", help="configure supabase: remove the relay and its sealed password")
    p.add_argument("--discard-journal", action="store_true", help="pitr resume: retire a replace journal that cannot be "
                   "settled, after a person checked the databases (what was seen is kept as history)")
    p.add_argument("--source-key-file", help="import: file holding the source project's secret (service role) key, for Storage "
                   "files; '-' reads one line from stdin")
    p.add_argument("--source-url-file", help="import, catch-up: file holding the hosted project's postgresql:// URL (Session pooler); '-' reads one line from stdin")
    p.add_argument("--sequence-gap", type=int, default=None, help="import: how far the copy's sequences are advanced after the "
                   "import (default 1000000; 0: not at all), so ids it hands out never meet ids the source hands out before the switch")
    p.add_argument("--apply", action="store_true", help="catch-up: copy the source's inserts and updates (default: report only)")
    p.add_argument("--apply-deletes", action="store_true", help="catch-up: with --apply, also delete rows the source deleted "
                   "(only rows the plane has not changed)")
    p.add_argument("--exclude", action="append", default=[], metavar="SCHEMA.TABLE", help="catch-up: leave this table out of --apply")
    p.add_argument("--source-host", help="import-login: the hosted project's Session pooler host (aws-N-<region>.pooler.supabase.com)")
    p.add_argument("--source-ref", help="import-login: the hosted project's 20-character reference")
    p.add_argument("--hours", type=int, default=6, help="import-login: how long the read-only login stays valid (1-24, default 6)")
    p.add_argument("--dry-run", action="store_true", help="import: inventory and checks only; nothing is copied. migrate: list pending files")
    p.add_argument("--dir", help="migrate: directory of the app's *.sql files (applied in name order, not recursive)")
    p.add_argument("--baseline", action="store_true", help="migrate: record pending files as applied without running them "
                   "(a database imported with them already applied)")
    p.add_argument("--accept", action="append", default=[], choices=["vault", "storage"], help="import: proceed despite this known limitation")
    p.add_argument("--source-network", default="bridge", help="import: Docker network the dump client joins (default: bridge, "
                   "for a hosted project; a named network for a self-hosted source on this machine)")
    p.add_argument("--resume", action="store_true", help="jobs: let pg_cron launch this plane's jobs (the cutover step)")
    p.add_argument("--hold", action="store_true", help="jobs: stop pg_cron from launching any job on this plane")
    p.add_argument("--memory", help="memory budget, e.g. 256m (default per engine); resize: the new one, applied without a restart")
    p.add_argument("--cpus", type=float, default=1.0)
    p.add_argument("--confirm", help="delete, reset: the service name, typed; pitr --replace/drop: the database name")
    p.add_argument("--to", metavar="TIME", help="pitr restore: the moment to recover, ISO with its zone (2026-12-11T20:15:00Z)")
    p.add_argument("--database", help="pitr restore: copy this database back (beside the live one, or --replace it)")
    p.add_argument("--replace", action="store_true", help="pitr restore: the recovered database takes the live one's "
                   "name; the live one is kept as <db>_before_<time>")
    p.add_argument("--schema-changed-ok", action="store_true", help="pitr restore --replace: the running release "
                   "ran on another schema than the one recovered, and you checked that its code reads it")
    p.add_argument("--keep", action="store_true", help="pitr restore: leave the recovery engine and its volume for a look")
    p.add_argument("--keep-days", type=int, default=None, help="pitr on: days of base backups and WAL to keep (default 7)")
    p.add_argument("--purge", action="store_true", help="delete: also remove the data volume (needs a backup < 24 h)")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    os.umask(0o077)  # state files are root-only unless written with an explicit mode (review L3)
    import dockerguard
    if args.cmd not in ("docker-guard",):
        dockerguard.use_guard_by_default()     # every docker/compose child goes through the guard when installed
    # SIGTERM (unit timeout, shutdown) unwinds normally: locks are released and the deploy journal
    # tells the next run exactly where we stopped (review N1)
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(143))
    if os.environ.get("INVOCATION_ID") and os.geteuid() == 0:     # a run of one of the platform's units (R4-5)
        import atexit
        atexit.register(_record_peak)

    def emit(data, human=None):
        if args.json or human is None:
            print(pctl.redact(json.dumps(data, indent=2, default=str)))
        else:
            print(pctl.redact(human))

    c = args.cmd
    role, who = pctl.caller()
    need = pctl.required_role(args)
    if pctl.ROLES[role] < pctl.ROLES[need] and not pctl.own_user_may(c):
        what = c + (f" {args.action}" if isinstance(getattr(args, "action", None), str) else "")
        pctl.log("error", f"'{what}' needs role {need}; {who} has {role}")
        print(f"pctl: permission denied - '{what}' needs the {need} role (you: {who}, role {role}).", file=sys.stderr)
        print("hint: run through sudo as a member of paas-ops (read), paas-deploy (deploy) or paas-admin.", file=sys.stderr)
        return 77
    if c == "convert":
        import migrate
        try:
            pl = migrate.read_dir(args.path.resolve(), args.source)
        except migrate.MigrateError as e:
            print(f"pctl: {e}", file=sys.stderr)
            return 1
        if not pl:
            print(f"pctl: no deploy file of another platform in {args.path} (looked for "
                  f"{', '.join(r for r, _, _ in migrate.SOURCES)})", file=sys.stderr)
            return 1
        emit(pl, migrate.human(pl) + f"\nnext: Bridge > Launch with this repository writes it into the app "
             f"(or `{PRODUCT['cli']} init` for the manifests in the repository)")
        return 0
    if c in ("version", "init"):
        if c == "version":
            try:
                inst_name = instance_identity(pctl.Ctx().p)["name"]
            except Exception:              # version must work even with an unreadable config
                inst_name = None
            try:                               # written by install.sh and its --upgrade; root-only to a plain user
                src = pctl.read_json(Path("/var/lib/paas/install.json"), None)
            except OSError:
                src = None
            emit({"version": pctl.VERSION, "render": pctl.RENDER_VERSION, "product": PRODUCT["name"], "instance": inst_name,
                  "installed": src},
                 f"{PRODUCT['cli']} {pctl.VERSION} ({PRODUCT['name']})" + (f" - instance {inst_name}" if inst_name else "")
                 + (f"\ninstalled from {src.get('release') or str(src.get('commit', ''))[:12]} in {src.get('checkout')} "
                    f"({src.get('ts')})" if isinstance(src, dict) else ""))
            return 0
        if os.geteuid() == 0 and os.environ.get("SUDO_UID", "0") != "0":  # elevated: would leave root-owned files
            print("pctl: run 'init' as yourself, not through sudo (it writes into your repository)", file=sys.stderr)
            return 2
        try:
            res = pctl.init_project(args.path.resolve(), args.name, args.write)
            emit(res, _human("init", res))
            return 0
        except pctl.PctlError as e:
            print(f"pctl: {e}" + (f"\nhint: {e.hint}" if e.hint else ""), file=sys.stderr)
            return 1
    ctx = pctl.Ctx()
    ctx.actor = f"{who}" if who != "root" else None
    if sys.stderr.isatty() and not args.json:
        ctx.progress = lambda stage, detail: print(f"  ✓ {stage:<8} {detail}", file=sys.stderr, flush=True)

    try:
        if getattr(args, "app", None) and getattr(args, "env", None):
            pctl.validate_target(args.app, args.env)
        if getattr(args, "release", None):
            args.release = pctl.resolve_rid(ctx, args.app, args.env, args.release)
        if c == "validate":
            if args.repo and role != "admin":
                raise pctl.PctlError("--repo is restricted to admins (it makes root read an arbitrary directory)")
            repo = Path(args.repo) if args.repo else ctx.repo
            paas = pctl.load_paas(repo, args.app)
            res = {}
            envs = [e for e in paas["env"] if e != "preview"] + list(pctl.list_previews(repo, args.app))
            for e in envs:
                spec = pctl.build_spec(ctx, args.app, e, repo=repo)
                res[e] = {"release": spec["release"], "violations": spec["violations"]}
            emit(res)
            return 1 if any(r["violations"] for r in res.values()) else 0
        elif c == "plan":
            emit(pctl.cmd_plan_data(ctx, args.app, args.env))
        elif c == "deploy":
            if args.dry_run:
                emit(pctl.cmd_plan_data(ctx, args.app, args.env, sync=False))
                return 0
            with pctl.locked(ctx):
                pctl.recover(ctx)
                spec = pctl.build_spec(ctx, args.app, args.env)
                emit({"result": pctl.deploy(ctx, spec, source="cli", approve=args.approve), "release": spec["release"]})
        elif c == "approve":
            with pctl.locked(ctx):
                emit({"approved": pctl.approve(ctx, args.app, args.env, args.release)})
        elif c == "rollback":
            if args.dry_run:
                act = ctx.active(args.app, args.env)
                if not act:
                    raise pctl.PctlError("nothing deployed")
                import intel
                tgt = args.to or next((r["release"] for r in reversed(ctx.history(args.app, args.env))
                                       if r["result"] == "active" and r["release"] != act["release"]), None)
                if not tgt:
                    raise pctl.PctlError("no previous healthy release")
                tgt = pctl.resolve_rid(ctx, args.app, args.env, tgt)
                tspec = pctl.load_release(ctx, args.app, args.env, tgt)
                d = intel.release_diff(pctl.public_release(pctl.load_release(ctx, args.app, args.env, act["release"])),
                                       pctl.public_release(tspec))
                d["schema"] = pctl.schema_check(ctx, args.app, args.env, tspec)
                sch = {"same": "databases: unchanged since that release ran",
                       "changed": "databases: CHANGED since that release ran (a rollback needs --schema-changed-ok)",
                       "unknown": "databases: not recorded when that release ran", "none": ""}[d["schema"]["state"]]
                emit(d, "\n".join([_human("diff", d)] + ([sch] if sch else []) + [f"  {c}" for c in d["schema"]["changes"]]))
                return 0
            with pctl.locked(ctx):
                pctl.recover(ctx)
                emit({"result": pctl.rollback(ctx, args.app, args.env, args.to, schema_changed_ok=args.schema_changed_ok)})
        elif c == "reconcile":
            with pctl.locked(ctx):
                res = pctl.reconcile(ctx, retry_failed=args.retry_failed)
            emit(res)
            return 1 if res["failed"] else 0
        elif c == "status":
            st = pctl.status(ctx)
            sw = " (live switches)" if st.get("switching") == "live" else ""
            au = st.get("automation") or {}
            bad = [j["name"] for j in au.get("jobs", []) if j["failed"]]
            held = [j["name"] for j in au.get("jobs", []) if j.get("paused")]
            lines = [f"proxy: {'up' if st['proxy'] else 'DOWN'}{sw}  memory committed {pctl.fmt_bytes(st['host']['committed_app_memory'])}"
                     f"/{pctl.fmt_bytes(st['host']['memory_budget'])}  available {pctl.fmt_bytes(st['host']['mem_available'])}",
                     f"automation: {au.get('mode', 'unknown')} ({sum(j['active'] for j in au.get('jobs', []))}/{len(pctl.AUTOMATION_JOBS)} timers)"
                     + (f"  FAILED: {', '.join(bad)}" if bad else "")
                     + (f"  paused by owner: {', '.join(held)}" if held else "")
                     + f"  console: {'listening on loopback' if (au.get('console') or {}).get('listening') else 'off'}"]
            for a in st["apps"]:
                hs = ",".join((c_["health"] or c_["state"]) for c_ in a["containers"]) or "no containers"
                lines.append(f"{a['app']}/{a['env']:<12} {a['release']}  {hs:<12} {pctl.fmt_bytes(sum(c_['memory'] or 0 for c_ in a['containers'])):>9}  {' '.join(a['hosts'])}"
                             + (f"  [awaiting approval: {a['pending']['release']}]" if a.get("pending") else ""))
            if not st["apps"]:
                lines.append("no apps deployed yet - see: pctl init --help")
            emit(st, "\n".join(lines))
        elif c == "releases":
            emit({"active": ctx.active(args.app, args.env), "history": ctx.history(args.app, args.env)[-20:]})
        elif c == "diff":
            import intel
            act = ctx.active(args.app, args.env) or {}
            to = pctl.resolve_rid(ctx, args.app, args.env, args.to) if args.to else act.get("release")
            frm = pctl.resolve_rid(ctx, args.app, args.env, args.frm) if args.frm else act.get("previous")
            if not (frm and to):
                raise pctl.PctlError("need two releases", hint="pctl releases <app> <env> lists release ids")
            d = intel.release_diff(pctl.public_release(pctl.load_release(ctx, args.app, args.env, frm)),
                                   pctl.public_release(pctl.load_release(ctx, args.app, args.env, to)))
            emit(d, _human("diff", d))
        elif c == "explain":
            d = pctl.explain(ctx, args.app, args.env)
            emit(d, _human("explain", d))
        elif c == "signals":
            d = pctl.signals_data(ctx, args.app, args.env, args.minutes)
            emit(d, _human("signals", d))
        elif c == "events":
            if args.action == "export":
                import auditlog
                if not args.since:
                    raise pctl.PctlError("events export needs --since (e.g. 2026-12-01 or '30 days ago')")
                try:
                    emit(auditlog.export(ctx, args.since, args.until, args.out))
                except (RuntimeError, ValueError, FileExistsError) as e:
                    raise pctl.PctlError(str(e)) from e
            elif args.run:                                  # one run among the last 5,000 events (12 characters do)
                if len(args.run) < 8:
                    raise pctl.PctlError("--run needs at least 8 characters of the id (pctl events shows 12)")
                d = [e for e in pctl.read_events(ctx, 5000) if str(e.get("run") or "").startswith(args.run)][-args.n:]
                emit(d, _human("events", d))
            else:
                d = pctl.read_events(ctx, args.n)
                emit(d, _human("events", d))
        elif c == "situation":
            d = pctl.situation_brief(ctx)
            emit(d, _human("situation", d))
        elif c == "doctor":
            d = pctl.doctor_findings(ctx)
            emit(d, _human("doctor", d))
            return 1 if any(f["severity"] in ("critical", "high") for f in d) else 0
        elif c == "logs":
            print("\n".join(pctl.read_logs(ctx, args.app, args.env, args.service, args.n)))
        elif c == "destroy":
            if not args.yes and sys.stdin.isatty():
                if input(f"type {args.app}/{args.env} to destroy it: ").strip() != f"{args.app}/{args.env}":
                    raise pctl.PctlError("not confirmed")
            with pctl.locked(ctx):
                pctl.destroy(ctx, args.app, args.env, args.purge_volumes)
            emit({"destroyed": f"{args.app}/{args.env}"})
        elif c == "watchdog":
            with pctl.locked(ctx):
                emit(pctl.watchdog(ctx))
        elif c == "service":
            import services as _svc
            me, a, rest = pctl, args.action, args.args
            need = lambda n: rest[n] if len(rest) > n else (_ for _ in ()).throw(pctl.PctlError(f"pctl service {a}: missing argument"))
            try:
                if a == "check":             # before upgrading to 0.20: which records root would now refuse (R7-3)
                    res = _svc.check_records(ctx)
                    emit(res, f"checked {res['checked']} service records; {len(res['refused'])} would be refused" +
                         "".join(f"\n  {r['service']}: {'; '.join(r['refused'])}" for r in res["refused"]))
                    return 1 if res["refused"] else 0
                if a == "list":
                    rows = _svc.all_services(ctx)
                    emit(rows, "\n".join(f"{s['kind']:8} {s['name']:20} {s['version']:7} {s['memory']:>6}  {s['ip']:15} "
                                         f"{'STOPPED ' if s.get('stopped') else ''}"
                                         f"backup {((s.get('last_backup') or {}).get('ts') or 'never')}  drill "
                                         f"{'ok ' + s['last_drill']['ts'] if (s.get('last_drill') or {}).get('ok') else 'none'}"
                                         for s in rows) or "no stateful services (pctl service create postgres NAME)")
                elif a == "show":
                    emit(_svc.health(me, ctx, need(0)))
                elif a == "create":
                    comps = None
                    if args.no_auth or args.storage or args.egress_allow or args.functions:
                        import supabase as _sb
                        comps = [c for c in _sb.DEFAULT_COMPONENTS if not (args.no_auth and c == "auth")]
                        comps += (["storage"] if args.storage else []) + (["egress"] if args.egress_allow else []) + \
                            (["functions"] if args.functions else [])
                    opts = {"egress_allow": args.egress_allow or [],
                            **({"public": {"host": args.public_host.lower(),
                                           "paths": [x for x in (args.public_paths or "").split(",") if x]}} if args.public_host else {})}
                    with pctl.locked(ctx, "services"):
                        emit(_svc.create(me, ctx, need(0), need(1), args.memory, args.cpus, who=ctx.actor or "cli", components=comps,
                                         options=opts))
                elif a == "functions":
                    if not args.manifest or not args.dir:
                        raise pctl.PctlError("usage: pctl service functions NAME --manifest functions.json --dir BUNDLE_DIR")
                    with pctl.locked(ctx, f"service-{need(0)}"):
                        emit(_svc.functions_deploy(me, ctx, rest[0], Path(args.manifest), Path(args.dir), who=ctx.actor or "cli"))
                elif a == "pitr":
                    import pitr as _pitr
                    sub = rest[1] if len(rest) > 1 else "status"
                    by = ctx.actor or "cli"
                    try:
                        if sub == "status":
                            st = _pitr.status(_svc, me, ctx, need(0))
                            w = st.get("window") or {}
                            emit(st, f"{rest[0]}: point-in-time recovery " + (
                                f"on, keeps {st['keep_days']} days; restore reaches {w.get('from')} .. {w.get('to')} "
                                f"({w.get('bases')} base backups, {w.get('segments')} WAL segments, "
                                f"{pctl.fmt_bytes(w.get('bytes') or 0)})" if st["on"] else f"off (pctl service pitr {rest[0]} on)")
                                 + "".join(f"\n[{x['severity']}] {x['title']}: {x['observations'][0]}" for x in st.get("findings") or []))
                        elif sub in ("on", "off", "base", "restore", "drop", "resume"):
                            with pctl.locked(ctx, f"service-{need(0)}"):
                                if sub == "resume":
                                    r = _pitr.resume(_svc, me, ctx, rest[0], discard=bool(args.discard_journal))
                                    emit(r, "\n".join(f"{x['database']}: {x['result']}" + (f" ({x['error']})" if x.get("error") else "")
                                                      for x in r) or "nothing was cut off")
                                elif sub == "on":
                                    emit(_pitr.enable(_svc, me, ctx, rest[0], args.keep_days or _pitr.DEFAULT_KEEP_DAYS, who=by))
                                elif sub == "off":
                                    emit(_pitr.disable(_svc, me, ctx, rest[0], who=by))
                                elif sub == "base":
                                    emit(_pitr.base_backup(_svc, me, ctx, rest[0]))
                                elif sub == "drop":
                                    emit(_pitr.drop(_svc, me, ctx, rest[0], need(2), args.confirm or "", who=by))
                                else:
                                    if not args.to:
                                        raise pctl.PctlError(f"usage: pctl service pitr {rest[0]} restore --to 2026-12-11T20:15:00Z "
                                                             "[--database DB [--replace --confirm DB]] [--keep]")
                                    r = _pitr.restore(_svc, me, ctx, rest[0], args.to, args.database, args.replace,
                                                      args.confirm or "", args.keep, who=by,
                                                      schema_changed_ok=bool(getattr(args, "schema_changed_ok", False)))
                                    emit(r, f"recovered {rest[0]} as of {r['target']} (base {r['base']}, last transaction "
                                            f"{r.get('replayed_until')}, {r['seconds_to_recover']} s): " +
                                         ", ".join(f"{d} {v['tables']} tables/{v['rows']} rows" for d, v in r["databases"].items()) +
                                         (f"\n{r['copy']['note']}" if r.get("copy") else
                                          "\nnothing in the live service changed; add --database DB to copy one back"))
                        else:
                            raise pctl.PctlError("pctl service pitr NAME [status|on|off|base|restore|drop COPY|resume]")
                    except _pitr.PitrError as e:
                        raise pctl.PctlError(str(e)) from e
                elif a == "reset":
                    with pctl.locked(ctx, f"service-{need(0)}"):
                        emit(_svc.reset(me, ctx, rest[0], args.confirm or "", who=ctx.actor or "cli"))
                elif a == "import-login":
                    import supabase as _sb
                    if not _svc.load(ctx, need(0)):
                        raise pctl.PctlError(f"no service {rest[0]!r}")
                    try:
                        emit(_sb.import_login(me, ctx, rest[0], args.source_host, args.source_ref, hours=args.hours))
                    except _sb.SupabaseError as e:
                        raise pctl.PctlError(str(e))
                elif a == "configure":
                    smtp_given = [v is not None for v in (args.smtp, args.smtp_user, args.smtp_from, args.smtp_sender_name)]
                    smtp = None if not any(smtp_given) else {"relay": args.smtp, "user": args.smtp_user, "sender": args.smtp_from,
                                                             "sender_name": args.smtp_sender_name}
                    smtp_pw = pctl._smtp_password(args.smtp_password_file) if args.smtp_password_file else None
                    with pctl.locked(ctx, f"service-{need(0)}"):
                        emit(_svc.configure(me, ctx, rest[0], egress_allow=args.egress_allow,
                                            public_host=args.public_host.lower() if args.public_host else None,
                                            public_paths=[x for x in (args.public_paths or "").split(",") if x] or None,
                                            site_url=args.site_url,
                                            redirect_urls=None if args.redirect_urls is None else
                                            [x.strip() for x in args.redirect_urls.split(",") if x.strip()],
                                            smtp=smtp, smtp_password=smtp_pw, smtp_off=args.smtp_off,
                                            who=ctx.actor or "cli"))
                elif a == "import":
                    import supabase as _sb
                    svc = _svc.load(ctx, need(0))
                    if not svc:
                        raise pctl.PctlError(f"no service {rest[0]!r}")
                    if not args.source_url_file:
                        raise pctl.PctlError("pctl service import NAME --source-url-file FILE (or - for stdin)")
                    url = pctl._source_url(args.source_url_file)
                    source_api = None
                    if args.source_key_file:
                        if args.source_key_file == "-":
                            import getpass
                            key = getpass.getpass("source secret key (not shown): ") if sys.stdin.isatty() else sys.stdin.readline()
                        else:
                            key = safefs.read_text(Path(args.source_key_file))
                        key = key.strip()
                        pctl._KNOWN_SECRETS.add(key)
                        with contextlib.suppress(Exception):
                            source_api = {"url": _sb.source_api_url(_sb.parse_pg_url(url)), "key": key}
                        if not (source_api or {}).get("url"):
                            raise pctl.PctlError("--source-key-file: the source URL's user is not a hosted project's pooler user (<user>.<ref>)")
                    with pctl.locked(ctx, f"service-{rest[0]}"):
                        try:
                            res = _sb.import_hosted(_svc, me, ctx, svc, url, dry_run=args.dry_run, accept=tuple(args.accept),
                                                   network=args.source_network, source_api=source_api,
                                                   sequence_gap=args.sequence_gap)
                        except _sb.SupabaseError as e:
                            raise pctl.PctlError(str(e))
                    if not args.dry_run:
                        pctl.rotate_history(_svc.state_dir(ctx) / rest[0] / "imports.jsonl", max_bytes=4 * 1024 * 1024,
                                            keep_lines=200)
                        pctl.append_jsonl(_svc.state_dir(ctx) / rest[0] / "imports.jsonl", res)
                        ctx.event("service.import", service=rest[0], ok=res.get("ok"), source=res.get("source_host"),
                                  rows=(res.get("proof") or {}).get("rows"), by=ctx.actor or "cli")
                    emit(res)
                    if not res.get("ok"):
                        return 3
                elif a == "catch-up":
                    import supabase as _sb
                    import supabase_catchup as _cu
                    svc = _svc.load(ctx, need(0))
                    if not svc:
                        raise pctl.PctlError(f"no service {rest[0]!r}")
                    if not args.source_url_file:
                        raise pctl.PctlError("pctl service catch-up NAME --source-url-file FILE [--apply [--apply-deletes]] [--exclude T]")
                    if args.apply_deletes and not args.apply:
                        raise pctl.PctlError("--apply-deletes goes with --apply")
                    url = pctl._source_url(args.source_url_file)
                    with pctl.locked(ctx, f"service-{rest[0]}"):
                        try:
                            res = _cu.catch_up(me, ctx, svc, url, network=args.source_network, apply=args.apply,
                                               deletes=args.apply_deletes, exclude=tuple(args.exclude))
                        except (_sb.SupabaseError, _cu.CatchupError) as e:
                            raise pctl.PctlError(str(e))
                    emit(res)
                    if not res.get("ok"):
                        return 3
                elif a == "migrate":
                    import supabase as _sb
                    svc = _svc.load(ctx, need(0))
                    if not svc or svc["kind"] != "supabase":
                        raise pctl.PctlError("pctl service migrate: needs a supabase service")
                    if not args.dir or not Path(args.dir).is_dir():
                        raise pctl.PctlError("pctl service migrate NAME --dir DIR (the app's *.sql files)")
                    files = [f for f in Path(args.dir).iterdir() if f.is_file() and f.suffix == ".sql"]
                    with pctl.locked(ctx, f"service-{rest[0]}"):
                        try:
                            plan = _sb.migrate(me, svc, files, dry_run=True)
                            res = plan
                            if plan["pending"] and not args.dry_run:
                                # schema changes are not undone by an app rollback: a restore point first, always
                                snap = None if args.baseline else _svc.backup(me, ctx, rest[0])
                                res = _sb.migrate(me, svc, files, baseline=args.baseline, by=ctx.actor or "cli")
                                res["restore_point"] = (snap or {}).get("ts")
                        except _sb.SupabaseError as e:
                            raise pctl.PctlError(str(e))
                    if res.get("applied"):
                        ctx.event("service.migrate", service=rest[0], files=[x["name"] for x in res["applied"]], mode=res["mode"],
                                  by=ctx.actor or "cli")
                    emit(res)
                elif a == "jobs":
                    import supabase as _sb
                    svc = _svc.load(ctx, need(0))
                    if not svc or svc["kind"] != "supabase":
                        raise pctl.PctlError("pctl service jobs: needs a supabase service")
                    if args.resume and args.hold:
                        raise pctl.PctlError("pctl service jobs: --resume or --hold, not both")
                    with pctl.locked(ctx, f"service-{rest[0]}"):
                        if args.resume or args.hold:
                            (_sb.jobs_release if args.resume else _sb.jobs_hold)(me, svc)
                            ctx.event("service.jobs", service=rest[0], action="resume" if args.resume else "hold",
                                      by=ctx.actor or "cli")
                        res = {"service": rest[0], **_sb.jobs_state(me, svc)}
                    emit(res, f"{rest[0]}: jobs {'HELD (pg_cron launches nothing)' if res['held'] else 'running'}, "
                              f"{res['active_jobs']} active job(s)")
                elif a in ("backup", "drill"):
                    with pctl.locked(ctx, f"service-{need(0)}"):
                        res = _svc.backup(me, ctx, rest[0]) if a == "backup" else _svc.drill(me, ctx, rest[0], who=ctx.actor or "cli")
                    emit(res)
                    if a == "drill" and not res.get("ok"):
                        return 3     # a failed proof is a failure for scripts and timers, not just a field in the output
                elif a == "start":
                    with pctl.locked(ctx, "services"), pctl.locked(ctx, f"service-{need(0)}"):
                        emit(_svc.start(me, ctx, need(0)))
                elif a == "stop":
                    with pctl.locked(ctx, f"service-{need(0)}"):
                        emit(_svc.stop(me, ctx, need(0), who=ctx.actor or "cli"))
                elif a == "delete":
                    with pctl.locked(ctx, "services"):
                        emit(_svc.delete(me, ctx, need(0), args.confirm or "", purge=args.purge, who=ctx.actor or "cli"))
                elif a == "resize":
                    if not args.memory:
                        raise pctl.PctlError("pctl service resize NAME --memory SIZE")
                    with pctl.locked(ctx, "services"), pctl.locked(ctx, f"service-{need(0)}"):
                        emit(_svc.resize(me, ctx, need(0), args.memory, who=ctx.actor or "cli"))
            except _svc.ServiceError as e:
                raise pctl.PctlError(str(e))
        elif c == "routes":       # paas-routes.service: lock-free, only re-addresses the releases being served
            emit({"refreshed": pctl.refresh_live(ctx)})
        elif c == "audit":
            if role == "admin":
                with contextlib.suppress(Exception):    # host profile and drift ride on the hourly audit timer
                    pctl.host_watch(ctx)
                if not pctl.in_broker():
                    with contextlib.suppress(Exception):    # so does the record of the backups Bridge shows (R10-5)
                        pctl.record_backup_facts(ctx)
            res = pctl.audit(ctx, emit=role == "admin")
            if role == "admin":
                try:                                     # serious findings reach the owner (pctl notify), once a day each
                    found = pctl.doctor_findings(ctx)
                    pctl.alert_findings(ctx, found)
                    counts = {}
                    for f in found:                      # the metrics export reads these counts (openmetrics.py)
                        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
                    pctl.write_atomic(ctx.state / "doctor-counts.json", json.dumps({"ts": pctl.now(), "counts": counts}))
                except Exception as e:  # noqa: BLE001 - the audit's own result still counts; the failure is said
                    pctl.log("warn", "the doctor's alerts could not be made", error=f"{type(e).__name__}: {e}"[:300])
            if pctl.can_read_firewall():                 # the Bridge reads this result; it cannot read the firewall itself
                with contextlib.suppress(OSError):
                    pctl.write_atomic(ctx.run / "cache" / "audit.json", json.dumps(res, default=str))
            emit(res)
            return 0 if res["ok"] else 2
        elif c == "drift":
            res = pctl.drift(ctx)
            emit(res)
            return 0 if res["ok"] else 3
        elif c == "boot":
            with pctl.locked(ctx):
                emit(pctl.boot(ctx))
        elif c == "edge":
            if args.action == "tunnel-binary":     # paas-tunnel.service pre-start (root): no lock needed
                emit(pctl.tunnel_binary(ctx))
            elif args.action == "ingress-binary":  # paas-ingress.service pre-start (root)
                emit(pctl.ingress_binary(ctx))
            else:
                with pctl.locked(ctx):
                    pctl.edge_up(ctx)
                emit({"edge": "up"})
        elif c == "access":
            if args.action not in ("status", "devices") and pctl.ROLES[role] < pctl.ROLES["admin"]:
                raise pctl.PctlError(f"pctl access {args.action} needs the admin role")
            res = pctl.access_action(ctx, args, pctl.caller()[1])
            if args.action == "add" and res.get("config"):
                emit(res, res["config"] + f"\n# device {res['device']} ({res['role']}) at {res['ip']}: paste the lines above "
                     "into the tunnel your WireGuard app created, below its own PrivateKey")
            else:
                emit(res)
        elif c == "vault":
            if args.action != "status" and pctl.ROLES[role] < pctl.ROLES["admin"]:
                raise pctl.PctlError(f"pctl vault {args.action} needs the admin role")
            res = pctl.vault_action(ctx, args, pctl.caller()[1])
            emit(res, pctl.vault_human(args.action, res))
        elif c == "domain":
            if args.action != "status" and pctl.ROLES[role] < pctl.ROLES["admin"]:
                raise pctl.PctlError("domain plan/apply/verify needs the admin role")
            emit(pctl.domain_action(ctx, args.action, args.domain, args.email, pctl.caller()[1]))
        elif c == "context":
            emit(pctl.platform_context(ctx, role))
        elif c == "crypto":
            import cryptoposture
            d = pctl.crypto_posture(ctx)
            emit(d, cryptoposture.human(d))
        elif c == "canary":
            import canary
            w = args.words
            try:
                if args.action == "status":
                    rows = canary.status(pctl, ctx, w[0] if w else None)
                    emit(rows, canary.human(rows))
                else:
                    if len(w) != 2:
                        raise pctl.PctlError(f"pctl canary {args.action} APP ENV")
                    pctl.validate_target(w[0], w[1])
                    ctx.actor = who
                    with pctl.locked(ctx):
                        st = canary.load(pctl, ctx, w[0], w[1])
                        if not st:
                            raise pctl.PctlError(f"{w[0]}/{w[1]}: no canary is running")
                        if args.action == "abort":
                            emit(canary.abort(pctl, ctx, w[0], w[1], args.reason or f"stopped by {who}", by=who,
                                              automatic=False, schema_changed_ok=args.schema_changed_ok))
                        else:
                            ev = canary.evidence(pctl, ctx, w[0], w[1], st)
                            emit({"promoted": st["release"], "result": canary.advance(pctl, ctx, w[0], w[1], st, ev, by=who, forced=True)})
            except canary.CanaryError as e:
                raise pctl.PctlError(str(e)) from None
        elif c == "release-step":
            import jobs
            pctl.validate_target(args.app, args.env)
            rows = []
            try:
                lines = jobs._lines(pctl, jobs.ledger_path(ctx, args.app, args.env))
            except jobs.JobError as e:
                raise pctl.PctlError(str(e)) from None
            for line in lines:
                with contextlib.suppress(ValueError, RecursionError):
                    rec = json.loads(line)
                    if isinstance(rec, dict):
                        rows.append(rec)
            if args.action == "status":
                last = {}
                for r in rows:
                    last[r.get("release")] = r
                emit(list(last.values())[-10:], "\n".join(f"{r.get('release', '')[:12]}  {r.get('phase'):<14} {r.get('ts')}"
                                                          for r in list(last.values())[-10:]) or "no release command has run")
            else:
                rid = args.release and pctl.resolve_rid(ctx, args.app, args.env, args.release)
                try:
                    rid = jobs.resolve_step(pctl, ctx, args.app, args.env, rid, args.action, ctx.actor or "cli")
                except jobs.JobError as e:
                    raise pctl.PctlError(str(e)) from None
                ctx.event("deploy.release_step_resolved", app=args.app, env=args.env, release=rid, decision=args.action,
                          by=ctx.actor or "cli")
                emit({"release": rid, "decision": args.action},
                     f"{rid[:12]}: " + ("its release command runs again at the next reconcile" if args.action == "rerun"
                                        else "recorded as completed; the deploy goes on without running it again"))
        elif c == "docker-guard":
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
        elif c == "registry-fence":
            import regfence
            try:
                if args.action == "apply":
                    res = regfence.apply()
                    ctx.event("registry.fenced", uids=res["uids"], bridge=res["bridge"])
                    emit(res, f"registry fence loaded: port {regfence.PORT} answers uid {', '.join(map(str, res['uids']))} "
                              f"only (bridge {res['bridge']})")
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
        elif c == "hostctl":
            import hostctl          # root: an app's logs leave it redacted with the values only root may read
            return hostctl.serve(idle=args.idle, redact=pctl.journal_redactor(ctx))
        elif c == "bridge":               # Bridge's changes, as root units the broker starts (rootcall.py)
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
        elif c == "jobs":
            import jobs
            w = args.words
            try:
                if args.action == "list":
                    rows = jobs.status(pctl, ctx, w[0] if w else None)
                    emit(rows, jobs.human(rows))
                elif args.action == "tick":
                    emit(jobs.tick(pctl, ctx))
                else:
                    if len(w) != 3:
                        raise pctl.PctlError(f"pctl jobs {args.action} APP ENV JOB")
                    pctl.validate_target(w[0], w[1])
                    if args.action == "history":
                        emit(jobs.history(pctl, ctx, w[0], w[1], w[2], args.n))
                    else:
                        trigger = args.trigger if args.action == "exec" else f"manual:{who}"
                        rec = jobs.execute(pctl, ctx, w[0], w[1], w[2], slot=args.slot, trigger=trigger)
                        emit(rec, f"{w[0]}/{w[1]}/{w[2]}: {rec['result']}" +
                             (f" (exit {rec.get('exit')}, {rec.get('seconds')} s)" if "exit" in rec else f": {rec.get('why', '')}")
                             + (f"\n{rec['output']}" if rec.get("output") else ""))
                        if rec["result"] not in ("ok",):
                            return 1
            except jobs.JobError as e:
                raise pctl.PctlError(str(e)) from None
        elif c == "report":
            r = pctl.environment_report(ctx)
            emit(r, json.dumps(r, indent=1))                  # meant to be pasted into an issue as it is
        elif c == "guide":
            import guide
            g = guide.steps(pctl, ctx, pctl.CONF_PATH)
            emit(g, guide.human(g, PRODUCT["name"]))
        elif c == "ingress":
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
        elif c == "notify":
            import notify
            try:
                if (args.set or args.off or args.test) and pctl.ROLES[role] < pctl.ROLES["admin"]:
                    raise pctl.PctlError("changing or testing notifications needs the admin role")
                if args.format and not args.set:
                    raise pctl.PctlError("--format goes with --set")
                if args.set or args.off:
                    url = "" if args.off else notify.check_url(args.set)
                    fmt = "" if args.off or args.format in (None, "auto") else args.format
                    if url:
                        notify.format_for(url, fmt or None)
                    with pctl.locked(ctx):
                        text, changed = notify.edit_conf(safefs.read_text(pctl.CONF_PATH), url, fmt)
                        if changed:
                            pctl.write_atomic(pctl.CONF_PATH, text, mode=pctl.CONF_PATH.stat().st_mode & 0o777)
                            ctx.p.update(tomllib.loads(text)["platform"])
                            ctx.event("notify.configured", address=notify.shown(url) if url else "off", by=who)
                    r = {**notify.status(ctx.notify_conf()), "changed": changed}
                elif args.test:
                    st = notify.status(ctx.notify_conf())
                    if not st["configured"]:
                        raise pctl.PctlError("no notify_url is set: pctl notify --set URL")
                    try:
                        code = notify.send(ctx.notify_conf(), {"ts": pctl.iso(), "event": "notify.test", "by": who},
                                           instance_identity(ctx.p).get("name"), pctl.redact, timeout=10)
                        r = {**st, "sent": code, "ok": 200 <= code < 300}
                    except Exception as e:      # the answer of the address is the result
                        r = {**st, "sent": 0, "ok": False, "error": str(e)[:200]}
                    ctx.event("notify.tested", ok=r["ok"], by=who)
                else:
                    r = notify.status(ctx.notify_conf())
            except notify.NotifyError as e:
                raise pctl.PctlError(str(e)) from e
            emit(r, notify.human(r))
            if r.get("sent") is not None and not r["ok"]:
                return 1
        elif c == "ask":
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
        elif c == "config":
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
        elif c == "import":
            import composeimport as ci
            try:
                if args.action == "status":
                    r = ci.status(ctx, args.target)
                    emit(r, f"{args.target}: {r.get('state')}" + (f" ({r['error']})" if r.get("error") else ""))
                elif args.action == "finish":
                    ctx.actor = who
                    r = ci.finish(pctl, ctx, args.target)
                    emit(r, f"{args.target}: committed {str(r.get('commit'))[:12]}; reconcile deploys it")
                else:
                    text = sys.stdin.read() if args.target == "-" else safefs.read_text(Path(args.target))
                    values = {}
                    for pair in args.set:
                        k, sep, v = pair.partition("=")
                        if not sep:
                            raise pctl.PctlError(f"--set {pair!r}: VAR=VALUE expected")
                        values[k.strip()] = v
                    opts = {"name": args.name or "", "values": values, "private": not args.public,
                            "kinds": {**{v: "secret" for v in args.secret}, **{v: "config" for v in args.plain}},
                            **({"hosts": {"production": [h.strip().lower() for h in args.host]}} if args.host else {}),
                            **({"route": args.route} if args.route else {}), **({"port": args.port} if args.port else {}),
                            **({"health_path": args.health} if args.health else {}), **({"memory": args.memory} if args.memory else {})}
                    if args.out:
                        r = ci.write_out(pctl, ctx, text, opts, Path(args.out))
                        emit(r, r["text"])
                    elif args.yes:
                        ctx.actor = who
                        ci.apply(pctl, ctx, text, opts, who, start=False)
                        r = ci.finish(pctl, ctx, opts["name"])
                        emit(r, f"{opts['name']}: committed {str(r.get('commit'))[:12]} and deploying")
                    else:
                        pl = ci.propose(pctl, ctx, text, opts)
                        emit(ci.public(pl), ci.human(pl) + ("\n\nimport: add --yes" if pl["mode"] == "local-commit" else
                                                             "\n\nwrite the files: add --out DIR, then commit them"))
            except ci.ImportError_ as e:
                raise pctl.PctlError(str(e)) from e
        elif c == "standby":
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
                        lines += [f"  {k:30} {'ok ' if v['ok'] else 'FAILED'} {v['age']} s ago" for k, v in prim["streams"].items()]
                        lines += [f"  [{x['severity']}] {x['title']}" for x in prim["findings"]]
                    if here:
                        hb = here["heartbeat"] or {}
                        lines.append(f"standby: primary heard from {hb.get('age')} s ago (version {hb.get('version')})")
                        lines += [f"  {k}: {'replaying' if v.get('in_recovery') else 'NOT replaying'}, until {v.get('replayed_until')}"
                                  for k, v in here["services"].items()]
                        lines += [f"  volume {v}" for v in here["volumes"]] + [f"  not covered: {x}" for x in here["not_covered"]]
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
                            f"on the standby run:\n  {r['on_the_standby']}\nand check: {r['compare']}")
                elif a == "accept":
                    r = sb.accept(pctl, args.primary_key or "", args.from_addr or "")
                    emit(r, f"accepting from {r['from']} into {r['incoming']} (this host key: {r['host_key_fingerprint']})\n{r['next']}")
                elif a == "ship":
                    with pctl.locked(ctx, "standby-ship"):
                        r = sb.ship(pctl, ctx, force=args.force)
                    emit(r, f"shipped {', '.join(r['shipped']) or 'nothing due'}" + (f"; FAILED {', '.join(r['failed'])}" if r["failed"] else "")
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
                            emit(r, "fence command: " + (" ".join(r["fence"]["command"]) if r["fence"] else "none"))
                        else:
                            with pctl.locked(ctx, "standby-ship"):
                                r = fencing.unfence(pctl, ctx, args.confirm or "")
                            emit(r, r["note"])
                    except fencing.FenceError as e:
                        raise pctl.PctlError(str(e)) from e
                elif a == "warm":
                    with pctl.locked(ctx, "standby-warm"):
                        r = sb.warm(_svc, pctl, ctx)
                    emit(r, "\n".join(f"{k}: {v['state']}" + (f", until {v.get('replayed_until')}" if v.get("replayed_until") else "")
                                      for k, v in r.items()) or "nothing to keep warm yet")
                else:
                    if args.plan:
                        r = sb.plan_promote(_svc, pctl, ctx, force=args.force)
                        emit(r, "\n".join([f"heartbeat {r['heartbeat_age']} s ago"] + [f"  - {x}" for x in r["steps"]] +
                                          [f"BLOCKED: {x}" for x in r["blockers"]] + [f"not covered: {x}" for x in r["not_covered"]]))
                    else:
                        with pctl.locked(ctx), pctl.locked(ctx, "standby-warm"):   # no replay while it moves
                            r = sb.promote(_svc, pctl, ctx, args.confirm or "", force=args.force, who=who)
                        rd = r["ready"]
                        emit(r, "\n".join([f"generation {r['generation']}" + (" (resumed)" if r["resumed"] else "") +
                                           f": promoted {r['promoted']} (fencing: {r.get('fencing')})",
                                           f"  data {'ok' if rd['data'] else 'NO'}, infrastructure "
                                           f"{'ok' if rd['infrastructure'] else 'NO'}, applications "
                                           f"{'ok' if rd['applications'] else 'NO'}, outside: {rd['external']}"]
                                          + r["steps"] + ["next:"] + [f"  {x}" for x in r["next"]]))
                        if not r["complete"]:
                            raise pctl.PctlError("the promotion is not complete (see above): run promote again once "
                                                 "what failed is fixed")
            except sb.StandbyError as e:
                raise pctl.PctlError(str(e)) from e
        elif c == "env":
            import envclone
            kw = {"hosts": args.hosts, "private": not args.public, "secrets": args.secrets, "data": args.data,
                  "drop": args.drop_secret or None}
            try:
                pr = envclone.propose(pctl, ctx, args.app, args.source, args.target, **kw)
                if args.apply:
                    if pr["mode"] != "local-commit":
                        raise envclone.CloneError("this server does not sign the state repository: commit the files "
                                                  "shown without --apply and sign the commit")
                    r = envclone.apply(pctl, ctx, args.app, args.source, args.target, pr["base"], who, **kw)
                    emit(r, f"{args.app}/{args.target}: committed {r['commit'][:12]}, reconcile deploys it now "
                            f"({', '.join(r['hosts']) or 'no host name'})")
                else:
                    risks = [f"[{r['level']}] {r['text']}" for r in pr["risks"]]
                    errs = [f"refused: {e}" for e in pr["validation"]["errors"]]
                    sz = pr["sizes"]
                    moved = [f"copy {k}: {pctl.fmt_bytes(v)}" for k, v in {**sz["volumes"], **sz["databases"]}.items()]
                    emit(envclone.public(pr), "\n".join(errs + risks + moved + [pr["diff"].rstrip()] +
                         [f"files: {', '.join(pr['files'])}",
                          "next: add --apply" if pr["mode"] == "local-commit" else
                          "next: commit these files to the state repository and sign the commit"]))
            except envclone.CloneError as e:
                raise pctl.PctlError(str(e)) from e
        elif c == "repo":
            repo_command(args, ctx, role, emit)
        elif c == "users":
            users_command(args, ctx, role, emit, pctl.caller()[1])
        elif c == "catalog":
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
            except catalog.CatalogError as e:
                raise pctl.PctlError(str(e)) from e
        elif c == "setup":
            import standalone
            try:
                if args.apply or args.move_signer:
                    if pctl.ROLES[role] < pctl.ROLES["admin"]:
                        raise pctl.PctlError("pctl setup --apply needs the admin role")
                    r = standalone.apply(pctl, ctx, pctl.CONF_PATH, only="signer" if args.move_signer else None)
                else:
                    r = standalone.plan(pctl, ctx, pctl.CONF_PATH)
            except standalone.SetupError as e:
                raise pctl.PctlError(str(e)) from e
            emit(r, standalone.human(r))
        elif c == "readiness":
            r = pctl.readiness(ctx)
            emit(r, "\n".join([f"production readiness: {r['ready']}/{r['total']}"] +
                              [f"  {'ok ' if i['ok'] else '-- '} {i['label']}: {i['detail']}" + ("" if i["ok"] else f"\n        next: {i['action']}") for i in r["items"]]))
        elif c == "autodeploy":
            import autodeploy as ad
            if args.action == "status":
                st = ad.status(pctl, ctx)
                emit(st, ad.human(st))
            elif pctl.ROLES[role] < pctl.ROLES["deploy"]:
                raise pctl.PctlError("running autodeploy needs the deploy role")
            else:
                if args.app and not pctl.NAME_RE.match(args.app):
                    raise pctl.PctlError(f"invalid app name {args.app!r}")
                emit(ad.run(pctl, ctx, only=args.app, dry_run=args.dry_run, retry=args.retry))
        elif c == "build":
            import autodeploy as ad
            import builder as bd
            mod = pctl
            server = {a: cfg for a, cfg in ad.configs(mod, ctx) if cfg.get("source") == "server"}
            if args.app and not pctl.NAME_RE.match(args.app):
                raise pctl.PctlError(f"invalid app name {args.app!r}")
            if args.action in ("log", "run", "recipe", "reset-cache") and not args.app:
                raise pctl.PctlError(f"pctl build {args.action} APP")
            try:
                build_command(args, ctx, role, mod, server, emit)
            except bd.BuildError as e:
                raise pctl.PctlError(str(e)) from e
        elif c == "broker-access":             # A-BROKER-UID step 3: root's files the broker's own user may reach
            import brokeraccess as ba
            if pctl.in_broker():
                raise pctl.PctlError("pctl broker-access runs as root, outside the broker")
            if args.action == "apply":
                r = ba.apply(ctx)
                # the doctor (Bridge's too) reads root's record of what the broker lacks, kept for an hour: up to
                # 0.23.0 it went on naming what this had just set right (R11-47)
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
        elif c == "image-gc":                  # B-GC: images no release, rollback target or upload needs
            import imagegc
            try:
                if args.settle:
                    r = imagegc.settle(pctl, ctx)
                else:
                    r = imagegc.collect(pctl, ctx, apply=args.apply, grace_days=args.grace_days,
                                        only=set(args.repository) if args.repository else None)
            except imagegc.GcError as e:
                raise pctl.PctlError(f"image-gc: {e}") from e
            if args.settle:
                emit(r, "image-gc: the registry " + ("was created again: it refuses deletes now" if r.get("recreated") else
                                                     "refuses deletes" if r.get("current") else
                                                     f"is left as it is ({r.get('skipped')})"))
            elif args.apply:
                reg = r.get("registry") or {}
                emit(r, r["skipped"] if r.get("skipped") else
                     f"image-gc: {len(r['removed'])} manifest(s) removed from the registry"
                     + (f", {reg['freed_bytes'] / 1048576:.1f} MiB freed" if reg.get("freed_bytes") is not None else "")
                     + (f" ({reg['skipped']})" if reg.get("skipped") else "")
                     + f"; {len(r['local_removed'])} image(s) removed from Docker's store"
                     + f", {r['local']['freed_bytes'] / 1048576:.1f} MiB")
            else:
                reg = r.get("registry") or {}
                lines = [f"image-gc (plan; --apply removes): registry: " +
                         (reg["skipped"] if reg.get("skipped") else
                          f"{reg['manifests']} manifest(s), {len(r['remove'])} would go"),
                         f"Docker's store: {r['local']['images']} image(s), {r['local']['remove']} would go"]
                lines += [f"  remove {v['repo']}@{v['digest'][:19]} (first seen {v['first_seen']})" for v in r["remove"][:50]]
                lines += [f"  remove local {', '.join(v['names'])[:120]}" for v in r["local_remove"][:50]]
                emit(r, "\n".join(lines))
        elif c == "release-integrity":         # B-SPECS, R11-18: what root takes from a stored release
            if args.action == "seal-legacy":
                r = pctl.seal_legacy(ctx, again=args.again)
                emit(r, f"release-integrity: {r['count']} older release(s) recorded"
                        + (f" ({r['why']}, {r['sealed_at']})" if r["why"] else ""))
            else:
                r = pctl.release_integrity(ctx)
                emit(r, f"release-integrity: {r['releases']} stored release(s), none refused" if not r["refused"] else
                     "\n".join(f"{x['app']}/{x['env']} {x['release'][:12]}: " + "; ".join(x["why"]) for x in r["refused"]))
                return 1 if r["refused"] else 0
        elif c == "integrations":
            import integrations as ig
            if args.action == "list":
                emit(ig.overview(ctx, pctl.backups_judged(ctx)))
            elif pctl.ROLES[role] < pctl.ROLES["admin"]:
                raise pctl.PctlError("changing or probing integrations needs the admin role")
            elif args.action == "rekey":         # bootstrap: the store to its own identity (A-BROKER-UID)
                if pctl.in_broker():
                    raise pctl.PctlError("pctl integrations rekey runs as root, outside the broker")
                r = ig.rekey(ctx)
                emit(r, r.get("skipped") or f"integrations: {len(r['rekeyed'])} re-encrypted to the store's own key, "
                        f"{len(r['kept'])} already, {len(r['unreadable'])} unreadable")
            elif not args.provider and args.action not in ("verify-lock", "rekey"):
                raise pctl.PctlError(f"which provider? one of: {', '.join(ig.PROVIDERS)}")
            elif args.action == "check":
                try:
                    emit(ig.check(pctl, ctx, args.provider))
                except ValueError as e:              # R2 is root's (backup.env), an unknown or unconnected provider
                    raise pctl.PctlError(str(e)) from None
            elif args.action == "verify-lock":    # root, with backup.env's key; then the Cloudflare token's reach
                pctl.backup_lock_check(ctx)
                judged = pctl.backups_judged(ctx)
                ig.unlock_check(pctl, ctx, judged.get("target"))
                emit(next(p for p in ig.overview(ctx, judged)["providers"] if p["id"] == "r2")["status"] or {})
            elif args.action == "disconnect":
                emit(ig.disconnect(ctx, args.provider, pctl.caller()[1]))
            else:   # secrets never on the command line (auditd records argv): JSON on stdin
                if sys.stdin.isatty():
                    raise pctl.PctlError("pipe the fields as JSON on stdin, or connect from Bridge > Integrations")
                try:
                    emit(ig.connect(pctl, ctx, args.provider, json.loads(sys.stdin.read(65536) or "{}"), pctl.caller()[1]))
                except ValueError as e:
                    raise pctl.PctlError(str(e)) from None
        elif c == "export":
            import export as _export
            try:
                emit(_export.export(pctl, ctx, args.to, volumes=not args.no_volumes))
            except _export.ExportError as e:
                raise pctl.PctlError(str(e)) from e
        elif c == "recovery-kit":
            emit(pctl.recovery_kit(ctx, args.to, args.passphrase, args.out, args.drill))
        elif c == "automation":
            if args.action == "status":
                emit(pctl.automation(ctx))
            else:
                if pctl.ROLES[role] < pctl.ROLES["admin"]:
                    raise pctl.PctlError("pausing or resuming background jobs needs the admin role")
                if not args.job:
                    raise pctl.PctlError(f"which job? one of: {', '.join(pctl.AUTOMATION_JOBS)}")
                emit(pctl.automation_set(ctx, args.job, args.action == "pause", args.reason))
        elif c == "backup" and args.action == "facts":     # root's record of the backups, for Bridge (R10-5); no lock:
            emit(pctl.record_backup_facts(ctx))              # a backup running meanwhile writes it again when it ends
        elif c == "backup" and args.action in ("run", "verify") and args.if_configured \
                and not Path(ctx.p["backup_env"]).exists():
            # a new install has no backup target until its owner sets one: the nightly unit then has nothing to do,
            # and the doctor says "Backups are not configured" (medium). It used to fail every night, which the
            # doctor and the owner's alerts called a failed job (high) (0.23.0 gate r3)
            pctl.log("info", "backups are not configured: nothing to do", backup_env=ctx.p["backup_env"])
            emit({"skipped": "backups are not configured", "backup_env": ctx.p["backup_env"]})
        elif c == "backup":
            with pctl.locked(ctx, "backup"):
                if args.action == "status":
                    emit(pctl.backup_status(ctx))
                elif args.action == "recovery":
                    emit(pctl.recovery_overview(ctx))
                elif args.action == "lock-rules":
                    emit(pctl.lock_rules(dt.date.today(), args.months, args.lock_days))
                elif args.action == "verify-lock":     # what tonight's backup checks, now (R11-37)
                    rec = pctl.backup_lock_check(ctx)
                    emit(rec or {"skipped": "deletion protection is checked for R2 monthly repositories at the bucket's "
                                            "root only (docs/runbooks/backup-restore.md)"})
                    return 0 if rec and rec["state"] == "granted" else 1
                elif args.action == "run":
                    emit(pctl.backup_run(ctx))
                elif args.action == "verify":
                    p = pctl.run(["restic", "check", "--read-data-subset=10%"], env=pctl.backup_env(ctx), check=False, timeout=7200)
                    ok = p.returncode == 0
                    ctx.event("backup.verify" if ok else "backup.failed", stage="verify")
                    pctl.backup_note(ctx, "verify", ok=ok, read_data_subset="10%")
                    emit({"ok": ok})
                    return 0 if ok else 1
                else:
                    res = pctl.backup_restore_test(ctx)
                    emit(res)
                    return 0 if res["ok"] else 1
        elif c == "metrics" and args.action == "export":
            import openmetrics
            sys.stdout.write(openmetrics.build(pctl, ctx))
        elif c == "metrics":
            import samples
            rows = samples.collect(pctl, ctx)
            with contextlib.suppress(Exception):    # the Prometheus snapshot (openmetrics.py): /run/paas-metrics/paas.prom
                import openmetrics
                openmetrics.write(pctl, ctx)
            with contextlib.suppress(Exception):    # outside-in watch rides on the metrics timer (every 10 min)
                pctl.external_watch(ctx)
            with contextlib.suppress(Exception):    # so does network intelligence (firewall, exposure, egress)
                pctl.network_intel(ctx)
            with contextlib.suppress(Exception):    # and drift, from a context that can render as 'nobody' (5 min)
                pctl.drift_cached(ctx, 300) if ctx.repo.exists() else None
            with contextlib.suppress(Exception):    # and the security audit, from a context that can read the firewall
                pctl.audit_cached(ctx, 600)
            with contextlib.suppress(Exception):    # and the situation briefing the console serves (5 min)
                pctl.situation_brief(ctx, refresh_after=270)
            emit({"rows": rows})
        elif c == "watch":
            res = pctl.external_watch(ctx, force=args.now)
            emit(res, "\n".join(f"{'ok ' if r.get('ok') else 'BAD'} {r['host']:32} {r.get('status', '-')!s:>4} "
                                 f"{r.get('ms', '-')!s:>5} ms  cert {r.get('cert_days', '-')} d  {'; '.join(r['problems'])}"
                                 for r in res.get("results", [])) or "no public hostnames to watch")
        elif c == "host":
            prof = pctl.host_profile(ctx, measure=args.measure or not (ctx.state / "host-profile.json").exists())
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
            if f.get("cpu_vulnerabilities_reported"):
                txt.append("  cpu vulnerabilities reported by the guest kernel: " + "; ".join(f"{k}: {v}" for k, v in f["cpu_vulnerabilities_reported"].items() if v.startswith("Vulnerable")))
            emit(prof, "\n".join(txt))
        elif c == "net":
            import netintel
            res = pctl.network_intel(ctx, force=True, probe=args.probe)
            txt = [netintel.summary(res["snapshot"])]
            for fam, r in ((res.get("probe") or {}).get("families") or {}).items():
                hs = r.get("https") or {}
                txt.append(f"  probe IPv{fam}: gateway {'ok' if (r.get('gateway_ping') or {}).get('ok') else 'NO'} · "
                           f"dns {sum(1 for d in r.get('dns', []) if d['ok'])}/{len(r.get('dns', []))} · "
                           f"https {'ok ' + str(hs.get('tls_ms')) + ' ms' if hs.get('ok') else 'FAIL ' + str(hs.get('error'))} · "
                           f"1500-byte packets {'pass' if (r.get('full_size_packets') or {}).get('ok') else 'LOST'} · src {r.get('source_address')}")
            if (res.get("probe") or {}).get("dependencies"):
                txt.append(netintel.dependency_summary(res["probe"]["dependencies"]))
            txt += [f"  [{x['severity']}] {x['title']}: {x['detail']} -> {x['next']}" for x in res["findings"]] or ["  no findings"]
            emit(res, "\n".join(txt))
            return 1 if any(x["severity"] in ("critical", "high") for x in res["findings"]) else 0
        elif c == "capacity":
            emit(pctl.capacity(ctx))
        elif c == "dashboard":
            emit({"written": str(pctl.dashboard(ctx))})
        elif c == "mcp":
            if not args.words:
                return pctl.cmd_mcp(ctx, role)
            r = pctl.mcp_remote_command(ctx, args, role, who)
            emit(r, mcp_remote_human(r))
        elif c == "console":
            import console
            if args.list or args.revoke:
                if pctl.ROLES[role] < pctl.ROLES["admin"]:
                    raise pctl.PctlError("listing or revoking sessions needs the admin role")
                if args.revoke:
                    n = console.revoke_tokens(ctx.run, args.revoke)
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
        elif c == "serve":
            import console, intel
            cdir = pctl.LIB_DIR.parent / "console" if (pctl.LIB_DIR.parent / "console").is_dir() else Path(f"/usr/local/share/{PRODUCT['id']}/console")
            hosts = {f"127.0.0.1:{args.port}", f"localhost:{args.port}"} | set(ctx.p.get("console_hosts", []))
            return console.serve(pctl, intel, port=args.port, idle=args.idle, console_dir=cdir, allowed_hosts=hosts)
        elif c == "broker":         # root half of the console (paas-console-broker.service); the front is unprivileged
            import console, intel
            return console.serve_broker(pctl, intel, idle=args.idle,
                                        allowed_hosts=set(ctx.p.get("console_hosts", [])))
        elif c == "secrets-restore":
            emit(pctl.secrets_restore(ctx))
        elif c == "actions":
            emit(pctl.list_actions(ctx), "\n".join(f"{a['id']}  {a['kind']} {a['app']}/{a['env']}  requested by {a['by']}  "
                                               f"{int(pctl.ACTION_TTL - (pctl.now() - a['ts']))}s left" for a in pctl.list_actions(ctx)) or "no pending actions")
        elif c == "confirm":
            with pctl.locked(ctx):
                emit(pctl.confirm_action(ctx, args.id))
        elif c == "secrets":
            data = sys.stdin.buffer.read()
            app_, _, env_ = args.scope.partition("/")
            pctl.validate_target(app_, env_)
            vals = pctl.parse_dotenv(data)  # validate before encrypting
            if vals.get("PAAS_SCOPE", args.scope) != args.scope:
                raise pctl.PctlError("PAAS_SCOPE in input does not match --scope")
            if "PAAS_SCOPE" not in vals:
                data = f"PAAS_SCOPE={args.scope}\n".encode() + data
            recips = [l.strip() for l in safefs.read_text(Path(args.recipients)).splitlines()
                      if l.strip() and not l.startswith("#")]
            pctl.native_age_recipients(recips)            # native keys only, one kind (see the function)
            pctl.run(["age", *sum((["-r", r] for r in recips), []), "-o", args.out], input=data, binary=True)
            emit({"written": args.out, "keys": len(pctl.parse_dotenv(data)) - 1, "recipients": len(recips)})
        return 0
    except BlockingIOError:
        print("pctl: another pctl operation holds the lock; retry shortly", file=sys.stderr)
        return 75
    except pctl.PctlError as e:
        pctl.log("error", str(e), **({"hint": e.hint} if e.hint else {}))   # scripts and agents need the way out too
        if sys.stderr.isatty():
            print(f"pctl: {e}" + (f"\nhint: {e.hint}" if e.hint else ""), file=sys.stderr)
        return 1

