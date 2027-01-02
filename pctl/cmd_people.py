"""`pctl org`, `pctl usage` and `pctl servers`: whose apps they are, what they used, and the other servers of this Bridge. Called by cli.main() like the other cmd_ modules."""
from __future__ import annotations

import time

pctl = None   # the pctl module, set by cli.main() before a command runs


def _org_table(rows: list[dict]) -> str:
    if not rows:
        return f"no organizations: sudo {pctl.PRODUCT['cli']} org make ID NAME"
    out = []
    for o in rows:
        out.append(f"{o['id']}  {o['name']}{'  (billed as ' + o['customer'] + ')' if o.get('customer') else ''}\n  apps: {', '.join(o['apps']) or 'none yet'}")
        out += [f"  {(x.get('email') or x['id']):<36} {x['role']:<8}{' '.join(f'{a}={r}' for a, r in x['apps'].items())}".rstrip() for x in o["people"]]
        out += [f"  invited: {i['email']} as {i['role']}, until {pctl.iso(i['exp'])} (id {i['id']})" for i in o["invites"]]
    return "\n".join(out)


def cmd_org(ctx, args, emit, role: str, who: str) -> int | None:
    import orgs
    import safefs
    import users as us
    import weblogin as wl
    a, w, st = args.action, args.words, wl.load()

    def need(n: int, what: str) -> None:
        if len(w) < n:
            raise pctl.PctlError(f"pctl org {a} {what}")

    def done(db: dict, kind: str, words: str, **kv) -> None:
        out = orgs.shown(db, w[0], admin=True)
        ctx.event(kind, org=w[0], **kv, by=who)
        emit({"org": out}, words + "\n" + _org_table([out]))
    try:
        if a == "list":
            safefs.record(us.STATE)                          # damaged: said, and not "no organizations"
            db = us.load(legacy=st)
            rows = [orgs.shown(db, i, admin=True) for i in sorted(orgs.of(db)) if not w or i in w]
            if w and len(rows) < len(set(w)):
                orgs.need(db, next(x for x in w if x not in orgs.of(db)))
            emit({"orgs": rows}, _org_table(rows))
        elif a == "make":
            need(1, "ID [NAME] [--customer ID]")
            with us.edit(legacy=st) as db:
                orgs.make(db, w[0], " ".join(w[1:]) or w[0], args.customer or "")
            done(db, "org.made", f"made. Its apps: sudo {pctl.PRODUCT['cli']} org apps {w[0]} APP ...", name=orgs.of(db)[w[0]]["name"])
        elif a == "change":
            need(1, "ID [NAME] [--customer ID]")
            with us.edit(legacy=st) as db:
                orgs.change(db, w[0], " ".join(w[1:]) or None, args.customer)
            done(db, "org.changed", "changed", name=orgs.of(db)[w[0]]["name"])
        elif a == "apps":
            need(1, "ID APP ... (all it is to have; none: it has no app)")
            known = {*(pctl.list_apps(ctx.repo) if ctx.repo.exists() else ()), *(app for app, _ in pctl.all_active(ctx))}
            with us.edit(legacy=st) as db:
                orgs.set_apps(db, w[0], w[1:])
            new = [x for x in w[1:] if x not in known]
            done(db, "org.changed", "these are its apps now" + (f" ({', '.join(new)}: this server has no such app yet)" if new else ""), apps=orgs.of(db)[w[0]]["apps"])
        elif a == "person":
            need(3, "ID WHO read|deploy|manager [APP=none|read|deploy ...]")
            with us.edit(legacy=st) as db:
                u = orgs.put(db, w[0], w[1], w[2], orgs.pairs(w[3:]), admin=True)
            done(db, "org.person", f"{u.get('email') or u['id']}: {w[2]}", user=u["id"], email=u.get("email"), role=w[2], apps=orgs.pairs(w[3:]) or None)
        elif a == "invite":
            need(2, "ID EMAIL [read|deploy|manager] [APP=none|read|deploy ...] [--days N]")
            h = wl.host(st)
            if not h:
                raise pctl.PctlError("turn on web sign-in first (pctl access web host --host panel.example.com): people open their invitation on that address")
            with us.edit(legacy=st) as db:
                token, rec = orgs.invited(db, w[0], w[1], w[2] if len(w) > 2 else "read", who, args.days or us.INVITE_DAYS, args.name, orgs.pairs(w[3:]), admin=True)
            ctx.event("user.invited", email=rec["email"], role=rec["org"]["role"], org=w[0], expires=rec["exp"], by=who)
            emit({"invite": us.public_invite("", rec), "link": f"https://{h}/#/invite/{token}"},
                 f"Send this link to {rec['email']} ({rec['org']['role']} in {orgs.of(db)[w[0]]['name']}). It works once, until {pctl.iso(rec['exp'])}:\n  https://{h}/#/invite/{token}")
        elif a == "leave":
            need(2, "ID WHO")
            with us.edit(legacy=st) as db:
                u = us.find(db, w[1]) or {"id": w[1]}
                orgs.leave(db, w[0], u["id"])
            done(db, "org.left", f"{u.get('email') or u['id']} sees {', '.join(x for x in orgs.access(db, u) if x) or 'nothing'} now", user=u["id"], email=u.get("email"))
        else:
            need(1, "ID")
            with us.edit(legacy=st) as db:
                o, gone = orgs.remove(db, w[0])
            ctx.event("org.removed", org=w[0], name=o["name"], people=len(gone), by=who)
            emit({"removed": w[0], "people": len(gone)}, f"{o['name']} is gone. Its apps go on ({', '.join(o['apps']) or 'it had none'}), and {len(gone)} account{'s' if len(gone) != 1 else ''} stay with what they were given besides")
    except us.UserError as e:
        raise pctl.PctlError(str(e)) from e


def cmd_usage(ctx, args, emit, role: str, who: str) -> int | None:
    import usage
    try:
        if args.on or args.off or args.url or args.new_secret:
            made = usage.configure(pctl, ctx, args, who)
            s = usage.status(pctl, ctx)
            emit({**s, **made}, usage.said(s) + (f"\n\nthe secret that signs what is sent, shown once (Standard Webhooks):\n{made['secret']}" if made["secret"] else ""))
        elif args.test:
            r = usage.test(pctl, ctx)
            emit(r, "it was taken" if r["ok"] else f"NOT TAKEN: {r['error']}")
            return 0 if r["ok"] else 1
        elif args.resend:
            r = usage.resend(pctl, ctx, args.resend)
            emit(r, f"{r['hours']} hours from {r['from']} go once more, within the next minutes")
        else:
            first, end = usage.span(args.month, args.since, args.until, time.time())
            got = {**usage.summed(ctx, first, end, args.by, app=args.app, env=args.env, org=args.org), **usage.status(pctl, ctx)}
            if args.csv:
                print(usage.as_csv(got))
            else:
                emit(got, (usage.human(got) + "\n" if got["rows"] or got["on"] else "") + usage.said(got))
    except usage.UsageError as e:
        raise pctl.PctlError(str(e)) from e


# ----------------------------------------------------------------------------------------------------- several servers in one Bridge
def _server_words(r: dict) -> str:
    said, head = r.get("said"), f"{r['name']}  {r['host']}{'' if r['port'] == 22 else ':' + str(r['port'])}"
    if not said:
        return f"{head}: {r.get('failed') or 'not asked yet'}"
    apps = said["apps"]
    ill = [f"{a['app']}/{a['env']}" for a in apps if a["healthy"] < a["of"] or not a["of"]] + [f"{a['app']}/{a['env']}" for a in said["not_serving"]]
    waits = [f"{a['app']}/{a['env']}" for a in apps if a["waits"]]
    worst = [f["title"] for f in said["findings"] if f["severity"] in ("critical", "high")]
    return "\n".join([head + (f": does not answer since {r.get('since')}. As of {r['at']}:" if r.get("failed") else f": answers, version {said['version']}, you may {'change' if said['role'] == 'deploy' else 'only look'}"),
                      *([f"  {r['failed']}"] if r.get("failed") else []),
                      f"  {len(apps)} app environments" + (f", not well: {', '.join(ill)}" if ill else ", all of them well" if apps else ""),
                      *([f"  waiting for a yes: {', '.join(waits)}"] if waits else []), *(f"  ! {t}" for t in worst[:3])])


def _deploy_here(ctx, args, emit) -> None:
    """What `deploy` of another server means here: what Git asks for, now. An app that is built from its repository goes that way."""
    import autodeploy as ad
    import cmd_apps
    if args.app not in {app for app, _ in ad.configs(pctl, ctx)}:
        cmd_apps.cmd_deploy(ctx, args, emit, "deploy", "")
        return
    got = ad.run(pctl, ctx, only=args.app, retry=True)
    row = next((t for t in got.get("targets") or [] if t["app"] == args.app), None)
    if not row or row["state"] in ("failed", "error", "config-error"):
        raise pctl.PctlError((row or {}).get("detail") or got.get("skipped") or got.get("sync_error") or f"{args.app} was not deployed", hint="on that server: pctl autodeploy status")
    emit({"result": row["state"], "detail": row.get("detail"), "commit": row.get("commit")})


def cmd_servers(ctx, args, emit, role: str, who: str) -> int | None:
    import cmd_apps
    import serverlink
    import servers
    a, w = args.action, args.words
    cmd_apps.pctl = pctl

    def need(n: int, what: str) -> None:
        if len(w) != n:
            raise pctl.PctlError(f"pctl servers {a} {what}".rstrip())
    if a == "list":
        rows = servers.look(pctl, ctx, w[0] if w else None)
        said = "\n".join(map(_server_words, rows)) or "this server knows no other one: pctl servers add NAME HOST (docs/servers.md)"
        may = serverlink.accepted() if role == "admin" and not w else []
        emit({"servers": rows, **({"accepted": may} if role == "admin" and not w else {})},
             said + "".join(f"\n{x['name']} at {x['from']} may {'look at this server and change it' if x['role'] == 'deploy' else 'look at this server'}" for x in may))
        return 1 if any(r.get("failed") for r in rows) else 0
    if a == "add":
        need(2, "NAME HOST [--port N] [--fingerprint SHA256:...]")
        r = servers.add(pctl, ctx, w[0], w[1], args.port, args.fingerprint)
        if r["state"] == "added":
            emit(r, f"{r['name']} is in this server's Bridge now; from here you may {'change it' if r['role'] == 'deploy' else 'look at it'}\n" + _server_words(r))
        else:
            emit(r, f"Not added yet. On {r['host']}, with {pctl.PRODUCT['name']} installed (--role read: it can only be looked at from here):\n  {r['on_the_other']}\n"
                    f"Then here:\n  {r['then']}\nIts host key as this server sees it: {r['fingerprint']}")
    elif a == "remove":
        need(1, "NAME")
        r = servers.remove(pctl, ctx, w[0])
        emit(r, f"{r['removed']} is not in this server's Bridge any more. On {r['host']}, `pctl servers refuse` ends what this one may do there")
    elif a == "accept":
        need(1, "NAME --key KEY --from ADDRESS --role read|deploy")
        r = serverlink.accept(pctl, ctx, w[0], args.key or "", args.from_addr or "", args.role or "")
        emit(r, f"{r['name']} at {r['from']} may {'look at this server and deploy, go back and restart here' if r['role'] == 'deploy' else 'look at this server'} now.\n"
                f"This machine's SSH host key is {r['host_key_fingerprint']}: give it to `pctl servers add` there as --fingerprint")
    elif a == "refuse":
        if len(w) > 1:
            need(1, "[NAME]")
        r = serverlink.refuse(pctl, ctx, w[0] if w else None)
        emit(r, f"{w[0] if w else 'no other server'} may ask {'nothing here' if w else 'anything here'} any more ({r['removed']} removed)")
    elif a == "serve":
        need(2, "NAME ROLE")
        run = {"deploy": _deploy_here, **{k: (lambda c, x, e, f=f: f(c, x, e, "deploy", "")) for k, f in
                                         (("approve", cmd_apps.cmd_approve), ("rollback", cmd_apps.cmd_rollback), ("restart", cmd_apps.cmd_restart))}}
        raise SystemExit(serverlink.serve(pctl, ctx, w[0], w[1], run))
    else:                                                                  # one of servers.ACTS
        if a == "approve" and len(w) == 3:                                 # the one it said last that it waits with
            w = [*w, next((x["waits"]["release"] for x in (servers.kept(ctx, w[0]).get("said") or {}).get("apps") or [] if [x["app"], x["env"]] == w[1:] and x["waits"]), "")]
            if not w[3]:
                raise pctl.PctlError(f"{w[0]} said of no release of {w[1]}/{w[2]} that it waits", hint=f"pctl servers list {w[0]}")
        need(4 if a == "approve" else 3, "SERVER APP ENV" + {"approve": " [RELEASE]", "rollback": " [--to RELEASE]"}.get(a, ""))
        r = servers.act(pctl, ctx, w[0], a, w[1], w[2], f"user:{who}", release=w[3] if a == "approve" else args.to, schema_changed_ok=args.schema_changed_ok)
        emit(r, f"{w[0]}: {w[1]}/{w[2]}: " + str((r["result"] or {}).get("detail") or (r["result"] or {}).get("result") or f"{a}: done"))
    return 0
