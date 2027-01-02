"""The commands about apps: what runs, what changes it, what it did. One function for each, called by cli.main() with
the parsed arguments. What a command returns is its exit code; nothing is 0."""
from __future__ import annotations

import contextlib
import json
import sys
from pathlib import Path

import plainwords
import readmodels
import safefs
from words import plural

pctl = None   # the pctl module, set by cli.main() before a command runs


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
        if a.get("kind") != "site" and a["state"] != "down" and a.get("detail"):
            out.append(f"    {a['detail']}")
        if a["blocks_later"]:
            out.append(f"    later blocks: {', '.join(a['blocks_later'])}")
        if a.get("at_risk"):
            out.append(f"    still working; if it fails: {', '.join(a['at_risk'])}")
        if a.get("kind") == "site":
            out.append(f"    {a['detail'] or 'not answering'}")
        if a.get("kind") == "site" or a["state"] == "not live":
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
        out = [data["message"]] + ([f"next:     {data['next']}"] if data.get("next") and not data.get("failure") else [])
        if data.get("failure"):
            f = data["failure"]
            out += [f"failed:   release {data['release']} {data['result']} at {data['stage']} ({data['ts']})"]
            out += [f"app said: {f['own']}"] if f.get("own") else []
            out += [f"cause:    {f['title']} [{f['class']}, {f['confidence']} confidence]",
                    f"why:      {f['explanation']}", f"evidence: {f['evidence'][:400]}"]
            out += [f"next:     {a}" for a in f["actions"]]
        return "\n".join(out)
    if c == "diff":
        if not data["changes"]:
            return f"{data['from']} -> {data['to']}: {'nothing changes' if 'stays' in data else 'identical'}"      # a rollback, or two releases
        return "\n".join([f"{data['from']} -> {data['to']}: {plural(len(data['changes']), 'change')}"]
                         + [f"  {ch['area']:<12} {ch['field']:<28} {json.dumps(ch['before'])} -> {json.dumps(ch['after'])} {ch['note']}"
                            for ch in data["changes"]])
    if c == "events":
        return "\n".join(event_line(e) for e in data) or "no events"
    if c == "signals":
        if not data["releases"]:
            return f"no traffic observed for {data['app']}/{data['env']} in the last {data['minutes']} min"
        rows = [f"{'release':<18}{'req':>8}{'5xx':>8}{'p50':>9}{'p95':>9}{'p99':>9}"]
        for rid, s in data["releases"].items():
            mark = " live" if rid == data["current"] else ""
            rows.append(f"{rid[:12]:<18}{s['requests']:>8}{s['error_rate']:>8.2%}{s['p50_ms']:>7.0f}ms{s['p95_ms']:>7.0f}ms{s['p99_ms']:>7.0f}ms{mark}")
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


SUBJECTS = ("host", "service", "device", "job", "provider", "email", "user", "domain", "client", "address", "which", "point")


def event_line(e: dict) -> str:
    """One event for a person: what, of which app, which release, and what tells it from the next one like it (a deploy, a
    rollback and an undone deploy were the same line until 0.25; a removed device and a paused job had no name until 0.26)."""
    subject = f"{e.get('app') or ''}{'/' if e.get('env') else ''}{e.get('env') or ''}" or next((str(e[k]) for k in SUBJECTS if e.get(k)), "")
    changed = e.get("settings") if isinstance(e.get("settings"), list) else []
    about = ["failed" if e.get("ok") is False else "", f"at {e['stage']}" if e.get("stage") else "", str(e.get("kind") or ""),
             f"role {e['role']}" if e.get("role") else "", ", ".join(map(str, changed)), str(e.get("reason") or ""),
             str(e.get("action") or ""), str(e.get("title") or ""), str(e.get("error") or e.get("detail") or "")]
    about = " ".join(": ".join(x for x in about if x).split())
    return (f"{e.get('ts', '?')}  {e.get('event', '?'):<26} {subject}{'  ' + str(e['release'])[:12] if e.get('release') else ''}"
            f"{'  by ' + str(e.get('actor') or e['by']) if e.get('actor') or e.get('by') else ''}{'  run ' + str(e['run'])[:12] if e.get('run') else ''}"
            f"{'  ' + (about if len(about) <= 200 else about[:199] + '…') if about else ''}")


def build_command(args, ctx, role: str, mod, server: dict, emit) -> None:
    """pctl build: the builds of apps with [autodeploy] build = "server" (builder.py)."""
    import builder as bd
    if args.action == "status":
        st = bd.status(mod, ctx, sorted(server))
        emit(st, bd.human(st))
    elif args.action == "log":
        print(pctl.redact(bd.read_log(ctx, args.app, args.sha)))
    elif args.action == "cache" and not args.apply:
        import buildcache
        r = bd.cache_plan(mod, ctx)
        emit(r, buildcache.human(r))
    elif args.action == "recipe":
        cfg = server.get(args.app) or pctl.try_build_config(args.app, pctl.load_paas(ctx.repo, args.app), None)
        if args.eject and pctl.ROLES[role] < pctl.ROLES["admin"]:
            raise pctl.PctlError("pctl build recipe --eject writes files on this server: it needs the admin role "
                            "(without --eject the files are printed)")
        r = bd.recipe_for(ctx, args.app, bd.with_runs(mod, ctx, args.app, cfg), args.ref)
        if args.eject:
            r["written"] = bd.write_eject(r, Path(args.eject))
        emit(r, bd.human_recipe(r) + (f"\nWritten: {', '.join(r['written'])}" if args.eject else ""))
    elif args.action in ("setup", "remote", "accept", "serve") and pctl.ROLES[role] < pctl.ROLES["admin"]:
        raise pctl.PctlError("preparing builds (on this server or another, or for another) needs the admin role")
    elif args.action in ("remote", "accept", "serve"):
        elsewhere_command(args, ctx, mod, emit)
    elif pctl.ROLES[role] < pctl.ROLES["deploy"]:
        raise pctl.PctlError(f"pctl build {args.action} needs the deploy role")
    elif args.action == "setup":
        emit(bd.setup(mod, ctx, refresh=args.refresh, log=lambda s: print(s, file=sys.stderr)))
    elif args.action == "work":
        emit(bd.work(mod, ctx, log=lambda s: print(s, file=sys.stderr)))
    elif args.action == "stop":
        bd.stop(ctx)
        emit({"stopped": True})
    elif args.action == "cache":
        r = bd.cache_enforce(mod, ctx)
        emit(r, r.get("skipped") or f"build caches: {len(r['removed'])} removed, {r['freed_bytes'] / 1e9:.1f} GB freed"
             + "".join(f"\n  {c['app']}: {c['why']}" for c in r["removed"])
             + "".join(f"\n  {c['app']}: not removed: {c['error']}" for c in r["failed"]))
        if r["failed"]:
            raise SystemExit(1)
    elif args.action == "reset-cache":
        emit(bd.reset_cache(ctx, args.app))
    else:
        cfg = server.get(args.app)
        if cfg is None or args.dockerfile:          # try a server build before switching the app over
            cfg = pctl.try_build_config(args.app, pctl.load_paas(ctx.repo, args.app), args.dockerfile)
        rec = bd.run_once(mod, ctx, args.app, bd.with_runs(mod, ctx, args.app, cfg), args.ref or cfg["branch"], log=lambda s: print(s, file=sys.stderr))
        emit(rec)
        if rec.get("state") != "ok":                # a failed try is a failed command, for scripts and CI alike
            raise SystemExit(1)


def elsewhere_command(args, ctx, mod, emit) -> None:
    """pctl build remote | accept | serve: the two ends of builds on another machine (buildserve.py)."""
    import buildserve
    if args.action == "serve":                       # what sshd starts here for another server: its answers go over stdout, and nothing else does
        raise SystemExit(buildserve.serve(mod, ctx, args.app or ""))
    if args.action == "accept":
        if args.off:
            r = buildserve.refuse(mod, ctx)
            emit(r, f"no other server can have its builds made here any more ({r['removed']} removed)")
            return
        r = buildserve.accept(mod, ctx, args.key or "", args.from_addr or "", log=lambda s: print(s, file=sys.stderr))
        emit(r, f"This machine builds for the server at {r['from']} now (isolation: {r['isolation']}).\n"
                f"This machine's SSH host key is {r['host_key_fingerprint']}: give it to `pctl build remote` there as --fingerprint")
        return
    if args.off:
        r = buildserve.off(ctx)
        emit(r, "builds run on this server" + (f" again. The key for the other machine stays in {r['keys']}; "
                                               "`pctl build accept --off` there ends what it may do" if r["was"] else ""))
        return
    if not args.app:
        r = buildserve.look(ctx)
        emit(r, f"builds run on {r['host']} (port {r['port']}, host key {r['fingerprint']}): {r['state']}" if r else
             "builds run on this server; pctl build remote HOST gives them to another machine (docs/remote-builds.md)")
        return
    r = buildserve.remote(mod, ctx, args.app, args.port, args.fingerprint)
    if r["state"] == "used":
        emit(r, f"builds run on {r['host']} now ({r['isolation']}, {r['memory_mb']} MiB for a build); pctl build remote --off brings them back")
    else:
        emit(r, f"Not used yet. On {r['host']}, with the same version of {pctl.PRODUCT['name']} installed:\n  {r['on_the_other']}\n"
                f"Then here:\n  {r['then']}\nIts host key as this server sees it: {r['fingerprint']}")


def repo_command(args, ctx, role: str, emit) -> None:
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
                raise __import__("desired").absent(pctl, ctx, f"{args.target} has no [autodeploy] repo")
            gr.ready(ctx, rp)
            r = {"app": args.target, "repo": rp["name"], **gr.heads(ctx, rp, args.target)}
            emit(r, f"{rp['name']}: readable, default branch {r['default_branch'] or '?'}, "
                    f"{len(r['branches'])} branches")
    except gr.RepoError as e:
        raise pctl.PctlError(str(e)) from e


def cmd_validate(ctx, args, emit, role: str, who: str) -> int | None:
    if args.repo and role != "admin":
        raise pctl.PctlError("--repo is restricted to admins (it makes root read an arbitrary directory)")
    repo = Path(args.repo) if args.repo else ctx.repo
    if not args.repo and args.app not in pctl.list_apps(repo):
        raise __import__("desired").absent(pctl, ctx, f"no app {args.app!r}", "pctl plan lists what Git asks for")
    paas = pctl.load_paas(repo, args.app)
    res = {}
    envs = [e for e in paas["env"] if e != "preview"] + list(pctl.list_previews(repo, args.app))
    import hostclaims
    import knownkeys
    import ports
    for e in envs:
        spec = pctl.build_spec(ctx, args.app, e, repo=repo)
        spec["violations"] = [*spec["violations"], *hostclaims.refusals(pctl, ctx, args.app, e, (spec.get("env_config") or {}).get("hosts"), repo, bool(args.repo)),
                              *ports.refusals(pctl, ctx, args.app, e, spec.get("env_config") or {}, repo, bool(args.repo))]
        warned = knownkeys.of_env(paas, "preview" if pctl.PREVIEW_RE.match(e) else e)
        res[e] = {"release": spec["release"], "violations": spec["violations"], **({"warnings": warned} if warned else {})}
    emit(res, plainwords.validate)                   # one key per environment: a commit that was not read is said beside it
    if not args.repo and (why := __import__("desired").unread(pctl, ctx)):
        pctl.log("warn", why)
    return 1 if any(r["violations"] for r in res.values()) else 0


def cmd_plan(ctx, args, emit, role: str, who: str) -> int | None:
    import desired
    emit(desired.plan(pctl, ctx, args.app, args.env), plainwords.plan)


def cmd_deploy(ctx, args, emit, role: str, who: str) -> int | None:
    import desired
    if args.dry_run:
        emit(desired.plan(pctl, ctx, args.app, args.env, by_hand=True), plainwords.plan)
        return 0
    desired.look(pctl, ctx)

    def deploy(ahead) -> str:
        nonlocal why, spec
        pctl.recover(ctx)
        why = desired.newest(pctl, ctx)
        if args.app not in pctl.list_apps(ctx.repo):
            raise desired.absent(pctl, ctx, f"no app {args.app!r}", "pctl plan lists what Git asks for")
        spec = pctl.build_spec(ctx, args.app, args.env)
        if spec["env_config"].get("enabled", True) is False:              # reconcile and --dry-run deploy nothing there either
            raise pctl.PctlError(f"{args.app}/{args.env} is switched off in Git (enabled = false in paas.toml): nothing was deployed",
                                 hint=f"take that line out, or end what still runs: pctl destroy {args.app} {args.env}")
        if pctl.awaits_first_image(spec):                                # nor this: it pulled an image nobody had built, and told that as a failure
            raise pctl.PctlError(f"{args.app}/{args.env}: no image yet: it is built on the next push or autodeploy run. Nothing was deployed",
                                 hint=f"pctl autodeploy status; pctl autodeploy run {args.app}")
        import holds                                 # a person asks for it: also one a person rolled back from
        holds.resume(pctl, ctx, args.app, args.env, spec["release"], asked=True)
        return pctl.deploy(ctx, spec, source="cli", approve=args.approve, ahead=ahead)
    import fetching
    why, spec = None, {}
    with pctl.locked(ctx) as turn:
        res = fetching.deployed(pctl, turn, deploy)
        emit({"result": res, "release": spec["release"], **({"note": why} if why else {})})


def cmd_resume(ctx, args, emit, role: str, who: str) -> int | None:
    import holds
    with pctl.locked(ctx):
        gone = holds.resume(pctl, ctx, args.app, args.env)
        if gone:
            ctx.event("deploy.resumed", app=args.app, env=args.env, releases=gone[:5])
    emit({"resumed": gone}, f"{args.app}/{args.env}: " + (
        "the next reconcile deploys what Git asks for again" if gone else "nothing was held back"))


def cmd_restart(ctx, args, emit, role: str, who: str) -> int | None:
    import restarts
    with pctl.locked(ctx):
        out = restarts.restart(pctl, ctx, args.app, args.env)
    emit(out, f"{args.app}/{args.env}: release {out['release'][:12]} was started again and is healthy ({out['seconds']} s)")


def cmd_approve(ctx, args, emit, role: str, who: str) -> int | None:
    with pctl.locked(ctx):
        import desired                       # Git may have moved on since the last pass: the question ends then
        with contextlib.suppress(pctl.PctlError):
            wants = pctl.build_spec(ctx, args.app, args.env)["release"]
            desired.withdraw(pctl, ctx, args.app, args.env, wants)
        emit({"approved": pctl.approve(ctx, args.app, args.env, args.release)})


def cmd_rollback(ctx, args, emit, role: str, who: str) -> int | None:
    if args.dry_run:
        act = ctx.active(args.app, args.env)
        if not act:
            raise pctl.PctlError("nothing deployed")
        import holds
        import hostclaims
        import intel
        tgt = holds.target(pctl, ctx, args.app, args.env, args.to)      # the very release the command goes to
        tspec = pctl.load_release(ctx, args.app, args.env, tgt)
        d = hostclaims.going_back(pctl, ctx, tspec, intel.release_diff(
            pctl.public_release(pctl.load_release(ctx, args.app, args.env, act["release"])), pctl.public_release(tspec)))
        import datastate
        d["schema"], _ = datastate.foreseen(pctl, ctx, args.app, args.env, tspec)
        sch = datastate.said(d["schema"])
        emit(d, "\n".join([_human("diff", d), *d["stays"]] + ([sch] if sch else []) + [f"  {c}" for c in d["schema"]["changes"]]
                          + [f"refused now: {why}" for why in d["refused"]]))
        return 0
    with pctl.locked(ctx):
        pctl.recover(ctx)
        emit({"result": pctl.rollback(ctx, args.app, args.env, args.to, schema_changed_ok=args.schema_changed_ok)})


def cmd_reconcile(ctx, args, emit, role: str, who: str) -> int | None:
    __import__("desired").look(pctl, ctx)
    with pctl.locked(ctx) as turn:
        res = pctl.reconcile(ctx, retry_failed=args.retry_failed, turn=turn)
        __import__("attention").tell_bridge(pctl, ctx)
    emit(res)
    return 1 if res["failed"] else 0


def cmd_status(ctx, args, emit, role: str, who: str) -> int | None:
    st = pctl.status(ctx)
    sw = " (live switches)" if st.get("switching") == "live" else ""
    au = st.get("automation") or {}
    bad = [j["name"] for j in au.get("jobs", []) if j["failed"]]
    held = [j["name"] for j in au.get("jobs", []) if j.get("paused")]
    lines = ([] if st["docker"] else ["Docker does not answer: what the apps do now is not known (pctl doctor)"]) + (
             [f"{st['away']} (pctl doctor)"] if st.get("away") else []) + [
             f"proxy: {'up' if st['proxy'] else 'DOWN' if st['docker'] else 'not known'}{sw}  memory committed {pctl.fmt_bytes(st['host']['committed_app_memory'])}"
             f"/{pctl.fmt_bytes(st['host']['memory_budget'])}  available {pctl.fmt_bytes(st['host']['mem_available'])}",
             f"automation: {au.get('mode', 'unknown')} ({sum(j['active'] for j in au.get('jobs', []))}/{len(pctl.AUTOMATION_JOBS)} timers)"
             + (f"  FAILED: {', '.join(bad)}" if bad else "")
             + (f"  paused by owner: {', '.join(held)}" if held else "")
             + f"  console: {'listening on loopback' if (au.get('console') or {}).get('listening') else 'off'}"]
    wide = max([16, *(len(a["app"] + a["env"]) + 1 for a in [*st["apps"], *(st.get("not_serving") or [])])])
    for a in st["apps"]:
        hs = ",".join((c_["health"] or c_["state"]) for c_ in a["containers"]) or ("no containers" if st["docker"] else "not known")
        lines.append(f"{a['app'] + '/' + a['env']:<{wide}}  {a['release'][:12]}  {hs:<12} {pctl.fmt_bytes(sum(c_['memory'] or 0 for c_ in a['containers'])):>9}  {' '.join(a['hosts'])}"
                     + ("  [private]" if a.get("private") else "") + (f"  [awaiting approval: {a['pending']['release'][:12]}]" if a.get("pending") else ""))
        if a.get("unreached"):
            lines.append(f"    nobody gets through to it since {a['unreached']['since']}: {a['unreached']['why']}  (next: pctl doctor)")
        if a.get("waiting"):
            w = a["waiting"]
            lines.append((f"    not on {str(w['release'])[:12]}, which Git asks for: " if w.get("release") else "    ") + str(w["why"])
                         + (f"  (next: {w['next']})" if w.get("next") else ""))
    for a in st.get("not_serving") or []:
        lines.append(f"{a['app'] + '/' + a['env']:<{wide}}  {'-':<12}  {a['said']}" + (f"  (next: {a['next']})" if a.get("next") else ""))
    if not st["apps"] and not st.get("not_serving"):
        import standbycare
        import standbyrole
        pair = standbycare.role(pctl, ctx)
        lines.append(standbyrole.headline(pair.get("standby") or {}).rstrip(".") + " (pctl standby status)" if pair.get("waiting") else
                     "no apps deployed yet (the next step: pctl guide)")
    emit(st, "\n".join(lines))


def cmd_releases(ctx, args, emit, role: str, who: str) -> int | None:
    emit({"active": ctx.active(args.app, args.env), "history": ctx.history(args.app, args.env)[-20:]}, plainwords.releases)


def cmd_diff(ctx, args, emit, role: str, who: str) -> int | None:
    import intel
    act = ctx.active(args.app, args.env) or {}
    to = pctl.resolve_rid(ctx, args.app, args.env, args.to) if args.to else act.get("release")
    frm = pctl.resolve_rid(ctx, args.app, args.env, args.frm) if args.frm else act.get("previous")
    if not (frm and to):
        raise pctl.PctlError("need two releases", hint="pctl releases <app> <env> lists release ids")
    d = intel.release_diff(pctl.public_release(pctl.load_release(ctx, args.app, args.env, frm)),
                           pctl.public_release(pctl.load_release(ctx, args.app, args.env, to)))
    emit(d, _human("diff", d))


def cmd_explain(ctx, args, emit, role: str, who: str) -> int | None:
    d = pctl.explain(ctx, args.app, args.env)
    emit(d, _human("explain", d))


def cmd_signals(ctx, args, emit, role: str, who: str) -> int | None:
    d = pctl.signals_data(ctx, args.app, args.env, args.minutes)
    emit(d, _human("signals", d))


def cmd_events(ctx, args, emit, role: str, who: str) -> int | None:
    if args.action in ("verify", "key") or args.sign:
        return _signed_events(ctx, args, emit, who)
    if args.files or args.key or args.org:
        raise pctl.PctlError("files and --key are for `pctl events verify`, --org is for a signed export: pctl events export --sign --org ID --since last --out FILE")
    if args.action == "export":
        import auditlog
        if not args.since:
            raise pctl.PctlError("events export needs --since (e.g. 2026-12-01 or '30 days ago')")
        try:
            emit(auditlog.export(ctx, args.since, args.until, args.out))
        except (RuntimeError, ValueError, FileExistsError) as e:
            raise pctl.PctlError(str(e)) from e
    elif args.since or args.until or args.out:      # the last N events were shown as if they were the answer
        raise pctl.PctlError("--since, --until and --out are for the whole trail: pctl events export --since '2 hours ago' [--out FILE]")
    elif args.run:                                  # one run among the last 5,000 events (12 characters do)
        if len(args.run) < 8:
            raise pctl.PctlError("--run needs at least 8 characters of the id (pctl events shows 12)")
        d = [e for e in pctl.read_events(ctx, 5000) if str(e.get("run") or "").startswith(args.run)][-args.n:]
        emit(d, _human("events", d))
    else:
        d = pctl.read_events(ctx, args.n)
        emit(d, _human("events", d))


def _signed_events(ctx, args, emit, who: str) -> int | None:
    import auditsign
    import users
    try:
        if args.action == "key":
            line = auditsign.public(pctl)
            emit({"public_key": line, "fingerprint": auditsign.fingerprint(line), "namespace": auditsign.NAMESPACE}, f"{line} {auditsign.NAMESPACE}")
        elif args.action == "verify":
            if not args.files:
                raise pctl.PctlError("pctl events verify FILE ... [--key FILE]")
            line = safefs.read_text(Path(args.key)).strip() if args.key else auditsign.public(pctl)
            if not auditsign.fingerprint(line):
                raise pctl.PctlError(f"{args.key} holds no public key: it is one line that begins with ssh-ed25519")
            r = auditsign.verify(args.files, " ".join(line.splitlines()[0].split()[:2]))
            emit(r, auditsign.human(r))
            return 0 if r["ok"] else 1
        elif args.action != "export" or not args.since or not args.out:
            raise pctl.PctlError("a signed export: pctl events export --sign --since last|TIME --out FILE [--until TIME] [--org ID]")
        else:
            r = auditsign.export(pctl, ctx, args.since, args.until, args.out, args.org, who)
            emit(r, lambda r: f"{r['file']} and {r['signature']}: number {r['number']} of the {r['scope']}, {r['events']} events from {r['since']} to {r['until']}\n"
                              f"whoever checks it needs this server's public key, given to them another way: {pctl.PRODUCT['cli']} events key ({r['key']})")
    except (auditsign.AuditError, users.UserError, RuntimeError, ValueError, OSError) as e:
        raise pctl.PctlError(str(e)) from e


def cmd_situation(ctx, args, emit, role: str, who: str) -> int | None:
    d = pctl.situation_brief(ctx)
    emit(d, _human("situation", d))


def cmd_doctor(ctx, args, emit, role: str, who: str) -> int | None:
    d = pctl.doctor_findings(ctx)
    emit(d, _human("doctor", d))
    return 1 if any(f["severity"] in ("critical", "high") for f in d) else 0


def _search_logs(ctx, args, emit) -> int:
    import logsearch
    if args.release:
        raise pctl.PctlError("--release shows the end of the log that a failed release left; it cannot be searched")
    got = logsearch.search(pctl, ctx, args.app, args.env, args.service, text=args.grep, since=args.since, until=args.until, n=args.n)
    print(f"pctl: {logsearch.words(got)}", file=sys.stderr)
    if got["lines"] or args.json:
        emit(got, "\n".join(got["lines"]))
    return 0 if got["lines"] else 1


def cmd_logs(ctx, args, emit, role: str, who: str) -> int | None:
    if args.grep or args.since or args.until:
        return _search_logs(ctx, args, emit)
    lines, kept = [] if args.release else pctl.read_logs(ctx, args.app, args.env, args.service, args.n), None
    if not lines:                     # a release that failed is gone; the end of its log is in the history
        want = pctl.resolve_rid(ctx, args.app, args.env, args.release) if args.release else None
        kept = next((r for r in reversed(ctx.history(args.app, args.env)) if r.get("logs") and
                     (r.get("release") == want if want else r.get("result") == "failed")), None)
        lines = pctl.redact(str(kept["logs"])).splitlines()[-args.n:] if kept else []
    if kept:
        print(f"release {kept['release'][:12]} failed at {kept.get('stage')} on {kept.get('ts')}; the end of its log, "
              "kept in the history:", file=sys.stderr)
    elif not lines:
        print(f"pctl: no log of {args.app}/{args.env}" + (f"/{args.service}" if args.service else "")
              + (f" for release {args.release[:12]}" if args.release else ""), file=sys.stderr)
        return 1
    print("\n".join(lines))


def cmd_destroy(ctx, args, emit, role: str, who: str) -> int | None:
    import desired
    import removal
    desired.look(pctl, ctx)
    with pctl.locked(ctx):                # that it is to end was pushed a moment ago, most likely
        desired.newest(pctl, ctx)
    again = removal.asked_for(pctl, ctx, args.app, args.env)
    if not args.yes:
        what = " and delete its volumes" if args.purge_volumes else ""
        if not sys.stdin.isatty():        # up to 0.25 a script or an agent's shell was not asked at all
            raise pctl.PctlError(f"not confirmed: nobody is there to ask whether to destroy {args.app}/{args.env}{what}",
                                 hint=f"pctl destroy {args.app} {args.env}{' --purge-volumes' if args.purge_volumes else ''} --yes")
        if input((f"{again}.\n" if again else "") + f"type {args.app}/{args.env} to destroy it{what}: ").strip() != f"{args.app}/{args.env}":
            raise pctl.PctlError("not confirmed")
    with pctl.locked(ctx):
        pctl.destroy(ctx, args.app, args.env, args.purge_volumes)
    kept = [] if args.purge_volumes else removal.volumes(pctl, args.app, args.env)
    emit({"destroyed": f"{args.app}/{args.env}", **({"volumes_kept": kept} if kept else {}), **({"note": again} if again else {})},
         lambda d: f"{d['destroyed']} is gone" + (", its volumes too" if args.purge_volumes else "") + (f". {d['note']}" if "note" in d else "")
         + (f". Its data stays: {', '.join(kept)} (pctl destroy {d['destroyed'].replace('/', ' ')} --purge-volumes)" if kept else ""))


def cmd_watchdog(ctx, args, emit, role: str, who: str) -> int | None:
    import alive
    import aside
    import doctor
    import doors
    import reach
    import svcrevive
    import unsent
    shut, cut = [], []
    with aside.part(pctl, ctx, "the doors to the internet"):       # they do not need Docker
        shut = doors.watch(pctl, ctx)
    with aside.part(pctl, ctx, "messages that wait"):              # nor do these
        unsent.again(ctx, pctl.instance_identity(ctx.p).get("name"), pctl.redact, pctl.log)
    if why := doctor.docker_watch(pctl, ctx):        # nothing below works without it
        raise pctl.PctlError(why if why.startswith("Docker ") else f"Docker does not answer: {why}", hint="systemctl status docker")
    back: list[str] = []
    with aside.part(pctl, ctx, "restores that were cut off"):     # without the lock: they take it where they need it
        back = svcrevive.restores(pctl, ctx)
    with pctl.locked(ctx):
        did = pctl.watchdog(ctx)
    with aside.part(pctl, ctx, "whether the proxy gets through to the apps"):    # after what it put right, and without the lock too
        cut = reach.watch(pctl, ctx)
    emit({**did, "actions": shut + back + did["actions"] + cut})
    with aside.part(pctl, ctx, "the sign of life"):                # after a pass that went through, and holding no lock
        alive.ping(ctx, pctl.redact, pctl.log)


def cmd_routes(ctx, args, emit, role: str, who: str) -> int | None:
    # paas-routes.service: lock-free, only re-addresses the releases being served
    emit({"refreshed": pctl.refresh_live(ctx)})


def cmd_audit(ctx, args, emit, role: str, who: str) -> int | None:
    if role == "admin":
        import aside
        with aside.part(pctl, ctx, "the machine's profile"):    # it and its drift ride on the hourly audit timer
            pctl.host_watch(ctx)
        if not pctl.in_broker():
            with aside.part(pctl, ctx, "the record of the backups"):      # what Bridge shows of them
                pctl.record_backup_facts(ctx)
            try:                                    # and, once a day, the question for a newer release
                import newrelease
                newrelease.look(pctl, ctx)
            except Exception as e:                  # noqa: BLE001 - the audit is what this run is for
                pctl.log("warn", "could not look for a newer release", error=str(e)[:200])
            with aside.part(pctl, ctx, "the list of what the upgrade asks"):
                import upgradelist
                upgradelist.tick(pctl, ctx)
    if role == "admin":              # first: with Docker down the audit itself cannot be made, and that is what to tell
        try:                                     # serious findings reach the owner (pctl notify), once a day each
            found = pctl.doctor_findings(ctx)
            __import__("attention").tell_bridge(pctl, ctx)
            pctl.alert_findings(ctx, found)
            counts = {}
            for f in found:                      # the metrics export reads these counts (openmetrics.py)
                counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
            pctl.write_atomic(ctx.state / "doctor-counts.json", json.dumps({"ts": pctl.now(), "counts": counts}))
        except Exception as e:  # noqa: BLE001 - the audit's own result still counts; the failure is said
            pctl.log("warn", "the doctor's alerts could not be made", error=f"{type(e).__name__}: {e}"[:300])
    res = pctl.audit(ctx, emit=role == "admin")
    if pctl.can_read_firewall():                 # the Bridge reads this result; it cannot read the firewall itself
        with contextlib.suppress(OSError):
            pctl.write_atomic(readmodels.cache_file(ctx, "audit"), json.dumps(res, default=str))
    emit(res, plainwords.audit)
    return 0 if res["ok"] else 2


def cmd_drift(ctx, args, emit, role: str, who: str) -> int | None:
    res = pctl.drift(ctx)
    emit(res, plainwords.drift)
    return 0 if res["ok"] else 3


def cmd_boot(ctx, args, emit, role: str, who: str) -> int | None:
    with pctl.locked(ctx):
        emit(pctl.boot(ctx))


def cmd_canary(ctx, args, emit, role: str, who: str) -> int | None:
    import canary
    w = args.words
    try:
        if args.action == "status":
            rows = canary.status(pctl, ctx, w[0] if w else None)
            emit(rows, canary.human(rows))
        elif args.action == "history":
            if len(w) not in (1, 2):
                raise pctl.PctlError("pctl canary history APP [ENV]")
            rows = canary.past(pctl, ctx, *w)
            emit(rows, canary.told(rows))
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


def cmd_data(ctx, args, emit, role: str, who: str) -> int | None:
    import epochs
    if args.set_epoch is None:
        d = epochs.show(pctl, ctx, args.app, args.env)
    else:
        with pctl.locked(ctx):
            d = epochs.put(pctl, ctx, args.app, args.env, args.set_epoch)
    emit(d, epochs.human(d))


def cmd_rehearse(ctx, args, emit, role: str, who: str) -> int | None:
    import rehearse
    pctl.validate_target(args.app, args.env)
    if args.list:
        rows = rehearse.load(ctx, args.app, args.env)
        emit(rows, "\n\n".join(f"{r['ts']}  {r['release'][:12]}, back to {r['against'][:12]}\n{rehearse.human(r)}" for r in rows) or "never rehearsed")
    else:
        import desired
        ctx.actor, why = who, ""
        if not args.release:                       # the next one: what Git asks for now
            desired.look(pctl, ctx)
            with pctl.locked(ctx):
                why = desired.newest(pctl, ctx)
        res = rehearse.run(pctl, ctx, *rehearse.pair(pctl, ctx, args.app, args.env, args.release), who=who)
        emit(res, rehearse.human(res) + "\nProduction was not touched. The copies were removed." + (f"\n{why}" if why else ""))
        return {"safe": 0, "unsafe": 3}.get(res["verdict"], 4)


def cmd_release_step(ctx, args, emit, role: str, who: str) -> int | None:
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
            rid = jobs.resolve_step(pctl, ctx, args.app, args.env, rid, args.action, ctx.actor or "cli",
                                    after_restore=args.after_restore)
        except jobs.JobError as e:
            raise pctl.PctlError(str(e)) from None
        ctx.event("deploy.release_step_resolved", app=args.app, env=args.env, release=rid, decision=args.action,
                  by=ctx.actor or "cli")
        try:
            ran = jobs.run_on_live(pctl, ctx, args.app, args.env, rid, ctx.actor or "cli") if args.action == "rerun" else None
        except jobs.JobError as e:
            raise pctl.PctlError(str(e)) from None
        if ran:                                # the release that serves: nothing would deploy it again
            emit({"release": rid, "decision": args.action, **{k: ran[k] for k in ("ok", "exit", "seconds", "output")}},
                 f"{rid[:12]}: its release command " + (f"ran again in {ran['seconds']} s" if ran["ok"] else
                                                        f"exited {ran['exit']}:\n{ran['output'][-2000:]}"))
            return 0 if ran["ok"] else 1
        emit({"release": rid, "decision": args.action},
             f"{rid[:12]}: " + ("its release command runs again at the next reconcile" if args.action == "rerun"
                                else "recorded as completed; the deploy goes on without running it again"))


def cmd_jobs(ctx, args, emit, role: str, who: str) -> int | None:
    import jobs
    w = args.words
    try:
        if args.action == "list":
            rows = jobs.status(pctl, ctx, w[0] if w else None)
            emit(rows, jobs.human(rows))
        elif args.action == "tick":
            import lostdata
            fence, away = pctl.fenced_now(ctx), lostdata.known(pctl, ctx)              # its jobs run on the server that took over
            emit({"skipped": f"this server is fenced: {fence.get('why')}" if fence else lostdata.said(away)} if fence or away else jobs.tick(pctl, ctx))
        elif args.action == "copied":
            jobs.from_a_copy(pctl, ctx)
            emit({"copied": True}, "noted: no slot from before the next minute is started by itself; pctl jobs history says which were due")
        else:
            if len(w) != 3 + (args.action == "resolve"):
                raise pctl.PctlError(f"pctl jobs {args.action} APP ENV JOB" + (" RUN" if args.action == "resolve" else ""))
            pctl.validate_target(w[0], w[1])
            if args.action == "history":
                rows = jobs.history(pctl, ctx, w[0], w[1], w[2], args.n)
                if not rows and not any((r["env"], r["job"]) == (w[1], w[2]) for r in jobs.status(pctl, ctx, w[0])):
                    raise pctl.PctlError(f"{w[0]}/{w[1]} has no job {w[2]!r}, and none of that name ever ran there",
                                         hint=f"pctl jobs list {w[0]}")
                emit(rows, plainwords.runs)
            elif args.action == "resolve":
                rec = jobs.resolve_run(pctl, ctx, w[0], w[1], w[2], w[3], ctx.actor or "cli")
                emit(rec, f"{w[0]}/{w[1]}/{w[2]}: run {w[3]} is closed as {rec['result']}; the next one may start")
            else:
                if fence := pctl.fenced_now(ctx):
                    raise pctl.Fenced(f"this server is fenced ({fence.get('why')}): it runs no jobs", hint="pctl standby status")
                trigger = args.trigger if args.action == "exec" else f"manual:{who}"
                rec = jobs.execute(pctl, ctx, w[0], w[1], w[2], slot=args.slot, trigger=trigger)
                emit(rec, f"{w[0]}/{w[1]}/{w[2]}: {rec['result']}" +
                     (f" (exit {rec.get('exit')}, {rec.get('seconds')} s)" if "exit" in rec else f": {rec.get('why', '')}")
                     + (f"\n{rec['output']}" if rec.get("output") else ""))
                if rec["result"] not in ("ok",):
                    return 1
    except jobs.JobError as e:
        raise pctl.PctlError(str(e)) from None


def cmd_env(ctx, args, emit, role: str, who: str) -> int | None:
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
            if args.out and not errs:
                import appsettings
                emit({**envclone.public(pr), "out": args.out}, "\n".join(risks + [appsettings.write_out(pr["_files"], Path(args.out))]))
                return None
            sz = pr["sizes"]
            moved = [f"copy {k}: {pctl.fmt_bytes(v)}" for k, v in {**sz["volumes"], **sz["databases"]}.items()]
            emit(envclone.public(pr), "\n".join(errs + risks + moved + [pr["diff"].rstrip()] +
                 [f"files: {', '.join(pr['files'])}",
                  "next: another name with --host, or what is refused above" if errs else "next: add --apply" if pr["mode"] == "local-commit" else
                  "next: --out DIR writes these files; copy them to the state repository and sign the commit"]))
    except envclone.CloneError as e:
        raise pctl.PctlError(str(e)) from e


def cmd_repo(ctx, args, emit, role: str, who: str) -> int | None:
    repo_command(args, ctx, role, emit)


def cmd_readiness(ctx, args, emit, role: str, who: str) -> int | None:
    import standbyrole
    r = pctl.readiness(ctx)
    emit(r, "\n".join((["This server waits to take over from another one, which is the one that serves: its readiness is what counts (there: pctl "
                        "readiness).", ""] if standbyrole.waits(pctl, ctx) else []) +
                      [f"production readiness: {r['ready']}/{r['total']}"] +
                      [f"  {'ok ' if i['ok'] else '-- '} {i['label']}: {i['detail']}" + ("" if i["ok"] else f"\n        next: {i['action']}") for i in r["items"]]))


def cmd_autodeploy(ctx, args, emit, role: str, who: str) -> int | None:
    import autodeploy as ad
    if args.action == "status":
        st = ad.status(pctl, ctx)
        emit(st, ad.human(st))
    elif pctl.ROLES[role] < pctl.ROLES["deploy"]:
        raise pctl.PctlError("running autodeploy needs the deploy role")
    else:
        if args.app and not pctl.NAME_RE.match(args.app):
            raise pctl.PctlError(f"invalid app name {args.app!r}")
        if args.app and args.app not in {a for a, _ in ad.configs(pctl, ctx)}:
            with contextlib.suppress(pctl.PctlError):                 # pushed a moment ago, or a server that was just put back
                ad._sync(pctl, ctx)
            if args.app not in {a for a, _ in ad.configs(pctl, ctx)}:
                raise __import__("desired").absent(pctl, ctx, f"{args.app} has no [autodeploy] table", "docs/autodeploy.md")
        emit(ad.run(pctl, ctx, only=args.app, dry_run=args.dry_run, retry=args.retry))


def cmd_build(ctx, args, emit, role: str, who: str) -> int | None:
    import autodeploy as ad
    import builder as bd
    mod = pctl
    server = {a: cfg for a, cfg in ad.configs(mod, ctx) if cfg.get("source") == "server"}
    if args.app and args.action not in ("remote", "serve") and not pctl.NAME_RE.match(args.app):          # those two name a machine, and a key
        raise pctl.PctlError(f"invalid app name {args.app!r}")
    if args.action in ("log", "run", "recipe", "reset-cache") and not args.app:
        raise pctl.PctlError(f"pctl build {args.action} APP")
    if args.action in ("run", "recipe") and args.app not in pctl.list_apps(ctx.repo):
        raise __import__("desired").absent(pctl, ctx, f"no app {args.app!r}", "pctl plan lists what Git asks for")
    try:
        build_command(args, ctx, role, mod, server, emit)
    except bd.BuildError as e:
        raise pctl.PctlError(str(e)) from e


def cmd_release_integrity(ctx, args, emit, role: str, who: str) -> int | None:
    # what root takes from a stored release
    if args.action == "seal-legacy":
        r = pctl.seal_legacy(ctx, again=args.again)
        emit(r, f"release-integrity: {r['count']} older release(s) recorded"
                + (f" ({r['why']}, {r['sealed_at']})" if r["why"] else ""))
    else:
        r = pctl.release_integrity(ctx)
        emit(r, f"release-integrity: {r['releases']} stored release(s), none refused" if not r["refused"] else
             "\n".join(f"{x['app']}/{x['env']} {x['release'][:12]}: " + "; ".join(x["why"]) for x in r["refused"]))
        return 1 if r["refused"] else 0


def cmd_scale(ctx, args, emit, role: str, who: str) -> int | None:
    import scaling
    if args.app:
        pctl.validate_target(args.app, "production")
    d = scaling.status(pctl, ctx, args.app)
    emit(d, scaling.human(d))


def cmd_ports(ctx, args, emit, role: str, who: str) -> int | None:
    import ports
    if args.apply:
        emit(done := ports.apply(pctl, ctx, who), ports.told(done))
        return 0
    if args.app and not args.env:
        pctl.validate_target(args.app, "production")
    emit(rows := ports.status(pctl, ctx, args.app, args.env), ports.human(rows))
    return 0 if all(r["state"] == "open" for r in rows) else 1


def cmd_egress(ctx, args, emit, role: str, who: str) -> int | None:
    import egress
    if args.app and not args.env:
        pctl.validate_target(args.app, "production")
    emit(rows := egress.status(pctl, ctx, args.app, args.env), egress.human(rows))
    return 0 if all(r["enforced"] and r["names_answered"] for r in rows) else 1


def cmd_objectives(ctx, args, emit, role: str, who: str) -> int | None:
    import objectives
    if args.app:
        pctl.validate_target(args.app, "production")
    d = objectives.status(pctl, ctx, args.app)
    emit(d, objectives.human(d))


def cmd_capacity(ctx, args, emit, role: str, who: str) -> int | None:
    emit(pctl.capacity(ctx), plainwords.capacity)


def cmd_secrets_restore(ctx, args, emit, role: str, who: str) -> int | None:
    import hostboot
    try:
        hostboot.admin_dir(pctl, ctx)
    except (OSError, pctl.PctlError) as e:          # the secrets are what this is for; boot makes it again
        pctl.log("warn", "the proxy's directory was not made", error=str(e)[:200])
    emit(pctl.secrets_restore(ctx))


def cmd_secrets(ctx, args, emit, role: str, who: str) -> int | None:
    import secretedit as se
    if args.action == "encrypt":
        return _encrypt(ctx, args, emit)
    n, piped = len(args.words), not sys.stdin.isatty()
    if args.recipients or args.scope or not (n == 2 if args.action == "list" else n > 2 or n == 2 and args.action == "set" and piped):
        raise pctl.PctlError(f"pctl secrets {args.action} APP ENV" + ("" if args.action == "list" else " KEY ..."))
    app, env, *keys = args.words
    pctl.validate_target(app, env)
    __import__("starter").known(pctl, ctx, app, env)
    if args.action == "list":
        emit(r := se.look(pctl, ctx, app, env), se.human(r))
        return None
    put = se.ask(pctl, app, env, keys) if args.action == "set" else {}
    import desired
    desired.look(pctl, ctx)
    with pctl.locked(ctx):                      # what Git has now, as for a deploy by hand: two changes in a row are two commits
        if (why := desired.newest(pctl, ctx)) and not args.out:
            raise pctl.PctlError(why, hint="pctl doctor says what is wrong with the state repository; nothing was changed")
        r = se.change(pctl, ctx, app, env, put, keys if args.action == "unset" else [], who, Path(args.out) if args.out else None)
    emit(r, se.said(r))


def _encrypt(ctx, args, emit) -> None:
    """An environment's secrets file for an owner who commits it: names asked for at a terminal, or a dotenv file from a pipe."""
    import appsecrets
    import appsettings
    import secretedit as se
    if not (args.out and args.scope) or not args.words and sys.stdin.isatty():
        raise pctl.PctlError("pctl secrets encrypt KEY ... --scope APP/ENV --out FILE (it asks for each value), or KEY=VALUE lines from a pipe")
    app_, _, env_ = args.scope.partition("/")
    pctl.validate_target(app_, env_)
    if args.words:
        if bad := [k for k in args.words if not pctl.SECRET_KEY_RE.match(k) or k == "PAAS_SCOPE"]:
            raise pctl.PctlError(f"{bad[0]!r} is not a secret's name: capital letters, digits and _, at most 64")
        vals = se.ask(pctl, app_, env_, args.words)
        if empty := [k for k, v in vals.items() if not v]:
            raise pctl.PctlError(f"{', '.join(empty)}: empty; nothing was written")
        data = appsecrets.dotenv(pctl, args.scope, vals)
    else:
        data = sys.stdin.buffer.read()
        vals = pctl.parse_dotenv(data)  # validate before encrypting
        if vals.get("PAAS_SCOPE", args.scope) != args.scope:
            raise pctl.PctlError("PAAS_SCOPE in input does not match --scope")
        if "PAAS_SCOPE" not in vals:
            data = f"PAAS_SCOPE={args.scope}\n".encode() + data
    if args.recipients:
        recips = [l.strip() for l in safefs.read_text(Path(args.recipients)).splitlines() if l.strip() and not l.startswith("#")]
        pctl.native_age_recipients(recips)            # native keys only, one kind (see the function)
    else:
        recips = appsecrets.recipients(pctl, ctx)[0]                       # the state repository's, and this server's own key
    out = Path(args.out)
    appsettings.hand_over({out.name: pctl.run(["age", *sum((["-r", r] for r in recips), [])], input=data, binary=True).stdout}, out.parent)
    n = len(pctl.parse_dotenv(data)) - 1
    emit({"written": args.out, "keys": n, "recipients": len(recips)},
         f"wrote {args.out}: {plural(n, 'secret')} of {args.scope}, encrypted. Next: put it at apps/{app_}/secrets.{env_}.env.age in the state "
         f"repository, beside paas.toml (secrets = \"secrets.{env_}.env.age\" under [env.{env_}]), commit signed, push")
