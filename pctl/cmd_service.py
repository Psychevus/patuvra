"""`pctl service`: one function for each of its actions, called by cli.main() through cmd_service(). `_svc` is services.py,
`me` the pctl module, `rest` what stands after the action and `need(n)` its n-th word, or an error that says it is missing."""
from __future__ import annotations

import contextlib
import sys
from pathlib import Path

import safefs

pctl = None   # the pctl module, set by cli.main() before a command runs


def do_check(ctx, args, emit, _svc, me, rest, need) -> int | None:
    # before upgrading to 0.20: which records root would now refuse
    res = _svc.check_records(ctx)
    emit(res, f"checked {res['checked']} service records; {len(res['refused'])} would be refused" +
         "".join(f"\n  {r['service']}: {'; '.join(r['refused'])}" for r in res["refused"]))
    return 1 if res["refused"] else 0


def do_list(ctx, args, emit, _svc, me, rest, need) -> int | None:
    import svcrecord
    rows = _svc.all_services(ctx)
    bad = svcrecord.unusable(_svc, ctx)
    for why in bad.values():
        print(f"not listed: {why}", file=sys.stderr)
    emit(rows, "\n".join(f"{s['kind']:8} {s['name']:20} {s['version']:7} {s['memory']:>6}  {s['ip']:15} "
                         f"{'STOPPED ' if s.get('stopped') else ''}"
                         f"backup {((s.get('last_backup') or {}).get('ts') or 'never')}  drill "
                         f"{'ok ' + s['last_drill']['ts'] if (s.get('last_drill') or {}).get('ok') else 'none'}"
                         for s in rows) or ("nothing else" if bad else "no stateful services (pctl service create postgres NAME)"))


def do_show(ctx, args, emit, _svc, me, rest, need) -> int | None:
    emit(_svc.health(me, ctx, need(0)))


def do_create(ctx, args, emit, _svc, me, rest, need) -> int | None:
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


def do_functions(ctx, args, emit, _svc, me, rest, need) -> int | None:
    if not args.manifest or not args.dir:
        raise pctl.PctlError("usage: pctl service functions NAME --manifest functions.json --dir BUNDLE_DIR")
    with pctl.locked(ctx, f"service-{need(0)}"):
        emit(_svc.functions_deploy(me, ctx, rest[0], Path(args.manifest), Path(args.dir), who=ctx.actor or "cli"))


def do_pitr(ctx, args, emit, _svc, me, rest, need) -> int | None:
    import moments
    sub = rest[1] if len(rest) > 1 else "status"
    by = ctx.actor or "cli"
    _pitr = _svc.archive_of(svc := _svc.load(ctx, need(0)) or {})
    if not svc:
        raise pctl.PctlError(f"no service {rest[0]!r}")
    if not _pitr:
        raise pctl.PctlError(f"{rest[0]}: point-in-time recovery is for a PostgreSQL, MariaDB or Valkey service; a store of buckets and a Supabase plane are "
                             "restored from their backups (pctl service restore)")
    try:
        if sub == "status":
            st = _pitr.status(_svc, me, ctx, need(0))
            w = st.get("window") or {}
            emit(st, f"{rest[0]}: point-in-time recovery " + (
                f"off (pctl service pitr {rest[0]} on)" if not st["on"] else
                f"on, keeps {st['keep_days']} days; what a restore reaches is not known" if st.get("unread") else
                f"on, keeps {st['keep_days']} days; restore reaches {w.get('from')} .. {w.get('to')} "
                f"({w.get('bases')} base backups, {w.get('segments')} parts of its log, {pctl.fmt_bytes(w.get('bytes') or 0)})" +
                "".join(f"\nand {x['from']} .. {x['to']}, from before a restore of the service{'' if svc['kind'] == 'postgres' else ' or a time when this was off'}"
                        for x in (w.get("before") or [])[-5:]))
                 + "".join(f"\n[{x['severity']}] {x['title']}: {x['observations'][0]}" for x in st.get("findings") or []))
        elif sub in ("on", "off", "base", "restore", "drop", "resume"):
            with pctl.locked(ctx, f"service-{need(0)}"):
                if sub == "resume":
                    r = _pitr.resume(_svc, me, ctx, rest[0], discard=bool(args.discard_journal))
                    emit(r, "\n".join(f"{x['database']}: {x['result']}" + (f" ({x['error']})" if x.get("error") else "")
                                      for x in r) or "nothing was cut off")
                elif sub == "on":
                    emit(_pitr.enable(_svc, me, ctx, rest[0], args.keep_days, who=by))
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
                         ", ".join(f"{d} {v['keys']} keys" if "keys" in v else f"{d}: {v['error']}" if "error" in v else f"{d} {v['tables']} tables/{v['rows']} rows"
                                   for d, v in r["databases"].items()) +
                         "".join(f"\nnot brought back, look whether it is needed: {x}" for x in r.get("left_out") or []) +
                         (f"\n{r['copy']['note']}" if r.get("copy") else "\nnothing in the live service changed" + (
                             "" if svc["kind"] == "valkey" else "; add --database DB to copy one back")) +
                         (f"\nthe engine stays, reached by nobody: docker exec {r['kept']['container']} ..." if r.get("kept") else ""))
        else:
            raise pctl.PctlError("pctl service pitr NAME [status|on|off|base|restore|drop COPY|resume]")
    except moments.PitrError as e:
        raise pctl.PctlError(str(e)) from e


def do_reset(ctx, args, emit, _svc, me, rest, need) -> int | None:
    with pctl.locked(ctx, f"service-{need(0)}"):
        emit(_svc.reset(me, ctx, rest[0], args.confirm or "", who=ctx.actor or "cli"))


def do_import_login(ctx, args, emit, _svc, me, rest, need) -> int | None:
    import supabase as _sb
    if not _svc.load(ctx, need(0)):
        raise pctl.PctlError(f"no service {rest[0]!r}")
    try:
        emit(_sb.import_login(me, ctx, rest[0], args.source_host, args.source_ref, hours=args.hours))
    except _sb.SupabaseError as e:
        raise pctl.PctlError(str(e))


def do_configure(ctx, args, emit, _svc, me, rest, need) -> int | None:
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


def do_import(ctx, args, emit, _svc, me, rest, need) -> int | None:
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


def do_catch_up(ctx, args, emit, _svc, me, rest, need) -> int | None:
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


def do_migrate(ctx, args, emit, _svc, me, rest, need) -> int | None:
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


def do_jobs(ctx, args, emit, _svc, me, rest, need) -> int | None:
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


def do_backup_or_drill(ctx, args, emit, _svc, me, rest, need) -> int | None:
    a = args.action
    with pctl.locked(ctx, f"service-{need(0)}"):
        res = _svc.backup(me, ctx, rest[0]) if a == "backup" else _svc.drill(me, ctx, rest[0], who=ctx.actor or "cli")
    emit(res)
    if a == "drill" and not res.get("ok"):
        return 3     # a failed proof is a failure for scripts and timers, not just a field in the output


def do_start(ctx, args, emit, _svc, me, rest, need) -> int | None:
    with pctl.locked(ctx, "services"), pctl.locked(ctx, f"service-{need(0)}"):
        emit(_svc.start(me, ctx, need(0)))


def do_restore(ctx, args, emit, _svc, me, rest, need) -> int | None:
    import hostrestore
    import svcrestore
    part = hostrestore.let_service(ctx, need(0))      # of a whole server's restore that waits for it
    with pctl.locked(ctx, "services"), pctl.locked(ctx, f"service-{need(0)}"):
        res = svcrestore.restore(_svc, me, ctx, need(0), args.from_, kept=args.kept, who=ctx.actor or "cli", to=args.to,
                                 accept_differences=args.accept_differences, replace=args.replace, confirm=args.confirm or "")
    if part:
        hostrestore.service_done(me, ctx, need(0))
        res["next"] = ["pctl recovery restore --yes   (the rest of the server)"]
    emit(res)


def do_update(ctx, args, emit, _svc, me, rest, need) -> int | None:
    import svcupdate
    todo = svcupdate.plan(_svc, me, ctx, need(0))
    if todo["due"] and args.confirm != rest[0]:
        emit(todo, f"{rest[0]}: {todo['kind']} {todo['runs']}, this release has {todo['catalog']}. A backup now, that backup "
                   f"restored in {todo['catalog']} beside it, then the service is restarted on its own data; "
                   f"{', '.join(todo['apps']) or 'no app'} waits for it that long (seconds), and it goes back if it does "
                   f"not come up.\nTo do it: pctl service update {rest[0]} --confirm {rest[0]}")
    else:
        with pctl.locked(ctx, "services"), pctl.locked(ctx, f"service-{rest[0]}"):
            emit(svcupdate.update(_svc, me, ctx, rest[0], who=ctx.actor or "cli"))


def do_stop(ctx, args, emit, _svc, me, rest, need) -> int | None:
    with pctl.locked(ctx, f"service-{need(0)}"):
        emit(_svc.stop(me, ctx, need(0), who=ctx.actor or "cli", confirm=args.confirm or ""))


def do_delete(ctx, args, emit, _svc, me, rest, need) -> int | None:
    with pctl.locked(ctx, "services"):
        emit(_svc.delete(me, ctx, need(0), args.confirm or "", purge=args.purge, who=ctx.actor or "cli"))


def do_resize(ctx, args, emit, _svc, me, rest, need) -> int | None:
    if not args.memory:
        raise pctl.PctlError("pctl service resize NAME --memory SIZE")
    with pctl.locked(ctx, "services"), pctl.locked(ctx, f"service-{need(0)}"):
        emit(_svc.resize(me, ctx, need(0), args.memory, who=ctx.actor or "cli"))


ACTIONS = {
    "check": do_check,
    "list": do_list,
    "show": do_show,
    "create": do_create,
    "functions": do_functions,
    "pitr": do_pitr,
    "reset": do_reset,
    "import-login": do_import_login,
    "configure": do_configure,
    "import": do_import,
    "catch-up": do_catch_up,
    "migrate": do_migrate,
    "jobs": do_jobs,
    "backup": do_backup_or_drill,
    "drill": do_backup_or_drill,
    "start": do_start,
    "restore": do_restore,
    "update": do_update,
    "stop": do_stop,
    "delete": do_delete,
    "resize": do_resize,
}


# what stands behind an action that needs more than the service's name
USAGE = {
    "create": "postgres|mariadb|valkey|s3|supabase NAME [--memory 512m]",
    "delete": "NAME --confirm NAME [--purge]",
    "import": "NAME --source-url-file FILE (or - for stdin)",
    "catch-up": "NAME --source-url-file FILE [--apply [--apply-deletes]] [--exclude T]",
    "import-login": "NAME --source-host HOST --source-ref REF",
    "migrate": "NAME --dir DIR (the app's *.sql files)",
    "functions": "NAME --manifest functions.json --dir BUNDLE_DIR",
    "resize": "NAME --memory SIZE",
    "reset": "NAME --confirm NAME",
    "pitr": "NAME [status|on|off|base|restore|drop COPY|resume]",
}


def cmd_service(ctx, args, emit, role: str, who: str) -> int | None:
    import services as _svc
    a, rest = args.action, args.args

    def need(n: int) -> str:
        if len(rest) > n:
            return rest[n]
        raise pctl.PctlError(f"usage: pctl service {a} {USAGE.get(a, 'NAME')}", hint="pctl service list; pctl service --help")
    try:
        return ACTIONS[a](ctx, args, emit, _svc, pctl, rest, need)
    except _svc.ServiceError as e:
        raise pctl.PctlError(str(e))
