"""What happens to a release that serves or served: its journal, the way back, what a cut-off run left, and what goes when
it is over. rollout.py brings one in."""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import shutil
import time
from pathlib import Path

import clock
import dockerask
import routing

# The journal: a deploy is a small state machine that survives SIGKILL and power loss.
# phase "starting"  : new release may be partially created; routes still point at the old one
# phase "switching" : routes may point at the new release; active.json still names the old one
# phase "committed" : active.json names the new release; the old one may still be running


def journal(pctl, ctx, app: str, env: str, **data) -> None:
    pctl.write_atomic(ctx.env_dir(app, env) / pctl.JOURNAL, json.dumps({"ts": pctl.iso(), "pid": os.getpid(), **data}))


def journal_clear(pctl, ctx, app: str, env: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        (ctx.env_dir(app, env) / pctl.JOURNAL).unlink()


def routes_from_state(pctl, ctx, override: dict | None = None) -> dict:
    """Routes are *derived* from active.json files (single source of truth), never edited in place."""
    import hostclaims
    import serving
    routes, live = {}, {}
    for app, env in pctl.all_active(ctx):
        act = live[f"{app}/{env}"] = ctx.active(app, env)
        spec = pctl.stored_spec(ctx, app, env, act["release"]) if act else None
        if spec and spec["env_config"].get("hosts"):
            hosts = spec["env_config"]["hosts"]
            routes[f"{app}/{env}"] = {"hosts": [*hosts, *(h for h in act.get("keeps") or [] if h not in hosts)], "upstream": pctl.upstream_for(spec),
                                      "release": act["release"], **pctl.route_gate(ctx, spec, act.get("private"))}
        elif not spec and (last := serving.route(pctl, ctx, app, env, (act or {}).get("release"))):
            routes[f"{app}/{env}"] = last
    for key, r in (override or {}).items():
        if r is None:
            routes.pop(key, None)
        else:
            routes[key], live[key] = {k: v for k, v in r.items() if k != "keeps"}, {"since": "~", "keeps": r.get("keeps")}     # it goes live with this
    routes = hostclaims.one_each(pctl, ctx, routes, live)
    import canary as _canary                     # an environment in a canary serves both releases
    return _canary.overlay(pctl, ctx, pctl.with_addresses(ctx, routes))


def with_addresses(pctl, ctx, routes: dict) -> dict:
    """Dial the routed container by its address on its app network instead of its name.

    Measured (tests/reliability/faults.py): Docker's embedded DNS stops answering while dockerd restarts
    and drops lookups under load; a lost lookup costs the request 5 s or a 502. Addresses do not change
    when dockerd restarts (live-restore) or when a container restarts (Docker requests the previous
    address), and every route write takes them fresh from Docker; the watchdog re-checks them every
    minute (refresh_live). When Docker cannot be asked (daemon down) the address already in the live
    file is kept if it belongs to the same release; a container with no address yet keeps its name."""
    if not routes:
        return routes
    names = {u.rsplit(":", 1)[0] for r in routes.values() if "upstream" in r for u in pctl.upstreams(r["upstream"])}
    p = dockerask.or_down(pctl.run, ["docker", "inspect", "-f", "{{.Name}} {{json .NetworkSettings.Networks}}", *sorted(names)], timeout=20)
    nets: dict[str, dict] = {}
    for line in p.stdout.splitlines():
        cname, _, js = line.partition(" ")
        with contextlib.suppress(ValueError):
            nets[cname.lstrip("/")] = json.loads(js) or {}
    daemon_down = p.returncode != 0 and not nets and "No such" not in (p.stderr or "")
    stands = {} if daemon_down else _in_place_of(pctl, ctx, routes, nets)
    out = {}
    live_dir = ctx.state / "caddy" / "live"
    for key, r in routes.items():
        r = dict(r)
        if "upstream" in r:
            app, env = key.split("/", 1)
            known: list[str] = []
            if daemon_down:              # Docker unreachable: keep known-good addresses of the same release
                with contextlib.suppress(OSError, pctl.PctlError):
                    lf = live_dir / pctl.live_name(key)
                    if pctl.read_text(Path(f"{lf}.rel")) == r.get("release"):
                        known = pctl.upstreams(pctl.read_text(Path(f"{lf}.up")) or "")
            dialed = []
            for i, one in enumerate(pctl.upstreams(r["upstream"])):
                if pctl.IPV4_DIAL_RE.match(one):
                    dialed.append(one)
                    continue
                name, port = one.rsplit(":", 1)
                name = stands.get(name, name)
                ip = _address(pctl, nets.get(name) or {}, app, env)
                if not ip and i < len(known) and pctl.IPV4_DIAL_RE.match(known[i]):
                    ip = known[i].rsplit(":", 1)[0]
                with contextlib.suppress(ValueError):
                    if ip and ipaddress.ip_address(ip).is_private:
                        one = f"{ip}:{port}"
                dialed.append(one)
            if not all(pctl.IPV4_DIAL_RE.match(u) for u in pctl.upstreams(r["upstream"])):
                r["name"] = r["upstream"]
            r["upstream"] = ",".join(dialed)
        out[key] = r
    return out


def _in_place_of(pctl, ctx, routes: dict, nets: dict) -> dict[str, str]:
    """{the name of a container in a route: the one that gets its requests now}, where that is another one; `nets` gets the networks of those.

    One that is gone. Compose gives a container that it makes for a missing one the next number, not the free one: web-1 of two copies
    was removed, and web-3 came. The route went on naming web-1, so web-3 never got a request, and with web-2 lost as well (then web-4
    came) everybody got 502 from an app that Docker, `pctl status` and the doctor called healthy (R14-243).

    A copy that does not answer: stopped, hanging (Docker calls it unhealthy), only just started, or about to be stopped (leaving). It has
    no share of the requests while another copy is well. It went on getting its share, for good when the watchdog had given it up (R14-248)."""
    out, going = {}, leaving(pctl, ctx)
    for key, r in routes.items():
        want = [u.rsplit(":", 1)[0] for u in pctl.upstreams(r.get("upstream", "")) if not pctl.IPV4_DIAL_RE.match(u)]
        if not want or len(want) == 1 and want[0] in nets and want[0] not in going:
            continue
        app, env = key.split("/", 1)
        here: dict[str, dict] = {}
        with contextlib.suppress(pctl.PctlError, OSError):               # Docker went away since: the names stay
            for c in pctl.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={r.get('release')}"]):
                lb = c["Config"]["Labels"]
                if want[0].rsplit("-", 1)[0] == f'{lb.get("com.docker.compose.project")}-{lb.get("com.docker.compose.service")}':
                    here[c["Name"].lstrip("/")] = c
        nets.update({name: c["NetworkSettings"]["Networks"] or {} for name, c in here.items()})
        spare = sorted((n for n in here if n not in want), key=lambda n: (
            not here[n]["State"]["Running"], int(here[n]["Config"]["Labels"].get("com.docker.compose.container-number") or 0)))
        for n in want:
            if n not in here and spare:
                out[n] = spare.pop(0)
        if len(want) > 1 or want[0] in going:
            well = {n: 0 for n, c in here.items() if n not in going and dockerask.answers(c) and _address(pctl, nets[n], app, env)}
            for n in want:
                if out.get(n, n) in well:
                    well[out.get(n, n)] += 1
            for n in want if well else ():
                if out.get(n, n) not in well:
                    out[n] = min(well, key=lambda w: well[w])                  # the one that has the fewest shares
                    well[out[n]] += 1
    return out


def _address(pctl, networks: dict, app: str, env: str) -> str:
    return next((ip for n in pctl.app_net_names(app, env) if (ip := (networks.get(n) or {}).get("IPAddress"))), "")


LEAVING = "leaving.json"             # in /run: containers that a rolling restart is about to stop (restarts.py)
LEAVING_S = 900


def leave(pctl, ctx, *names: str | None) -> None:
    """These copies get no more requests, from the next look at the addresses on; None: that is over."""
    f = ctx.run / LEAVING
    if any(names):
        pctl.write_atomic(f, json.dumps({n: pctl.now() for n in names}))
    else:
        f.unlink(missing_ok=True)


def leaving(pctl, ctx) -> set[str]:
    """Forgotten after a quarter of an hour: whoever wrote it was killed, and the copy is there."""
    rec = pctl.read_json(ctx.run / LEAVING, {})
    return {n for n, at in rec.items() if clock.within(at, LEAVING_S, pctl.now())} if isinstance(rec, dict) else set()


def refresh_live(pctl, ctx) -> list[str]:
    """Re-address the release each live route is serving right now; never changes WHICH release.

    Docker does not keep a container's address when it restarts it (measured: an OOM kill brought the
    app back on .3 instead of .4, and the route stayed stale until the next watchdog pass). This runs
    within a second of every container start / network change (paas-routes.service), every minute
    (watchdog) and before every deploy. It is anchored on the live .rel file - the release being
    served - not on active.json, so it cannot race a switch and needs no lock: it only ever writes the
    current address (or, if that container has none, its name) of the release that is already live.

    The fence between the apps that use one data service goes by addresses as well (svcfence.py), and is looked at first."""
    import egress
    import ports
    import svcfence
    svcfence.keep(pctl, ctx)
    egress.keep(pctl, ctx)
    ports.keep(pctl, ctx)
    if not pctl.live_routing(ctx):
        return []
    d, changed, live = ctx.state / "caddy" / "live", [], {}
    for rel_file in sorted(d.glob("*.rel")):
        name = rel_file.name[:-4]
        if not pctl.LIVE_NAME_RE.match(name):
            continue
        app, env = name.split(".", 1)
        rid = (pctl.read_text(rel_file) or "").strip()
        spec = pctl.stored_spec(ctx, app, env, rid) if re.fullmatch(r"[0-9a-f]{64}", rid) else None
        up = pctl.upstream_for(spec) if spec else (__import__("serving").route(pctl, ctx, app, env, rid) or {}).get("upstream")
        if up:
            live[f"{app}/{env}"] = {"upstream": up, "release": rid}
    for key, r in pctl.with_addresses(ctx, live).items():        # one question to Docker for all of them
        app, env = key.split("/", 1)
        name, rid, want = f"{app}.{env}", live[key]["release"], r["upstream"]
        rel_file = d / f"{name}.rel"
        with pctl.live_lock(ctx):          # a switch may have moved this route meanwhile: re-check under the lock
            have = pctl.read_text(d / f"{name}.up")
            # also address -> name: a stopped or disconnected container's old address may be handed to
            # another container on the same network (measured: app-renumber); its name then fails cleanly
            if have is not None and have != want and (pctl.read_text(rel_file) or "").strip() == rid:
                for ext, value in pctl.live_values({"release": rid, "upstream": want})[1:]:
                    pctl.write_atomic(d / f"{name}.{ext}", value, mode=0o644)
                changed.append(f"{app}/{env}: upstream {have} -> {want}")
    if changed:
        ctx.event("routes.refreshed", changes=changed)
    return changed


def _own(labels: dict) -> list[str]:
    """A job's container goes with the volumes that Docker made for it alone (a path its image declares): every run makes new ones, and nobody reaches the
    old. Those of an app's own container stay: what it wrote there may be missed."""
    return ["-v"] if "paas.job" in labels else []


def teardown(pctl, ctx, app: str, env: str, rid: str, project: str | None = None) -> None:
    """Retire a release: its containers stopped (each with its own stop grace) and removed, its Compose networks
    removed. By labels, never by `docker compose down`: down reads the release's Compose files, and the copy in the
    state tree is the broker's to write; Compose runs a service's pre_stop hooks on down, as root, privileged when the
    file says so (measured, CapEff all ones inside a container made with cap_drop ALL). A release
    command's container that has not been settled yet keeps its exit code until the ledger has it."""
    project = project or f"{app}-{env}-{rid[:12]}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,80}", project):
        raise pctl.PctlError(f"invalid Compose project {project!r}")
    t = max(1, min(int(pctl.release_stop_timeout(pctl.stored_spec(ctx, app, env, rid))), 600))
    seen: dict[str, dict] = {}
    for filters in ([f"paas.app={app}", f"paas.env={env}", f"paas.release={rid}"],
                    [f"com.docker.compose.project={project}"]):
        for c in pctl.containers(filters, jobs=True):
            seen[c["Id"]] = c
    import jobs as _jobs
    kept = []
    for cid, c in seen.items():
        labels = (c.get("Config") or {}).get("Labels") or {}
        keep = False
        if labels.get("paas.job") == "release":
            # the outcome first, then the container; an outcome that could not be written keeps the container
            # (its exit code is the only evidence left of what the command did: P0 evidence review)
            keep = not _jobs.settle_before_removal(pctl, ctx, app, env, rid, c)
        elif "paas.job" in labels:
            # a running job is interrupted, not failed; R11-59: no note on disk, no removal (its exit code is
            # then the runner's evidence; the next teardown or GC tries again)
            keep = not _jobs.note_retiring(pctl, ctx, app, env, c)
        grace = 10 if "paas.job" in labels else t
        if (c.get("State") or {}).get("Running"):
            pctl.run(["docker", "stop", "--time", str(grace), cid], check=False, timeout=grace + 110)
        if keep:
            kept.append(str(c.get("Name") or cid).lstrip("/"))
            evidence_kept(pctl, ctx, kept[-1], app, env, rid, labels.get("paas.job"))
            continue
        pctl.run(["docker", "rm", "-f", *_own(labels), cid], check=False)
        evidence_kept(pctl, ctx, str(c.get("Name") or cid).lstrip("/"), gone=True)
    if kept:
        ctx.event("teardown.evidence_kept", app=app, env=env, release=rid, containers=kept[:10])
    for n in pctl.run(["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
                 check=False).stdout.split():
        pctl.run(["docker", "network", "rm", n], check=False)
    pctl.remove_secrets(ctx, project)
    pctl.unstage_release(ctx, project)


def evidence_kept(pctl, ctx, name: str, app: str = "", env: str = "", rid: str = "", kind: str | None = None,
                  gone: bool = False) -> None:
    """Root's list of containers kept because their outcome is not recorded yet (R11-59/60; E6/E7 of the independent
    review of 0.24.0): the doctor names them until a teardown or GC can let them go. Never raises: the list is a
    report, the container itself is the evidence."""
    try:
        f = ctx.state / pctl.EVIDENCE_KEPT
        cur = pctl.read_json(f, {}) or {}
        if not isinstance(cur, dict):
            cur = {}
        if gone:
            if name not in cur:
                return
            cur.pop(name, None)
        else:
            was = cur.get(name) if isinstance(cur.get(name), dict) else {}
            cur[name] = {"app": app, "env": env, "release": rid, "kind": "release command" if kind == "release" else
                         f"scheduled job {kind}", "since": was.get("since") or pctl.iso(), "checked": pctl.iso()}
        pctl.write_atomic(f, json.dumps(cur, indent=1, sort_keys=True))
    except Exception as e:  # noqa: BLE001
        with contextlib.suppress(Exception):
            pctl.log("warn", "the list of containers kept as evidence was not updated", container=name, error=str(e)[:160])


def stop_release(pctl, ctx, app: str, env: str, rid: str) -> None:
    spec = pctl.stored_spec(ctx, app, env, rid) or {}
    pctl.teardown(ctx, app, env, rid, spec.get("project"))
    import egress
    egress.keep(pctl, ctx)                                   # where only that one was allowed to go nobody goes any more


def tmpfs_lost(ctx, c: dict) -> bool:
    """A container bind-mounts a file or directory from the run tree (tmpfs: secrets, binding env files) that is no
    longer there, so Docker cannot start it again."""
    root = str(ctx.run).rstrip("/") + "/"
    return any(m.get("Type") == "bind" and str(m.get("Source") or "").startswith(root)
               and not os.path.lexists(str(m["Source"]))
               for m in ((c.get("HostConfig") or {}).get("Mounts") or []))


def release_healthy(pctl, app: str, env: str, rid: str, expected: int) -> bool:
    cs = pctl.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={rid}"])
    return len(cs) >= expected and all(c["State"]["Running"] and (c["State"].get("Health") or {}).get("Status", "healthy") == "healthy"
                                       for c in cs)


def recover(pctl, ctx) -> list[str]:
    """Finish or undo deploys that were interrupted (call with the lock held)."""
    actions = []
    base = ctx.state / "apps"
    for jpath in sorted(base.glob(f"*/*/{pctl.JOURNAL}")) if base.is_dir() else []:
        app, env = jpath.parent.parent.name, jpath.parent.name
        try:
            pctl.validate_target(app, env)
            j = pctl.read_json(jpath) or {}
            rid, phase, prev = j.get("release", ""), j.get("phase"), j.get("previous")
            act = ctx.active(app, env)
            spec = pctl.stored_spec(ctx, app, env, rid) or {}
            n = pctl.expected_containers(spec) if spec else 1
            if phase == "committed" or (act and act.get("release") == rid):
                if prev and prev != rid:
                    pctl.stop_release(ctx, app, env, prev)
                actions.append(f"{app}/{env}: finished committed deploy of {rid[:12]}")
            elif phase == "switching" and spec and pctl.release_healthy(app, env, rid, n) and verify_switch(pctl, ctx, spec, j.get("private")):
                import hostclaims
                import ports
                hosts, key = spec["env_config"].get("hosts"), f"{app}/{env}"
                hostclaims.goes_live(pctl, ctx, spec, "recovered", prev, *hostclaims.settled(pctl, ctx, key, hosts)[:2], j.get("private"))
                ports.keep(pctl, ctx)
                pctl.record(ctx, spec, "active", reason="recovered after interruption")
                if prev and prev != rid:
                    pctl.stop_release(ctx, app, env, prev)
                actions.append(f"{app}/{env}: completed interrupted switch to healthy {rid[:12]}")
            else:
                import jobs as _jobs
                if any(st["release"] == rid and st["left"] > 0 for st in _jobs.at_work(pctl, ctx, app, env)):
                    continue                     # its release command works on without its pctl: the next deploy waits for its end (let_end)
                edge = None
                if phase == "switching":         # the edge may serve the new release: back to active.json before it goes
                    edge = pctl.restore_routes(ctx, app, env, "recovery")
                if edge:                         # the edge may still send requests to it: it stays, the next pass tries again
                    actions.append(f"{app}/{env}: interrupted deploy of {rid[:12]} not undone yet: the edge could not be "
                                   f"put back ({edge})")
                    continue
                pctl.teardown(ctx, app, env, rid, spec.get("project"))
                actions.append(f"{app}/{env}: rolled back interrupted deploy of {rid[:12]} (phase {phase})")
                migrated = recovered_onto_migration(pctl, ctx, app, env, rid, spec, prev)
                if migrated:
                    actions[-1] += f"; {migrated}"
            pctl.journal_clear(ctx, app, env)
            if spec and ": rolled back " in actions[-1]:
                import epochs
                left_on = epochs.failed(pctl, ctx, spec, act)
                actions[-1] += f"; {left_on}" if left_on else ""
            ctx.event("deploy.recovered", app=app, env=env, release=rid, phase=phase, action=actions[-1],
                      outcome="undone" if ": rolled back " in actions[-1] else "finished")
        except Exception as e:  # never let one broken journal block the others
            pctl.log("error", "recovery failed", app=app, env=env, error=str(e)[:200])
    import serving
    actions += serving.heal(pctl, ctx)
    serving.history_follows(pctl, ctx)
    if actions:      # running or not: the live files are what the proxy serves, now or when it starts
        edge = pctl.restore_routes(ctx, "*", "*", "after recovery")
        if edge:
            actions.append(f"the edge could not be put back to active.json ({edge}): the reconcile timer tries again")
    return actions


def recovered_onto_migration(pctl, ctx, app: str, env: str, rid: str, spec: dict, prev: str | None) -> str | None:
    """recover() undid a deploy whose release command had started or finished: the previous release keeps serving on
    a database that command may have changed (0.25, section 5 of the review's directive: an interrupted deploy is one
    of the paths that puts code on data). Recovery cannot avoid that (the new release never passed its switch), but it
    is said: compared with what the previous release ran on when it can be, under the same words as a retreat, and
    raised as `deploy.recovered_on_migration`. Never raises."""
    try:
        if not (spec.get("meta") or {}).get("release_step"):
            return None
        import jobs as _jobs
        try:
            st = _jobs.step_state(pctl, ctx, app, env, rid)
        except Exception as e:  # noqa: BLE001 - an unreadable ledger: say so, do not guess
            st = {"phase": f"unknown ({type(e).__name__})"}
        phase = str((st or {}).get("phase") or "")
        if phase not in ("started", "done", "interrupted", "resolved-done") and not phase.startswith("unknown"):
            return None              # never started (or failed: deploy() compared and said so itself)
        import datastate
        cmp = {"state": "unknown", "changes": ["no previous release"]}
        if prev:
            pspec = pctl.stored_spec(ctx, app, env, prev)
            if pspec is not None:
                cmp = datastate.compare(datastate.recorded_for(pctl, ctx, app, env, prev), datastate.measure(pctl, ctx, pspec)) \
                    if (pspec.get("meta") or {}).get("bindings") else {"state": "none", "changes": []}
                cmp = datastate.with_unseen(cmp, pspec, [spec], volumes=False)       # a command on a database elsewhere
        if cmp["state"] in ("same", "none") and datastate.declared(spec) not in datastate.HARD:
            return None
        ctx.event("deploy.recovered_on_migration", app=app, env=env, release=rid, serving=prev, phase=st.get("phase"),
                  state=cmp["state"], changes=cmp["changes"][:10], declared=datastate.declared(spec))
        pctl.record(ctx, spec, "failed", stage="recovery", retryable=True,
               error=f"interrupted after its release command ({st.get('phase')}); the previous release serves on a "
                     f"database that command may have changed ({cmp['state']})", schema_changed=cmp["changes"][:10])
        return f"its release command had {st.get('phase')}: database {cmp['state']}"
    except Exception as e:  # noqa: BLE001
        pctl.log("warn", "recovery could not compare the database", app=app, env=env, error=str(e)[:200])
        return None


def verify_switch(pctl, ctx, spec: dict, private: bool | None = None) -> bool:
    """recover(): the deploy's own gate again before an interrupted switch is committed: the edge answers from this
    release on its health path, and not with an error (deploy()). Healthy containers are not enough: a release with no health check of its own
    is "healthy" to Docker whatever it answers. No proxy, no answer or another release's answer is no evidence, and the
    switch is undone instead; the next reconcile deploys the release again, through every check. An
    environment with no hosts has no route to check, as in deploy()."""
    hosts = spec["env_config"].get("hosts") or []
    if not hosts:
        return True
    try:
        if not pctl.container_running(ctx.p["proxy_container"]):
            return False
        import hostclaims
        key = f"{spec['app']}/{spec['env']}"
        without, keeps, _ = hostclaims.settled(pctl, ctx, key, hosts)
        hosts = [*(h for h in hosts if h not in without), *keeps]
        route = {"hosts": hosts, "keeps": keeps, "upstream": pctl.upstream_for(spec), "release": spec["release"], **pctl.route_gate(ctx, spec, private)}
        pctl.apply_routes(ctx, pctl.routes_from_state(ctx, {key: route}))
        for _ in range(20):
            status, served = pctl.probe(ctx, hosts[0], spec["meta"]["health_path"], gate=route.get("gate"))
            if routing.answers(status) and served == spec["release"]:
                return True
            time.sleep(0.5)
    except Exception as e:  # noqa: BLE001 - no evidence: undo the switch
        pctl.log("warn", "interrupted switch not verified", app=spec["app"], env=spec["env"], error=str(e)[:200])
    return False


def converge_routes(pctl, ctx) -> list[str]:
    """The watchdog, under the lock (no switch is in flight): every live route names the release active.json names.
    Up to 0.22.0 a recovery that ran while the proxy was down left the route on a release it had just torn down, and
    refresh_live, anchored on the route's own file, kept it there, or moved a route to such a release (found by
    tools/model/deploy_model.py). The routes derived from active.json are applied again when they differ.

    So is the proxy's configuration when the one on disk is not what this version renders from them: an upgrade
    replaces render_caddy (0.23.0's access log is written 0640, so that Bridge can read it), and up to 0.23.0 nothing
    applied the new one until a deploy changed a route; the doctor said "on-disk config differs from rendered routes"
    after every upgrade, and the live server kept the older configuration in the meantime."""
    live = pctl.live_routing(ctx)
    routes = pctl.routes_from_state(ctx)
    changed: list[str] = []
    if live:
        d = ctx.state / "caddy" / "live"
        want = {pctl.live_name(k): r["release"] for k, r in routes.items()}
        have = {}
        for f in sorted(d.glob("*.rel")) if d.is_dir() else []:
            name = f.name[:-4]
            if pctl.LIVE_NAME_RE.match(name):
                have[name] = (pctl.read_text(f) or "").strip() if pctl.read_text(d / f"{name}.up") is not None else None
        changed = sorted(f"{n}: {(have.get(n) or '-')[:12]} -> {(want.get(n) or '-')[:12]}" for n in set(have) | set(want)
                         if have.get(n) != want.get(n))
    if not changed:
        on_disk = pctl.read_text(ctx.state / "caddy" / "caddy.json")     # none yet: the first deploy writes it
        if on_disk is None or on_disk == pctl.canonical(pctl.render_caddy(ctx, routes, live=live)):
            return []
        changed = ["proxy configuration: rendered again (the one on disk is not what this version renders)"]
    pctl.apply_routes(ctx, routes)
    ctx.event("routes.converged", changes=changed[:20])
    return changed


def gc(pctl, ctx) -> list[str]:
    """Remove managed containers and tmpfs secrets that belong to no active or in-flight release."""
    import serving
    keep_rel, keep_proj = set(), set()
    for app, env in pctl.all_active(ctx):
        for rid, project in serving.kept(pctl, ctx, app, env):
            keep_rel.add((app, env, rid))
            keep_proj.add(project)
    base = ctx.state / "apps"
    for jpath in base.glob(f"*/*/{pctl.JOURNAL}") if base.is_dir() else []:
        j = pctl.read_json(jpath) or {}
        keep_rel.add((jpath.parent.parent.name, jpath.parent.name, j.get("release")))
        keep_proj.add(j.get("project", ""))
    import canary as _canary
    for app, env, st in _canary.all_running(pctl, ctx):
        keep_rel.add((app, env, st["release"]))
        keep_proj.add(st.get("project", ""))
    removed = []
    import jobs as _jobs
    for c in serving.let_go(pctl, ctx, pctl.containers(["paas.managed=true"], jobs=True), keep_rel, keep_proj):
        lab = c["Config"].get("Labels") or {}
        app_, env_ = str(lab.get("paas.app") or ""), str(lab.get("paas.env") or "")
        if pctl.NAME_RE.match(app_) and (pctl.ENV_RE.match(env_) or pctl.PREVIEW_RE.match(env_)):
            if not (base / app_ / env_).is_dir():      # another installation's on this Docker: audit names it
                continue
            name_ = c["Name"].lstrip("/")
            if lab.get("paas.job") == "release":                      # the outcome before the removal
                if not _jobs.settle_before_removal(pctl, ctx, app_, env_, str(lab.get("paas.release") or ""), c):
                    evidence_kept(pctl, ctx, name_, app_, env_, str(lab.get("paas.release") or ""), "release")
                    continue                  # kept: its outcome is not in the ledger yet (next GC tries again)
            elif "paas.job" in lab:
                if not _jobs.note_retiring(pctl, ctx, app_, env_, c):
                    evidence_kept(pctl, ctx, name_, app_, env_, str(lab.get("paas.release") or ""), lab.get("paas.job"))
                    continue                  # kept: its runner reads its exit code; next GC tries again
        pctl.run(["docker", "rm", "-f", *_own(lab), c["Id"]], check=False)
        evidence_kept(pctl, ctx, c["Name"].lstrip("/"), gone=True)
        removed.append(c["Name"].lstrip("/"))
    import making
    import removal
    import rehearse
    removed += [f"network:{n}" for n in removal.networks(pctl, ctx, keep_proj)]
    removed += rehearse.leftovers(pctl, ctx, keep_proj) + making.sweep(pctl, ctx)
    sroot = ctx.run / "secrets"
    for d in sroot.iterdir() if sroot.is_dir() else []:
        if d.name not in keep_proj and not d.is_symlink():
            shutil.rmtree(d, ignore_errors=True)
            removed.append(f"secrets:{d.name}")
    if removed:
        ctx.event("gc.removed", items=removed[:20], count=len(removed))
    return removed


def note_retry(pctl, ctx, app: str, env: str, rid: str) -> float:
    """Infrastructure failures are retried with exponential backoff instead of being marked failed."""
    path = ctx.env_dir(app, env) / "retry.json"
    r = pctl.read_json(path, {}) or {}
    cur = r.get(rid, {"attempts": 0})
    cur["attempts"] += 1
    cur["next"] = pctl.now() + min(3600, 60 * 2 ** (cur["attempts"] - 1))
    r = {rid: cur}  # only the latest release matters
    pctl.write_atomic(path, json.dumps(r))
    return cur["next"]


def retry_due(pctl, ctx, app: str, env: str, rid: str) -> bool:
    r = (pctl.read_json(ctx.env_dir(app, env) / "retry.json", {}) or {}).get(rid)
    return not r or pctl.now() >= r["next"]


def supersede_canary(pctl, ctx, app: str, env: str, rid: str, running: dict) -> str | None:
    """An admitted release is about to replace a running canary: the canary retreats first, under the rule of every
    retreat (datastate.retreat_decision, as the watchdog: automatic). None when it retreated. "canary-held" when it
    may not: a canary held for a person stays held (only promote, an abort a person accepts, or a fix deployed by
    a person resolves it), and a canary whose retreat the database does not allow is held now. Nothing of the
    canary, the routes or the newer release is touched then."""
    import canary as _canary
    why = None
    if running.get("held"):
        why = f"canary {running['release'][:12]} is held ({running['held'].get('why') or 'database'})"
    else:
        try:
            _canary.abort(pctl, ctx, app, env, f"superseded by release {rid[:12]}", by="reconcile",
                          mark_failed=False, superseded=True, automatic=True)
            return None
        except pctl.RollbackHeld as e:
            why = str(e)
    if pctl.once_per(ctx, app, env, f"canary-blocks:{rid}", 3600):
        ctx.event("deploy.waits_for_canary", app=app, env=env, release=rid, canary=running["release"],
                  reason=why[:300], serving=running.get("previous"))
    pctl.log("warn", "a newer release waits for a held canary", app=app, env=env, release=rid[:12],
        canary=running["release"][:12], reason=why[:200])
    return "canary-held"


def deploy(pctl, ctx, spec: dict, *, source: str, approve: bool = False, reason: str = "deploy", ahead=None) -> str:
    """One release of one environment, live or left as it was: "deployed", "unchanged", "awaiting-approval", "canary",
    "canary-held", or DeployFailed (rollout.py). With `ahead` (fetching.py) also "fetching" and "rehearsing": nothing was changed yet,
    and it is asked again when its images are here, or the rehearsal has ended."""
    import rollout
    return rollout.deploy(pctl, ctx, spec, source=source, approve=approve, reason=reason, ahead=ahead)


def prune_releases(pctl, ctx, app: str, env: str) -> None:
    keep = int(ctx.p["keep_releases"])
    act = ctx.active(app, env) or {}
    good = [r for r in (act.get("release"), act.get("previous")) if r]  # always keep live + previous
    for rec in reversed(ctx.history(app, env)):
        if rec.get("result") == "active" and rec.get("release") not in good:
            good.append(rec["release"])
    keep_set = set(good[:max(keep, 2)]) | releases_in_flight(pctl, ctx, app, env)
    rbase = ctx.env_dir(app, env) / "releases"
    if rbase.is_dir():
        for d in rbase.iterdir():
            if d.name not in keep_set and not d.is_symlink() and (pctl.now() - d.stat().st_mtime) > 3600:
                shutil.rmtree(d, ignore_errors=True)


def releases_in_flight(pctl, ctx, app: str, env: str) -> set[str]:
    """Releases an environment is still on its way to: an interrupted deploy's, a canary's, one waiting for approval.
    prune_releases keeps their directories whatever their age (image-gc reads them as what is still needed)."""
    edir = ctx.env_dir(app, env)
    out = set()
    for f in (pctl.JOURNAL, "pending.json"):
        with contextlib.suppress(Exception):
            r = (pctl.read_json(edir / f) or {}).get("release")
            if isinstance(r, str) and pctl.RID_RE.match(r):
                out.add(r)
    with contextlib.suppress(Exception):
        import canary as _canary
        st = _canary.load(pctl, ctx, app, env) or {}
        if isinstance(st.get("release"), str):
            out.add(st["release"])
    return out


def resolve_rid(pctl, ctx, app: str, env: str, ref: str) -> str:
    """Accept a full release id or a unique prefix (>= 8 hex chars) from this app's history, or of the release that waits for
    approval: `pctl status` prints twelve characters of it, and `pctl approve` answered that nothing matched them. Also once
    somebody has said yes: the second one to say it is told that the release is approved, not that there is none."""
    if pctl.RID_RE.match(ref or ""):
        return ref
    if not re.fullmatch(r"[0-9a-f]{8,63}", ref or ""):
        raise pctl.PctlError(f"invalid release id {ref!r}", hint="use at least 8 hex characters from pctl releases")
    waits = pctl.read_json(ctx.env_dir(app, env) / "pending.json", None)
    ids = {str(r.get("release") or "") for r in [*ctx.history(app, env), *([waits] if isinstance(waits, dict) else [])]}
    hits = {rid for rid in ids if rid.startswith(ref) and pctl.RID_RE.match(rid)}
    if len(hits) != 1:
        raise pctl.PctlError(f"release prefix {ref!r} matches {len(hits)} releases")
    return hits.pop()


def schema_check(pctl, ctx, app: str, env: str, spec: dict) -> dict:
    """Is the data the release would use still as it was when that release last ran? (datastate.py)"""
    import datastate
    now_state = datastate.measure(pctl, ctx, spec)
    check = datastate.compare(datastate.recorded_for(pctl, ctx, app, env, spec["release"]), now_state)
    import epochs
    left = releases_left(pctl, ctx, app, env, spec["release"])
    import rehearse
    return rehearse.judge(pctl, ctx, app, env, epochs.judge(pctl, ctx, app, env, datastate.with_unseen(check, spec, left), spec, left), spec, left)


def releases_left(pctl, ctx, app: str, env: str, target: str) -> list[dict | None]:
    """The stored spec of every release that went live after `target` last ran (None: gone or refused): going back to
    `target` leaves all of them. And of each that ran since on the same data and did not go live (epochs.failed_since): up to 0.26 one
    that failed after its command had rewritten the data was forgotten, and the watchdog went back across it (R14-237)."""
    import epochs
    hist = [r for r in ctx.history(app, env) if r.get("result") == "active"]
    last = max((i for i, r in enumerate(hist) if r.get("release") == target), default=-1)
    rids = list(dict.fromkeys(r["release"] for r in hist[last + 1:] if r.get("release") != target))
    act = ctx.active(app, env) or {}
    if act.get("release") and act["release"] != target and act["release"] not in rids:
        rids.append(act["release"])
    out = [pctl.stored_spec(ctx, app, env, r) for r in rids]
    then = next(iter(hist[last + 1:]), None)          # what took over from `target`: beside what failed before that it went on serving
    return out + (epochs.failed_since(epochs.load(pctl, ctx, app, env), then, {target, *rids}) if then else [])


def kinds_left(pctl, ctx, app: str, env: str, target: str) -> list[str]:
    """What the releases_left declared about their migrations (datastate.KINDS); one whose spec is gone: "unknown"."""
    import datastate
    return [datastate.declared(s) for s in releases_left(pctl, ctx, app, env, target)]


def active_spec_env(pctl, ctx, app: str, env: str) -> dict:
    """The live release's environment settings (what the owner chose for it), or {}."""
    act = ctx.active(app, env) or {}
    return (pctl.stored_spec(ctx, app, env, act.get("release", "-")) or {}).get("env_config") or {}


def rollback(pctl, ctx, app: str, env: str, to: str | None = None, reason: str = "manual",
             schema_changed_ok: bool = False) -> str:
    active = ctx.active(app, env)
    if not active:
        raise pctl.PctlError(f"{app}/{env}: nothing deployed")
    import canary as _canary
    if _canary.load(pctl, ctx, app, env):   # a canary is the newest thing: rolling back retreats it
        # the same admission rule as below (datastate.retreat_decision): RollbackHeld when the database changed
        _canary.abort(pctl, ctx, app, env, f"rolled back ({reason})", by=ctx.actor or reason,
                      automatic=reason == "watchdog", schema_changed_ok=schema_changed_ok)
        if not to or resolve_rid(pctl, ctx, app, env, to) == active["release"]:
            return active["release"]
    import holds
    target = holds.target(pctl, ctx, app, env, to, automatic=reason == "watchdog")
    spec = pctl.load_release(ctx, app, env, target)
    if spec["violations"]:
        raise pctl.PctlError(f"{app}/{env}: release {target[:12]} violates current policy: " + "; ".join(spec["violations"]))
    import datastate
    datastate.admit_rollback(pctl, ctx, app, env, spec, automatic=reason == "watchdog", accepted=schema_changed_ok)
    undo = holds.leave(pctl, ctx, app, env, active["release"], target, reason) \
        if reason != "watchdog" and target != active["release"] else None
    try:
        return pctl.deploy(ctx, spec, source=f"rollback:{active['release'][:12]}", approve=True, reason=f"rollback:{reason}")
    except Exception:
        if undo and (ctx.active(app, env) or {}).get("release") == active["release"]:
            undo()                               # it did not happen: the release in place was not left
        raise


def destroy(pctl, ctx, app: str, env: str, purge_volumes: bool = False) -> None:
    import removal
    removal.destroy(pctl, ctx, app, env, purge_volumes)
