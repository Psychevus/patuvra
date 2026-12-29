"""The server's start: the proxy with everything it needs, then every data service and every app that was serving; and the
programs the tunnel and the ingress run."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

import bringback
import clock
import comeup
import desired
import edgekeep
import fetching
import overload
import safefs
import svcfence
import svcrevive
import unittime

CADDY_UID = 10100
EDGE_SOCKET = edgekeep.DOOR                    # where the proxy listens, seen from the host
TOLD, AGAIN = "boot-told.json", 3600


def admin_dir(p, ctx) -> None:
    """Where the proxy opens its admin API, on a file system that is empty after every start of the server. Made before Docker starts
    too (pctl secrets-restore): Docker starts the proxy at once, made the missing directory for root, and the proxy failed
    and was tried again after longer and longer waits until boot had come to it. Not the broker's: no ACL."""
    p.ensure_dir(ctx.run / "caddy-admin", 0o700, uid=ctx.host_uid(CADDY_UID), private=True)


def edge_up(p, ctx, server=None) -> None:
    """`server`: what is known of this one (overload.Look). Where it is short of time, a proxy that runs and is heard has come up."""
    # Every directory on descriptors (ensure_dir): up to 0.23 these were chowned to the proxy's uid and chmodded by
    # name, in trees the broker writes, so a link it left at one gave the proxy's uid (or a 0711) any directory of
    # the host at the next boot.
    caddy_uid = ctx.host_uid(CADDY_UID)
    admin_dir(p, ctx)
    for d, mode in ((EDGE_SOCKET.parent, 0o710), (p.EDGE_ACCESS_LOG.parent, 0o750)):   # socket dir: relay group traverses
        p.ensure_dir(d, mode, uid=caddy_uid)
    for d in (ctx.state, ctx.state / "caddy"):  # traverse-only for the proxy uid (and still the broker's: 0771)
        p.ensure_dir(d, 0o711)
    for d in (ctx.state / "www", ctx.state / "caddy" / "live"):  # proxy reads them: owned by its uid; the broker reads
        p.ensure_dir(d, 0o700, uid=caddy_uid)                        # them too (Bridge's route view): 0750 with its ACL
    cfg = ctx.state / "caddy" / "caddy.json"
    if not cfg.exists():
        p.write_atomic(cfg, p.canonical(p.render_caddy(ctx, p.routes_table(ctx))), mode=0o644)
    p.ensure_network(ctx, ctx.p["edge_network"], {"paas.platform": "true"})
    # Its file can be another one than its container was made from (an upgrade leaves the running proxy alone): then it is made anew here,
    # and Compose gives it its own network only. It joins the apps' before it starts: joined after its first health check, as it was, no
    # app answered for about six seconds more.
    edge = ["docker", "compose", "-p", ctx.p["edge_project"], "-f", ctx.p["edge_compose"]]
    p.run([*edge, "create"], timeout=600)
    edgekeep.join(p, ctx, edgekeep.look(p, ctx)[2])
    up = p.run([*edge, "up", "-d", "--wait", "--wait-timeout", "60"], check=False, timeout=600)
    if up.returncode and not (server and edgekeep.heard() and server.late(p.inspect([ctx.p["proxy_container"]]), 1)):
        raise p.PctlError(f"the proxy did not start ({up.returncode}): {p.tail_text(p.redact(up.stderr or ''), 800)}")
    for app, env in p.all_active(ctx):
        egress = "open"
        with contextlib.suppress(Exception):
            egress = p.load_release(ctx, app, env, ctx.active(app, env)["release"])["env_config"].get("egress", "open")
        p.ensure_network(ctx, p.net_name(app, env, egress), {"paas.app": app, "paas.env": env}, internal=egress == "none")
    # proxy may have been recreated: push current routes (and reach the exposed data planes again)
    for _ in range(20):
        if (ctx.run / "caddy-admin" / "admin.sock").exists():
            break
        time.sleep(0.5)
    p.publish_planes(ctx)
    if Path("/etc/systemd/system/paas-edge.socket").exists():   # after the proxy stopped publishing 8080
        p.run(["systemctl", "enable", "--now", "paas-edge.socket"], check=False)


TUNNEL_IMAGE_DIGEST = "@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6"   # = paas-tunnel.service
TUNNEL_IMAGE = "docker.io/cloudflare/cloudflared:2026.11.2" + TUNNEL_IMAGE_DIGEST


TUNNEL_BIN = Path("/usr/local/lib/paas/cloudflared")


def _sha256(p, path: Path) -> str:
    h = hashlib.sha256()
    with safefs.ropen(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tunnel_binary(p, ctx) -> dict:
    """The tunnel connector runs as a systemd service, not a container (a dockerd restart replaced the
    `docker run` connector and dropped every public connection). Its binary comes out of the
    digest-pinned image, so the supply chain is still that image; it is re-verified before each start
    and re-extracted only when the pinned image changes or the file was altered."""
    TUNNEL_BIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(TUNNEL_BIN.parent, 0o755)   # mkdir's mode is masked by pctl's umask (0077), and an existing directory keeps
                                         # its mode: the connector's dynamic user must reach the binary (203/EXEC otherwise)
    meta_path = TUNNEL_BIN.parent / "cloudflared.json"
    meta = p.read_json(meta_path, {}) or {}
    if TUNNEL_BIN.exists() and meta.get("image") == TUNNEL_IMAGE and meta.get("sha256") == _sha256(p, TUNNEL_BIN):
        return {**meta, "binary": str(TUNNEL_BIN), "changed": False}
    if p.run(["docker", "image", "inspect", TUNNEL_IMAGE], check=False).returncode != 0:
        p.run(["docker", "pull", "-q", TUNNEL_IMAGE], timeout=900)
    cid = p.run(["docker", "create", "--label", "paas.step=true", TUNNEL_IMAGE]).stdout.strip()
    tmp = TUNNEL_BIN.with_name(".cloudflared.new")
    try:
        p.run(["docker", "cp", f"{cid}:/usr/local/bin/cloudflared", str(tmp)], timeout=300)
    finally:
        p.run(["docker", "rm", "-f", cid], check=False)
    os.chown(tmp, 0, 0)
    os.chmod(tmp, 0o755)
    version = p.run([str(tmp), "--version"], timeout=30).stdout.strip()
    os.replace(tmp, TUNNEL_BIN)
    meta = {"image": TUNNEL_IMAGE, "sha256": _sha256(p, TUNNEL_BIN), "version": version[:120], "extracted": p.iso()}
    p.write_atomic(meta_path, json.dumps(meta, indent=1), mode=0o644)
    ctx.event("tunnel.binary", image=TUNNEL_IMAGE, sha256=meta["sha256"], version=meta["version"])
    return {**meta, "binary": str(TUNNEL_BIN), "changed": True}


def proxy_image(p, compose_text: str) -> str:
    """The digest-pinned proxy image named in the edge compose file."""
    m = re.search(r"^[ \t]*image:[ \t]*(\S+/caddy:\S+@sha256:[0-9a-f]{64})[ \t]*$", compose_text, re.M)
    if not m:
        raise p.PctlError("the edge compose file names no digest-pinned proxy image")
    return m.group(1)


def ingress_binary(p, ctx) -> dict:
    """The direct-HTTPS ingress (ingress.py) runs the proxy's own binary as a systemd service, for the reason the
    tunnel connector does. It comes out of the digest-pinned image the edge container runs, so there is one
    proxy version and one supply chain; verified before each start, extracted again only when the pin changes
    or the file was altered."""
    import ingress
    image, dest = proxy_image(p, safefs.read_text(Path(ctx.p["edge_compose"]))), ingress.BIN
    dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(dest.parent, 0o755)
    meta_path = dest.parent / "caddy.json"
    meta = p.read_json(meta_path, {}) or {}
    if dest.exists() and meta.get("image") == image and meta.get("sha256") == _sha256(p, dest):
        return {**meta, "binary": str(dest), "changed": False}
    if p.run(["docker", "image", "inspect", image], check=False).returncode != 0:
        p.run(["docker", "pull", "-q", image], timeout=900)
    cid = p.run(["docker", "create", "--label", "paas.step=true", image]).stdout.strip()
    tmp = dest.with_name(".caddy.new")
    try:
        p.run(["docker", "cp", f"{cid}:/usr/bin/caddy", str(tmp)], timeout=300)
    finally:
        p.run(["docker", "rm", "-f", cid], check=False)
    os.chown(tmp, 0, 0)
    os.chmod(tmp, 0o755)
    version = p.run([str(tmp), "version"], timeout=30).stdout.strip()
    os.replace(tmp, dest)
    meta = {"image": image, "sha256": _sha256(p, dest), "version": version[:120], "extracted": p.iso()}
    p.write_atomic(meta_path, json.dumps(meta, indent=1), mode=0o644)
    ctx.event("ingress.binary", image=image, sha256=meta["sha256"], version=meta["version"])
    return {**meta, "binary": str(dest), "changed": True}


def fenced_now(p, ctx, renew=None) -> dict | None:
    """The warm standby's fence on this server (fencing.py): the record when it must not write, else None.
    `renew` comes first at boot, one heartbeat before anything is started: it renews a lease of an earlier boot, and a
    standby that took over while this server was down says so."""
    try:
        import fencing as _f
        import standby as _sb
        paired = _sb.conf_path(ctx).exists() or _f.fenced_path(ctx).exists()
    except (ImportError, AttributeError):  # no platform configuration here (tests, a bare checkout): nothing to enforce
        return None
    except Exception as e:  # noqa: BLE001 - whether a standby is paired cannot be told: not known not fenced
        return {"state": "unknown", "why": f"whether this server is paired with a standby cannot be determined "
                                           f"({type(e).__name__}: {str(e)[:160]})"}
    if not paired:
        return None                                 # no standby paired and never fenced: nothing to enforce
    try:
        if _sb.load_conf(ctx) is None and _sb.conf_path(ctx).exists():
            raise OSError(f"{_sb.conf_path(ctx)} cannot be read")
        if renew and not _f.fenced(ctx):
            with contextlib.suppress(Exception):
                renew()
        return _f.check(p, ctx)
    except Exception as e:  # noqa: BLE001
        # P0 fencing review: 0.23 returned None here, so a lease or fence record that could not be read (or a check that
        # raised) let watchdog, boot and deploy start containers. A paired server whose fence state is unknown does not
        # write: the same answer as fenced, with the reason.
        return {"state": "unknown", "why": f"the fence state cannot be determined ({type(e).__name__}: {str(e)[:160]})"}


def fence_registry(p, ctx) -> bool:
    """The image registry answers root only (regfence.py). paas-registry-fence.service loads
    the fence before Docker starts; boot loads it again, so a host whose unit is missing or failed is fenced by
    the time apps start. A failure is an event and an audit finding, never a reason to leave apps down."""
    import regfence
    try:
        regfence.apply()
        return True
    except (regfence.FenceError, OSError, subprocess.SubprocessError) as e:
        ctx.event("registry.fence_failed", error=p.redact(str(e))[:200])
        return False


def _tell(p, ctx, kind: str, **data) -> None:
    """Each once an hour: where the proxy does not start, systemd begins the whole start anew every minute, twenty times. After another start of
    the server at once."""
    f, now, here = ctx.state / TOLD, p.now(), clock.boot().get("boot")
    was = p.read_json(f, {})
    told = was["told"] if isinstance(was, dict) and was.get("boot") == here and isinstance(was.get("told"), dict) else {}
    key = " ".join([kind, *(str(data[k]) for k in ("service", "app", "env", "release") if k in data)])
    if clock.within(told.get(key), AGAIN, now):
        return
    ctx.event(kind, **data)
    with contextlib.suppress(OSError):
        p.write_atomic(f, json.dumps({"boot": here, "told": {**told, key: now}}))


def boot(p, ctx) -> dict:
    """Host start: bring every active release back (secrets live on tmpfs and are gone)."""
    def renew():
        import standby as _sb
        _sb.beat(p, ctx, timeout=45)
    with contextlib.suppress(OSError):
        desired.state_locks(p, ctx)
    fence = p.fenced_now(ctx, renew)
    p.fence_registry(ctx)
    svcfence.keep(p, ctx, again=True)                       # the apps of one data service, from each other
    # after a restart of the provider's machine all of its servers start at once, and none has its time: what runs then, and whose check does not
    # end in time, has come up. Up to 0.26 the owner got "Deploy failed" for each app, while they answered (R14-342)
    server, edge_error = overload.Look(p, ctx), None
    try:
        p.edge_up(ctx, server)
    except Exception as e:  # noqa: BLE001 - the apps and data services do not need the edge; start them first
        edge_error = p.redact(str(e))[:300]
        _tell(p, ctx, "boot.edge_failed", error=edge_error)
    if fence:                       # a fenced primary starts nothing (docs/standby.md, "Fencing"). Its proxy is not its data: Docker
        ctx.event("boot.fenced", why=fence.get("why"))      # starts that anyway, and without its directory it failed every minute
        return {"started": [], "failed": [f"fenced: {fence.get('why')} (pctl standby unfence)"], "recovered": [],
                "fenced": fence}
    import forwarding
    import lostdata
    import services as _svc
    with contextlib.suppress(OSError):                      # an app that needs something outside for its start; the watchdog looks again
        forwarding.back(p, ctx)
    with contextlib.suppress(OSError, p.PctlError):         # the watchdog looks again; what cannot start without its data says so below
        if away := _svc.docker_away(p, ctx):                # nothing of it can start, and one message says so, not one for each app
            return {"started": [], "failed": [f"{lostdata.said(away)} (pctl doctor)", *([f"proxy: {edge_error}"] if edge_error else [])],
                    "recovered": [], "away": away}
    for svc in _svc.all_services(ctx):
        if svc.get("stopped"):      # stopped on purpose stays stopped across reboots
            continue
        unittime.allow()            # each has its own time, and so has each app below: a server with many was ended in the middle
        try:
            _svc.start(p, ctx, svc["name"])
        except Exception as e:
            with contextlib.suppress(p.PctlError, OSError, subprocess.SubprocessError):
                if server.late(p.inspect(parts := [*svcrevive.parts(_svc, svc)]), len(parts)):
                    continue
            _tell(p, ctx, "service.failed", service=svc["name"], stage="boot", error=p.redact(str(e))[:200])
    recovered = p.recover(ctx)
    p.gc(ctx)
    started, late, failed, silent = [], [], [], set()
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env)
        if not act:          # removed concurrently (destroy/gc) since all_active() listed it
            continue
        unittime.allow()
        spec = None
        try:
            spec = p.load_release(ctx, app, env, act["release"])
            if spec["violations"]:
                raise p.PctlError("refused by current policy: " + "; ".join(spec["violations"][:3]))
            p.materialize_secrets(ctx, spec)
            if edge_error:                  # edge_up had not come to them yet (a new machine has none of them)
                eg = spec["env_config"].get("egress", "open")
                p.ensure_network(ctx, p.net_name(app, env, eg), {"paas.app": app, "paas.env": env}, internal=eg == "none")
            override = p.render_override(ctx, spec)
            rdir = ctx.release_dir(app, env, act["release"])
            p.write_atomic(rdir / "override.json", json.dumps(override, indent=2))
            xdir, wait = p.stage_release(ctx, spec, override), int(spec["env_config"]["wait_timeout"])
            up = comeup.up(p, spec["project"], xdir, wait)
            if up.returncode != 0 and fetching.brought(p, spec, silent):
                up = comeup.up(p, spec["project"], xdir, wait)
            if up.returncode == 0:
                started.append(f"{app}/{env}")
            elif server.late(p.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={act['release']}"]), p.expected_containers(spec)):
                late.append(f"{app}/{env}")                 # the watchdog looks after it
            else:
                raise p.PctlError(p.tail_text(bringback.once(p.redact(up.stderr or up.stdout or "no word from Docker")), 300))
        except Exception as e:
            failed.append(f"{app}/{env}: {e}")
            _tell(p, ctx, "boot.app_failed", app=app, env=env, release=act["release"], error=p.redact(str(e))[:300])
            with contextlib.suppress(OSError):
                bringback.at_start(p, ctx, app, env, act["release"], spec, p.redact(str(e))[:300])
    server.end()
    slow = {"late": late} if late else {}
    try:
        p.apply_routes(ctx, p.routes_table(ctx))          # with the proxy down: its files, for when it starts
    except Exception:
        if edge_error is None:
            raise
    ctx.event("boot.completed", started=len(started), failed=len(failed), recovered=len(recovered), **{k: len(v) for k, v in slow.items()})
    if edge_error:                  # a failed unit: systemd runs boot again (paas-boot.service, Restart=on-failure)
        raise p.PctlError(f"boot: {len(started) + len(late)} app environment(s) started, but the edge proxy did not start: {edge_error}",
                        hint="paas-boot runs again in a minute; journalctl -u paas-boot; pctl status")
    conv = p.boot_convergence(ctx, down=tuple(f.split(": ", 1)[0] for f in failed))
    return {"started": started, "failed": failed, "recovered": recovered, "convergence": conv, **slow}


def boot_convergence(p, ctx, wait: float = 90, down: tuple = ()) -> dict:
    """Boot contract: after a host start, every routed app must answer through the front door. Measured
    from kernel start (so it includes firmware-to-dockerd time), recorded as an event (stories narrate it).
    `down`: what did not start is asked as well, and not waited for: every other command waits for the lock meanwhile."""
    def uptime() -> float:
        with contextlib.suppress(OSError, ValueError):
            return float(safefs.read_text(Path("/proc/uptime")).split()[0])
        return 0.0
    t0, up0 = time.time(), uptime()
    at_boot = up0 < 900            # run by paas-boot after a host start, not a manual `pctl boot` later
    routes = {k: r for k, r in p.routes_table(ctx).items() if r.get("hosts")}
    pending, serving, deadline = dict(routes), {}, time.time() + wait
    while pending and time.time() < deadline:
        for key, r in list(pending.items()):
            status, served = p.probe(ctx, r["hosts"][0], "/", timeout=3, gate=r.get("gate"))
            if status and status < 500 and served == r["release"]:
                serving[key] = round(uptime() if at_boot else time.time() - t0, 1)
                pending.pop(key)
        if not set(pending) - set(down):
            break
        time.sleep(1)
    res = {"apps": len(routes), "serving": len(serving), "not_serving": sorted(pending)}
    if at_boot:   # measured from kernel start: includes firmware, dockerd and container start
        res["seconds_after_boot"] = max(serving.values(), default=round(uptime(), 1))
        ctx.event("host.booted", **res)
    else:         # a manual recovery run: measured from the command's start
        res["seconds_after_command"] = max(serving.values(), default=round(time.time() - t0, 1))
        ctx.event("boot.rerun", **res)
    return res
