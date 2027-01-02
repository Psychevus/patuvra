"""Warm standby: a second server that keeps up with this one and takes over in minutes (docs/standby.md).

The primary ships, over SSH to a write-only rsync endpoint on the standby (`rrsync -wo`, a key of its own, the
standby's host key pinned, the primary's address pinned on the other side):

* every minute, the point-in-time archive of each PostgreSQL service (docs/pitr.md): base backups and WAL;
* every 15 minutes, the volumes labelled for backup, the services' own data volumes that have no WAL archive
  (Valkey), /etc/paas and the platform state (releases, active pointers, service records);
* a heartbeat first, one a minute while the copies run, and one at the end: the primary's time, version and what it
  shipped. A long copy is not a silent primary (it came last, after every copy, up to 0.25).

On the standby, `pctl standby warm` (a timer) keeps one recovering engine per PostgreSQL service, replaying the shipped
WAL as it arrives (no network, read-only root): its data is minutes behind, not a night. `pctl standby promote`
ends recovery, puts the shipped configuration, state and volumes in place and starts the platform. It refuses while
the primary's heartbeat is fresh (two servers serving the same names would split the data), unless --force.

Fencing the old primary (stopping it, or keeping it off the network) is the operator's part: promote says so. One that
can still reach the promoted server is told, and stops by itself (fencing.py)."""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
import backupstate
import gittrust
import handnote
import imagetrust
import livecopy
import lostdata
import machine
import newrelease
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
import sshpair
import standbycare
import standbyrole
import standbysqlite
import standbystores
import succession
import unittime
from clock import epoch as when
from standbyrole import INCOMING, begun, journal_path, promotion, waiting   # noqa: F401 - `standby.waiting` is asked for elsewhere
from words import tail_text

LEGACY = "legacy-releases.json"            # pctl.legacy_releases_path: which older releases root took as it wrote them
MUNGED = "/rsyncd-munged/"
HOST_RE, KEY_RE = sshpair.HOST_RE, sshpair.KEY_RE
WAL_EVERY, BULK_EVERY, BEAT_EVERY = 60, 900, 60
SLACK = 20                          # the timer comes every minute, a few seconds early or late: a copy 59 s old is due
STALE_HEARTBEAT = 180               # promote refuses while the primary was heard from more recently than this
CONFIRM = "PROMOTE"
ENGINE_WAIT = 120                   # promote waits this long for a recovering engine it started again
ENGINE_REPLAYS = 1800               # and this long for one to reach where the old server stopped, after a hand-over


class StandbyError(Exception):
    pass


def etc_dir(ctx) -> Path:
    return Path(ctx.p["age_identity"]).parent.parent          # /etc/paas


def key_dir(ctx) -> Path:
    return etc_dir(ctx) / "keys" / "standby"


def conf_path(ctx) -> Path:
    return etc_dir(ctx) / "standby.json"


def load_conf(ctx) -> dict | None:
    with contextlib.suppress(OSError, ValueError):
        return safefs.load_json(conf_path(ctx))
    return None


def _ip_or_host(v: str) -> str:
    try:
        return sshpair.host(v)
    except sshpair.Wrong as e:
        raise StandbyError(str(e)) from e


# ------------------------------------------------------------------------------------------ primary: pairing
NO_RSYNC = "rsync is missing on this server: apt install rsync"        # a small Debian; "paired", it sent nothing and nobody said so (R14-328)


def pair(p, ctx, host: str, port: int = 22) -> dict:
    """Make the shipping key, pin the standby's host key, and say what to run on the standby."""
    host = _ip_or_host(host)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise StandbyError("--port: 1 to 65535")
    if not shutil.which("rsync"):
        raise StandbyError(NO_RSYNC)
    kd = key_dir(ctx)
    kd.mkdir(parents=True, exist_ok=True)
    os.chmod(kd, 0o700)
    key = kd / "id_ed25519"
    if not key.exists():
        p.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "paas-standby", "-f", str(key)])
    scan = p.run(["ssh-keyscan", "-T", "10", "-p", str(port), "-t", "ed25519", host], check=False)
    lines = [ln for ln in (scan.stdout or "").splitlines() if ln and not ln.startswith("#")]
    if not lines:
        raise StandbyError(f"{host}:{port} did not answer with an ed25519 host key (is SSH running there?)")
    kh = kd / "known_hosts"
    kh.write_text(lines[0] + "\n")
    os.chmod(kh, 0o600)
    fp = p.run(["ssh-keygen", "-lf", str(kh)]).stdout.split()[1]
    was = load_conf(ctx) or {}
    lease = was.get("lease_seconds")
    if was.get("host_key_fingerprint") != fp:            # another machine: what the last one has, this one never got
        (ctx.state / "standby" / "ship.json").unlink(missing_ok=True)
    conf = {"host": host, "port": port, "paired": p.iso(), "host_key_fingerprint": fp}
    p.write_atomic(conf_path(ctx), json.dumps(conf, indent=1), mode=0o600)
    pub = safefs.read_text(kd / "id_ed25519.pub").strip()
    p.run(["systemctl", "enable", "--now", "paas-standby-ship.timer"], check=False, timeout=60)      # off on a server without its automation
    ctx.event("standby.paired", host=host, port=port, fingerprint=fp)
    return {**conf, "public_key": pub,
            "on_the_standby": f"sudo pctl standby accept --primary-key '{pub}' --from {sshpair.seen_as(conf) or sshpair.NAT}",
            **({"note": f"the lease of {lease} s is off until you set it again, once the new standby answers: pctl standby lease {lease}"} if lease else {}),
            "compare": "on the standby: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub must print " + fp}


def ssh_command(ctx, conf: dict) -> list[str]:
    kd = key_dir(ctx)
    return ["ssh", "-i", str(kd / "id_ed25519"), "-p", str(conf["port"]), "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={kd / 'known_hosts'}", "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15"]


# ------------------------------------------------------------------------------------------ primary: shipping
def streams(p, ctx) -> list[dict]:
    """What the standby needs, each with how often and how: a name (its folder on the standby) and a source folder."""
    import pitr
    import services as svc
    out = []

    def add(name: str, every: int, find, **more) -> None:
        """One stream; `find` gives its folder, None: it is not one. A folder that cannot be found is a copy that fails:
        left out, as it was up to 0.26, a volume was missing on the standby and every status said that all was well."""
        s = {"name": name, "every": every, "delete": True, **more}
        try:
            src = find()
        except Exception as e:             # noqa: BLE001 - the others are copied all the same
            out.append({**s, "src": None, "error": f"its folder was not found: {type(e).__name__}: {str(e)[:200]}"})
        else:
            if src:
                out.append({**s, "src": src})

    def volume(v: str) -> str | None:
        info = json.loads(p.run(["docker", "volume", "inspect", v]).stdout)[0]
        wal = (info.get("Labels") or {}).get("paas.stateful") == "postgres-wal"
        return None if wal else info["Mountpoint"]         # shipped as wal/NAME, every minute
    for s in svc.all_services(ctx):
        if pitr.on(s):
            add(f"wal/{s['name']}", WAL_EVERY, lambda s=s: pitr._mount(p, s), hide=[f"/{pitr.ASIDE}*"])
        elif s["kind"] in ("valkey", "s3"):
            add(f"volumes/{s['volume']}", BULK_EVERY, lambda s=s: volume(s["volume"]), store=s["kind"] == "valkey")
    import backuprun
    for v in backuprun.volumes(p, ctx):
        add(f"volumes/{v}", BULK_EVERY, lambda v=v: volume(v), app=True)
    import standalone
    reg = standalone.registry_name(p)               # poc-registry on a server the PoC path installed
    if reg in standalone.REGISTRY_NAMES and \
            p.run(["docker", "volume", "inspect", reg], check=False).returncode == 0 and \
            f"volumes/{reg}" not in {x["name"] for x in out}:
        add(f"volumes/{reg}", BULK_EVERY, lambda: volume(reg))      # images built on this server: apps cannot start without them
    if standalone.STATE_REPO.is_dir():                  # a standalone server's desired state lives here, nowhere else
        out.append({"name": "git", "src": str(standalone.STATE_REPO), "every": BULK_EVERY, "delete": True})
    out.append({"name": "etc", "src": str(etc_dir(ctx)), "every": BULK_EVERY, "delete": True,
                "exclude": ["/keys/standby/", "/standby.json"]})
    out.append({"name": "state", "src": str(ctx.state), "every": BULK_EVERY, "delete": True,
                "exclude": ["/repo/", "/cache/", "/metrics.db", "/metrics.db-*", "/standby/", "/" + lostdata.STATE]})
    for path in p.host_dir_paths(ctx):                  # an app's data in a granted directory: in the backups, so it travels too
        out.append({"name": standbycare.dir_stream(path), "src": path, "every": BULK_EVERY, "delete": True, "app": True})
    vols = [x["name"].removeprefix("volumes/") for x in out if x["name"].startswith("volumes/")]
    said = ctx.state / "standby" / "facts"
    out.append({"name": "facts", "src": str(said), "every": BULK_EVERY, "delete": True,
                "make": lambda: standbycare.write_facts(p, ctx, said, vols)})
    import jobs
    mine = jobs.mirror_dir(ctx)                         # root's record of older releases (pctl release-integrity), and of where images come from
    if (mine / LEGACY).is_file() or (mine / imagetrust.ORIGINS).is_dir():
        out.append({"name": "ledger", "src": str(mine), "every": BULK_EVERY, "delete": True,
                    "include": ["/" + LEGACY, f"/{imagetrust.ORIGINS}/", f"/{imagetrust.ORIGINS}/*.json"], "exclude": ["*"]})
    # with a new release these go at once, its image first. Every write reaches the standby within two minutes: with the release of
    # a quarter of an hour ago, it would serve them with the code before the last migration
    at = standbycare.last_release(p, ctx)
    for s in out:
        if s["name"] in (f"volumes/{reg}", "git", "state", "facts"):
            s["changed"] = at
    return out


def rsync_argv(stream: dict, dest: str, ssh: list[str] | None) -> list[str]:
    """dest: `root@host:` (the standby's write-only endpoint: paths are inside its incoming folder) or a folder."""
    # a window of -1: the nanoseconds count. A state file written again in the second it was copied in, at the same size, is copied
    # again. It is asked of the other end only (-M), in full: rrsync refuses the short form rsync makes of it (-@-1). Never -M for
    # a folder on this machine: rsync 3.2.8 (Ubuntu 24.04) then writes to a folder of another name, or into the one it was
    # started in, and deletes there what the source does not have
    a = ["rsync", "-a", "--numeric-ids", "-M--modify-window=-1" if ssh else "--modify-window=-1", "--partial", "--delay-updates",
         "--mkpath", "--sparse"]
    if stream["name"].startswith(("volumes/", "hostdirs/", handnote.FOLDER + "/")):          # as a backup has them: a store of buckets says in these what each object is
        a.append("-AX")
    if stream.get("delete"):
        a.append("--delete-after")
    for x in stream.get("include") or []:              # before the excludes: rsync takes the first rule that matches
        a.append(f"--include={x}")
    for x in stream.get("exclude") or []:
        a.append(f"--exclude={x}")
    a += [f"--filter=hide {x}" for x in stream.get("hide") or []]          # not sent, and what an earlier version sent goes there
    a += [f"--filter=protect {x}" for x in stream.get("protect") or []]    # not sent, and what is there stays
    if ssh:
        a += ["-e", " ".join(ssh)]
    sep = "" if dest.endswith(":") else "/"
    return a + [stream["src"].rstrip("/") + "/", dest + sep + stream["name"] + "/"]


def _rsync(p, argv: list[str], timeout: float) -> subprocess.CompletedProcess:
    """Its own answer. Where it is gone the run ended here: no row said so, and a lease that ran out stopped nothing."""
    try:
        return p.run(argv, check=False, timeout=timeout)
    except FileNotFoundError:
        return subprocess.CompletedProcess(argv, 127, "", NO_RSYNC)


def _sent(p, s: dict, dest: str, ssh: list[str] | None) -> str:
    """The standby has the folder as it is here; or what went wrong."""
    r = _rsync(p, rsync_argv(s, dest, ssh), 3 * 3600)
    if r.returncode in (0, 24):                            # 24: files vanished while copying (a live volume)
        return ""
    return tail_text(r.stderr or "", 300) or f"rsync ended with {r.returncode}"


def _dest(conf: dict) -> str:
    if conf.get("local_dir"):                              # tests: a folder instead of a server
        return str(conf["local_dir"])
    host = conf["host"]
    return f"root@[{host}]:" if ":" in host else f"root@{host}:"


def _paired(ctx) -> tuple[dict, str, list[str] | None]:
    conf = load_conf(ctx)
    if not conf:
        raise StandbyError("no standby paired (pctl standby pair HOST)")
    local = conf.get("local_dir")
    return conf, (_dest(conf).rstrip("/") if local else _dest(conf)), (None if local else ssh_command(ctx, conf))


def beat(p, ctx, st: dict | None = None, now: float | None = None, timeout: int = 120, ended: bool = False) -> dict:
    """One heartbeat (the last one says that the pair is `ended`: unpair.py): {"heartbeat": taken, "took_over": the standby says it was promoted, "fenced": the record}. Taken,
    it renews the lease; the answer of a promoted standby fences this server, whether it has a lease or not. No
    answer means nothing beyond the lease somebody chose: this server goes on serving."""
    import fencing
    conf, dest, ssh = _paired(ctx)
    sfile = ctx.state / "standby" / "ship.json"
    st = (p.read_json(sfile, {}) or {}) if st is None else st
    now = time.time() if now is None else now
    said = {"primary_time": p.iso(), "epoch": now, "version": getattr(p, "VERSION", None), "arch": machine.ARCH,
            "name": os.uname().nodename,                # after a takeover: whose records and backups these were
            "streams": {k: {**{x: v.get(x) for x in ("ok", "ts")}, "good": standbystores.stamp(v.get("epoch"))} for k, v in st.items()},
            "hosts": _public_hosts(p, ctx), "lease_seconds": fencing.lease_seconds(conf), "remap_base": succession.remap(ctx),
            **({"ended": True} if ended else {}), **({"handed_over": word} if (word := handnote.word(Path(f"{ctx.state}-standby"))) else {})}
    hb = ctx.state / "standby" / "heartbeat"
    hb.mkdir(parents=True, exist_ok=True)
    p.write_atomic(hb / "heartbeat.json", json.dumps(said))
    sent = fencing.stamp()                          # the lease runs from here, not from when rsync returned
    try:
        r = _rsync(p, rsync_argv({"name": "heartbeat", "src": str(hb)}, dest, ssh), timeout)
        ok, err = r.returncode == 0, r.stderr or ""
    except subprocess.TimeoutExpired:
        ok, err = False, f"no answer within {timeout} s"
    took_over = not ok and fencing.TOOK_OVER in err
    last, here = st.get("heartbeat") or {}, sshpair.address_towards(conf)
    st["heartbeat"] = {"ok": ok, "epoch": now if ok else last.get("epoch"), "ts": p.iso(), "from": here if ok else last.get("from"), "here": here,
                       **({} if ok else {"error": tail_text(err, 300)}), **({"took_over": True} if took_over else {})}
    p.write_atomic(sfile, json.dumps(st, indent=1))
    fence = None
    if took_over:
        fence = fencing.taken_over(p, ctx)
    elif fencing.lease_seconds(conf):
        if ok and (fencing.fenced(ctx) or {"cause": "hand-over"}).get("cause") == "hand-over":
            fencing.renewed(p, ctx, sent=sent)      # the standby took the heartbeat: this server may go on writing, or write again when the move stops
        fence = fencing.check(p, ctx)               # a lease not renewed in time stops this server's writes
    return {"heartbeat": ok, **({"took_over": True} if took_over else {}), **({"fenced": fence} if fence else {})}


@contextlib.contextmanager
def beating(say):
    """A heartbeat a minute while the copies run (`say` serialises itself). Yields the list of those that broke."""
    done, failed = threading.Event(), []

    def loop():
        while not done.wait(BEAT_EVERY):
            try:
                say()
            except Exception as e:  # noqa: BLE001 - the copy goes on; the heartbeat after it decides, and says why
                failed.append(f"{type(e).__name__}: {str(e)[:200]}")
    t = threading.Thread(target=loop, name="standby-heartbeat", daemon=True)
    t.start()
    try:
        yield failed
    finally:
        done.set()
        t.join()


def send(p, ctx, stream: dict) -> None:
    """One folder more, by itself (handover.py)."""
    _conf, dest, ssh = _paired(ctx)
    if err := _sent(p, stream, dest, ssh):
        raise StandbyError(f"{stream['name']}: {err}")


def ship(p, ctx, force: bool = False, now: float | None = None, also: list[dict] | None = None) -> dict:
    """`also`: what a hand-over brings and no takeover after a crash uses ("once": no status speaks of it, handover.py). Then all of it has to
    arrive, so the first that does not is the end: this server may be serving nobody meanwhile."""
    _conf, dest, ssh = _paired(ctx)
    st = p.read_json(ctx.state / "standby" / "ship.json", {}) or {}
    clock = time.time if now is None else (lambda: now)
    one, wal, done = threading.Lock(), threading.Lock(), {}
    bad_before = {k for k, v in st.items() if not v.get("ok")}

    def say() -> dict:
        with one:
            return beat(p, ctx, st, clock())

    def copy(s: dict, forced: bool = False) -> None:
        last, at = (st.get(s["name"]) or {}), clock()
        copied = float(last.get("epoch") or 0)
        if not forced and last.get("ok") and at - copied < s["every"] - SLACK and not copied < s.get("changed", 0) <= at:
            return
        t0, err, lite = time.time(), s.get("error") or "", last.get("sqlite") or {}
        try:
            if s.get("make") and not err:
                s["make"]()
            if s["src"] and not err:
                seen = livecopy.Meanwhile(s["src"]) if s.get("app") else None
                with livecopy.store(s["src"]) if s.get("store") else contextlib.nullcontext(s["src"]) as src:
                    err = _sent(p, {**s, "src": src}, dest, ssh)
                if seen and not err:
                    lite, err = standbysqlite.after(p, ctx, s["name"], seen, lite, lambda x: _sent(p, x, dest, ssh))
        except (p.PctlError, OSError, ValueError, subprocess.SubprocessError) as e:         # too long counts too: the next run goes on with it
            err = f"{type(e).__name__}: {str(e)[:200]}"
        ok = not err
        with one:
            done[s["name"]] = ok
            if s.get("once"):
                if err:
                    p.log("warn", "a copy for the hand-over failed", stream=s["name"], error=err)
                return
            st[s["name"]] = {"ok": ok, "epoch": at if ok else last.get("epoch"), "ts": p.iso(), "seconds": round(time.time() - t0, 1),
                             **({} if ok else {"error": err, "failed_ts": p.iso()}), **({"sqlite": lite} if lite else {})}
    # first: a standby that waits for a sign of life gets it before a base backup of hours, and one that took over says so
    # before anything is copied
    hb = say()
    need = also is not None
    if not hb.get("took_over") and (hb["heartbeat"] or not need) and not handnote.word(Path(f"{ctx.state}-standby")):      # handed over: what is there is whole, and is being used
        every = sorted([*streams(p, ctx), *(also or [])], key=lambda s: s["every"])
        quick = [s for s in every if s["every"] <= WAL_EVERY]

        def again() -> None:
            """The databases go on every minute while a large volume is on its way: up to 0.26 nothing of them reached the
            standby until it had arrived, hours after its first pairing."""
            for s in quick:
                with wal:
                    copy(s)
        with beating(say) as broken, beating(again):    # two threads: a base backup of hours holds no heartbeat back
            for s in every:
                with wal if s in quick else contextlib.nullcontext():
                    copy(s, force)
                if need and not done.get(s["name"], True):
                    break
        if done:
            hb = say()                              # what this run copied
        if broken:
            p.log("warn", "a heartbeat beside the copies broke", n=len(broken), error=broken[-1])
    shipped, failed = [n for n, ok in done.items() if ok], [n for n, ok in done.items() if not ok]
    if new := {*failed, *([] if hb["heartbeat"] else ["heartbeat"])} - bad_before:      # once, not every minute that a standby is away
        ctx.event("standby.ship_failed", streams=sorted(new))
    return {"shipped": shipped, "failed": failed, **hb}


def _public_hosts(p, ctx, limit: int = 6) -> list[dict]:
    """A few names this server serves publicly, with their health paths: the standby asks the internet whether
    anyone still answers on them before it takes over (plan_promote)."""
    out = []
    with contextlib.suppress(Exception):
        for key, r in sorted((p.routes_from_state(ctx) or {}).items()):
            if not r or r.get("gate") or r.get("private"):
                continue
            app, _, env = key.partition("/")
            spec = p.stored_spec(ctx, app, env, r.get("release", "-")) or {}
            for h in (r.get("hosts") or [])[:1]:
                out.append({"host": h, "path": (spec.get("meta") or {}).get("health_path") or "/"})
            if len(out) >= limit:
                break
    return out


def primary_status(p, ctx, now: float | None = None, fence: dict | None = None) -> dict:
    conf, fence = load_conf(ctx), fence or standbycare.fence(p, ctx)
    if not conf:
        return {"paired": False, "findings": (ship_findings({}, fence) if fence else []) + ([
            {"severity": "critical", "title": "What this server knows of its standby cannot be read: it starts nothing",
             "observations": [f"{conf_path(ctx)} is there and is damaged"], "why": "Whether it may write is not known, so it does not begin to.",
             "action": "pctl standby pair HOST writes it anew"}] if conf_path(ctx).exists() else [])}
    now = time.time() if now is None else now
    st = p.read_json(ctx.state / "standby" / "ship.json", {}) or {}
    rows = {k: {"ok": v.get("ok"), "ts": v.get("ts"), "age": None if not v.get("epoch") else round(now - float(v["epoch"])),
                **{x: v[x] for x in ("error", "took_over", "from", "here") if v.get(x) and not v.get("ok")}} for k, v in st.items()}
    pub = "…"
    with contextlib.suppress(OSError, ValueError):
        pub = safefs.read_text(key_dir(ctx) / "id_ed25519.pub").strip()
    since = when(conf.get("paired"))
    never = [] if rows or since is None or now - since < WAL_EVERY * 5 else [{
        "severity": "high", "title": "The standby has nothing of this server", "observations": [f"paired at {conf['paired']}, and not one run of the copies ended since"],
        "why": "A takeover would find no database and no volume.", "action": "pctl standby ship --force  (it says what is in the way)"}]
    return {"paired": True, "host": conf.get("host"), "port": conf.get("port"), "streams": rows,
            "findings": ship_findings(rows, fence, pub) + never}


AWAY = re.compile(r"connect to host|Could not resolve|no answer within|Connection (?:timed out|reset|closed)|Host key verification failed")


def _said(row: dict) -> str:
    """What ssh or rsync said first: the lines after it only say that nothing came."""
    lines = [x.strip() for x in str(row.get("error") or "").splitlines() if x.strip()]
    return next((x for x in lines if "Permission denied" in x), lines[0] if lines else "")[:160]


def ship_findings(rows: dict, fence: dict | None = None, pub: str = "…") -> list[dict]:
    """What a paired primary has to say. `fence` is the record of its fence: only that says what was stopped here."""
    out = []
    state = (fence or {}).get("state")
    stopped = {"confirmed": "Its apps and databases were stopped, and nothing starts them again.",
               None: "The fence that stops this server has not run yet: it runs within a minute, with the next copy.",
               }.get(state, f"The fence that stops its apps and databases is not confirmed ({state}: "
                            f"{(fence or {}).get('error') or 'not everything was seen to stop'}).")
    if (rows.get("heartbeat") or {}).get("took_over"):
        return [{"severity": "critical", "title": "The standby took over: this server " + ("is fenced" if state == "confirmed" else "must stop"),
                 "observations": [f"it answered the heartbeat of {rows['heartbeat'].get('ts')} with that"],
                 "why": "It was promoted, and it serves and writes now. This server's data is the older copy. " + stopped,
                 "action": "keep it off, or make it the new standby (docs/standby.md, \"After a takeover\")"}]
    if (fence or {}).get("cause") == "hand-over":
        if fence.get("state") == "requested":
            return [{"severity": "low", "title": "This server is being handed over to its standby", "observations": [f"since {fence.get('at')}"],
                     "why": "Its apps and databases stop in order, and what was written last is copied.", "action": "pctl standby status"}]
        return [{"severity": "critical", "title": "This server was handed over to its standby, which has not taken over yet",
                 "observations": [f"since {fence.get('at')} it serves nobody"],
                 "why": "The standby has everything and was told so. Until it takes over, or this one is taken back, nothing answers. " + stopped,
                 "action": "sudo pctl standby promote --confirm PROMOTE there; or here, to go back: sudo pctl standby hand-over --undo --confirm TAKE-BACK"}]
    if fence:
        return [{"severity": "critical", "title": "This server is fenced: its apps and databases are stopped",
                 "observations": [f"since {fence.get('at')}: {fence.get('why')}"],
                 "why": "It stops rather than write beside a standby it cannot see (pctl standby lease). " + stopped,
                 "action": "docs/standby.md, \"Fencing\": pctl standby unfence, once the standby answers or is known to be gone"}]
    refused = [n for n, r in rows.items() if not r.get("ok") and "Permission denied" in (r.get("error") or "")]
    was, here = ((rows.get("heartbeat") or {}).get(x) for x in ("from", "here"))
    if refused and was and here and was != here:           # it takes the key from one address only
        out.append({"severity": "high", "title": "The standby refuses this server: its address has changed",
                    "observations": [f"{', '.join(refused[:4])}: {_said(rows[refused[0]])}", f"this server was {was} when it last got through, and is {here} now"],
                    "why": "The standby takes this server's key from the address it was accepted with. Until it is told the new one it receives nothing, "
                           "and a takeover loses everything since. (One that took over would have said so.)",
                    "action": f"on the standby: sudo pctl standby accept --primary-key '{pub}' --from {here}"})
    elif refused:          # the standby answers but no longer takes this server's key: up to 0.25 promote revoked it
        out.append({"severity": "critical", "title": "The standby refuses this server's shipping key: it may have taken over",
                    "observations": [f"{', '.join(refused[:4])}: {_said(rows[refused[0]])}"],
                    "why": "A promoted standby answers that it took over (and up to 0.25 it only refused the key). If it was "
                           "promoted, it serves these names now, and this server must not keep serving them with its old "
                           "data: two servers writing to the same names split the data. If it was not, it knows this server by "
                           "another address, or was installed anew.",
                    "action": "pctl standby status on the standby; if it was promoted, stop this server's apps and edge "
                              "(fence it) before anything else; if not: pctl standby pair HOST here, and there the line it prints"})
    for name, r in rows.items():
        limit = WAL_EVERY * 5 if name.startswith("wal/") or name == "heartbeat" else BULK_EVERY * 4
        if r.get("age") is None or r["age"] > limit or not r.get("ok"):
            out.append({"severity": "high" if name.startswith("wal/") or name == "heartbeat" else "medium",
                        "title": f"The standby is behind on {name}",
                        "observations": [f"last good copy {r.get('age')} s ago" if r.get("age") is not None else "never copied"] +
                                        ([_said(r)] if r.get("error") else []),
                        "why": "A takeover would lose what the standby has not received.",
                        "action": "apt install rsync" if r.get("error") == NO_RSYNC else
                                  "see that the standby runs and lets this server in over SSH; if it has another address now: sudo pctl standby pair ADDRESS"
                                  if AWAY.search(str(r.get("error") or "")) else "pctl standby ship --force (and pctl standby status)"})
    return out


# ------------------------------------------------------------------------------------------ standby: accepting
def own_work(p, ctx) -> list[str]:
    """What this server serves itself: a promotion puts the primary's state in the place of its own."""
    import services
    return [f"{a}/{e}" for a, e in p.all_active(ctx)] + [f"the service {s['name']}" for s in services.all_services(ctx)]


def accept(p, primary_key: str, from_addr: str, incoming: Path = INCOMING,
           authorized: Path = Path("/root/.ssh/authorized_keys"), own=()) -> dict:
    """On the standby: let the primary's key write into the incoming folder and nothing else, and keep what arrives warm."""
    k = " ".join(str(primary_key or "").split())
    if not KEY_RE.match(k):
        raise StandbyError("--primary-key: the ssh-ed25519 public key `pctl standby pair` printed on the primary")
    src = _ip_or_host(from_addr)
    if promotion(incoming) is not None:
        raise StandbyError("a promotion was started here, so this server is no standby any more; to make it one again, install it "
                           "anew (docs/standby.md, \"After a takeover\")")
    if own:
        raise StandbyError(f"this server serves apps of its own ({', '.join(list(own)[:4])}): a takeover would put the primary's state in "
                           "their place. A standby is a fresh installation")
    rr = shutil.which("rrsync")
    if not rr:
        raise StandbyError("rrsync is missing (it comes with rsync 3.2.4 or newer): apt install rsync")
    incoming.mkdir(parents=True, exist_ok=True)
    os.chmod(incoming, 0o700)
    line = f'restrict,from="{src}",command="{rr} -wo {incoming}" {k.split(" ")[0]} {k.split(" ")[1]} paas-standby'
    authorized.parent.mkdir(parents=True, exist_ok=True)
    old = safefs.read_text(authorized).splitlines() if authorized.exists() else []
    keep = [ln for ln in old if not ln.rstrip().endswith((" paas-standby", " paas-standby-told"))]
    p.write_atomic(authorized, "\n".join(keep + [line]) + "\n", mode=0o600)
    fp = p.run(["ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub"], check=False).stdout.split()
    # a fresh installation has its automation off until `install.sh --finish`: nothing kept the databases warm there, and nothing said so
    for unit in (standbycare.TIMER, *standbycare.SENTRIES):
        p.run(["systemctl", "enable", "--now", unit], check=False, timeout=60)
    return {"incoming": str(incoming), "from": src, "host_key_fingerprint": fp[1] if len(fp) > 1 else None,
            "warm": standbycare.timer_on(p),
            "next": "on the primary: pctl standby ship --force, then here: pctl standby status"}


# ------------------------------------------------------------------------------------------ standby: warm engines
def heartbeat(incoming: Path = INCOMING) -> dict | None:
    with contextlib.suppress(OSError, ValueError):
        return safefs.load_json(incoming / "heartbeat" / "heartbeat.json")
    return None


def _own_clock() -> tuple[str, float]:
    """(boot id, CLOCK_BOOTTIME) of this server: what the standby counts silence on."""
    import fencing
    return fencing.stamp()


def observe(incoming: Path = INCOMING, now: float | None = None, clock=None) -> dict | None:
    """When THIS server last saw the heartbeat change, by its own clock. The heartbeat's epoch is the primary's
    clock; a primary whose clock runs minutes behind would look silent while it still ships (0.19 audit: promote's
    3-minute rule trusted the other server's clock). Called by the warm timer every minute and by status/plan.

    Counted on CLOCK_BOOTTIME, like the primary's lease (found by tools/model/fencing_model.py): 0.24 kept
    this server's wall clock, so a step forward (NTP after drift, a person) shortened the wait by as much; and it took
    the very first heartbeat at its word (the primary's clock), so a primary whose clock ran behind could be promoted
    over while it had just renewed its lease. A heartbeat seen here for the first time, or for the first time since
    this server started, was seen now."""
    now = time.time() if now is None else now
    boot, bt = (clock or _own_clock)()
    hb = heartbeat(incoming)
    if not hb:
        return None
    f = incoming.parent / "observed.json"
    seen = {}
    with contextlib.suppress(OSError, ValueError):
        seen = safefs.load_json(f)
    if not isinstance(seen, dict) or seen.get("epoch") != hb.get("epoch") or not isinstance(seen.get("boottime"), (int, float)):
        # a heartbeat that changed since the last look arrived no earlier than that look: it is taken as seen now,
        # whatever its own clock says, and so is one never seen before (nothing says when it landed)
        seen = {"epoch": hb.get("epoch"), "seen": now, "boot": boot, "boottime": bt}
        with contextlib.suppress(OSError):
            tmp = f.with_suffix(".tmp")
            tmp.write_text(json.dumps(seen))
            os.replace(tmp, f)
    return seen


def heartbeat_age(incoming: Path = INCOMING, now: float | None = None, clock=None) -> float | None:
    """The shorter of the two ages: by the primary's clock, and by this server's CLOCK_BOOTTIME since it saw the
    heartbeat change. When this server started since then, only the time since it started is known: the silence is at
    least that long, so that is what counts (promote waits longer, never less)."""
    now = time.time() if now is None else now
    hb = heartbeat(incoming)
    if not hb:
        return None
    boot, bt = (clock or _own_clock)()
    ages = [now - float(hb.get("epoch") or 0)]
    seen = observe(incoming, now, clock=lambda: (boot, bt))
    if seen and seen.get("boot") == boot and isinstance(seen.get("boottime"), (int, float)):
        ages.append(bt - float(seen["boottime"]))
    else:
        ages.append(bt)
    return max(min(ages), 0.0)


def outside(hosts: list[dict], probe=None, reach=None) -> dict:
    """What the internet says of the primary. An answer that carries X-Paas-Release comes from this platform's edge, and this
    standby serves nothing yet, so it is the primary (or another copy of it). That nobody answers says that the primary is down
    only where this server reaches the internet: otherwise it is this server that is cut off, and the silence is its own."""
    probe, serving, asked, answered = probe or _probe, [], 0, 0
    for h in hosts[:6]:
        host, path = str(h.get("host") or ""), str(h.get("path") or "/")
        if not HOST_RE.match(host) or not path.startswith("/"):
            continue
        rel = probe(host, path)
        asked, answered = asked + 1, answered + (rel is not None)
        if rel:
            serving.append(f"{host} answers from release {rel[:12]}")
    cut_off = not answered and not (reach or _reaches)()
    names = f"{asked} public name{'s' if asked != 1 else ''} of the primary asked: "
    said = ("nothing outside answers this server: it may be the one that is cut off" if cut_off else
            "the primary sent no public name to ask: only its silence says that it is down" if not asked else
            names + (f"{answered} answered" + ("" if serving else ", none of them from this platform") if answered else
                     "none answered, and this server reaches the internet"))
    return {"asked": asked, "answered": answered, "serving": serving, "cut_off": cut_off, "words": said}


def _probe(host: str, path: str, timeout: float = 5) -> str | None:
    """The release that answers there, "" when something else answers, None when nothing does."""
    import http.client
    import ssl
    with contextlib.suppress(Exception):
        c = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ssl.create_default_context())
        c.request("GET", path, headers={"User-Agent": "paas-standby-witness", "Cache-Control": "no-cache"})
        r = c.getresponse()
        rel = r.getheader("X-Paas-Release")
        c.close()
        return rel or ""
    return None


def _reaches() -> bool:
    """This server reaches something outside, over either family; asked twice: one lost packet is no outage."""
    import netintel
    return any(netintel._https(fam)["ok"] for _ in range(2) for fam in netintel.FAMILIES)


def shipped_services(incoming: Path = INCOMING) -> list[dict]:
    out = []
    base = incoming / "state" / "services"
    with contextlib.suppress(FileNotFoundError):
        for d in sorted(base.iterdir()):
            f = d / "service.json"
            if d.is_dir() and not d.name.startswith(".") and f.is_file() and not f.is_symlink():
                with contextlib.suppress(ValueError, OSError):
                    out.append(safefs.load_json(f))
    return out


def warm_name(svc: str) -> str:
    return f"paas-standby-{svc}"


PG_UID = 70                         # postgres in the image; on the host ctx.host_uid(PG_UID) under userns-remap


def _give(src: Path, dst: str, uid: int) -> None:
    """A copy for the engine's user. Made by root under its umask, it would be root's alone. The engine writes its archive
    volume's directory too: no link of its making is followed."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(dst)
    with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f, \
            os.fdopen(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as g:
        shutil.copyfileobj(f, g, 1 << 20)
        os.fchown(g.fileno(), uid, uid)


def _sync_archive(src: Path, dst: str, uid: int = PG_UID) -> int:
    """New WAL files from the incoming folder into the warm engine's archive volume (complete files only, atomically),
    owned by the engine's user as the host sees it (`uid`: Docker's remapped uid of postgres)."""
    import pitr
    n = 0
    os.makedirs(dst, exist_ok=True)
    have, gone = set(os.listdir(dst)), pruned_before(dst)
    with contextlib.suppress(FileNotFoundError):
        for e in os.scandir(src):
            if e.name in have or not e.is_file(follow_symlinks=False) or e.name.startswith(".") or pitr.cleanup_names([e.name], gone):
                continue
            tmp = os.path.join(dst, f".{e.name}.tmp")
            _give(Path(e.path), tmp, uid)
            os.replace(tmp, os.path.join(dst, e.name))
            n += 1
    return n


PRUNED = ".pruned-before"            # in the warm engine's archive: the oldest segment it can still ask for
KEEP_BEHIND = 16                     # segments kept behind it all the same (256 MiB of WAL)


def pruned_before(archive: str) -> str:
    try:
        return safefs.read_text(Path(archive) / PRUNED).strip()
    except (OSError, ValueError):
        return ""


def _needs_from(archive: str, segment: str, uid: int) -> None:
    """The mark that pruned_before reads. The engine writes this directory too: no link of its making is followed."""
    tmp = os.path.join(archive, PRUNED + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as f:
        f.write(segment + "\n")
        os.fchown(f.fileno(), uid, uid)
    os.replace(tmp, os.path.join(archive, PRUNED))


def prune_archive(svcmod, p, name: str, archive: str, uid: int = PG_UID) -> int:
    """Segments the warm engine has replayed and flushed go: up to 0.25 its archive kept every one for ever, and a full
    disk ends the shipments, the heartbeat and with them the standby. A recovering engine that is started again
    reads from the redo point of its last restartpoint; everything from there on stays, and KEEP_BEHIND before it."""
    import pitr
    eng = {"container": warm_name(name), "kind": "postgres"}
    try:
        redo = svcmod._exec(p, eng, "SELECT redo_wal_file FROM pg_control_checkpoint();", timeout=20).strip()
    except Exception:  # noqa: BLE001 - an engine that does not answer: nothing is removed now
        return 0
    if not pitr.WAL_RE.match(redo):
        return 0
    n = max(0, pitr.seg_number(redo) - KEEP_BEHIND)
    cut = f"{redo[:8]}{n // 256:08X}{n % 256:08X}"
    if pitr.WAL_RE.match(pruned_before(archive)) and pitr.seg_number(pruned_before(archive)) >= n:
        return 0
    _needs_from(archive, cut, uid)                  # before the first removal: _sync_archive must not bring one back
    old = pitr.cleanup_names(os.listdir(archive), cut)
    for x in old:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(archive, x))
    return len(old)


def warm(svcmod, p, ctx, incoming: Path = INCOMING, rebuild: str | None = None) -> dict:
    """Keep one recovering engine per shipped PostgreSQL service, replaying the WAL that keeps arriving. `rebuild`: throw
    that one's copy away first and build it from the newest base backup."""
    j = promotion(incoming)
    if j is not None and not begun(j):              # cut off while it asked the provider: nothing was moved, so this goes on
        nothing_moved(p, ctx, incoming, j, "it was cut off before anything was moved")
        j = None
    if j is not None:                               # a promoted engine must never be opened a second time
        return {"_promotion": {"state": "refused", "why": f"a promotion is {j['status']} here: nothing is kept warm "
                               "any more (the data volumes belong to the services now)"}}
    observe(incoming)                               # this server's own clock on the heartbeat (heartbeat_age)
    recs = [r for r in shipped_services(incoming) if r.get("kind") == "postgres" and (r.get("pitr") or {}).get("on")]
    if rebuild and rebuild not in {r["name"] for r in recs}:
        raise StandbyError(f"no database {rebuild!r} is kept warm here ({', '.join(r['name'] for r in recs) or 'none is'})")
    book, out = standbycare.Engines(p, incoming.parent, _own_clock()), {}
    for rec in recs:
        try:
            out[rec["name"]] = keep_warm(svcmod, p, ctx, incoming, rec, book, rec["name"] == rebuild)
        except (StandbyError, p.PctlError, OSError, subprocess.SubprocessError) as e:     # the others are kept warm all the same
            out[rec["name"]] = {"state": "failed", "why": str(e)[:400]}
        book.said(rec["name"], out[rec["name"]])
    for name in no_longer_shipped(p, incoming, set(out)):
        discard(p, name)
        out[name] = {"state": "removed", "why": "the primary has no such database with point-in-time recovery any more"}
    book.save(out)
    standbycare.watch_primary(p, ctx, incoming, heartbeat_age(incoming))
    return out


def keep_warm(svcmod, p, ctx, incoming: Path, rec: dict, book, rebuild: bool = False) -> dict:
    import pitr
    name, wal_in = rec["name"], incoming / "wal" / rec["name"]
    bases = pitr.bases(str(wal_in))
    if not bases:
        return {"state": "waiting", "why": "no base backup received yet"}
    data, arch, cname = f"paas-svc-{name}-data", f"paas-standby-{name}-archive", warm_name(name)
    # the engine runs as postgres (70) inside Docker's remapped user namespace, which the installer
    # configures: on the host that is ctx.host_uid(70). 0.23 gave host uid 70, which the engine cannot write
    pg = ctx.host_uid(PG_UID)
    amp = _own_archive(p, name, arch, pg)
    have = copy_state(p, data, amp)
    if have == "other":
        raise StandbyError(f"the volume {data} holds a database that is not a copy of the primary's (it was this server's own, or its "
                           "engine was promoted by hand): nothing is replayed into it. Once nobody needs it: docker volume rm " + data)
    if have == "warm" and not book.of(name).get("timeline"):
        book.seen(name, replay(svcmod, p, name))    # built before 0.27, or it had not answered yet: which database it is a copy of
    why = "asked for" if rebuild else standbycare.outdated(book.of(name), book.stands(name), bases[-1], standbycare.strays(book.of(name), wal_in))
    anew = bool(why) or have != "warm"
    if anew:                                        # from the newest base, and with an empty archive: another database's segments have the same names
        p.run(["docker", "rm", "-f", cname], check=False)
        for v in ([] if have == "none" else [data]) + [arch]:             # the data first: cut off here, the next run begins again
            p.run(["docker", "volume", "rm", v])
        amp = _own_archive(p, name, arch, pg)
        build_copy(p, rec, wal_in / pitr.BASE_DIR / bases[-1]["id"], data, amp, pg)
        if pitr.WAL_RE.match(str(bases[-1].get("start_wal"))):
            _needs_from(amp, bases[-1]["start_wal"], pg)
        book.built(name, bases[-1]["id"])
    copied = _sync_archive(wal_in / pitr.ARCHIVE_DIR, amp, pg)
    running = p.run(["docker", "inspect", "--type", "container", "-f", "{{.State.Running}}", cname], check=False).stdout.strip()
    if running != "true":
        start_recovering_engine(svcmod, p, rec)
        book.started(name)
    r = replay(svcmod, p, name)
    book.seen(name, r)
    state = {True: "replaying", None: "starting", False: "not in recovery"}[r["in_recovery"]]
    return {"state": state, "created": anew, "new_segments": copied, **r, **({"rebuilt": why} if why else {}),
            "pruned": prune_archive(svcmod, p, name, amp, pg)}


def _own_archive(p, name: str, volume: str, uid: int) -> str:
    if p.run(["docker", "volume", "inspect", volume], check=False).returncode != 0:
        p.run(["docker", "volume", "create", *_labels(name), volume])
    mp = _mountpoint(p, volume)
    os.chown(mp, uid, uid)
    return mp


def _labels(name: str) -> list[str]:
    return ["--label", "paas.platform=true", "--label", f"paas.service-name={name}", "--label", "paas.standby=true"]


def _mountpoint(p, volume: str) -> str:
    return json.loads(p.run(["docker", "volume", "inspect", volume]).stdout)[0]["Mountpoint"]


UNPACKING = ".unpacking"             # in the warm engine's archive while a base is unpacked into its data volume
SIGNAL = "standby.signal"            # in a data volume: a copy that replays. Written last, gone when the engine leaves recovery


def copy_state(p, data: str, archive: str) -> str:
    """What the data volume of a warm engine is: "none", "half" (a base was being unpacked into it, or never was: up to
    0.26 a first try that failed left the empty volume, and every later one took it for a warm engine's), "warm", or
    "other": a database that is nobody's copy."""
    if p.run(["docker", "volume", "inspect", data], check=False).returncode != 0:
        return "none"
    if os.path.lexists(os.path.join(archive, UNPACKING)):
        return "half"
    names = os.listdir(_mountpoint(p, data))
    return "half" if not names else "warm" if SIGNAL in names else "other"


def _piped(argv: list[str], src: Path, timeout: int) -> tuple[int, str]:
    unittime.allow(timeout)
    with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        r = subprocess.run(argv, stdin=f, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=timeout)
    return r.returncode, r.stderr.decode(errors="replace")


def build_copy(p, rec: dict, base: Path, data: str, archive: str, pg: int) -> None:
    """The data volume, from a shipped base backup. The archives are read here and handed to the container on its standard
    input: a copy made for it was root's alone under root's umask, so no standby on an installed server ever became
    warm; and a copy of a large database needs its room twice."""
    marker = os.path.join(archive, UNPACKING)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(marker)
    os.close(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))     # before the volume: cut off, it is known
    p.run(["docker", "volume", "create", "--label", "paas.platform=true", "--label", "paas.stateful=postgres",
           "--label", f"paas.service-name={rec['name']}", data])
    mp = _mountpoint(p, data)
    os.chown(mp, pg, pg)
    os.chmod(mp, 0o700)
    to = "/var/lib/postgresql/data"
    run = ["docker", "run", "--rm", "--label", "paas.step=true", "-i", "--network", "none", "--user", "70:70", "--cap-drop", "ALL", "-v", f"{data}:{to}"]
    # a base made with "-X stream" keeps the WAL written during it in pg_wal.tar.gz, beside the base
    walk = base / "pg_wal.tar.gz"
    for src, into in [(base / "base.tar.gz", to), *([(walk, f"{to}/pg_wal")] if walk.is_file() and not walk.is_symlink() else [])]:
        rc, err = _piped([*run, "--entrypoint", "tar", rec["image"], "-xzf", "-", "-C", into], src, 6 * 3600)
        if rc != 0:
            raise StandbyError(f"{src.name} of the base backup {base.name} could not be unpacked: {tail_text(err, 300)}")
    p.run([*run, "--entrypoint", "sh", rec["image"], "-c", f"rm -f {to}/postmaster.pid && touch {to}/{SIGNAL} && sync"], timeout=600)
    os.unlink(marker)


def no_longer_shipped(p, incoming: Path, kept: set[str]) -> list[str]:
    """Warm copies of databases the primary has no longer, or no longer with point-in-time recovery: at a takeover the
    service would start on this old copy. Only what the shipped state says for certain."""
    names = p.run(["docker", "ps", "-a", "--filter", "label=paas.standby=true", "--format", "{{.Names}}"], check=False).stdout.split()
    base, out = incoming / "state" / "services", []
    known = {r["name"]: r for r in shipped_services(incoming)}
    for name in sorted(n.removeprefix(warm_name("")) for n in names if n.startswith(warm_name(""))):
        if name not in kept and base.is_dir() and (name in known or not (base / name).exists()):
            out.append(name)
    return out


def discard(p, name: str) -> None:
    data, arch = f"paas-svc-{name}-data", f"paas-standby-{name}-archive"
    p.run(["docker", "rm", "-f", warm_name(name)], check=False)
    if p.run(["docker", "volume", "inspect", arch], check=False).returncode == 0 and copy_state(p, data, _mountpoint(p, arch)) in ("warm", "half"):
        p.run(["docker", "volume", "rm", data], check=False)
    p.run(["docker", "volume", "rm", arch], check=False)


def exclusive(p, volume: str, allow: str) -> None:
    """No container but `allow` (running or stopped: a stopped one can be started again, by a person or by dockerd's
    restart policy) may mount a PostgreSQL data volume: two postmasters on one data directory both accept writes
    (measured on PostgreSQL 17). Checked before any engine is started on a standby."""
    r = p.run(["docker", "ps", "-a", "--filter", f"volume={volume}", "--format", "{{.Names}}"], check=False)
    others = sorted(n for n in (getattr(r, "stdout", "") or "").split() if n != allow)
    if others:
        raise StandbyError(f"{volume} is mounted by {', '.join(others[:3])}: no second engine is started on it")


def start_recovering_engine(svcmod, p, rec: dict) -> str:
    """The one recovering engine of a shipped PostgreSQL service (warm keeps it; promote starts it again when it is
    gone before its promotion was confirmed). No network, read-only root, its data volume and the shipped archive."""
    import making
    import pitr
    name = rec["name"]
    data, arch, cname = f"paas-svc-{name}-data", f"paas-standby-{name}-archive", warm_name(name)
    exclusive(p, data, cname)
    p.run(["docker", "rm", "-f", cname], check=False)
    # connections: never fewer than the primary has or had. An engine with fewer ends its recovery at the first record that says so
    settings = {**svcmod.pg_settings(svcmod.mb(p, rec["memory"]), rec.get("planner")), "archive_mode": "off", "max_connections": "100",
                "listen_addresses": "", "hot_standby": "on", "restore_command": pitr.restore_command("/archive")}
    mem = str(p.parse_size(rec["memory"]))
    making.named(p, ["docker", "run", "-d", "--name", cname, "--network", "none", "--user", "70:70", "--read-only",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", mem, "--memory-swap", mem,
                    "--pids-limit", "256", "--restart", "unless-stopped", *_labels(name),
                    "--tmpfs", "/var/run/postgresql:uid=70,gid=70,mode=0700", "--tmpfs", "/tmp", "--shm-size", "64m",
                    "-v", f"{data}:/var/lib/postgresql/data", "-v", f"{arch}:/archive:ro", rec["image"], "postgres",
                    *[x for k, v in settings.items() for x in ("-c", f"{k}={v}")]])
    return cname


def catch_up(p, ctx, name: str, incoming: Path = INCOMING) -> int:
    """Every WAL file that has reached this server, into the recovering engine's archive, before it leaves recovery.

    The engine restores only what its archive volume holds, and warm copies there once a minute. A promotion soon
    after a shipment (with --force, or a fence command, well inside the 3 minutes promote otherwise waits) ended
    recovery without the WAL that had arrived since warm's last run: up to a minute of the primary's committed
    writes, received here and then thrown away (measured with tests/realistic/standby_e2e.py). PostgreSQL
    restores every segment its archive holds before a promotion takes effect, so copying them first is enough."""
    import pitr
    r = p.run(["docker", "volume", "inspect", f"paas-standby-{name}-archive"], check=False)
    if r.returncode != 0:
        return 0                                    # no engine was ever built here: promote's own checks name it
    return _sync_archive(incoming / "wal" / name / pitr.ARCHIVE_DIR, json.loads(r.stdout)[0]["Mountpoint"], ctx.host_uid(PG_UID))


def replay(svcmod, p, name: str) -> dict:
    """Whether the engine is in recovery (None: it does not answer), how far it is, and why it does not answer."""
    eng = {"container": warm_name(name), "kind": "postgres"}
    with contextlib.suppress(Exception):
        row = svcmod._exec(p, eng, "SELECT pg_is_in_recovery(), coalesce(to_char(pg_last_xact_replay_timestamp() AT TIME ZONE "
                                   "'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), ''), coalesce(pg_last_wal_replay_lsn()::text, ''), "
                                   "(SELECT system_identifier FROM pg_control_system()), (SELECT timeline_id FROM pg_control_checkpoint())",
                          timeout=20).strip("\n").split("\t")
        lsn, system, line = [x or None for x in (*row[2:], "", "", "")[:3]]
        return {"in_recovery": row[0] == "t", "replayed_until": row[1] or None, "lsn": lsn, "system": system, "timeline": int(line) if line else None}
    return {"in_recovery": None, "replayed_until": None, "lsn": None, "why": trouble(p, name)}


def trouble(p, name: str) -> str:
    import services
    if p.run(["docker", "inspect", "--type", "container", "-f", "{{.State.Running}}", warm_name(name)], check=False).returncode != 0:
        return "there is no recovering engine"
    said = services.engine_says(p, warm_name(name))
    return f"the engine does not answer; it says: {said}" if said else "the engine does not answer yet"


def _waiting(p, name: str, lsn: str | None) -> int:
    r = p.run(["docker", "volume", "inspect", f"paas-standby-{name}-archive"], check=False)
    with contextlib.suppress(OSError, ValueError, LookupError, TypeError):
        return standbycare.waiting(os.listdir(json.loads(r.stdout)[0]["Mountpoint"]), lsn)
    return 0


def from_backup(incoming: Path) -> list[str]:
    """The databases no engine here follows: only the primary's nightly backup has them."""
    moved = handnote.owners(handnote.given(heartbeat(incoming)))
    return [r["name"] for r in shipped_services(incoming) if r["name"] not in moved and (r.get("kind") in ("supabase", "mariadb") or
            r.get("kind") == "postgres" and not (r.get("pitr") or {}).get("on"))]


def standby_status(svcmod, p, ctx, incoming: Path = INCOMING, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    hb = heartbeat(incoming)
    out = {"incoming": str(incoming), "heartbeat": hb and {"primary_time": hb.get("primary_time"),
                                                          "age": round(heartbeat_age(incoming, now)),
                                                          "by_primary_clock": round(now - float(hb.get("epoch") or 0)),
                                                          "version": hb.get("version"), "ended": bool(hb.get("ended"))},
           "services": {}, "not_covered": [], "volumes": [], "promotion": promotion(incoming), "handed_over": (word := handnote.given(hb))}
    moved = handnote.owners(word)                       # what a hand-over brought whole: no backup is needed for it
    book = standbycare.Engines(p, incoming.parent, _own_clock())
    for rec in shipped_services(incoming):
        if rec.get("kind") == "postgres" and (rec.get("pitr") or {}).get("on"):
            r = replay(svcmod, p, rec["name"])
            book.seen(rec["name"], r)
            if r["in_recovery"] is None and (said := book.of(rec["name"]).get("said")):
                r["why"] = said                         # why there is no engine yet, or no engine any more
            strays = standbycare.strays(r, incoming / "wal" / rec["name"])
            out["services"][rec["name"]] = {**r, "waiting": _waiting(p, rec["name"], r.get("lsn")), "stands": book.stands(rec["name"]),
                                            **({"strays": strays, "why": strays} if strays else {})}
        elif rec["name"] in moved:
            continue
        elif rec.get("kind") == "postgres":
            out["not_covered"].append(f"{rec['name']}: point-in-time recovery is off on the primary, so only its nightly "
                                      f"backup can bring it here (pctl service pitr {rec['name']} on, there)")
        elif rec.get("kind") == "supabase":
            out["not_covered"].append(f"{rec['name']}: a Supabase plane is restored from its nightly backup")
        elif rec.get("kind") == "mariadb":
            out["not_covered"].append(f"{rec['name']}: a MariaDB service is restored from its nightly backup")
    with contextlib.suppress(FileNotFoundError):
        out["volumes"] = sorted(d.name for d in (incoming / "volumes").iterdir() if d.is_dir())
    with contextlib.suppress(FileNotFoundError):
        out["volumes"] += sorted(standbycare.dir_of(d.name) for d in (incoming / "hostdirs").iterdir() if d.is_dir())
    left = [str(x) for x in standbycare.shipped_facts(incoming).get("not_copied") or []]
    if word:
        left = [x for x in left if not (m := standbystores.LEFT.match(x)) or p.vol_name(*m[1].split("/", 1), m[2]) not in word["volumes"]]
    out["not_covered"] += left
    out["stores"] = standbystores.rows(out["services"], out["volumes"], hb, {r["name"]: (r.get("last_backup") or {}).get("ts")
                                       for r in shipped_services(incoming) if r["name"] in from_backup(incoming)}, left,
                                       lambda v: standbycare.dir_stream(v) if v.startswith("/") else f"volumes/{v}", now, word)
    out["images_missing"] = standbycare.images_missing(p, incoming.parent)
    out["timer"] = standbycare.timer_on(p) if out["promotion"] is None else None
    here, there = getattr(p, "VERSION", None), (hb or {}).get("version")
    out["older"] = f"{here} runs here, {there} on the primary" if newrelease.older(here, there) else None
    arch = (hb or {}).get("arch") or machine.ARCH            # up to 0.27 a primary does not say it
    out["other_processor"] = f"this server is {machine.ARCH}, its primary {arch}" if arch != machine.ARCH else None
    import fencing
    out["fence_proves_nothing"] = fencing.proves_nothing(ctx)
    out["stopped"] = standbycare.stopped(p, incoming, hb and now - out["heartbeat"]["age"]) if out["promotion"] is None else None
    out["findings"] = standbycare.findings(out)
    return out


# ------------------------------------------------------------------------------------------ standby: promote
def nothing_moved(p, ctx, incoming: Path, j: dict, why: str) -> None:
    """A takeover that stopped at its first step: no promotion stands here, this server goes on following the primary, and what was
    asked for stays readable. Up to 0.27 its journal stayed, so nothing was kept warm any more although nothing had moved, and
    the next try went on without asking again whether the primary is up."""
    said = {"at": p.iso(), "epoch": time.time(), "by": j.get("by"), "why": why[:400], "fence": j.get("fence"), "forced": bool(j.get("forced"))}
    p.write_atomic(standbyrole.stopped_path(incoming), json.dumps(said, indent=1), mode=0o600)
    journal_path(incoming).unlink(missing_ok=True)
    ctx.event("standby.promotion_stopped", by=said["by"], why=said["why"], fence=(said["fence"] or {}).get("outcome"))


def plan_promote(svcmod, p, ctx, incoming: Path = INCOMING, force: bool = False, now: float | None = None,
                 probe=None, etc: Path | None = None) -> dict:
    now = time.time() if now is None else now
    hb = heartbeat(incoming)
    if not hb:
        raise StandbyError("nothing has been received from a primary here")
    age = heartbeat_age(incoming, now)
    steps, blockers = [], []
    import fencing
    word = handnote.given(hb)            # the old server says itself that it stopped: no silence has to prove it
    need = 0 if word else fencing.required_silence(hb, STALE_HEARTBEAT)
    overridden = []                     # what --force goes past: recorded in the journal and the event, never silent
    if age < need and force:
        overridden.append(f"promoted {round(age)} s after the primary was last heard, before the {need} s "
                          + ("its lease and margin need (the lease no longer proves it stopped writing)"
                             if need > STALE_HEARTBEAT else "the witness rule needs"))
    if age < need and not force:
        blockers.append(f"the primary was heard from {round(age)} s ago (promote waits {need} s"
                        + (f": its lease is {hb.get('lease_seconds')} s" if need > STALE_HEARTBEAT else "") +
                        "): it is probably still serving. Two servers serving "
                        "the same names split the data. Stop it first, or --force when you know it is down for good")
    lvl = "handed-over" if word else fencing.level(ctx, hb, etc)
    if (no := fencing.proves_nothing(ctx, etc)) and not force and not word:
        blockers.append(f"{no}, and two servers that write split the data. Give it one that reads whether the old primary is off (pctl standby "
                        "fence-command --run … --check …), or see for yourself that it is off and say so: --force --reason \"how you know\"")
    # a probe that is handed in stands for the internet; False: this is no fresh decision (a promotion goes on)
    seen = outside(hb.get("hosts") or [], probe, probe and (lambda: True)) if probe is not False else {}
    alive = seen.get("serving") or []
    if alive and force:
        overridden.append("the primary's names were still answered by this platform's edge: " + "; ".join(alive[:3]))
    if alive and not force:  # a silent heartbeat proves only that shipping stopped, not that the primary did
        blockers.append("the primary's names are still served by this platform's edge (" + "; ".join(alive[:3]) + "): the "
                        "primary, or something in front of it, is up. Fence it first (stop its apps and edge, or its "
                        "tunnel), or --force when you know these answers come from elsewhere")
    if seen.get("cut_off") and lvl == "none":        # with a lease the primary has stopped by now; a fence command stops it first
        (overridden if force else blockers).append(seen["words"] + (
            ", and the primary was taken for down on its silence alone" if force else
            ", and the primary may be serving. Look at the primary from another network; --force when you know it is down"))
    st = standby_status(svcmod, p, ctx, incoming, now)
    if word:
        blockers += [f"{n}: the old server handed it over, and nothing of it is here" for n in sorted(set(word["databases"]) - set(st["services"])) + handnote.missing(word, incoming)]
    for name, r in st["services"].items():
        if r.get("in_recovery") is not True:
            blockers.append(f"{name}: no recovering engine (pctl standby warm)")
        elif r.get("strays"):
            (overridden if force else blockers).append(f"{name}: {r['strays']}. The copy here is of the one before" + (
                "" if force else " (pctl standby warm copies the new one, once its base backup is here)"))
        steps.append(f"promote {name} (" + (f"replayed until {r['replayed_until']}" if r.get("replayed_until") else "no write since its base backup")
                     + (f"; {r['waiting']} segments are here that it has not replayed" if r.get("waiting", 0) > 1 else "") + ")")
    if st["older"]:
        steps.insert(0, f"read with the older release what the newer one wrote ({st['older']}): upgrade this server first, if there is time")
    if st["other_processor"]:
        (overridden if force else blockers).append(f"{st['other_processor']}: the primary's images do not start here, and PostgreSQL's files are not made "
                                                   "to move to another processor" + ("" if force else ". Take a server like the primary as its standby"))
    if not st["services"] and not st["volumes"] and not (incoming / "state").is_dir():
        blockers.append("no state, volume or database has been received yet")
    remap = succession.owner_shift(hb, ctx)
    owners = []
    if st["volumes"] and remap["move"]:
        owners = [f"give the volumes' files this server's remapped ids: Docker's range starts at {remap['move'][1]} "
                  f"here, at {remap['move'][0]} on the primary"]
    elif st["volumes"] and not remap["known"]:
        owners = [f"the volumes keep the primary's numeric owners: it did not say where Docker's remapped ids start "
                  f"there ({remap['primary'] or 'before 0.24'}); check that /etc/subuid gives Docker the same range on "
                  f"both servers (here: {remap['here']})"]
    steps += [f"put {incoming}/etc in place of /etc/paas (this server's own copy kept)",
              f"put {incoming}/state in place of the platform state",
              *[f"restore the directory {v}" if v.startswith("/") else f"restore volume {v}" for v in [*st["volumes"], *(word or {}).get("volumes", {})]], *owners,
              "start the services and the apps (boot), then reconcile",
              "open the tunnel here, which the old server has closed" if word and word.get("tunnel") else
              "point DNS or the tunnel here; keep the old primary off for good (it would serve old data)"]
    steps.append("revoke the primary's shipping key here: a primary that comes back cannot write into this server, and is "
                 "told that it was replaced, on which it stops its apps and databases by itself")
    if lvl == "stonith":
        steps.insert(0, "fence the old primary with the stored fence command (and its check), before anything moves")
    return {"heartbeat_age": round(age), "steps": steps, "blockers": blockers, "not_covered": st["not_covered"],
            "served_elsewhere": alive, "outside": seen.get("words"), "fencing": lvl, "required_silence": need,
            "overridden": overridden, "stores": st["stores"],
            "handed_over": word and {k: word[k] for k in ("id", "at", "tunnel") if k in word},
            "fencing_means": {"handed-over": "the old server stopped its apps and databases, saw that nothing runs there any more, sent the last of "
                                             "its data and said so; it starts nothing by itself",
                              "stonith": "the old primary is stopped by the stored provider command before anything moves",
                              "lease": f"the old primary stopped its own writes within about {fencing.LEASE_MARGIN} s "
                                       "past its lease, if its timers ran (not a proof of exclusive writes)",
                              "none": "witness only: the old primary stops by itself only once it reaches this server "
                                      "and hears that it was replaced; keep it off yourself"}[lvl]}


def unmunge_links(root: str) -> int:
    """rrsync stores symlinks with /rsyncd-munged/ in front of their target, so they cannot point anywhere while they
    sit in the incoming folder; put the targets back as the primary had them."""
    n = 0
    for base, dirs, files in os.walk(root):
        for x in dirs + files:
            f = os.path.join(base, x)
            if os.path.islink(f):
                t = os.readlink(f)
                if t.startswith(MUNGED):
                    os.unlink(f)
                    os.symlink(t[len(MUNGED):], f)
                    n += 1
    return n


def _copy_tree(p, src: str, dst: str) -> None:
    # --ignore-times: rsync leaves a file alone that has the same size and the same second. Two servers installed together have
    # such keys: the promoted one kept its own, and could open none of the primary's secrets
    p.run(["rsync", "-aAX", "--numeric-ids", "--ignore-times", "--delete", src.rstrip("/") + "/", dst.rstrip("/") + "/"], timeout=6 * 3600)
    unmunge_links(dst)


def revoke_primary(p, authorized: Path) -> bool:
    """The primary's key (the paas-standby line accept() wrote) writes here no longer; all it still gets is one answer,
    that this server took over, on which the old primary stops by itself (fencing.py)."""
    if not authorized.exists():
        return False
    import fencing
    old = safefs.read_text(authorized).splitlines()
    new = []
    for ln in old:
        if ln.rstrip().endswith(" paas-standby"):
            m = re.fullmatch(r'(restrict,from="[^"\s]+"),command="[^"]+" (ssh-ed25519 [A-Za-z0-9+/=]+) paas-standby\s*', ln)
            if m:                                          # a line that is not accept()'s own only goes away
                new.append(f'{m[1]},command="echo {fencing.TOOK_OVER} >&2; exit 97" {m[2]} paas-standby-told')
        else:
            new.append(ln)
    if new == old:
        return False
    p.write_atomic(authorized, "\n".join(new) + ("\n" if new else ""), mode=0o600)
    return True


def wait_for_word(svcmod, p, ctx, confirm: str, incoming: Path = INCOMING, limit: float = 7200, wait=handnote.wait) -> dict:
    """Until the old server says that it handed over, so that nobody is unserved while a person changes from one terminal to the other.
    What a takeover would stop at is said before the wait: the old server stops for this one."""
    if confirm != CONFIRM:
        raise StandbyError(f"type {CONFIRM} to confirm (--confirm {CONFIRM})")
    st = standby_status(svcmod, p, ctx, incoming)
    if not st["heartbeat"]:
        raise StandbyError("nothing has been received from a primary here")
    if lag := sorted(n for n, r in st["services"].items() if r.get("in_recovery") is not True or r.get("strays")):
        raise StandbyError(f"{', '.join(lag)}: no recovering engine that follows (pctl standby warm). First that, then the move")
    if st["other_processor"]:
        raise StandbyError(f"{st['other_processor']}: neither the images nor the database files of the other one run here")
    if not (word := wait(lambda: heartbeat(incoming), limit)):
        raise StandbyError(f"the other server did not hand over within {round(limit / 60)} minutes: nothing was changed here")
    return word


def promote(svcmod, p, ctx, confirm: str, force: bool = False, incoming: Path = INCOMING, etc: Path | None = None,
            who: str = "cli", start: bool = True, probe=None,
            authorized: Path = Path("/root/.ssh/authorized_keys"), reason: str = "") -> dict:
    """Each step is recorded in the promotion journal when it has been done and checked; an interrupted promotion is
    resumed by running promote again (it skips what is done, never bumps the generation twice, never takes the
    shipped configuration for this server's own). A database step counts as done only once the engine answers that
    it has left recovery."""
    if confirm != CONFIRM:
        raise StandbyError(f"type {CONFIRM} to confirm (--confirm {CONFIRM})")
    one = _Promotion(svcmod, p, ctx, force, incoming, etc, who, probe, reason)
    one.begin()
    one.fence()
    one.takeover(authorized)
    one.databases()
    one.files()
    one.platform()
    return one.finish(one.boot() if start else None, start)


class _Promotion:
    """One promotion: its journal, and the steps that are written there one by one (promote)."""

    def __init__(self, svcmod, p, ctx, force: bool, incoming: Path, etc: Path | None, who: str, probe, reason: str = "") -> None:
        self.svcmod, self.p, self.ctx, self.incoming, self.etc, self.who = svcmod, p, ctx, incoming, etc, who
        self.reason = " ".join(reason.split())[:300]
        self.t0 = time.time()
        self.jf = journal_path(incoming)
        self.there = standbycare.shipped_facts(incoming)
        j = promotion(incoming)
        if j and j.get("unreadable"):
            raise StandbyError(f"{self.jf} cannot be read: a promotion was started here and how far it got is unknown. Check the "
                               f"services by hand (pctl service list) before you remove that file")
        if j and j["status"] == "done":
            raise StandbyError(f"this server was promoted at {j.get('finished')} (generation {j.get('generation')}): it is "
                               f"the primary now")
        if not begun(j):
            j = None                                         # cut off before anything moved: all is asked again
        self.resuming = j is not None
        self.services = list(j.get("services") or []) if j else list(standby_status(svcmod, p, ctx, incoming)["services"])
        self.force = force or bool(j and j.get("forced"))
        self.plan = self.planned(probe)
        self.log: list[str] = []
        self.done: list[str] = list(j.get("done") or []) if j else []
        self.doors: list[str] = []
        self.j: dict = j or self.journal()
        self.j["resumed"] = (self.j.get("resumed") or 0) + (1 if self.resuming else 0)
        if self.resuming:
            self.log.append(f"resumed: done before ({', '.join(self.done) or 'nothing'}) is not done again")

    def planned(self, probe) -> dict:
        if self.resuming:
            plan = plan_promote(self.svcmod, self.p, self.ctx, self.incoming, True, probe=False, etc=self.etc)
            # the heartbeat can only age once the key is gone; the engines already promoted have left recovery on purpose
            plan["blockers"] = [b for b in plan["blockers"] if not any(b.startswith(f"{n}: ") for n in self.services)
                                and "heard from" not in b and "still served" not in b]
        else:
            plan = plan_promote(self.svcmod, self.p, self.ctx, self.incoming, self.force, probe=probe, etc=self.etc)
        if plan["blockers"]:
            raise StandbyError("; ".join(plan["blockers"]))
        return plan

    def journal(self) -> dict:
        prev = self.p.read_json(self.incoming.parent / "promoted.json", {}) or {}
        return {"status": "running", "generation": int(prev.get("generation") or 0) + 1, "started": self.p.iso(), "by": self.who,
                "forced": bool(self.force), "heartbeat_age": self.plan["heartbeat_age"], "outside": self.plan["outside"],
                "primary_last_heard": (heartbeat(self.incoming) or {}).get("primary_time"),
                "services": self.services, "done": [], "keep": None, "stores": self.plan["stores"], "handed_over": self.plan["handed_over"],
                "primary": (heartbeat(self.incoming) or {}).get("name")}

    def store(self, name: str, **seen) -> None:
        """What was found when it was put in place, beside what the plan said of it."""
        for r in self.j.get("stores") or []:
            if r["store"] == name:
                r.update(seen)

    def save(self) -> None:
        self.j["done"] = self.done
        self.p.write_atomic(self.jf, json.dumps(self.j, indent=1))

    def step(self, sid: str, fn, say: str | None = None) -> None:
        if sid in self.done:
            return
        try:
            r = fn()
        except Exception as e:
            self.j["failed"] = {"step": sid, "error": str(e)[:300], "at": self.p.iso()}
            self.save()
            raise StandbyError(f"promotion stopped at {sid}: {str(e)[:300]}. What was done is recorded in {self.jf}; run "
                               f"`pctl standby promote --confirm {CONFIRM}` again to resume from this step") from e
        self.done.append(sid)
        self.j.pop("failed", None)
        self.save()
        if say:
            self.log.append(say(r) if callable(say) else say)      # from what the step recorded, never fixed in advance

    def override(self, risks: list[str]) -> None:
        """Who took which risk, when, and why: for the journal, the event and the doctor."""
        self.j.setdefault("override", {"by": self.who, "at": self.p.iso(), "reason": self.reason or None, "risks": []})["risks"] += risks

    # ---- before anything moves

    def begin(self) -> None:
        self.save()                                          # the journal exists before anything moves
        if not self.resuming and self.plan.get("overridden"):
            self.override(self.plan["overridden"])

    def fence(self) -> None:
        """R8-10: the old primary stopped by the provider, before any data moves."""
        import fencing
        j, conf = self.j, fencing.fence_conf(self.ctx, self.etc)

        def fence():
            try:
                r = fencing.fence_other(self.p, self.ctx, conf)
            except fencing.FenceError as e:
                j["fence"] = {"outcome": "failed", "error": str(e)[:200], "at": self.p.iso()}
                if not self.force:
                    raise StandbyError(f"{e}; nothing was moved, and this server goes on following the primary "
                                       "(--force --reason \"how you know\" only when you know the old primary is off)") from e
                j["fence_skipped"] = str(e)[:200]
                self.override([f"the fence command failed and the promotion was forced past it ({str(e)[:120]}): nothing "
                               "stopped the old primary"])
                return
            j["fence"] = {"outcome": r["outcome"], "at": self.p.iso()}
            if r["outcome"] == "confirmed":
                return
            if not self.force:                               # exit 0 is an answer about the request, not about the server
                raise StandbyError(f"{fencing.NO_CHECK}; nothing was moved")
            self.override([f"{fencing.NO_CHECK}: nothing confirmed that the old primary stopped"])

        def said(_r):
            # R11-63 (independent review of 0.24.0): a forced promotion recorded stonith-failed and still said "the old
            # primary was fenced". What the step says comes from the outcome it recorded
            outcome = (j.get("fence") or {}).get("outcome")
            if outcome == "confirmed":
                return "the old primary was fenced by the stored fence command, and its check command confirmed it"
            if outcome == "unconfirmed":
                return ("the stored fence command exited 0, but no check command confirmed that the old primary "
                        "stopped (pctl standby fence-command -- ARGV --check ...): NOT confirmed")
            return ("the stored fence command FAILED and the promotion was forced past it: nothing is known to have "
                    "stopped the old primary")
        if conf and "fence" not in self.done and not j.get("handed_over"):      # it stopped itself, and can still be asked to go on
            try:
                fence()
            except StandbyError as e:
                nothing_moved(self.p, self.ctx, self.incoming, j, str(e))
                raise
            self.step("fence", lambda: None, said)
        j["fencing"] = fencing.outcome_level((j.get("fence") or {}).get("outcome"),
                                             self.plan["fencing"])
        if j.get("override") and not j["override"].get("reported"):
            # a forced promotion says what it went past: once, as its own (critical) event, and in the journal
            self.ctx.event("standby.unsafe_override", by=self.who, reason=j["override"].get("reason") or "none was given",
                           risks=j["override"]["risks"][:5], fencing=j["fencing"])
            j["override"]["reported"] = True
            self.save()

    def takeover(self, authorized: Path) -> None:
        """First, before any data moves: the old primary can no longer write here (its next ship fails and says why)."""
        j = self.j
        # never again a recovering engine here, whatever the timer thinks: it would open the promoted data a second time
        self.p.run(["systemctl", "disable", "--now", standbycare.TIMER], check=False)
        standbyrole.stopped_path(self.incoming).unlink(missing_ok=True)
        if j.get("handed_over") and "revoke" not in self.done:
            j["keys_before"] = safefs.read_text(authorized) if authorized.exists() else None
        self.step("revoke", lambda: revoke_primary(self.p, authorized),
                  "the primary's shipping key is revoked here: all it still gets is the answer that this server took over")
        if j.get("handed_over") and "word" not in self.done:
            self.word_stands(authorized)
        self.step("generation", lambda: self.p.write_atomic(self.incoming.parent / "promoted.json", json.dumps(
            {"generation": j["generation"], "at": j["started"], "by": self.who, "primary_last_heard": j.get("primary_last_heard"),
             "forced": bool(j.get("forced")), "heartbeat_age": j.get("heartbeat_age")})))

    def word_stands(self, authorized: Path) -> None:
        """The old server may have taken its word back while this one looked (`hand-over --undo`): it serves again when two heartbeats
        without the word were taken, one after the other. The door is closed now, so the first of them is here, or it never will be."""
        j = self.j
        if (handnote.given(heartbeat(self.incoming)) or {}).get("id") != j["handed_over"]["id"]:
            if j.get("keys_before") is not None:
                self.p.write_atomic(authorized, j["keys_before"], mode=0o600)
            self.p.run(["systemctl", "enable", "--now", standbycare.TIMER], check=False)
            why = "the old server took its word back a moment ago, and serves again"
            nothing_moved(self.p, self.ctx, self.incoming, j, why)
            raise StandbyError(f"{why}; nothing was moved, and this server goes on following it")
        j.pop("keys_before", None)
        self.step("word", lambda: None)

    # ---- the databases

    def databases(self) -> None:
        for name in self.services:
            self.step(f"db:{name}", lambda name=name: self.end_recovery(name), f"promoted {name}")

    def end_recovery(self, name: str) -> None:
        p = self.p
        if f"db:{name}:left-recovery" not in self.done:
            caught = catch_up(p, self.ctx, name, self.incoming)     # what arrived since warm's last run, replayed too
            r = replay(self.svcmod, p, name)
            if r["in_recovery"] is None:
                r = self.engine_again(name)
            if r["in_recovery"]:
                caught += catch_up(p, self.ctx, name, self.incoming)    # a shipment that finished while the engine came back
                self.all_of_it(name)
                self.svcmod._exec(p, {"container": warm_name(name), "kind": "postgres"},
                                  "SELECT pg_promote(wait => true, wait_seconds => 300);", timeout=330)
                if replay(self.svcmod, p, name)["in_recovery"] is not False:
                    raise StandbyError(f"{name}: pg_promote returned but the engine still says it is in recovery")
            self.j.setdefault("wal_caught_up", {})[name] = caught
            if r.get("replayed_until"):
                self.store(name, last_write=r["replayed_until"])
            self.done.append(f"db:{name}:left-recovery")
            self.save()
        p.run(["docker", "stop", "-t", "120", warm_name(name)], check=False)
        p.run(["docker", "rm", "-f", warm_name(name)], check=False)
        if p.run(["docker", "inspect", "--type", "container", warm_name(name)], check=False).returncode == 0:
            raise StandbyError(f"{name}: {warm_name(name)} could not be removed")

    def all_of_it(self, name: str) -> None:
        """After a hand-over it is known how far the old server wrote, and nothing less is promoted."""
        want = ((handnote.given(heartbeat(self.incoming)) or {}).get("databases") or {}).get(name) if self.j.get("handed_over") else None
        end = time.time() + ENGINE_REPLAYS
        while want and (short := handnote.short_of(want, replay(self.svcmod, self.p, name))):
            if time.time() >= end:
                raise StandbyError(f"{name}: {short}. Nothing of it was promoted")
            time.sleep(0.5)

    def engine_again(self, name: str) -> dict:
        """R8-7: 0.20 said "start it with `pctl standby warm`", which refuses once a promotion exists. Promote
        starts the one engine itself, after checking that nothing else mounts the data volume, and waits for it to
        answer; the database counts only once it says it left recovery."""
        p = self.p
        rec = next((x for x in shipped_services(self.incoming) if x.get("name") == name), None)
        if not rec or p.run(["docker", "inspect", "--type", "container", warm_name(name)], check=False).returncode == 0 and \
                p.run(["docker", "inspect", "--type", "container", "-f", "{{.State.Running}}", warm_name(name)],
                      check=False).stdout.strip() == "true":
            raise StandbyError(f"{name}: the recovering engine {warm_name(name)} does not answer and its "
                               "promotion was never confirmed; it is still running: look at it "
                               f"(docker logs {warm_name(name)}), then run promote again")
        start_recovering_engine(self.svcmod, p, rec)
        deadline = time.time() + ENGINE_WAIT
        while (r := replay(self.svcmod, p, name))["in_recovery"] is None and time.time() < deadline:
            time.sleep(2)
        if r["in_recovery"] is None:
            raise StandbyError(f"{name}: the recovering engine was started again by promote but does not "
                               f"answer after {ENGINE_WAIT} s and its promotion was never confirmed; volume "
                               f"paas-svc-{name}-data is untouched since the last replay: see docker logs "
                               f"{warm_name(name)}, then run promote again (it resumes from this step)")
        return r

    # ---- configuration, state, volumes

    def files(self) -> None:
        import standalone
        p, ctx, incoming, j = self.p, self.ctx, self.incoming, self.j
        etc = self.etc or etc_dir(ctx)

        def keep_own():
            keep = Path(str(ctx.state) + f"-standby-own-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}")
            keep.mkdir(parents=True, exist_ok=True)
            p.run(["rsync", "-a", "--numeric-ids", f"{etc}/", f"{keep}/etc/"])
            if standalone.STATE_REPO.is_dir():              # its own first setup, or more that nobody deployed
                p.run(["rsync", "-a", "--numeric-ids", f"{standalone.STATE_REPO}/", f"{keep}/state.git/"])
            j["keep"] = str(keep)
        self.step("keep", keep_own)
        self.step("etc", lambda: _copy_tree(p, str(incoming / "etc"), str(etc)))
        if etc == etc_dir(ctx):                         # the primary's rules from here on: by this server's own, read when promote
            ctx = self.ctx = p.Ctx(ctx.conf_path)       # began, every app was refused (its domain, its registry are not allowed here)

        def state():
            _copy_tree(p, str(incoming / "state"), str(ctx.state))
            # rsync brought the primary's numbers and no access lists: the platform's users have others here, and Bridge
            # could read none of it
            succession.own_trees(ctx, self.there, [str(etc), str(ctx.state)])
            import jobs
            jobs.from_a_copy(p, ctx)                    # what the primary ran since its last copy is not known here
            last = backupstate.from_a_copy(p, ctx, j.get("primary") or "the server it took over from")
            j["backups"] = {"last_of_the_old_primary": (last or {}).get("ts"), "own": None}
        self.step("state", state, f"configuration and state in place (this server's own configuration kept in {j.get('keep')})")

        def ledger():
            # the primary's record of the releases an older version wrote: without it, root here would refuse those
            # releases (their ids were computed from other fields). Written by the primary's root, never by a broker.
            import jobs
            rec = p.read_json(incoming / "ledger" / LEGACY)
            if isinstance(rec, dict) and isinstance(rec.get("releases"), dict):
                p.write_atomic(jobs.make_ledger(ctx) / LEGACY, json.dumps(rec, indent=1, sort_keys=True), mode=0o600)
            imagetrust.from_a_copy(ctx, incoming / "ledger" / imagetrust.ORIGINS)
        self.step("ledger", ledger)
        remap = succession.owner_shift(heartbeat(incoming), ctx)
        j["remap"] = {k: remap[k] for k in ("primary", "here", "known")}
        with contextlib.suppress(FileNotFoundError):
            for d in sorted((incoming / "volumes").iterdir()):
                if d.is_dir():
                    self.step(f"vol:{d.name}", lambda d=d: self.restore_volume(d, remap["move"]), f"volume {d.name}")
        for name, labels in ((handnote.given(heartbeat(incoming)) or {}).get("volumes") or {}).items() if j.get("handed_over") else ():
            self.step(f"handed:{name}", lambda name=name, labels=labels: self.restore_volume(incoming / handnote.FOLDER / "volumes" / name, remap["move"], labels),
                      f"volume {name}, as it was when the old server had stopped")
        with contextlib.suppress(FileNotFoundError):
            for d in sorted((incoming / "hostdirs").iterdir()):
                path = standbycare.dir_of(d.name)
                if d.is_dir() and path in ((self.there.get("files") or {}).get("host_dirs") or []):
                    self.step(f"dir:{path}", lambda d=d, path=path: self.restore_dir(d, path, remap["move"]), f"directory {path}")

    def restore_dir(self, d: Path, path: str, move) -> None:
        """A granted directory, back at its own place. What this server has there beside it stays: it is not the platform's."""
        os.makedirs(path, exist_ok=True)
        self.p.run(["rsync", "-aAX", "--numeric-ids", "--ignore-times", f"{d}/", f"{path}/"], timeout=6 * 3600)
        unmunge_links(path)
        self.whole(standbycare.dir_stream(path), path)
        self.store(path, files=sum(len(f) for _, _, f in os.walk(str(d))))
        succession.renumber(path, {}, {}, move)

    def whole(self, stream: str, base: str) -> None:
        """The SQLite files that were written while they were copied, from their whole copies. One without is said."""
        got = standbysqlite.into(self.incoming, stream, base)
        if got["taken"] or got["as_read"]:
            self.j.setdefault("sqlite", {})[stream] = got

    def restore_volume(self, d: Path, move, labels: dict | None = None) -> None:
        p = self.p
        if p.run(["docker", "volume", "inspect", d.name], check=False).returncode != 0:
            p.run(["docker", "volume", "create", *[x for k, v in sorted((labels or succession.labels_of(d.name, self.there)).items())
                                                   for x in ("--label", f"{k}={v}")], d.name])
        mp = json.loads(p.run(["docker", "volume", "inspect", d.name]).stdout)[0]["Mountpoint"]
        _copy_tree(p, str(d), mp)
        self.whole(f"volumes/{d.name}", mp)
        self.store(d.name, files=sum(len(f) for _, _, f in os.walk(mp)))
        if move:                   # rsync put the primary's numbers back: move them every time
            self.j.setdefault("owners_moved", {})[d.name] = succession.renumber(mp, {}, {}, move)

    # ---- what the apps need before they start

    def platform(self) -> None:
        import pitr
        import standalone
        svcmod, p, ctx, incoming = self.svcmod, self.p, self.ctx, self.incoming
        if (incoming / "git").is_dir():
            def git():
                standalone.STATE_REPO.parent.mkdir(parents=True, exist_ok=True)
                _copy_tree(p, str(incoming / "git"), str(standalone.STATE_REPO))
                succession.renumber(str(standalone.STATE_REPO), *succession.numbers(self.there), None)
                standalone.broker_entries(ctx)            # Bridge reads it
            self.step("git", git, f"state repository in {standalone.STATE_REPO}")
        # not from the state in place: after a promotion that was cut off, a pass of this server may have written its own there
        self.step("history", lambda: gittrust.take_history(p, ctx, incoming / "state/last_commit"))
        shipped_reg = next((n for n in standalone.REGISTRY_NAMES if (incoming / "volumes" / n).is_dir()), None)
        if shipped_reg:                                   # under the primary's own name, on the volume restored above
            self.step("registry", lambda: standalone._start_registry(p, shipped_reg), f"local image registry {shipped_reg} started")

        def archives():
            for rec in svcmod.all_services(ctx):            # archiving goes on here: a fresh archive, a base after boot
                if pitr.on(rec):
                    pitr.init_volume(svcmod, p, rec["name"], rec["image"])
                    p.run(["docker", "volume", "rm", "-f", f"paas-standby-{rec['name']}-archive"], check=False)
        self.step("pitr", archives)

        def networks():
            for rec in svcmod.all_services(ctx):            # each service's own network, as create made it
                svcmod.ensure_network(p, ctx, rec)
        self.step("networks", networks)

    def boot(self) -> dict:
        import pitr
        p, ctx, log = self.p, self.ctx, self.log
        log += [f"image not here: {x}" for x in succession.pull(p, ctx)]       # boot pulls nothing, and a standby has run none of them
        log += [f"new and empty, no backup takes it: {x}" for x in succession.missing_volumes(p, ctx)]
        try:
            booted = p.boot(ctx)
            log.append(f"booted: {len(booted['started'])} app environments started, {len(booted['failed'])} failed")
        except Exception as e:                          # the data is in place: say what is left, do not hide it
            booted = {"error": str(e)[:300]}
            log.append(f"boot failed: {str(e)[:200]} (run promote again: it resumes at the boot)")
        for rec in self.svcmod.all_services(ctx):            # a recovery window on this server from now on
            if pitr.on(rec) and isinstance(booted, dict) and "error" not in booted:
                try:             # without it there is no recovery window here: say so
                    pitr.base_backup(self.svcmod, p, ctx, rec["name"])
                    log.append(f"first base backup of {rec['name']} here")
                except Exception as e:  # noqa: BLE001
                    log.append(f"first base backup of {rec['name']} FAILED ({str(e)[:200]}): no recovery window here "
                               f"until `pctl service backup {rec['name']}` succeeds")
        if isinstance(booted, dict) and "error" not in booted:       # its backups, watchdog and deploys: off on a fresh installation
            self.doors = succession.switch_on(p, self.there)
            if (self.j.get("handed_over") or {}).get("tunnel"):
                self.doors = succession.open_tunnel(p, self.doors, log)
            log.append("the automation the primary had is switched on here" if succession.automation(self.there) else
                       "which automation the primary had is not known: ./install.sh --finish switches it on")
        return booted

    def finish(self, booted: dict | None, start: bool) -> dict:
        """R8-8: four different facts, never one "promoted". 0.20 wrote "done" and returned promoted: True with every app
        failing to boot. The data takeover cannot be undone and is "data"; the promotion is "done" only when the apps
        came up too; whether the world reaches this server pctl cannot tell (both servers hold the same releases)."""
        j = self.j
        up = bool(start) and isinstance(booted, dict) and "error" not in booted
        complete = up and not booted.get("failed")
        ready = {"data": True, "infrastructure": up, "applications": complete,
                 "external": "unverified: point DNS or the tunnel here, then check the public names answer from this server"}
        j["ready"] = ready
        j["status"] = "done" if complete else "data-promoted"
        if complete:
            j["finished"] = self.p.iso()
        self.save()
        self.ctx.event("standby.promoted" if complete else "standby.promotion_incomplete", heartbeat_age=j.get("heartbeat_age"),
                       by=self.who, steps=len(self.done), generation=j["generation"], resumed=j["resumed"], ready=ready)
        return {"promoted": "complete" if complete else "data", "complete": complete, "ready": ready,
                "fencing": j.get("fencing"), "fence": j.get("fence"), "override": j.get("override"),
                "generation": j["generation"], "resumed": self.resuming, "steps": self.log, "stores": j.get("stores") or self.plan["stores"],
                "done": self.done, "seconds": round(time.time() - self.t0, 1), "boot": booted,
                "backups": j.get("backups"),
                "next": (["pctl reconcile (and pctl doctor)"] if complete else
                         ["the data is promoted but the platform is not serving everything: " +
                          ("; ".join((booted or {}).get("failed") or []) or (booted or {}).get("error") or "boot not run")[:300],
                          "fix what failed, then run promote again (it resumes at the boot)"]) +
                        [f"pctl service restore {n}   (not kept warm: it comes back from its nightly backup)" for n in from_backup(self.incoming)] +
                        [f"{x}: a SQLite file as it was read while its app wrote it, maybe damaged ({why}). From a backup: pctl recovery files"
                         for x, why in self.as_read()] +
                        ["sudo pctl backup run   (this server has no backup of its own yet; the newest is the old primary's: "
                         + f"{(j.get('backups') or {}).get('last_of_the_old_primary') or 'none that is known'})"] +
                        [*(["let visitors in, as they came to the primary. " + d for d in self.doors] or
                           ([] if (j.get("handed_over") or {}).get("tunnel") else ["point DNS or the tunnel at this server"])),
                         "the old server stays stopped by itself; delete it once you miss nothing here (docs/standby.md, \"A planned move\")" if j.get("handed_over") else
                         "keep the old primary off: it must never serve again with its old data (docs/standby.md, \"After a takeover\")"],
                "not_covered": self.plan["not_covered"]}

    def as_read(self) -> list[tuple[str, str]]:
        return [(f"{stream}/{path}", why) for stream, got in sorted((self.j.get("sqlite") or {}).items()) for path, why in got["as_read"].items()]


def reachable(host: str, port: int, timeout: float = 3) -> bool:
    with contextlib.suppress(OSError):
        with socket.create_connection((host, port), timeout=timeout):
            return True
    return False
