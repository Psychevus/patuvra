"""Warm standby: a second server that keeps up with this one and takes over in minutes (docs/standby.md).

The primary ships, over SSH to a write-only rsync endpoint on the standby (`rrsync -wo`, a key of its own, the
standby's host key pinned, the primary's address pinned on the other side):

* every minute, the point-in-time archive of each PostgreSQL service (docs/pitr.md): base backups and WAL;
* every 15 minutes, the volumes labelled for backup, the services' own data volumes that have no WAL archive
  (Valkey), /etc/paas and the platform state (releases, active pointers, service records);
* every run, a heartbeat: the primary's time, version and what it shipped.

On the standby, `pctl standby warm` (a timer) keeps one recovering engine per PostgreSQL service, replaying the shipped
WAL as it arrives (no network, read-only root): its data is minutes behind, not a night. `pctl standby promote`
ends recovery, puts the shipped configuration, state and volumes in place and starts the platform. It refuses while
the primary's heartbeat is fresh (two servers serving the same names would split the data), unless --force.

Fencing the old primary (stopping it, or keeping it off the network) is the operator's part: promote says so."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

INCOMING = Path("/var/lib/paas-standby/incoming")
MUNGED = "/rsyncd-munged/"
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
KEY_RE = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/]{68}(={0,2})( [A-Za-z0-9@._-]{1,64})?$")
WAL_EVERY, BULK_EVERY = 60, 900
STALE_HEARTBEAT = 180               # promote refuses while the primary was heard from more recently than this
CONFIRM = "PROMOTE"
ENGINE_WAIT = 120                   # promote waits this long for a recovering engine it started again (R8-7)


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
    v = str(v or "").strip()
    with contextlib.suppress(ValueError):
        import ipaddress
        return str(ipaddress.ip_address(v))
    if not HOST_RE.match(v):
        raise StandbyError(f"not a host name or address: {v!r}")
    return v.lower()


# ------------------------------------------------------------------------------------------ primary: pairing
def pair(p, ctx, host: str, port: int = 22) -> dict:
    """Make the shipping key, pin the standby's host key, and say what to run on the standby."""
    host = _ip_or_host(host)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise StandbyError("--port: 1 to 65535")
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
    conf = {"host": host, "port": port, "paired": p.iso(), "host_key_fingerprint": fp}
    p.write_atomic(conf_path(ctx), json.dumps(conf, indent=1), mode=0o600)
    pub = safefs.read_text(kd / "id_ed25519.pub").strip()
    ctx.event("standby.paired", host=host, port=port, fingerprint=fp)
    return {**conf, "public_key": pub,
            "on_the_standby": f"sudo pctl standby accept --primary-key '{pub}' --from <this server's public address>",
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
    for s in svc.all_services(ctx):
        if pitr.on(s):
            with contextlib.suppress(Exception):
                out.append({"name": f"wal/{s['name']}", "src": pitr._mount(p, s), "every": WAL_EVERY, "delete": True})
        elif s["kind"] == "valkey":
            with contextlib.suppress(Exception):
                mp = json.loads(p.run(["docker", "volume", "inspect", s["volume"]]).stdout)[0]["Mountpoint"]
                out.append({"name": f"volumes/{s['volume']}", "src": mp, "every": BULK_EVERY, "delete": True})
    vols = p.run(["docker", "volume", "ls", "-q", "--filter", "label=paas.backup=true"], check=False).stdout.split()
    for v in vols:
        with contextlib.suppress(Exception):
            info = json.loads(p.run(["docker", "volume", "inspect", v]).stdout)[0]
            if (info.get("Labels") or {}).get("paas.stateful") == "postgres-wal":
                continue                                   # shipped above, every minute
            out.append({"name": f"volumes/{v}", "src": info["Mountpoint"], "every": BULK_EVERY, "delete": True})
    import standalone
    if p.run(["docker", "volume", "inspect", standalone.REGISTRY_NAME], check=False).returncode == 0 and \
            f"volumes/{standalone.REGISTRY_NAME}" not in {x["name"] for x in out}:
        with contextlib.suppress(Exception):           # images built on this server: apps cannot start without them
            mp = json.loads(p.run(["docker", "volume", "inspect", standalone.REGISTRY_NAME]).stdout)[0]["Mountpoint"]
            out.append({"name": f"volumes/{standalone.REGISTRY_NAME}", "src": mp, "every": BULK_EVERY, "delete": True})
    if standalone.STATE_REPO.is_dir():                  # a standalone server's desired state lives here, nowhere else
        out.append({"name": "git", "src": str(standalone.STATE_REPO), "every": BULK_EVERY, "delete": True})
    out.append({"name": "etc", "src": str(etc_dir(ctx)), "every": BULK_EVERY, "delete": True,
                "exclude": ["/keys/standby/", "/standby.json"]})
    out.append({"name": "state", "src": str(ctx.state), "every": BULK_EVERY, "delete": True,
                "exclude": ["/repo/", "/cache/", "/metrics.db", "/metrics.db-*", "/standby/"]})
    return out


def rsync_argv(stream: dict, dest: str, ssh: list[str] | None) -> list[str]:
    """dest: `root@host:` (the standby's write-only endpoint: paths are inside its incoming folder) or a folder."""
    a = ["rsync", "-a", "--numeric-ids", "--partial", "--delay-updates", "--mkpath", "--sparse"]
    if stream.get("delete"):
        a.append("--delete-after")
    for x in stream.get("exclude") or []:
        a.append(f"--exclude={x}")
    if ssh:
        a += ["-e", " ".join(ssh)]
    sep = "" if dest.endswith(":") else "/"
    return a + [stream["src"].rstrip("/") + "/", dest + sep + stream["name"] + "/"]


def _dest(conf: dict) -> str:
    if conf.get("local_dir"):                              # tests: a folder instead of a server
        return str(conf["local_dir"])
    host = conf["host"]
    return f"root@[{host}]:" if ":" in host else f"root@{host}:"


def ship(p, ctx, force: bool = False, now: float | None = None) -> dict:
    conf = load_conf(ctx)
    if not conf:
        raise StandbyError("no standby paired (pctl standby pair HOST)")
    now = time.time() if now is None else now
    sfile = ctx.state / "standby" / "ship.json"
    st = p.read_json(sfile, {}) or {}
    ssh = None if conf.get("local_dir") else ssh_command(ctx, conf)
    dest = _dest(conf).rstrip("/") if conf.get("local_dir") else _dest(conf)
    shipped, failed = [], []
    for s in streams(p, ctx):
        last = (st.get(s["name"]) or {})
        if not force and last.get("ok") and now - float(last.get("epoch") or 0) < s["every"]:
            continue
        t0 = time.time()
        r = p.run(rsync_argv(s, dest, ssh), check=False, timeout=3 * 3600)
        ok = r.returncode in (0, 24)                       # 24: files vanished while copying (a live volume)
        st[s["name"]] = {"ok": ok, "epoch": now if ok else last.get("epoch"), "ts": p.iso(), "seconds": round(time.time() - t0, 1),
                         **({} if ok else {"error": (r.stderr or "")[-300:], "failed_ts": p.iso()})}
        (shipped if ok else failed).append(s["name"])
    import fencing
    beat = {"primary_time": p.iso(), "epoch": now, "version": getattr(p, "VERSION", None), "streams": {k: {x: v.get(x) for x in ("ok", "ts")}
                                                                                        for k, v in st.items()},
            "hosts": _public_hosts(p, ctx), "lease_seconds": fencing.lease_seconds(conf)}
    hb = ctx.state / "standby" / "heartbeat"
    hb.mkdir(parents=True, exist_ok=True)
    p.write_atomic(hb / "heartbeat.json", json.dumps(beat))
    r = p.run(rsync_argv({"name": "heartbeat", "src": str(hb)}, dest, ssh), check=False, timeout=120)
    st["heartbeat"] = {"ok": r.returncode == 0, "epoch": now if r.returncode == 0 else (st.get("heartbeat") or {}).get("epoch"),
                       "ts": p.iso(), **({} if r.returncode == 0 else {"error": (r.stderr or "")[-300:]})}
    p.write_atomic(sfile, json.dumps(st, indent=1))
    if failed or r.returncode != 0:
        ctx.event("standby.ship_failed", streams=failed + ([] if r.returncode == 0 else ["heartbeat"]))
    fence = None
    if fencing.lease_seconds(conf):
        if r.returncode == 0 and not fencing.fenced(ctx):
            fencing.renewed(p, ctx)                 # the standby took the heartbeat: this server may go on writing
        fence = fencing.check(p, ctx)               # R8-10: a lease not renewed in time stops this server's writes
    return {"shipped": shipped, "failed": failed, "heartbeat": r.returncode == 0, **({"fenced": fence} if fence else {})}


def _public_hosts(p, ctx, limit: int = 6) -> list[dict]:
    """A few names this server serves publicly, with their health paths: the standby asks the internet whether
    anyone still answers on them before it takes over (plan_promote)."""
    out = []
    with contextlib.suppress(Exception):
        for key, r in sorted((p.routes_from_state(ctx) or {}).items()):
            if not r or r.get("gate") or r.get("private"):
                continue
            app, _, env = key.partition("/")
            spec = p.read_json(ctx.release_dir(app, env, r.get("release", "-")) / "spec.json") or {}
            for h in (r.get("hosts") or [])[:1]:
                out.append({"host": h, "path": (spec.get("meta") or {}).get("health_path") or "/"})
            if len(out) >= limit:
                break
    return out


def primary_status(p, ctx, now: float | None = None) -> dict:
    conf = load_conf(ctx)
    if not conf:
        return {"paired": False}
    now = time.time() if now is None else now
    st = p.read_json(ctx.state / "standby" / "ship.json", {}) or {}
    rows = {k: {"ok": v.get("ok"), "ts": v.get("ts"), "age": None if not v.get("epoch") else round(now - float(v["epoch"])),
                **({"error": v["error"]} if v.get("error") and not v.get("ok") else {})} for k, v in st.items()}
    return {"paired": True, "host": conf.get("host"), "port": conf.get("port"), "streams": rows,
            "findings": ship_findings(rows)}


def ship_findings(rows: dict) -> list[dict]:
    out = []
    refused = [n for n, r in rows.items() if not r.get("ok") and "Permission denied" in (r.get("error") or "")]
    if refused:            # the standby answers but no longer takes this server's key: promote revokes it
        out.append({"severity": "critical", "title": "The standby refuses this server's shipping key: it may have taken over",
                    "observations": [f"{', '.join(refused[:4])}: {rows[refused[0]].get('error', '')[-120:]}"],
                    "why": "After `pctl standby promote` the standby revokes the primary's key. If it was promoted, it "
                           "serves these names now, and this server must not keep serving them with its old data: two "
                           "servers writing to the same names split the data.",
                    "action": "pctl standby status on the standby; if it was promoted, stop this server's apps and edge "
                              "(fence it) before anything else"})
    for name, r in rows.items():
        limit = WAL_EVERY * 5 if name.startswith("wal/") or name == "heartbeat" else BULK_EVERY * 4
        if r.get("age") is None or r["age"] > limit or not r.get("ok"):
            out.append({"severity": "high" if name.startswith("wal/") or name == "heartbeat" else "medium",
                        "title": f"The standby is behind on {name}",
                        "observations": [f"last good copy {r.get('age')} s ago" if r.get("age") is not None else "never copied"] +
                                        ([r["error"][-160:]] if r.get("error") else []),
                        "why": "A takeover would lose what the standby has not received.",
                        "action": "pctl standby ship --force (and pctl standby status)"})
    return out


# ------------------------------------------------------------------------------------------ standby: accepting
def accept(p, primary_key: str, from_addr: str, incoming: Path = INCOMING,
           authorized: Path = Path("/root/.ssh/authorized_keys")) -> dict:
    """On the standby: let the primary's key write into the incoming folder and nothing else."""
    k = " ".join(str(primary_key or "").split())
    if not KEY_RE.match(k):
        raise StandbyError("--primary-key: the ssh-ed25519 public key `pctl standby pair` printed on the primary")
    src = _ip_or_host(from_addr)
    rr = shutil.which("rrsync")
    if not rr:
        raise StandbyError("rrsync is missing (it comes with rsync 3.2.4 or newer): apt install rsync")
    incoming.mkdir(parents=True, exist_ok=True)
    os.chmod(incoming, 0o700)
    line = f'restrict,from="{src}",command="{rr} -wo {incoming}" {k.split(" ")[0]} {k.split(" ")[1]} paas-standby'
    authorized.parent.mkdir(parents=True, exist_ok=True)
    old = safefs.read_text(authorized).splitlines() if authorized.exists() else []
    keep = [ln for ln in old if not ln.rstrip().endswith(" paas-standby")]
    p.write_atomic(authorized, "\n".join(keep + [line]) + "\n", mode=0o600)
    fp = p.run(["ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub"], check=False).stdout.split()
    return {"incoming": str(incoming), "from": src, "host_key_fingerprint": fp[1] if len(fp) > 1 else None,
            "next": "on the primary: pctl standby ship --force, then here: pctl standby status"}


# ------------------------------------------------------------------------------------------ standby: warm engines
def heartbeat(incoming: Path = INCOMING) -> dict | None:
    with contextlib.suppress(OSError, ValueError):
        return safefs.load_json(incoming / "heartbeat" / "heartbeat.json")
    return None


def observe(incoming: Path = INCOMING, now: float | None = None) -> dict | None:
    """When THIS server last saw the heartbeat change, by its own clock. The heartbeat's epoch is the primary's
    clock; a primary whose clock runs minutes behind would look silent while it still ships (0.19 audit: promote's
    3-minute rule trusted the other server's clock). Called by the warm timer every minute and by status/plan."""
    now = time.time() if now is None else now
    hb = heartbeat(incoming)
    if not hb:
        return None
    f = incoming.parent / "observed.json"
    seen = {}
    with contextlib.suppress(OSError, ValueError):
        seen = safefs.load_json(f)
    if seen.get("epoch") != hb.get("epoch"):
        # a heartbeat that changed since the last look arrived just now, whatever its own clock says; the very first
        # one seen here is taken at its word (nothing to compare with yet)
        first = not seen
        seen = {"epoch": hb.get("epoch"), "seen": min(now, float(hb.get("epoch") or now)) if first else now}
        with contextlib.suppress(OSError):
            tmp = f.with_suffix(".tmp")
            tmp.write_text(json.dumps(seen))
            os.replace(tmp, f)
    return seen


def heartbeat_age(incoming: Path = INCOMING, now: float | None = None) -> float | None:
    """The shorter of the two ages: by the primary's clock and by this server's own observation."""
    now = time.time() if now is None else now
    hb = heartbeat(incoming)
    if not hb:
        return None
    ages = [now - float(hb.get("epoch") or 0)]
    seen = observe(incoming, now)
    if seen and seen.get("seen"):
        ages.append(now - float(seen["seen"]))
    return min(ages)


def serving_elsewhere(hosts: list[dict], probe=None) -> list[str]:
    """Ask the internet: does anyone still serve the primary's names? An answer that carries X-Paas-Release comes
    from this platform's edge, and this standby serves nothing yet, so it is the primary (or another copy of it)."""
    probe = probe or _probe
    out = []
    for h in hosts[:6]:
        host, path = str(h.get("host") or ""), str(h.get("path") or "/")
        if not HOST_RE.match(host) or not path.startswith("/"):
            continue
        rel = probe(host, path)
        if rel:
            out.append(f"{host} answers from release {rel[:12]}")
    return out


def _probe(host: str, path: str, timeout: float = 5) -> str | None:
    import http.client
    import ssl
    with contextlib.suppress(Exception):
        c = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ssl.create_default_context())
        c.request("GET", path, headers={"User-Agent": "paas-standby-witness", "Cache-Control": "no-cache"})
        r = c.getresponse()
        rel = r.getheader("X-Paas-Release")
        c.close()
        return rel
    return None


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


def _sync_archive(src: Path, dst: str) -> int:
    """New WAL files from the incoming folder into the warm engine's archive volume (complete files only, atomically)."""
    n = 0
    os.makedirs(dst, exist_ok=True)
    have = set(os.listdir(dst))
    with contextlib.suppress(FileNotFoundError):
        for e in os.scandir(src):
            if e.name in have or not e.is_file(follow_symlinks=False) or e.name.startswith("."):
                continue
            tmp = os.path.join(dst, f".{e.name}.tmp")
            shutil.copyfile(e.path, tmp)
            os.chmod(tmp, 0o600)
            os.chown(tmp, 70, 70)
            os.replace(tmp, os.path.join(dst, e.name))
            n += 1
    return n


def warm(svcmod, p, ctx, incoming: Path = INCOMING) -> dict:
    """Keep one recovering engine per shipped PostgreSQL service, replaying the WAL that keeps arriving."""
    import pitr
    j = promotion(incoming)
    if j is not None:                               # R7-7: a promoted engine must never be opened a second time
        return {"_promotion": {"state": "refused", "why": f"a promotion is {j['status']} here: nothing is kept warm "
                               "any more (the data volumes belong to the services now)"}}
    out = {}
    observe(incoming)                               # this server's own clock on the heartbeat (heartbeat_age)
    for rec in shipped_services(incoming):
        if rec.get("kind") != "postgres" or not (rec.get("pitr") or {}).get("on"):
            continue
        name = rec["name"]
        wal_in = incoming / "wal" / name
        bases = pitr.bases(str(wal_in))
        if not bases:
            out[name] = {"state": "waiting", "why": "no base backup received yet"}
            continue
        data, arch, cname = f"paas-svc-{name}-data", f"paas-standby-{name}-archive", warm_name(name)
        labels = ["--label", "paas.platform=true", "--label", f"paas.service-name={name}", "--label", "paas.standby=true"]
        created = False
        if p.run(["docker", "volume", "inspect", arch], check=False).returncode != 0:
            p.run(["docker", "volume", "create", *labels, arch])
        amp = json.loads(p.run(["docker", "volume", "inspect", arch]).stdout)[0]["Mountpoint"]
        os.chown(amp, 70, 70)
        copied = _sync_archive(wal_in / pitr.ARCHIVE_DIR, amp)
        if p.run(["docker", "volume", "inspect", data], check=False).returncode != 0:
            b = bases[-1]
            p.run(["docker", "volume", "create", "--label", "paas.platform=true", "--label", "paas.stateful=postgres",
                   "--label", f"paas.service-name={name}", data])
            dmp = json.loads(p.run(["docker", "volume", "inspect", data]).stdout)[0]["Mountpoint"]
            os.chown(dmp, 70, 70)
            os.chmod(dmp, 0o700)
            shutil.copyfile(wal_in / pitr.BASE_DIR / b["id"] / "base.tar.gz", os.path.join(amp, f".base-{b['id']}.tar.gz"))
            # a base made with "-X stream" (R9-7) keeps the WAL written during it in pg_wal.tar.gz, beside the base
            walk = wal_in / pitr.BASE_DIR / b["id"] / "pg_wal.tar.gz"
            unwal = ""
            if walk.is_file() and not walk.is_symlink():
                shutil.copyfile(walk, os.path.join(amp, f".wal-{b['id']}.tar.gz"))
                unwal = (f" && tar -xzf /archive/.wal-{b['id']}.tar.gz -C /var/lib/postgresql/data/pg_wal "
                         f"&& rm -f /archive/.wal-{b['id']}.tar.gz")
            p.run(["docker", "run", "--rm", "--network", "none", "--user", "70:70", "--cap-drop", "ALL",
                   "-v", f"{data}:/var/lib/postgresql/data", "-v", f"{arch}:/archive", "--entrypoint", "sh", rec["image"], "-c",
                   f"tar -xzf /archive/.base-{b['id']}.tar.gz -C /var/lib/postgresql/data && rm -f /archive/.base-{b['id']}.tar.gz"
                   f"{unwal} && touch /var/lib/postgresql/data/standby.signal && rm -f /var/lib/postgresql/data/postmaster.pid"],
                  timeout=6 * 3600)
            created = True
        running = p.run(["docker", "inspect", "-f", "{{.State.Running}}", cname], check=False).stdout.strip()
        if running != "true":
            try:
                start_recovering_engine(svcmod, p, rec)
            except StandbyError as e:
                out[name] = {"state": "refused", "why": str(e)}
                continue
        out[name] = {"state": "replaying", "created": created, "new_segments": copied, **replay(svcmod, p, name)}
    return out


def exclusive(p, volume: str, allow: str) -> None:
    """No container but `allow` (running or stopped: a stopped one can be started again, by a person or by dockerd's
    restart policy) may mount a PostgreSQL data volume: two postmasters on one data directory both accept writes
    (measured on PostgreSQL 17, R7-7). Checked before any engine is started on a standby (R8-9)."""
    r = p.run(["docker", "ps", "-a", "--filter", f"volume={volume}", "--format", "{{.Names}}"], check=False)
    others = sorted(n for n in (getattr(r, "stdout", "") or "").split() if n != allow)
    if others:
        raise StandbyError(f"{volume} is mounted by {', '.join(others[:3])}: no second engine is started on it")


def start_recovering_engine(svcmod, p, rec: dict) -> str:
    """The one recovering engine of a shipped PostgreSQL service (warm keeps it; promote starts it again when it is
    gone before its promotion was confirmed). No network, read-only root, its data volume and the shipped archive."""
    name = rec["name"]
    data, arch, cname = f"paas-svc-{name}-data", f"paas-standby-{name}-archive", warm_name(name)
    exclusive(p, data, cname)
    labels = ["--label", "paas.platform=true", "--label", f"paas.service-name={name}", "--label", "paas.standby=true"]
    p.run(["docker", "rm", "-f", cname], check=False)
    settings = {**svcmod.pg_settings(svcmod.mb(p, rec["memory"]), rec.get("planner")), "archive_mode": "off",
                "listen_addresses": "", "hot_standby": "on", "restore_command": "cp /archive/%f %p"}
    mem = str(p.parse_size(rec["memory"]))
    p.run(["docker", "run", "-d", "--name", cname, "--network", "none", "--user", "70:70", "--read-only",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", mem, "--memory-swap", mem,
           "--pids-limit", "256", "--restart", "unless-stopped", *labels,
           "--tmpfs", "/var/run/postgresql:uid=70,gid=70,mode=0700", "--tmpfs", "/tmp", "--shm-size", "64m",
           "-v", f"{data}:/var/lib/postgresql/data", "-v", f"{arch}:/archive:ro", rec["image"], "postgres",
           *[x for k, v in settings.items() for x in ("-c", f"{k}={v}")]])
    return cname


def replay(svcmod, p, name: str) -> dict:
    eng = {"container": warm_name(name), "kind": "postgres"}
    with contextlib.suppress(Exception):
        row = svcmod._exec(p, eng, "SELECT pg_is_in_recovery(), coalesce(to_char(pg_last_xact_replay_timestamp() AT TIME ZONE "
                                   "'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), '')", timeout=20).strip().split("\t")
        return {"in_recovery": row[0] == "t", "replayed_until": row[1] or None}
    return {"in_recovery": None, "replayed_until": None}


def standby_status(svcmod, p, ctx, incoming: Path = INCOMING, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    hb = heartbeat(incoming)
    out = {"incoming": str(incoming), "heartbeat": hb and {"primary_time": hb.get("primary_time"),
                                                          "age": round(heartbeat_age(incoming, now)),
                                                          "by_primary_clock": round(now - float(hb.get("epoch") or 0)),
                                                          "version": hb.get("version")},
           "services": {}, "not_covered": [], "volumes": [], "promotion": promotion(incoming)}
    for rec in shipped_services(incoming):
        if rec.get("kind") == "postgres" and (rec.get("pitr") or {}).get("on"):
            out["services"][rec["name"]] = replay(svcmod, p, rec["name"])
        elif rec.get("kind") == "postgres":
            out["not_covered"].append(f"{rec['name']}: point-in-time recovery is off on the primary, so only its nightly "
                                      f"backup can bring it here (pctl service pitr {rec['name']} on, there)")
        elif rec.get("kind") == "supabase":
            out["not_covered"].append(f"{rec['name']}: a Supabase plane is restored from its nightly backup")
    with contextlib.suppress(FileNotFoundError):
        out["volumes"] = sorted(d.name for d in (incoming / "volumes").iterdir() if d.is_dir())
    return out


# ------------------------------------------------------------------------------------------ standby: promote
def plan_promote(svcmod, p, ctx, incoming: Path = INCOMING, force: bool = False, now: float | None = None,
                 probe=None) -> dict:
    now = time.time() if now is None else now
    hb = heartbeat(incoming)
    if not hb:
        raise StandbyError("nothing has been received from a primary here")
    age = heartbeat_age(incoming, now)
    steps, blockers = [], []
    import fencing
    need = fencing.required_silence(hb, STALE_HEARTBEAT)
    if age < need and not force:
        blockers.append(f"the primary was heard from {round(age)} s ago (promote waits {need} s"
                        + (f": its lease is {hb.get('lease_seconds')} s" if need > STALE_HEARTBEAT else "") +
                        "): it is probably still serving. Two servers serving "
                        f"the same names split the data. Stop it first, or --force when you know it is down for good")
    alive = serving_elsewhere(hb.get("hosts") or [], probe) if probe is not False else []
    if alive and not force:  # a silent heartbeat proves only that shipping stopped, not that the primary did
        blockers.append("the primary's names are still served by this platform's edge (" + "; ".join(alive[:3]) + "): the "
                        "primary, or something in front of it, is up. Fence it first (stop its apps and edge, or its "
                        "tunnel), or --force when you know these answers come from elsewhere")
    st = standby_status(svcmod, p, ctx, incoming, now)
    for name, r in st["services"].items():
        if r.get("in_recovery") is not True:
            blockers.append(f"{name}: no recovering engine (pctl standby warm)")
        steps.append(f"promote {name} (replayed until {r.get('replayed_until')})")
    if not st["services"] and not st["volumes"] and not (incoming / "state").is_dir():
        blockers.append("no state, volume or database has been received yet")
    steps += [f"put {incoming}/etc in place of /etc/paas (this server's own copy kept)",
              f"put {incoming}/state in place of the platform state",
              *[f"restore volume {v}" for v in st["volumes"]],
              "start the services and the apps (boot), then reconcile",
              "point DNS or the tunnel here; keep the old primary off for good (it would serve old data)"]
    steps.append("revoke the primary's shipping key here, so a primary that comes back cannot write into this "
                 "server and is told (Doctor, critical) that it was replaced")
    lvl = fencing.level(ctx, hb)
    if lvl == "stonith":
        steps.insert(0, "fence the old primary with the stored fence command (and its check), before anything moves")
    return {"heartbeat_age": round(age), "steps": steps, "blockers": blockers, "not_covered": st["not_covered"],
            "served_elsewhere": alive, "fencing": lvl, "required_silence": need,
            "fencing_means": {"stonith": "the old primary is stopped by the stored provider command before anything moves",
                              "lease": f"the old primary stopped its own writes within about {fencing.LEASE_MARGIN} s "
                                       "past its lease, if its timers ran (not a proof of exclusive writes)",
                              "none": "witness only: nothing stops the old primary; keep it off yourself"}[lvl]}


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
    p.run(["rsync", "-a", "--numeric-ids", "--delete", src.rstrip("/") + "/", dst.rstrip("/") + "/"], timeout=6 * 3600)
    unmunge_links(dst)


def revoke_primary(p, authorized: Path) -> bool:
    """Remove the primary's shipping key (the paas-standby line accept() wrote)."""
    if not authorized.exists():
        return False
    old = safefs.read_text(authorized).splitlines()
    keep = [ln for ln in old if not ln.rstrip().endswith(" paas-standby")]
    if keep == old:
        return False
    p.write_atomic(authorized, "\n".join(keep) + ("\n" if keep else ""), mode=0o600)
    return True


def journal_path(incoming: Path = INCOMING) -> Path:
    return incoming.parent / "promote.journal.json"


def promotion(incoming: Path = INCOMING) -> dict | None:
    """The promotion journal: None before any promote, status running (interrupted: run promote again, it resumes)
    or done. 0.20 (R7-7): a promotion that stopped half way left no record of how far it got; run again, it asked for
    recovering engines it had already removed, bumped the generation again and kept the shipped /etc/paas as "this
    server's own"."""
    with contextlib.suppress(FileNotFoundError, ValueError):
        j = safefs.load_json(journal_path(incoming))
        if isinstance(j, dict) and j.get("status") in ("running", "data-promoted", "done"):
            return j
    if journal_path(incoming).exists():
        return {"status": "running", "unreadable": True, "done": []}
    return None


def promote(svcmod, p, ctx, confirm: str, force: bool = False, incoming: Path = INCOMING, etc: Path | None = None,
            who: str = "cli", start: bool = True, probe=None,
            authorized: Path = Path("/root/.ssh/authorized_keys")) -> dict:
    """Each step is recorded in the promotion journal when it has been done and checked; an interrupted promotion is
    resumed by running promote again (it skips what is done, never bumps the generation twice, never takes the
    shipped configuration for this server's own). A database step counts as done only once the engine answers that
    it has left recovery."""
    if confirm != CONFIRM:
        raise StandbyError(f"type {CONFIRM} to confirm (--confirm {CONFIRM})")
    jf = journal_path(incoming)
    j = promotion(incoming)
    if j and j.get("unreadable"):
        raise StandbyError(f"{jf} cannot be read: a promotion was started here and how far it got is unknown. Check the "
                           f"services by hand (pctl service list) before you remove that file")
    if j and j["status"] == "done":
        raise StandbyError(f"this server was promoted at {j.get('finished')} (generation {j.get('generation')}): it is "
                           f"the primary now")
    import fencing
    resuming = j is not None
    services = list(standby_status(svcmod, p, ctx, incoming)["services"]) if not resuming else list(j.get("services") or [])
    if resuming:
        force = force or bool(j.get("forced"))
        plan = plan_promote(svcmod, p, ctx, incoming, True, probe=False)
        # the heartbeat can only age once the key is gone; the engines already promoted have left recovery on purpose
        plan["blockers"] = [b for b in plan["blockers"] if not any(b.startswith(f"{n}: ") for n in services)
                            and "heard from" not in b and "still served" not in b]
    else:
        plan = plan_promote(svcmod, p, ctx, incoming, force, probe=probe)
    if plan["blockers"]:
        raise StandbyError("; ".join(plan["blockers"]))
    t0 = time.time()
    done_ids: list[str] = list(j.get("done") or []) if resuming else []
    log: list[str] = []
    if not resuming:
        hb = heartbeat(incoming) or {}
        prev = p.read_json(incoming.parent / "promoted.json", {}) or {}
        j = {"status": "running", "generation": int(prev.get("generation") or 0) + 1, "started": p.iso(), "by": who,
             "forced": bool(force), "heartbeat_age": plan["heartbeat_age"], "primary_last_heard": hb.get("primary_time"),
             "services": services, "done": [], "keep": None}
    j["resumed"] = (j.get("resumed") or 0) + (1 if resuming else 0)
    if resuming:
        log.append(f"resumed: done before ({', '.join(done_ids) or 'nothing'}) is not done again")

    def save():
        j["done"] = done_ids
        p.write_atomic(jf, json.dumps(j, indent=1))

    def step(sid: str, fn, say: str | None = None):
        if sid in done_ids:
            return None
        try:
            r = fn()
        except Exception as e:
            j["failed"] = {"step": sid, "error": str(e)[:300], "at": p.iso()}
            save()
            raise StandbyError(f"promotion stopped at {sid}: {str(e)[:300]}. What was done is recorded in {jf}; run "
                               f"`pctl standby promote --confirm {CONFIRM}` again to resume from this step") from e
        done_ids.append(sid)
        j.pop("failed", None)
        save()
        if say:
            log.append(say)
        return r

    save()                                          # the journal exists before anything moves
    # never again a recovering engine here, whatever the timer thinks: it would open the promoted data a second time
    p.run(["systemctl", "disable", "--now", "paas-standby-warm.timer"], check=False)
    fconf = fencing.fence_conf(ctx, etc)
    if fconf:                                       # R8-10: the old primary stopped by the provider, before any data moves
        def fence():
            try:
                return fencing.fence_other(p, ctx, fconf)
            except fencing.FenceError as e:
                if not force:
                    raise StandbyError(f"{e}; nothing was moved (--force only when you know the old primary is off)") from e
                j["fence_skipped"] = str(e)[:200]
                return None
        step("fence", fence, "the old primary was fenced by the stored fence command")
    j["fencing"] = fencing.level(ctx, heartbeat(incoming), etc)
    # first, before any data moves: the old primary can no longer write here (its next ship fails and says why)
    step("revoke", lambda: revoke_primary(p, authorized), "the primary's shipping key is revoked here")
    step("generation", lambda: p.write_atomic(incoming.parent / "promoted.json", json.dumps(
        {"generation": j["generation"], "at": j["started"], "by": who, "primary_last_heard": j.get("primary_last_heard"),
         "forced": bool(j.get("forced")), "heartbeat_age": j.get("heartbeat_age")})))
    for name in services:
        def end_recovery(name=name):
            if f"db:{name}:left-recovery" not in done_ids:
                r = replay(svcmod, p, name)
                if r["in_recovery"] is None:
                    # R8-7: 0.20 said "start it with `pctl standby warm`", which refuses once a promotion exists (R7-7).
                    # Promote starts the one engine itself, after checking that nothing else mounts the data volume,
                    # and waits for it to answer; the database counts only once it says it left recovery.
                    rec = next((x for x in shipped_services(incoming) if x.get("name") == name), None)
                    if not rec or p.run(["docker", "inspect", warm_name(name)], check=False).returncode == 0 and \
                            p.run(["docker", "inspect", "-f", "{{.State.Running}}", warm_name(name)],
                                  check=False).stdout.strip() == "true":
                        raise StandbyError(f"{name}: the recovering engine {warm_name(name)} does not answer and its "
                                           "promotion was never confirmed; it is still running: look at it "
                                           f"(docker logs {warm_name(name)}), then run promote again")
                    start_recovering_engine(svcmod, p, rec)
                    deadline = time.time() + ENGINE_WAIT
                    while (r := replay(svcmod, p, name))["in_recovery"] is None and time.time() < deadline:
                        time.sleep(2)
                    if r["in_recovery"] is None:
                        raise StandbyError(f"{name}: the recovering engine was started again by promote but does not "
                                           f"answer after {ENGINE_WAIT} s and its promotion was never confirmed; volume "
                                           f"paas-svc-{name}-data is untouched since the last replay: see docker logs "
                                           f"{warm_name(name)}, then run promote again (it resumes from this step)")
                if r["in_recovery"]:
                    svcmod._exec(p, {"container": warm_name(name), "kind": "postgres"},
                                 "SELECT pg_promote(wait => true, wait_seconds => 300);", timeout=330)
                    if replay(svcmod, p, name)["in_recovery"] is not False:
                        raise StandbyError(f"{name}: pg_promote returned but the engine still says it is in recovery")
                done_ids.append(f"db:{name}:left-recovery")
                save()
            p.run(["docker", "stop", "-t", "120", warm_name(name)], check=False)
            p.run(["docker", "rm", "-f", warm_name(name)], check=False)
            if p.run(["docker", "inspect", warm_name(name)], check=False).returncode == 0:
                raise StandbyError(f"{name}: {warm_name(name)} could not be removed")
        step(f"db:{name}", end_recovery, f"promoted {name}")
    etc = etc or etc_dir(ctx)

    def keep_own():
        keep = Path(str(ctx.state) + f"-standby-own-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}")
        keep.mkdir(parents=True, exist_ok=True)
        p.run(["rsync", "-a", "--numeric-ids", f"{etc}/", f"{keep}/etc/"])
        j["keep"] = str(keep)
    step("keep", keep_own)
    step("etc", lambda: _copy_tree(p, str(incoming / "etc"), str(etc)))
    step("state", lambda: _copy_tree(p, str(incoming / "state"), str(ctx.state)),
         f"configuration and state in place (this server's own kept in {j.get('keep')})")
    vols = incoming / "volumes"
    with contextlib.suppress(FileNotFoundError):
        for d in sorted(vols.iterdir()):
            if not d.is_dir():
                continue

            def restore_volume(d=d):
                if p.run(["docker", "volume", "inspect", d.name], check=False).returncode != 0:
                    labels = []
                    if d.name.startswith("paas.") and d.name.count(".") >= 3:
                        _, app, env, _v = d.name.split(".", 3)
                        labels = ["--label", f"paas.app={app}", "--label", f"paas.env={env}", "--label", "paas.backup=true"]
                    p.run(["docker", "volume", "create", *labels, d.name])
                mp = json.loads(p.run(["docker", "volume", "inspect", d.name]).stdout)[0]["Mountpoint"]
                _copy_tree(p, str(d), mp)
            step(f"vol:{d.name}", restore_volume, f"volume {d.name}")
    import standalone
    if (incoming / "git").is_dir():
        def git():
            standalone.STATE_REPO.parent.mkdir(parents=True, exist_ok=True)
            _copy_tree(p, str(incoming / "git"), str(standalone.STATE_REPO))
            standalone.broker_entries(ctx)            # Bridge reads it (R11-26)
        step("git", git, f"state repository in {standalone.STATE_REPO}")
    if (incoming / "volumes" / standalone.REGISTRY_NAME).is_dir():
        step("registry", lambda: standalone._start_registry(p), "local image registry started")
    import pitr

    def archives():
        for rec in svcmod.all_services(ctx):            # archiving goes on here: a fresh archive, a base after boot
            if pitr.on(rec):
                pitr.init_volume(svcmod, p, rec["name"], rec["image"])
                p.run(["docker", "volume", "rm", "-f", f"paas-standby-{rec['name']}-archive"], check=False)
    step("pitr", archives)

    def networks():
        for rec in svcmod.all_services(ctx):            # each service's own network, as create made it
            if p.run(["docker", "network", "inspect", rec["network"]], check=False).returncode != 0:
                p.run(["docker", "network", "create", "--internal", "--subnet", rec["subnet"], "--gateway",
                       rec["subnet"].replace(".0/24", ".1"), "--label", "paas.platform=true", "--label",
                       f"paas.stateful={rec['kind']}", "--label", f"paas.service-name={rec['name']}", rec["network"]])
    step("networks", networks)
    booted = None
    if start:
        try:
            booted = p.boot(ctx)
            log.append(f"booted: {len(booted['started'])} app environments started, {len(booted['failed'])} failed")
        except Exception as e:                          # the data is in place: say what is left, do not hide it
            booted = {"error": str(e)[:300]}
            log.append(f"boot failed: {str(e)[:200]} (run promote again: it resumes at the boot)")
        for rec in svcmod.all_services(ctx):            # a recovery window on this server from now on
            if pitr.on(rec) and isinstance(booted, dict) and "error" not in booted:
                with contextlib.suppress(Exception):
                    pitr.base_backup(svcmod, p, ctx, rec["name"])
                    log.append(f"first base backup of {rec['name']} here")
    # R8-8: four different facts, never one "promoted". 0.20 wrote "done" and returned promoted: True with every app
    # failing to boot. The data takeover cannot be undone and is "data"; the promotion is "done" only when the apps
    # came up too; whether the world reaches this server pctl cannot tell (both servers hold the same releases).
    ready = {"data": True,
             "infrastructure": bool(start) and isinstance(booted, dict) and "error" not in booted,
             "applications": bool(start) and isinstance(booted, dict) and "error" not in booted
             and not booted.get("failed"),
             "external": "unverified: point DNS or the tunnel here, then check the public names answer from this server"}
    complete = ready["applications"]
    j["ready"] = ready
    j["status"] = "done" if complete else "data-promoted"
    if complete:
        j["finished"] = p.iso()
    save()
    ctx.event("standby.promoted" if complete else "standby.promotion_incomplete", heartbeat_age=j.get("heartbeat_age"),
              by=who, steps=len(done_ids), generation=j["generation"], resumed=j["resumed"], ready=ready)
    return {"promoted": "complete" if complete else "data", "complete": complete, "ready": ready,
            "fencing": j.get("fencing"), "generation": j["generation"], "resumed": bool(resuming), "steps": log,
            "done": done_ids, "seconds": round(time.time() - t0, 1), "boot": booted,
            "next": (["pctl reconcile (and pctl doctor)"] if complete else
                     ["the data is promoted but the platform is not serving everything: " +
                      ("; ".join((booted or {}).get("failed") or []) or (booted or {}).get("error") or "boot not run")[:300],
                      "fix what failed, then run promote again (it resumes at the boot)"]) +
                    ["point DNS or the tunnel at this server",
                     "keep the old primary off: it must never serve again with its old data"],
            "not_covered": plan["not_covered"]}


def reachable(host: str, port: int, timeout: float = 3) -> bool:
    with contextlib.suppress(OSError):
        with socket.create_connection((host, port), timeout=timeout):
            return True
    return False
