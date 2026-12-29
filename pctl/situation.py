"""Situation: what changed, why it happened, what is affected, what could fail next, what to do, can I recover.

Built only from facts the platform already records: its events, the package manager's log, boot, network
and host facts, backup and drill records, app and service state. Deterministic and stdlib only; no
language model. Every statement carries the facts it rests on.

Four ideas carry it:
  dependency graph  every component and what it needs, and WHEN it needs it: while serving, on restart,
                    on deploy, on recovery. A failure's blast radius is a walk downstream. Its suspects
                    are the changes upstream. Redundant paths (IPv4 or IPv6) are groups: a group fails
                    only when every member has failed.
  change ledger     deploys, package upgrades (folded per apt run), network and boot changes, operator
                    actions, each mapped to the components it touched.
  proof debt        a recovery claim rests on a proof (a boot, a drill, a restore test). A proof is only as
                    good as what has changed since. A reboot proved 20 days ago, before a kernel and GRUB
                    upgrade, does not prove the next reboot. The engine counts those changes.
  tripwires         conditions that are harmless now but turn an ordinary event (the next reboot, deploy,
                    restore, or the loss of one address family) into an incident. They answer "what could
                    fail next?" with the trigger named.

The broker never computes this (it lacks the privileges some facts need). Privileged runs (the CLI, the
metrics timer) write the cache it serves.
"""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import re
import time
import zlib
from pathlib import Path
import readmodels  # noqa: E402 - pctl's own modules: safefs reads below the broker's trees
import safefs  # noqa: E402
from words import in_days, recovered

DAY = 86400.0
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def ts(v) -> float | None:
    if v is None:
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        t = float(v)
        return t / 1e6 if t > 1e14 else t / 1e3 if t > 1e11 else t      # µs or ms epochs
    try:
        d = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).timestamp()
    except (ValueError, OverflowError):
        return None


def iso(t: float | None) -> str | None:
    try:
        return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None
    except (OverflowError, OSError, ValueError):
        return None


def age(t: float | None, now: float) -> str:
    if not t:
        return "never"
    s = max(0.0, now - t)
    return ("under a minute" if s < 60 else f"{int(s // 60)} min" if s < 3600 else f"{s / 3600:.0f} h" if s < 2 * DAY else f"{s / DAY:.0f} days")


# --------------------------------------------------------------------------- change ledger
PKG_NODES = [  # first match wins
    (re.compile(r"^(linux-(image|modules|headers|firmware)|grub|shim|initramfs|systemd|udev|libsystemd|dracut)"), "host:boot"),
    (re.compile(r"^(docker|containerd|runc)"), "host:docker"),
    (re.compile(r"^openssh"), "access:ssh"),
    (re.compile(r"^cloudflared"), "edge:tunnel"),
    (re.compile(r"^(ufw|iptables|nftables|netplan|ifupdown|fail2ban|iproute2)"), "net:host"),
    (re.compile(r"^(restic|age)$"), "plat:backups"),
]
PAST = {"install": "installed", "upgrade": "upgraded", "remove": "removed", "purge": "purged"}
DPKG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)")


def pkg_node(name: str) -> str:
    base = name.split(":", 1)[0]
    for rx, node in PKG_NODES:
        if rx.search(base):
            return node
    return "host:os"


def parse_dpkg(lines, since: float = 0.0) -> list[dict]:
    out = []
    for line in lines:
        m = DPKG_LINE.match(line)
        if not m:
            continue
        try:          # dpkg writes local time
            t = dt.datetime.strptime(m[1], "%Y-%m-%d %H:%M:%S").timestamp()
        except (ValueError, OverflowError):
            continue
        if t < since:
            continue
        out.append({"ts": t, "action": m[2], "pkg": m[3].split(":", 1)[0], "from": m[4], "to": m[5]})
    return out


def read_dpkg(since: float, paths=("/var/log/dpkg.log.1", "/var/log/dpkg.log")) -> list[dict]:
    lines: list[str] = []
    for p in ("/var/log/dpkg.log.2.gz",) + tuple(paths):
        try:
            if p.endswith(".gz"):
                with gzip.open(p, "rt", errors="replace") as fh:
                    lines += fh.read().splitlines()
            else:
                lines += safefs.read_text(Path(p), errors="replace").splitlines()
        except (OSError, EOFError, zlib.error, UnicodeError):   # missing, truncated or corrupt rotation
            continue
    return parse_dpkg(lines, since)


def fold_packages(recs: list[dict], gap: float = 600) -> list[dict]:
    """One change per apt run (records closer than `gap` seconds), naming the packages that matter."""
    runs: list[list[dict]] = []
    for r in sorted(recs, key=lambda r: r["ts"]):
        if runs and r["ts"] - runs[-1][-1]["ts"] <= gap:
            runs[-1].append(r)
        else:
            runs.append([r])
    out = []
    for run in runs:
        nodes = sorted({pkg_node(r["pkg"]) for r in run})
        notable = [r for r in run if pkg_node(r["pkg"]) != "host:os"]
        names = ", ".join(f"{r['pkg']} {r['to'] if r['action'] != 'remove' else '(removed)'}" for r in notable[:4])
        verbs = sorted({PAST[r["action"]] for r in run})
        title = f"{len(run)} package{'s' if len(run) != 1 else ''} {' and '.join(verbs)}"
        out.append({"ts": run[-1]["ts"], "source": "packages", "kind": "packages", "nodes": nodes,
                    "title": title + (f": {names}" + (" and more" if len(notable) > 4 else "") if names else ""),
                    "packages": [{"pkg": r["pkg"], "action": r["action"], "from": r["from"], "to": r["to"]} for r in run][:60]})
    return out


EVENT_CHANGES = {  # event -> (kind, node template, title template)
    "deploy.succeeded": ("deploy", "app:{app}/{env}", "{app}/{env} deployed {release_short}"),
    "deploy.failed": ("deploy_failed", "app:{app}/{env}", "{app}/{env} deploy failed"),
    "deploy.recovered": ("deploy", "app:{app}/{env}", "{app}/{env}: an interrupted deploy of {release_short} was {ended}"),
    "rollback.auto": ("rollback", "app:{app}/{env}", "{app}/{env} rolled back automatically"),
    "rollback.held": ("rollback_waits", "app:{app}/{env}", "{app}/{env}: the automatic rollback waits for a person"),
    "rollback.failed": ("rollback_failed", "app:{app}/{env}", "{app}/{env}: the automatic rollback failed"),
    "destroyed": ("removed", "app:{app}/{env}", "{app}/{env} removed"),
    "service.created": ("service", "svc:{service}", "service {service} created"),
    "service.deleted": ("service", "svc:{service}", "service {service} deleted"),
    "network.changed": ("network", "net:host", "network changed: {what}"),
    "automation.paused": ("automation", "{job_node}", "automatic {job} paused"),
    "automation.resumed": ("automation", "{job_node}", "automatic {job} resumed"),
    "recovery.kit_created": ("keys", "plat:keys", "recovery kit created"),
    "host.booted": ("boot", "host:boot", "host booted"),
    "action.confirmed": ("action", "app:{app}/{env}", "operator confirmed {kind} of {app}/{env}"),
}


def net_what(changes: list[str]) -> str:
    """'IPv6: {...} -> {...}' records -> 'IPv6 host_route' (the keys that differ)."""
    import ast
    out = []
    for c in changes:
        fam, _, rest = str(c).partition(": ")
        try:
            a, b = (ast.literal_eval(x.strip()) for x in rest.split(" -> ", 1))
            keys = sorted(k for k in set(a or {}) | set(b or {}) if (a or {}).get(k) != (b or {}).get(k))
            out.append(f"{fam} {', '.join(keys) or 'settings'}")
        except (ValueError, SyntaxError, TypeError, AttributeError):
            out.append(fam or "settings")
    return "; ".join(out) or "addresses or routes"


class _Blank(dict):
    def __missing__(self, k):
        return "?"


def event_changes(events: list[dict]) -> list[dict]:
    out = []
    for e in events:
        spec = EVENT_CHANGES.get(e.get("event", ""))
        t = ts(e.get("ts"))
        if not spec or t is None:
            continue
        kind, node, title = spec
        f = _Blank({k: v for k, v in e.items() if isinstance(v, (str, int, float))})
        f["release_short"] = str(e.get("release") or "")[:8]
        f["what"] = net_what(e.get("changes") or [])
        job = str(e.get("job") or "job")
        f["job"] = {"reconcile": "reconciliation", "backup": "backups"}.get(job, f"{job} job")
        f["job_node"] = {"reconcile": "plat:reconcile", "backup": "plat:backups"}.get(job, f"plat:{job}")
        f["ended"] = recovered(e)
        if e.get("event") == "deploy.succeeded" and str(e.get("reason") or "").startswith("rollback:"):
            kind, title = "rollback", "{app}/{env} went back to {release_short}"     # a person's rollback is a deploy too
        if kind == "action" and not e.get("app"):
            node = "plat:reconcile"
        out.append({"ts": t, "source": "events", "kind": kind, "nodes": [node.format_map(f)],
                    "title": title.format_map(f), "event": e.get("event")})
    # routes.refreshed and console sessions are bookkeeping, not changes; repeated deploys fold below
    return out


def fold_temporary(changes: list[dict], within: float = 6 * 3600) -> list[dict]:
    """For display only: a service created and deleted again within `within` (a test, a benchmark, a
    proof) is one line, "temporary service X (lived 7 min)", instead of two."""
    out: list[dict] = []
    open_: dict[str, dict] = {}
    for c in sorted(changes, key=lambda c: c["ts"]):
        if c.get("event") == "service.created":
            open_[c["nodes"][0]] = c
        elif c.get("event") == "service.deleted" and c["nodes"][0] in open_ \
                and c["ts"] - open_[c["nodes"][0]]["ts"] <= within:
            born = open_.pop(c["nodes"][0])
            out.remove(born)
            out.append({**c, "event": "service.temporary", "title":
                        f"temporary service {c['nodes'][0].split(':', 1)[-1]} (lived {age(born['ts'], c['ts'])})"})
            continue
        out.append(c)
    return out


def fold_churn(changes: list[dict], window: float = 3600) -> list[dict]:
    """For display only: consecutive same-kind changes on the same node within `window` of the first one
    become one entry with a count. Proofs and suspects use the unfolded ledger."""
    out: list[dict] = []
    for c in sorted(changes, key=lambda c: c["ts"]):
        last = out[-1] if out else None
        if last and last["kind"] == c["kind"] and last.get("event") == c.get("event") and last["nodes"] == c["nodes"] \
                and c["ts"] - last["first_ts"] <= window \
                and c["kind"] not in ("packages", "boot"):
            n = last["count"] + 1                 # keep the newest title (latest release), with the count
            first = last["first_ts"]
            last.clear(); last.update(c); last["count"] = n; last["first_ts"] = first
            last["title"] = f"{c['title']} (\u00d7{n})"
        else:
            out.append({**c, "count": 1, "first_ts": c["ts"]})
    return out


# --------------------------------------------------------------------------- dependency graph
def graph(f: dict) -> dict:
    """Nodes and edges from facts. An edge (src, dst, when, group): dst needs src, at time `when`.
    Edges sharing a group are alternatives: dst loses them only when all members are lost."""
    nodes: dict[str, dict] = {}
    edges: list[tuple[str, str, str, str | None]] = []

    def node(i, label, kind, state="ok", detail=""):
        nodes[i] = {"id": i, "label": label, "kind": kind, "state": state, "detail": detail}

    def edge(a, b, when="serving", group=None):
        if a in nodes and b in nodes:
            edges.append((a, b, when, group))

    disk = f.get("disk") or {}
    pct = disk.get("used_pct")
    node("host:disk", "Disk", "host", "degraded" if pct is not None and pct >= 90 else "ok",
         f"{pct:.0f}% used" if pct is not None else "")
    bp = f.get("boot") or {}
    node("host:boot", "Boot path", "host", "ok", f"kernel {bp.get('kernel') or '?'}")
    node("host:os", "Operating system", "host")
    node("host:docker", "Container engine", "host", "ok" if f.get("docker", True) else "down")
    node("net:host", "Host network and firewall", "network")
    fams, way_out = ((f.get("net") or {}).get(k) or {} for k in ("families", "outbound"))
    for fam, ok in fams.items():
        node(f"net:v{fam}", f"IPv{fam}", "network", "ok" if ok else "down")
        # the probe's answer is about the way out, over HTTPS and by name: a firewall, a proxy or a resolver can close it while
        # SSH and visitors come in as before. Up to 0.26 it read "IPv4 is down, taking down SSH access", over that SSH access
        node(f"out:v{fam}", f"Outbound HTTPS over IPv{fam}", "network", "ok" if way_out.get(fam, True) else "down")
        edge("net:host", f"net:v{fam}"); edge(f"net:v{fam}", f"out:v{fam}")
    node("edge:proxy", "Edge proxy", "edge", "ok" if f.get("proxy", True) else "down")
    tun = f.get("tunnel")
    if tun is not None:
        node("edge:tunnel", "Cloudflare Tunnel", "edge", "ok" if tun else "down")
        node("ext:cloudflare", "Cloudflare network", "external")
        edge("ext:cloudflare", "edge:tunnel")
        for fam in fams:        # a tunnel that is seen connected has its way out, whatever HTTPS says
            edge(f"net:v{fam}" if tun else f"out:v{fam}", "edge:tunnel", group="egress")
        edge("host:boot", "edge:tunnel", "on_restart")
    node("access:ssh", "SSH access", "access")
    for fam in fams:
        edge(f"net:v{fam}", "access:ssh", group="ssh")
    edge("host:boot", "access:ssh", "on_restart"); edge("host:os", "access:ssh", "on_restart")
    edge("host:disk", "host:docker"); edge("host:boot", "host:docker", "on_restart"); edge("host:os", "host:docker", "on_restart")
    edge("host:docker", "edge:proxy")

    for d in (f.get("net") or {}).get("deps") or []:
        if not isinstance(d, dict) or not d.get("host"):
            continue
        i = "ext:" + d["host"]
        node(i, d["host"], "external", "ok", d.get("why", ""))
        for fam in d.get("families") or []:
            edge(f"out:v{fam}", i, group="reach")
    gh = next((n for n in nodes if n.startswith("ext:github")), None)

    rec = f.get("reconcile") or {}
    node("plat:reconcile", "Reconciliation (GitOps)", "platform", "paused" if rec.get("paused") else "ok",
         "desired state from " + ("GitHub" if rec.get("remote") else "a repository on this host"))
    if rec.get("remote") and gh:
        edge(gh, "plat:reconcile", "on_deploy")
    edge("host:docker", "plat:reconcile", "on_deploy")
    bk = f.get("backup")
    if bk is None:        # the facts could not be read: say so, never guess "only on this host"
        node("plat:backups", "Backups", "platform", "unknown", "backup state could not be read")
        node("plat:keys", "Backup keys", "platform", "unknown", "backup state could not be read")
        bk = {}
    else:
        no_copy = bk.get("level") in ("none", "never")
        node("plat:backups", "Backups", "platform", "exposed" if no_copy else "ok" if bk.get("last_run_ok", True) else "degraded",
             ("none is configured" if bk.get("level") == "none" else "none was complete yet") if no_copy else
             "kept on " + ((f"another site ({bk['off_server_via']}, daily)" if bk.get("off_server_via") else "another site")
                            if bk.get("off_server") else "this host only"))
        # "exposed" is a standing risk (a tripwire), not an outage: it never counts as affected
        node("plat:keys", "Backup keys", "platform", "ok" if bk.get("keys_escrowed") else "exposed",
             "escrowed in a recovery kit" if bk.get("keys_escrowed") else "only on this host")
    edge("host:disk", "plat:backups"); edge("plat:keys", "plat:backups", "on_recovery")
    if bk.get("off_server"):
        r2 = next((n for n in nodes if "r2.cloudflarestorage" in n), None)
        if r2:
            edge(r2, "plat:backups")

    for w in f.get("watched") or []:      # sites hosted elsewhere that this server watches (platform.toml watch_hosts)
        node(f"site:{w['host']}", f"{w['host']} (hosted elsewhere)", "site", "ok" if w.get("ok") else "down",
             "; ".join(w.get("problems") or [])[:240])
    for s in f.get("services") or []:
        i = f"svc:{s['name']}"
        # stopped on purpose (pctl service stop) and bound by no live release: retired or parked, not an outage
        parked = s.get("stopped") and not s.get("used_by")
        node(i, f"{s.get('kind', 'service')} {s['name']}", "service",
             "ok" if s.get("running", True) else "stopped" if parked else "down", "stopped on purpose" if parked else "")
        edge("host:docker", i); edge("host:disk", i); edge("plat:backups", i, "on_recovery")
    for a in f.get("apps") or []:
        i = f"app:{a['app']}/{a['env']}"
        st = "down" if a.get("healthy") is False else "unknown" if a.get("healthy") is None else "ok"
        node(i, f"{a['app']}/{a['env']}", "app", st, f"release {str(a.get('release') or '')[:8]}")
        edge("host:docker", i); edge("edge:proxy", i); edge("plat:reconcile", i, "on_deploy")
        if a.get("hosts") and tun is not None:
            edge("edge:tunnel", i)
        for b in a.get("bindings") or []:
            edge(f"svc:{b}", i)
    for r in f.get("not_serving") or []:         # Git asks for it and nothing serves: never "serving normally" beside it
        node(f"app:{r['app']}/{r['env']}", f"{r['app']}/{r['env']}", "app", NOT_LIVE, str(r.get("said") or "")[:240])
    return {"nodes": nodes, "edges": edges}


def impact(g: dict, failed: set[str], when: tuple[str, ...] = ("serving",)) -> set[str]:
    """Every node that loses something it needs when `failed` fail, following edges of the given kinds."""
    down = set(failed)
    changed = True
    while changed:
        changed = False
        groups: dict[tuple[str, str], list[bool]] = {}
        for a, b, w, grp in g["edges"]:
            if w not in when or b in down:
                continue
            if grp:
                groups.setdefault((b, grp), []).append(a in down)
            elif a in down:
                down.add(b); changed = True
        for (b, _grp), members in groups.items():
            if b not in down and members and all(members):
                down.add(b); changed = True
    return down - set(failed)


def upstream(g: dict, node: str, when: tuple[str, ...] = ("serving",)) -> dict[str, int]:
    """Ancestors of `node` through edges of the given kinds, with their distance."""
    dist = {node: 0}
    frontier = [node]
    while frontier:
        nxt = []
        for n in frontier:
            for a, b, w, _g in g["edges"]:
                if b == n and w in when and a not in dist:
                    dist[a] = dist[n] + 1; nxt.append(a)
        frontier = nxt
    return dist


LOOK = {"high": "Look first at what changed just before", "medium": "The nearest change before it", "low": "The last change before it, long ago or far from it"}


def confidence(distance: int, before_s: float) -> str:
    """How much a suspect deserves attention: graph distance and time before the onset, nothing else."""
    if distance <= 1 and before_s <= 3600:
        return "high"
    return "medium" if distance <= 2 and before_s <= 12 * 3600 else "low"


def causes(g: dict, ledger: list[dict], node: str, onset: float, window: float = 2 * DAY,
           cleared: list | None = None, booted: float | None = None) -> list[dict]:
    """Changes upstream of `node` in the window before `onset`, nearest in the graph and in time first.
    Only dependencies of a running system count: `serving` edges, and `on_restart` edges for changes made
    before the last boot (a kernel upgrade matters once it has booted). Recovery and deploy-time edges do
    not explain an outage. Changes in the same window that are not upstream go to `cleared` (shown, so
    nobody re-checks them)."""
    live = upstream(g, node)
    restart = upstream(g, node, ("serving", "on_restart"))
    out = []
    for c in ledger:
        if not (onset - window <= c["ts"] <= onset + 60):
            continue
        up = restart if booted and c["ts"] < booted else live
        hit = [n for n in c["nodes"] if n in up]
        if hit:
            d = min(up[n] for n in hit)
            b = round(onset - c["ts"])
            out.append({**c, "distance": d, "before_s": b, "confidence": confidence(d, b)})
        elif cleared is not None:
            cleared.append(c)
    out.sort(key=lambda c: (c["distance"], c["before_s"]))
    return out[:5]


FAIL_EVENTS = {"external.down": "site:{host}", "edge.down": "edge:proxy", "door.closed": "edge:tunnel", "watchdog.giveup": "app:{app}/{env}", "deploy.failed": "app:{app}/{env}",
               "boot.app_failed": "app:{app}/{env}",
               "watchdog.revive_refused": "app:{app}/{env}", "watchdog.revive_failed": "app:{app}/{env}",
               "rollback.held": "app:{app}/{env}", "rollback.failed": "app:{app}/{env}", "app.unreached": "app:{app}/{env}",
               "backup.failed": "plat:backups", "backup.incomplete": "plat:backups", "service.failed": "svc:{service}"}
OK_EVENTS = {"external.up": "site:{host}", "edge.up": "edge:proxy", "door.open": "edge:tunnel", "watchdog.revived": "app:{app}/{env}", "deploy.succeeded": "app:{app}/{env}",
             "deploy.recovered": "app:{app}/{env}", "rollback.auto": "app:{app}/{env}", "app.reached": "app:{app}/{env}",
             "backup.succeeded": "plat:backups"}


def onsets(events: list[dict]) -> dict[str, float]:
    """When each component's current trouble began: its first failure event since its last success event."""
    on: dict[str, float] = {}
    for e in sorted((e for e in events if ts(e.get("ts"))), key=lambda e: ts(e["ts"])):
        ev = e.get("event", "")
        f = _Blank({k: v for k, v in e.items() if isinstance(v, (str, int, float))})
        them = [f"app:{k}" for k in e["apps"]] if isinstance(e.get("apps"), list) else None             # one event about several (reach.py)
        if ev in FAIL_EVENTS:
            for n in them or [FAIL_EVENTS[ev].format_map(f)]:
                on.setdefault(n, ts(e["ts"]))
        elif ev in OK_EVENTS:
            for n in them or [OK_EVENTS[ev].format_map(f)]:
                on.pop(n, None)
        elif ev == "network.degraded":
            m = re.search(r"IPv([46])", str(e.get("title", "")))
            for n in (f"net:v{m[1]}", f"out:v{m[1]}") if m else ():
                on.setdefault(n, ts(e["ts"]))
        elif ev == "network.recovered":
            m = re.search(r"IPv([46])", str(e.get("title", "")))        # up to 0.26 it did not say which
            for v in m[1] if m else "46":
                on.pop(f"net:v{v}", None); on.pop(f"out:v{v}", None)
    return on


# --------------------------------------------------------------------------- tripwires and proofs
BOOT_NODES = {"host:boot", "host:os", "host:docker", "access:ssh", "net:host", "edge:tunnel"}


def tripwire(tid, trigger, sev, title, why, disarm, consequence=(), owner=False, runbook=None, act=True) -> dict:
    """act=False: worth knowing, nothing to do (it never becomes an action)."""
    return {"id": tid, "trigger": trigger, "severity": sev, "title": title, "why": why, "disarm": disarm,
            "consequence": sorted(consequence), "owner": owner, "runbook": runbook, "act": act}


def proofs_and_tripwires(f: dict, g: dict, ledger: list[dict], now: float) -> tuple[list[dict], list[dict]]:
    proofs, trips = [], []
    names = {k: v["label"] for k, v in g["nodes"].items()}
    lab = lambda ids: [names.get(i, i) for i in ids]   # noqa: E731

    # 1. the next reboot
    boot = f.get("boot") or {}
    booted = ts(boot.get("booted_at"))
    debt = [c for c in ledger if booted and c["ts"] > booted and set(c["nodes"]) & BOOT_NODES and c["kind"] != "boot"]
    pk = [p for c in debt if c["kind"] == "packages" for p in c.get("packages", []) if pkg_node(p["pkg"]) == "host:boot"]
    proofs.append({"id": "reboot", "question": "Will the next reboot come back?", "proof": "last successful boot",
                   "proven_at": iso(booted), "proof_age": age(booted, now), "debt": len(debt),
                   "debt_items": [c["title"] for c in debt][-6:], "debt_ts": [iso(c["ts"]) for c in debt][-6:],
                   "verdict": ("proven by the last boot, nothing boot-relevant changed since" if booted and not debt else
                               f"last proven {age(booted, now)} ago; {len(debt)} boot-relevant change{'' if len(debt) == 1 else 's'} since" if booted else
                               "no boot recorded")})
    if boot.get("reboot_required"):
        trips.append(tripwire("kernel-unbooted", "reboot", "medium",
                              "The next reboot starts software this machine has never booted",
                              "a reboot is pending for: " + ", ".join(sorted(set(boot.get("reboot_pkgs") or [])) or ["updated packages"])[:200],
                              "reboot in a planned window with the provider's console open, then confirm services return",
                              lab(impact(g, {"host:boot"}, ("serving", "on_restart"))), owner=True,
                              runbook="docs/runbooks/patching.md"))
    elif pk:
        trips.append(tripwire("boot-debt", "reboot", "low", "Boot software changed since the last boot",
                              ", ".join(sorted({p['pkg'] + ' ' + p['to'] for p in pk}))[:200],
                              "reboot in a planned window to turn this into a proof", owner=True,
                              runbook="docs/runbooks/patching.md"))
    for bf in boot.get("findings") or []:
        # it boots; correcting it is the owner's choice with the console open, so it is never a to-do
        trips.append(tripwire("boot-path", "a partitioning change or a GRUB update", bf.get("severity", "low"),
                              bf["title"], bf.get("detail", ""), bf.get("next", ""), owner=True,
                              runbook="docs/runbooks/grub-boot.md", act=False))

    # 2. restoring each database
    for s in f.get("services") or []:
        i = f"svc:{s['name']}"
        dr = s.get("last_drill") or {}
        t = ts(dr.get("ts")) if dr.get("ok") else None
        users = [b for a, b, w, _ in g["edges"] if a == i]
        since = [c for c in ledger if t and c["ts"] > t and (set(c["nodes"]) & set(users + [i])) and c["kind"] in ("deploy", "service")]
        proofs.append({"id": f"restore:{s['name']}", "question": f"Can {s['name']} be restored?", "proof": "restore drill",
                       "proven_at": iso(t), "proof_age": age(t, now), "debt": len(since),
                       "debt_items": [c["title"] for c in since][-6:], "debt_ts": [iso(c["ts"]) for c in since][-6:],
                       "verdict": ("never proven: no successful drill" if not t else
                                   f"proven {age(t, now)} ago" + (f"; {len(since)} deploy{'' if len(since) == 1 else 's'} of its apps since may have changed the schema" if since else ""))})
        if not t or now - t > 30 * DAY or len(since) >= 3:
            trips.append(tripwire(f"drill-{s['name']}", "a restore", "medium" if not t else "low",
                                  f"Restore of {s['name']} is {'unproven' if not t else 'proven against an older state'}",
                                  "no successful drill" if not t else f"last drill {age(t, now)} ago, {len(since)} deploys since",
                                  f"pctl service drill {s['name']}", lab(users)))

    # 3. losing the host. A server that waits to take over has nothing of its own: what is backed up is the other one
    waits = f.get("standby") is not None
    known = f.get("backup") is not None and not waits
    bk = f.get("backup") or {}
    drill = bk.get("drill") or {}
    dt_ = ts(drill.get("ts")) if drill.get("ok") else None
    proofs.append({"id": "host-loss", "question": "Can everything be rebuilt if this server is lost?",
                   "proof": "recovery drill from the backups", "proven_at": iso(dt_), "proof_age": age(dt_, now),
                   "debt": 0, "debt_items": [], "debt_ts": [], "ok": waits or bool(bk.get("off_server") and bk.get("keys_escrowed")),
                   "verdict": "nothing here is its own: it holds a copy of the server it waits for" if waits else (bk.get("verdict") or "unknown")})
    if not known and not waits:
        trips.append(tripwire("backup-unknown", "any loss of data", "medium", "Backup state could not be read",
                              "the backup status or recovery overview failed while this briefing was computed",
                              "pctl backup status", lab(n for n in g["nodes"] if n.startswith(("svc:", "app:")))))
    if known and bk.get("level") in ("none", "never"):       # it said "only on this server" about backups that did not exist
        trips.append(tripwire("backups-none", "loss of this server, or of one file", "high" if bk.get("severity") == "high" else "medium",
                              "No backup of this server exists", "; ".join([bk.get("said") or "", *(bk.get("why") or [])]),
                              "set a backup target, then: pctl backup run" if bk.get("level") == "none" else "pctl backup run",
                              lab(n for n in g["nodes"] if n.startswith(("svc:", "app:"))), owner=True,
                              runbook="docs/runbooks/backup-restore.md"))
    elif known and not bk.get("off_server"):
        trips.append(tripwire("backups-local", "loss of this server (disk, provider, compromise)", "high",
                              "Backups exist only on this server",
                              "the backup repository is on this host: one failure takes the data and its backups",
                              "connect off-site storage (R2) and run a backup there",
                              lab(n for n in g["nodes"] if n.startswith(("svc:", "app:"))), owner=True,
                              runbook="docs/runbooks/backup-restore.md"))
    if known and not bk.get("keys_escrowed") and bk.get("level") != "none":
        trips.append(tripwire("keys-local", "loss of this server", "high", "Backup keys exist only on this server",
                              "without the keys, off-site backups cannot be decrypted",
                              "pctl recovery-kit --to <your age public key>, store it off the server", owner=True))

    # 4. single-path dependencies: lose one address family, lose these
    fams = (f.get("net") or {}).get("families") or {}
    base = down_now(g)
    gone = base | impact(g, base, ("serving",))
    if len(fams) > 1:
        for fam in fams:
            if f"net:v{fam}" in gone:          # already lost: an outage, shown under "affected"
                continue
            lost = impact(g, {f"net:v{fam}"} | base, ("serving",)) - gone
            ext = [n for n in lost if n.startswith("ext:")]
            if ext:
                latent = impact(g, {f"net:v{fam}"} | set(ext) | base, ("serving", "on_deploy")) - gone
                trips.append(tripwire(f"only-v{fam}", f"loss of IPv{fam}", "low",
                                      f"{len(ext)} dependenc{'y' if len(ext) == 1 else 'ies'} reachable over IPv{fam} only",
                                      ", ".join(sorted(names[e] for e in ext)),
                                      "nothing to do unless IPv" + fam + " is unreliable here; the provider publishes no "
                                      "IPv6 address for these, so they cannot fail over",
                                      lab(n for n in latent if not n.startswith(("ext:", "net:", "out:"))), act=False))

    # 5. capacity over time
    d = f.get("disk") or {}
    if d.get("days_to_full") is not None and d["days_to_full"] < 60:
        import samples
        trips.append(tripwire("disk-fill", in_days(d["days_to_full"]), samples.pressing(d) or "low",
                              "The disk fills at the current rate", f"{d.get('used_pct', 0):.0f}% used, growing "
                              f"{d.get('slope_per_day', 0) / 1e9:.1f} GB/day: {d['limit_pct']}% {in_days(d['days_to_limit'])} ({d['confidence']} confidence)",
                              "pctl build cache and pctl image-gc say what they can free; du -xhd2 /var | sort -h | tail shows what grows",
                              lab(impact(g, {"host:disk"} | base) - gone)))

    # 6. getting in
    acc = f.get("access") or {}
    if acc and not acc.get("keys") and acc.get("password_login"):
        trips.append(tripwire("access-one-path", "the root password stops working (changed, or your address banned)",
                              "low", "Administrative access has one path: the root password",
                              "no SSH key is installed for root", "install your key (stage A); passwords keep working",
                              owner=True, runbook="docs/runbooks/ssh-access.md"))
    trips.sort(key=lambda t: (SEV.get(t["severity"], 5), t["id"]))
    return proofs, trips


# --------------------------------------------------------------------------- what-if
SCENARIOS = [
    ("ipv4", "IPv4 is lost", lambda g: {"net:v4"}),
    ("ipv6", "IPv6 is lost", lambda g: {"net:v6"}),
    ("cloudflare", "Cloudflare is unreachable", lambda g: {n for n in g["nodes"] if n.startswith("ext:") and
                                                           ("cloudflare" in n)}),
    ("github", "GitHub is unreachable", lambda g: {n for n in g["nodes"] if n.startswith("ext:github")}),
    ("docker", "the container engine stops", lambda g: {"host:docker"}),
    ("disk", "the disk fills up", lambda g: {"host:disk"}),
]


def down_now(g: dict) -> set[str]:
    """Nodes that have failed. Only these propagate: degraded and unknown are not failures."""
    return {n for n, v in g["nodes"].items() if v["state"] == "down"}


def what_if(g: dict) -> list[dict]:
    """Each scenario on top of what is already down: only what it adds is reported."""
    names = {k: v["label"] for k, v in g["nodes"].items()}
    base = down_now(g)
    gone_now = base | impact(g, base, ("serving",))
    gone_later = base | impact(g, base, ("serving", "on_deploy", "on_restart", "on_recovery"))
    out = []
    for sid, title, pick in SCENARIOS:
        start = {n for n in pick(g) if n in g["nodes"]} - gone_now
        if not start:
            continue
        now_ = impact(g, start | base, ("serving",)) - gone_now
        later = impact(g, start | base, ("serving", "on_deploy", "on_restart", "on_recovery")) - gone_later - now_
        apps = [n for n in g["nodes"] if n.startswith("app:")]
        keeps = [names[a] for a in apps if a not in now_ and a not in start and a not in gone_now]
        out.append({"id": sid, "if": title,
                    "stops_now": sorted(names[n] for n in now_ if not n.startswith(("ext:", "out:"))),
                    "unreachable": sorted(names[n] for n in now_ | start if n.startswith("ext:")),
                    "waits": sorted(names[n] for n in later if not n.startswith("ext:")),
                    "keeps_serving": sorted(keeps)})
    return out


# --------------------------------------------------------------------------- the briefing
NOT_LIVE = "not live"            # an environment Git asks for that no release serves yet: no outage, and not fine either
STATE_RANK = {"down": 0, "degraded": 1, NOT_LIVE: 2}


def _join(xs: list[str]) -> str:
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def build(f: dict, now: float | None = None, since: float | None = None) -> dict:
    now = now or time.time()
    since = since or now - DAY
    g = graph(f)
    names = {k: v["label"] for k, v in g["nodes"].items()}
    for fi in f.get("findings") or []:      # a high finding on a running app degrades it (never "is ok")
        n = f"app:{fi.get('subject')}"
        if SEV.get(fi.get("severity"), 5) <= 1 and n in g["nodes"] and g["nodes"][n]["state"] == "ok":
            g["nodes"][n].update(state="degraded", detail=str(fi.get("title") or "")[:200])
    raw = fold_packages(f.get("packages") or []) + event_changes(f.get("events") or [])
    raw.sort(key=lambda c: c["ts"])
    proofs, trips = proofs_and_tripwires(f, g, raw, now)
    booted = ts((f.get("boot") or {}).get("booted_at"))
    started = onsets(f.get("events") or [])

    # what is affected. Only failures propagate, and they propagate together: with IPv4 and IPv6 both down
    # the tunnel is lost although neither alone takes it. Each failure is credited with what it adds.
    base = down_now(g)
    gone_now = impact(g, base, ("serving",))
    bad = {n for n, v in g["nodes"].items() if v["state"] in STATE_RANK}
    affected = []
    for n in bad:
        v = g["nodes"][n]
        if v["state"] == "down":
            others = base - {n}
            now_ = impact(g, base, ("serving",)) - impact(g, others, ("serving",)) - base
            later = (impact(g, base, ("serving", "on_deploy", "on_restart", "on_recovery"))
                     - impact(g, others, ("serving", "on_deploy", "on_restart", "on_recovery")) - base - now_)
            at_risk: set[str] = set()
        else:            # degraded still works: nothing is lost through it yet
            now_, later = set(), set()
            at_risk = impact(g, {n} | base, ("serving",)) - gone_now - base
        onset = started.get(n)
        clr: list = []
        sus = causes(g, raw, n, onset or now, cleared=clr, booted=booted) if v["kind"] != "site" and v["state"] != NOT_LIVE else []
        if not sus and v["kind"] != "site" and v["state"] != NOT_LIVE:   # nothing in the window: name the last upstream
            # change, if any (an environment that is not live says its own reason)
            live = upstream(g, n)
            last = next((c for c in reversed(raw) if c["ts"] <= (onset or now) + 60 and set(c["nodes"]) & set(live)), None)
            if last:
                sus = [{**last, "distance": min(live[x] for x in last["nodes"] if x in live),
                        "before_s": round((onset or now) - last["ts"]), "confidence": "low"}]
        root = not (n in impact(g, base - {n}, ("serving",)))
        affected.append({"node": n, "label": names[n], "state": v["state"], "detail": v["detail"], "kind": v["kind"],
                         "root": root, "since": iso(onset), "onset_known": onset is not None,
                         "takes_down": sorted(names[x] for x in now_), "blocks_later": sorted(names[x] for x in later),
                         "at_risk": sorted(names[x] for x in at_risk),
                         "suspects": [{"title": c["title"], "ts": iso(c["ts"]), "distance": c["distance"],
                                       "before": age(c["ts"], onset or now), "confidence": c["confidence"]} for c in sus],
                         "cleared": {"count": len(clr), "why": "not upstream of it in the dependency graph",
                                     "examples": [c["title"] for c in clr[-3:]]}})
    # own components first; outages before degradation; root failures before their consequences; then the
    # failures that take the most apps with them, an app's own failure counting as one
    def rank(a):
        apps_hit = sum(1 for x in a["takes_down"] if x in {names[k] for k in names if k.startswith("app:")})
        return (a["kind"] == "site", STATE_RANK[a["state"]], not a["root"], -(apps_hit + (a["kind"] == "app")), a["label"])
    affected.sort(key=rank)

    ledger = fold_churn(fold_temporary(raw))
    changed = [c for c in ledger if c["ts"] >= since]
    changed.sort(key=lambda c: c["ts"], reverse=True)

    own = [a for a in affected if a["kind"] != "site"]
    sites = [a for a in affected if a["kind"] == "site"]
    actions = []
    for t in [t for t in trips if t["act"]][:3]:
        actions.append({"do": t["disarm"], "because": t["title"], "owner": t["owner"], "runbook": t["runbook"]})
    # a down site with an owner's plan (platform.toml watch_plans) gets that plan as its action, never a
    # generic "restore it where it is hosted" the owner has decided against; the others get one action per
    # kind of problem, naming every host it covers: no DNS record, or whoever hosts them
    def hosts(xs):
        n = [a["label"].split(" ")[0] for a in xs]
        return n[0] if len(n) == 1 else ", ".join(n[:-1]) + " and " + n[-1]
    plan_of = {f"site:{w['host']}": w.get("plan") for w in f.get("watched") or [] if w.get("plan")}
    planned: dict[str, list] = {}
    for a in sites:
        if plan_of.get(a["node"]):
            planned.setdefault(plan_of[a["node"]], []).append(a)
    unplanned = [a for a in sites if not plan_of.get(a["node"])]
    unresolved = [a for a in unplanned if "does not resolve" in (a["detail"] or "")]
    hosted = [a for a in unplanned if a not in unresolved]
    if unresolved:
        actions.insert(0, {"do": f"give {hosts(unresolved)} a DNS record where {'its' if len(unresolved) == 1 else 'their'}"
                                 " DNS is managed",
                           "because": unresolved[0]["detail"][:200], "owner": True, "runbook": None})
    if hosted:
        actions.insert(0, {"do": f"restore {hosts(hosted)} where {'it is' if len(hosted) == 1 else 'they are'} hosted",
                           "because": (hosted[0]["detail"] or "a watched site is down")[:200], "owner": True, "runbook": None})
    for plan, xs in reversed(list(planned.items())):
        actions.insert(0, {"do": plan, "because": f"{hosts(xs)} {'is' if len(xs) == 1 else 'are'} down; this is your plan "
                                                  f"for {'it' if len(xs) == 1 else 'them'}", "owner": True, "runbook": None})
    for a in reversed([a for a in own if a["root"]][:3]):
        why = a["detail"] if a["state"] != "down" and a["detail"] else a["state"]
        actions.insert(0, {"do": f"look at {a['label']}" + (f": suspect {a['suspects'][0]['title']}" if a["suspects"] else ""),
                           "because": f"{a['label']} is {why}"[:200], "owner": False, "runbook": "docs/runbooks/incident.md"})

    caveats = list(f.get("unread") or [])
    risk = (f" Main risk{' here' if sites else ''}, on {trips[0]['trigger']}: "
            f"{trips[0]['title'][0].lower() + trips[0]['title'][1:]}.") if trips else ""
    down_roots = [a for a in own if a["state"] == "down" and a["root"]]
    if down_roots:
        lead = [a["label"] for a in down_roots[:3]] + ([f"{len(down_roots) - 3} more"] if len(down_roots) > 3 else [])
        roots = {a["node"] for a in down_roots}     # apps first: they are what visitors see
        lost = [names[x] for x in sorted((x for x in gone_now if not x.startswith("ext:") and x not in roots),
                                         key=lambda x: (not x.startswith("app:"), names[x]))]
        a = down_roots[0]
        head = f"{_join(lead)} {'is' if len(lead) == 1 else 'are'} down" + \
               (f", taking down {', '.join(lost[:3])}" + (f" and {len(lost) - 3} more" if len(lost) > 3 else "") if lost else "")
        if a["suspects"]:
            sp = a["suspects"][0]
            # nearness is all that is known: a change to look at, never "the cause" (docs/situation.md)
            head += f". {LOOK[sp['confidence']]}: {sp['title']} ({sp['before']} before)."
        else:
            head += ". No recorded change upstream explains it: look outside (provider, network, dependency)."
    elif own:
        head = f"Serving, with {_join([a['label'] + ' ' + a['state'] for a in own[:3]])}" + \
               (f" ({own[0]['detail']})" if own[0]["detail"] else "") + "."
    elif caveats:
        head = f"No failure seen, but {_join(caveats)} could not be read."
    elif f.get("standby") is not None:
        import standbyrole
        head = standbyrole.headline(f["standby"], now)
    elif not any(n.startswith("app:") for n in g["nodes"]):        # nothing deployed: "serving" would be a claim
        head = "Ready for a first app: the platform runs, nothing is deployed yet." if not sites else \
            "This server has no app deployed yet."
    else:
        head = "This server is serving normally." if sites else "Serving normally."
    if sites:
        head += f" Watched elsewhere: {len(sites)} site{'s' if len(sites) != 1 else ''} down ({sites[0]['detail'] or sites[0]['label']})."
    if not down_roots:
        head += risk
    if caveats and (own or down_roots):
        head += f" Not read: {_join(caveats)}."
    return {"ts": iso(now), "headline": head, "caveats": caveats,
            "changed": [{"ts": iso(c["ts"]), "title": c["title"], "kind": c["kind"], "count": c["count"],
                         "nodes": [names.get(n, n.split(":", 1)[-1]) for n in c["nodes"]]}
                        for c in changed[:12]],
            "changed_total": sum(c["count"] for c in changed),
            "affected": affected, "next": trips, "actions": actions[:5], "recover": proofs, "what_if": what_if(g),
            "graph": {"nodes": list(g["nodes"].values()),
                      "edges": [{"from": a, "to": b, "when": w, "group": grp} for a, b, w, grp in g["edges"]]}}


# --------------------------------------------------------------------------- facts from this host
def _disk(ctx, now: float, f: dict) -> None:
    """How full the disk is, and how fast it fills by the minutely samples. A new server has none yet."""
    import contextlib
    import shutil

    import samples
    du = shutil.disk_usage("/")
    f["disk"] = {"used_pct": 100 * du.used / du.total}
    if not samples.db_path(ctx).exists():
        return
    with contextlib.closing(samples.open_ro(ctx)) as db:     # root's own directory, the broker reads it
        f["disk"].update(samples.growth(db, "disk_used", du.total, now))


def collect(p, ctx) -> dict:
    """Gathers facts through the pctl module `p`. Needs root (sshd -T, passwd -S, the disk); callers
    without privileges must use the cache instead."""
    import shutil
    import subprocess

    import aside
    unread: list[str] = []          # facts that could not be read: the briefing says so instead of guessing

    def part(name: str):
        return aside.part(p, ctx, name, unread)
    now = time.time()
    f: dict = {"now": now, "unread": unread}
    with part("the last boot"):
        up = float(safefs.read_text(Path("/proc/uptime")).split()[0])
        f["boot"] = {"booted_at": now - up, "kernel": os.uname().release,
                     "reboot_required": os.path.exists("/run/reboot-required"),
                     "reboot_pkgs": safefs.read_text(Path("/run/reboot-required.pkgs")).split()
                     if os.path.exists("/run/reboot-required.pkgs") else []}
        bpf = p.read_json(ctx.state / "boot.json", None)
        if bpf:
            import bootpath
            f["boot"]["findings"] = bootpath.findings(bpf)
    f["packages"] = read_dpkg(now - 40 * DAY)
    f["events"] = p.read_events(ctx, 3000)
    with part("the container engine"):
        f["docker"] = subprocess.run(["systemctl", "is-active", "-q", "docker"], timeout=5).returncode == 0
    st: dict = {}
    with part("app state"):
        st = p.status(ctx)
    if not st:                # e.g. the container engine is down: the apps still exist, their health is unknown
        with part("the list of apps"):
            st = {"apps": [{"app": a, "env": e, "release": (ctx.active(a, e) or {}).get("release"), "containers": None}
                           for a, e in p.all_active(ctx)], "proxy": f.get("docker", True)}
    if st.get("docker") is False:                   # systemd calls a daemon that hangs "active"
        f["docker"] = False
    f["proxy"] = bool(st.get("proxy", True))
    f["reconcile"] = {"paused": False}
    with part("whether deploys are paused"):
        f["reconcile"]["paused"] = "reconcile" in p.automation_paused(ctx)
    with part("where the desired state is"):
        f["reconcile"]["remote"] = p.gitops_status(ctx)["repo"]["kind"] == "remote"
    routes: dict = {}
    with part("the routes"):
        routes = p.routes_table(ctx)
    binds: dict[str, list[str]] = {}
    with part("the databases"):
        import services as svc
        for s in svc.all_services(ctx):
            for u in svc.bound_apps(ctx, s["name"], p):
                binds.setdefault(u, []).append(s["name"])
        users = {}
        for u, names in binds.items():
            for n in names:
                users.setdefault(n, []).append(u)
        f["services"] = [{"name": s["name"], "kind": s.get("kind"), "last_drill": s.get("last_drill"),
                          "running": p.container_running(f"paas-svc-{s['name']}"),
                          "stopped": bool(s.get("stopped")), "used_by": sorted(users.get(s["name"], []))}
                         for s in svc.all_services(ctx)]
    if st.get("docker") is False and "app state" not in unread:
        unread.append("app state")

    def health(a):
        cs = a.get("containers")
        if cs is None or st.get("docker") is False:
            return None
        return bool(cs) and not any(c.get("health") == "unhealthy" or c.get("state") not in ("running", None) for c in cs)
    f["apps"] = [{"app": a["app"], "env": a["env"], "release": a.get("release"),
                  "hosts": a.get("hosts") or (routes.get(f"{a['app']}/{a['env']}") or {}).get("hosts") or [],
                  "healthy": health(a), "bindings": binds.get(f"{a['app']}/{a['env']}", [])} for a in st.get("apps", [])]
    f["not_serving"] = [{"app": r["app"], "env": r["env"], "said": r["said"]} for r in st.get("not_serving") or []]
    with part("backup state"):
        bk = p.backup_status(ctx)
        ro = p.recovery_overview(ctx)
        f["backup"] = {"off_server": (bk.get("target") or {}).get("where") == "off-server" or bool(bk.get("offsite_copy")),
                       "off_server_via": (bk.get("offsite_copy") or {}).get("where"),
                       "keys_escrowed": bk.get("keys_escrowed"), "last_run_ok": (bk.get("last_run") or {}).get("ok", True),
                       "drill": bk.get("last_drill"), "verdict": ro.get("verdict"),
                       **{k: (bk.get("safety") or {}).get(k) for k in ("level", "severity", "said", "why")}}
    with part("its part in a pair of servers"):
        import standbycare
        pair = standbycare.role(p, ctx)
        f["standby"] = (pair.get("standby") or {}) if pair.get("waiting") else None
    with part("the sites watched elsewhere"):
        ext = p.read_json(ctx.state / "external.json", {}) or {}
        hosted = {h for r in routes.values() for h in r.get("hosts") or []} | \
                 {h for a in st.get("apps", []) for h in a.get("hosts") or []}
        plans = ctx.p.get("watch_plans") or {}       # platform.toml [platform.watch_plans]: host = "owner's plan"
        # a site hosted elsewhere is one the owner declared (platform.toml watch_hosts); a result for a host whose
        # route was just removed (a merged preview) is a leftover of the last outside check, not a site that is down
        declared = {str(h).lower() for h in ctx.p.get("watch_hosts") or []}
        f["watched"] = [{"host": r["host"], "ok": bool(r.get("ok")), "problems": r.get("problems") or [],
                         "plan": str(plans.get(r["host"]) or "")[:200] or None}
                        for r in ext.get("results") or []
                        if r.get("host") and r.get("host") not in hosted and r["host"].lower() in declared]
    with part("network state"):
        n = p.read_json(ctx.state / "network.json", {}) or {}
        probe = (n.get("probe") or {}).get("families") or {}
        # every family with a global address counts: one that is configured but not up is down, not absent
        fam = {k: bool(v.get("up")) for k, v in ((n.get("snapshot") or {}).get("families") or {}).items()
               if any(x.get("global") for x in v.get("addresses") or [])}
        f["net"] = {"families": {**{k: True for k in probe}, **fam}, "deps": (n.get("probe") or {}).get("dependencies") or [],
                    "outbound": {k: bool((v.get("https") or {}).get("ok", True)) for k, v in probe.items()}}
    with part("the tunnel"):
        # a tunnel exists only once the platform domain is set up; until then there is no tunnel node
        import doors
        f["tunnel"] = subprocess.run(["systemctl", "is-active", "-q", "paas-tunnel.service"], timeout=5).returncode == 0 \
            and not doors.closed(p, ctx, "tunnel") if (p.edge_state(ctx) or {}).get("domain") else None
    with part("the disk"):
        _disk(ctx, now, f)
    with part("administrative access"):
        t = subprocess.run(["sshd", "-T"], capture_output=True, text=True, timeout=10).stdout if shutil.which("sshd") else ""
        pw = re.search(r"^passwordauthentication (\w+)", t, re.M)
        # the console runs with ProtectHome=yes and cannot see /root: signer_key_facts answers from the cache root
        # refreshes, and None (unknown) is never read as "no key"
        keys = p.signer_key_facts(ctx).get("authorized_keys")
        if keys is not None:
            f["access"] = {"password_login": bool(pw and pw[1] == "yes"), "keys": int(keys)}
    with part("the doctor's findings"):
        f["findings"] = [{"severity": x.get("severity"), "title": x.get("title"), "subject": x.get("subject")}
                         for x in p.doctor_findings(ctx, st or None, fast=True)]
    return f


def cached(p, ctx, max_age: float = 900) -> dict:
    """What the broker serves: the briefing a privileged run wrote, or a note that it is pending."""
    path = readmodels.cache_file(ctx, "situation")
    with __import__("contextlib").suppress(OSError, ValueError):
        d = safefs.load_json(path)
        a = max(0.0, time.time() - path.stat().st_mtime)      # never negative after a clock step
        if a <= max_age:
            return {**d, "age_s": round(a)}
    return {"pending": True, "headline": "The situation is being computed; it refreshes with the metrics timer."}


def refresh(p, ctx) -> dict:
    s = build(collect(p, ctx))
    path = readmodels.cache_file(ctx, "situation")
    path.parent.mkdir(parents=True, exist_ok=True)
    p.write_atomic(path, json.dumps(s))
    return s
