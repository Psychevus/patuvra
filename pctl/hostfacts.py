"""What this machine and its network really are: its other workloads, what changed on it, the way a request takes, how ready it is."""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path

import clock
import safefs
from product import host_script

TEST_TLDS = (".test", ".local", ".internal", ".invalid", ".example", ".localhost")


def watched_hosts(p, ctx) -> list[str]:
    """Routed hostnames on real domains, plus platform.toml `watch_hosts` (sites hosted elsewhere). A preview is
    private (its gate answers 401 to anyone without the pass) and lives for days: the release's own checks cover
    it, so it is never watched from outside and never reported as a site that stopped working for visitors."""
    hosts = {h for key, r in p.routes_from_state(ctx).items()
             if not p.PREVIEW_RE.match(key.split("/", 1)[-1]) and not r.get("gate")    # private = true: the same
             for h in r.get("hosts", []) if not h.startswith("*.")}
    hosts |= set(ctx.p.get("watch_hosts") or [])
    return sorted(h.lower() for h in hosts if not h.lower().endswith(TEST_TLDS))


def watch_paths(p, ctx) -> dict:
    """Host -> what the outside check fetches there: the running release's watch_path (a file host answers
    nothing useful at /), else /."""
    out = {}
    for key, r in p.routes_from_state(ctx).items():              # the names it answers on, not all that it asks for
        spec = p.stored_spec(ctx, *key.split("/", 1), r["release"])
        wp = ((spec or {}).get("meta") or {}).get("watch_path")
        if wp and p.WATCH_PATH_RE.fullmatch(wp):
            out.update({h.lower(): wp for h in r["hosts"]})
    return out


def external_watch(p, ctx, max_age: int = 600, force: bool = False) -> dict:
    """Outside-in check of every watched hostname (pctl/watch.py), at most every max_age seconds
    (the metrics timer calls it every minute). Results: /var/lib/paas/external.json."""
    import watch
    path = ctx.state / "external.json"
    prev = p.read_json(path, {}) or {}
    if not force and clock.within(prev.get("epoch"), max_age, p.now()):
        return prev
    hosts = watched_hosts(p, ctx)
    results = watch.check_all(hosts, paths=watch_paths(p, ctx)) if hosts else []
    gate = None
    with contextlib.suppress(Exception):                # Bridge's own web sign-in, when it is set up
        import weblogin as wl
        wst = wl.load()
        if wl.ready(wst):
            gate = watch.login_gate(wl.host(wst))
    out = {"epoch": p.now(), "ts": p.iso(), "results": results, "web_signin": gate}
    p.write_atomic(path, json.dumps(out, indent=1))
    was = {r["host"]: r.get("ok") for r in prev.get("results", [])}
    for r in results:                                   # alert on transitions only
        if was.get(r["host"], True) and not r.get("ok"):
            ctx.event("external.down", host=r["host"], problems=r["problems"][:3])
        elif was.get(r["host"]) is False and r.get("ok"):
            ctx.event("external.up", host=r["host"])
    was_gate = (prev.get("web_signin") or {}).get("ok")
    if gate and was_gate is not False and not gate["ok"]:
        ctx.event("external.down", host=gate["host"], problems=gate["problems"][:3])
    elif gate and was_gate is False and gate["ok"]:
        ctx.event("external.up", host=gate["host"])
    return out


def network_fingerprint(snap: dict) -> dict:
    """What identifies the host's network configuration (addresses, prefixes, gateways, uplinks)."""
    return {f: {"addresses": sorted(f"{a['addr']}/{a['prefixlen']}" for a in i.get("addresses") or []),
                "gateway": (i.get("gateway") or {}).get("addr"), "uplink": i.get("uplink"),
                "host_route": (i.get("gateway") or {}).get("host_route")}
            for f, i in snap.get("families", {}).items()}


def network_intel(p, ctx, max_age: int = 600, force: bool = False, probe: bool = True, probe_age: int = 3600) -> dict:
    """Per-family network facts, firewall parity, exposure and (bounded) egress probes (pctl/netintel.py).
    The local snapshot is taken at most every max_age seconds (the metrics timer calls this every minute);
    the outbound probes at most every probe_age seconds, or at once when the addressing changed. The
    sandboxed console cannot read the firewall, so it reads this cache: /var/lib/paas/network.json.
    Events: network.changed (addresses, prefixes, gateways or uplinks differ from the last snapshot, e.g. a
    provider edited the configuration while the machine was off), network.degraded / network.recovered."""
    import netintel
    path = ctx.state / "network.json"
    prev = p.read_json(path, {}) or {}
    if not force and clock.within(prev.get("epoch"), max_age, p.now()):
        return prev
    snap = netintel.snapshot()
    changed = bool(prev.get("fingerprint")) and prev["fingerprint"] != network_fingerprint(snap)
    for fam, i in snap["families"].items():            # the gateway that a family had is kept while it has none: what to put back
        had = ((prev.get("snapshot") or {}).get("families") or {}).get(fam) or {}
        if i.get("addresses") and not i.get("default_route"):
            via = (had.get("default_route") or {}).get("via")
            i["was"] = {"via": via, "until": prev.get("ts")} if via else had.get("was")
    pr, pr_ts, pr_epoch = prev.get("probe"), prev.get("probe_ts"), float(prev.get("probe_epoch", 0))
    broken = [x for x in prev.get("findings", []) if x["kind"] == "egress_broken"]
    if probe and (force or changed or not pr or p.now() - pr_epoch >= (min(probe_age, max_age) if broken else probe_age)):
        pr, pr_ts, pr_epoch = netintel.probe(snap), p.iso(), p.now()
    elif changed:
        pr_epoch = 0.0                     # what was probed was another address: the timer's next pass asks again
    found = netintel.findings(snap, pr, set(int(x) for x in ctx.p["allowed_public_ports"]), p.managed_public(ctx))
    out = {"epoch": p.now(), "ts": p.iso(), "snapshot": snap, "probe": pr, "probe_ts": pr_ts, "probe_epoch": pr_epoch,
           "findings": found, "fingerprint": network_fingerprint(snap)}
    p.write_atomic(path, json.dumps(out, indent=1))
    old = prev.get("fingerprint")
    if old and old != out["fingerprint"]:
        changes = [f"IPv{f}: {old.get(f)} -> {out['fingerprint'].get(f)}" for f in ("4", "6") if old.get(f) != out["fingerprint"].get(f)]
        ctx.event("network.changed", changes=changes, stack=snap["stack"])
    was, is_ = ({x["title"]: x["kind"] for x in fs if x["severity"] in ("critical", "high")} for fs in (prev.get("findings", []), found))
    for title in is_.keys() - was.keys():
        ctx.event("network.degraded", kind=is_[title], title=title)
    for title in was.keys() - {x["title"] for x in found}:      # each by itself: an open port must not keep an outage alive
        ctx.event("network.recovered", kind=was[title], title=title, stack=snap["stack"])
    return out


def platform_rss_mb(p) -> int:
    """Resident memory of the platform's own processes (dockerd, containerd and its shims, the tunnel)."""
    total = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            comm = safefs.read_text(Path(f"/proc/{pid}/comm")).strip()
            if comm in ("dockerd", "containerd", "cloudflared") or comm.startswith("containerd-shim"):
                total += int(next(l.split()[1] for l in safefs.read_text(Path(f"/proc/{pid}/status")).splitlines() if l.startswith("VmRSS")))
        except (OSError, StopIteration, ValueError):
            continue
    return total // 1024


OTHER_WORKLOAD_MIN_MB = 128


def other_workloads(p) -> list[dict]:
    """Memory held outside the platform and outside its containers, by process name, where it is large enough to
    matter (a VM, a build, a service installed by hand). Small daemons are the jobs headroom's business, and so is
    pctl itself (console, broker, timers, this very run).
    Held means anonymous + shared memory: file-backed pages (journald's mapped journals, a program's own code) are
    page cache the kernel drops under pressure, so VmRSS overstated journald 300-fold (272 MB, 0.8 MB anonymous)."""
    agg: dict = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            comm = safefs.read_text(Path(f"/proc/{pid}/comm")).strip()
            if comm in ("dockerd", "containerd", "cloudflared", "pctl") or comm.startswith("containerd-shim"):
                continue
            cg = safefs.read_text(Path(f"/proc/{pid}/cgroup"))
            if "docker" in cg or "containerd" in cg or "libpod" in cg:
                continue
            st = {l.split(":")[0]: l.split()[1] for l in safefs.read_text(Path(f"/proc/{pid}/status")).splitlines()
                  if l.startswith(("VmRSS", "RssAnon", "RssShmem"))}
            kb = int(st["RssAnon"]) + int(st.get("RssShmem", 0)) if "RssAnon" in st else int(st["VmRSS"])
        except (OSError, KeyError, IndexError, ValueError):
            continue
        agg[comm] = agg.get(comm, 0) + kb
    return sorted(({"name": k, "mb": v // 1024} for k, v in agg.items() if v // 1024 >= OTHER_WORKLOAD_MIN_MB),
                  key=lambda x: -x["mb"])


def host_changes(old: dict, new: dict) -> list[str]:
    """What changed in the machine between two profiles (a provider migration, a new host, more RAM)."""
    out = []
    of, nf = old.get("facts", {}), new.get("facts", {})
    for k, label in (("vcpus", "vCPUs"), ("memory_mb", "memory MB"), ("cpu_model", "CPU model")):
        if of.get(k) != nf.get(k):
            out.append(f"{label}: {of.get(k)} -> {nf.get(k)}")
    od, nd = of.get("disk") or {}, nf.get("disk") or {}
    if (od.get("driver"), od.get("queues")) != (nd.get("driver"), nd.get("queues")):
        out.append(f"disk: {od.get('driver')} ({od.get('queues')} queues) -> {nd.get('driver')} ({nd.get('queues')} queues)")

    def ratio(path, a, b):
        try:
            x, y = a, b
            for k in path:
                x, y = x[k], y[k]
            return y / x if x else None
        except (KeyError, TypeError):
            return None
    for path, label, unit in ((("flush", "p50_ms"), "durable commit", "ms"), (("read_qd1", "iops"), "random reads (QD1)", "IOPS"),
                              (("read_parallel", "iops"), "parallel random reads", "IOPS"), (("cpu", "sha256_mb_s_1"), "single-core speed", "MB/s")):
        r = ratio(path, old, new)
        if r and (r > 1.5 or r < 0.67):
            a, b = old, new
            for k in path:
                a, b = a[k], b[k]
            out.append(f"{label}: {a} -> {b} {unit} ({r:.1f}x)")
    return out


def host_profile(p, ctx, measure: bool = False) -> dict | None:
    """The measured host profile (pctl/hostprofile.py), /var/lib/paas/host-profile.json. measure=True runs the
    ~12 s self-test; a profile that differs materially from the previous one emits host.changed."""
    import hostprofile
    path = ctx.state / "host-profile.json"
    prev = p.read_json(path, None)
    if not measure:
        return prev
    prof = hostprofile.measure(str(ctx.state))
    prof["platform_rss_mb"] = platform_rss_mb(p)
    prof["other_workloads"] = other_workloads(p)
    prof["character"] = hostprofile.character(prof, max(200, prof["platform_rss_mb"]),
                                              sum(x["mb"] for x in prof["other_workloads"]))
    prof["pg_hints"] = hostprofile.pg_hints(prof)
    prof["epoch"] = p.now()
    changes = host_changes(prev, prof) if prev else []
    if changes:
        prof["changed_from"] = {"ts": prev.get("ts"), "changes": changes}
    p.write_atomic(path, json.dumps(prof, indent=1))
    ctx.event("host.profiled", flush_p50_ms=prof["flush"]["p50_ms"], read_qd1_iops=prof["read_qd1"]["iops"],
              queue_scaling=prof["character"]["queue_scaling"], safe_budget_mb=prof["character"]["memory"]["safe_budget_mb"])
    if changes:
        ctx.event("host.changed", changes=changes)
    return prof


def host_pg_hints(p, ctx) -> dict:
    prof = p.read_json(ctx.state / "host-profile.json", None)
    return (prof or {}).get("pg_hints") or {}


def host_watch(p, ctx) -> list[dict]:
    """Hourly (audit timer): re-learn the machine after every boot (providers migrate and resize VMs during
    power cycles), take a 4-second drift sample every 6 h, and return drift findings for doctor."""
    import aside
    import hostprofile
    prof = p.read_json(ctx.state / "host-profile.json", None)
    booted = p.now() - float(safefs.read_text(Path("/proc/uptime")).split()[0])
    if not prof or float(prof.get("epoch", 0)) < booted:
        with aside.part(p, ctx, "the machine's measurement"):
            prof = p.host_profile(ctx, measure=True)
    hist = ctx.state / "host-history.jsonl"
    rows = []
    # bounded, non-blocking; a torn or foreign line is skipped; root keeps 400 rows
    for line in p.read_lines(hist, tail=1 << 20, max_lines=400):
        with contextlib.suppress(ValueError, RecursionError):
            row = json.loads(line) if line.strip() else None
            if isinstance(row, dict) and isinstance(row.get("ts"), str):
                rows.append(row)
    if not rows or not clock.within(rows[-1]["ts"], 6 * 3600, p.now()):
        with aside.part(p, ctx, "the machine's drift sample"):
            rows.append(hostprofile.quick(str(ctx.state)))
            p.write_atomic(hist, "".join(json.dumps(r) + "\n" for r in rows[-400:]))
    found = hostprofile.drift(prof, rows) if prof else []
    with aside.part(p, ctx, "the boot path"):     # can it boot? facts (read-only) and their one finding
        import bootpath
        bf = bootpath.facts()
        p.write_atomic(ctx.state / "boot.json", json.dumps(bf))
        found += bootpath.findings(bf)
    with aside.part(p, ctx, "the system's own updates"):
        import osupdates
        found += osupdates.other_release()
        path = ctx.state / "system-updates.json"
        was = p.read_json(path, {}) or {}
        since = osupdates.seen_since(was.get("since"), p.now())
        uf = osupdates.facts(was)
        p.write_atomic(path, json.dumps({**uf, "since": since}))
        found += osupdates.findings(uf, p.now(), since)
    prev = p.read_json(ctx.state / "host-drift.json", {}) or {}
    for x in found:
        if x["kind"] not in {y["kind"] for y in prev.get("findings", [])}:
            ctx.event("host.degraded", kind=x["kind"], detail=x["detail"])
    p.write_atomic(ctx.state / "host-drift.json", json.dumps({"ts": p.iso(), "findings": found}))
    return found


def request_path(p, ctx) -> dict:
    """How a request reaches each app right now, hop by hop, from facts (Bridge's request-path lens).
    `docker` says whether a hop keeps working while dockerd restarts (by design since 0.6; the proof is
    the last maintenance window's measurement, shown alongside)."""
    def active(unit: str) -> str:
        return p.run(["systemctl", "is-active", unit], check=False).stdout.strip() or "unknown"
    edge = p.edge_state(ctx)
    live = p.live_routing(ctx)
    routes = p.routes_table(ctx)                      # current container addresses (one docker inspect)
    d = ctx.state / "caddy" / "live"
    rows = []
    for key, r in sorted(routes.items()):
        try:
            have = p.read_text(d / f"{p.live_name(key)}.up") if live else r["upstream"]
        except (FileNotFoundError, p.PctlError):
            have = None
        rows.append({"key": key, "hosts": r.get("hosts", []), "release": r.get("release"), "upstream": have,
                     "by": "address" if have and p.IPV4_DIAL_RE.match(have) else "name",
                     "current": have == r["upstream"]})
    last_refresh = next((e for e in reversed(p.read_events(ctx, 400)) if e.get("event") == "routes.refreshed"), None)
    maint = (p.read_json(ctx.state / "maintenance.json", {}) or {}).get("docker")
    import doors
    tunnel = active("paas-tunnel.service")          # also runs with a token from the Cloudflare dashboard, without a platform domain
    if tunnel == "active" and doors.closed(p, ctx, "tunnel"):
        tunnel = "not connected"
    hops = [
        {"id": "tunnel", "label": "Tunnel", "state": tunnel if edge.get("domain") or tunnel == "active" else "not set up",
         "docker": True, "detail": f"cloudflared for {edge['domain']}" if edge.get("domain") else
         ("cloudflared, outbound only; its public hostnames are managed in Cloudflare" if tunnel in ("active", "not connected") else "no platform domain yet")},
        *([{"id": "ingress", "label": "Direct HTTPS", "state": active("paas-ingress.service"), "docker": True,
            "detail": "TLS on ports 80 and 443 of this server; certificates for routed names only"}] if ctx.p.get("direct_https") else []),
        {"id": "front", "label": "Front door", "state": active("paas-edge.socket"), "docker": True,
         "detail": "127.0.0.1:8080 held by systemd; relay " + active("paas-edge-relay.service")},
        {"id": "proxy", "label": "Proxy", "state": "active" if p.container_running(ctx.p["proxy_container"]) else "down",
         "docker": True, "detail": "Caddy on a unix socket; access log written directly"},
        {"id": "watcher", "label": "Address watcher", "state": active("paas-routes.service"), "docker": True,
         "detail": "re-addresses routes on Docker events" + (f"; last change {last_refresh['ts']}" if last_refresh else "")},
    ]
    return {"hops": hops, "routes": rows, "maintenance": maint,
            "last_refresh": {"ts": last_refresh["ts"], "changes": last_refresh.get("changes", [])} if last_refresh else None}


def crypto_posture(p, ctx, asked: dict | None = None) -> dict:
    """What each channel protects and with which algorithms, measured on this host (docs/crypto.md). `asked`: what the other
    ends say now (farends.measure, for `pctl crypto`); else root's record of the last day."""
    import cryptoposture, keyexchange, vault, wgaccess
    target = None
    with contextlib.suppress(Exception):
        target = p.backup_status(ctx).get("target")
    return cryptoposture.posture(ctx, vault, vault.vr, wgaccess, target, asked or keyexchange.recorded(ctx.state))


def readiness(p, ctx) -> dict:
    """Production readiness from verified facts only (no self-assessment): each item says what is
    true now and the single next action. Bridge shows it on the overview."""
    import integrations as ig
    go, bk = p.gitops_status(ctx), p.backup_status(ctx)
    prot = ig.protection(ctx, {"target": bk.get("target"), "lock": bk.get("lock")})
    import datasafety
    safety = bk.get("safety") or datasafety.judge(bk)
    timer = next((j for j in p.automation(ctx).get("jobs") or [] if j.get("name") == "reconcile"), {})
    keys = go["signer_check"].get("authorized_keys") or 0           # from the facts cache (the console cannot see /root)
    unknown = go["signer_check"]["source"] == "unknown"
    drill = bk.get("last_drill") or {}
    edge = p.edge_state(ctx); ver = edge.get("verify") or {}
    bridge_ok = any(c["host"].startswith("bridge.") and c["ok"] for c in ver.get("checks", []))
    ext = p.read_json(ctx.state / "external.json", {}) or {}
    gate = ext.get("web_signin") or {}
    fresh = clock.within(ext.get("epoch"), 3 * 3600, p.now())         # the watch runs every 10 minutes
    web_ok = bool(gate.get("ok")) and fresh
    sites = ext.get("results") or []                # a tunnel from the Cloudflare dashboard serves them without a platform domain
    via_tunnel = (fresh and bool(sites) and all(r.get("ok") for r in sites)
                  and p.run(["systemctl", "is-active", "paas-tunnel.service"], check=False).stdout.strip() == "active"
                  and bool(p.audit_cached(ctx, 3600).get("ok")))
    direct = bool(ctx.p.get("direct_https"))        # TLS on this server's own ports (pctl ingress): open on purpose
    via_direct = (direct and fresh and bool(sites) and all(r.get("ok") for r in sites)
                  and p.run(["systemctl", "is-active", "paas-ingress.service"], check=False).stdout.strip() == "active")
    items = [
        ("signing", "Desired state is signed off this host", not unknown and go["repo"]["kind"] == "remote" and bool(go["signers"])
         and bool(ctx.p.get("require_signed_commits")) and not any(s.get("private_key_on_host") for s in go["signers"]),
         ("signer check unknown (facts missing or stale: run pctl doctor on the host)" if unknown else
          "signatures are not required (require_signed_commits = false): whoever can push to the repository deploys" if
          not ctx.p.get("require_signed_commits") else
          f"repository: {go['repo']['kind']}; signers: {', '.join(s['principal'] + (' (key on host)' if s.get('private_key_on_host') else '') for s in go['signers']) or 'none'}"),
         "keep the state repository on a Git host of yours and sign it with your own SSH key (docs/repositories.md)"
         if go["repo"]["kind"] != "remote" or not any(s.get("private_key_on_host") for s in go["signers"]) else
         "once a commit that you signed yourself was applied, take this server's key out of /etc/paas/allowed_signers (docs/repositories.md, step 4)"),
        ("reconcile", "Automatic reconcile is running", bool(timer.get("active")) and not go["reconcile_paused"],
         "paused by the owner" if go["reconcile_paused"] else "on" if timer.get("active") else
         "its timer is off" if timer else "not known: the timers could not be read",
         "pctl automation resume reconcile" if go["reconcile_paused"] else
         "pctl guide" if go["repo"]["kind"] == "not configured" else "systemctl enable --now paas-reconcile.timer"),
        ("offsite", "Backups leave this host", (bk.get("target") or {}).get("where") == "off-server" or bool(bk.get("offsite_copy")),
         (f"daily encrypted copy to {bk['offsite_copy']['where']}, last {bk['offsite_copy']['at']}" if bk.get("offsite_copy") else
          f"{(bk.get('target') or {}).get('provider')} at {(bk.get('target') or {}).get('endpoint')}" if bk.get("target") else
          safety["said"]),
         "point /etc/paas/backup.env at storage off this server: R2, any S3, SFTP (docs/runbooks/backup-restore.md), then sudo pctl backup run"),
        ("immutable", "Backups cannot be deleted from this host", prot["protected"], prot["detail"],
         "monthly repositories on R2 with bucket locks (pctl backup lock-rules) or on S3 with Object Lock "
         "(docs/runbooks/backup-restore.md), then sudo pctl backup verify-lock"),
        ("escrow", "Restore keys are escrowed off this host", bk["keys_escrowed"], "recovery kit up to date" if bk["keys_escrowed"] else "no current recovery kit",
         "sudo pctl recovery-kit --passphrase, then copy it off the host"),
        ("drill", "A restore was proven on a clean machine", bool(drill.get("ok")), f"last drill {drill.get('ts', 'never')}",
         "restore this server on another machine from its kit (docs/runbooks/disaster-recovery.md); every week a part is proven here: pctl recovery prove"),
        ("edge", "Apps reachable on a domain over HTTPS (ports 80 and 443 open on purpose)" if direct else
         "Apps reachable on a domain without open ports", bool(ver.get("ok")) or via_tunnel or via_direct,
         f"{edge.get('domain')}: verified {ver.get('ts')}" if ver.get("ok") else
         (f"{len(sites)} hostnames answer through the Cloudflare tunnel, seen from outside {ext.get('ts')}; the security audit finds no exposed port"
          if via_tunnel else f"{len(sites)} hostnames answer over direct HTTPS with valid certificates, seen {ext.get('ts')}"
          if via_direct else (f"{edge.get('domain')}: last check failed" if ver else
                              "direct HTTPS is on, but no routed name answers yet" if direct else "no platform domain yet")),
         "point each name's DNS at this server, then: sudo pctl ingress --check" if direct else
         "Integrations > Platform domain: plan, apply, verify (or, without Cloudflare: sudo pctl ingress --apply)"),
        ("access", "Bridge behind your login (verified from outside)", bool(bridge_ok or web_ok),
         "bridge redirects to Cloudflare Access" if bridge_ok else
         (f"{gate['host']}: sign-in page loads, the API refuses anyone without a session (password + authenticator code); checked {gate['ts']}"
          if web_ok else (f"{gate['host']}: " + '; '.join(gate.get('problems') or ['not checked yet']) if gate else "not verified")),
         "apply the platform domain, then verify; or pctl access web setup"),
        ("ssh", "Your SSH key is installed", keys > 0, f"{keys} key(s) for root", host_script("ssh-access.sh install-keys <your.pub>")),
    ]
    out = [{"id": i, "label": l, "ok": bool(ok), "detail": d, "action": None if ok else a} for i, l, ok, d, a in items]
    return {"ready": sum(i["ok"] for i in out), "total": len(out), "items": out}
