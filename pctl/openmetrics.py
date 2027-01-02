"""Prometheus / OpenMetrics export (docs/metrics-export.md).

`pctl metrics collect` (paas-metrics.timer, every minute) writes one snapshot in the OpenMetrics text format to
/run/paas-metrics/paas.prom. Two ways to scrape it:

* paas-metrics-export.socket (opt-in, 127.0.0.1:9464): this file served at GET /metrics by a process with no
  privileges at all (DynamicUser, no network beyond its socket, read-only file system). It never runs pctl.
* node_exporter's textfile collector: `metrics_textfile_dir` in platform.toml copies the snapshot there.

What it holds: the host (memory, disk, load, CPU seconds), every app environment (release, containers' health,
restarts, memory, CPU seconds, throttling), the edge's golden signals per release over the last five minutes
(requests, 5xx ratio, p50/p95/p99), deploys by result, scheduled jobs (last result, last success, duration),
canaries (share), the Docker guard's refusals, backups (last good run) and Doctor's findings by severity.
No secret, no environment value, no log line is ever exported.
"""
from __future__ import annotations

import contextlib
import os
import re
import socket
import sys
import time
from pathlib import Path

OUT_DIR = Path("/run/paas-metrics")
OUT_FILE = "paas.prom"
CONTENT_TYPE = "application/openmetrics-text; version=1.0.0; charset=utf-8"
WINDOW_MIN = 5


def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class Doc:
    def __init__(self):
        self.families: dict[str, dict] = {}

    def add(self, name: str, kind: str, help_: str, value, labels: dict | None = None, unit: str = "") -> None:
        if value is None:
            return
        if not re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", name):
            raise ValueError(name)
        fam = self.families.setdefault(name, {"kind": kind, "help": help_, "unit": unit, "samples": []})
        sample = name + ("_total" if kind == "counter" else "")
        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in sorted((labels or {}).items()) if v is not None)
        val = float(value)
        txt = "NaN" if val != val else str(int(val)) if val == int(val) and abs(val) < 1e15 else repr(val)
        fam["samples"].append(f"{sample}{{{lab}}} {txt}" if lab else f"{sample} {txt}")

    def text(self) -> str:
        out = []
        for name, f in self.families.items():
            out.append(f"# TYPE {name} {f['kind']}")
            if f["unit"]:
                out.append(f"# UNIT {name} {f['unit']}")
            out.append(f"# HELP {name} {_esc(f['help'])}")
            out.extend(f["samples"])
        out.append("# EOF")
        return "\n".join(out) + "\n"


def build(p, ctx, now: float | None = None) -> str:
    import aside
    now = now or time.time()
    d = Doc()
    d.add("paas_build_info", "gauge", "Platform version", 1, {"version": p.VERSION})
    d.add("paas_snapshot_timestamp_seconds", "gauge", "When this snapshot was taken", round(now, 3), unit="seconds")
    st = {}
    with aside.part(p, ctx, "the apps in the metrics"):
        st = p.status(ctx)
    host = st.get("host") or {}
    if host:
        d.add("paas_host_memory_total_bytes", "gauge", "Host memory", host.get("mem_total"), unit="bytes")
        d.add("paas_host_memory_available_bytes", "gauge", "Host memory available", host.get("mem_available"), unit="bytes")
        d.add("paas_host_disk_total_bytes", "gauge", "Root file system size", host.get("disk_total"), unit="bytes")
        d.add("paas_host_disk_free_bytes", "gauge", "Root file system free", host.get("disk_free"), unit="bytes")
        for i, w in enumerate(("1", "5", "15")):
            d.add("paas_host_load", "gauge", "Load average", (host.get("load") or [None] * 3)[i], {"window": f"{w}m"})
        d.add("paas_app_memory_committed_bytes", "gauge", "Memory reserved by app limits", host.get("committed_app_memory"),
              unit="bytes")
        d.add("paas_app_memory_budget_bytes", "gauge", "memory_budget of platform.toml", host.get("memory_budget"), unit="bytes")
    with aside.part(p, ctx, "the CPU in the metrics"):
        import metrics as _m
        cpu = _m.host_cpu()
        if cpu:
            hz = os.sysconf("SC_CLK_TCK")
            d.add("paas_host_cpu_busy_seconds", "counter", "CPU time not idle, all cores", round(cpu[0] / hz, 2), unit="seconds")
            d.add("paas_host_cpu_seconds", "counter", "CPU time, all cores", round(cpu[1] / hz, 2), unit="seconds")
    for a in st.get("apps") or []:
        lab = {"app": a["app"], "env": a["env"]}
        d.add("paas_release_info", "gauge", "The live release of an app environment", 1,
              {**lab, "release": a["release"][:12], "source": a.get("source") or ""})
        with contextlib.suppress(Exception):
            since = p.dt.datetime.fromisoformat(a["since"].replace("Z", "+00:00")).timestamp()
            d.add("paas_release_since_timestamp_seconds", "gauge", "When the live release went live", since, lab, unit="seconds")
        d.add("paas_release_pending", "gauge", "A release waits for approval", 1 if a.get("pending") else 0, lab)
        for c in a.get("containers") or []:
            cl = {**lab, "container": c["name"]}
            d.add("paas_container_healthy", "gauge", "1 when the container's health check passes",
                  1 if (c.get("health") or "healthy") == "healthy" and c.get("state") == "running" else 0, cl)
            d.add("paas_container_restarts", "counter", "Restarts since the container was created", c.get("restarts", 0), cl)
            d.add("paas_container_memory_bytes", "gauge", "Memory in use (cgroup)", c.get("memory"), cl, unit="bytes")
            cpu = c.get("cpu") or {}
            if cpu:
                d.add("paas_container_cpu_seconds", "counter", "CPU time used", round(cpu.get("usage_usec", 0) / 1e6, 3), cl,
                      unit="seconds")
                d.add("paas_container_cpu_throttled_seconds", "counter", "Time throttled by the CPU limit",
                      round(cpu.get("throttled_usec", 0) / 1e6, 3), cl, unit="seconds")
    _up(p, ctx, d, st)
    _signals(p, ctx, d, now)
    _history(p, ctx, d, st)
    _jobs(p, ctx, d)
    _canaries(p, ctx, d)
    with aside.part(p, ctx, "the Docker guard in the metrics"):
        import dockerguard
        d.add("paas_docker_guard_refused", "counter", "Docker requests the guard refused",
              dockerguard.stats(ctx.state).get("refused_total", 0))
        d.add("paas_docker_guard_installed", "gauge", "1 when every Docker request passes the guard",
              1 if dockerguard.installed() else 0)
    with aside.part(p, ctx, "the backups in the metrics"):
        bs = p.backup_record(ctx)                 # root's ledger: the state tree's copy is the broker's to write
        import backuprun
        import clock
        last, whole = bs.get("run") or {}, backuprun.complete(bs.get("run"))
        if last:                                                  # one database that fails makes it 0
            d.add("paas_backup_last_run_complete", "gauge", "1 when the last backup run stored every part", 1 if last.get("ok", True) else 0)
        if whole:
            d.add("paas_backup_last_success_timestamp_seconds", "gauge", "Last backup run that stored every part",
                  clock.epoch(whole["ts"]), unit="seconds")
        import services
        for s in services.all_services(ctx):
            if (s.get("last_backup") or {}).get("ok") and not s.get("stopped"):
                d.add("paas_service_backup_last_success_timestamp_seconds", "gauge", "Last complete dump of a service",
                      clock.epoch(s["last_backup"]["ts"]), {"service": s["name"]}, unit="seconds")
    with aside.part(p, ctx, "the doctor's counts in the metrics"):
        doc = p.read_json(ctx.state / "doctor-counts.json", {}) or {}
        if doc and now - float(doc.get("ts", 0)) < 3 * 3600:      # written by the hourly audit
            for s in ("critical", "high", "medium", "low", "info"):
                d.add("paas_doctor_findings", "gauge", "Doctor's open findings (hourly audit)",
                      (doc.get("counts") or {}).get(s, 0), {"severity": s})
    return d.text()


def _up(p, ctx, d: Doc, st: dict) -> None:
    """Whether each part is there at all. An app that had lost its containers had no container that was unhealthy, and with
    Docker down nothing had: every alert on the containers stayed silent. What nobody can know now is left out."""
    import aside
    import objectives
    import scaling
    if "docker" not in st:
        return
    d.add("paas_docker_up", "gauge", "1 when Docker answers", 1 if st["docker"] else 0)
    if not st["docker"]:
        return
    d.add("paas_edge_up", "gauge", "1 when the proxy in front of the apps answers", 1 if st.get("proxy") else 0)
    for a in st.get("apps") or []:
        with aside.part(p, ctx, f"{a['app']}/{a['env']} in the metrics"):
            spec = p.stored_spec(ctx, a["app"], a["env"], a["release"]) or {}
            want = p.expected_containers(spec) if spec.get("compose") else 1
            well = sum(c.get("state") == "running" and (c.get("health") or "healthy") == "healthy" for c in a.get("containers") or [])
            d.add("paas_app_up", "gauge", "1 when every container of the live release runs and is healthy", 1 if well >= want else 0,
                  {"app": a["app"], "env": a["env"]})
            if scale := scaling.row(ctx, spec):
                d.add("paas_app_copies", "gauge", "copies of the app that run now, where their number follows the load", scale["copies"],
                      {"app": a["app"], "env": a["env"]})
            for name, g in ((objectives.row(p, ctx, spec) or {}).get("goals") or {}).items():
                lab = {"app": a["app"], "env": a["env"], "objective": name}
                d.add("paas_objective_breached", "gauge", "1 while the app does not keep an objective of its own", 1 if g["breached"] else 0, lab)
                if g["used"] is not None:
                    d.add("paas_objective_used_ratio", "gauge", "How much of the bad answers that the objective allows in a day there were in the last one", g["used"], lab)
    with aside.part(p, ctx, "the data services in the metrics"):
        import services
        import svcrevive
        mine = [s for s in services.all_services(ctx) if not s.get("stopped") and not s.get("purging")]
        r = p.run(["docker", "ps", "--no-trunc", "--format", "{{.Names}} {{.Status}}"], check=False) if mine else None
        if r and r.returncode == 0:
            says = dict(line.split(" ", 1) for line in r.stdout.splitlines() if " " in line)
            for s in mine:
                well = [says.get(n, "").startswith("Up") and not re.search("unhealthy|starting", says[n]) for n in svcrevive.parts(services, s)]
                d.add("paas_service_up", "gauge", "1 when every container of a data service that should run does, and is healthy",
                      1 if all(well) else 0, {"service": s["name"], "kind": s["kind"]})


def _signals(p, ctx, d: Doc, now: float) -> None:
    import aside
    with aside.part(p, ctx, "the requests in the metrics"):
        import intel
        store = p.signals_store(ctx, WINDOW_MIN + 1)
        for key, r in (p.routes_table(ctx) or {}).items():
            app, env = key.split("/", 1)
            rels = intel.window_signals(store, set(r.get("hosts") or []), now - WINDOW_MIN * 60)
            for rid, s in rels.items():
                lab = {"app": app, "env": env, "release": rid[:12]}
                d.add("paas_http_requests_5m", "gauge", "Requests through the edge in the last 5 minutes", s.get("requests", 0), lab)
                if s.get("requests"):
                    d.add("paas_http_error_ratio_5m", "gauge", "Share of 5xx answers in the last 5 minutes", s.get("error_rate"), lab)
                    for q in ("p50", "p95", "p99"):
                        d.add("paas_http_latency_5m_seconds", "gauge", "Edge latency quantile, last 5 minutes",
                              round(s.get(f"{q}_ms", 0) / 1000, 4), {**lab, "quantile": q[1:]}, unit="seconds")


def _history(p, ctx, d: Doc, st: dict) -> None:
    import aside
    for a in st.get("apps") or []:
        counts: dict[str, int] = {}
        with aside.part(p, ctx, f"the deploys of {a['app']}/{a['env']} in the metrics"):
            for rec in ctx.history(a["app"], a["env"]):
                r = rec.get("result")
                if r in ("active", "failed", "blocked", "rolled-back", "canary"):
                    counts[r] = counts.get(r, 0) + 1
        for r, n in sorted(counts.items()):
            d.add("paas_deploys", "counter", "Deploy outcomes kept in the history", n,
                  {"app": a["app"], "env": a["env"], "result": r})


def _jobs(p, ctx, d: Doc) -> None:
    import aside
    with aside.part(p, ctx, "the scheduled jobs in the metrics"):
        import jobs
        for j in jobs.status(p, ctx, None):
            lab = {"app": j["app"], "env": j["env"], "job": j["job"]}
            last = j.get("last") or {}
            if last:
                for r in ("ok", "failed", "timeout", "skipped"):
                    d.add("paas_job_last_result", "gauge", "1 for the result of the job's last run", 1 if last.get("result") == r else 0,
                          {**lab, "result": r})
                d.add("paas_job_last_duration_seconds", "gauge", "Length of the job's last run", last.get("seconds"), lab,
                      unit="seconds")
            rec = j.get("recent") or {}
            d.add("paas_job_recent_failures", "gauge", "Failed or timed-out runs among the recent ones",
                  rec.get("failed", 0), lab)
            d.add("paas_job_recent_missed", "gauge", "Slots missed recently (server down)", rec.get("missed", 0), lab)


def _canaries(p, ctx, d: Doc) -> None:
    import aside
    with aside.part(p, ctx, "the canaries in the metrics"):
        import canary
        for app, env, s in canary.all_running(p, ctx):
            d.add("paas_canary_weight_percent", "gauge", "Share of traffic a running canary gets",
                  s.get("weight"), {"app": app, "env": env, "release": s["release"][:12]})


def write(p, ctx, text: str | None = None) -> Path:
    import safefs                                # root's half only: the server of this file runs by itself, on the standard library
    text = text if text is not None else build(p, ctx)
    out_dir = Path(os.environ.get("PAAS_METRICS_DIR") or OUT_DIR)
    safefs.ensure_dir(out_dir, 0o755)
    target = out_dir / OUT_FILE
    safefs.write_atomic(target, text, (), mode=0o644)
    extra = (ctx.p.get("metrics_textfile_dir") or "").strip()
    if extra and Path(extra).is_dir():
        # the collector's own account often owns this directory: a link that waits at a name root is known to write would be followed
        safefs.write_atomic(Path(extra) / OUT_FILE, text, (), mode=0o644)
    return target


# ---------------------------------------------------------------------------- the unprivileged server
def serve(path: Path = OUT_DIR / OUT_FILE, *, port: int = 9464, idle: int = 300) -> int:
    """GET /metrics -> the snapshot file. Socket-activated (paas-metrics-export.socket) or bound to loopback."""
    fds = int(os.environ.get("LISTEN_FDS", "0")) if os.environ.get("LISTEN_PID") == str(os.getpid()) else 0
    if fds:
        srv = socket.socket(fileno=3)
    else:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(16)
    srv.settimeout(1.0)
    last = time.time()
    while True:
        try:
            c, _ = srv.accept()
        except socket.timeout:
            if idle and time.time() - last > idle:
                return 0
            continue
        last = time.time()
        with contextlib.suppress(OSError), c:
            c.settimeout(5)
            req = b""
            while b"\r\n\r\n" not in req and len(req) < 8192:
                chunk = c.recv(4096)
                if not chunk:
                    break
                req += chunk
            line = req.split(b"\r\n", 1)[0].decode("latin-1", "replace").split(" ")
            if len(line) < 2 or line[0] not in ("GET", "HEAD") or line[1].split("?")[0] not in ("/metrics", "/"):
                c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnot found\n")
                continue
            try:
                body = path.read_bytes()
                age = time.time() - path.stat().st_mtime
            except OSError:
                c.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 20\r\nConnection: close\r\n\r\nno snapshot yet\n\n\n\n\n")
                continue
            if age > 600:          # the timer stopped: say so instead of serving old numbers as current
                c.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 18\r\nConnection: close\r\n\r\nsnapshot too old\n\n")
                continue
            head = (f"HTTP/1.1 200 OK\r\nContent-Type: {CONTENT_TYPE}\r\nContent-Length: {len(body)}\r\n"
                    f"Cache-Control: no-store\r\nConnection: close\r\n\r\n").encode()
            c.sendall(head + (body if line[0] == "GET" else b""))


def main(argv: list[str] | None = None) -> int:
    """paas-metrics-export serve [--port N] [--idle S]: the unprivileged server (pctl/entry.py)."""
    import argparse
    ap = argparse.ArgumentParser(prog="paas-metrics-export")
    ap.add_argument("cmd", choices=["serve"])
    ap.add_argument("--port", type=int, default=9464)
    ap.add_argument("--idle", type=int, default=300)
    ap.add_argument("--file", default=str(OUT_DIR / OUT_FILE))
    a = ap.parse_args(argv)
    return serve(Path(a.file), port=a.port, idle=a.idle)


if __name__ == "__main__":         # a checkout: python3 -I pctl/openmetrics.py serve ... (installed: pctl/entry.py)
    sys.exit(main())
