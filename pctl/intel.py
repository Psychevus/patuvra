"""Platform intelligence: deterministic diagnostics, failure explanations, release signals and
framework detection. No language model is required; every conclusion carries its evidence.

Vocabulary (used by CLI, API, console and MCP):
  observation - a fact read from the system, with its source
  hypothesis  - a likely cause, with confidence (low/medium/high) and reasoning
  action      - a concrete next step (command), with its risk (safe/changes-state/destructive)
"""
from __future__ import annotations

import json
import math
import os
import time
import re
import statistics
import subprocess
from pathlib import Path

from words import actor_text, rollback_how, stage_text
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

STANDALONE_KEY = "/etc/paas/keys/state-signing"   # = standalone.SIGN_KEY

# --------------------------------------------------------------------------- failure classifier

# (class, compiled pattern, title, explanation, actions)  - first match wins, ordered by specificity
FAILURE_CLASSES = [
    ("secrets_scope", r"secrets scope mismatch",
     "Secrets file is bound to another app/environment",
     "Each secrets file carries PAAS_SCOPE=<app>/<env>; the file in this app's directory was "
     "encrypted for a different scope (often copied from another app).",
     ["Re-encrypt: pctl secrets encrypt --scope {app}/{env} --recipients keys/recipients.txt --out apps/{app}/secrets.{env}.env.age"]),
    ("signature", r"not signed by an allowed signer",
     "Desired-state commit is not signed by a trusted key",
     "pctl only applies commits signed by keys listed in allowed_signers.",
     ["Sign the merge commit (git config commit.gpgsign true) or add the CI signing key to /etc/paas/allowed_signers"]),
    ("history", r"does not descend from last applied",
     "Branch history was rewritten",
     "The new commit is not a descendant of the last applied commit (force-push). This protects "
     "against rolling back to old, possibly vulnerable, configuration.",
     ["Restore the branch to include the last applied commit, or set allow_non_fast_forward deliberately"]),
    ("capacity", r"memory admission denied",
     "Not enough memory budget for this release",
     "Blue/green briefly runs old and new releases together; the peak exceeds memory_budget.",
     ["pctl capacity", "Lower memory in paas.toml or use strategy = \"recreate\" for this app", "Remove idle previews"]),
    ("policy", r"blocked:",
     "Release blocked by policy",
     "The manifest violates the platform policy (allow-list). Nothing was started.",
     ["pctl validate {app}"]),
    ("registry_auth", r"(unauthorized|authentication required|denied: requested access|pull access denied)",
     "Registry refused the image pull",
     "The host could not authenticate to the registry or lacks read access to this package.",
     ["Check the read-only GHCR token in /etc/paas/docker/config.json", "Confirm the package grants read access to the token owner"]),
    ("image_missing", r"(manifest unknown|not found: manifest|no such image|failed to resolve reference)",
     "Image digest does not exist in the registry",
     "The digest in compose.yaml was not pushed (or was garbage-collected).",
     ["Re-run the CI build for this commit", "Check retention rules for the package"]),
    ("registry_unreachable", r"(dial tcp .*(refused|timeout)|i/o timeout|TLS handshake timeout|no such host)",
     "Registry unreachable",
     "The image is not on the host and the registry could not be reached. Running releases are unaffected; "
     "rollbacks to images already on the host still work.",
     ["Retry later: pctl deploy {app} {env}", "Rollback works offline: pctl rollback {app} {env}"]),
    ("oom", r"(OOMKilled|out of memory|exited \(137\))",
     "Process was killed for exceeding its memory limit",
     "The container hit its memory limit (memory = swap, no overcommit).",
     ["Raise memory in paas.toml for {env}", "For Node.js set NODE_OPTIONS=--max-old-space-size to ~75% of the limit"]),
    ("readonly_fs", r"(read-only file system|EROFS)",
     "App writes to its read-only root filesystem",
     "Containers run with a read-only root filesystem; only /tmp and declared volumes are writable.",
     ["Write to /tmp (tmpfs) or declare a named volume for persistent paths",
      "Next.js: .next/cache must be writable - mount it as a volume or point the cache to /tmp"]),
    ("permission", r"(EACCES|permission denied)",
     "Permission denied inside the container",
     "The app runs as a non-root uid; files or directories in the image are owned by root.",
     ["In the Dockerfile: chown the app directories to the runtime uid (e.g. 10001) before USER"]),
    ("not_listening", r"(connection refused|ECONNREFUSED 127\.0\.0\.1|Connection reset by peer)",
     "Health check could not reach the app",
     "The app is not listening on the expected port/interface when the health check runs.",
     ["Check paas.toml port matches the app's listen port", "Bind to 0.0.0.0 (Next.js: HOSTNAME=0.0.0.0)",
      "If startup is slow, raise wait_timeout or start_period"]),
    ("health_timeout", r"(is unhealthy|application not healthy after|health check)",
     "Release did not become healthy in time",
     "Docker's health check kept failing until the wait window ended.",
     ["pctl logs {app} {env} -n 200", "Run the health command locally against the image"]),
    ("crash", r"exited \(\d+\)",
     "Process exited during startup",
     "The main process terminated before becoming healthy.",
     ["pctl logs {app} {env} -n 200"]),
    # stage-only fallbacks (old history records carry the stage but no error text)
    ("pull_failed", r"^\s*pull\b",
     "Images could not be fetched",
     "The release failed while fetching images (registry, network or credentials). This is treated as an "
     "infrastructure problem: the release is retried with backoff and the running release keeps serving.",
     ["Retry now: pctl deploy {app} {env}", "Rollback works offline: pctl rollback {app} {env}"]),
]
_COMPILED = [(c, re.compile(p, re.I), t, e, a) for c, p, t, e, a in FAILURE_CLASSES]


def classify_failure(text: str, app: str = "", env: str = "") -> dict:
    """Map raw failure text (error + logs) to an explained, actionable incident class."""
    for cls, pat, title, expl, actions in _COMPILED:
        m = pat.search(text or "")
        if m:
            start = max(0, m.start() - 160)
            return {"class": cls, "title": title, "explanation": expl,
                    "evidence": (text[start:m.end() + 160]).strip(),
                    "actions": [a.format(app=app, env=env) for a in actions], "confidence": "high"}
    return {"class": "unknown", "title": "Unclassified failure",
            "explanation": "No known pattern matched; read the evidence below.",
            "evidence": (text or "")[-600:], "actions": [f"pctl logs {app} {env} -n 200"], "confidence": "low"}


# ------------------------------------------------------------------------------ release signals

def iter_access_logs(lines):
    """Caddy JSON access log lines -> {host, release, status, ms, ts} (ignores non-access lines)."""
    for line in lines:
        if '"http.log.access' not in line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        rel = (rec.get("resp_headers") or {}).get("X-Paas-Release") or [""]
        yield {"host": (rec.get("request") or {}).get("host", ""), "release": rel[0],
               "status": int(rec.get("status", 0)), "ms": float(rec.get("duration", 0)) * 1000,
               "ts": rec.get("ts", 0)}


def parse_access_logs(lines) -> list[dict]:
    return list(iter_access_logs(lines))


def summarize(reqs: list[dict]) -> dict:
    if not reqs:
        return {"requests": 0}
    lat = sorted(r["ms"] for r in reqs)
    pct = lambda p: round(lat[min(len(lat) - 1, int(len(lat) * p))], 1)
    errors = sum(1 for r in reqs if r["status"] >= 500 or r["status"] == 0)
    return {"requests": len(reqs), "errors_5xx": errors, "error_rate": round(errors / len(reqs), 4),
            "p50_ms": pct(0.5), "p95_ms": pct(0.95), "p99_ms": pct(0.99),
            "mean_ms": round(statistics.fmean(lat), 1)}


def release_signals(reqs: list[dict], hosts: set[str]) -> dict[str, dict]:
    by: dict[str, list] = {}
    for r in reqs:
        if r["host"] in hosts and r["release"]:
            by.setdefault(r["release"], []).append(r)
    return {rel: summarize(v) for rel, v in by.items()}


# Incremental signals: per-minute latency histograms keyed by host|release, folded from the journal
# with a cursor, so a query reads only log lines added since the previous query (bounded state,
# independent of traffic volume). Percentiles are interpolated within log-spaced buckets.
LAT_EDGES = (0, 1, 2, 3, 5, 7, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 3000,
             5000, 10000, 30000, 120000)
SIG_KEEP_MIN = 24 * 60


def fold_requests(store: dict, reqs: list[dict]) -> dict:
    import bisect
    mins = store.setdefault("m", {})
    nb = len(LAT_EDGES)
    for r in reqs:
        if not r["release"] or not r["ts"]:
            continue
        row = mins.setdefault(str(int(r["ts"] // 60)), {})
        v = row.setdefault(f"{r['host']}|{r['release']}", [0, 0, 0.0] + [0] * nb)
        v[0] += 1
        v[1] += 1 if (r["status"] >= 500 or r["status"] == 0) else 0
        v[2] += r["ms"]
        v[3 + min(nb - 1, bisect.bisect_left(LAT_EDGES, r["ms"]))] += 1
    if mins:
        newest = max(int(k) for k in mins)
        for k in [k for k in mins if int(k) < newest - SIG_KEEP_MIN]:
            del mins[k]
    return store


def hist_summary(v: list) -> dict:
    n, err, total, buckets = v[0], v[1], v[2], v[3:]
    if not n:
        return {"requests": 0}

    def pct(p: float) -> float:
        rank, cum = p * n, 0
        for i, c in enumerate(buckets):
            if c and cum + c >= rank:
                lo = LAT_EDGES[i - 1] if i else 0.0
                hi = LAT_EDGES[i]
                return round(lo + (hi - lo) * (rank - cum) / c, 1)
            cum += c
        return float(LAT_EDGES[-1])
    return {"requests": n, "errors_5xx": err, "error_rate": round(err / n, 4), "p50_ms": pct(0.5),
            "p95_ms": pct(0.95), "p99_ms": pct(0.99), "mean_ms": round(total / n, 1), "approx": True}


def window_signals(store: dict, hosts: set[str], since_ts: float, hist: bool = False) -> dict[str, dict]:
    """Each release's summary since since_ts on these hosts; with hist, also its latency buckets (LAT_EDGES)."""
    acc: dict[str, list] = {}
    first = int(since_ts // 60)
    for minute, row in store.get("m", {}).items():
        if int(minute) < first:
            continue
        for key, v in row.items():
            host, rel = key.split("|", 1)
            if host in hosts:
                a = acc.setdefault(rel, [0] * len(v))
                for i, x in enumerate(v):
                    a[i] += x
    return {rel: {**hist_summary(v), **({"hist": list(v[3:])} if hist else {})} for rel, v in acc.items()}


def slow_count(buckets: list, ms: float) -> int:
    """Requests certainly slower than ms in a latency histogram (exact when ms is one of LAT_EDGES; otherwise the
    bucket that holds ms is not counted, so the count can only be too low)."""
    return sum(c for i, c in enumerate(buckets) if i and LAT_EDGES[i - 1] >= ms)


def traffic(store: dict, routes: dict[str, set[str]], now_ts: float, minutes: int = 30) -> dict:
    """Requests per minute for each routed app environment over the last `minutes` complete minutes, from the
    per-minute store fold_requests keeps: the live picture in Bridge. `routes` maps "app/env" to its hosts.
    Requests to hosts no route owns count as "other" so the total is everything the front door served.

    per_second is the last 60 seconds, the minute in progress included: what it has so far, plus the share of the
    minute before that it does not cover yet. Up to 0.23 it was the last complete minute alone, so a visit showed
    in Bridge only once its minute had ended, up to a minute later (release gate 0.23.0 r5: "the stream of the app
    that just had visitors shows them" read 0/min right after 60 requests). The series stay complete minutes."""
    last = int(now_ts // 60) - 1
    first = last - max(1, minutes) + 1
    into = min(1.0, max(0.0, (now_ts - (last + 1) * 60) / 60))    # how far into the minute in progress
    owner = {h: key for key, hosts in routes.items() for h in hosts}
    width = 3 + len(LAT_EDGES)
    per = {key: {"req": [0] * (last - first + 1), "err": [0] * (last - first + 1), "acc": [0] * width, "now": 0}
           for key in list(routes) + ["other"]}
    total = [0] * width
    for minute, row in store.get("m", {}).items():
        m = int(minute)
        if m == last + 1:                                          # the minute in progress: counted for the rate
            for k, v in row.items():
                per[owner.get(k.split("|", 1)[0], "other")]["now"] += v[0]
            continue
        if m < first or m > last:
            continue
        for k, v in row.items():
            d = per[owner.get(k.split("|", 1)[0], "other")]
            d["req"][m - first] += v[0]
            d["err"][m - first] += v[1]
            for i, x in enumerate(v):
                d["acc"][i] += x
                total[i] += x
    def last_60s(now: int, before: int) -> float:
        return round((now + before * (1 - into)) / 60, 2)

    apps = []
    for key, d in per.items():
        if key == "other" and not any(d["req"]) and not d["now"]:
            continue
        app, _, env = key.partition("/")
        apps.append({"key": key, "app": app if key != "other" else None, "env": env or None,
                     "requests": d["req"], "errors": d["err"], "per_second": last_60s(d["now"], d["req"][-1]),
                     "window": hist_summary(d["acc"])})
    series = [sum(a["requests"][i] for a in apps) for i in range(last - first + 1)]
    now_all = sum(d["now"] for d in per.values())
    return {"minutes": last - first + 1, "until": (last + 1) * 60, "apps": apps,
            "total": {"requests": series, "per_second": last_60s(now_all, series[-1]), "window": hist_summary(total)}}


def fold_journal(store: dict, tag: str, cursor: str | None, since: str, limit: int = 2_000_000) -> str | None:
    """Stream journal lines for `tag` after `cursor` (or since `since`) into `store`; returns the new
    cursor. Streaming keeps memory flat however much traffic the window holds."""
    cmd = ["journalctl", "--no-pager", "-o", "cat", "--show-cursor", f"CONTAINER_TAG={tag}", "-n", str(limit)]
    cmd += ["--after-cursor", cursor] if cursor else ["--since", since]
    new_cursor = cursor
    tail: list[str] = []

    def lines(stream):
        for line in stream:
            if line.startswith("-- cursor: "):
                tail.append(line[len("-- cursor: "):].strip())
                continue
            yield line
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as p:
        fold_requests(store, iter_access_logs(lines(p.stdout)))
        rc = p.wait(timeout=120)
    if rc not in (0, 1):
        raise RuntimeError(f"journalctl exited {rc}")
    return tail[-1] if tail else new_cursor


def fold_files(store: dict, path: str, cursor: dict | None, since_ts: float, max_bytes: int = 256 << 20) -> dict:
    """Fold new lines of the proxy's access-log file into `store`; returns the new cursor
    {"ino", "off"}. The proxy writes this file itself (not through dockerd and journald), so a dockerd
    outage cannot block it. Rotation renames the file (access-<time>.log): a cursor whose inode is no
    longer the live file is finished from the rotated copy first. Only complete lines are consumed."""
    import glob
    d, base = os.path.split(path)
    stem, ext = os.path.splitext(base)
    files = []
    for fp in sorted(glob.glob(os.path.join(d, f"{stem}-*{ext}")), key=lambda f: os.stat(f).st_mtime) + [path]:
        try:
            st = os.stat(fp)
        except OSError:
            continue
        files.append((st.st_ino, fp))
    if not files:
        return cursor or {}
    start, off, filt = 0, 0, since_ts
    if cursor and cursor.get("ino"):
        idx = [i for i, (ino, _) in enumerate(files) if ino == cursor["ino"]]
        if idx:
            start, off, filt = idx[0], int(cursor.get("off", 0)), 0
    budget, new = max_bytes, dict(cursor or {})

    def lines(fp: str, pos: int):
        nonlocal budget
        with safefs.ropen(fp, "rb") as f:
            f.seek(pos)
            for raw in f:
                if not raw.endswith(b"\n") or budget <= 0:
                    break
                budget -= len(raw)
                pos += len(raw)
                yield raw.decode("utf-8", "replace")
            new_pos[0] = pos

    for i, (ino, fp) in enumerate(files[start:], start):
        new_pos = [off if i == start else 0]
        reqs = (r for r in iter_access_logs(lines(fp, new_pos[0])) if r["ts"] >= filt)
        fold_requests(store, reqs)
        new = {"ino": ino, "off": new_pos[0]}
    return new


def binomial_tail(k: int, n: int, p: float) -> float:
    """P(X >= k) for X ~ Binomial(n, p), exact (log space; terms past the mode only shrink)."""
    if k <= 0:
        return 1.0
    if k > n or p <= 0:
        return 0.0
    if p >= 1:
        return 1.0
    lp, lq = math.log(p), math.log1p(-p)
    def term(i):
        return math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq)
    if k <= n * p:                                    # the bulk: 1 - P(X < k), summed the short way
        return max(0.0, min(1.0, 1.0 - sum(term(i) for i in range(0, k))))
    total, i = 0.0, k
    while i <= n:
        t = term(i)
        total += t
        if t < total * 1e-12:
            break
        i += 1
    return min(1.0, total)


# A canary's 5xx rate is a regression when it is above what the previous release would explain: twice its rate, and
# at least half a percentage point more, with 99 % confidence (one-sided exact binomial test). Tested on every
# window, even a thin one: ten failed requests out of ten are evidence however few they are (0.18 called that
# "insufficient data" and, after waiting, promoted the release as thin).
ERROR_CONFIDENCE = 0.01


def regression_verdict(new: dict, old: dict, min_requests: int = 50) -> dict:
    """Compare two release summaries. A regression can be shown on any amount of traffic; 'ok' needs enough of it."""
    n_new, n_old = int(new.get("requests", 0) or 0), int(old.get("requests", 0) or 0)
    findings = []
    if n_new:
        def errors(d, n):
            return round(float(d["error_rate"]) * n) if "error_rate" in d else int(d.get("errors_5xx") or 0)
        k, k_old = errors(new, n_new), errors(old, n_old) if n_old else 0
        base = (k_old + 1) / (n_old + 2)              # the previous release's rate, never taken as exactly zero
        allowed = max(2 * base, base + 0.005)
        pv = binomial_tail(k, n_new, min(allowed, 0.999))
        if k / n_new > allowed and pv < ERROR_CONFIDENCE:
            findings.append(f"5xx rate {k / n_new:.1%} ({k} of {n_new}) vs {k_old / n_old if n_old else 0:.1%}: "
                            f"p = {pv:.2g} that the previous release's rate explains it")
    if not findings and (n_new < min_requests or n_old < min_requests):
        return {"verdict": "insufficient-data",
                "reason": f"need >= {min_requests} requests per release (have {n_new} vs {n_old})"}
    if n_new >= min_requests and n_old >= min_requests and \
            new.get("p95_ms", 0) > max(old.get("p95_ms", 0) * 1.5, old.get("p95_ms", 0) + 50):
        findings.append(f"p95 {new['p95_ms']} ms vs {old['p95_ms']} ms")
    if findings:
        return {"verdict": "regression", "reason": "; ".join(findings)}
    return {"verdict": "ok", "reason": "error rate and p95 within thresholds"}


# A release's own objective (docs/canary.md, D-PROGRESSIVE): an absolute 5xx rate and a p95 latency the canary must
# keep, whatever the previous release did. A breach needs evidence, as a regression does: an exact one-sided
# binomial test that the objective explains what was seen. For latency the test is on the share of
# requests slower than the objective: if the true p95 is within it, at most 5 % of requests are slower. The objective
# has no margin above it (a release exactly at its objective meets it), so each look is held to p < 0.001: re-tested
# every 30 s over two 5-minute steps, a canary exactly at its objective is stopped in under 1 % of runs
# (tools/bench/canary_sim.py --objective, docs/canary.md); at p < 0.01 per look that was 3 to 6 %.
SLO_TAIL = 0.05
SLO_CONFIDENCE = 0.001


def slo_verdict(new: dict, slo: dict, min_requests: int = 50) -> dict:
    n = int(new.get("requests", 0) or 0)
    findings = []
    rate = slo.get("error_rate")
    if rate is not None and n:
        k = int(new.get("errors_5xx") if new.get("errors_5xx") is not None else round(float(new.get("error_rate", 0)) * n))
        pv = binomial_tail(k, n, float(rate))
        if k / n > rate and pv < SLO_CONFIDENCE:
            findings.append(f"5xx rate {k / n:.1%} ({k} of {n}) above the objective {rate:.2%}: p = {pv:.2g}")
    ms = slo.get("p95_ms")
    if ms is not None and n and new.get("hist"):
        slow = slow_count(new["hist"], ms)
        pv = binomial_tail(slow, n, SLO_TAIL)
        if slow / n > SLO_TAIL and pv < SLO_CONFIDENCE:
            findings.append(f"{slow} of {n} requests ({slow / n:.1%}) slower than the objective's p95 of {ms} ms: "
                            f"p = {pv:.2g}")
    if findings:
        return {"verdict": "regression", "reason": "objective broken: " + "; ".join(findings)}
    if n < min_requests:
        return {"verdict": "insufficient-data",
                "reason": f"need >= {min_requests} requests on the canary to judge its objective (have {n})"}
    return {"verdict": "ok", "reason": "within its objective"}


def journal_lines(tag: str, since: str, limit: int = 200000) -> list[str]:
    p = subprocess.run(["journalctl", "--no-pager", "-o", "cat", f"CONTAINER_TAG={tag}", "--since", since,
                        "-n", str(limit)], capture_output=True, text=True, timeout=60)
    return p.stdout.splitlines()


# ------------------------------------------------------------------------------- doctor

def _ts(v: str | None) -> float:
    import datetime as _dt
    try:
        return _dt.datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


def finding(severity: str, title: str, observations: list[str], hypotheses: list[dict] | None = None,
            actions: list[dict] | None = None, subject: str = "platform") -> dict:
    return {"severity": severity, "title": title, "subject": subject, "observations": observations,
            "hypotheses": hypotheses or [], "actions": actions or []}


# where the backups go is backup.env's, root's file: connecting R2 in Bridge only checks a bucket, and until 0.24 both
# backup findings said that alone would do (R11-37)
R2_TARGET = ("write /etc/paas/backup.env for an R2 bucket with monthly repositories (docs/runbooks/backup-restore.md), "
             "then sudo pctl backup run")


def act(cmd: str, risk: str = "safe", why: str = "") -> dict:
    return {"command": cmd, "risk": risk, "why": why}


GIB = 1024 ** 3


def host_pressure(h: dict) -> list[dict]:
    """Absolute limits, independent of any trend: a disk that is nearly full or a host that has almost no memory left
    needs attention now. Thresholds mix a share and a floor so that small and large hosts both get sensible alarms."""
    out: list[dict] = []
    free, total = h.get("disk_free"), h.get("disk_total")
    if free is not None and total:
        share = free / total
        sev = "critical" if free < 1 * GIB or share < 0.03 else "high" if free < 3 * GIB or share < 0.08 else None
        if sev:
            out.append(finding(sev, "Disk is almost full",
                               [f"{free / GIB:.1f} GiB free of {total / GIB:.0f} GiB ({share:.0%})",
                                "when it fills, builds, backups, logs and databases start failing"],
                               [{"text": "Old images and build cache, logs, or backups kept on the same disk", "confidence": "medium"}],
                               [act("pctl capacity"), act("docker system df"),
                                act("docker builder prune --filter until=168h", "changes-state",
                                    "frees build cache only; release images stay so rollback keeps working"),
                                act("journalctl --vacuum-size=500M", "changes-state", "trims the system journal")]))
    avail, mtotal = h.get("mem_available"), h.get("mem_total")
    if avail is not None and mtotal:
        share = avail / mtotal
        if share < 0.05 or avail < 128 * 1024 ** 2:
            out.append(finding("critical" if share < 0.02 else "high", "Host memory is nearly exhausted",
                               [f"{avail / 1024 ** 2:.0f} MiB available of {mtotal / GIB:.1f} GiB ({share:.0%})",
                                "the kernel will start killing processes (OOM) when it runs out"],
                               [{"text": "An app above its usual size, a build running, or limits set above the host",
                                 "confidence": "medium"}],
                               [act("pctl status"), act("pctl capacity")]))
            out[-1]["transient"] = True     # a build can dip memory for minutes: alert only when it lasts (2 runs)
    return out


def doctor(st: dict, audit: dict, drift: dict, cap: dict, history: dict[str, list], events: list[dict],
           backup_age_h: float | None, active_since: dict[str, str] | None = None,
           automation: dict | None = None, backup: dict | None = None, gitops: dict | None = None) -> list[dict]:
    """Pure function: platform facts -> prioritized findings. Unit-testable without Docker."""
    out: list[dict] = []
    if not st.get("proxy"):
        out.append(finding("critical", "Edge proxy is down", ["paas-edge-caddy-1 is not running"],
                           [{"text": "Proxy crashed or was stopped manually", "confidence": "medium"}],
                           [act("pctl edge up", "changes-state", "restart the proxy and re-apply routes")]))
    for a in st.get("apps", []):
        subj = f"{a['app']}/{a['env']}"
        for c in a.get("containers", []):
            if c.get("health") == "unhealthy":
                out.append(finding("high", f"{subj} is unhealthy",
                                   [f"{c['name']} health=unhealthy, restarts={c.get('restarts', 0)}"],
                                   [{"text": "App stopped answering its health check (deadlock, dependency down, or overload)",
                                     "confidence": "medium"}],
                                   [act(f"pctl logs {a['app']} {a['env']} -n 200"),
                                    act("pctl watchdog", "changes-state", "restart it (rate-limited)")], subj))
            elif c.get("state") not in ("running", None):
                out.append(finding("high", f"{subj} container not running", [f"{c['name']} state={c['state']}"],
                                   actions=[act("pctl watchdog", "changes-state")], subject=subj))
            if c.get("restarts", 0) >= 3:
                out.append(finding("medium", f"{subj} restarted {c['restarts']} times",
                                   [f"{c['name']} RestartCount={c['restarts']}"],
                                   [{"text": "Intermittent crashes or OOM kills", "confidence": "medium"}],
                                   [act(f"pctl logs {a['app']} {a['env']} -n 300"),
                                    act(f"pctl rollback {a['app']} {a['env']}", "changes-state", "if it started after the last deploy")],
                                   subj))
        if a.get("pending"):
            p = a["pending"]
            out.append(finding("medium", f"{subj} deploy awaits approval",
                               [f"release {p['release']} risk={p['risk']['level']} ({'; '.join(p['risk']['reasons'])})"],
                               actions=[act(f"pctl approve {a['app']} {a['env']} {p['release']}", "changes-state")],
                               subject=subj))
    drift_keys = {i.split(":")[0] for i in drift.get("issues", [])}
    drift_known = "issues" in drift and not drift.get("pending")
    for key, recs in history.items():
        last = recs[-1] if recs else None
        if last and last.get("result") in ("failed", "blocked"):
            # resolved = Git and the running release agree again (drift-free), or the live release is newer
            if drift_known and key not in drift_keys:
                continue
            if (active_since or {}).get(key, "") > last.get("ts", ""):
                continue
            text = ("blocked: " if last["result"] == "blocked" else "") + \
                " ".join(str(last.get(k, "")) for k in ("stage", "reasons", "logs", "error"))
            app, env = key.split("/", 1)
            cls = classify_failure(text, app, env)
            out.append(finding("medium", f"{key}: last deploy {last['result']} - {cls['title']}",
                               [f"release {last['release']} failed at stage '{last.get('stage', 'policy')}' ({last['ts']})",
                                f"evidence: {cls['evidence'][:240]}"],
                               [{"text": cls["explanation"], "confidence": cls["confidence"]}],
                               [act(c) for c in cls["actions"]], key))
    for f in audit.get("findings", []):
        sev = {"critical": "critical", "high": "high"}.get(f["severity"], "low")
        out.append(finding(sev, f"Security: {f['kind'].replace('_', ' ')}", [f["detail"]],
                           actions=[act("pctl audit")]))
    for issue in drift.get("issues", []):
        out.append(finding("medium", "Drift between Git and running state", [issue],
                           [{"text": "Manual change on the host, or reconcile disabled/failing", "confidence": "medium"}],
                           [act("pctl plan"), act("pctl reconcile", "changes-state")]))
    out += host_pressure(st.get("host") or {})
    mem = cap.get("memory", {})
    if mem.get("budget"):
        used = mem["committed"] / mem["budget"]
        if used > 0.85:
            out.append(finding("medium", "Memory budget almost fully committed",
                               [f"committed {used:.0%} of budget"],
                               actions=[act("pctl capacity"), act("lower memory limits or remove previews", "changes-state")]))
    for key, fc in (cap.get("forecast") or {}).items():
        d, conf = fc.get("days_to_limit"), fc.get("confidence")
        if d is not None and d < 14 and conf in ("medium", "high"):   # low-confidence trends stay quiet
            label = {"mem_used": "Host memory", "disk_used": "Disk"}.get(key, key.replace("_", " "))
            out.append(finding("high" if d < 3 and conf == "high" else "medium",
                               f"{label} will reach its limit in ~{max(d, 0.5):.0f} days at the current growth",
                               [f"robust (Theil-Sen) trend over {fc.get('hours_covered', '?')} h of hourly averages, "
                                f"{fc.get('samples', '?')} samples; confidence {conf}"],
                               [{"text": "A trend is an extrapolation: a one-off import or log burst can look like growth",
                                 "confidence": conf}],
                               [act("pctl capacity")]))
    exposed = ((backup or {}).get("target") or {}).get("exposed")
    if exposed:                       # a local repository the console broker can remove (B-BACKUP)
        out.append(finding("high", "Backups are kept where Bridge's console broker can delete them",
                           [exposed, "whoever takes the broker over can rename or remove the repository, and with it "
                            "every snapshot"],
                           actions=[act("move the repository to a directory only root writes (for example "
                                        "/var/backups/paas, 0700) and set RESTIC_REPOSITORY in /etc/paas/backup.env",
                                        "changes-state", "owner"), act(R2_TARGET, "changes-state", "owner")]))
    if backup_age_h is None and (backup or {}).get("configured") is False:
        out.append(finding("medium", "Backups are not configured",
                           ["no backup target (backup_env, /etc/paas/backup.env by default): the nightly backup "
                            "skips itself until one is set"],
                           actions=[act(R2_TARGET, "changes-state", "owner")]))
    elif backup_age_h is None:
        out.append(finding("medium", "No successful backup recorded", ["no backup.succeeded event"],
                           actions=[act("pctl backup run", "changes-state")]))
    elif backup_age_h > 30:
        out.append(finding("high", f"Last backup is {backup_age_h:.0f} h old", ["backup timer may be failing or disabled"],
                           actions=[act("systemctl status paas-backup.timer"), act("pctl backup run", "changes-state")]))
    au = automation or {}
    names = {"reconcile": "Automatic reconcile", "watchdog": "Watchdog", "metrics": "Metrics",
             "backup": "Nightly backup", "audit": "Security audit"}
    for j in au.get("jobs", []):
        p = j.get("paused")
        if p:
            impact = {"reconcile": "signed Git changes are not applied until someone runs pctl reconcile",
                      "watchdog": "unhealthy apps are not restarted automatically",
                      "backup": "no nightly backup is taken", "metrics": "capacity forecasts stop updating",
                      "audit": "exposure and privilege drift is not checked hourly"}.get(j["name"], "")
            out.append(finding("high" if j["active"] else "low",
                               f"{names.get(j['name'], j['name'])} is marked paused but its timer is running" if j["active"]
                               else f"{names.get(j['name'], j['name'])} paused by {p.get('by', 'owner')}: {p.get('reason', '')}",
                               [f"since {p.get('since', '?')}", impact],
                               actions=[act(f"pctl automation resume {j['name']}", "changes-state", "when the reason no longer applies")]))
        if j.get("failed") and j["name"] != "maintenance":
            out.append(finding("high" if j["name"] in ("reconcile", "watchdog", "backup") else "medium",
                               f"Background job '{j['name']}' failed",
                               [f"paas-{j['name']}.service result={j.get('result')}, last run {j.get('last_run') or 'unknown'}"],
                               [{"text": "The job exits non-zero on every run until its cause is fixed", "confidence": "medium"}],
                               [act(f"journalctl -u paas-{j['name']}.service -n 50"),
                                act(f"pctl {j['name']}" if j["name"] != "backup" else "pctl backup run", "changes-state",
                                    "run it by hand to see the error")]))
    rr = au.get("reboot_required")
    if rr:
        days = (time.time() - _ts(rr.get("since"))) / 86400 if rr.get("since") else 0
        n = int(days)
        out.append(finding("medium" if days >= 7 else "low",
                           "A reboot is pending since today" if n < 1 else f"A reboot is pending for {n} day{'' if n == 1 else 's'}",
                           [f"since {rr.get('since')}: {' '.join(rr.get('packages') or []) or 'see /var/run/reboot-required.pkgs'}",
                            "kernel and libc security fixes are installed but not running until a reboot"],
                           actions=[act("schedule a reboot in a quiet hour (owner): containers come back via paas-boot", "changes-state", "owner")]))
    dk = (au.get("maintenance") or {}).get("docker")
    if dk and not dk.get("ok"):
        out.append(finding("high", "The last Docker maintenance window failed", [dk.get("detail", ""), f"at {dk.get('ts')}"],
                           actions=[act("host/maintenance.sh status"), act("journalctl -u paas-maintenance.service -n 80")]))
    if au.get("mode") == "partial":
        off = [j["name"] for j in au["jobs"] if not j["active"] and not j.get("paused")]
        out.append(finding("medium", f"Some background jobs are off: {', '.join(off)}",
                           [f"paas-{n}.timer is not active" for n in off],
                           [{"text": "Stopped by hand, or paused by an acceptance run that did not finish", "confidence": "medium"}],
                           [act("systemctl start " + " ".join(f"paas-{n}.timer" for n in off), "changes-state")]))
    elif au.get("mode") == "off":
        out.append(finding("low", "Automatic reconcile and self-healing are off",
                           ["no paas-*.timer is active: Git changes, crashes and backups need a manual pctl run"],
                           actions=[act("PAAS_ENABLE_TIMERS=1 host/bootstrap.sh", "changes-state", "owner decision")]))
    go = gitops or {}
    local = bool((go.get("repo") or {}).get("synthetic"))
    host_signers = [s for s in go.get("signers", []) if s.get("private_key_on_host")]
    standalone = [s for s in host_signers if local and s["private_key_on_host"] == STANDALONE_KEY]
    for s in host_signers:
        if s in standalone:
            continue
        out.append(finding("medium", f"Desired state can be signed on this host ({s['principal']})",
                           [f"the private key of allowed signer {s['principal']} ({s['fingerprint'][:20]}...) is at {s['private_key_on_host']}",
                            "root on this host can therefore produce commits that reconcile accepts"],
                           [{"text": "A key from a test or an earlier setup: the standalone key lives at " + STANDALONE_KEY
                                     if local else "Expected for a synthetic test signer; real signers keep their key off the host",
                             "confidence": "high"}],
                           [act("sudo pctl setup --move-signer", "changes-state",
                                "one signed commit moves signing to this server's standard key; the old key stops being trusted")
                            if local else act("replace allowed_signers with your own SSH signing key", "changes-state", "owner")]))
    if (go.get("last_reconcile") or {}).get("skipped"):
        out.append(finding("medium", "No state repository yet", [go["last_reconcile"]["skipped"]],
                           actions=[act("connect GitHub in Bridge > Integrations, or set platform.repo_url", "changes-state")]))
    elif standalone and len(host_signers) == 1:
        out.append(finding("info", f"This server keeps and signs its own desired state ({standalone[0]['principal']})",
                           ["standalone setup: the state repository and its signing key are on this host",
                            "signatures catch a tampered repository, not a compromised host",
                            "the history of desired state is in the backups"],
                           actions=[act("move the state repository and the signing key off the host (docs/runbooks/bootstrap.md)",
                                        "changes-state", "owner, when a compromised host must not be able to sign")]))
    elif local:
        out.append(finding("low", "Desired state comes from a local repository on this host",
                           ["platform.repo_url is a local path: a lost host loses the history of desired state (it is in the backups)"],
                           actions=[act("move the state repository to GitHub", "changes-state", "owner")]))
    bk = backup or {}
    tgt = bk.get("target") or {}
    if tgt.get("where") == "this host" and not bk.get("offsite_copy"):
        out.append(finding("medium", "Backups never leave this host",
                           [f"repository: {tgt.get('provider')} at {tgt.get('endpoint')}"]
                           + [f"not protected against: {x}" for x in tgt.get("does_not_protect_against", [])],
                           [{"text": "Fine for synthetic workloads; real data needs an off-server copy with deletion protection",
                             "confidence": "high"}],
                           [act(R2_TARGET, "changes-state", "owner")]))
    if bk.get("configured") and not bk.get("keys_escrowed"):
        changed = bk.get("keys_changed_since_kit")
        out.append(finding("high" if changed else "medium",
                           "Restore keys changed since the last recovery kit" if changed
                           else "The keys that unlock the backups exist only on this host",
                           ["the restic password and the host age identity are never part of a backup (by design)",
                            "if this host is lost, every backup is unreadable without an offline copy of them"],
                           actions=[act("sudo pctl recovery-kit --passphrase", "safe", "owner: then copy the file off the host"),
                                    act("sudo pctl recovery-kit --to ~/.ssh/<your key>.pub", "safe", "encrypt to your SSH key instead")]))
    rt = bk.get("last_restore_test") or bk.get("last_drill")
    if bk.get("configured") and bk.get("last_run") and not rt:
        out.append(finding("low", "No restore has been tested yet", ["a backup is only as good as its last restore"],
                           actions=[act("pctl backup restore-test", "safe")]))
    failed_recent = [e for e in events[-50:] if e.get("event") in ("deploy.failed", "backup.failed", "watchdog.giveup")]
    if len(failed_recent) >= 5:
        out.append(finding("low", f"{len(failed_recent)} failures among the last 50 events",
                           [f"{e['event']} {e.get('app', '')}/{e.get('env', '')} {e['ts']}" for e in failed_recent[-5:]]))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(out, key=lambda f: order.get(f["severity"], 9))


# --------------------------------------------------------------------------- onboarding

def detect_framework(root: Path) -> dict:
    """Inspect a source tree and propose how to run it on the platform (deterministic)."""
    ev, pkg = [], {}
    if (root / "package.json").is_file():
        pkg = json.loads(safefs.read_text(root / "package.json") or "{}")
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    pyproj = safefs.read_text(root / "pyproject.toml") if (root / "pyproject.toml").is_file() else ""
    reqs = safefs.read_text(root / "requirements.txt") if (root / "requirements.txt").is_file() else ""
    py = pyproj + "\n" + reqs
    cfg = next((root / n for n in ("next.config.js", "next.config.mjs", "next.config.ts") if (root / n).is_file()), None)
    if "next" in deps:
        ev.append(f"package.json depends on next {deps['next']}")
        standalone = bool(cfg and re.search(r"output\s*:\s*['\"]standalone['\"]", safefs.read_text(cfg)))
        ev.append(f"{cfg.name if cfg else 'next.config.*'}: output 'standalone' {'found' if standalone else 'MISSING'}")
        return {"framework": "nextjs", "port": 3000, "memory": "384m", "health_path": "/", "evidence": ev,
                "warnings": [] if standalone else ["Add `output: 'standalone'` to next.config to get a small runtime image"]}
    if "@modelcontextprotocol/sdk" in deps:
        ev.append("package.json depends on @modelcontextprotocol/sdk")
        return {"framework": "mcp-node", "port": 8080, "memory": "128m", "health_path": "/healthz", "evidence": ev,
                "warnings": ["Expose the MCP server over streamable HTTP and add a /healthz route"]}
    for name in ("hono", "fastify", "express", "koa"):
        if name in deps:
            ev.append(f"package.json depends on {name}")
            return {"framework": "node", "port": 3000, "memory": "192m", "health_path": "/healthz", "evidence": ev,
                    "warnings": []}
    if re.search(r"\bmcp\b", py):
        ev.append("python project depends on mcp")
        return {"framework": "mcp-python", "port": 8080, "memory": "128m", "health_path": "/healthz", "evidence": ev,
                "warnings": ["Serve over streamable HTTP and add a /healthz route"]}
    for name, port in (("fastapi", 8000), ("flask", 8000), ("django", 8000)):
        if re.search(rf"\b{name}\b", py, re.I):
            ev.append(f"python project depends on {name}")
            return {"framework": f"python-{name}", "port": port, "memory": "256m", "health_path": "/healthz",
                    "evidence": ev, "warnings": []}
    if (root / "go.mod").is_file():
        ev.append("go.mod present")
        return {"framework": "go", "port": 8080, "memory": "96m", "health_path": "/healthz", "evidence": ev, "warnings": []}
    if (root / "index.html").is_file() or "vite" in deps:
        ev.append("static site (index.html or vite)")
        return {"framework": "static", "port": 8080, "memory": "48m", "health_path": "/", "evidence": ev,
                "warnings": ["Consider Cloudflare Pages for purely static sites (no origin bandwidth)"]}
    if (root / "Dockerfile").is_file():
        ev.append("existing Dockerfile")
        return {"framework": "dockerfile", "port": 8080, "memory": "256m", "health_path": "/healthz", "evidence": ev,
                "warnings": ["Check that the image runs as a non-root numeric uid and exposes a health endpoint"]}
    return {"framework": "unknown", "port": 8080, "memory": "256m", "health_path": "/healthz", "evidence": ev or ["no known markers"],
            "warnings": ["Could not detect the framework; provide a Dockerfile"]}


# ------------------------------------------------------------------------------ release diff

def release_diff(a: dict, b: dict) -> dict:
    """Structured, human-oriented diff between two public release specs (a -> b)."""
    changes: list[dict] = []

    def add(area, field, before, after, note=""):
        if before != after:
            changes.append({"area": area, "field": field, "before": before, "after": after, "note": note})

    sa, sb = a["compose"].get("services", {}), b["compose"].get("services", {})
    for name in sorted(set(sa) | set(sb)):
        if name not in sa:
            changes.append({"area": "services", "field": name, "before": None, "after": "added", "note": ""})
            continue
        if name not in sb:
            changes.append({"area": "services", "field": name, "before": "present", "after": None, "note": "removed"})
            continue
        x, y = sa[name], sb[name]
        add("image", name, x.get("image"), y.get("image"))
        ex, ey = x.get("environment") or {}, y.get("environment") or {}
        for k in sorted(set(ex) | set(ey)):
            add("environment", f"{name}.{k}", ex.get(k), ey.get(k))
        for k in ("command", "entrypoint", "user", "healthcheck", "volumes", "tmpfs"):
            add("runtime", f"{name}.{k}", x.get(k), y.get(k))
    ea, eb = a["env_config"], b["env_config"]
    for k in ("memory", "cpus", "pids", "strategy", "drain_seconds", "wait_timeout", "read_only"):
        add("resources", k, ea.get(k), eb.get(k))
    add("routing", "hosts", sorted(ea.get("hosts", [])), sorted(eb.get("hosts", [])))
    add("secrets", "ciphertext", a.get("secrets_sha256"), b.get("secrets_sha256"),
        "secret values changed (values are never shown)")
    return {"from": a["release"], "to": b["release"], "changes": changes,
            "summary": {area: sum(1 for c in changes if c["area"] == area) for area in dict.fromkeys(c["area"] for c in changes)}}


# ------------------------------------------------------------------------------ stories
# Events are facts; operators need the story: what happened, what the platform did about it, and
# whether anything is still wrong. Deterministic rules only (no model): every sentence comes from a
# recorded event, and each story keeps its evidence.

_UPSTREAM_RE = re.compile(r"^(?P<key>[a-z0-9-]+/[a-z0-9-]+): upstream (?P<a>\S+) -> (?P<b>\S+)$")
_ADDR_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+:\d+$")


def _short(rid) -> str:
    return str(rid or "")[:8]


def _secs(v) -> str:
    """25.72 -> "25.7 s", 4 -> "4 s"; seconds as Bridge shows them."""
    try:
        return f"{float(v):.1f}".removesuffix(".0") + " s"
    except (TypeError, ValueError):
        return "? s"


def _cap(t: str) -> str:
    return t[:1].upper() + t[1:]


def _story(e: dict, kind: str, tone: str, subject: str, title: str, text: str) -> dict:
    return {"ts": e.get("ts", ""), "kind": kind, "tone": tone, "subject": subject, "title": title, "text": text,
            "evidence": [{"ts": e.get("ts", ""), "event": e.get("event", "")}], "count": 1}


def stories(events: list[dict], limit: int = 12) -> list[dict]:
    """Newest first. Repeats of the same story within 15 minutes are folded into one (count)."""
    out: list[dict] = []
    for e in events:
        ev, app, env = e.get("event", ""), e.get("app"), e.get("env")
        subj = f"{app}/{env}" if app and env else "platform"
        s = None
        if ev == "deploy.succeeded":
            reason = str(e.get("reason") or "")
            if reason.startswith("rollback"):
                s = _story(e, "rollback", "info", subj, f"Rolled back {subj}",
                           f"Release {_short(e.get('release'))} is serving again"
                           + f" after a rollback {rollback_how(reason)}".rstrip()
                           + f"; the switch took {_secs(e.get('seconds'))}.")
            else:
                s = _story(e, "deploy", "ok", subj, f"Deployed {subj}",
                           f"Release {_short(e.get('release'))} went live after passing its health check "
                           f"({_secs(e.get('seconds'))}, risk {e.get('risk', 'unknown')}).")
        elif ev == "deploy.failed" and app and e.get("stage") == "desired-state":
            s = _story(e, "deploy", "warn", subj, f"Could not read the desired state of {subj}",
                       f"Commit {str(e.get('commit') or '?')[:12]} cannot be applied: {str(e.get('error') or '')[:200]}. "
                       "The running release kept serving.")
        elif ev == "deploy.failed" and app:
            s = _story(e, "deploy", "warn", subj, f"Rejected a release of {subj}",
                       f"Release {_short(e.get('release'))} stopped at {stage_text(e.get('stage', '?'))}. The previous release "
                       f"kept serving; nothing reached users. {str(e.get('error') or '')[:160]}".strip())
        elif ev == "deploy.failed":
            s = _story(e, "sync", "warn", "platform", "Could not read the desired state",
                       f"Reconcile stopped at {stage_text(e.get('stage', '?'))}; running apps were left unchanged.")
        elif ev == "rollback.auto":
            s = _story(e, "rollback", "bad", subj, f"{subj} recovered by automatic rollback",
                       f"Release {_short(e.get('release'))} kept crashing ({str(e.get('reason') or '')[:120]}). "
                       "The platform rolled back to the previous release and marked this one failed, so "
                       "reconcile will not apply it again until a new commit.")
        elif ev == "routes.refreshed":
            for ch in e.get("changes") or []:
                m = _UPSTREAM_RE.match(str(ch))
                if not m:
                    continue
                a, b, key = m.group("a"), m.group("b"), m.group("key")
                if _ADDR_RE.match(a) and _ADDR_RE.match(b):
                    t = (f"{key} came back on a new address ({a.rsplit(':', 1)[0]} → {b.rsplit(':', 1)[0]}) after a "
                         "restart; the route followed automatically.")
                    out.append(_story(e, "readdress", "info", key, f"{key} moved", t))
                elif _ADDR_RE.match(b):
                    out.append(_story(e, "readdress", "info", key, f"{key} routed by address",
                                      "Requests now go straight to the container's address, independent of Docker's DNS."))
                else:
                    out.append(_story(e, "readdress", "warn", key, f"{key} lost its address",
                                      "The container stopped or left its network; routing by name until it returns, "
                                      "so its old address can never reach another container."))
            continue
        elif ev == "watchdog.revived" and e.get("tmpfs_lost"):
            s = _story(e, "heal", "info", subj, f"Revived {subj}",
                       "Its secret files were gone with the host's memory (a power loss or a boot that stopped early), "
                       "so Docker could not start it; they were written again and the release started.")
        elif ev == "watchdog.revived":
            s = _story(e, "heal", "info", subj, f"Revived {subj}",
                       f"{e.get('had', '?')} running where {e.get('expected', '?')} should be; the missing ones were started again.")
        elif ev == "routes.converged":
            s = _story(e, "heal", "warn", "platform", "Put routes back on the active releases",
                       "A route named another release than the one active (a recovery while the proxy was down, or a "
                       "failed write); the routes were applied again: " + "; ".join(map(str, (e.get("changes") or [])[:3])))
        elif ev == "boot.edge_failed":
            s = _story(e, "heal", "bad", "platform", "The edge proxy did not start after a reboot",
                       "The apps and data services were started anyway; boot runs again in a minute. "
                       f"{str(e.get('error') or '')[:160]}".strip())
        elif ev == "watchdog.giveup":
            s = _story(e, "heal", "bad", subj, f"Stopped restarting {subj}",
                       f"{e.get('container', 'A container')} restarted {e.get('restarts', 'several')} times within the hour; "
                       "restarting it again would hide the problem. It needs a look.")
        elif ev == "deploy.recovered":
            s = _story(e, "heal", "info", subj, f"Finished an interrupted deploy of {subj}", str(e.get("action") or ""))
        elif ev == "backup.succeeded":
            s = _story(e, "backup", "ok", "platform", "Backup completed",
                       f"{e.get('files', '?')} files, {round(float(e.get('bytes') or 0) / 1e6, 1)} MB, "
                       f"in {_secs(e.get('seconds'))}.")
        elif ev == "backup.restore_test":
            ok = e.get("ok")
            s = _story(e, "backup", "ok" if ok else "bad", "platform", "Restore test " + ("passed" if ok else "FAILED"),
                       f"{e.get('checked', '?')} files restored and compared, {e.get('mismatched', '?')} mismatched.")
        elif ev == "backup.failed":
            s = _story(e, "backup", "bad", "platform", "Backup failed", f"Stage '{e.get('stage', '?')}'.")
        elif ev == "audit.violation":
            s = _story(e, "security", "bad" if e.get("severity") == "high" else "warn", "platform",
                       f"Security audit: {e.get('kind', 'finding')}", str(e.get("detail") or ""))
        elif ev == "action.confirmed":
            s = _story(e, "agent", "info", subj, f"Agent proposal confirmed for {subj}",
                       f"{_cap(actor_text(e.get('requested_by')) or 'An agent')} proposed a {e.get('kind', 'change')}; a person confirmed it.")
        elif ev == "boot.rerun":
            bad = e.get("not_serving") or []
            s = _story(e, "boot", "bad" if bad else "info", "platform", "Recovery run (pctl boot)",
                       f"{e.get('serving', 0)} of {e.get('apps', 0)} apps serving {e.get('seconds_after_command', '?')} s "
                       "after the command started." + (f" Not serving: {', '.join(bad)}." if bad else ""))
        elif ev == "external.down":
            s = _story(e, "outside", "bad", str(e.get("host", "?")), f"{e.get('host', 'A site')} stopped working for visitors",
                       "; ".join(e.get("problems") or []) + " (seen from outside; the watch re-checks every 10 minutes).")
        elif ev == "external.up":
            s = _story(e, "outside", "ok", str(e.get("host", "?")), f"{e.get('host', 'A site')} works for visitors again",
                       "Seen from outside: DNS, HTTPS and the response are fine again.")
        elif ev == "host.booted" and float(e.get("seconds_after_boot") or 0) > 900:
            # 0.7.0 recorded manual `pctl boot` runs as boots (uptime-based); the log stays as written
            s = _story(e, "boot", "info", "platform", "Recovery run (pctl boot)",
                       f"{e.get('serving', 0)} of {e.get('apps', 0)} apps serving afterwards.")
        elif ev == "host.booted":
            bad = e.get("not_serving") or []
            s = _story(e, "boot", "bad" if bad else "ok", "platform", "The server restarted",
                       (f"{e.get('serving', 0)} of {e.get('apps', 0)} apps were serving again "
                        f"{e.get('seconds_after_boot', '?')} s after the kernel started, with no one involved."
                        + (f" Not serving: {', '.join(bad)}." if bad else "")))
        elif ev == "automation.paused":
            s = _story(e, "automation", "info", "platform", f"{e.get('job', 'a job')} paused", str(e.get("reason") or ""))
        if s:
            out.append(s)
    out.sort(key=lambda s: s["ts"], reverse=True)
    out = _fold_churn(out)
    folded: list[dict] = []
    for s in out:
        prev = folded[-1] if folded else None
        if prev and prev["kind"] == s["kind"] and prev["subject"] == s["subject"] and prev["title"] == s["title"] \
                and _minutes_between(prev["ts"], s["ts"]) <= 15:
            prev["count"] += 1
            prev["evidence"] += s["evidence"]
            continue
        folded.append(s)
    return folded[:limit]


def _fold_churn(items: list[dict]) -> list[dict]:
    """Several release switches of one app/env within 15 minutes are one story ("switched N times"),
    not N alternating cards. Newest-first input; the newest switch tells what is live now."""
    out, i = [], 0
    while i < len(items):
        s = items[i]
        if s["kind"] in ("deploy", "rollback") and s["tone"] in ("ok", "info"):
            j = i + 1
            while j < len(items) and items[j]["subject"] == s["subject"] and items[j]["kind"] in ("deploy", "rollback") \
                    and items[j]["tone"] in ("ok", "info") and _minutes_between(items[j - 1]["ts"], items[j]["ts"]) <= 15:
                j += 1
            run = items[i:j]
            if len(run) >= 3:
                n_back = sum(1 for x in run if x["kind"] == "rollback")
                live = s["text"].split()[1] if s["text"].startswith("Release ") else "?"
                mins = max(1, round(_minutes_between(run[0]["ts"], run[-1]["ts"])))
                folded = dict(s, kind="switches", tone="info", title=f"{s['subject']} switched releases {len(run)} times",
                              text=f"{len(run) - n_back} deploys and {n_back} rollbacks within {mins} min, each a zero-reload "
                                   f"switch; release {live} is live now.",
                              evidence=[e for x in run for e in x["evidence"]], count=1)
                out.append(folded)
                i = j
                continue
        out.append(s)
        i += 1
    return out


def _minutes_between(a: str, b: str) -> float:
    import datetime as _dt
    try:
        ta = _dt.datetime.fromisoformat(a.replace("Z", "+00:00"))
        tb = _dt.datetime.fromisoformat(b.replace("Z", "+00:00"))
    except ValueError:
        return 1e9
    return abs((ta - tb).total_seconds()) / 60
