#!/usr/bin/env python3
"""X-STANDBY: a takeover between two servers under writes, timed; what was lost, counted.

  tools/dr/dr.py run CONFIG --out DIR      one trial: writes, the failure, the promotion, the takeover
  tools/dr/dr.py judge DIR [DIR ...]       what each trial measured, and the worst over all of them
  tools/dr/dr.py example                   a configuration to start from (docs/dr-test.md)

Only between disposable servers: `run` breaks the primary on purpose (its `fail` hook) and promotes the standby.

run    writes through the primary, once every `interval` seconds, each write carrying a token of its own (p-1, p-2,
       ...) or, against a counter, reading back the value it made. A write counts as acknowledged only when its answer
       arrived (the command exited 0 with what it was asked to print, or the server answered 2xx). After `warmup`
       seconds it runs the `fail` hook (power the primary off, cut its network, pause it), waits `promote_after`
       seconds (the time a person takes to decide) and runs the `promote` hook (`pctl standby promote ...` on the
       standby), then `switch` when given (DNS or the tunnel). From the failure on it also writes through the
       standby (s-1, s-2, ...), asks the standby's `serve` probe every `serve_every` seconds (1), and, when
       given, the `public` one, each until its first good answer and 30 s more (or until `timeout`).
       Once the standby took a write it reads what the standby holds (`read`). It keeps writing through the old
       primary for `watch_old` seconds after the promotion, after the `resume` hook when one is given (the paused
       primary resumed, its link restored): an old primary that still takes writes then is the split brain the
       fencing must prevent. Everything is a line in DIR/events.jsonl, with the monotonic clock and the wall clock.
judge  reads each DIR and reports:
         rpo_writes     acknowledged writes to the primary missing on the promoted standby;
         rpo_seconds    the time between the newest lost write's acknowledgement and that of the newest write before
                        it that survived (0 when nothing was lost): the window of acknowledged data that is gone;
         holes          lost writes older than a surviving one (the loss is not a tail: replication reordered);
         rto_*          seconds from the start of the failure to the standby's first acknowledged write (write),
                        its first good answer (serve) and, when probed, the first good answer through the public
                        name (public); rto is the later of write and serve (the targets' rto_seconds is held to
                        it); promote_seconds and decision_seconds split it;
         split_brain    writes the old primary acknowledged after the standby had taken one (both took writes),
                        and old_after_promote: those it acknowledged after the promotion started;
         standby_lost   writes the promoted standby acknowledged and then did not hold (must be 0).
       A trial that measured nothing (no write acknowledged before the failure, no read of the standby, the standby
       never took a write) is an error, never a pass. With `fence` "none" a split brain is reported as "not
       exclusive", not as a failure: without a fence that powers the primary off, nothing can prevent it
       (docs/standby.md). One JSON document; exit 0 only when every trial measured and met its targets.

Probes and hooks: {"cmd": [argv...], "timeout": 5} runs a command ("{token}" in an argument is the write's token);
{"http": {"url": ..., "method": "POST", "address": "IP", "port": 443, "ca": FILE, "insecure": false, "field": "value"},
"timeout": 5} asks a server, at `address` when given (the name stays in the Host header and the TLS name), so that
each server is reached directly whatever DNS says. A write probe prints or answers nothing in particular (token
mode) or the counter's new value (counter mode, `field` names it in JSON). A read probe prints one token per line,
or answers {"tokens": [...]}.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

TAIL = 2000                      # characters of a hook's output kept in the events

EXAMPLE = {
    "name": "crash-1",
    "scenario": "crash",
    "fence": "provider",
    "mode": "token",
    "interval": 0.5,
    "warmup": 300,
    "promote_after": 0,
    "timeout": 1800,
    "watch_old": 300,
    "primary": {
        "write": {"cmd": ["ssh", "-F", "dr.ssh", "primary", "sudo", "/usr/local/sbin/dr-write", "{token}"], "timeout": 5},
    },
    "standby": {
        "write": {"cmd": ["ssh", "-F", "dr.ssh", "standby", "sudo", "/usr/local/sbin/dr-write", "{token}"], "timeout": 5},
        "read": {"cmd": ["ssh", "-F", "dr.ssh", "standby", "sudo", "/usr/local/sbin/dr-read"], "timeout": 60},
        "serve": {"http": {"url": "https://hello.example.org/healthz", "address": "198.51.100.20", "port": 443},
                  "timeout": 5},
    },
    "public": {"serve": {"http": {"url": "https://hello.example.org/healthz"}, "timeout": 5}},
    "hooks": {
        "before": {"cmd": ["ssh", "-F", "dr.ssh", "standby", "sudo", "pctl", "standby", "status", "--json"], "timeout": 60},
        "fail": {"cmd": ["/usr/local/bin/provider-power-off", "primary"], "timeout": 180},
        "promote": {"cmd": ["ssh", "-F", "dr.ssh", "standby", "sudo", "pctl", "standby", "promote", "--confirm", "PROMOTE"],
                    "timeout": 1800},
        "switch": {"cmd": ["/usr/local/bin/point-dns-at", "198.51.100.20"], "timeout": 300},
        "resume": None,
    },
    "targets": {"rpo_seconds": 90, "rto_seconds": 900},
}

SCENARIOS = ("crash", "partition", "pause")
FENCES = ("provider", "lease", "none")
MODES = ("token", "counter")


class ConfigError(ValueError):
    pass


# ------------------------------------------------------------------------------------------------------------ config
def _probe(spec, where: str, need: bool = True):
    if spec is None:
        if need:
            raise ConfigError(f"{where}: missing")
        return None
    if not isinstance(spec, dict) or ("cmd" in spec) == ("http" in spec):
        raise ConfigError(f"{where}: one of cmd or http")
    t = spec.get("timeout", 5)
    if not isinstance(t, (int, float)) or not 0 < t <= 7200:
        raise ConfigError(f"{where}: timeout must be 0-7200 seconds")
    if "cmd" in spec:
        c = spec["cmd"]
        if not (isinstance(c, list) and c and all(isinstance(x, str) for x in c)):
            raise ConfigError(f"{where}: cmd must be a list of strings")
    else:
        h = spec["http"]
        if not isinstance(h, dict) or urlsplit(str(h.get("url", ""))).scheme not in ("http", "https"):
            raise ConfigError(f"{where}: http.url must be http:// or https://")
        if h.get("method", "GET") not in ("GET", "POST"):
            raise ConfigError(f"{where}: http.method GET or POST")
    return spec


def load_config(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raise ConfigError("the configuration is a JSON object")
    c = dict(raw)
    c.setdefault("name", "trial")
    c.setdefault("scenario", "crash")
    c.setdefault("fence", "none")
    c.setdefault("mode", "token")
    if c["scenario"] not in SCENARIOS:
        raise ConfigError(f"scenario: one of {', '.join(SCENARIOS)}")
    if c["fence"] not in FENCES:
        raise ConfigError(f"fence: one of {', '.join(FENCES)}")
    if c["mode"] not in MODES:
        raise ConfigError(f"mode: one of {', '.join(MODES)}")
    for k, lo, hi, d in (("interval", 0.01, 60, 0.5), ("warmup", 0, 86400, 300), ("promote_after", 0, 86400, 0),
                         ("timeout", 1, 86400, 1800), ("watch_old", 0, 86400, 300), ("serve_every", 0.05, 60, 1)):
        v = c.setdefault(k, d)
        if not isinstance(v, (int, float)) or isinstance(v, bool) or not lo <= v <= hi:
            raise ConfigError(f"{k}: {lo}-{hi}")
    p, s, h = c.get("primary") or {}, c.get("standby") or {}, c.get("hooks") or {}
    for k, v in (("primary", p), ("standby", s), ("hooks", h), ("public", c.get("public") or {}),
                 ("targets", c.get("targets") or {})):
        if not isinstance(v, dict):
            raise ConfigError(f"{k}: an object")
    c["hooks"] = h
    _probe(p.get("write"), "primary.write")
    _probe(s.get("write"), "standby.write")
    _probe(s.get("read"), "standby.read", need=c["mode"] == "token")
    _probe(s.get("serve"), "standby.serve", need=False)
    _probe((c.get("public") or {}).get("serve"), "public.serve", need=False)
    for name in ("fail", "promote"):
        _probe(h.get(name), f"hooks.{name}")
    for name in ("before", "switch", "resume"):
        _probe(h.get(name), f"hooks.{name}", need=False)
    if c["mode"] == "token":
        for who in ("primary", "standby"):
            w = c[who]["write"]
            text = json.dumps(w)
            if "{token}" not in text:
                raise ConfigError(f"{who}.write: token mode needs {{token}} in the command or the URL")
    t = c.setdefault("targets", {})
    for k in t:
        if k not in ("rpo_seconds", "rpo_writes", "rto_seconds"):
            raise ConfigError(f"targets: unknown {k}")
    return c


# ------------------------------------------------------------------------------------------------------------ probes
class _Direct(http.client.HTTPSConnection):
    """HTTPS to one address, with the URL's name in SNI and in the certificate check."""

    def __init__(self, name: str, address: str, port: int, context: ssl.SSLContext, timeout: float):
        super().__init__(address, port, timeout=timeout, context=context)
        self._name = name

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._name)


def _http(h: dict, timeout: float, token: str | None):
    url = h["url"].replace("{token}", token or "")
    u = urlsplit(url)
    port = int(h.get("port") or u.port or (443 if u.scheme == "https" else 80))
    address = h.get("address") or u.hostname
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if u.scheme == "https":
        ctx = ssl.create_default_context(cafile=h.get("ca"))
        if h.get("insecure"):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = _Direct(u.hostname, address, port, ctx, timeout)
    else:
        conn = http.client.HTTPConnection(address, port, timeout=timeout)
    try:
        conn.request(h.get("method", "GET"), path, headers={"Host": u.netloc, "Cache-Control": "no-store",
                                                           "Connection": "close"})
        r = conn.getresponse()
        body = r.read(1 << 20)
    finally:
        conn.close()
    return 200 <= r.status < 300, r.status, body.decode("utf-8", "replace")


def call(spec: dict, token: str | None = None) -> dict:
    """One probe or hook. ok, the output (bounded), the time it took. Never raises for the probed side's failures."""
    t0 = time.monotonic()
    timeout = float(spec.get("timeout", 5))
    try:
        if "cmd" in spec:
            argv = [a.replace("{token}", token or "") for a in spec["cmd"]]
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
            ok, code, out = r.returncode == 0, r.returncode, r.stdout
            err = r.stderr[-TAIL:]
        else:
            ok, code, out = _http(spec["http"], timeout, token)
            err = ""
    except subprocess.TimeoutExpired:
        ok, code, out, err = False, "timeout", "", f"no answer within {timeout:g} s"
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
        ok, code, out, err = False, type(e).__name__, "", str(e)[:300]
    return {"ok": ok, "code": code, "out": out, "err": err, "lat": round(time.monotonic() - t0, 4)}


def counter_value(spec: dict, out: str) -> int | None:
    field = (spec.get("http") or {}).get("field", "value")
    try:
        v = json.loads(out)[field] if "http" in spec else int(out.strip().splitlines()[-1])
        return int(v) if not isinstance(v, bool) else None
    except (ValueError, KeyError, TypeError, IndexError, json.JSONDecodeError):
        return None


def tokens_of(spec: dict, out: str) -> list[str] | None:
    if "http" in spec:
        try:
            t = json.loads(out)["tokens"]
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            return None
        return [str(x) for x in t] if isinstance(t, list) else None
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


# ------------------------------------------------------------------------------------------------------------ run
class Log:
    def __init__(self, path: Path):
        self.f = path.open("a", encoding="utf-8")
        self.lock = threading.Lock()

    def __call__(self, ev: str, **kw) -> dict:
        rec = {"ev": ev, "m": round(time.monotonic(), 4), "t": round(time.time(), 4), **kw}
        with self.lock:
            self.f.write(json.dumps(rec, sort_keys=True) + "\n")
            self.f.flush()
        return rec

    def close(self):
        self.f.close()


class Writer(threading.Thread):
    """Writes through one server every `interval` s until stopped; each answer is an event."""

    def __init__(self, log: Log, who: str, spec: dict, mode: str, interval: float, prefix: str):
        super().__init__(daemon=True)
        self.log, self.who, self.spec, self.mode, self.interval, self.prefix = log, who, spec, mode, interval, prefix
        self.stop = threading.Event()
        self.first_ack = threading.Event()
        self.acked = 0

    def run(self):
        k, nxt = 0, time.monotonic()
        while not self.stop.is_set():
            k += 1
            token = f"{self.prefix}-{k}"
            sent = time.monotonic()
            r = call(self.spec, token if self.mode == "token" else None)
            ok = r["ok"]
            kw = {"who": self.who, "k": k, "sent": round(sent, 4), "lat": r["lat"]}
            if self.mode == "token":
                kw["token"] = token
            else:
                v = counter_value(self.spec, r["out"]) if ok else None
                ok = v is not None
                kw["value"] = v
            if not ok:
                kw["code"], kw["err"] = r["code"], (r["err"] or r["out"])[-200:]
            self.log("write", ok=ok, **kw)
            if ok:
                self.acked += 1
                self.first_ack.set()
            nxt = max(nxt + self.interval, time.monotonic())
            self.stop.wait(max(0.0, nxt - time.monotonic()))


class Prober(threading.Thread):
    """Asks a serve probe every `every` seconds; stops `after` seconds past its first good answer."""

    def __init__(self, log: Log, who: str, spec: dict, every: float = 1.0, after: float = 30):
        super().__init__(daemon=True)
        self.log, self.who, self.spec, self.every, self.after = log, who, spec, every, after
        self.stop = threading.Event()
        self.first_ok = threading.Event()

    def run(self):
        until = None
        while not self.stop.is_set() and (until is None or time.monotonic() < until):
            r = call(self.spec)
            self.log("serve", who=self.who, ok=r["ok"], code=r["code"], lat=r["lat"])
            if r["ok"] and until is None:
                until = time.monotonic() + self.after
                self.first_ok.set()
            self.stop.wait(self.every)


def hook(log: Log, name: str, spec: dict | None) -> dict | None:
    if not spec:
        return None
    log(f"{name}_start")
    r = call(spec)
    log(f"{name}_end", ok=r["ok"], code=r["code"], out=r["out"][-TAIL:], err=r["err"][-TAIL:], lat=r["lat"])
    return r


def run(cfg: dict, out: Path, sleep=time.sleep) -> int:
    out.mkdir(parents=True, exist_ok=True)
    (out / "config.json").write_text(json.dumps(cfg, indent=1, sort_keys=True) + "\n")
    log = Log(out / "events.jsonl")
    log("start", name=cfg["name"], scenario=cfg["scenario"], fence=cfg["fence"], mode=cfg["mode"],
        interval=cfg["interval"], warmup=cfg["warmup"], targets=cfg["targets"], host=socket.gethostname())
    h, mode, iv = cfg["hooks"], cfg["mode"], cfg["interval"]
    pw = Writer(log, "primary", cfg["primary"]["write"], mode, iv, "p")
    sw = Writer(log, "standby", cfg["standby"]["write"], mode, iv, "s")
    probes = [Prober(log, who, spec, cfg["serve_every"]) for who, spec in (("standby", cfg["standby"].get("serve")),
                                                       ("public", (cfg.get("public") or {}).get("serve"))) if spec]
    try:
        pw.start()
        sleep(cfg["warmup"])
        hook(log, "before", h.get("before"))
        hook(log, "fail", h["fail"])
        sw.start()
        for p in probes:
            p.start()
        sleep(cfg["promote_after"])
        hook(log, "promote", h["promote"])
        hook(log, "switch", h.get("switch"))
        hook(log, "resume", h.get("resume"))
        deadline = time.monotonic() + cfg["timeout"]
        while not sw.first_ack.is_set() and time.monotonic() < deadline:
            sw.first_ack.wait(1.0)
        if not sw.first_ack.is_set():
            log("gave_up", waited=cfg["timeout"])
        sleep(cfg["watch_old"])
        for p in probes:                 # each serve probe gets until the deadline for its first good answer
            p.first_ok.wait(max(0.0, deadline - time.monotonic()))
        pw.stop.set()
        sw.stop.set()
        for t in (pw, sw):
            t.join(timeout=60)
        if mode == "token" and sw.first_ack.is_set():
            r = call(cfg["standby"]["read"])
            toks = tokens_of(cfg["standby"]["read"], r["out"]) if r["ok"] else None
            log("read", ok=toks is not None, tokens=toks, code=r["code"], err=r["err"][-300:])
        for p in probes:
            p.stop.set()
            p.join(timeout=30)
        log("end")
    finally:
        pw.stop.set()
        sw.stop.set()
        log.close()
    return 0


# ------------------------------------------------------------------------------------------------------------ judge
def read_events(d: Path) -> list[dict]:
    out = []
    with (d / "events.jsonl").open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass                     # a line cut off by a crash of the harness itself
    return out


def _first(evs: list[dict], ev: str, **match) -> dict | None:
    return next((e for e in evs if e["ev"] == ev and all(e.get(k) == v for k, v in match.items())), None)


def _pct(xs: list[float], q: float) -> float | None:
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 4)


def measure(evs: list[dict]) -> dict:
    """The numbers of one trial (see the module's docstring). Times are monotonic seconds; errors name what is missing."""
    start = _first(evs, "start") or {}
    mode, fence = start.get("mode", "token"), start.get("fence", "none")
    fail_s, fail_e = _first(evs, "fail_start"), _first(evs, "fail_end")
    prom_s, prom_e = _first(evs, "promote_start"), _first(evs, "promote_end")
    errors = []
    if not fail_s or not prom_s:
        errors.append("the trial never reached the failure and the promotion")
        return {"errors": errors}
    tf, tps = fail_s["m"], prom_s["m"]
    writes = [e for e in evs if e["ev"] == "write"]
    pa = [e for e in writes if e["who"] == "primary" and e["ok"]]
    sa = [e for e in writes if e["who"] == "standby" and e["ok"]]
    pre = [e for e in pa if e["sent"] < tps]          # sent before the promotion began: the old primary's own era
    if not [e for e in pa if e["m"] < tf]:
        errors.append("no write acknowledged before the failure: nothing to lose, nothing measured")
    if not sa:
        errors.append("the standby never acknowledged a write")
    res: dict = {"scenario": start.get("scenario"), "fence": fence, "mode": mode, "name": start.get("name"),
                 "primary_acked": len(pa), "standby_acked": len(sa),
                 "attempts": len(writes), "acked_after_failure": len([e for e in pre if e["m"] >= tf])}
    first_s = min(sa, key=lambda e: e["m"]) if sa else None
    if mode == "counter":
        # a counter row: the standby's first write returns the value it found plus one, so 1..value-1 survived
        if first_s is not None:
            survived_upto = first_s["value"] - 1
            lost = sorted((e for e in pre if e["value"] > survived_upto), key=lambda e: e["value"])
            surv = [e for e in pre if e["value"] <= survived_upto]
            res["holes"] = 0
            res["standby_lost"] = None               # a counter cannot show it
            order = "value"
        else:
            lost, surv, order = [], [], "value"
    else:
        rd = next((e for e in reversed(evs) if e["ev"] == "read"), None)
        if not rd or not rd.get("ok"):
            errors.append("no read of what the promoted standby holds")
            present = None
        else:
            present = set(rd["tokens"])
        if present is not None:
            lost = sorted((e for e in pre if e["token"] not in present), key=lambda e: e["k"])
            surv = [e for e in pre if e["token"] in present]
            res["holes"] = len([e for e in lost if any(s["k"] > e["k"] for s in surv)])
            res["standby_lost"] = len([e for e in sa if e["token"] not in present])
            unacked = [e for e in writes if e["who"] == "primary" and not e["ok"] and e.get("token") in present]
            res["unacknowledged_present"] = len(unacked)
        else:
            lost, surv = [], []
        order = "k"
    if (mode == "counter" and first_s is not None) or (mode == "token" and "holes" in res):
        res["rpo_writes"] = len(lost)
        if lost:
            oldest = lost[0][order]
            before = [e for e in surv if e[order] < oldest]
            base = max(before, key=lambda e: e[order])["m"] if before else start.get("m", tf)
            res["rpo_seconds"] = round(max(e["m"] for e in lost) - base, 3)
        else:
            res["rpo_seconds"] = 0.0
        last_pre_fail = [e for e in pa if e["m"] < tf]
        res["last_ack_before_failure"] = round(tf - max(e["m"] for e in last_pre_fail), 3) if last_pre_fail else None
    if first_s is not None:
        res["rto_write"] = round(first_s["m"] - tf, 3)
        # both took writes: the old primary acknowledged a write after the standby's first
        sb = [e for e in pa if e["m"] > first_s["m"]]
        res["split_brain"] = len(sb)
    res["old_after_promote"] = len([e for e in pa if e["sent"] >= tps])
    for who in ("standby", "public"):
        ok = [e for e in evs if e["ev"] == "serve" and e["who"] == who and e["ok"]]
        if ok:
            res[f"rto_{who if who == 'public' else 'serve'}"] = round(min(e["m"] for e in ok) - tf, 3)
            later = [e for e in evs if e["ev"] == "serve" and e["who"] == who and e["m"] > min(x["m"] for x in ok)]
            res[f"{who}_flaps"] = len([e for e in later if not e["ok"]])
    if "rto_write" in res:
        # the takeover is done when the standby both takes writes and answers
        res["rto"] = max(res["rto_write"], res.get("rto_serve", res["rto_write"]))
    res["promote_seconds"] = round(prom_e["m"] - tps, 3) if prom_e else None
    res["promote_ok"] = bool(prom_e and prom_e.get("ok"))
    res["decision_seconds"] = round(tps - (fail_e or fail_s)["m"], 3)
    res["fail_seconds"] = round(fail_e["m"] - tf, 3) if fail_e else None
    lat = [e["lat"] for e in pa if e["m"] < tf]
    res["write_latency_p50"], res["write_latency_p99"] = _pct(lat, 0.5), _pct(lat, 0.99)
    if prom_e and not prom_e.get("ok"):
        errors.append(f"the promote hook failed ({prom_e.get('code')})")
    if _first(evs, "gave_up"):
        errors.append("gave up waiting for the standby to take a write")
    res["errors"] = errors
    return res


def verdict(res: dict, targets: dict) -> dict:
    fails, notes = [], []
    if res.get("errors"):
        return {"ok": False, "measured": False, "fails": res["errors"], "notes": notes}
    for k, key in (("rpo_seconds", "rpo_seconds"), ("rpo_writes", "rpo_writes"), ("rto_seconds", "rto")):
        if k in targets and res.get(key) is not None and res[key] > targets[k]:
            fails.append(f"{key} {res[key]} over the target {targets[k]}")
    if res.get("standby_lost"):
        fails.append(f"the promoted standby lost {res['standby_lost']} writes it had acknowledged")
    if res.get("holes"):
        fails.append(f"{res['holes']} lost writes are older than a surviving one")
    sb = res.get("split_brain") or 0
    if sb:
        if res.get("fence") == "none":
            notes.append(f"not exclusive: the old primary took {sb} writes after the standby took one (no fence)")
        else:
            fails.append(f"split brain: the old primary took {sb} writes after the standby took one "
                         f"(fence {res.get('fence')})")
    return {"ok": not fails, "measured": True, "fails": fails, "notes": notes}


def judge(dirs: list[Path]) -> tuple[dict, int]:
    trials = []
    for d in dirs:
        evs = read_events(d)
        start = _first(evs, "start") or {}
        res = measure(evs)
        trials.append({"dir": str(d), **res, "verdict": verdict(res, start.get("targets") or {})})
    measured = [t for t in trials if t["verdict"]["measured"]]

    def worst(k):
        xs = [t[k] for t in measured if t.get(k) is not None]
        return max(xs) if xs else None
    summary = {"trials": len(trials), "measured": len(measured), "passed": len([t for t in trials if t["verdict"]["ok"]]),
               "worst": {k: worst(k) for k in ("rpo_seconds", "rpo_writes", "rto", "rto_write", "rto_serve", "rto_public",
                                                 "promote_seconds", "split_brain")},
               "median": {k: (round(statistics.median(xs), 3) if xs else None)
                          for k in ("rpo_seconds", "rto", "rto_write", "rto_serve")
                          for xs in [[t[k] for t in measured if t.get(k) is not None]]},
               "split_brain_trials": len([t for t in measured if t.get("split_brain")])}
    ok = bool(trials) and all(t["verdict"]["ok"] for t in trials)
    return {"ok": ok, "summary": summary, "trials": trials}, (0 if ok else 1)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("config")
    r.add_argument("--out", required=True)
    j = sub.add_parser("judge")
    j.add_argument("dirs", nargs="+")
    sub.add_parser("example")
    a = ap.parse_args(argv)
    if a.cmd == "example":
        print(json.dumps(EXAMPLE, indent=1))
        return 0
    if a.cmd == "run":
        try:
            cfg = load_config(json.loads(Path(a.config).read_text()))
        except (ConfigError, json.JSONDecodeError, OSError) as e:
            print(f"dr.py: {a.config}: {e}", file=sys.stderr)
            return 2
        out = Path(a.out)
        if (out / "events.jsonl").exists():
            print(f"dr.py: {out} already holds a trial; one directory per trial", file=sys.stderr)
            return 2
        return run(cfg, out)
    doc, rc = judge([Path(d) for d in a.dirs])
    print(json.dumps(doc, indent=1, sort_keys=True))
    return rc


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
