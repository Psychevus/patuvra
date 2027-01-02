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
         rpo_writes     acknowledged writes to the primary missing on the promoted standby: every one it was sent before the
                        standby took its first, also while the promotion ran (up to 0.28 in work those were in no number);
         rpo_seconds    the time between the newest lost write's acknowledgement and that of the newest write before
                        it that survived (0 when nothing was lost): the window of acknowledged data that is gone;
         holes          lost writes older than a surviving one (the loss is not a tail: replication reordered);
         timeline       every moment on one clock, in seconds from the start of the failure: refused (the first request
                        from outside that failed), detected (the first time the `detect` probe said yes: somebody was
                        told), promote_started, promoted, switched, first_read and first_write (of the standby itself),
                        public_read and public_write (through the public name). A moment that was not measured is null,
                        never the one before it;
         outage         {"reads", "writes"}: from `refused` to the public name's first good answer and first
                        acknowledged write after it. This is what a visitor waits; promote_seconds is how long one
                        command took, and says nothing about the time before and after it;
         rto_*          seconds from the start of the failure to the standby's first acknowledged write (write),
                        its first good answer (serve) and, when probed, the first good answer through the public
                        name (public); rto is the later of write and serve (the targets' rto_seconds is held to
                        it); detection_seconds (failure to the message), decision_seconds (failure to the command)
                        and promote_seconds split it;
         split_brain    writes the old primary acknowledged after the standby had taken one (both took writes), and
                        split_brain_lost: how many of them the standby does not hold; lost_writes: these and those of
                        rpo_writes, each once (the target rpo_writes is held to it); old_after_promote: those it was sent
                        after the promotion started, old_after_promoted: after it had ended. Until it ends a fence may still
                        be closing, and what is lost by then is in rpo_writes; after it nothing may come any more;
         public_lost    writes acknowledged through the public name that the standby does not hold, whenever it was, and the
                        window of them (public_lost_seconds). They are held to the targets rpo_writes and rpo_seconds too,
                        unless `public_lost` names a number of its own;
         readiness      for the standby's and the public name's `serve` probe and the public writes: "ok", "failed" (asked,
                        and never a good answer), "not measured" (asked for, and no answer is in the events) or "not asked".
                        With one that failed `rto` is null, and the trial has failed;
         standby_lost   writes the promoted standby acknowledged and then did not hold (must be 0).
       A trial that measured nothing (no write acknowledged before the failure, no read of the standby, the standby
       never took a write, a probe that was asked for and left nothing) is an error, never a pass; so is a target whose figure
       was not measured a failure. With `fence` "none" a split brain is reported as "not exclusive", not as a failure: without
       a fence that powers the primary off, nothing can prevent it (docs/standby.md). One JSON document; exit 0 only when every trial measured and met its targets.

A planned move is a trial too: scenario "planned", fence "handover" (docs/dr-test.md). Its `fail` hook starts
`pctl standby hand-over` on the primary and comes back at once, `promote` is `pctl standby promote --when-handed-over`.
The primary goes on serving after both have begun, so EVERY write it acknowledged has to be on the standby, whenever
it was; `gap_seconds` is the time between its last acknowledged write and the standby's first: that long nobody could
write. The target for it is `rpo_writes` 0.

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
import math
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
    "public": {"serve": {"http": {"url": "https://hello.example.org/healthz"}, "timeout": 5},
               "write": {"http": {"url": "https://hello.example.org/dr?token={token}", "method": "POST"}, "timeout": 5}},
    "detect": {"cmd": ["/usr/local/bin/standby-message-arrived"], "timeout": 5},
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

SCENARIOS = ("crash", "partition", "pause", "planned")
FENCES = ("provider", "lease", "handover", "none")
MODES = ("token", "counter")
TARGETS = {"rpo_seconds": "rpo_seconds", "rpo_writes": "rpo_writes", "rto_seconds": "rto", "gap_seconds": "gap_seconds", "public_lost": "public_lost"}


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
    _probe((c.get("public") or {}).get("write"), "public.write", need=False)
    _probe(c.get("detect"), "detect", need=False)
    for name in ("fail", "promote"):
        _probe(h.get(name), f"hooks.{name}")
    for name in ("before", "switch", "resume"):
        _probe(h.get(name), f"hooks.{name}", need=False)
    if c["mode"] == "token":
        for who in ("primary", "standby", "public"):
            w = (c.get(who) or {}).get("write")
            if w and "{token}" not in json.dumps(w):
                raise ConfigError(f"{who}.write: token mode needs {{token}} in the command or the URL")
    t = c.setdefault("targets", {})
    for k, v in t.items():
        if k not in TARGETS:
            raise ConfigError(f"targets: unknown {k}")
        if not _limit(v):
            raise ConfigError(f"targets: {k} must be a number, 0 or more")
    return c


def _limit(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


def asked_for(cfg: dict) -> dict:
    """What a trial has to measure beyond the writes: a probe that left nothing is not one that nobody asked for."""
    pub = cfg.get("public") or {}
    return {"standby": bool((cfg.get("standby") or {}).get("serve")), "public": bool(pub.get("serve")), "public_writes": bool(pub.get("write")),
            "detect": bool(cfg.get("detect"))}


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
        self.acked, self.last_ok, self.last_bad = 0, 0.0, 0.0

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
                self.acked, self.last_ok = self.acked + 1, time.monotonic()
                self.first_ack.set()
            else:
                self.last_bad = time.monotonic()
            nxt = max(nxt + self.interval, time.monotonic())
            self.stop.wait(max(0.0, nxt - time.monotonic()))


class Prober(threading.Thread):
    """Asks a serve probe every `every` seconds; stops `after` seconds past its first good answer. `moved`: the name leads to
    the old server at first, and a good answer counts only once it has failed, or once this event says that it leads to the new one."""

    def __init__(self, log: Log, who: str, spec: dict, every: float = 1.0, after: float = 30, ev: str = "serve",
                 moved: threading.Event | None = None):
        super().__init__(daemon=True)
        self.log, self.who, self.spec, self.every, self.after, self.ev, self.moved = log, who, spec, every, after, ev, moved
        self.stop = threading.Event()
        self.first_ok = threading.Event()

    def run(self):
        until, counts = None, self.moved is None
        while not self.stop.is_set() and (until is None or time.monotonic() < until):
            counts = counts or self.moved.is_set()
            r = call(self.spec)
            self.log(self.ev, who=self.who, ok=r["ok"], code=r["code"], lat=r["lat"])
            counts = counts or not r["ok"]
            if r["ok"] and counts and until is None:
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
        interval=cfg["interval"], warmup=cfg["warmup"], targets=cfg["targets"], asked=asked_for(cfg), host=socket.gethostname())
    h, mode, iv = cfg["hooks"], cfg["mode"], cfg["interval"]
    pw = Writer(log, "primary", cfg["primary"]["write"], mode, iv, "p")
    sw = Writer(log, "standby", cfg["standby"]["write"], mode, iv, "s")
    moved = threading.Event()
    probes = [Prober(log, who, spec, cfg["serve_every"], moved=m) for who, spec, m in (("standby", cfg["standby"].get("serve"), None),
                                                       ("public", (cfg.get("public") or {}).get("serve"), moved)) if spec]
    seen = Prober(log, "detect", cfg["detect"], cfg["serve_every"], after=0, ev="detect") if cfg.get("detect") else None
    pub = (cfg.get("public") or {}).get("write")
    visitor = Writer(log, "public", pub, mode, iv, "v") if pub else None
    try:
        pw.start()
        if visitor:
            visitor.start()                 # through the public name all the time: it finds the outage, and its end
        sleep(cfg["warmup"])
        hook(log, "before", h.get("before"))
        hook(log, "fail", h["fail"])
        sw.start()
        for p in [*probes, *([seen] if seen else [])]:
            p.start()
        sleep(cfg["promote_after"])
        hook(log, "promote", h["promote"])
        hook(log, "switch", h.get("switch"))
        moved.set()
        hook(log, "resume", h.get("resume"))
        deadline = time.monotonic() + cfg["timeout"]
        while not sw.first_ack.is_set() and time.monotonic() < deadline:
            sw.first_ack.wait(1.0)
        if not sw.first_ack.is_set():
            log("gave_up", waited=cfg["timeout"])
        sleep(cfg["watch_old"])
        for p in probes:                 # each serve probe gets until the deadline for its first good answer
            p.first_ok.wait(max(0.0, deadline - time.monotonic()))
        if visitor:
            began = time.monotonic()
            while time.monotonic() < deadline and visitor.last_ok < began and visitor.last_bad >= visitor.last_ok:
                sleep(min(1.0, iv))
        writers = [w for w in (pw, sw, visitor) if w]
        for w in writers:
            w.stop.set()
        for w in writers:
            w.join(timeout=60)
        if mode == "token" and sw.first_ack.is_set():
            r = call(cfg["standby"]["read"])
            toks = tokens_of(cfg["standby"]["read"], r["out"]) if r["ok"] else None
            log("read", ok=toks is not None, tokens=toks, code=r["code"], err=r["err"][-300:])
        for p in [*probes, *([seen] if seen else [])]:
            p.stop.set()
            p.join(timeout=30)
        log("end")
    finally:
        for w in (pw, sw, visitor):
            if w:
                w.stop.set()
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


def timeline(evs: list[dict], tf: float) -> dict:
    """Every moment of the takeover on the harness's one clock, from the failure on; None: nobody measured it. A visitor's
    outage begins with the first request that fails, and ends with the first one after it that is answered."""
    def at(e: dict | None) -> float | None:
        return round(e["m"] - tf, 3) if e else None

    def first(ev: str, who: str, ok: bool, after: float | None = 0.0) -> float | None:
        return None if after is None else at(next((e for e in evs if e["ev"] == ev and e.get("who") == who and bool(e["ok"]) == ok
                                                   and e.get("sent", e["m"]) - tf >= after - 1e-3), None))
    bad = {k: first(k, "public", False) for k in ("serve", "write")}
    known = [x for x in bad.values() if x is not None]
    out = {"refused": min(known) if known else None, "detected": first("detect", "detect", True),
           "promote_started": at(_first(evs, "promote_start")), "promoted": at(_first(evs, "promote_end")), "switched": at(_first(evs, "switch_end")),
           "first_read": first("serve", "standby", True), "first_write": first("write", "standby", True),
           "public_read": first("serve", "public", True, bad["serve"]), "public_write": first("write", "public", True, bad["write"])}
    return {**out, "outage": {what: None if out[k] is None else round(out[k] - out["refused"], 3)
                              for what, k in (("reads", "public_read"), ("writes", "public_write"))}}


def _acked(writes: list[dict], who: str) -> list[dict]:
    """The acknowledged writes of one side, each once, as it was first answered: it is counted by what it carried, not by lines."""
    seen: dict = {}
    for e in writes:
        if e["who"] == who and e["ok"]:
            seen.setdefault(e["k"], e)
    return list(seen.values())


def _loss(lost: list[dict], kept: list[dict], order: str, began: float) -> float:
    """From the newest write before the oldest lost one that survived to the newest lost one: the window of data that is gone."""
    if not lost:
        return 0.0
    oldest = min(e[order] for e in lost)
    before = [e for e in kept if e[order] < oldest]
    return round(max(e["m"] for e in lost) - (max(before, key=lambda e: e[order])["m"] if before else began), 3)


def measure(evs: list[dict], asked: dict | None = None) -> dict:
    """The numbers of one trial (see the module's docstring). Times are monotonic seconds; errors name what is missing. `asked`: what the
    trial was to measure (`asked_for`), when its events do not say so themselves; without either, what left an answer was asked for."""
    start = _first(evs, "start") or {}
    mode, fence = start.get("mode", "token"), start.get("fence", "none")
    fail_s, fail_e = _first(evs, "fail_start"), _first(evs, "fail_end")
    prom_s, prom_e = _first(evs, "promote_start"), _first(evs, "promote_end")
    errors = []
    if not fail_s or not prom_s:
        errors.append("the trial never reached the failure and the promotion")
        return {"errors": errors}
    asked = start.get("asked") or asked or {}
    tf, tps, began = fail_s["m"], prom_s["m"], start.get("m", fail_s["m"])
    writes = [e for e in evs if e["ev"] == "write"]
    pa, sa, va = _acked(writes, "primary"), _acked(writes, "standby"), _acked(writes, "public")
    first_s = min(sa, key=lambda e: e["m"]) if sa else None
    # the old primary's own era: until the standby took its first write. It is no excuse that the promotion was under way: whoever had the answer has
    # lost the write all the same. In a planned move all of it has to arrive, whenever it was
    pre = [e for e in pa if start.get("scenario") == "planned" or first_s is None or e["sent"] < first_s["m"]]
    if not [e for e in pa if e["m"] < tf]:
        errors.append("no write acknowledged before the failure: nothing to lose, nothing measured")
    if not sa:
        errors.append("the standby never acknowledged a write")
    res: dict = {"scenario": start.get("scenario"), "fence": fence, "mode": mode, "name": start.get("name"),
                 "primary_acked": len(pa), "standby_acked": len(sa),
                 "attempts": len(writes), "acked_after_failure": len([e for e in pre if e["m"] >= tf])}
    sb = [e for e in pa if first_s is not None and e["m"] > first_s["m"]]      # both took writes
    held, order = None, "k"                          # held(write): the standby has it; None: nobody can say
    if mode == "counter":
        # a counter row: the standby's first write returns the value it found plus one, so 1..value-1 survived. A visitor's may have been there before it
        order = "value"
        if first_s is not None:
            upto = min(e["value"] for e in [first_s, *(e for e in va if tps <= e["sent"] and e["m"] <= first_s["m"])]) - 1
            res["holes"], res["standby_lost"] = 0, None          # a counter cannot show it

            def held(e):
                return e["value"] <= upto
            va = [e for e in va if e["sent"] < tps]  # later ones may have been either server's
    else:
        rd = next((e for e in reversed(evs) if e["ev"] == "read"), None)
        if not rd or not rd.get("ok"):
            errors.append("no read of what the promoted standby holds")
        else:
            present = set(rd["tokens"])

            def held(e):
                return e["token"] in present
            kept = [e["k"] for e in pre if held(e)]
            res["holes"] = len([e for e in pre if not held(e) and any(k > e["k"] for k in kept)])
            res["standby_lost"] = len([e for e in sa if not held(e)])
            res["unacknowledged_present"] = len([e for e in writes if e["who"] == "primary" and not e["ok"] and e.get("token") in present])
    if held:
        lost = [e for e in pre if not held(e)]
        res["rpo_writes"], res["rpo_seconds"] = len(lost), _loss(lost, [e for e in pre if held(e)], order, began)
        res["lost_writes"], res["split_brain_lost"] = (len([e for e in of if not held(e)]) for of in (pa, sb))
        if va:
            gone = [e for e in va if not held(e)]
            res["public_lost"], res["public_lost_seconds"] = len(gone), _loss(gone, [e for e in va if held(e)], order, began)
        last_pre_fail = [e for e in pa if e["m"] < tf]
        res["last_ack_before_failure"] = round(tf - max(e["m"] for e in last_pre_fail), 3) if last_pre_fail else None
    if first_s is not None:
        res["rto_write"] = round(first_s["m"] - tf, 3)
        res["split_brain"] = len(sb)
        if start.get("scenario") == "planned" and pa:
            res["gap_seconds"] = round(first_s["m"] - max(e["m"] for e in pa), 3)
    res["old_after_promote"] = len([e for e in pa if e["sent"] >= tps])
    res["old_after_promoted"] = len([e for e in pa if prom_e and e["sent"] > prom_e["m"]])
    ready = res["readiness"] = {}
    for who in ("standby", "public"):
        answers = [e for e in evs if e["ev"] == "serve" and e["who"] == who]
        told = answers
        if who == "public":            # it leads to the old server until that one fails, or until the switch when it never does
            gone = min([e["m"] for e in answers if not e["ok"]] + [e["m"] for e in evs if e["ev"] == "switch_end"], default=tf)
            told = [e for e in answers if e["m"] >= gone]
        ok = [e for e in told if e["ok"]]
        ready[who] = "ok" if ok else "failed" if answers else "not measured" if asked.get(who) else "not asked"
        if ready[who] == "failed":
            res[f"{who}_tries"] = len(told)
        if ok:
            res[f"rto_{who if who == 'public' else 'serve'}"] = round(min(e["m"] for e in ok) - tf, 3)
            later = [e for e in answers if e["m"] > min(x["m"] for x in ok)]
            res[f"{who}_flaps"] = len([e for e in later if not e["ok"]])
    if "rto_write" in res:
        # the takeover is done when the standby both takes writes and answers: one that was asked and never did is not done
        res["rto"] = max(res["rto_write"], res.get("rto_serve", res["rto_write"])) if ready["standby"] in ("ok", "not asked") else None
    res["timeline"] = timeline(evs, tf)
    res["outage"] = res["timeline"].pop("outage")
    res["detection_seconds"] = res["timeline"]["detected"]
    visits = [e for e in writes if e["who"] == "public" and e["m"] >= tf]
    ready["public_writes"] = ("failed" if not any(e["ok"] for e in visits) or any(not e["ok"] for e in visits) and res["timeline"]["public_write"] is None
                              else "ok") if visits else "not measured" if asked.get("public_writes") else "not asked"
    ready["detect"] = "ok" if res["detection_seconds"] is not None else "failed" if _first(evs, "detect") else \
        "not measured" if asked.get("detect") else "not asked"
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
    errors += [f"the trial was to ask {WHAT[k]}, and no answer is in its events" for k, v in ready.items() if v == "not measured"]
    res["errors"] = errors
    return res


WHAT = {"standby": "whether the standby answers", "public": "whether the public name answers", "public_writes": "whether the public name takes writes",
        "detect": "whether somebody was told"}


def verdict(res: dict, targets: dict) -> dict:
    fails, notes = [], []
    if res.get("errors"):
        return {"ok": False, "measured": False, "fails": res["errors"], "notes": notes}
    ready = res.get("readiness") or {}
    for k, limit in targets.items():
        key = TARGETS.get(k)
        if k == "rpo_writes" and res.get("lost_writes") != res.get(key):         # a write that is gone is gone, whoever else took some by then
            key = "lost_writes"
        value = res.get(key) if key else None
        if not key or not _limit(limit):
            fails.append(f"the target {k} = {limit!r} says nothing")
        elif value is None:
            fails.append(f"{key} was not measured, and its target is {limit}")
        elif value > limit:
            fails.append(f"{key} {value} over the target {limit}")
    for key, k in (("public_lost", "rpo_writes"), ("public_lost_seconds", "rpo_seconds")):
        if k in targets and _limit(targets[k]) and "public_lost" not in targets and (res.get(key) or 0) > targets[k]:
            fails.append(f"{key} {res[key]} over the target {targets[k]} ({k}): a visitor had the answer that it was written")
    if res.get("public_lost") and not {"public_lost", "rpo_writes", "rpo_seconds"} & {*targets}:
        notes.append(f"{res['public_lost']} writes acknowledged through the public name are not on the standby, and no target says how many may be")
    for who in ("standby", "public"):
        if ready.get(who) == "failed":
            fails.append(f"{'the standby' if who == 'standby' else 'the public name'} never gave a good answer ({res.get(f'{who}_tries')} tries)")
    if ready.get("public_writes") == "failed":
        fails.append("no write was taken through the public name again")
    if ready.get("standby") == "not asked":
        notes.append("nobody asked whether the standby answers: rto is the time of its first write")
    if ready.get("detect") == "failed":
        notes.append("the message that the primary is silent never came")
    if res.get("standby_lost"):
        fails.append(f"the promoted standby lost {res['standby_lost']} writes it had acknowledged")
    if res.get("holes"):
        fails.append(f"{res['holes']} lost writes are older than a surviving one")
    sb, late = res.get("split_brain") or 0, res.get("old_after_promoted") or 0
    if sb and res.get("fence") == "none":
        notes.append(f"not exclusive: the old primary took {sb} writes after the standby took one (no fence), and {res.get('split_brain_lost')} of them are not on the standby")
    elif sb:
        fails.append(f"split brain: the old primary took {sb} writes after the standby took one (fence {res.get('fence')})")
    if late and res.get("fence") != "none":
        fails.append(f"the fence did not hold: the old primary took {late} writes after the promotion had ended (fence {res.get('fence')})")
    return {"ok": not fails, "measured": True, "fails": fails, "notes": notes}


def _asked(d: Path) -> dict | None:
    """What the trial's own configuration asked for: the events of an older harness do not say it."""
    try:
        cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
        return asked_for(cfg) if isinstance(cfg, dict) else None
    except (OSError, ValueError, AttributeError):
        return None


def judge(dirs: list[Path]) -> tuple[dict, int]:
    trials = []
    for d in dirs:
        evs = read_events(d)
        start = _first(evs, "start") or {}
        res = measure(evs, _asked(d))
        trials.append({"dir": str(d), **res, "verdict": verdict(res, start.get("targets") or {})})
    measured = [t for t in trials if t["verdict"]["measured"]]

    for t in measured:
        t.update({f"outage_{k}": v for k, v in t.pop("outage").items()})
    never = {"rto": "standby", "rto_serve": "standby", "rto_public": "public"}

    def over(k, of):
        """Of all trials; null too where one never came to it: the others' worst would read as its own."""
        xs = [t[k] for t in measured if t.get(k) is not None]
        return of(xs) if xs and not any(k in never and t["readiness"][never[k]] == "failed" for t in measured) else None
    summary = {"trials": len(trials), "measured": len(measured), "passed": len([t for t in trials if t["verdict"]["ok"]]),
               "worst": {k: over(k, max) for k in ("rpo_seconds", "rpo_writes", "public_lost", "rto", "rto_write", "rto_serve", "rto_public",
                                                   "outage_reads", "outage_writes", "gap_seconds", "detection_seconds", "decision_seconds",
                                                   "promote_seconds", "split_brain")},
               "median": {k: over(k, lambda xs: round(statistics.median(xs), 3)) for k in ("rpo_seconds", "rto", "rto_write", "rto_serve")},
               "split_brain_trials": len([t for t in measured if t.get("split_brain")]),
               "never_served_trials": len([t for t in measured if "failed" in (t["readiness"]["standby"], t["readiness"]["public"], t["readiness"]["public_writes"])])}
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
