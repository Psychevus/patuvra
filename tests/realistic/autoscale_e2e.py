#!/usr/bin/env python3
"""The copies of an app follow its load, on an installed server (docs/replicas.md, "By itself").

    sudo python3 tests/realistic/autoscale_e2e.py

An app whose every answer costs a twentieth of a second of a processor, with a quarter of a processor for each copy, from 1 to 4 copies. Visitors ask for
it as fast as it answers. The platform's own watchdog does the rest: nothing here calls it. The app is taken away at the end, and memory_budget put back.

  one           it begins with one copy, and an hour of nobody would not change that
  room          with room for one more in memory_budget there are two, one message says why there are not more, and so do the doctor and `pctl scale`
  more          with the room there, as many as the load asks for
  carries       they answer at least one and a half times as many requests a second as the one did, and each of them has its share
  release       a new release in the middle of it starts with as many, and serves
  fewer         without the load they go after scale_down_after and not before, down to one
  every_visitor nobody got an error in all that time

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import collections
import contextlib
import json
import os
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import comeup_e2e  # noqa: E402
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

APP, ENV, CHECKS, DOWN, COPY = "loadapp", "production", 7, 120, 112 * (1 << 20)          # two and a half copies are more than the least a budget may be (256m)
check, ctl = ci.check, ci.ctl
# the shell's own account of the processor time that it has used, in hundredths of a second: the same work on every machine
WORK = "#!/bin/sh\nwhile read -r s < /proc/$$/stat; set -- $s; [ $((${14} + ${15})) -lt 5 ]; do :; done\nprintf 'Content-Type: text/plain\\r\\n\\r\\n%s' $HOSTNAME\n"
WEB = "mkdir -p /tmp/www/cgi-bin && echo here > /tmp/www/index.html && printf '%s' \"$WORK\" > /tmp/www/cgi-bin/work && chmod +x /tmp/www/cgi-bin/work && exec httpd -f -p 8080 -h /tmp/www"


class Visitors:
    """So many at once, each asks again as soon as it has its answer."""

    def __init__(self, ctx, n: int):
        self.req, self.end = ci.request(ctx, APP, "/cgi-bin/work"), threading.Event()
        self.who: list[tuple[float, str]] = []
        self.bad: list[str] = []
        self.threads = [threading.Thread(target=self.ask, daemon=True) for _ in range(n)]

    def ask(self) -> None:
        while not self.end.is_set():
            try:
                with urllib.request.urlopen(self.req, timeout=60) as r:
                    self.who.append((time.monotonic(), r.read(100).decode()))
            except OSError as e:
                self.bad.append(f"{time.strftime('%H:%M:%S')} {e}")
                time.sleep(0.2)

    def rate(self, seconds: float) -> tuple[float, collections.Counter]:
        """(answers a second, how many of each copy) from now on."""
        began = time.monotonic()
        time.sleep(seconds)
        got = [w for t, w in self.who if t >= began]
        return len(got) / seconds, collections.Counter(got)

    def __enter__(self):
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *_):
        self.end.set()
        for t in self.threads:
            t.join(70)


def push(ctx, image: str, n: int) -> None:
    web = {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m,exec"], "command": ["sh", "-c", WEB.replace("$", "$$")],
           "environment": {"WORK": WORK.replace("$", "$$"), "RELEASE": str(n)},
           "healthcheck": {"test": ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"], "interval": "10s", "start_interval": "1s", "start_period": "20s", "timeout": "9s", "retries": 3}}

    def write(repo: Path) -> None:
        d = repo / "apps" / APP
        d.mkdir(parents=True, exist_ok=True)
        (d / "compose.yaml").write_text(json.dumps({"services": {"web": web}}))
        (d / "paas.toml").write_text(f'name = "{APP}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "{COPY >> 20}m"\ncpus = 0.25\ndrain_seconds = 2\n\n'
                                     f'[env.{ENV}]\nhosts = ["{APP}.{ctx.p["domain"]}"]\nreplicas_max = 4\nscale_cpu = 60\nscale_down_after = {DOWN}\n\n[migration]\nkind = "none"\n')
    ci.commit(ctx, f"{APP}: release {n}", write)
    rc, said = ctl("deploy", APP, ENV)
    if rc:
        raise RuntimeError(said[-900:])


def configured(*what: str) -> None:
    rc, said = ctl("config", "set", *what)
    if rc:
        raise RuntimeError(said[-600:])


def scale() -> dict:
    return (json.loads(subprocess.run(["pctl", "--json", "scale", APP], capture_output=True, text=True, timeout=60).stdout) or [{}])[0]


def running(ctx) -> int:
    ids = subprocess.run(["docker", "ps", "-q", "--filter", f"label=paas.app={APP}", "--filter", f"label=paas.release={ctx.active(APP, ENV)['release']}"], capture_output=True, text=True, timeout=60)
    return len(ids.stdout.split())


def until(what, seconds: float) -> float | None:
    """Seconds until it was so, or None."""
    began = time.monotonic()
    while time.monotonic() - began < seconds:
        if what():
            return round(time.monotonic() - began)
        time.sleep(2)
    return None


def events(ctx, since: str) -> list[dict]:
    out = []
    for ln in (ctx.state / "events.jsonl").read_text(errors="replace").splitlines():
        with contextlib.suppress(ValueError):
            out.append(json.loads(ln))
    return [e for e in out if e.get("ts", "") >= since and e.get("app") == APP and str(e.get("event")).startswith("scale.")]


def life(ctx) -> None:
    image, began = ci.own_copy(f"127.0.0.1:5000/{APP}", comeup_e2e.BUSYBOX), pctl.iso()
    was = [f"memory_budget={ctx.p['memory_budget']}", f"max_memory={ctx.policy['max_memory']}"]
    push(ctx, image, 1)
    ok = until(lambda: scale().get("wanted") == 1, 240)
    s = scale()
    check("one", ok is not None and (s["copies"], s["least"], s["most"], running(ctx)) == (1, 1, 4, 1), scale=s, seconds=ok)
    used = pctl.committed_memory(ctx)
    small = (used + COPY + COPY // 2) >> 20
    configured(f"memory_budget={small}m", f"max_memory={small}m")
    try:
        with Visitors(ctx, 12) as v:
            alone, _ = v.rate(20)
            two = until(lambda: running(ctx) == 2 and scale().get("limited"), 300)
            s, told = scale(), [e for e in events(ctx, began) if e["event"] == "scale.limited"]
            doctor = [f for f in json.loads(subprocess.run(["pctl", "--json", "doctor"], capture_output=True, text=True, timeout=300).stdout) if f.get("subject") == f"{APP}/{ENV}"]
            check("room", two is not None and s["copies"] == 2 and "memory_budget" in str(s["limited"]) and len(told) == 1 and any("copies" in f["title"] for f in doctor),
                  scale=s, told=told, doctor=doctor)
            configured(*was)
            four = until(lambda: running(ctx) == 4, 400)
            check("more", four is not None and scale()["copies"] == 4, seconds=four, scale=scale(), events=events(ctx, began))
            time.sleep(10)
            all_, each = v.rate(30)
            check("carries", all_ >= 1.5 * alone and len(each) == 4 and min(each.values()) >= sum(each.values()) / 12, alone=alone, all=all_, each=each)
            before = ctx.active(APP, ENV)["release"]
            push(ctx, image, 2)
            started = next(e for e in reversed(pctl.read_events(ctx, 3000)) if e.get("event") == "deploy.succeeded" and e.get("app") == APP)
            check("release", ctx.active(APP, ENV)["release"] != before and running(ctx) == 4, running=running(ctx), event=started)
            _, each = v.rate(5)
            quiet = time.monotonic()
        steps: dict[int, float] = {}
        until(lambda: steps.setdefault(running(ctx), time.monotonic() - quiet) is None or 1 in steps, 600)
        check("fewer", 1 in steps and min(t for n, t in steps.items() if n < 4) >= DOWN - 35 and scale()["copies"] == 1, steps=steps, events=events(ctx, began))
        check("every_visitor", not v.bad and len(v.who) > 500, bad=v.bad[:10], failed=len(v.bad), answered=len(v.who))
        print(json.dumps({"measured": {"answers_a_second": {"one copy": round(alone, 1), "four": round(all_, 1)}, "seconds_until": {"two": two, "four": four, "one again": round(steps.get(1, -1))},
                                       "answers": len(v.who)}}), flush=True)
    finally:
        configured(*was)


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    try:
        life(ctx)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        ci.away(ctx, APP)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"copies that follow the load: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
