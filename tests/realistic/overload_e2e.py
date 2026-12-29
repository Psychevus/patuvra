#!/usr/bin/env python3
"""A server that has no time starts nothing again for it, and calls nothing failed that runs (docs/rollback.md, R14-341, R14-342).

    sudo python3 tests/realistic/overload_e2e.py

For two minutes everything on this server but the test runs for 3 % of each second, as on a machine whose provider gives its processors to others: no
health check ends in its time, and every visitor still gets an answer. The kernel's own freezer does it. Two small apps, taken away at the end.

  nobody_again    Docker calls both apps unhealthy, and their containers and the proxy's are the ones from before, started when they were; no release was taken back
  every_visitor   none of the visitors of the two apps got an error in all that time
  told_once       one message says what the server is short of, and one that it is over
  a_start         the server's own start with a tenth of its time: what runs and only cannot pass its check yet is no app that failed, in no message
  one_that_hangs  an app that hangs on the server that is well is started again by the first pass that finds it unhealthy, and answers

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import comeup_e2e  # noqa: E402
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

CHECKS, APPS = 5, ("notimeone", "notimetwo")
SHARE, LONG = 0.03, 120                     # of each second; and seconds
START = 0.1                                 # of each second, for its start: with less that takes many minutes
# 0.6 seconds of a processor's time before it asks, about what a check in Python or Node needs to begin with, by the shell's own account of it. A number of
# rounds was over sooner on a faster machine: there the check ended in its time even with a tenth of each second, and nothing was late (gate round 5)
HEALTH = "while read -r s < /proc/$$/stat; set -- $s; [ $((${14} + ${15})) -lt 60 ]; do :; done; wget -q -O /dev/null http://127.0.0.1:8080/"
WEB = "mkdir -p /tmp/www && echo it is here > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www"
check = ci.check


class NoTime:
    """Everything but this test and what it starts gets this share of each second."""

    def __init__(self, share: float = SHARE):
        self.share = share
        root = next(r for r in (Path("/sys/fs/cgroup"), Path("/sys/fs/cgroup/unified")) if (r / "cgroup.controllers").exists())
        own = next(ln for ln in Path("/proc/self/cgroup").read_text().splitlines() if ln.startswith("0::"))
        self.was, self.mine = root / own[3:].strip("/"), root / "a-test-with-time"
        self.others = [d / "cgroup.freeze" for d in root.iterdir() if (d / "cgroup.freeze").exists() and d.name not in ("init.scope", "user.slice", self.mine.name)]
        self.end, self.t = threading.Event(), threading.Thread(target=self.run, daemon=True)

    def put(self, frozen: str) -> None:
        for f in self.others:
            f.write_text(frozen)

    def run(self) -> None:
        while not self.end.is_set():
            self.put("1")
            time.sleep(1 - self.share)
            self.put("0")
            time.sleep(self.share)

    def __enter__(self):
        self.mine.mkdir(exist_ok=True)
        (self.mine / "cgroup.procs").write_text(str(os.getpid()))
        thaw = "; ".join(f"echo 0 > {f}" for f in self.others)          # whatever becomes of this test
        self.guard = subprocess.Popen(["sh", "-c", f"while kill -0 {os.getpid()} 2>/dev/null; do sleep 1; done; {thaw}"])
        self.t.start()
        return self

    def __exit__(self, *_):
        self.end.set()
        self.t.join(5)
        self.put("0")
        self.guard.kill()
        self.guard.wait()
        (self.was / "cgroup.procs").write_text(str(os.getpid()))
        with contextlib.suppress(OSError):
            self.mine.rmdir()


def deployed(ctx) -> None:
    image = ci.own_copy(f"127.0.0.1:5000/{APPS[0]}", comeup_e2e.BUSYBOX)
    web = {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m"], "command": ["sh", "-c", WEB],
           "healthcheck": {"test": ["CMD", "sh", "-c", HEALTH.replace("$", "$$")], "interval": "5s", "start_interval": "1s", "start_period": "10s", "timeout": "3s", "retries": 2}}

    def write(repo: Path) -> None:
        for app in APPS:
            d = repo / "apps" / app
            d.mkdir(parents=True, exist_ok=True)
            (d / "compose.yaml").write_text(json.dumps({"services": {"web": web}}))
            (d / "paas.toml").write_text(f'name = "{app}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "32m"\ncpus = 1.0\ndrain_seconds = 1\n\n'
                                         f'[env.production]\nhosts = ["{app}.{ctx.p["domain"]}"]\n\n[migration]\nkind = "none"\n')
    ci.commit(ctx, "two apps on a server without time", write)
    for app in APPS:
        rc, said = ci.ctl("deploy", app, "production")
        if rc:
            raise RuntimeError(f"{app}: {said[-600:]}")


def boxes(ctx) -> dict[str, dict]:
    names = [ci.container(ctx, app, "web") for app in APPS] + [ctx.p["proxy_container"]]
    return dict(zip((*APPS, "proxy"), json.loads(subprocess.run(["docker", "inspect", *names], capture_output=True, text=True, timeout=300, check=True).stdout)))


def since(ctx, began: str) -> list[dict]:
    out = []
    for ln in (ctx.state / "events.jsonl").read_text(errors="replace").splitlines():
        with contextlib.suppress(ValueError):
            out.append(json.loads(ln))
    return [e for e in out if e.get("ts", "") >= began]


def health(ctx) -> dict[str, str]:
    return {k: (c["State"].get("Health") or {}).get("Status") for k, c in boxes(ctx).items()}


def until(ctx, word: str, *names: str) -> None:
    end = time.monotonic() + 90
    while time.monotonic() < end and any(h != word for k, h in health(ctx).items() if k in names):
        time.sleep(1)


def a_pass() -> str:
    """One of the watchdog's own, from its unit: what it says."""
    began = int(time.time())
    subprocess.run(["systemctl", "start", "paas-watchdog.service"], capture_output=True, timeout=600)
    return subprocess.run(["journalctl", "-u", "paas-watchdog.service", "--since", f"@{began}", "-o", "cat", "--no-pager"], capture_output=True, text=True, timeout=300).stdout


def no_time(ctx) -> None:
    record, began = ctx.state / "overload.json", pctl.iso()
    pctl.write_atomic(record, "{}")                                     # nothing was told in the last hour
    before, sick, passes = boxes(ctx), set(), []
    with NoTime(), comeup_e2e.Visitors(ctx, APPS[0], 0.5, 20) as one, comeup_e2e.Visitors(ctx, APPS[1], 0.5, 20) as two:
        end = time.monotonic() + LONG
        while time.monotonic() < end:
            passes.append(a_pass()[-400:])
            sick |= {k for k, h in health(ctx).items() if h == "unhealthy"}
    after = boxes(ctx)
    same = {k: (after[k]["Id"], after[k]["State"]["StartedAt"]) == (before[k]["Id"], before[k]["State"]["StartedAt"]) for k in before}
    events = since(ctx, began)
    back = [e for e in events if str(e.get("event", "")).startswith("rollback.") and e.get("app") in APPS]
    check("nobody_again", set(APPS) <= sick and len(passes) >= 3 and all(same.values()) and not back, sick=sorted(sick), passes=passes, same=same, back=back)
    got = {APPS[0]: dict(one.got), APPS[1]: dict(two.got)}
    check("every_visitor", all(set(g) == {"200"} and g["200"] > LONG for g in got.values()), got=got)
    until(ctx, "healthy", *APPS, "proxy")
    calm = a_pass()
    rec = pctl.read_json(record) or {}
    pctl.write_atomic(record, json.dumps({**rec, "last": (rec.get("last") or 0) - 400}))         # five minutes later
    a_pass()
    told = [e["event"] for e in since(ctx, began) if str(e.get("event", "")).startswith("host.overload")]
    check("told_once", told == ["host.overloaded", "host.overload_over"] and "not started again" not in calm, told=told, calm=calm[-400:], record=rec)


def a_start(ctx) -> None:
    """As after a restart of the provider's machine, when all of its servers start at once. From a unit: what this test starts has all of its time."""
    began = pctl.iso()
    with NoTime(START):
        until(ctx, "unhealthy", *APPS)
        rc = subprocess.run(["systemd-run", "-q", "--wait", "--collect", "/usr/local/sbin/pctl", "boot"], capture_output=True, timeout=900).returncode
    said = [e for e in since(ctx, began) if str(e.get("event", "")).startswith("boot.") or e.get("event") in ("deploy.failed", "service.failed")]
    done = next((e for e in said if e["event"] == "boot.completed"), {})
    check("a_start", rc == 0 and done.get("late", 0) >= len(APPS) and not done.get("failed") and not [e for e in said if e["event"].endswith("failed")], rc=rc, said=said)
    until(ctx, "healthy", *APPS)


def one_that_hangs(ctx) -> None:
    app = APPS[0]
    was = boxes(ctx)[app]
    ids = subprocess.run(["docker", "top", was["Id"], "-o", "pid"], capture_output=True, text=True, timeout=60).stdout.split()[1:]
    for pid in ids:
        os.kill(int(pid), signal.SIGSTOP)
    until(ctx, "unhealthy", app)
    said = a_pass()
    now = boxes(ctx)[app]
    end, code = time.monotonic() + 30, 0
    while time.monotonic() < end and code != 200:
        with contextlib.suppress(OSError):
            code = ci.page(ctx, app, "/")[0]
        time.sleep(1)
    check("one_that_hangs", bool(ids) and now["Id"] == was["Id"] and now["State"]["StartedAt"] != was["State"]["StartedAt"] and "restarted (unhealthy)" in said and code == 200,
          ids=ids, said=said[-600:], code=code)


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    timer = subprocess.run(["systemctl", "is-active", "paas-watchdog.timer"], capture_output=True, text=True, timeout=60).stdout.strip() == "active"
    subprocess.run(["systemctl", "stop", "paas-watchdog.timer"], timeout=60)          # each pass is one of ours
    try:
        deployed(ctx)
        no_time(ctx)
        a_start(ctx)
        one_that_hangs(ctx)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        ci.away(ctx, *APPS)
        if timer:
            subprocess.run(["systemctl", "start", "paas-watchdog.timer"], timeout=60)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"a server without time: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
