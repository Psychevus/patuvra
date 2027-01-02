#!/usr/bin/env python3
"""A quiet app keeps every line beside one that floods (docs/adr/0010-each-container-its-own-log-share.md), on a real engine and journald.

    sudo python3 tests/realistic/log_share_e2e.py [IMAGE]

The containers write as `pctl` has them write (labels and `logging` of releasespec.render_override). Where the host runs the relay
(paas-logs.service) that one is tested; else this checkout's, with the settings of its unit. Run on 0.27.0 the first two fail: Docker's
journald driver writes for all containers as one sender, and journald drops what comes after a sender's share.

  quiet     one line each 50 ms beside a container that writes 200,000 at once: all 400 are in the journal, in order
  counted   of the 200,000, what is in the journal and what its own log says is missing are 200,000 together
  restart   the relay and then journald start again in the middle: each line of a third container is there once
  removed   a container removed the moment it ended: its last line is there
  long      a line of 100,000 characters is there whole, and one that looks like fields of the journal is text
One line of JSON per check; exit 1 on any failure.
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402

IMAGE = sys.argv[1] if len(sys.argv) > 1 else "mirror.gcr.io/library/busybox:1.37"
APP, FLOOD, UNIT = "log" + secrets.token_hex(3), 200_000, "paas-logs.service"
RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str)[:900], flush=True)


def sh(*cmd: str, ok: bool = True) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=300)
    if ok and r.returncode:
        raise SystemExit(f"{' '.join(cmd)[:200]}: {r.stderr.strip()[:400]}")
    return r.stdout.strip()


def start(ctx, env: str, script: str) -> str:
    """A container of APP/env as the platform's override describes it."""
    over = pctl.render_override(ctx, {
        "app": APP, "env": env, "release": "0" * 64, "project": f"{APP}-{env}", "meta": {"route_service": "web", "port": 8080},
        "env_config": {"memory": "128m", "cpus": 1, "pids": 64, "read_only": True, "secrets_for": []}, "compose": {"services": {"web": {"image": IMAGE}}}})["services"]["web"]
    log = over["logging"]
    return sh("docker", "run", "-d", "--name", f"{APP}-{env}", "--network", "none", "--log-driver", log["driver"],
              *(x for k, v in log["options"].items() for x in ("--log-opt", f"{k}={v}")),
              *(x for k, v in over["labels"].items() for x in ("--label", f"{k}={v}")), IMAGE, "sh", "-c", script)


def lines(env: str) -> list[dict]:
    out = sh("journalctl", "-q", "--no-pager", "-o", "json", "--all", f"CONTAINER_TAG=paas/{APP}/{env}/web", ok=False)
    return [json.loads(x) for x in out.splitlines()]


def told(env: str) -> list[str]:
    return [str(r.get("MESSAGE")) for r in lines(env)]


def until(ask, wait: float = 60):
    """The answer once it is true, or the last one."""
    end = time.monotonic() + wait
    while not (got := ask()) and time.monotonic() < end:
        time.sleep(.5)
    return got


def relay(tmp: Path) -> str:
    """The host's own, or this checkout's under its unit's settings; "" where the platform has none (0.27.0)."""
    if sh("systemctl", "is-active", UNIT, ok=False) == "active":
        return UNIT
    unit = ROOT / "host" / "systemd" / UNIT
    if not unit.exists():
        return ""
    for f in ("entry.py", "logrelay.py", "logshare.py"):           # where the unit's sandbox lets it look: not in a home directory
        (tmp / f).write_bytes((ROOT / "pctl" / f).read_bytes())
    (tmp / "paas-logrelay").symlink_to("entry.py")
    mine = Path("/run/systemd/system") / f"{APP}-logs.service"
    mine.write_text(unit.read_text().replace("/usr/local/sbin/paas-logrelay", str(tmp / "paas-logrelay")))
    sh("systemctl", "daemon-reload")
    sh("systemctl", "start", mine.name)
    return mine.name


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="log-share-", dir="/var/lib"))
    tmp.chmod(0o755)
    (tmp / "platform.toml").write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\ndomain = "example.test"\n')
    ctx, unit = pctl.Ctx(tmp / "platform.toml"), relay(tmp)
    try:
        if unit:
            until(lambda: sh("systemctl", "is-active", unit, ok=False) == "active", 20)
        start(ctx, "quiet", "i=0; while [ $i -lt 400 ]; do i=$((i+1)); echo quiet $i; sleep 0.05; done")
        time.sleep(1)
        start(ctx, "loud", f"i=0; while [ $i -lt {FLOOD} ]; do i=$((i+1)); echo loud $i; done")
        sh("docker", "wait", f"{APP}-loud")
        sh("docker", "wait", f"{APP}-quiet")
        got = until(lambda: (q := told("quiet")) and q[-1] == "quiet 400" and q, 15) or told("quiet")
        check("quiet", got == [f"quiet {i}" for i in range(1, 401)], kept=len(got), of=400)
        says = until(lambda: [r for r in lines("loud") if r.get("PAAS_DROPPED")], 60) or []
        kept = sum(m.startswith("loud ") for m in told("loud"))
        gone = sum(int(r["PAAS_DROPPED"]) for r in says)
        check("counted", kept + gone == FLOOD and kept >= 20_000, kept=kept, said_missing=gone, of=FLOOD, note=[r["MESSAGE"] for r in says][:2])

        start(ctx, "third", "i=0; while [ $i -lt 400 ]; do i=$((i+1)); echo third $i; sleep 0.02; done")
        time.sleep(2)
        if unit:
            sh("systemctl", "restart", unit)
        time.sleep(2)
        sh("systemctl", "restart", "systemd-journald")
        sh("docker", "wait", f"{APP}-third")
        got = until(lambda: (q := told("third")) and q[-1] == "third 400" and q, 20) or told("third")
        check("restart", got == [f"third {i}" for i in range(1, 401)], kept=len(got), of=400, twice=len(got) - len(set(got)))

        ends = []
        for i in range(5):
            start(ctx, "gone", f"echo last words {i}")
            sh("docker", "wait", f"{APP}-gone")
            sh("docker", "rm", f"{APP}-gone")
            ends.append(f"last words {i}")
        got = until(lambda: (q := told("gone")) and len(q) == 5 and q, 10) or told("gone")
        check("removed", got == ends, got=got)

        start(ctx, "long", r"head -c 100000 /dev/zero | tr '\0' x; echo; echo 'PRIORITY=0'; printf 'a\rb\0c\n'")
        sh("docker", "wait", f"{APP}-long")
        time.sleep(3)
        recs = lines("long")
        text = "".join(str(r.get("MESSAGE")) for r in recs if str(r.get("MESSAGE")).startswith("x"))
        check("long", len(text) == 100_000 and any(r.get("MESSAGE") == "PRIORITY=0" and r.get("PRIORITY") == "6" for r in recs), length=len(text), records=len(recs))
    finally:
        for env in ("quiet", "loud", "third", "gone", "long"):
            sh("docker", "rm", "-f", f"{APP}-{env}", ok=False)
        if unit and unit != UNIT:
            sh("systemctl", "stop", unit, ok=False)
            (Path("/run/systemd/system") / unit).unlink(missing_ok=True)
            sh("systemctl", "daemon-reload", ok=False)
        subprocess.run(["rm", "-rf", "--", str(tmp)], check=False)
    return 0 if all(x["ok"] for x in RESULTS) and len(RESULTS) == 5 else 1


if __name__ == "__main__":
    if os.geteuid():
        raise SystemExit("needs root")
    sys.exit(main())
