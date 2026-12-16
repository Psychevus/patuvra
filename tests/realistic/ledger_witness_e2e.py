#!/usr/bin/env python3
"""The release-command ledger's witness against a real systemd-journald (R9-6 residual, docs/jobs.md).

    sudo python3 tests/realistic/ledger_witness_e2e.py [--tree DIR]

Needs a running journald (on a systemd host it is there; in a container start /lib/systemd/systemd-journald first).
`--tree` runs the same checks with another tree's pctl (the release before the witness, to show what it decided).
pctl's own jobs.step_mark records a release command's transitions, as root outside the broker does (root's mirror
and the journal); then, as a broker taken over could, the ledger file is changed, and jobs.step_decision decides with
the real journalctl:

  deleted        finished, then ledger and release history deleted        -> skip (before: run, "first run")
  rewritten      finished, then the last line rewritten to "failed"       -> skip (before: run, "its last run failed")
  appended       finished, then a "resolved-rerun" line appended          -> skip (before: run)
  cut_off        started and never finished, then the ledger deleted      -> hold (before: run, "first run")
  agree          started and failed, the file untouched                   -> run, as before
  forged_nobody  started and failed, then a process running as nobody sends the journal a "done" record with every
                 field a deploy's would have                                -> run (before R10-4: skip, it was believed)
  broker_refused inside the broker (PAAS_SANDBOXED=1) a transition is refused, not written (before R10-4: written to
                 the journal only)
  source         the journal's record names the real sending process (_PID, _COMM), which the sender cannot set
One line of JSON per check; exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tree", default=str(Path(__file__).resolve().parents[2]))
ARGS = ap.parse_args()
sys.path.insert(0, str(Path(ARGS.tree) / "pctl"))
import pctl  # noqa: E402
import jobs  # noqa: E402

SOCKET = "/run/systemd/journal/socket"
RESULTS: list[dict] = []
EXPECT = {"deleted": "skip", "rewritten": "skip", "appended": "skip", "cut_off": "hold", "agree": "run",
          "forged_nobody": "run"}


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


def main() -> int:
    if not os.path.exists(SOCKET):
        print(json.dumps({"check": "journald", "ok": False, "why": "no journald socket"}))
        return 1
    tmp = Path(tempfile.mkdtemp(prefix="paas-ledger-e2e-"))
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\n'
                    'domain = "example.test"\n')
    ctx = pctl.Ctx(conf)
    tag = secrets.token_hex(3)
    rid = secrets.token_hex(32)
    witness = hasattr(jobs, "WITNESS")
    for case in EXPECT:
        app = f"lw{tag}-{case.replace('_', '')}"
        env = "production"
        ctx.env_dir(app, env).mkdir(parents=True, exist_ok=True)
        ledger = jobs.ledger_path(ctx, app, env)
        mark = lambda phase, **kv: jobs.step_mark(pctl, ctx, app, env, rid, phase, **kv)   # noqa: E731
        mark("started", run="r1", container=f"paas-release-{app}-r1")
        if case != "cut_off":
            time.sleep(1.1)                                 # a later second, as a real run's end is
            failed = case in ("agree", "forged_nobody")
            mark("failed" if failed else "done", exit=1 if failed else 0, run="r1")
        if case == "forged_nobody" and witness:
            import auditlog
            rec = {"ts": pctl.iso(), "at": time.time_ns(), "release": rid, "phase": "done", "exit": 0, "run": "r1"}
            data = auditlog.encode(rec, auditlog.LEDGER_IDENTIFIER,
                                   jobs.WITNESS.fields(jobs.witness_scope(ctx), app, env, rec, True))
            subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", sys.executable, "-I", "-c",
                            "import socket, sys; s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); "
                            "s.sendto(sys.stdin.buffer.read(), sys.argv[1])", SOCKET],
                           input=data, check=True, timeout=30)
        time.sleep(0.5)                                     # journald stores the datagrams
        if case in ("deleted", "cut_off"):
            ledger.unlink()
        elif case == "rewritten":
            lines = ledger.read_text().splitlines()
            lines[-1] = json.dumps({**json.loads(lines[-1]), "phase": "failed", "exit": 1})
            ledger.write_text("\n".join(lines) + "\n")
        elif case == "appended":
            with ledger.open("a") as f:
                f.write(json.dumps({"ts": pctl.iso(), "release": rid, "phase": "resolved-rerun", "by": "x"}) + "\n")
        decision, why = jobs.step_decision(pctl, ctx, app, env, rid, [])
        check(case, decision == EXPECT[case], decision=decision, why=why[:240], expected=EXPECT[case],
              witness=witness)
    app = f"lw{tag}-broker"
    ctx.env_dir(app, "production").mkdir(parents=True, exist_ok=True)
    os.environ["PAAS_SANDBOXED"] = "1"
    try:
        jobs.step_mark(pctl, ctx, app, "production", rid, "started", run="r1", container=f"paas-release-{app}-r1")
        refused = None
    except jobs.JobError as e:
        refused = str(e)
    finally:
        os.environ.pop("PAAS_SANDBOXED", None)
    check("broker_refused", refused is not None and not jobs.ledger_path(ctx, app, "production").exists(),
          why=(refused or "written")[:200])
    r = subprocess.run(["journalctl", "--no-pager", "-o", "json", "SYSLOG_IDENTIFIER=paas-ledger",
                        f"PAAS_LEDGER=lw{tag}-agree/production"], capture_output=True, text=True, timeout=60)
    recs = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
    check("source", len(recs) == 2 and all(str(j.get("_PID")) == str(os.getpid()) and j.get("_COMM") for j in recs),
          records=[(json.loads(j["MESSAGE"]).get("phase"), j.get("_PID"), j.get("_COMM")) for j in recs],
          me=os.getpid())
    return 0 if all(x["ok"] for x in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
