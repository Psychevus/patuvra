#!/usr/bin/env python3
"""The audit trail's journal copy against a real systemd-journald (W-K-ORG, docs/audit.md).

    sudo python3 tests/realistic/audit_journal_e2e.py

Needs a running journald (on a systemd host it is there; in a container start /lib/systemd/systemd-journald first).
pctl's own Ctx.event writes three events; then, as a broker taken over could, a line is added to events.jsonl and one
is removed, and a sender tries to pass trusted fields of its own. `pctl events export` reads the real journal:

  sent        all three events are in the journal, each with the sender's real _PID and _COMM
  forged_add  the line added to the file is reported as only in the file
  removed     the line removed from the file is reported as only in the journal
  trusted     a datagram claiming _PID=1 and _SYSTEMD_UNIT=paas-reconcile.service is stored with the sender's real
              pid and without that unit: journald drops fields a client sets with a leading underscore
_SYSTEMD_UNIT itself needs systemd's cgroups, so the unit a real event comes from is checked by the VM gate, not here.
One line of JSON per check; exit 1 on any failure.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import auditlog  # noqa: E402

RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


def main() -> int:
    if not os.path.exists(auditlog.JOURNAL_SOCKET):
        print(json.dumps({"check": "journald", "ok": False, "why": "no journald socket"}))
        return 1
    tmp = Path(tempfile.mkdtemp(prefix="paas-audit-e2e-"))
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\n'
                    'domain = "example.test"\n')
    ctx = pctl.Ctx(conf)
    tag = secrets.token_hex(4)
    since = pctl.iso(time.time() - 2)
    for i, kind in enumerate(("deploy.started", "deploy.succeeded", "rollback.started")):
        ctx.event(kind, app=f"audit-{tag}", env="prod", release=f"r{i}")
        time.sleep(1.1)                                   # distinct timestamps (the ISO stamp has seconds)
    ev = ctx.state / "events.jsonl"
    lines = ev.read_text().splitlines()
    forged = {"ts": pctl.iso(), "event": "deploy.succeeded", "app": f"audit-{tag}", "env": "prod", "release": "forged",
              "actor": "alice"}
    kept = [l for l in lines if '"rollback.started"' not in l] + [json.dumps(forged)]
    ev.write_text("\n".join(kept) + "\n")                 # what a broker could do to the file

    spoof = (f'MESSAGE={json.dumps({"ts": pctl.iso(), "event": "spoof", "app": f"audit-{tag}"})}\n'
             f"SYSLOG_IDENTIFIER={auditlog.IDENTIFIER}\n_PID=1\n_SYSTEMD_UNIT=paas-reconcile.service\n").encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.sendto(spoof, auditlog.JOURNAL_SOCKET)
    time.sleep(1.5)

    r = auditlog.export(ctx, since)
    mine = [e for e in r["events"] if e.get("app") == f"audit-{tag}"]
    real = [e for e in mine if e["event"] != "spoof"]
    check("sent", len(real) == 3 and all(str(e["source"].get("pid")) == str(os.getpid()) and e["source"].get("comm")
                                         for e in real),
          events=[(e["event"], e["source"].get("pid"), e["source"].get("comm")) for e in real], me=os.getpid())
    s = r["summary"]
    check("forged_add", any(e.get("release") == "forged" for e in s["only_in_file"]),
          only_in_file=[(e["event"], e.get("release")) for e in s["only_in_file"]])
    check("removed", any(e.get("event") == "rollback.started" and e.get("app") == f"audit-{tag}"
                         for e in s["only_in_journal"]),
          only_in_journal=[(e["event"], e.get("app")) for e in s["only_in_journal"]][:10])
    sp = [e for e in mine if e["event"] == "spoof"]
    check("trusted", len(sp) == 1 and str(sp[0]["source"].get("pid")) == str(os.getpid())
          and sp[0]["source"].get("systemd_unit") != "paas-reconcile.service",
          source=sp[0]["source"] if sp else None)
    return 0 if all(x["ok"] for x in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
