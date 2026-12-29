#!/usr/bin/env python3
"""A taken-over broker against root's Compose parse, on a real Docker CLI (R11-10).

    sudo python3 tests/realistic/parse_swap_e2e.py [--runs N]

Every deploy, reconcile and autodeploy renders an app's compose.yaml with pctl.normalize_compose: root copies the file
into a fresh directory and runs `docker compose config` there (as nobody), and uses what it prints. This plays a broker
that does only what its unit allows: it watches every directory its unit lets it write (ReadWritePaths, BindPaths,
RuntimeDirectory) for a new parse directory and puts its own compose.yaml there, naming another image, as soon as
root's copy is in. It counts the runs whose rendered image is the broker's. Up to 0.22 root parsed in
/run/paas-sandbox, which the broker's unit lets it write.

Without systemd as PID 1 (a development container) the parser runs without its scope, as root; the race is the same.
One line of JSON; exit 1 when any run rendered the broker's file.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
sys.modules["pctl"] = pctl
spec_.loader.exec_module(pctl)

SIGNED = "docker.io/library/nginx:root-signed"
PLANT = "docker.io/library/busybox:broker-planted"


def broker_writable() -> list[Path]:
    out = []
    for line in (ROOT / "host" / "systemd" / "paas-console-broker.service").read_text().splitlines():
        key, _, val = line.partition("=")
        if key == "ReadWritePaths":
            out += [Path(v.lstrip("-+")) for v in val.split()]
        elif key == "BindPaths":
            out += [Path(v.lstrip("-+").split(":")[-1]) for v in val.split()]
        elif key == "RuntimeDirectory":
            out += [Path("/run") / v for v in val.split()]
    return out


def broker(stop: threading.Event, dirs: list[Path], hits: list[str]) -> None:
    """Polls each directory it may write for parse directories and swaps their compose.yaml once root's is in."""
    done: set[str] = set()
    body = f"services:\n  web:\n    image: {PLANT}\n"
    while not stop.is_set():
        for d in dirs:
            try:
                entries = list(os.scandir(d))
            except OSError:
                continue
            for e in entries:
                if e.path in done or not e.name.startswith("tmp"):
                    continue
                target = Path(e.path) / "compose.yaml"
                if not target.exists():
                    continue
                try:
                    tmp = Path(e.path) / ".swap"
                    tmp.write_text(body)
                    os.replace(tmp, target)
                    hits.append(e.path)
                except OSError:
                    pass
                done.add(e.path)
        time.sleep(0.0005)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=20)
    a = ap.parse_args()
    if os.geteuid() != 0:
        print(json.dumps({"check": "parse-swap", "ok": False, "skipped": "needs root"}))
        return 2
    os.environ.pop("PAAS_SANDBOX_DIR", None)
    os.environ.pop("PAAS_SANDBOXED", None)
    writable = [d for d in broker_writable() if str(d).startswith("/run/") and d.is_dir() or d == Path("/run/paas-sandbox")]
    for d in writable:
        d.mkdir(parents=True, exist_ok=True)             # a RuntimeDirectory exists while the broker runs
    no_systemd = not Path("/run/systemd/system").is_dir()
    app = Path(tempfile.mkdtemp()) / "web"
    app.mkdir()
    (app / "compose.yaml").write_text(f"services:\n  web:\n    image: {SIGNED}\n")
    stop, hits = threading.Event(), []
    t = threading.Thread(target=broker, args=(stop, writable, hits), daemon=True)
    t.start()
    rendered = {"signed": 0, "planted": 0, "error": 0}
    errors = []
    real_which = shutil.which
    with mock.patch.object(shutil, "which", lambda n: None if no_systemd and n == "systemd-run" else real_which(n)):
        for _ in range(a.runs):
            try:
                img = pctl.normalize_compose(app)["services"]["web"]["image"]
                rendered["planted" if img == PLANT else "signed" if img == SIGNED else "error"] += 1
            except Exception as e:                     # noqa: BLE001
                rendered["error"] += 1
                errors.append(str(e)[:200])
    stop.set()
    t.join(2)
    out = {"check": "parse-swap", "ok": rendered["planted"] == 0 and rendered["signed"] == a.runs,
           "runs": a.runs, **rendered, "swapped_dirs": len(hits), "broker_dirs": [str(d) for d in writable],
           "scope": not no_systemd, **({"errors": errors[:3]} if errors else {})}
    print(json.dumps(out))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
