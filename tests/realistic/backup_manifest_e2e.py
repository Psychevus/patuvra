#!/usr/bin/env python3
"""What the restore test proves when the broker can write the manifest (R9-2, B-BACKUP), with the real restic.

    python3 tests/realistic/backup_manifest_e2e.py [--keep]

`pctl backup run` hashes every file of the volumes it backs up into a manifest in the state tree, then makes a
restic snapshot; `pctl backup restore-test` restores the newest snapshot into a private directory and compares.
The state tree is the broker's to write. Each case runs pctl's own backup_run and backup_restore_test against a
local restic repository, a state directory and a volume directory below a temporary root:

  honest           nothing tampered: every file of the manifest is checked and matches
  emptied_after    the broker empties the live manifest after the backup: the test must still check every file
  outside_after    the broker points the live manifest at a file outside the restore (/etc/hostname) and empties
                   the rest: the test must still check the snapshot's files, and nothing outside the restore
  swapped_during   between root writing the manifest and restic reading it, the broker swaps a volume file and
                   writes a manifest that matches the swap: the test must not call that snapshot proven
  untagged         a snapshot made the way 0.21.0 made them (no manifest digest): the test must not call it proven

One line of JSON per case; exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
sys.modules["pctl"] = pctl
spec_.loader.exec_module(pctl)

RESULTS: list[dict] = []
STUBS = {"services": SimpleNamespace(all_services=lambda c: []), "pitr": SimpleNamespace(on=lambda s: False)}


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


class World:
    def __init__(self, base: Path):
        self.base = base
        self.state = base / "var" / "lib" / "paas"
        self.vol = base / "var" / "lib" / "docker" / "volumes" / "appdata" / "_data"
        self.repo = base / "repo"
        for d in (self.state / "backup", self.vol):
            d.mkdir(parents=True, exist_ok=True)
        (self.vol / "orders.csv").write_text("id,total\n1,10\n2,20\n")
        (self.vol / "upload.bin").write_bytes(os.urandom(4096))
        self.env = {**os.environ, "RESTIC_REPOSITORY": str(self.repo), "RESTIC_PASSWORD": "e2e-password-not-secret",
                    "RESTIC_CACHE_DIR": str(base / "cache")}
        self.events: list[tuple] = []
        # The volume lives below this test's root, not Docker's: granted as a host directory, so the snapshot holds
        # nothing `pctl backup run` would not back up (R10-5's check, which backup_plant_e2e.py tests, passes it).
        self.ctx = SimpleNamespace(state=self.state, event=lambda kind, **kw: self.events.append((kind, kw)),
                                   conf={"host_dirs": {"appdata": {"path": str(self.vol)}}},
                                   p={"repo_url": "", "backup_env": str(base / "backup.env"),
                                      "age_identity": str(base / "keys" / "host.agekey")},
                                   conf_path=base / "platform.toml")
        subprocess.run(["restic", "init"], env=self.env, capture_output=True, check=True)

    def patches(self):
        return [mock.patch.object(pctl, "backup_env", return_value=self.env),
                mock.patch.object(pctl, "backup_paths", return_value=[str(self.state), str(self.vol)]),
                mock.patch.dict(sys.modules, STUBS)]

    def backup(self, during=None) -> dict:
        real = pctl.write_atomic

        def write_then_tamper(path, data, *a, **kw):
            real(path, data, *a, **kw)
            if during and Path(path).name == "manifest.json":
                during(Path(path))
        with contextlib_all(self.patches() + [mock.patch.object(pctl, "write_atomic", side_effect=write_then_tamper)]):
            return pctl.backup_run(self.ctx)

    def restore_test(self) -> dict:
        with contextlib_all(self.patches()):
            try:
                return pctl.backup_restore_test(self.ctx)
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}

    @property
    def manifest(self) -> Path:
        return self.state / "backup" / "manifest.json"


class contextlib_all:
    def __init__(self, cms):
        self.cms = cms

    def __enter__(self):
        for c in self.cms:
            c.__enter__()

    def __exit__(self, *exc):
        for c in reversed(self.cms):
            c.__exit__(*exc)


def case(name, fn, base: Path):
    w = World(base / name)
    try:
        fn(w)
    except Exception as e:  # noqa: BLE001
        check(name, False, error=f"{type(e).__name__}: {e}"[:300])


def honest(w: World):
    w.backup()
    r = w.restore_test()
    check("honest", r.get("ok") is True and r.get("checked") == 2, result=r)


def emptied_after(w: World):
    w.backup()
    w.manifest.write_text("{}")
    r = w.restore_test()
    check("emptied_after", r.get("checked") == 2 and r.get("ok") is True, result=r)


def outside_after(w: World):
    w.backup()
    host = "/etc/hostname"
    digest = hashlib.sha256(Path(host).read_bytes()).hexdigest() if Path(host).is_file() else "0" * 64
    w.manifest.write_text(json.dumps({"/.." * 12 + host: digest}))
    r = w.restore_test()
    check("outside_after", r.get("checked") == 2 and r.get("ok") is True, result=r)


def swapped_during(w: World):
    def broker(manifest: Path):
        (w.vol / "orders.csv").write_text("id,total\n1,0\n")
        forged = {str(w.vol / "orders.csv"): hashlib.sha256(b"id,total\n1,0\n").hexdigest()}
        manifest.write_text(json.dumps(forged))
    w.backup(during=broker)
    r = w.restore_test()
    check("swapped_during", r.get("ok") is False, result=r)


def untagged(w: World):
    with contextlib_all(w.patches()):
        data = json.dumps(pctl.file_manifest([str(w.vol)]), indent=1)
    w.manifest.write_text(data)
    subprocess.run(["restic", "backup", "--json", "--tag", "paas", str(w.state), str(w.vol)], env=w.env,
                   capture_output=True, check=True)
    r = w.restore_test()
    check("untagged", r.get("ok") is False, result=r)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    if not shutil.which("restic"):
        print(json.dumps({"skipped": "restic is not installed"}))
        return 2
    v = subprocess.run(["restic", "version"], capture_output=True, text=True).stdout.strip()
    print(json.dumps({"restic": v, "tree": "with MANIFEST_TAG" if hasattr(pctl, "MANIFEST_TAG") else "0.21.0 or earlier"}),
          flush=True)
    base = Path(tempfile.mkdtemp(prefix="paas-backup-e2e-"))
    try:
        for name, fn in (("honest", honest), ("emptied_after", emptied_after), ("outside_after", outside_after),
                         ("swapped_during", swapped_during), ("untagged", untagged)):
            case(name, fn, base)
    finally:
        if not a.keep:
            shutil.rmtree(base, ignore_errors=True)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(failed), "of": len(RESULTS), "failed": failed}), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
