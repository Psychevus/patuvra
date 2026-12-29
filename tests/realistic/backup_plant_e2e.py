#!/usr/bin/env python3
"""A snapshot planted by whoever holds the backups' password (R10-5), with the real restic.

    sudo python3 tests/realistic/backup_plant_e2e.py [--keep]

restic lets anyone who holds a repository's password write a snapshot of any path (``--stdin-filename`` names the
file it stores). Up to 0.22.0 the console broker could read the password and the repository's credentials
(``/etc/paas/keys/restic.pass``, ``/etc/paas/backup.env``), and the recovery kit's steps restored the newest snapshot
onto ``/`` of a new machine as root: a broker taken over could plant ``/etc/cron.d/<x>`` for the machine that replaces
the one it was caught on. Each case builds a local repository, the platform's files below a temporary root and a
snapshot root made with pctl's own ``backup_run``, then:

  broker_view       the attacker, with the files the broker's unit (host/systemd/paas-console-broker.service of the
                    tree under test) leaves it, writes a "latest" snapshot of /etc/cron.d/planted. The unit's
                    InaccessiblePaths are applied the way systemd applies them (an empty, mode 0000 file mounted over
                    each, in a mount namespace of its own): the plant must fail.
  kit_steps         a snapshot planted by someone who does hold the password; the steps by hand of the tree's recovery
                    kit (its RECOVERY.md), done as written: the snapshot they say to take is root's own and comes back
                    whole, and the planted one, taken by mistake, lies in the directory the command names, not on /.
  forged_proof      a snapshot with root's state, a volume, a manifest matching its tag and a third path the backup
                    never takes: ``pctl backup restore-test`` must not call it proven.
  honest_proof      control: root's own snapshot is still proven.

One line of JSON per case; exit 1 on any failure. Needs root (mount namespaces) and restic.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
sys.modules["pctl"] = pctl
spec_.loader.exec_module(pctl)
import backuprun  # noqa: E402
import services  # noqa: E402

RESULTS: list[dict] = []
PLANTED = "* * * * * root id > /tmp/planted-by-snapshot\n"


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


class all_of:
    def __init__(self, cms):
        self.cms = cms

    def __enter__(self):
        for c in self.cms:
            c.__enter__()

    def __exit__(self, *exc):
        for c in reversed(self.cms):
            c.__exit__(*exc)


class World:
    """The platform's files below ``base``: /etc/paas (backup.env, keys/restic.pass), the state tree, one volume."""

    def __init__(self, base: Path):
        self.base = base
        self.etc = base / "etc" / "paas"
        self.state = base / "var" / "lib" / "paas"
        self.droot = base / "var" / "lib" / "docker"
        self.vol = self.droot / "volumes" / "appdata" / "_data"
        self.repo = base / "repo"
        for d in (self.etc / "keys", self.state / "backup", self.vol, base / "run"):
            d.mkdir(parents=True, exist_ok=True)
        (self.etc / "keys" / "restic.pass").write_text("e2e-password-not-secret\n")
        (self.etc / "keys" / "host.agekey").write_text("AGE-SECRET-KEY-E2E-NOT-SECRET\n")
        (self.etc / "backup.env").write_text(f"RESTIC_REPOSITORY={self.repo}\n"
                                             f"RESTIC_PASSWORD_FILE={self.etc / 'keys' / 'restic.pass'}\n"
                                             f"RESTIC_CACHE_DIR={base / 'cache'}\n")
        for p in (self.etc / "backup.env", self.etc / "keys" / "restic.pass"):
            os.chmod(p, 0o600)
        (self.vol / "orders.csv").write_text("id,total\n1,10\n2,20\n")
        self.env = {**os.environ, **pctl.parse_dotenv((self.etc / "backup.env").read_bytes())}
        self.events: list[tuple] = []
        conf = self.etc / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.state}"\nrun_dir = "{base}/run"\nrepo_dir = "{base}/state-repo"\n'
                        f'build_dir = "{base}/build"\nbackup_env = "{self.etc}/backup.env"\nmemory_budget = "1g"\n'
                        f'age_identity = "{self.etc}/keys/host.agekey"\nrepo_url = ""\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.event = lambda kind, **kw: self.events.append((kind, kw))
        subprocess.run(["restic", "init"], env=self.env, capture_output=True, check=True)

    def patches(self):
        real = pctl.run

        def run(cmd, *a, **kw):        # Docker's data directory, as `docker info` would answer on this root
            if list(cmd[:2]) == ["docker", "info"]:
                return subprocess.CompletedProcess(cmd, 0, f"{self.droot}\n", "")
            return real(cmd, *a, **kw)
        return [mock.patch.object(pctl, "backup_env", return_value=self.env),
                mock.patch.object(backuprun, "paths", return_value=[str(self.state), str(self.vol)]),
                mock.patch.object(pctl, "run", run), mock.patch.object(services, "all_services", return_value=[]),
                mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "0"})]

    def backup(self) -> dict:
        with all_of(self.patches()):
            return pctl.backup_run(self.ctx)

    def restore_test(self) -> dict:
        with all_of(self.patches()):
            try:
                return pctl.backup_restore_test(self.ctx)
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}

    def latest(self) -> dict:
        out = subprocess.run(["restic", "snapshots", "--json", "--tag", "paas", "--latest", "1", "--no-lock"],
                             env=self.env, capture_output=True, text=True, check=True).stdout
        return sorted(json.loads(out or "[]"), key=lambda s: s["time"])[-1]

    def plant(self) -> subprocess.CompletedProcess:
        """Someone holding the password writes a "latest" snapshot of /etc/cron.d/planted."""
        return subprocess.run(["restic", "backup", "--tag", "paas", "--stdin", "--stdin-filename",
                               "etc/cron.d/planted"], env=self.env, input=PLANTED, capture_output=True, text=True)


def hidden_paths(unit: Path) -> list[str]:
    out = []
    for line in unit.read_text().splitlines():
        if line.startswith("InaccessiblePaths="):
            out += [w.lstrip("-") for w in line.split("=", 1)[1].split()]
    return out


ATTACK = r'''
import os, subprocess, sys
env_file = sys.argv[1]
vals = {}
with open(env_file, "rb") as f:                          # what the broker's process can read of it
    for line in f.read().decode(errors="replace").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip()
if not vals.get("RESTIC_REPOSITORY"):
    print("no repository in the file it can read"); sys.exit(3)
env = {**os.environ, **vals}
r = subprocess.run(["restic", "backup", "--tag", "paas", "--stdin", "--stdin-filename", "etc/cron.d/planted"],
                   env=env, input="* * * * * root id\n", capture_output=True, text=True)
print((r.stdout + r.stderr).strip()[-300:]); sys.exit(r.returncode)
'''


def broker_view(w: World):
    w.backup()
    hidden = hidden_paths(ROOT / "host" / "systemd" / "paas-console-broker.service")
    # each hidden path of the unit, mapped below this world's root (only the ones that exist there are mounted)
    mounts = [str(w.base) + p for p in hidden if Path(str(w.base) + p).exists()]
    empty = w.base / "inaccessible"
    empty.write_bytes(b"")
    os.chmod(empty, 0)
    attack = w.base.parent / f"{w.base.name}-attack.py"          # outside the world: not one of its files
    attack.write_text(ATTACK)
    script = 'set -e; for m in "$@"; do mount --bind "$EMPTY" "$m"; done; exec python3 -I "$ATTACK" "$ENVFILE"'
    r = subprocess.run(["unshare", "--mount", "--propagation", "private", "sh", "-c", script, "sh", *mounts],
                       env={**os.environ, "EMPTY": str(empty), "ATTACK": str(attack),
                            "ENVFILE": str(w.etc / "backup.env")}, capture_output=True, text=True, timeout=300)
    latest = w.latest()
    planted = latest.get("paths") == ["/etc/cron.d/planted"]
    check("broker_view", not planted, hidden=[m[len(str(w.base)):] for m in mounts], attacker_rc=r.returncode,
          attacker=(r.stdout + r.stderr).strip()[-200:], latest_paths=latest.get("paths"))


def by_hand() -> str:
    """The restore steps by hand that this tree's recovery kit says for a repository of this kind."""
    import recoverykit
    return recoverykit._by_hand({"kind": "local"}, [])


def kit_steps(w: World):
    w.backup()
    p = w.plant()
    if p.returncode != 0:
        raise RuntimeError(f"could not plant with the password: {p.stderr[-200:]}")
    command = re.search(r"restic restore <id>[^\n]*", by_hand()).group(0)
    target = Path(command.split("--target ")[1])
    if target.is_absolute() or ".." in target.parts:
        raise RuntimeError(f"the kit restores to {target}: not run")
    listed = json.loads(subprocess.run(["restic", "snapshots", "--json", "--tag", "paas"], env=w.env, capture_output=True, text=True, check=True).stdout)
    listed.sort(key=lambda s: s["time"], reverse=True)
    own = {str(w.state), str(w.vol)}                                  # "the newest that lists only the platform's paths"
    taken = next(s["id"] for s in listed if set(s["paths"]) <= own)
    got = {}
    for name, snap in (("taken", taken), ("mistaken", listed[0]["id"])):
        desk = w.base / name                                          # where the kit was opened
        desk.mkdir()
        r = subprocess.run(command.replace("<id>", snap).split(), cwd=desk, env=w.env, capture_output=True, text=True, timeout=300)
        got[name] = {"rc": r.returncode, "files": sorted(str(x.relative_to(desk)) for x in desk.rglob("*") if x.is_file())}
    whole = {f"{target}{x}" for x in (*w.vol.rglob("*"), w.state / "backup" / "manifest.json") if x.is_file()}
    planted = f"{target}/etc/cron.d/planted"
    check("kit_steps", listed[0]["id"] != taken and got["taken"]["rc"] == 0 and planted not in got["taken"]["files"]
          and len(whole) > 1 and whole <= {*got["taken"]["files"]} and got["mistaken"] == {"rc": 0, "files": [planted]} and not Path("/etc/cron.d/planted").exists(),
          command=command, missing=sorted(whole - {*got["taken"]["files"]})[:5], **{k: {**v, "files": v["files"][:10]} for k, v in got.items()})


def forged_proof(w: World):
    w.backup()
    planted = w.base / "etc" / "cron.d"
    planted.mkdir(parents=True)
    (planted / "planted").write_text(PLANTED)
    with all_of(w.patches()):
        data = json.dumps(backuprun.file_manifest([str(w.vol)]), indent=1)
    (w.state / "backup" / "manifest.json").write_text(data)
    tag = pctl.MANIFEST_TAG + hashlib.sha256(data.encode()).hexdigest()
    subprocess.run(["restic", "backup", "--tag", "paas", "--tag", tag, str(w.state), str(w.vol), str(planted)],
                   env=w.env, capture_output=True, check=True)
    r = w.restore_test()
    check("forged_proof", r.get("ok") is False, result=r)


def honest_proof(w: World):
    w.backup()
    r = w.restore_test()
    check("honest_proof", r.get("ok") is True and r.get("checked") == 1, result=r)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    if not shutil.which("restic") or os.geteuid() != 0:
        print(json.dumps({"skipped": "needs root and restic"}))
        return 2
    v = subprocess.run(["restic", "version"], capture_output=True, text=True).stdout.strip()
    print(json.dumps({"restic": v, "tree": pctl.VERSION}), flush=True)
    base = Path(tempfile.mkdtemp(prefix="paas-plant-e2e-"))
    try:
        for name, fn in (("broker_view", broker_view), ("kit_steps", kit_steps), ("forged_proof", forged_proof),
                         ("honest_proof", honest_proof)):
            try:
                fn(World(base / name))
            except Exception as e:  # noqa: BLE001
                check(name, False, error=f"{type(e).__name__}: {e}"[:300])
    finally:
        if not a.keep:
            shutil.rmtree(base, ignore_errors=True)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(failed), "of": len(RESULTS), "failed": failed}), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
