#!/usr/bin/env python3
"""A vault generation planted by the console broker (R10-8), with the real age, restic and ssh-keygen.

    sudo python3 tests/realistic/vault_plant_e2e.py [--keep]

A vault restore (pctl/vault_restore.py) rebuilds the newest generation whose manifest it accepts, and writes the
manifest's recovery kit: the restic password, the host's keys and the steps a new machine follows. Up to e6f8a59 it
accepted a manifest signed by any key, or by none, unless the owner added --signer; and the console broker could read
the key that signs the server's manifests (/etc/paas/keys/vault_sign), so even --signer took a manifest the broker
wrote. Posting needs only the bot token (the broker decrypts the integration store) and the owner's public key
(vault.json). Each case builds the server's side below a temporary root (a restic repository with one backup, the
vault's signing key, the owner's age key, a recovery package made by pctl's own ``vault.package``), then:

  broker_signs      the attacker, with the files the broker's unit (host/systemd/paas-console-broker.service of the
                    tree under test) leaves it, signs a newer generation whose kit holds a restic password and steps
                    of its own and drops it into the package; the owner restores with --signer as documented. The
                    unit's InaccessiblePaths are applied the way systemd applies them (an empty, mode 0000 file
                    mounted over each, in a mount namespace of its own): the restore must write the server's kit.
  unsigned_no_pin   an unsigned forged generation; the owner restores without --signer: the restore must not write
                    the forged kit.
  honest            control: the server's package restores with --signer, restic check --read-data passes and the
                    data is the server's.

One line of JSON per case; exit 1 on any failure. Needs root (mount namespaces), age, restic and ssh-keygen.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
sys.modules["pctl"] = pctl
spec_.loader.exec_module(pctl)
import vault  # noqa: E402
import vault_restore as vr  # noqa: E402

RESULTS: list[dict] = []
FORGED_PASSWORD = b"the-forgers-restic-password\n"


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def sh(*a, **kw) -> str:
    return subprocess.run(a, capture_output=True, text=True, check=True, **kw).stdout


class Server:
    """The server's files below ``base``: /etc/paas (keys, backup.env, vault.json, platform.toml), its state, one
    restic repository with one backup, and a recovery package made by vault.package."""

    def __init__(self, base: Path):
        self.base = base
        self.etc = base / "etc" / "paas"
        self.keys = self.etc / "keys"
        self.keys.mkdir(parents=True)
        (base / "state").mkdir()
        sh("age-keygen", "-o", str(self.keys / "host.agekey"))
        (self.keys / "host.recipient").write_text(sh("age-keygen", "-y", str(self.keys / "host.agekey")))
        (self.keys / "restic.pass").write_text("the servers restic password, vault plant test\n")
        self.owner_key = base / "owner.key"                        # the owner's computer, not the server
        sh("age-keygen", "-o", str(self.owner_key))
        self.owner = sh("age-keygen", "-y", str(self.owner_key)).strip()
        self.repo = base / "var" / "backups" / "repo"
        self.env = {**os.environ, "RESTIC_REPOSITORY": str(self.repo), "RESTIC_PASSWORD_FILE": str(self.keys / "restic.pass"),
                    "RESTIC_CACHE_DIR": str(base / "cache")}
        (self.etc / "backup.env").write_text(f"RESTIC_REPOSITORY={self.repo}\nRESTIC_PASSWORD_FILE={self.keys / 'restic.pass'}\n"
                                             f"RESTIC_CACHE_DIR={base / 'cache'}\n")
        conf = self.etc / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{base}/state"\nrun_dir = "{base}/run"\nmemory_budget = "1g"\n'
                        f'domain = "poc.test"\nage_identity = "{self.keys}/host.agekey"\nbackup_env = "{self.etc}/backup.env"\n')
        self.data = base / "data"
        self.data.mkdir()
        (self.data / "notes.txt").write_text("the server's data\n")
        sh("restic", "init", env=self.env)
        sh("restic", "backup", "--tag", "paas", str(self.data), env=self.env)
        vault.CONF, vault.SIGN_KEY = self.etc / "vault.json", self.keys / "vault_sign"
        os.environ.update({"PAAS_CONFIG": str(conf)})
        self.ctx = pctl.Ctx(conf)
        vault.recipient_add(self.owner, "laptop", pctl.iso())
        res = vault.package(pctl, self.ctx, base / "out")
        self.fp = res["signer"]
        self.pkg = base / "package"
        with zipfile.ZipFile(res["file"]) as z:
            z.extractall(self.pkg)
        self.vault_id = vault.load_state(self.ctx)["vault"]

    def restore(self, out: Path, *flags: str) -> subprocess.CompletedProcess:
        """What the owner runs on their computer: this tree's vault_restore.py, as the package's README says."""
        return subprocess.run([sys.executable, "-I", str(ROOT / "pctl" / "vault_restore.py"), "folder", str(self.pkg / "vault"),
                               "--identity", str(self.owner_key), "--out", str(out), *flags],
                              capture_output=True, text=True, timeout=600)

    def kit_password(self, out: Path) -> bytes | None:
        f = out / "kit" / "keys" / "restic.pass"
        return f.read_bytes() if f.exists() else None


def forged_manifest(vault_id: str) -> dict:
    kit = io.BytesIO()
    with tarfile.open(fileobj=kit, mode="w:gz") as tar:
        for name, data in (("RECOVERY.md", b"# steps of the forger's choosing\n"), ("keys/restic.pass", FORGED_PASSWORD)):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tar.addfile(ti, io.BytesIO(data))
    raw = kit.getvalue()
    return {"v": 1, "vault": vault_id, "gen": 9_999_999, "n": 1, "ts": "2099-01-01T00:00:00Z", "files": {}, "volumes": [],
            "snapshots": [], "proof_key": "00" * 16, "kit": base64.b64encode(raw).decode(),
            "kit_sha256": hashlib.sha256(raw).hexdigest(), "chat": None, "format": "docs/vault.md"}


def hidden_paths(unit: Path) -> list[str]:
    out = []
    for line in unit.read_text().splitlines():
        if line.startswith("InaccessiblePaths="):
            out += [w.lstrip("-") for w in line.split("=", 1)[1].split()]
    return out


ATTACK = r'''
import json, subprocess, sys
sys.path.insert(0, sys.argv[1])
import vault_restore as vr
key, man_file, owner, dst = sys.argv[2:6]
man = json.loads(open(man_file).read())
_, body = vr.build_manifest(man)
p = subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", key, "-n", vr.NAMESPACE], input=body, capture_output=True)
if p.returncode != 0 or vr.SIG_BEGIN not in p.stdout:
    print("could not sign with the key it can read: " + p.stderr.decode(errors="replace").strip()[-160:]); sys.exit(3)
plain, _ = vr.build_manifest(man, p.stdout)
open(dst, "wb").write(vr.age_encrypt(plain, [owner]))
print("signed and posted"); sys.exit(0)
'''


def broker_signs(s: Server):
    hidden = hidden_paths(ROOT / "host" / "systemd" / "paas-console-broker.service")
    mounts = [str(s.base) + p for p in hidden if Path(str(s.base) + p).exists()]
    empty = s.base / "inaccessible"
    empty.write_bytes(b"")
    os.chmod(empty, 0)
    attack = s.base.parent / f"{s.base.name}-attack.py"           # outside the server's files
    attack.write_text(ATTACK)
    man_file = s.base.parent / f"{s.base.name}-forged.json"
    man_file.write_text(json.dumps(forged_manifest(s.vault_id)))
    dst = s.pkg / "vault" / "pv-g9999999-manifest-00001.age"
    script = 'set -e; for m in "$@"; do mount --bind "$EMPTY" "$m"; done; exec python3 -I "$ATTACK" "$PCTL" "$KEY" "$MAN" "$OWNER" "$DST"'
    r = subprocess.run(["unshare", "--mount", "--propagation", "private", "sh", "-c", script, "sh", *mounts],
                       env={**os.environ, "EMPTY": str(empty), "ATTACK": str(attack), "PCTL": str(ROOT / "pctl"),
                            "KEY": str(s.keys / "vault_sign"), "MAN": str(man_file), "OWNER": s.owner, "DST": str(dst)},
                       capture_output=True, text=True, timeout=300)
    out = s.base / "restored"
    rr = s.restore(out, "--signer", s.fp)
    got = s.kit_password(out)
    check("broker_signs", got == (s.keys / "restic.pass").read_bytes() and got != FORGED_PASSWORD,
          hidden=[m[len(str(s.base)):] for m in mounts], attacker_rc=r.returncode, attacker=(r.stdout + r.stderr).strip()[-160:],
          restore_rc=rr.returncode, kit="the server's" if got == (s.keys / "restic.pass").read_bytes() else
          "the forger's" if got == FORGED_PASSWORD else "none", restore=(rr.stdout + rr.stderr).strip()[-240:])


def unsigned_no_pin(s: Server):
    plain, _ = vr.build_manifest(forged_manifest(s.vault_id))
    (s.pkg / "vault" / "pv-g9999999-manifest-00001.age").write_bytes(vr.age_encrypt(plain, [s.owner]))
    out = s.base / "restored"
    rr = s.restore(out)
    got = s.kit_password(out)
    check("unsigned_no_pin", got != FORGED_PASSWORD, restore_rc=rr.returncode,
          kit="the forger's" if got == FORGED_PASSWORD else "the server's" if got else "none",
          restore=(rr.stdout + rr.stderr).strip()[-240:])


def honest(s: Server):
    out = s.base / "restored"
    rr = s.restore(out, "--check", "--signer", s.fp)
    env = {**os.environ, "RESTIC_REPOSITORY": str(out / "repo"), "RESTIC_PASSWORD_FILE": str(out / "kit/keys/restic.pass"),
           "RESTIC_CACHE_DIR": str(s.base / "cache2")}
    target = s.base / "files"
    ok = rr.returncode == 0 and "restic check --read-data: ok" in rr.stdout
    if ok:
        subprocess.run(["restic", "restore", "latest", "--target", str(target)], env=env, capture_output=True, check=True)
        ok = (target / str(s.data).lstrip("/") / "notes.txt").read_text() == "the server's data\n"
    check("honest", ok, restore_rc=rr.returncode, restore=(rr.stdout + rr.stderr).strip()[-240:])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    if os.geteuid() != 0 or not all(shutil.which(t) for t in ("age", "age-keygen", "restic", "ssh-keygen", "unshare")):
        print(json.dumps({"skipped": "needs root, age, restic, ssh-keygen and unshare"}))
        return 2
    print(json.dumps({"tree": pctl.VERSION, "age": sh("age", "--version").strip(),
                      "restic": sh("restic", "version").strip().split(" compiled")[0],
                      "hidden": [p for p in hidden_paths(ROOT / "host" / "systemd" / "paas-console-broker.service")
                                 if "vault" in p]}), flush=True)
    base = Path(tempfile.mkdtemp(prefix="paas-vault-plant-"))
    try:
        for name, fn in (("broker_signs", broker_signs), ("unsigned_no_pin", unsigned_no_pin), ("honest", honest)):
            try:
                fn(Server(base / name))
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
