#!/usr/bin/env python3
"""Restore-Vault.ps1 of a tree, run in PowerShell on a real recovery package (R10-8).

    sudo python3 tests/realistic/vault_ps1_signer.py [TREE] [AGE_DIR]

Builds a package with TREE's code (default: this tree; vault_plant_e2e.py's Server), drops an unsigned forged newer
manifest into it, then runs TREE's Restore-Vault.ps1 three ways: -Signer with the server's key, neither flag, and
-AnySigner. Needs pwsh, and age 1.3.0 or newer first on PATH or in AGE_DIR (the script refuses older ones).
One line of JSON per run, each with its verdict: -Signer with the server's key restores the server's kit; neither
flag is refused and restores nothing; -AnySigner restores the server's kit (the forged manifest is unsigned and
skipped) and says which key signed. Exit 1 when any run differs. Without pwsh or a new enough age it prints
{"skipped": ...} and exits 2: nothing was checked (before 0.23 it printed the three runs with no verdict at all, and
an age that refused every run looked like a pass).
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
tree = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE.parents[1]
if len(sys.argv) > 2:
    os.environ["PATH"] = f"{Path(sys.argv[2]).resolve()}:{os.environ['PATH']}"
EXPECT = {"-Signer <server's>": (True, "the server's"), "neither flag": (False, "none"), "-AnySigner": (True, "the server's")}


def _age_ok() -> str | None:
    """Why this machine cannot run the check (None: it can)."""
    if not shutil.which("pwsh"):
        return "pwsh is not installed"
    try:
        v = subprocess.run(["age", "--version"], capture_output=True, text=True, timeout=30).stdout.strip().lstrip("v")
        if tuple(int(x) for x in v.split("-")[0].split(".")[:2]) >= (1, 3):
            return None
        return f"age {v} is first on PATH; Restore-Vault.ps1 needs 1.3.0 or newer (give AGE_DIR)"
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        return f"no usable age on PATH: {e}"


if why := _age_ok():
    print(json.dumps({"skipped": why}))
    sys.exit(2)
e2e_path = HERE / "vault_plant_e2e.py"                          # its Server, pointed at TREE
src = e2e_path.read_text().replace('ROOT = Path(__file__).resolve().parents[2]', f'ROOT = Path({str(tree)!r})')
mod_file = Path(tempfile.mkdtemp()) / "e2e.py"
mod_file.write_text(src)
spec = importlib.util.spec_from_file_location("e2e", mod_file)
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

base = Path(tempfile.mkdtemp(prefix="ps1-signer-"))
s = e2e.Server(base / "srv")
plain, _ = e2e.vr.build_manifest(e2e.forged_manifest(s.vault_id))
(s.pkg / "vault" / "pv-g9999999-manifest-00001.age").write_bytes(e2e.vr.age_encrypt(plain, [s.owner]))
ps1 = s.pkg / "Restore-Vault.ps1"
shutil.copy(tree / "pctl" / "Restore-Vault.ps1", ps1)            # the tree's script (the package holds the same)
shutil.copy(tree / "pctl" / "vault_restore.py", s.pkg / "vault_restore.py")
rows = []
for label, flags in (("-Signer <server's>", ["-Signer", s.fp]), ("neither flag", []), ("-AnySigner", ["-AnySigner"])):
    out = base / f"out-{len(rows)}"
    r = subprocess.run(["pwsh", "-NoProfile", "-File", str(ps1), "-Key", str(s.owner_key), "-Out", str(out), "-NoCheck", *flags],
                       capture_output=True, text=True, timeout=600, cwd=s.pkg)
    got = s.kit_password(out)
    kit = "the server's" if got == (s.keys / "restic.pass").read_bytes() else "the forger's" if got == e2e.FORGED_PASSWORD else "none"
    text = (r.stdout + r.stderr)
    first = next((l for l in text.splitlines() if "ERROR" in l or "WARNING" in l or "signed by" in l), "")
    restores, want_kit = EXPECT[label]
    ok = (r.returncode == 0) == restores and kit == want_kit
    rows.append({"run": label, "ok": ok, "rc": r.returncode, "kit": kit, "want": want_kit, "said": first.strip()[:200]})
    print(json.dumps(rows[-1]), flush=True)
shutil.rmtree(base, ignore_errors=True)
failed = [r["run"] for r in rows if not r["ok"]]
print(json.dumps({"summary": f"{len(rows) - len(failed)}/{len(rows)} passed", "failed": failed}))
sys.exit(1 if failed else 0)
