#!/usr/bin/env bash
# The half of poc/backup-drill.sh that runs in the fresh VM: the platform is installed, everything is restored from the
# recovery kit and the backup repository, and the result is counted. No app is started and no timer runs: the restored
# apps would do their work a second time, on the outside.
#   /srv/carried/kit.tgz           the recovery kit, decrypted
#   /srv/carried/repository        a copy of the repository; without it the kit's own address is read (off-server)
# The result is $OUT/drill.json, which the server takes with `pctl backup note-drill --result`.
set -uo pipefail
P=${PAAS_REPO:-/opt/platform}; C=${CARRIED:-/srv/carried}; OUT=/srv/drill-test; mkdir -p "$OUT"
export DEBIAN_FRONTEND=noninteractive
t0=$(date +%s); at=""; chk=not-run
say() { echo "[drill] $*"; at=$*; }
result() {   # always written: a drill that stopped is a failed drill, with the place it stopped at
  python3 -I - "$OUT" "$chk" "$(( $(date +%s) - t0 ))" "$at" "$(hostname)" "${where:-}" <<'PY'
import json, pathlib, sys
out, chk, secs, at, host, where = sys.argv[1:]
def load(name):
    try:
        return json.loads((pathlib.Path(out) / name).read_text())
    except (OSError, ValueError):
        return {}
res, test, sec = load("restore.json"), load("restore-test.json"), load("secrets.json")
steps = " ".join(res.get("steps") or [])
r = {"check_read_data": chk, "snapshot": str(test.get("snapshot") or res.get("point") or ""),
     "restored_files": int(test.get("checked") or 0), "manifest_checked": int(test.get("checked") or 0),
     "manifest_mismatched": int(test.get("mismatched") or 0), "sqlite_checked": int(test.get("sqlite_checked") or 0),
     "sqlite_damaged": len(test.get("sqlite_damaged") or []), "services_restored": len(load("services.json") or []),
     "services_failed": len(res.get("services_failed") or {}), "state_repo_commits": int(sec.get("commits") or 0),
     "secrets_decrypted": int(sec.get("ok") or 0), "secrets_failed": int(sec.get("failed") or 0), "seconds": int(secs),
     "source": where, "machine": f"a fresh VM ({host})"}
r["ok"] = bool(chk == "ok" and res.get("ok") and test.get("ok") and r["manifest_checked"] and not sec.get("failed") and sec)
if not r["ok"]:
    r["source"] += f"; stopped or failed at: {at}"
print(json.dumps(r)); (pathlib.Path(out) / "drill.json").write_text(json.dumps(r, indent=1) + "\n")
sys.exit(not r["ok"])
PY
}
trap result EXIT
set -e
say "1/5 the platform on a machine that has nothing"
cd "$P"; ./install.sh --domain drill.invalid --name "Restore drill" --yes > "$OUT/install.log" 2>&1 || { tail -30 "$OUT/install.log"; exit 1; }
args=(--kit "$C/kit.tgz"); where="the repository the backups go to (off-server)"
if [[ -d $C/repository ]]; then args+=(--repository "$C/repository"); where="a copy of the repository on the server"; fi
say "2/5 everything back: keys, state, volumes, images, databases"
pctl --json recovery restore "${args[@]}" --yes --no-start > "$OUT/restore.json" || { cat "$OUT/restore.json"; exit 1; }
pctl --json service list | python3 -I -c 'import json, sys
print(json.dumps([s["name"] for s in json.load(sys.stdin) if not s.get("error")]))' > "$OUT/services.json"
if [[ -d $C/repository ]]; then      # from here on this machine's backups are that copy: nothing it does reaches the server's
  sed -i -e "s|^RESTIC_REPOSITORY=.*|RESTIC_REPOSITORY=$C/repository|" -e '/^RESTIC_EPOCH=/d' /etc/paas/backup.env
fi
say "3/5 every byte of the repository read and compared"
pctl backup verify --all-data && chk=ok || { chk=FAILED; exit 1; }
say "4/5 the files against the manifest the backup wrote"
pctl --json backup restore-test > "$OUT/restore-test.json" || { cat "$OUT/restore-test.json"; exit 1; }
say "5/5 the state repository and every secret in it"
python3 -I - > "$OUT/secrets.json" <<'PY'
import json, pathlib, subprocess, sys, tempfile
repo = pathlib.Path("/srv/git/state.git")
if not repo.is_dir():                      # the state repository is somewhere else (GitHub): nothing of it is in the backups
    print(json.dumps({"commits": 0, "ok": 0, "failed": 0, "remote": True})); sys.exit()
with tempfile.TemporaryDirectory() as t:
    subprocess.run(["git", "clone", "-q", str(repo), t + "/s"], check=True)
    n = int(subprocess.run(["git", "-C", t + "/s", "rev-list", "--count", "HEAD"], check=True, capture_output=True, text=True).stdout)
    got = [subprocess.run(["age", "-d", "-i", "/etc/paas/keys/host.agekey", str(f)], capture_output=True).returncode == 0
           for f in sorted(pathlib.Path(t, "s").rglob("*.age"))]
print(json.dumps({"commits": n, "ok": sum(got), "failed": len(got) - sum(got)}))
PY
at="nothing: it ran to the end"
