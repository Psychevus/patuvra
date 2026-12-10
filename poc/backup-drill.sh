#!/usr/bin/env bash
# Independent restore drill: can the backups be restored on a machine that has never seen this host,
# using ONLY (1) a copy of the backup repository and (2) a recovery kit?
#
#   poc/backup-drill.sh            # root on the host; boots a FRESH PoC VM (its disk is recreated)
#
# Steps: fresh backup -> drill kit (encrypted to a throwaway key; never counts as escrow) -> copy of the
# repository (stands in for the off-server copy until R2 is approved) -> fresh VM with no bootstrap ->
# full `restic check --read-data` -> restore -> verify the SHA-256 manifest of protected volumes ->
# decrypt every age-encrypted secret in the restored state repository -> record the result.
# Nothing leaves this machine: the VM runs on the host. The throwaway key is deleted at the end.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
REPO_DIR=$(cd "$(dirname "$0")/.." && pwd)
D=/var/lib/paas-poc; S="ssh -F $D/ssh/config -o ConnectTimeout=5 poc"
W=$(mktemp -d /root/.drill.XXXXXX); trap 'rm -rf "$W"' EXIT; chmod 700 "$W"
t0=$(date +%s)

echo "[drill] 1/6 fresh backup on the host"
pctl backup run >/dev/null
src=$(set -a; . /etc/paas/backup.env; echo "$RESTIC_REPOSITORY")
[[ $src == rest:http://127.0.0.1:8000/* ]] || { echo "drill supports the loopback REST target for now; with R2 the VM reads the bucket" >&2; exit 2; }
data=$(docker inspect poc-rest -f '{{range .Mounts}}{{.Source}}{{end}}')/${src##*/}

echo "[drill] 2/6 drill kit (throwaway key) + repository copy"
age-keygen -o "$W/drill.key" 2>/dev/null
rec=$(sed -n 's/^# public key: //p' "$W/drill.key")
pctl recovery-kit --drill --to "$rec" --out "$W/kit.age" >/dev/null
tar -C "$(dirname "$data")" -czf "$W/repo.tgz" "$(basename "$data")"
echo "  repository copy: $(du -h "$W/repo.tgz" | cut -f1), snapshots: $(set -a; . /etc/paas/backup.env; restic snapshots --tag paas --json | jq length)"

echo "[drill] 3/6 fresh VM (no bootstrap, no platform, nothing from this host)"
systemctl stop paas-poc-vm 2>/dev/null || true
rm -f "$D/vm/disk.qcow2" "$D/ssh/known_hosts"
"$REPO_DIR/poc/vm/create.sh" >/dev/null
for _ in $(seq 1 60); do $S 'cloud-init status --wait >/dev/null 2>&1 && true' 2>/dev/null && break; sleep 5; done
scp -q -F "$D/ssh/config" "$W/kit.age" "$W/drill.key" "$W/repo.tgz" /usr/local/bin/restic poc:/tmp/
t1=$(date +%s)

echo "[drill] 4/6 restore in the VM"
$S 'sudo bash -s' > "$W/vm.json" <<'VM'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null && apt-get -qq install -y age git >/dev/null
install -m 755 /tmp/restic /usr/local/bin/restic
mkdir -p /drill && cd /drill
age -d -i /tmp/drill.key /tmp/kit.age | tar -xz
tar -xzf /tmp/repo.tgz
export RESTIC_REPOSITORY=/drill/$(ls -d */ | grep -v -e keys -e etc | head -1 | tr -d /) RESTIC_PASSWORD_FILE=/drill/keys/restic.pass
c0=$(date +%s); restic check --read-data -q >/dev/null 2>&1 && chk=ok || chk=FAILED; c1=$(date +%s)
snap=$(restic snapshots --tag paas --json | python3 -c 'import json,sys; print(sorted(json.load(sys.stdin), key=lambda s: s["time"])[-1]["short_id"])')
restic restore latest --tag paas --sparse --target /drill/restore -q
m=$(find /drill/restore -path '*/backup/manifest.json' | head -1)
read -r checked bad < <(python3 - "$m" <<'PY'
import hashlib, json, os, sys
man = json.load(open(sys.argv[1])); bad = 0
for path, want in man.items():
    p = "/drill/restore" + path
    try:
        if want.startswith("size:"):
            ok = os.path.getsize(p) == int(want.split(":")[1])
        else:
            h = hashlib.sha256(open(p, "rb").read()).hexdigest(); ok = (h == want)
    except OSError:
        ok = False
    bad += not ok
print(len(man), bad)
PY
)
sec=0; secbad=0
if [[ -d /drill/restore/srv/git/state.git ]]; then
  git clone -q /drill/restore/srv/git/state.git /drill/state 2>/dev/null
  while IFS= read -r f; do sec=$((sec+1)); age -d -i /drill/keys/host.agekey "$f" >/dev/null 2>&1 || secbad=$((secbad+1)); done < <(find /drill/state -name '*.age')
  commits=$(git -C /drill/state rev-list --count HEAD)
else commits=0; fi
files=$(find /drill/restore -type f | wc -l)
printf '{"check_read_data":"%s","check_seconds":%s,"snapshot":"%s","restored_files":%s,"manifest_checked":%s,"manifest_mismatched":%s,"state_repo_commits":%s,"secrets_decrypted":%s,"secrets_failed":%s}\n' \
  "$chk" $((c1-c0)) "$snap" "$files" "$checked" "$bad" "$commits" "$((sec-secbad))" "$secbad"
VM
t2=$(date +%s)
systemctl stop paas-poc-vm

echo "[drill] 5/6 result"
res=$(tail -1 "$W/vm.json")
ok=$(jq -r 'if .check_read_data=="ok" and .manifest_mismatched==0 and .manifest_checked>0 and .secrets_failed==0 and .secrets_decrypted>0 and .state_repo_commits>0 then "true" else "false" end' <<<"$res")
echo "$res" | jq -c --argjson ok "$ok" --arg vm "$((t1-t0))" --arg rt "$((t2-t1))" '. + {ok: $ok, prepare_seconds: ($vm|tonumber), restore_seconds: ($rt|tonumber)}'

echo "[drill] 6/6 record"
python3 -I - "$res" "$ok" "$((t2-t0))" <<'PY'
import json, os, sys, time
path = "/var/lib/paas/backup/status.json"
data = json.load(open(path)) if os.path.exists(path) else {}
r = json.loads(sys.argv[1]); r.update(ok=sys.argv[2] == "true", seconds=int(sys.argv[3]),
    source="copy of the local repository (stand-in for the off-server copy)",
    ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
data["drill"] = r
tmp = path + ".tmp"; open(tmp, "w").write(json.dumps(data, indent=1)); os.chmod(tmp, 0o600); os.replace(tmp, path)
PY
[[ $ok == true ]]
