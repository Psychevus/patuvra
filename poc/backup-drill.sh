#!/usr/bin/env bash
# Can this server be brought back on a machine that has never seen it, from two things only: the backup repository and a
# recovery kit?
#
#   sudo poc/backup-drill.sh [--no-backup]
#
# A fresh backup (--no-backup: the newest one there is); a drill kit, encrypted to a throwaway key (it never counts as
# your escrow); a fresh VM with its own disk (poc/install-test.sh: needs /dev/kvm, 5.5 GB of free memory and 14 GB of free
# disk, plus the repository's size when it is on this server); in it poc/backup-drill-guest.sh: the platform installed,
# everything restored with `pctl recovery restore` (configuration, state, volumes, images, every database), every byte of
# the repository read, the files compared with the manifest of the backup, every secret decrypted. The result goes into
# root's record with `pctl backup note-drill`: `pctl backup status`, the doctor and Bridge's readiness show it.
#
# A repository on this server (a directory, or the rest-server on the loopback) is copied into the VM; one anywhere else
# (R2, S3, SFTP) is read by the VM itself, with the kit's credentials, as a new server would. The restored apps are never
# started and no timer runs in there. Apart from that access nothing leaves this machine.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
REPO=$(cd "$(dirname "$0")/.." && pwd)
FRESH=1
while (($#)); do case $1 in --no-backup) FRESH=0 ;; *) echo "unknown option: $1" >&2; exit 2 ;; esac; shift; done
W=$(mktemp -d /root/.drill.XXXXXX); trap 'rm -rf "$W"' EXIT; chmod 700 "$W"
json() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }     # a fresh Debian has no jq

env=$(pctl --json backup status | json '(d.get("target") or {}).get("env_file") or "/etc/paas/backup.env"')
src=$([[ ! -f $env ]] || { set -a; . "$env"; }; echo "${RESTIC_REPOSITORY:-}")
carry=()
case $src in
  /*) carry=(--carry "$src:repository") ;;
  local:/*) carry=(--carry "${src#local:}:repository") ;;
  rest:http://127.0.0.1:*|rest:http://localhost:*)        # the rest-server of the proof-of-concept path, on this machine
    data=$(docker inspect poc-rest -f '{{range .Mounts}}{{.Source}}{{end}}')/$(sed -E 's#^rest:http://[^/]+/##; s#/$##' <<<"$src")
    [[ -f $data/config ]] || { echo "the repository of $src was not found on this disk ($data)" >&2; exit 2; }
    carry=(--carry "$data:repository") ;;
  "") echo "no backup target is configured (docs/runbooks/backup-restore.md)" >&2; exit 2 ;;
  *) echo "[drill] the VM reads ${src%%:*} itself, with the credentials of the kit" ;;
esac
if [[ $FRESH == 1 ]]; then echo "[drill] a fresh backup"; pctl backup run >/dev/null; fi
echo "[drill] a kit for a throwaway key"
age-keygen -o "$W/drill.key" 2>/dev/null
pctl recovery-kit --drill --to "$(sed -n 's/^# public key: //p' "$W/drill.key")" --out "$W/kit.age" >/dev/null
age -d -i "$W/drill.key" "$W/kit.age" > "$W/kit.tgz"

echo "[drill] a machine that has never seen this server"
rc=0
PAAS_POC_DIR=/var/lib/paas-drill PAAS_POC_UNIT=paas-drill-vm PAAS_POC_TABLE=paas_drill PAAS_POC_SSH_PORT=${PAAS_POC_SSH_PORT:-47223} \
  PAAS_TEST_LOGS="$W/logs" "$REPO/poc/install-test.sh" --guest poc/backup-drill-guest.sh --carry "$W/kit.tgz:kit.tgz" ${carry[@]+"${carry[@]}"} || rc=$?
tgz=$(find "$W/logs" -name guest-test.tgz | head -1)
[[ -n $tgz ]] && tar -xzf "$tgz" -O drill-test/drill.json > "$W/result.json" 2>/dev/null \
  || { echo "[drill] the VM left no result (exit $rc): nothing is recorded" >&2; exit 1; }
echo "[drill] the result, into root's record"
pctl backup note-drill --result "$W/result.json"
[[ $rc == 0 && $(json 'd["ok"]' < "$W/result.json") == True ]]
