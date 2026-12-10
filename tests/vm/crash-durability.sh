#!/usr/bin/env bash
# Do acknowledged commits survive a power cut? Run on the host with the PoC VM running and the repo
# synced (poc/sync.sh). It hard-kills the VM (SIGKILL to QEMU) while a client commits one row per
# transaction. The guest loses everything it had not flushed, as in a power failure. The host keeps
# what QEMU had written (cache=none), as the provider's storage would. Then it boots the VM and
# compares the client's record of acknowledged commits with what PostgreSQL recovered.
#
#   tests/vm/crash-durability.sh [ROUNDS] [OUT]
#
# ROUNDS rounds use synchronous_commit=on (the platform default). Then one control round uses
# synchronous_commit=off, which acknowledges before the WAL is flushed. It is there to show the test can
# see loss: a test that cannot fail proves nothing. The PostgreSQL service is a throwaway one in the
# VM (crashpg). The VM is never the production host.
set -uo pipefail
ROUNDS=${1:-3}; OUT=${2:-/root/platform-evidence/durability-$(date -u +%F)}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
V=(ssh -F /var/lib/paas-poc/ssh/config -o ConnectTimeout=5 -o ServerAliveInterval=2 -o ServerAliveCountMax=2 poc)
C=paas-svc-crashpg
mkdir -p "$OUT"; : > "$OUT/rounds.jsonl"
q() { "${V[@]}" "sudo docker exec $C psql -U postgres -d ${2:-crash} -qAtX -c \"$1\""; }
wait_ssh() { for _ in $(seq 150); do "${V[@]}" true 2>/dev/null && return 0; sleep 2; done; return 1; }
wait_pg() { for _ in $(seq 180); do "${V[@]}" "sudo docker exec $C pg_isready -q" 2>/dev/null && return 0; sleep 1; done; return 1; }
now() { date +%s.%N; }

if ! "${V[@]}" "sudo docker inspect $C >/dev/null 2>&1"; then
  "${V[@]}" "sudo pctl --json service create postgres crashpg --memory 512m >/dev/null" || { echo "cannot create crashpg"; exit 1; }
fi
q "select 1" crash >/dev/null 2>&1 || q "create database crash" postgres
q "create table if not exists acks(id bigint primary key, at timestamptz default clock_timestamp())"

round() {  # $1 = n, $2 = synchronous_commit
  local n=$1 mode=$2 start t0 tk tb tr acked rec lost extra contiguous pglog
  q "alter system set synchronous_commit = '$mode'" postgres >/dev/null; q "select pg_reload_conf()" postgres >/dev/null
  [[ $(q "show synchronous_commit") == "$mode" ]] || { echo "could not set synchronous_commit=$mode"; return 1; }
  start=$(( $(q "select coalesce(max(id),0) from acks") + 1 ))
  "${V[@]}" "sudo bash /opt/platform/tests/vm/crash-writer.sh $C crash $start" > "$OUT/acks-$n.log" 2> "$OUT/writer-$n.err" &
  local wp=$!; t0=$(now)
  sleep $(( 8 + RANDOM % 8 ))
  tk=$(now); systemctl kill --kill-whom=main -s KILL paas-poc-vm
  for _ in $(seq 100); do case $(systemctl show -p ActiveState --value paas-poc-vm) in failed|inactive) break ;; esac; sleep 0.1; done
  wait "$wp" 2>/dev/null
  # the last complete line is the highest acknowledged id (a final fragment without newline is not counted)
  acked=$(python3 -c 'import sys; d=open(sys.argv[1]).read().split("\n")[:-1]; print(max([int(x) for x in d if x.isdigit()] or [0]))' "$OUT/acks-$n.log")
  systemctl reset-failed paas-poc-vm 2>/dev/null
  bash "$REPO/poc/vm/create.sh" > "$OUT/vm-start-$n.log" 2>&1 || { echo "VM did not start (see vm-start-$n.log)"; return 1; }
  tb=$(now); wait_ssh || { echo "VM did not come back"; return 1; }
  wait_pg || { echo "PostgreSQL did not come back"; return 1; }
  tr=$(now)
  IFS='|' read -r cnt mx mn < <(q "select count(*), coalesce(max(id),0), coalesce(min(id),0) from acks")
  contiguous=$([[ $cnt == $(( mx - mn + 1 )) ]] && echo true || echo false)
  lost=$(( acked > mx ? acked - mx : 0 )); extra=$(( mx > acked ? mx - acked : 0 ))
  pglog=$("${V[@]}" "sudo docker logs --since 10m $C 2>&1 | grep -E 'not properly shut down|automatic recovery|redo done|redo starts' | tail -3 | tr '\n' ' '" | sed 's/"/\x27/g')
  printf '{"round":%d,"synchronous_commit":"%s","acknowledged_in_round":%d,"acknowledged_max":%d,"recovered_max":%d,"lost_acknowledged":%d,"committed_not_acknowledged":%d,"rows_contiguous":%s,"wrote_s":%.1f,"boot_to_db_ready_s":%.1f,"pg_recovery":"%s"}\n' \
    "$n" "$mode" $(( acked - start + 1 )) "$acked" "$mx" "$lost" "$extra" "$contiguous" \
    "$(echo "$tk - $t0" | bc)" "$(echo "$tr - $tb" | bc)" "$pglog" | tee -a "$OUT/rounds.jsonl"
}

for n in $(seq 1 "$ROUNDS"); do round "$n" on || exit 1; done
round $(( ROUNDS + 1 )) off || exit 1
q "alter system reset synchronous_commit" postgres >/dev/null; q "select pg_reload_conf()" postgres >/dev/null
python3 - "$OUT/rounds.jsonl" <<'PY'
import json, sys
r = [json.loads(l) for l in open(sys.argv[1])]
on = [x for x in r if x["synchronous_commit"] == "on"]; off = [x for x in r if x["synchronous_commit"] == "off"]
print(f"synchronous_commit=on : {len(on)} power cuts, {sum(x['acknowledged_in_round'] for x in on)} acknowledged commits, "
      f"{sum(x['lost_acknowledged'] for x in on)} lost, rows contiguous: {all(x['rows_contiguous'] for x in on)}")
print(f"synchronous_commit=off: {len(off)} power cut, {sum(x['lost_acknowledged'] for x in off)} acknowledged commits lost (control)")
ok = all(x["lost_acknowledged"] == 0 and x["rows_contiguous"] for x in on)
print("RESULT:", "acknowledged commits survived every power cut" if ok else "ACKNOWLEDGED COMMITS WERE LOST")
sys.exit(0 if ok else 1)
PY
