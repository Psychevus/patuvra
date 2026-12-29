#!/usr/bin/env bash
# Repeatable host benchmark (same parameters every run, so before/after numbers are comparable).
#   host/bench.sh LABEL            e.g. pre-virtio-ide, post-virtio
# Writes /root/platform-evidence/bench-LABEL.json and prints a summary. Root, on the host.
# Disk: fio on a 1 GiB file in /var/tmp (direct I/O, libaio), 20 s per test, after a 1 GiB warm-up write.
# Platform: pctl status/doctor latency (median of 5), restic backup + verify, a release switch round
# trip on a disposable app (rollback, then rollback --to where it was; skipped without one), proxy latency through Caddy.
# It writes ~2 GiB of temporary data, takes ~4 minutes and runs at nice 10. Nothing is left behind.
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
LABEL=${1:?label}; OUT=/root/platform-evidence/bench-$LABEL.json; F=/var/tmp/patuvra-bench.fio
for c in fio jq; do command -v "$c" >/dev/null || { echo "$c missing: apt-get install -y $c" >&2; exit 1; }; done
trap 'rm -f "$F"' EXIT
med() { sort -n | awk '{a[NR]=$1} END {print (NR%2 ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2)}'; }
ms() { date +%s%3N; }
fiojob() {  # name rw bs iodepth [extra...]
  local name=$1 rw=$2 bs=$3 qd=$4; shift 4
  nice -n 10 fio --name="$name" --filename="$F" --size=1G --rw="$rw" --bs="$bs" --iodepth="$qd" --ioengine=libaio \
    --direct=1 --runtime=20 --time_based --group_reporting --output-format=json "$@" 2>/dev/null
}
root_src=$(findmnt -no SOURCE /); dev=$(lsblk -no PKNAME "$root_src" | head -1)
echo "bench $LABEL on $root_src ($(lsblk -dno MODEL,TRAN "/dev/$dev" | xargs), $(basename "$(readlink -f /sys/block/$dev/device/driver)"))"
nice -n 10 fio --name=warm --filename="$F" --size=1G --rw=write --bs=1M --direct=1 --ioengine=libaio --iodepth=8 >/dev/null 2>&1
rr=$(fiojob randread randread 4k 32 | jq '.jobs[0].read | {iops: (.iops|floor), lat_p99_ms: (.clat_ns.percentile["99.000000"]/1e6*100|floor/100)}')
rw=$(fiojob randwrite randwrite 4k 32 | jq '.jobs[0].write | {iops: (.iops|floor), lat_p99_ms: (.clat_ns.percentile["99.000000"]/1e6*100|floor/100)}')
fs=$(fiojob fsync write 4k 1 --fsync=1 | jq '{iops: (.jobs[0].write.iops|floor), fsync_mean_ms: (.jobs[0].sync.lat_ns.mean/1e6*100|floor/100), fsync_p99_ms: (.jobs[0].sync.lat_ns.percentile["99.000000"]/1e6*100|floor/100)}')
sr=$(fiojob seqread read 1M 8 | jq '{mb_s: (.jobs[0].read.bw_bytes/1048576|floor)}')
sw=$(fiojob seqwrite write 1M 8 | jq '{mb_s: (.jobs[0].write.bw_bytes/1048576|floor)}')
rm -f "$F"
st=$(for _ in 1 2 3 4 5; do t=$(ms); pctl status >/dev/null; echo $(( $(ms) - t )); done | med)
dc=$(for _ in 1 2 3 4 5; do t=$(ms); pctl doctor >/dev/null 2>&1 || true; echo $(( $(ms) - t )); done | med)
t=$(ms); pctl backup run >/dev/null; bk=$(( $(ms) - t ))
t=$(ms); pctl backup verify >/dev/null; bv=$(( $(ms) - t ))
# The switch round trip needs a disposable app: BENCH_APP/BENCH_ENV/BENCH_HOST (default hello/staging). Without one
# (the production host has no test apps since 2026-12-04) those three numbers are null, never measured on a real site.
BA=${BENCH_APP:-hello} BE=${BENCH_ENV:-staging} BH=${BENCH_HOST:-hello-staging.poc.test}
if [[ -f /var/lib/paas/apps/$BA/$BE/active.json ]]; then
  before=$(jq -r .release "/var/lib/paas/apps/$BA/$BE/active.json")
  t=$(ms); pctl rollback "$BA" "$BE" >/dev/null; r1=$(( $(ms) - t ))
  t=$(ms); pctl rollback "$BA" "$BE" --to "$before" >/dev/null; r2=$(( $(ms) - t ))   # named: 0.26 never goes forward by itself
  pctl resume "$BA" "$BE" >/dev/null
  after=$(jq -r .release "/var/lib/paas/apps/$BA/$BE/active.json")
  px=$(for _ in $(seq 1 41); do curl -s -o /dev/null -w '%{time_total}\n' -H "Host: $BH" http://127.0.0.1:8080/; done | awk '{print $1*1000}' | med)
else
  echo "no disposable app $BA/$BE: release switch and proxy latency not measured" >&2
  r1=null r2=null px=null before=none after=none
fi
jq -n --arg label "$LABEL" --arg ts "$(date -u +%FT%TZ)" --arg dev "$root_src" --arg drv "$(basename "$(readlink -f /sys/block/$dev/device/driver)")" \
  --argjson rr "$rr" --argjson rw "$rw" --argjson fs "$fs" --argjson sr "$sr" --argjson sw "$sw" \
  --argjson st "$st" --argjson dc "$dc" --argjson bk "$bk" --argjson bv "$bv" --argjson r1 "$r1" --argjson r2 "$r2" \
  --argjson px "$px" --arg same "$([[ $before == "$after" ]] && echo yes || echo NO)" \
  '{label: $label, ts: $ts, root: $dev, driver: $drv,
    disk: {randread_4k_qd32: $rr, randwrite_4k_qd32: $rw, write_4k_qd1_fsync: $fs, seqread_1m: $sr, seqwrite_1m: $sw},
    platform: {pctl_status_ms: $st, pctl_doctor_ms: $dc, backup_run_ms: $bk, backup_verify_ms: $bv,
               rollback_ms: $r1, rollforward_ms: $r2, release_restored: $same, proxy_median_ms: $px}}' | tee "$OUT"
