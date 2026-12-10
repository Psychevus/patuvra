#!/usr/bin/env bash
# Platform footprint on a live host, read-only, ~70 s. Root. Prints JSON (also to platform-evidence).
#   host/footprint.sh LABEL
# idle CPU of the platform processes over 60 s, resident memory per component, per-app container memory,
# disk write rate of the whole host over the same 60 s (write amplification baseline), console residency,
# CPU per background job run (systemd accounting).
set -euo pipefail
LABEL=${1:-now}; OUT=/root/platform-evidence/footprint-$LABEL.json
tick=$(getconf CLK_TCK); ncpu=$(nproc)
pids() { { pgrep -x "$1" || pgrep -f "^/usr/bin/$1 " || true; } | xargs; }
cpu_of() { local t=0; for p in $*; do [[ -r /proc/$p/stat ]] && t=$((t + $(awk '{print $14+$15}' /proc/$p/stat))); done; echo $t; }
rss_mb() { local t=0; for p in $*; do [[ -r /proc/$p/status ]] && t=$((t + $(awk '/^VmRSS/{print $2}' /proc/$p/status))); done; echo $((t / 1024)); }
D=$(pids dockerd); C=$(pids containerd); S=$(pgrep -f containerd-shim-runc-v2 | xargs || true); Y=$(docker inspect -f '{{.State.Pid}}' paas-edge-caddy-1 2>/dev/null || true)
dev=$(lsblk -no PKNAME "$(findmnt -no SOURCE /)" | head -1)
w0=$(awk -v d="$dev" '$3==d{print $10}' /proc/diskstats); c0=$(cpu_of $D $C $S $Y); a0=$(awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8}' /proc/stat)
sleep 60
w1=$(awk -v d="$dev" '$3==d{print $10}' /proc/diskstats); c1=$(cpu_of $D $C $S $Y); a1=$(awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8}' /proc/stat)
plat_pct=$(echo "scale=2; ($c1-$c0)*100/($a1-$a0)" | bc)               # share of the whole machine (all vCPUs)
write_kbs=$(( (w1 - w0) * 512 / 1024 / 60 ))
apps=$(docker ps --filter label=paas.managed=true --format '{{.Label "paas.app"}}/{{.Label "paas.env"}} {{.ID}}' | while read -r n id; do
  m=$(cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' "$id").scope/memory.current 2>/dev/null || echo 0)
  printf '{"env":"%s","mb":%s},' "$n" $((m / 1048576)); done | sed 's/,$//')
jobs=$(for j in reconcile watchdog metrics audit backup; do printf '"%s":%s,' $j "$(systemctl show -p CPUUsageNSec --value paas-$j.service | awk '{print ($1 ~ /^[0-9]+$/) ? $1/1e6 : "null"}')"; done | sed 's/,$//')
jq -n --arg label "$LABEL" --arg ts "$(date -u +%FT%TZ)" --argjson ncpu "$ncpu" --argjson pct "$plat_pct" --argjson wk "$write_kbs" \
  --argjson dm "$(rss_mb $D)" --argjson cm "$(rss_mb $C)" --argjson sm "$(rss_mb $S)" --argjson ym "$(rss_mb $Y)" --argjson shims "$(wc -w <<<"$S")" \
  --argjson console "$(systemctl is-active -q paas-console.service && echo 1 || echo 0)" \
  "{label: \$label, ts: \$ts, vcpus: \$ncpu, idle_platform_cpu_pct_of_host: \$pct, host_disk_write_kb_s: \$wk,
    rss_mb: {dockerd: \$dm, containerd: \$cm, shims_total: \$sm, shims: \$shims, caddy: \$ym}, console_resident: \$console,
    apps: [${apps}], job_cpu_ms_last_run: {${jobs}}}" | tee "$OUT"
