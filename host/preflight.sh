#!/usr/bin/env bash
# Read-only preflight for installing the platform on a host. Changes nothing.
# Exit 0 only if every hard check passes. Usage: sudo host/preflight.sh
#   PAAS_PREFLIGHT_INSTALLER=1   the installer will set up ufw and fail2ban itself (install.sh --check): their
#                                absence is listed as "todo", not as a failure
set -uo pipefail
FAIL=0; WARN=0
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
warn() { printf '  warn  %s\n' "$*"; WARN=$((WARN + 1)); }
todo() { printf '  todo  %s\n' "$*"; }
# what the installer sets up itself is a failure only when nobody is going to do it
fw()   { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; elif [[ ${PAAS_PREFLIGHT_INSTALLER:-0} == 1 ]]; then todo "$d (the installer sets this up)"; else bad "$d"; fi; }
chk()  { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

# an existing installation of this platform holds the front door and the container address pools itself
INSTALLED=0; [[ -x /usr/local/sbin/pctl && -f /etc/paas/platform.toml ]] && INSTALLED=1
echo "platform preflight ($(hostname -s), $(date -u +%FT%TZ))"
[[ $EUID -eq 0 ]] && ok "running as root" || bad "must run as root"
. /etc/os-release; . "$(dirname "${BASH_SOURCE[0]}")/os.sh"
os_supported && ok "$(os_label)" || bad "$(os_wanted)"
chk "cgroup v2" test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
# 252 (Debian 12) has every unit setting and systemd-run option the platform uses; Ubuntu 24.04 has 255
chk "systemd >= 252" bash -c '[ "$(systemctl --version | awk "NR==1{print \$2}")" -ge 252 ]'
# an existing installation (a repeat run, an upgrade) only replaces the control plane: its apps already hold the memory
# and disk they need, so a low reading is worth a warning there, not a refusal
need_disk=20; ((INSTALLED)) && need_disk=2
avail_gb=$(df -BG --output=avail / | tail -1 | tr -dc 0-9); ((avail_gb >= need_disk)) && ok "disk free ${avail_gb}G" || bad "disk free ${avail_gb}G < ${need_disk}G"
mem_mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
if ((mem_mb >= 2048)); then ok "memory available ${mem_mb}M"
elif ((INSTALLED)); then warn "memory available ${mem_mb}M (apps of this installation use the rest)"
else bad "memory available ${mem_mb}M < 2048M"; fi
chk "dpkg consistent" bash -c '[ -z "$(dpkg --audit 2>&1)" ]'
flock -n -w 2 /var/lib/dpkg/lock-frontend true 2>/dev/null && ok "package manager idle (dpkg lock free)" || bad "package manager busy (dpkg lock held)"
synced() { [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) == yes ]]; }
if ! synced && [[ $(timedatectl show -p NTP --value 2>/dev/null) == yes ]]; then   # just booted: time sync is on and still settling
  for _ in $(seq 1 30); do synced && break; sleep 1; done
fi
synced && ok "clock synchronised" || bad "clock not synchronised (timedatectl set-ntp true)"
fw "ufw active" bash -c 'ufw status | grep -q "Status: active"'
. "$(dirname "${BASH_SOURCE[0]}")/ssh-ports.sh"
SSH_PORTS=$(ssh_ports)
for p in $SSH_PORTS; do fw "ufw allows SSH ($p/tcp)" ufw_allows "$p"; done
fw "fail2ban active" systemctl is-active -q fail2ban
chk "sshd config valid" sshd -t
for p in $SSH_PORTS; do chk "ssh listening on :$p" listening_on "$p"; done
if command -v docker >/dev/null; then warn "docker already installed ($(docker version -f '{{.Server.Version}}' 2>/dev/null)); bootstrap will reuse it"; else ok "no existing docker"; fi
command -v podman >/dev/null && bad "podman installed (conflicting runtime)" || ok "no podman"
if ss -tlnH | awk '{print $4}' | grep -qE '127\.0\.0\.1:8080$|:8080$'; then
  # a repeat run or an upgrade: the port is held by the platform's own front door, which bootstrap manages
  if ((INSTALLED)) && systemctl is-active -q paas-edge.socket 2>/dev/null; then
    ok "port 8080 held by this installation's front door"
  elif command -v docker >/dev/null && docker ps --filter name=^paas-edge-caddy-1$ --format '{{.Ports}}' 2>/dev/null | grep -q '127.0.0.1:8080->8080'; then
    ok "port 8080 held by the platform edge (upgrade)"
  else bad "port 8080 in use"; fi
else ok "port 8080 free"; fi
if ip route | grep -qE '^172\.(30|17)\.'; then
  # routes through Docker's own bridges belong to the installation; anything else (a VPN, another network) collides
  if ((INSTALLED)) && ! ip route | grep -E '^172\.(30|17)\.' | grep -qvE ' dev (docker0|br-[0-9a-f]+) '; then
    ok "container address pools held by this installation"
  else bad "172.30/16 or 172.17/16 already routed"; fi
else ok "container address pools free"; fi
for u in "$(os_docker_repo)/gpg" https://github.com https://registry-1.docker.io/v2/; do
  code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$u"); [[ $code =~ ^(200|301|302|401)$ ]] && ok "reachable $u ($code)" || bad "unreachable $u ($code)"; done
[[ -f /var/run/reboot-required ]] && warn "reboot required by pending updates" || ok "no reboot pending"
if [[ $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null) == 1 ]]; then ok "unprivileged userns restricted (Ubuntu default)"
elif [[ ${ID:-} == debian ]]; then ok "unprivileged userns allowed (Debian default; the platform needs no change)"
else warn "unprivileged userns not restricted"; fi
echo "result: $FAIL failed, $WARN warnings"
exit $((FAIL > 0))
