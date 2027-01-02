#!/usr/bin/env bash
# Read-only preflight for installing the platform on a host. Changes nothing.
# Exit 0 only if every hard check passes. Usage: sudo host/preflight.sh
#   PAAS_PREFLIGHT_INSTALLER=1   the installer will set up ufw and fail2ban itself (install.sh --check): their
#                                absence is listed as "todo", not as a failure
#   PAAS_PREFLIGHT_OFFLINE=1     nothing will be downloaded (an upgrade with --offline, or going back): the network is
#                                not asked
set -uo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
id -nGz -- "${SUDO_USER:-root}" 2>/dev/null | grep -qzxE 'paas-admin|sudo|admin|wheel' || unset SUDO_UID      # who may start this may do all of it (host/os.sh)
FAIL=0; WARN=0
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
warn() { printf '  warn  %s\n' "$*"; WARN=$((WARN + 1)); }
todo() { printf '  todo  %s\n' "$*"; }
# what the installer sets up itself is a failure only when nobody is going to do it
fw()   { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; elif [[ ${PAAS_PREFLIGHT_INSTALLER:-0} == 1 ]]; then todo "$d (the installer sets this up)"; else bad "$d"; fi; }
chk()  { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

# an existing installation of this platform holds the front door and the container address pools itself
INSTALLED=0; [[ -x ${PAAS_PREFLIGHT_PCTL:-/usr/local/sbin/pctl} && -f /etc/paas/platform.toml ]] && INSTALLED=1
echo "platform preflight ($(hostname -s), $(date -u +%FT%TZ))"
[[ $EUID -eq 0 ]] && ok "running as root" || bad "must run as root"
. /etc/os-release; . "$(dirname "${BASH_SOURCE[0]}")/os.sh"
os_supported && ok "$(os_label)" || bad "$(os_wanted)"
case $(os_arch) in
  amd64) ok "x86_64" ;;
  arm64) warn "ARM64: no release has been tried on this processor (docs/install.md, \"ARM64\")" ;;
  *) bad "x86_64 is the supported processor (found $(uname -m))" ;;
esac
chk "cgroup v2" test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
# 252 (Debian 12) has every unit setting and systemd-run option the platform uses; Ubuntu 24.04 has 255
chk "systemd >= 252" bash -c '[ "$(systemctl --version | awk "NR==1{print \$2}")" -ge 252 ]'
# an existing installation (a repeat run, an upgrade) only replaces the control plane: its apps already hold the memory
# and disk they need, so a low reading is worth a warning there, not a refusal
need_disk=20; ((INSTALLED)) && need_disk=2
# after an uninstall that kept the data, what fills the disk is the installation that comes back (its images, volumes, caches)
((!INSTALLED)) && [[ -f /etc/paas/platform.toml && -d /var/lib/paas/apps ]] && need_disk=5
avail_gb=$(df -BG --output=avail / | tail -1 | tr -dc 0-9); ((avail_gb >= need_disk)) && ok "disk free ${avail_gb}G" || bad "disk free ${avail_gb}G < ${need_disk}G"
mem_mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
if ((mem_mb >= 2048)); then ok "memory available ${mem_mb}M"
elif ((INSTALLED)); then warn "memory available ${mem_mb}M (apps of this installation use the rest)"
else bad "memory available ${mem_mb}M < 2048M"; fi
# a new server gets its first updates by itself, often while somebody installs this. An upgrade seldom needs a package, and waits then (os.sh)
who=$(apt_idle 0) || ((INSTALLED)) || { echo "  ...   $who has the package manager: waiting for it, ten minutes at most" >&2; who=$(apt_idle "${APT_WAIT:-600}"); }
if [[ -z $who ]]; then ok "package manager idle"; chk "dpkg consistent" bash -c '[ -z "$(dpkg --audit 2>&1)" ]'     # not while it unpacks something
elif ((INSTALLED)); then warn "package manager busy: $who"
else bad "package manager busy: $who. Run this again when it has ended"; fi
synced() { [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) == yes ]]; }
if ! synced && [[ $(timedatectl show -p NTP --value 2>/dev/null) == yes ]]; then   # just booted: time sync is on and still settling
  for _ in $(seq 1 30); do synced && break; sleep 1; done
fi
synced && ok "clock synchronised" || bad "clock not synchronised (timedatectl set-ntp true)"
fw "ufw active" bash -c 'ufw status | grep -q "Status: active"'
. "$(dirname "${BASH_SOURCE[0]}")/ssh-ports.sh"
SSH_PORTS=$(ssh_ports)
# whoever has none reaches the server in another way (a tunnel, its provider's console): no reason to refuse it an installation or an upgrade (R14-319)
if [[ $(ufw status 2>/dev/null) == *"Status: active"* ]]; then
  for p in $SSH_PORTS; do
    if ufw_allows "$p"; then ok "ufw allows SSH ($p/tcp)"; else warn "ufw has no rule for SSH ($p/tcp): no new connection comes in from outside. To let everybody in: ufw allow $p/tcp"; fi
  done
fi
if [[ ${PAAS_PREFLIGHT_INSTALLER:-0} == 1 && $(ufw status 2>/dev/null) != *"Status: active"* ]] && shut=$(ufw_closes) && [[ -n $shut ]]; then
  warn "with ufw on, these do not answer from outside any more: $shut. What has to stay needs a rule before: ufw allow PORT/tcp"
fi
fw "fail2ban active" systemctl is-active -q fail2ban
chk "sshd config valid" sshd -t
ssh_forwards || warn "SSH hands no port on (AllowTcpForwarding), and Bridge is opened through it: allow it for ${SUDO_USER:-root} (Match User), or use WireGuard afterwards (docs/access.md)"
for p in $SSH_PORTS; do chk "ssh listening on :$p" listening_on "$p"; done
[[ ${SUDO_USER:-root} == root || -n ${SUDO_UID:-} ]] || warn "$SUDO_USER may use sudo, but is in none of the groups sudo, admin, wheel and paas-admin: \`sudo pctl\` refuses such an account. Once this is installed: sudo usermod -aG paas-admin $SUDO_USER"
CONF=$(dirname "${BASH_SOURCE[0]}")/../pctl/dockerconf.py OURS=$(dirname "${BASH_SOURCE[0]}")/files/docker-daemon.json
THEIRS=${PAAS_DOCKER_DAEMON:-/etc/docker/daemon.json}
snap=$(command -v docker); [[ $snap == /snap/* ]] || snap=
if command -v docker >/dev/null; then
  has=$(docker version -f '{{.Server.Version}}' 2>/dev/null)
  # health checks with a start interval (the proxy's, and those of every app from a template) came with 25; Docker's own tools of today speak with none older
  if [[ $has =~ ^([0-9]+)\. ]] && ((BASH_REMATCH[1] < 25)); then
    bad "Docker $has is too old, 25 or newer is needed: apt-get install docker-ce docker-ce-cli containerd.io docker-compose-plugin (where it is Ubuntu's own: docker.io docker-compose-v2)"
  else warn "docker already installed (${has:-it does not answer}); bootstrap will reuse it"; fi
  # every app's file is read with an option that came with 2.35 (--no-env-resolution): up to 0.26 the installation passed and no app could be deployed
  has=$(docker compose version --short 2>/dev/null)
  if [[ ${has#v} =~ ^([0-9]+)\.([0-9]+) ]] && ((BASH_REMATCH[1] * 1000 + BASH_REMATCH[2] < 2035)); then
    bad "Docker Compose ${has#v} is too old, 2.35 or newer is needed: apt-get install docker-compose-plugin (where Docker is Ubuntu's own: docker-compose-v2). One that was put there by hand is in /usr/local/lib/docker/cli-plugins or /root/.docker/cli-plugins"
  fi
  # another program under the same name, on the same socket: Docker's packages beside it, and one of the two answers
  [[ -z $snap ]] || bad "docker is Ubuntu's snap: the platform needs Docker's own packages. When nothing in it is needed any more: snap remove docker"
  # what it holds already: up to 0.26 an owner's own containers were stopped and out of sight after the installation, without a word (R14-314)
  if ((!INSTALLED)) && said=$(python3 -I "$CONF" beside "$OURS" "$THEIRS"); then [[ -z $said ]] || warn "$said"
  elif ((!INSTALLED)); then bad "${said:-what Docker holds on this server cannot be read}"; fi
else ok "no existing docker"; fi
command -v podman >/dev/null && bad "podman installed (conflicting runtime)" || ok "no podman"
holder() { local n; n=$(ss -Htlnp "sport = :$1" 2>/dev/null | grep -oE '"[^"]+"' | sort -u | tr -d '"' | paste -sd,); echo "${n:+ ($n)}"; }
if listening_on 8080; then
  # a repeat run or an upgrade: the port is held by the platform's own front door, which bootstrap manages
  if ((INSTALLED)) && systemctl is-active -q paas-edge.socket 2>/dev/null; then
    ok "port 8080 held by this installation's front door"
  elif command -v docker >/dev/null && [[ $(docker ps --filter name=^paas-edge-caddy-1$ --format '{{.Ports}}' 2>/dev/null) == *'127.0.0.1:8080->8080'* ]]; then
    ok "port 8080 held by the platform edge (upgrade)"
  else bad "port 8080 in use$(holder 8080): the front door needs it on 127.0.0.1"; fi
else ok "port 8080 free"; fi
# the other two that every installation has. Up to 0.26 it went ahead, said that it was done, and Bridge could not be opened (R14-318)
if ((!INSTALLED)); then
  if listening_on 7070; then bad "port 7070 in use$(holder 7070): the console needs it on 127.0.0.1"; else ok "port 7070 free"; fi
  if ! listening_on 5000 || [[ $(docker ps --filter label=paas.platform=true --format '{{.Ports}}' 2>/dev/null) == *'127.0.0.1:5000->5000'* ]]; then ok "port 5000 free"
  else warn "port 5000 in use$(holder 5000): this server's own image registry needs it on 127.0.0.1, for builds here, imports and apps from the catalog"; fi
fi
# read once and whole: `ip route | grep -q` ends at the first hit, `ip` then dies writing the next line, and with pipefail that
# reads as "no such route" (measured: one time in ten)
pool_routes=$(ip route | grep -E '^172\.(30|17)\.' || true)
if [[ -n $pool_routes ]]; then
  # routes through Docker's own bridges belong to the installation, or to the Docker an earlier one set up (removed with
  # its data kept: host/uninstall.sh leaves Docker and its settings); anything else (a VPN, another network) collides
  pools=; ((INSTALLED)) && pools="this installation"
  [[ -z $pools ]] && python3 -I "$CONF" same "$OURS" "$THEIRS" && pools="the Docker an earlier installation set up"
  # a Docker that the installation takes over: up to 0.26 its bridge, which is always there, refused the server ("already routed")
  [[ -z $pools ]] && command -v docker >/dev/null && pools="this server's Docker"
  # Docker removed by hand, or by an uninstaller up to 0.25, leaves its bridge until the next restart: a new Docker takes it over
  [[ -z $pools ]] && ! command -v docker >/dev/null && ! grep -qv ' dev docker0 ' <<<"$pool_routes" \
    && pools="the bridge of a Docker that was removed"
  # a network's bridge may have a name of its own: the build network's has (paasbuild0, on a server that builds in containers)
  named=$(timeout 20 docker network ls -q 2>/dev/null | xargs -r timeout 20 docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' 2>/dev/null \
    | grep -E '^[A-Za-z0-9_-]+$' | paste -sd'|')
  if [[ -n $pools ]] && ! grep -qvE " dev (docker0|br-[0-9a-f]+|paasbuild0${named:+|$named}) " <<<"$pool_routes"; then
    ok "container address pools held by $pools"
  else bad "172.30/16 or 172.17/16 already routed: $(grep -m 1 . <<<"$pool_routes" | cut -d ' ' -f 1-5)"; fi
else ok "container address pools free"; fi
for u in "$(os_docker_repo)/gpg" https://github.com https://registry-1.docker.io/v2/; do
  [[ ${PAAS_PREFLIGHT_OFFLINE:-0} != 1 ]] || { ok "$u not asked (offline)"; continue; }
  code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$u"); [[ $code =~ ^(200|301|302|401)$ ]] && ok "reachable $u ($code)" || bad "unreachable $u ($code)"; done
[[ -f /var/run/reboot-required ]] && warn "reboot required by pending updates" || ok "no reboot pending"
# a guide for servers without containers: every container has a range of users of its own here, and none could start (R14-327)
[[ $(sysctl -n user.max_user_namespaces 2>/dev/null) != 0 ]] || \
  bad "user.max_user_namespaces is 0, so no container can start: take the line out (grep -rn max_user_namespaces /etc/sysctl.conf /etc/sysctl.d), then sysctl -w user.max_user_namespaces=15000"
if [[ $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null) == 1 ]]; then ok "unprivileged userns restricted (Ubuntu default)"
elif [[ ${ID:-} == debian ]]; then ok "unprivileged userns allowed (Debian default; the platform needs no change)"
else warn "unprivileged userns not restricted"; fi
echo "result: $FAIL failed, $WARN warnings"
exit $((FAIL > 0))
