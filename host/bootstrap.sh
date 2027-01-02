#!/usr/bin/env bash
# Idempotent host bootstrap for the lean PaaS. Safe to re-run; prints "changed=N".
#
#   sudo PAAS_MODE=poc        host/bootstrap.sh   # isolated test VM
#   sudo PAAS_MODE=production host/bootstrap.sh   # docs/runbooks/bootstrap.md
#
# Env:
#   PAAS_MODE=poc|production        selects host/files/platform.<mode>.toml on first install
#   PAAS_DOCKER_SOURCE=docker|ubuntu  docker = download.docker.com (default; see ADR-0002); ubuntu = Ubuntu's own. Docker that is there stays
#                                    packages (Ubuntu only: Debian 12 has no Compose v2 package)
#   PAAS_ENABLE_TIMERS=0|1           enable reconcile/watchdog/metrics/backup/audit timers
#   PAAS_ENABLE_CONSOLE=0|1          enable the socket-activated Bridge console on 127.0.0.1:7070
#   PAAS_MANAGE_UFW=0|1              configure ufw (poc only; production firewall is changed by hand)
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
id -nGz -- "${SUDO_USER:-root}" 2>/dev/null | grep -qzxE 'paas-admin|sudo|admin|wheel' || unset SUDO_UID      # who may start this may do all of it (host/os.sh)

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# install paths and the agent account derive from the product id (pctl/product.py), never typed here
PRODUCT_ID=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import product; print(product.PRODUCT["id"])' "$REPO_DIR/pctl")
[[ $PRODUCT_ID =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { echo "bad product id: $PRODUCT_ID" >&2; exit 1; }
LIB=/usr/local/lib/$PRODUCT_ID; SHARE=/usr/local/share/$PRODUCT_ID; AGENT_USER=$PRODUCT_ID-agent
MODE="${PAAS_MODE:-poc}"
ENABLE_TIMERS="${PAAS_ENABLE_TIMERS:-0}"
MANAGE_UFW="${PAAS_MANAGE_UFW:-0}"
DOCKER_GPG_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
CHANGED=0
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a

log()  { printf '[bootstrap] %s\n' "$*"; }
bump() { CHANGED=$((CHANGED + 1)); log "changed: $*"; }
# install_file SRC DST [MODE] -> returns 0 if the file was changed. A copy that failed ends the script: every caller
# asks for the result (`&& ... || true`), where set -e does not count, and up to 0.25 a full disk left half of the
# modules empty with "changed:" for each. DST is replaced by a rename, so a run that is cut off leaves the old file whole.
install_file() {
  local src=$1 dst=$2 mode=${3:-0644} new
  if [[ -f $dst ]] && cmp -s "$src" "$dst" && [[ $(stat -c %a "$dst") == "${mode#0}" ]]; then return 1; fi
  new=$(dirname "$dst")/.$(basename "$dst").new
  if ! { install -D -m "$mode" "$src" "$new" && cmp -s "$src" "$new" && mv -f "$new" "$dst"; }; then
    rm -f "$new"; echo "[bootstrap] $dst could not be written (is the disk full?): stopping" >&2; exit 1
  fi
  bump "$dst"; return 0
}
# dir_mode DIR MODE: make DIR (MODE) where it is missing, then set MODE on the directory opened without following a
# link, and only when it differs. Where the directory carries an ACL its group bits are the ACL's mask, which
# broker-access sets for the broker's group (pctl/brokeraccess.py): they are kept. A plain chmod set the
# mask to MODE's group bits on every run, so the broker lost its access to these trees until apply, last, gave it back,
# and a second run was never "changed=0" (release gate 0.23.0 r1, T01).
dir_mode() {
  [[ -d $1 ]] || install -d -m "$2" "$1"
  python3 -I -c 'import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    cur, want = os.fstat(fd).st_mode & 0o7777, int(sys.argv[2], 8)
    try:
        os.getxattr(fd, "system.posix_acl_access")
        want = (want & ~0o070) | (cur & 0o070)
    except OSError:
        pass
    if cur != want:
        os.fchmod(fd, want)
finally:
    os.close(fd)' "$1" "$2"
}

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
. /etc/os-release
. "$REPO_DIR/host/os.sh"
. "$REPO_DIR/host/releases.sh"
. "$REPO_DIR/host/tools.sh"
os_supported || { os_wanted >&2; exit 1; }
DOCKER_SOURCE=$(os_docker_source "${PAAS_DOCKER_SOURCE:-}") || { echo "$DOCKER_SOURCE" >&2; exit 1; }
[[ $DOCKER_SOURCE == docker || $ID == ubuntu ]] || { echo "PAAS_DOCKER_SOURCE=$DOCKER_SOURCE needs Ubuntu; $(os_label) uses Docker's repository" >&2; exit 1; }
[[ $MODE == poc || $MODE == production ]] || { echo "PAAS_MODE must be poc|production" >&2; exit 1; }
# containers and volumes of the owner's own would be out of sight with the platform's settings of Docker (pctl/dockerconf.py): said before anything changes
said=$(python3 -I "$REPO_DIR/pctl/dockerconf.py" beside "$REPO_DIR/host/files/docker-daemon.json" /etc/docker/daemon.json) \
  || { echo "[bootstrap] ${said:-what Docker holds on this server cannot be read}" >&2; exit 1; }

# ---------------------------------------------------------------- packages
apt_install() {
  local missing=()
  for p in "$@"; do dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || missing+=("$p"); done
  if ((${#missing[@]})); then
    apt_get update -qq
    apt_get install -y -qq --no-install-recommends "${missing[@]}" >/dev/null
    bump "packages: ${missing[*]}"
  fi
}
# Docker's repository as this server had it before, from Docker's older instructions or the provider's image, often with its key in another place: with a
# second entry beside it apt refused to read any of its lists, and no security update of the system came any more (R14-313). Before the first package,
# because with both of them there is none
own=/etc/apt/sources.list.d/docker.sources; named=""
docker_source() { printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: stable\nSigned-By: /etc/apt/keyrings/docker.asc\n' "$(os_docker_repo)" "$VERSION_CODENAME"; }
if [[ $DOCKER_SOURCE == docker ]]; then
  named=$(python3 -I "$REPO_DIR/pctl/dockerconf.py" sources /etc/apt "$(os_docker_repo)" "$VERSION_CODENAME" | grep -vxF "$own" | head -n 1 || true)
  if [[ -n $named && -f $own && $(<"$own") == "$(docker_source)" ]]; then
    rm -f "$own"; bump "removed $own: $named has Docker's repository already"; apt_get update -qq || true
  fi
fi
# before the first package as well: what an update replaced makes needrestart start services anew (R14-330). Also where it is installed later
install_file "$REPO_DIR/host/files/needrestart-paas.conf" /etc/needrestart/conf.d/paas.conf || true
# sudo: Debian's installer leaves it out where root has a password, and it is how accounts reach pctl (R14-324)
# nftables: the platform's own fences. Docker's packages bring it, those of the distribution do not
apt_install sudo ca-certificates curl git age gnupg bzip2 nftables wireguard-tools qrencode   # wireguard-tools: opt-in private access (pctl access); qrencode: the web sign-in QR code

# security updates every day, as Ubuntu does out of the box (Debian's cloud images ship without them);
# the platform's own exceptions (Docker, containerd) are in 52paas-unattended-upgrades below
if [[ $ID == debian ]]; then
  apt_install unattended-upgrades
  src=$(mktemp)
  # where nobody has said yet whether, and how often: up to 0.26 each upgrade put this file over the owner's (R14-315)
  printf '// written by host/bootstrap.sh: daily package lists and security updates (Debian default origins)\nAPT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > "$src"
  [[ $(apt-config dump) == *'APT::Periodic::Unattended-Upgrade "'* ]] || install_file "$src" /etc/apt/apt.conf.d/20auto-upgrades 0644 || true; rm -f "$src"
fi

# operations trail (ADR-0009): /etc history without key material, auditd for login-session commands
if [[ ${PAAS_AUDIT:-1} == 1 ]]; then
  [[ -d /etc/.git ]] || install_file "$REPO_DIR/host/files/etckeeper/gitignore" /etc/.gitignore 0600 || true
  apt_install etckeeper auditd
  if install_file "$REPO_DIR/host/files/audit/50-patuvra.rules" /etc/audit/rules.d/50-patuvra.rules 0640; then
    augenrules --load >/dev/null 2>&1 || true
  fi
  # only what the package came with: an owner who keeps more of it, or less, has said so there (up to 0.26 each upgrade put ours back)
  if grep -q '^num_logs = 5$' /etc/audit/auditd.conf && grep -q '^max_log_file = 8$' /etc/audit/auditd.conf; then
    sed -i -E 's/^max_log_file = .*/max_log_file = 50/; s/^num_logs = .*/num_logs = 20/' /etc/audit/auditd.conf
    pkill -HUP -x auditd || true; bump "auditd: 50 MB x 20 logs"
  fi
fi

if [[ $DOCKER_SOURCE == docker ]]; then
  if [[ -z $named && ! -f /etc/apt/keyrings/docker.asc ]]; then
    install -d -m 0755 /etc/apt/keyrings
    tmpkey=$(mktemp); curl -fsSL "$(os_docker_repo)/gpg" -o "$tmpkey"
    # every primary key in the file must be the pinned one (an extra key would also be trusted)
    fprs=$(gpg --show-keys --with-colons "$tmpkey" | awk -F: '/^pub/{p=1; next} p && /^fpr/{print $10; p=0}' | sort -u)
    [[ $fprs == "$DOCKER_GPG_FPR" ]] || { echo "Docker repo key fingerprint mismatch: $fprs" >&2; exit 1; }
    install -m 0644 "$tmpkey" /etc/apt/keyrings/docker.asc; rm -f "$tmpkey"; bump "docker apt key"
  fi
  if [[ -z $named ]]; then src=$(mktemp); docker_source >"$src"; install_file "$src" "$own" && apt_get update -qq || true; rm -f "$src"; fi
fi
install_file "$REPO_DIR/host/files/52paas-unattended-upgrades" /etc/apt/apt.conf.d/52paas-unattended-upgrades || true      # it names both houses' packages
# shellcheck disable=SC2046  # one word for each package
apt_install $(os_docker_packages "$DOCKER_SOURCE")
[[ $MODE != poc ]] || docker buildx version >/dev/null 2>&1 || apt_install "$([[ $DOCKER_SOURCE == docker ]] && echo docker-buildx-plugin || echo docker-buildx)" 2>/dev/null || true

# the pinned restic and age (host/tools.sh), each installed only where this host runs another version
fetch_tools || exit 1
# age: install only after proving it opens every secret this host already holds, byte for byte, the same
# as the age that wrote them (format compatibility, checked on this machine's real files, plaintext never on disk)
if ! runs_age /usr/local/bin/age "$AGE_VERSION"; then
  tool=$LIB/tools/age-$AGE_VERSION
  ident=/etc/paas/keys/host.agekey; bad=0; n=0
  if [[ -f $ident ]] && command -v age >/dev/null; then
    while IFS= read -r -d '' f; do
      age -d -i "$ident" "$f" >/dev/null 2>&1 || continue        # not for this host's key (e.g. owner-only files)
      old=$(age -d -i "$ident" "$f" 2>/dev/null | sha256sum)
      new=$("$tool/age" -d -i "$ident" "$f" 2>/dev/null | sha256sum || true)
      n=$((n + 1)); [[ $old == "$new" ]] || { bad=$((bad + 1)); log "age $AGE_VERSION decrypts $f differently"; }
    done < <(find /etc/paas -name '*.age' -type f -print0 2>/dev/null)
  fi
  if [[ $bad != 0 ]]; then log "age $AGE_VERSION is not compatible with $bad existing secret(s): not installed"; exit 1; fi
  for f in age age-keygen age-inspect; do install_file "$tool/$f" "/usr/local/bin/$f" 0755 >/dev/null || true; done
  [[ ! -f $tool/LICENSE ]] || install_file "$tool/LICENSE" "$SHARE/licenses/age.LICENSE" 0644 >/dev/null || true
  bump "age $AGE_VERSION (checked against $n existing secret(s))"
fi
if ! runs_restic /usr/local/bin/restic "$RESTIC_VERSION"; then
  install_file "$LIB/tools/restic-$RESTIC_VERSION/restic" /usr/local/bin/restic 0755 >/dev/null || true
  bump "restic $RESTIC_VERSION"
fi

# ------------------------------------------------------------------ docker
daemon_changed=0
# what the platform needs, and whatever else the server's owner has in that file (`data-root` on a larger disk): pctl/dockerconf.py. A setting
# that cannot stay is named, and the file as it was is kept beside it
tmp=$(mktemp)
python3 -I "$REPO_DIR/pctl/dockerconf.py" merge "$REPO_DIR/host/files/docker-daemon.json" /etc/docker/daemon.json >"$tmp" 2>"$tmp.not" \
  || { cat "$tmp.not" >&2; echo "[bootstrap] /etc/docker/daemon.json could not be read: nothing was changed in it" >&2; exit 1; }
if command -v dockerd >/dev/null && ! said=$(dockerd --validate --config-file "$tmp" 2>&1); then
  echo "[bootstrap] Docker would not start with what /etc/docker/daemon.json has beside the platform's settings: $said" >&2; exit 1
fi
if [[ -s $tmp.not ]]; then
  cp -p /etc/docker/daemon.json /etc/docker/daemon.json.before
  while IFS= read -r line; do log "not kept in /etc/docker/daemon.json: $line (as it was: /etc/docker/daemon.json.before)"; done <"$tmp.not"
fi
install_file "$tmp" /etc/docker/daemon.json && daemon_changed=1
# the disks that Docker's data is on: a file of its own, because a change of it needs no restart
docker_home=$(python3 -I "$REPO_DIR/pctl/dockerconf.py" home /etc/docker/daemon.json)
python3 -I "$REPO_DIR/pctl/dockerconf.py" wait "$docker_home" /var/lib/containerd >"$tmp"
install_file "$tmp" /etc/systemd/system/docker.service.d/paas-disk.conf && systemctl daemon-reload
python3 -I "$REPO_DIR/pctl/dockerconf.py" wait /var/lib/containerd >"$tmp"
install_file "$tmp" /etc/systemd/system/containerd.service.d/paas-disk.conf && systemctl daemon-reload
rm -f "$tmp" "$tmp.not"
install_file "$REPO_DIR/host/files/docker.service.d/paas-secrets.conf" /etc/systemd/system/docker.service.d/paas-secrets.conf && { systemctl daemon-reload; daemon_changed=1; }
if ((daemon_changed)); then
  systemctl reset-failed docker 2>/dev/null || true     # it may be started three times within a minute: a fourth start stops it and is refused
  systemctl restart docker
fi
systemctl start docker 2>/dev/null || true   # no-op when running; waits while a fresh boot is still starting it
systemctl is-active -q docker || { echo "docker failed to start" >&2; exit 1; }

# ----------------------------------------------------------------- journald
# a drop-in counts for more than /etc/systemd/journald.conf: what the owner has set there or in a file of their own is left out of ours. Up to
# 0.26 a year of logs that somebody had to keep was cut down to 30 days and 1 GB (R14-315)
src=$(mktemp); cp "$REPO_DIR/host/files/journald-paas.conf" "$src"
for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
  [[ -f $f && $f != */paas.conf ]] || continue
  while IFS= read -r key; do sed -i "/^$key=/d" "$src"; done < <(sed -nE 's/^[[:space:]]*([A-Za-z]+)[[:space:]]*=.*/\1/p' "$f")
done
if install_file "$src" /etc/systemd/journald.conf.d/paas.conf; then systemctl restart systemd-journald; fi
rm -f "$src"

# ------------------------------------------------------------ dirs, keys, conf
# paas-git: root's own repositories; paas-home: the home of root's units, which up to 0.22.0 was the state
# tree, where the broker could leave settings the tools root runs read from $HOME; paas-metrics: the minutely
# samples, which root opens through sqlite (it follows a link at the name) and up to 0.23 kept in the state tree
for d in /etc/paas /etc/paas/keys /etc/paas/docker /var/lib/paas/backup /var/lib/paas-git /var/lib/paas-metrics \
         /var/lib/paas-home; do
  [[ -d $d ]] || { install -d -m 0700 "$d"; bump "dir $d"; }
done
# 0.21.0 and older kept copies of /etc/paas, the backups' password and credentials with it, in the broker's tree:
# moved beside root's own copies, which the broker cannot read; nothing is deleted
if [[ -d /var/lib/paas/upgrades && ! -L /var/lib/paas/upgrades ]]; then
  while IFS= read -r -d '' f; do
    install -d -m 0700 /var/lib/paas-upgrades /var/lib/paas-upgrades/legacy
    [[ -e /var/lib/paas-upgrades/legacy/${f##*/} ]] && continue        # never over a copy already there
    mv -- "$f" /var/lib/paas-upgrades/legacy/ && bump "moved ${f##*/} out of the broker's tree (/var/lib/paas-upgrades/legacy)"
  done < <(find /var/lib/paas/upgrades -maxdepth 1 -type f -name '*.etc-paas.tgz' -print0)
fi
for d in /var/lib/paas /var/lib/paas/caddy; do   # traverse-only for the proxy uid (www: see pctl edge up)
  # the broker can write /var/lib/paas: a link in place of caddy/ is removed, and the mode is set on the directory
  # opened without following a link (0.21.0 ran chmod through it: any path got mode 0711)
  [[ -L $d ]] && { rm -f "$d"; bump "removed the link $d (made again as a directory)"; }
  dir_mode "$d" 0711
done
if [[ ! -f /etc/paas/keys/host.agekey ]]; then
  umask 077; age-keygen -o /etc/paas/keys/host.agekey 2>/dev/null; chmod 0400 /etc/paas/keys/host.agekey
  age-keygen -y /etc/paas/keys/host.agekey > /etc/paas/keys/host.recipient
  bump "host age identity (public: $(cat /etc/paas/keys/host.recipient))"
fi
# The integration store's own identity: Bridge decrypts its credentials, and must not hold the host's, which opens every
# app's secrets (the broker's unit hides host.agekey). pctl integrations rekey moves an older store to it.
if [[ ! -f /etc/paas/keys/integrations.agekey ]]; then
  ( umask 077; age-keygen -o /etc/paas/keys/integrations.agekey 2>/dev/null ); chmod 0400 /etc/paas/keys/integrations.agekey
  age-keygen -y /etc/paas/keys/integrations.agekey > /etc/paas/keys/integrations.recipient
  bump "integration store identity (public: $(cat /etc/paas/keys/integrations.recipient))"
fi
CONF_TEMPLATE=${PAAS_CONF_TEMPLATE:-$REPO_DIR/host/files/platform.$MODE.toml}
if [[ ! -f /etc/paas/platform.toml ]]; then   # never overwrites operator edits
  install -m 0600 "$CONF_TEMPLATE" /etc/paas/platform.toml; bump "/etc/paas/platform.toml ($(basename "$CONF_TEMPLATE"))"
fi
# control plane: this release as a directory of its own, then one rename that makes every command start from it
# (host/releases.sh). pctl/entry.py loads the module a command names from cached bytecode (docs/footprint.md): the CLI
# and timers; the unprivileged console front; the route watcher; the image intake; the metrics export
code_changed=0
release=$(stage_release "$REPO_DIR") || exit 1
now=$(use_release "$release") || exit 1
if [[ -n $now ]]; then code_changed=1; bump "$now"; fi
# before the broker starts with this version's unit (which hides the host's identity): the store opens with its own
rk=$(/usr/local/sbin/pctl integrations rekey 2>&1) || echo "[bootstrap] the integration store was not re-encrypted: $rk" >&2
[[ $rk == *" 0 re-encrypted"* || $rk == no\ * ]] || bump "$rk"
# releases an older version wrote, whose ids it computed from other fields: recorded once, at the upgrade that brings
# the check (root then uses a stored release only if it is the one its id names; R11-18, pctl release-integrity)
ri=$(/usr/local/sbin/pctl release-integrity seal-legacy 2>&1) || echo "[bootstrap] older releases were not recorded: $ri" >&2
[[ $ri == *"sealed once already"* ]] || bump "$ri"
getent group paas-tunnel >/dev/null || { groupadd --system paas-tunnel; bump "group paas-tunnel (may open the console's tunnel socket)"; }
id paas-console >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-console
  bump "user paas-console (console front: no groups, no privileges)"; }
# the console broker's own user: what it may reach of root's files is given by ACLs below
id paas-broker >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-broker
  bump "user paas-broker (console broker: reaches root's files only where pctl broker-access gives it)"; }
# push-to-deploy image intake: unprivileged, reads only what root publishes for it (docs/autodeploy.md)
id paas-intake >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-intake
  bump "user paas-intake (image intake: no groups, no privileges)"; }
install -d -o root -g paas-intake -m 2750 /var/lib/paas-intake-feed
# the name server of the apps that may go to some places only (docs/egress.md); it runs only where there is one
id paas-names >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-names
  bump "user paas-names (names for apps with an egress list: no groups, power over the network only)"; }
# hands TCP connections on to the apps that have a port of this server (docs/ports.md); it runs only where there is one
id paas-ports >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-ports
  bump "user paas-ports (TCP ports of apps: no groups, power over ports below 1024 only)"; }
# builds on this server (build = "server"): the build VM runs as this user, never as root (pctl/builder.py)
id paas-build >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin \
  --groups kvm paas-build 2>/dev/null || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-build
  bump "user paas-build (build VM: kvm only, no other groups)"; }
install_file "$REPO_DIR/edge/compose.yaml" /etc/paas/edge/compose.yaml 0644 || true

# least-privilege operators: roles are groups, pctl enforces them; sudo grants nothing else
for g in paas-ops paas-deploy paas-admin; do getent group "$g" >/dev/null || { groupadd --system "$g"; bump "group $g"; }; done
tmp=$(mktemp); cp "$REPO_DIR/host/files/sudoers-patuvra" "$tmp"
if visudo -cqf "$tmp"; then install_file "$tmp" /etc/sudoers.d/patuvra 0440 || true; else echo "sudoers file invalid" >&2; exit 1; fi; rm -f "$tmp"
if [[ ${PAAS_AGENT_USER:-1} == 1 ]] && ! id $AGENT_USER >/dev/null 2>&1; then
  # account for AI agents (MCP clients): read-only role, no password, no docker group, no keys yet
  useradd --system --create-home --home-dir /var/lib/$AGENT_USER --shell /bin/bash --groups paas-ops $AGENT_USER
  passwd -l $AGENT_USER >/dev/null; bump "user $AGENT_USER (paas-ops)"
fi
for d in /etc/paas/integrations /etc/paas/keys/tunnel /etc/paas/keys/deploy /etc/paas/keys/users /etc/paas/services; do
  dir_mode "$d" 0700                       # console ReadWritePaths (must exist); the broker's ACL mask is kept
done
for f in "$REPO_DIR"/docs/{operating-model,architecture,product,interfaces}.md "$REPO_DIR"/docs/runbooks/*.md; do
  [[ -f $f ]] || continue
  install_file "$f" "$SHARE/docs/${f#"$REPO_DIR"/docs/}" 0644 || true   # readable context for operators
done

# ------------------------------------------------------------------ systemd
# the proxy's host uid/gid under userns-remap (container uid 10100): owns the front-door socket directory
remap_user=$(python3 -I -c 'import json; u=json.load(open("/etc/docker/daemon.json")).get("userns-remap") or ""; print("dockremap" if u == "default" else u.split(":")[0])' 2>/dev/null || true)
EDGE_GID=$(( $( [[ -n $remap_user ]] && awk -F: -v u="$remap_user" '$1==u{print $2}' /etc/subuid || echo 0) + 10100 ))
if ! getent group paas-edge >/dev/null; then   # names that gid for the front-door relay (SupplementaryGroups)
  getent group "$EDGE_GID" >/dev/null && { echo "gid $EDGE_GID (proxy) already used by $(getent group "$EDGE_GID" | cut -d: -f1)" >&2; exit 1; }
  groupadd --system --gid "$EDGE_GID" paas-edge; bump "group paas-edge ($EDGE_GID = proxy gid)"
fi
tmpd=$(mktemp -d)
printf 'd /run/paas-edge 0710 %s %s -\nd /var/log/paas-edge 0750 %s %s -\n' "$EDGE_GID" "$EDGE_GID" "$EDGE_GID" "$EDGE_GID" \
  > "$tmpd/paas-edge.conf"   # both exist before dockerd starts the proxy at boot
install_file "$tmpd/paas-edge.conf" /etc/tmpfiles.d/paas-edge.conf 0644 && systemd-tmpfiles --create /etc/tmpfiles.d/paas-edge.conf
rm -rf "$tmpd"
units_changed=0
changed_units=" "
for u in "$REPO_DIR"/host/systemd/paas-*; do
  install_file "$u" "/etc/systemd/system/$(basename "$u")" 0644 && { units_changed=1; changed_units+="$(basename "$u") "; }
done
# Ask Bridge's on-server model (0.14.0 only) is gone: its units, the runtime and model (about 5 GB) and its key
if [[ -e /etc/systemd/system/paas-ask.service || -d /var/lib/paas-ask ]]; then
  systemctl stop paas-ask-idle.timer paas-ask.service 2>/dev/null || true
  rm -f /etc/systemd/system/paas-ask.service /etc/systemd/system/paas-ask-idle.service /etc/systemd/system/paas-ask-idle.timer \
    /etc/paas/ask.key
  rm -rf /var/lib/paas-ask
  units_changed=1; bump "removed Ask Bridge's on-server model (Ask now uses the provider connected in Integrations)"
fi
((units_changed)) && systemctl daemon-reload
# Bridge's broker answers again when its unit, its access and the code all fit (last, below): one request a second while
# they did not took it to its start limit, and Bridge had no API until somebody typed reset-failed
if ((units_changed || code_changed)); then
  systemctl stop paas-console-broker.socket paas-console-broker.service 2>/dev/null || true
  # the Docker guard and hostctl leave when nobody has used them for minutes: on a server in use they went on with the
  # code from before for good. Their sockets start the new ones
  systemctl stop paas-docker-guard.service paas-hostctl.service 2>/dev/null || true
fi
systemctl is-enabled -q paas-boot.service 2>/dev/null || { systemctl enable -q paas-boot.service; bump "enable paas-boot"; }
# the image registry answers root only: loaded before Docker at every boot, and now (again on every run, so an older
# version's rules or a moved bridge are replaced); a failure is reported, never fatal
systemctl is-enabled -q paas-registry-fence.service 2>/dev/null || { systemctl enable -q paas-registry-fence.service; bump "enable paas-registry-fence"; }
systemctl restart paas-registry-fence.service 2>/dev/null \
  || echo "[bootstrap] the registry fence did not load: pctl registry-fence status; journalctl -u paas-registry-fence" >&2
# the Docker guard (policy proxy in front of dockerd) and the broker's host-control helper: socket-activated; pctl
# switches to the guard as soon as its socket exists (docs/docker-guard.md)
for u in paas-docker-guard.socket paas-hostctl.socket; do
  # a socket keeps the owner and mode it was made with: since 0.23 the broker's own group opens both (A-BROKER-UID
  # step 3b), so a changed unit makes them again (its service first: it holds the old socket)
  if [[ $changed_units == *" $u "* ]] && systemctl is-active -q "$u"; then
    systemctl stop "${u%.socket}.service" 2>/dev/null || true
    systemctl restart "$u" && bump "restart $u (owner or mode changed)"
  fi
  systemctl is-enabled -q "$u" 2>/dev/null && systemctl is-active -q "$u" || { systemctl enable -q --now "$u"; bump "enable $u"; }
done
for u in paas-routes.service paas-logs.service; do
  systemctl is-enabled -q "$u" 2>/dev/null || { systemctl enable -q --now "$u"; bump "enable ${u%.service}"; }
done
# push-to-deploy: the intake is socket-activated (reached only through the tunnel), autodeploy runs each minute and
# as soon as an upload lands; with no [autodeploy] table anywhere both stay idle
# jobs the owner paused (`pctl automation pause JOB --reason ...`) stay paused, autodeploy included (an upgrade runs this)
# (read without following a link or waiting on a FIFO: the broker writes this file)
paused=$(python3 -I -c 'import json, os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK); st = os.fstat(fd)
d = json.loads(os.read(fd, 1 << 20)) if stat.S_ISREG(st.st_mode) and st.st_size < 1 << 20 else {}
print(" ".join((d.get("paused") or {}).keys()))' /var/lib/paas/automation.json 2>/dev/null || true)
start_timer() {   # enabled is not running: an upgrade that was killed while it held the timers left them all off (0.26).
  # The upgrade that runs this holds them itself, and starts them when it ends (PAAS_TIMERS_HELD=1)
  [[ $1 == *.timer && ${PAAS_TIMERS_HELD:-0} != 1 ]] || return 0
  systemctl is-active -q "$1" || { systemctl start "$1"; bump "start $1 (it was enabled and not running)"; }
}
for u in paas-intake.socket paas-autodeploy.timer paas-autodeploy.path; do
  [[ $u == paas-autodeploy.* && " $paused " == *" autodeploy "* ]] && { echo "[bootstrap] $u stays paused (pctl automation)"; continue; }
  systemctl is-enabled -q "$u" 2>/dev/null || { systemctl enable -q --now "$u"; bump "enable $u"; }
  start_timer "$u"
done
# long-running parts of the control plane keep old code loaded: restart them when code or units changed
# (the console front, the broker and the intake are socket-activated, so the next request starts the new code)
# (the broker: after its access is set, below)
if ((units_changed || code_changed)); then
  systemctl try-restart paas-routes.service paas-logs.service paas-names.service paas-ports.service paas-console.service paas-intake.service 2>/dev/null || true
fi
if [[ ${PAAS_ENABLE_CONSOLE:-0} == 1 ]] || systemctl is-enabled -q paas-console.socket 2>/dev/null; then   # loopback-only, socket-activated
  systemctl is-enabled -q paas-console-broker.socket 2>/dev/null \
    || { systemctl enable -q paas-console-broker.socket; bump "enable paas-console-broker.socket"; }      # started last, below
  # on loopback, and for the tunnel only. Enabled is not running: the port may have been another program's at the first try (R14-318)
  for u in paas-console.socket paas-console-public.socket; do
    systemctl is-enabled -q "$u" 2>/dev/null && systemctl is-active -q "$u" || { systemctl enable -q --now "$u"; bump "enable $u"; }
  done
  # a console started by an older unit file keeps running as root until it exits: replace it now
  if [[ $(systemctl show -p User --value paas-console.service) == paas-console ]] && systemctl is-active -q paas-console.service \
     && [[ $(ps -o user= -p "$(systemctl show -p MainPID --value paas-console.service)" 2>/dev/null) == root ]]; then
    systemctl stop paas-console.service; bump "restart console as paas-console"
  fi
fi
if [[ $ENABLE_TIMERS == 1 ]]; then
  for t in reconcile watchdog metrics backup audit maintenance vault jobs standby-ship standby-warm image-gc proof; do
    [[ " $paused " == *" $t "* ]] && { echo "[bootstrap] paas-$t.timer stays paused (pctl automation)"; continue; }
    systemctl is-enabled -q "paas-$t.timer" 2>/dev/null || { systemctl enable -q --now "paas-$t.timer"; bump "enable paas-$t.timer"; }
    start_timer "paas-$t.timer"
  done
fi

# --------------------------------------------------------------------- ufw
if [[ $MANAGE_UFW == 1 ]]; then
  apt_install ufw
  fw=$(ufw status)          # that it cannot be asked ends the run here: what follows takes every rule away
  if [[ $fw != *"Status: active"* ]]; then
    ufw --force reset >/dev/null; ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
    . "$REPO_DIR/host/ssh-ports.sh"
    for port in $(ssh_ports); do ufw allow "$port/tcp" comment SSH >/dev/null; done
    ufw --force enable >/dev/null; bump "ufw enabled (SSH $(ssh_ports)/tcp only)"
  fi
  # containers must not reach host services (sshd, etc.) via the bridge gateway.
  # Only affects INPUT; container egress to the internet (FORWARD) is unchanged.
  if [[ ${PAAS_BLOCK_CONTAINER_TO_HOST:-1} == 1 && ! $(ufw status) =~ DENY[^$'\n']*172\.30\.0\.0/16 ]]; then
    ufw insert 1 deny from 172.30.0.0/16 to any comment 'containers -> host' >/dev/null; bump "ufw: deny containers -> host"
  fi
  # but for the questions of apps that may go to some places only (docs/egress.md): nothing listens there while no app is one. Above the line before
  if [[ ${PAAS_BLOCK_CONTAINER_TO_HOST:-1} == 1 && $(ufw status) != *"169.254.53.53 15353 "* ]]; then
    ufw insert 1 allow in from 172.30.0.0/16 to 169.254.53.53 port 15353 comment 'containers -> paas-names' >/dev/null; bump "ufw: containers may ask paas-names"
  fi
fi

# -------------------------------------------------------------------- edge
# The proxy must stop publishing 8080 (edge up recreates it) before systemd takes the port over.
# For one interval of its health check a container is "starting" again after Docker was restarted, above or by its owner: the proxy was made
# anew for that, with every open connection cut and half a second in which no app answered (R14-320)
proxy_checked() {
  local h i
  for i in $(seq 20); do
    h=$(docker inspect -f '{{.State.Health.Status}}' paas-edge-caddy-1 2>/dev/null) || return 1
    [[ $h == starting ]] || break
    sleep 1
  done
  [[ $h == *healthy ]]
}
if ! proxy_checked \
   || ! docker inspect -f '{{.Config.Image}}' paas-edge-caddy-1 2>/dev/null | grep -qF "$(grep -oE 'caddy:[^ ]+' /etc/paas/edge/compose.yaml | head -1)" \
   || ! docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' paas-edge-caddy-1 2>/dev/null | grep -qw /var/log/edge; then
  /usr/local/sbin/pctl edge up >/dev/null; bump "edge up (front door: paas-edge.socket -> proxy socket)"
fi
# a proxy that runs gets a new memory limit as it is: making it again would cost every open connection
want=$(( $(sed -n 's/^ *mem_limit: \([0-9]\+\)m$/\1/p' /etc/paas/edge/compose.yaml) << 20 ))
have=$(docker inspect -f '{{.HostConfig.Memory}}' paas-edge-caddy-1 2>/dev/null || true)
if [[ -n $have && $have != "$want" ]]; then
  docker update --memory "$want" --memory-swap "$want" paas-edge-caddy-1 >/dev/null \
    && bump "the proxy's memory limit: $((have >> 20)) -> $((want >> 20)) MiB"
fi
# and the bounds of its sockets, for the connections that come from now on
pid=$(docker inspect -f '{{.State.Pid}}' paas-edge-caddy-1 2>/dev/null || true)
for k in tcp_rmem tcp_wmem; do
  want=$(sed -n "s/^ *net\.ipv4\.$k: \"\(.*\)\"$/\1/p" /etc/paas/edge/compose.yaml)
  [[ -n $want && ${pid:-0} != 0 ]] || continue
  have=$(nsenter -n -t "$pid" sysctl -n "net.ipv4.$k" 2>/dev/null | xargs) || continue
  [[ $have == "$want" ]] || { nsenter -n -t "$pid" sysctl -qw "net.ipv4.$k=$want" && bump "the proxy's $k: $have -> $want"; } \
    || echo "[bootstrap] the proxy's $k stays at $have: pctl edge up" >&2
done
systemctl is-enabled -q paas-edge.socket 2>/dev/null && systemctl is-active -q paas-edge.socket \
  || { systemctl enable -q --now paas-edge.socket; bump "enable paas-edge.socket"; }

# the loopback registry refuses deletes from every client: one `pctl setup` started
# before 0.24 is created again on its volume (its images stay), under the deploy lock and the push locks
rs=$(timeout 600 /usr/local/sbin/pctl image-gc --settle 2>&1) || echo "[bootstrap] the registry was not settled: $rs" >&2
[[ $rs != *"created again"* ]] || bump "$rs"

# what the broker's user may reach of root's files, last: after every chmod above (pctl/brokeraccess.py)
ba=$(/usr/local/sbin/pctl broker-access apply 2>&1) || echo "[bootstrap] the broker's access was not set: $ba" >&2
[[ $ba == "broker-access: 0 entries set" ]] || bump "$ba"
# the broker runs as that user: its socket opens now that it has its entries. The upgrade that runs
# this opens it itself (PAAS_TIMERS_HELD=1)
if [[ ${PAAS_TIMERS_HELD:-0} != 1 ]] && systemctl is-enabled -q paas-console-broker.socket 2>/dev/null \
   && ! systemctl is-active -q paas-console-broker.socket; then
  systemctl reset-failed paas-console-broker.service paas-console-broker.socket 2>/dev/null || true
  systemctl start paas-console-broker.socket
fi

# what Bridge shows about the backups is root's record (the broker cannot read their credentials)
timeout 180 /usr/local/sbin/pctl backup facts >/dev/null 2>&1 || echo "[bootstrap] the backups' record was not written: pctl backup facts" >&2

# run by hand and complete: this tree is what is installed, whatever an upgrade that was cut off left to finish
if [[ ${PAAS_TIMERS_HELD:-0} != 1 ]]; then
  timeout 300 sync || true      # units and configuration came by plain copies: a power cut from here on must find them whole
  rm -f /var/lib/paas-upgrades/unfinished.json
  python3 -I "$LIB/current/pctl/stateformat.py" record       # what this release writes (pctl/stateformat.py)
  forget_releases 2 "$SHARE"; forget_tools
fi

log "done: mode=$MODE docker=$(docker version -f '{{.Server.Version}}') changed=$CHANGED"
