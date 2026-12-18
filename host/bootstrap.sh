#!/usr/bin/env bash
# Idempotent host bootstrap for the lean PaaS. Safe to re-run; prints "changed=N".
#
#   sudo PAAS_MODE=poc        host/bootstrap.sh   # isolated test VM
#   sudo PAAS_MODE=production host/bootstrap.sh   # ONLY after approval (see docs/runbooks/bootstrap.md)
#
# Env:
#   PAAS_MODE=poc|production        selects host/files/platform.<mode>.toml on first install
#   PAAS_DOCKER_SOURCE=docker|ubuntu  docker = download.docker.com (default; see ADR-0002); ubuntu = Ubuntu's own
#                                    packages (Ubuntu only: Debian 12 has no Compose v2 package)
#   PAAS_ENABLE_TIMERS=0|1           enable reconcile/watchdog/metrics/backup/audit timers
#   PAAS_ENABLE_CONSOLE=0|1          enable the socket-activated Bridge console on 127.0.0.1:7070
#   PAAS_MANAGE_UFW=0|1              configure ufw (poc only; production firewall is changed by hand)
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# install paths and the agent account derive from the product id (pctl/product.py), never typed here
PRODUCT_ID=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import product; print(product.PRODUCT["id"])' "$REPO_DIR/pctl")
[[ $PRODUCT_ID =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { echo "bad product id: $PRODUCT_ID" >&2; exit 1; }
LIB=/usr/local/lib/$PRODUCT_ID; SHARE=/usr/local/share/$PRODUCT_ID; AGENT_USER=$PRODUCT_ID-agent
MODE="${PAAS_MODE:-poc}"
DOCKER_SOURCE="${PAAS_DOCKER_SOURCE:-docker}"
ENABLE_TIMERS="${PAAS_ENABLE_TIMERS:-0}"
MANAGE_UFW="${PAAS_MANAGE_UFW:-0}"
RESTIC_VERSION="0.20.0"
RESTIC_SHA256="0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7"   # verified: GPG CF8F18F2...D3F7A907
DOCKER_GPG_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
# age: upstream release, for post-quantum (ML-KEM-768 + X25519) recipients; Ubuntu's 1.1.1 has none.
# Pinned digest verified in a disposable VM with the release's Sigsum proof + GitHub's asset digest
# (tools/age/verify-release.sh; docs/crypto.md). /usr/bin/age (the Ubuntu package) is left untouched.
AGE_VERSION="1.3.2"
AGE_SHA256="cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10"   # age-v1.3.2-linux-amd64.tar.gz
CHANGED=0
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a

log()  { printf '[bootstrap] %s\n' "$*"; }
bump() { CHANGED=$((CHANGED + 1)); log "changed: $*"; }
# install_file SRC DST [MODE] -> returns 0 if the file was changed
install_file() {
  local src=$1 dst=$2 mode=${3:-0644}
  if [[ -f $dst ]] && cmp -s "$src" "$dst" && [[ $(stat -c %a "$dst") == "${mode#0}" ]]; then return 1; fi
  install -D -m "$mode" "$src" "$dst"; bump "$dst"; return 0
}
# dir_mode DIR MODE: make DIR (MODE) where it is missing, then set MODE on the directory opened without following a
# link, and only when it differs. Where the directory carries an ACL its group bits are the ACL's mask, which
# `pctl broker-access apply` sets for the broker's group (pctl/brokeraccess.py): they are kept. A plain chmod set the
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
os_supported || { os_wanted >&2; exit 1; }
[[ $DOCKER_SOURCE == docker || $ID == ubuntu ]] || { echo "PAAS_DOCKER_SOURCE=$DOCKER_SOURCE needs Ubuntu; $(os_label) uses Docker's repository" >&2; exit 1; }
[[ $MODE == poc || $MODE == production ]] || { echo "PAAS_MODE must be poc|production" >&2; exit 1; }

# ---------------------------------------------------------------- packages
apt_install() {
  local missing=()
  for p in "$@"; do dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || missing+=("$p"); done
  if ((${#missing[@]})); then
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends "${missing[@]}" >/dev/null
    bump "packages: ${missing[*]}"
  fi
}
apt_install ca-certificates curl git age gnupg bzip2 wireguard-tools qrencode   # wireguard-tools: opt-in private access (pctl access); qrencode: the web sign-in QR code

# security updates every day, as Ubuntu does out of the box (Debian's cloud images ship without them);
# the platform's own exceptions (Docker, containerd) are in 52paas-unattended-upgrades below
if [[ $ID == debian ]]; then
  apt_install unattended-upgrades
  src=$(mktemp)
  printf '// written by host/bootstrap.sh: daily package lists and security updates (Debian default origins)\nAPT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > "$src"
  install_file "$src" /etc/apt/apt.conf.d/20auto-upgrades 0644 || true; rm -f "$src"
fi

# operations trail (ADR-0009): /etc history without key material, auditd for login-session commands
if [[ ${PAAS_AUDIT:-1} == 1 ]]; then
  [[ -d /etc/.git ]] || install_file "$REPO_DIR/host/files/etckeeper/gitignore" /etc/.gitignore 0600 || true
  apt_install etckeeper auditd
  if install_file "$REPO_DIR/host/files/audit/50-patuvra.rules" /etc/audit/rules.d/50-patuvra.rules 0640; then
    augenrules --load >/dev/null 2>&1 || true
  fi
  if ! grep -q '^num_logs = 20$' /etc/audit/auditd.conf || ! grep -q '^max_log_file = 50$' /etc/audit/auditd.conf; then
    sed -i -E 's/^max_log_file = .*/max_log_file = 50/; s/^num_logs = .*/num_logs = 20/' /etc/audit/auditd.conf
    pkill -HUP -x auditd || true; bump "auditd: 50 MB x 20 logs"
  fi
fi

if [[ $DOCKER_SOURCE == docker ]]; then
  if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
    install -d -m 0755 /etc/apt/keyrings
    tmpkey=$(mktemp); curl -fsSL "$(os_docker_repo)/gpg" -o "$tmpkey"
    # every primary key in the file must be the pinned one (an extra key would also be trusted)
    fprs=$(gpg --show-keys --with-colons "$tmpkey" | awk -F: '/^pub/{p=1; next} p && /^fpr/{print $10; p=0}' | sort -u)
    [[ $fprs == "$DOCKER_GPG_FPR" ]] || { echo "Docker repo key fingerprint mismatch: $fprs" >&2; exit 1; }
    install -m 0644 "$tmpkey" /etc/apt/keyrings/docker.asc; rm -f "$tmpkey"; bump "docker apt key"
  fi
  src=$(mktemp)
  printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: stable\nSigned-By: /etc/apt/keyrings/docker.asc\n' "$(os_docker_repo)" "$VERSION_CODENAME" > "$src"
  install_file "$src" /etc/apt/sources.list.d/docker.sources && apt-get update -qq || true; rm -f "$src"
  install_file "$REPO_DIR/host/files/52paas-unattended-upgrades" /etc/apt/apt.conf.d/52paas-unattended-upgrades || true
  apt_install docker-ce docker-ce-cli containerd.io docker-compose-plugin
else
  apt_install docker.io docker-compose-v2
fi
[[ $MODE == poc ]] && apt_install docker-buildx-plugin 2>/dev/null || true

# age: install only after proving it opens every secret this host already holds, byte for byte, the same
# as the age that wrote them (format compatibility, checked on this machine's real files, plaintext never on disk)
if ! /usr/local/bin/age --version 2>/dev/null | grep -qx "v$AGE_VERSION"; then
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/a.tgz" "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-amd64.tar.gz"
  echo "$AGE_SHA256  $tmp/a.tgz" | sha256sum -c - >/dev/null
  tar -C "$tmp" -xzf "$tmp/a.tgz" age/age age/age-keygen age/age-inspect age/LICENSE
  "$tmp/age/age" --version | grep -qx "v$AGE_VERSION"
  ident=/etc/paas/keys/host.agekey; bad=0; n=0
  if [[ -f $ident ]] && command -v age >/dev/null; then
    while IFS= read -r -d '' f; do
      age -d -i "$ident" "$f" >/dev/null 2>&1 || continue        # not for this host's key (e.g. owner-only files)
      old=$(age -d -i "$ident" "$f" 2>/dev/null | sha256sum)
      new=$("$tmp/age/age" -d -i "$ident" "$f" 2>/dev/null | sha256sum || true)
      n=$((n + 1)); [[ $old == "$new" ]] || { bad=$((bad + 1)); log "age $AGE_VERSION decrypts $f differently"; }
    done < <(find /etc/paas -name '*.age' -type f -print0 2>/dev/null)
  fi
  if [[ $bad != 0 ]]; then log "age $AGE_VERSION is not compatible with $bad existing secret(s): not installed"; exit 1; fi
  install -m 0755 "$tmp/age/age" /usr/local/bin/age; install -m 0755 "$tmp/age/age-keygen" /usr/local/bin/age-keygen
  install -m 0755 "$tmp/age/age-inspect" /usr/local/bin/age-inspect
  install -d "$SHARE/licenses"; install -m 0644 "$tmp/age/LICENSE" "$SHARE/licenses/age.LICENSE"
  rm -rf "$tmp"; bump "age $AGE_VERSION (checked against $n existing secret(s))"
fi

# restic: upstream release (Ubuntu's 0.16.4 has restore bugs fixed in 0.20.0; ADR-0006)
if ! /usr/local/bin/restic version 2>/dev/null | grep -q "restic $RESTIC_VERSION "; then
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/r.bz2" "https://github.com/restic/restic/releases/download/v${RESTIC_VERSION}/restic_${RESTIC_VERSION}_linux_amd64.bz2"
  echo "$RESTIC_SHA256  $tmp/r.bz2" | sha256sum -c - >/dev/null
  bunzip2 -c "$tmp/r.bz2" > "$tmp/restic"; install -m 0755 "$tmp/restic" /usr/local/bin/restic; rm -rf "$tmp"
  bump "restic $RESTIC_VERSION"
fi

# ------------------------------------------------------------------ docker
daemon_changed=0
install_file "$REPO_DIR/host/files/docker-daemon.json" /etc/docker/daemon.json && daemon_changed=1
install_file "$REPO_DIR/host/files/docker.service.d/paas-secrets.conf" /etc/systemd/system/docker.service.d/paas-secrets.conf && { systemctl daemon-reload; daemon_changed=1; }
if ((daemon_changed)); then systemctl restart docker; fi
systemctl start docker 2>/dev/null || true   # no-op when running; waits while a fresh boot is still starting it
systemctl is-active -q docker || { echo "docker failed to start" >&2; exit 1; }

# ----------------------------------------------------------------- journald
if install_file "$REPO_DIR/host/files/journald-paas.conf" /etc/systemd/journald.conf.d/paas.conf; then
  systemctl restart systemd-journald
fi

# ------------------------------------------------------------ dirs, keys, conf
# paas-git: root's own repositories (R8-11); paas-home: the home of root's units, which up to 0.22.0 was the state
# tree, where the broker could leave settings the tools root runs read from $HOME (R11-14); paas-metrics: the minutely
# samples, which root opens through sqlite (it follows a link at the name) and up to 0.23 kept in the state tree (R11-23)
for d in /etc/paas /etc/paas/keys /etc/paas/docker /var/lib/paas/backup /var/lib/paas-git /var/lib/paas-metrics \
         /var/lib/paas-home; do
  [[ -d $d ]] || { install -d -m 0700 "$d"; bump "dir $d"; }
done
# 0.21.0 and older kept copies of /etc/paas, the backups' password and credentials with it, in the broker's tree:
# moved beside root's own copies, which the broker cannot read (R10-5); nothing is deleted
if [[ -d /var/lib/paas/upgrades && ! -L /var/lib/paas/upgrades ]]; then
  while IFS= read -r -d '' f; do
    install -d -m 0700 /var/lib/paas-upgrades /var/lib/paas-upgrades/legacy
    [[ -e /var/lib/paas-upgrades/legacy/${f##*/} ]] && continue        # never over a copy already there
    mv -- "$f" /var/lib/paas-upgrades/legacy/ && bump "moved ${f##*/} out of the broker's tree (/var/lib/paas-upgrades/legacy)"
  done < <(find /var/lib/paas/upgrades -maxdepth 1 -type f -name '*.etc-paas.tgz' -print0)
fi
for d in /var/lib/paas /var/lib/paas/caddy; do   # traverse-only for the proxy uid (www: see pctl edge up)
  # the broker can write /var/lib/paas: a link in place of caddy/ is removed, and the mode is set on the directory
  # opened without following a link (0.21.0 ran chmod through it: any path got mode 0711, R9-4)
  [[ -L $d ]] && { rm -f "$d"; bump "removed the link $d (made again as a directory)"; }
  dir_mode "$d" 0711
done
if [[ ! -f /etc/paas/keys/host.agekey ]]; then
  umask 077; age-keygen -o /etc/paas/keys/host.agekey 2>/dev/null; chmod 0400 /etc/paas/keys/host.agekey
  age-keygen -y /etc/paas/keys/host.agekey > /etc/paas/keys/host.recipient
  bump "host age identity (public: $(cat /etc/paas/keys/host.recipient))"
fi
# The integration store's own identity: Bridge decrypts its credentials, and must not hold the host's, which opens every
# app's secrets (the broker's unit hides host.agekey; A-BROKER-UID). pctl integrations rekey moves an older store to it.
if [[ ! -f /etc/paas/keys/integrations.agekey ]]; then
  ( umask 077; age-keygen -o /etc/paas/keys/integrations.agekey 2>/dev/null ); chmod 0400 /etc/paas/keys/integrations.agekey
  age-keygen -y /etc/paas/keys/integrations.agekey > /etc/paas/keys/integrations.recipient
  bump "integration store identity (public: $(cat /etc/paas/keys/integrations.recipient))"
fi
CONF_TEMPLATE=${PAAS_CONF_TEMPLATE:-$REPO_DIR/host/files/platform.$MODE.toml}
if [[ ! -f /etc/paas/platform.toml ]]; then   # never overwrites operator edits
  install -m 0600 "$CONF_TEMPLATE" /etc/paas/platform.toml; bump "/etc/paas/platform.toml ($(basename "$CONF_TEMPLATE"))"
fi
# control plane: modules in $LIB, assets in $SHARE, CLI symlink
code_changed=0
for m in "$REPO_DIR"/pctl/*.py; do install_file "$m" "$LIB/$(basename "$m")" 0755 && code_changed=1 || true; done   # every module
for m in "$REPO_DIR"/pctl/*.ps1; do install_file "$m" "$LIB/$(basename "$m")" 0644 || true; done   # owner-side scripts shipped in packages
for f in "$REPO_DIR"/console/*; do install_file "$f" "$SHARE/console/$(basename "$f")" 0644 || true; done
while IFS= read -r f; do install_file "$f" "$SHARE/templates/${f#"$REPO_DIR"/templates/}" 0644 || true; done \
  < <(find "$REPO_DIR/templates" -type f)
# Every command starts from pctl/entry.py, which loads the module it names from cached bytecode (docs/footprint.md):
# the CLI and timers; the unprivileged console front; the route watcher; the image intake; the metrics export
for link in pctl paas-console-front paas-routewatch paas-intake paas-metrics-export; do
  if [[ $(readlink "/usr/local/sbin/$link" 2>/dev/null) != $LIB/entry.py ]]; then
    rm -f "/usr/local/sbin/$link"; ln -s "$LIB/entry.py" "/usr/local/sbin/$link"; bump "$link -> $LIB/entry.py"
  fi
done
# The modules' bytecode, root's, readable by the unprivileged commands; checked-hash: Python compares each cached file
# with its source's hash before using it, so a changed module is never run from stale bytecode (whatever the mtimes)
( umask 022; python3 -I -m compileall -q -l --invalidation-mode checked-hash "$LIB" >/dev/null ) \
  || echo "[bootstrap] the modules' bytecode was not written: every start compiles them (more memory and CPU)" >&2
chmod 0755 "$LIB/__pycache__" 2>/dev/null || true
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
# the console broker's own user (A-BROKER-UID step 3): what it may reach of root's files is given by ACLs below
id paas-broker >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-broker
  bump "user paas-broker (console broker: reaches root's files only where pctl broker-access gives it)"; }
# push-to-deploy image intake: unprivileged, reads only what root publishes for it (docs/autodeploy.md)
id paas-intake >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-intake
  bump "user paas-intake (image intake: no groups, no privileges)"; }
install -d -o root -g paas-intake -m 2750 /var/lib/paas-intake-feed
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
install_file "$REPO_DIR/host/maintenance.sh" $LIB/maintenance.sh 0755 || true
for d in /etc/paas/integrations /etc/paas/keys/tunnel /etc/paas/keys/deploy /etc/paas/keys/users /etc/paas/services; do
  dir_mode "$d" 0700                       # console ReadWritePaths (must exist); the broker's ACL mask is kept
done
for f in "$REPO_DIR"/docs/{operating-model,architecture,product,roadmap,report,baseline,interfaces}.md "$REPO_DIR"/docs/runbooks/*.md; do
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
systemctl is-enabled -q paas-boot.service 2>/dev/null || { systemctl enable -q paas-boot.service; bump "enable paas-boot"; }
# the image registry answers root and the intake only (R3-3): loaded before Docker at every boot, and now (again on
# every run, so a new intake uid or a moved bridge is picked up); a failure is reported, never fatal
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
systemctl is-enabled -q paas-routes.service 2>/dev/null || { systemctl enable -q --now paas-routes.service; bump "enable paas-routes"; }
# push-to-deploy: the intake is socket-activated (reached only through the tunnel), autodeploy runs each minute and
# as soon as an upload lands; with no [autodeploy] table anywhere both stay idle
# jobs the owner paused (`pctl automation pause JOB --reason ...`) stay paused, autodeploy included (an upgrade runs this)
# (read without following a link or waiting on a FIFO: the broker writes this file, R9-4)
paused=$(python3 -I -c 'import json, os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK); st = os.fstat(fd)
d = json.loads(os.read(fd, 1 << 20)) if stat.S_ISREG(st.st_mode) and st.st_size < 1 << 20 else {}
print(" ".join((d.get("paused") or {}).keys()))' /var/lib/paas/automation.json 2>/dev/null || true)
for u in paas-intake.socket paas-autodeploy.timer paas-autodeploy.path; do
  [[ $u == paas-autodeploy.* && " $paused " == *" autodeploy "* ]] && { echo "[bootstrap] $u stays paused (pctl automation)"; continue; }
  systemctl is-enabled -q "$u" 2>/dev/null || { systemctl enable -q --now "$u"; bump "enable $u"; }
done
# long-running parts of the control plane keep old code loaded: restart them when code or units changed
# (the console front and broker are socket-activated, so the next request starts the new code)
# (the broker: after its access is set, below)
if ((units_changed || code_changed)); then
  systemctl try-restart paas-routes.service paas-console.service 2>/dev/null || true
fi
if [[ ${PAAS_ENABLE_CONSOLE:-0} == 1 ]] || systemctl is-enabled -q paas-console.socket 2>/dev/null; then   # loopback-only, socket-activated
  systemctl is-enabled -q paas-console-broker.socket 2>/dev/null && systemctl is-active -q paas-console-broker.socket \
    || { systemctl enable -q --now paas-console-broker.socket; bump "enable paas-console-broker.socket"; }
  systemctl is-enabled -q paas-console.socket 2>/dev/null || { systemctl enable -q --now paas-console.socket; bump "enable paas-console.socket"; }
  systemctl is-enabled -q paas-console-public.socket 2>/dev/null || { systemctl enable -q --now paas-console-public.socket; bump "enable paas-console-public.socket (tunnel-only)"; }
  # a console started by an older unit file keeps running as root until it exits: replace it now
  if [[ $(systemctl show -p User --value paas-console.service) == paas-console ]] && systemctl is-active -q paas-console.service \
     && [[ $(ps -o user= -p "$(systemctl show -p MainPID --value paas-console.service)" 2>/dev/null) == root ]]; then
    systemctl stop paas-console.service; bump "restart console as paas-console"
  fi
fi
if [[ $ENABLE_TIMERS == 1 ]]; then
  for t in reconcile watchdog metrics backup audit maintenance vault jobs standby-ship standby-warm image-gc; do
    [[ " $paused " == *" $t "* ]] && { echo "[bootstrap] paas-$t.timer stays paused (pctl automation)"; continue; }
    systemctl is-enabled -q "paas-$t.timer" 2>/dev/null || { systemctl enable -q --now "paas-$t.timer"; bump "enable paas-$t.timer"; }
  done
fi

# --------------------------------------------------------------------- ufw
if [[ $MANAGE_UFW == 1 ]]; then
  apt_install ufw
  if ! ufw status | grep -q "Status: active"; then
    ufw --force reset >/dev/null; ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
    . "$REPO_DIR/host/ssh-ports.sh"
    for port in $(ssh_ports); do ufw allow "$port/tcp" comment SSH >/dev/null; done
    ufw --force enable >/dev/null; bump "ufw enabled (SSH $(ssh_ports)/tcp only)"
  fi
  # containers must not reach host services (sshd, etc.) via the bridge gateway.
  # Only affects INPUT; container egress to the internet (FORWARD) is unchanged.
  if [[ ${PAAS_BLOCK_CONTAINER_TO_HOST:-1} == 1 ]] && ! ufw status | grep -q "172.30.0.0/16"; then
    ufw insert 1 deny from 172.30.0.0/16 to any comment 'containers -> host' >/dev/null; bump "ufw: deny containers -> host"
  fi
fi

# -------------------------------------------------------------------- edge
# The proxy must stop publishing 8080 (edge up recreates it) before systemd takes the port over.
if ! docker inspect -f '{{.State.Health.Status}}' paas-edge-caddy-1 2>/dev/null | grep -q healthy \
   || ! docker inspect -f '{{.Config.Image}}' paas-edge-caddy-1 2>/dev/null | grep -qF "$(grep -oE 'caddy:[^ ]+' /etc/paas/edge/compose.yaml | head -1)" \
   || ! docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' paas-edge-caddy-1 2>/dev/null | grep -qw /var/log/edge; then
  /usr/local/sbin/pctl edge up >/dev/null; bump "edge up (front door: paas-edge.socket -> proxy socket)"
fi
systemctl is-enabled -q paas-edge.socket 2>/dev/null && systemctl is-active -q paas-edge.socket \
  || { systemctl enable -q --now paas-edge.socket; bump "enable paas-edge.socket"; }

# the loopback registry refuses deletes from every client, the intake's included (R11-27): one `pctl setup` started
# before 0.24 is created again on its volume (its images stay), under the deploy lock and the push locks
rs=$(timeout 600 /usr/local/sbin/pctl image-gc --settle 2>&1) || echo "[bootstrap] the registry was not settled: $rs" >&2
[[ $rs != *"created again"* ]] || bump "$rs"

# what the broker's user may reach of root's files, last: after every chmod above (pctl/brokeraccess.py)
ba=$(/usr/local/sbin/pctl broker-access apply 2>&1) || echo "[bootstrap] the broker's access was not set: $ba" >&2
[[ $ba == "broker-access: 0 entries set" ]] || bump "$ba"
# the broker runs as that user (A-BROKER-UID step 3b): one started meanwhile by a request starts again with its entries
if ((units_changed || code_changed)); then
  systemctl try-restart paas-console-broker.service 2>/dev/null || true
fi

# what Bridge shows about the backups is root's record (the broker cannot read their credentials, R10-5)
timeout 180 /usr/local/sbin/pctl backup facts >/dev/null 2>&1 || echo "[bootstrap] the backups' record was not written: pctl backup facts" >&2

log "done: mode=$MODE docker=$(docker version -f '{{.Server.Version}}') changed=$CHANGED"
