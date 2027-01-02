#!/usr/bin/env bash
# One-command installer: checks the host, offers to close its firewall gaps, installs the platform and
# opens the console. It wraps host/preflight.sh and host/bootstrap.sh; it adds no logic of its own to either.
#
#   git clone https://github.com/Psychevus/patuvra platform && cd platform
#   sudo ./install.sh --domain example.com          # install (asks before each change to the host)
#   sudo ./install.sh --trial                       # no domain yet: a name made of the server's address, and a first app
#   sudo ./install.sh --check                       # read-only: would this host pass? changes nothing
#   sudo ./install.sh --finish                      # after the state repository is set: switch automation on
#   sudo ./install.sh --upgrade                     # to the newest signed release (docs/upgrade.md)
#
# Options:
#   --domain NAME     your domain (a zone you control); written to /etc/paas/platform.toml on first install
#   --trial           instead of --domain, to look at it first: names below <address>.sslip.io, a public DNS service, the
#                     state repository on this server, direct HTTPS (opens ports 80 and 443), automation on and a
#                     first app; not for production (docs/install.md, "Try it first"; pctl setup --domain ends it)
#   --address IPV4    with --trial: the address visitors reach, when it is not the one this server sends from
#   --try-arm64       install on an ARM64 server although no release has been tried on one (docs/install.md, "ARM64")
#   --name TEXT       how this installation names itself in the console (default: the host name)
#   --yes             answer yes to every question (unattended installs)
#   --no-harden       never touch ufw or fail2ban; the preflight then requires that you set them up yourself
#   --check           preflight only
#   --finish          enable the timers (reconcile, watchdog, metrics, backup, audit, maintenance, vault)
#   --print-config    print the configuration that would be written and exit (no root needed, changes nothing)
#   --upgrade         upgrade to the newest release tag, verified against the release keys trusted at install
#                     (--to vX.Y.Z for a given release; --unsigned for a commit you vouch for yourself)
#                     (--from COMMIT when the installation runs code from another tree: docs/upgrade.md)
#   --rollback        back to the release the last upgrade came from, with no network needed
#   --repair          install this very tree over whatever is installed: no check, no way back (docs/upgrade.md)
#   -h, --help        this text
#
# Safe to re-run: every step is idempotent and an existing /etc/paas/platform.toml is never rewritten.
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
id -nGz -- "${SUDO_USER:-root}" 2>/dev/null | grep -qzxE 'paas-admin|sudo|admin|wheel' || unset SUDO_UID      # who may start this may do all of it (host/os.sh)
git() { command git -c safe.directory='*' "$@"; }      # the checkout may be the owner's own, not root's (host/os.sh)

HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
DOMAIN=""; TRIAL=0; ADDRESS=""; INSTANCE=""; YES=0; HARDEN=1; MODE=install; REPAIR=0; ARM=0      # not NAME: /etc/os-release sets that (UPG-15)
CONF=/etc/paas/platform.toml
TEMPLATE="$HERE/host/files/platform.production.toml"

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die()  { printf 'install: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/{/^#/p}' "${BASH_SOURCE[0]:-$0}" | sed -E 's/^# ?//'; }

while (($#)); do
  case $1 in
    --domain) [[ $# -ge 2 ]] || die "--domain needs a value"; DOMAIN=$2; shift ;;
    --domain=*) DOMAIN=${1#*=} ;;
    --trial) TRIAL=1 ;;
    --address) [[ $# -ge 2 ]] || die "--address needs a value"; ADDRESS=$2; shift ;;
    --address=*) ADDRESS=${1#*=} ;;
    --name) [[ $# -ge 2 ]] || die "--name needs a value"; INSTANCE=$2; shift ;;
    --name=*) INSTANCE=${1#*=} ;;
    --try-arm64) ARM=1 ;;
    --yes|-y) YES=1 ;;
    --no-harden) HARDEN=0 ;;
    --check) MODE=check ;;
    --finish) MODE=finish ;;
    --print-config) MODE=print ;;
    --repair) REPAIR=1 ;;
    --upgrade) shift; ((YES)) && set -- --yes "$@"; exec "$HERE/host/upgrade.sh" "$@" ;;
    --rollback) shift; ((YES)) && set -- --yes "$@"; exec "$HERE/host/upgrade.sh" --rollback "$@" ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

[[ -f $HERE/host/bootstrap.sh && -f $HERE/host/preflight.sh && -f $HERE/pctl/product.py && -f $TEMPLATE ]] \
  || die "run this from a checkout of the repository (host/bootstrap.sh not found beside install.sh)"
. "$HERE/host/ssh-ports.sh"
. "$HERE/host/os.sh"

# A domain is a host name with at least one dot; a name is free text without quotes, backslashes or newlines
# (it goes into a TOML string, so those are refused instead of escaped).
if [[ -n $DOMAIN ]]; then
  DOMAIN=${DOMAIN,,}
  [[ $DOMAIN =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ && ${#DOMAIN} -le 253 ]] || die "not a domain name: $DOMAIN"
fi
TRIAL_CA=""
if ((TRIAL)); then
  [[ -z $DOMAIN ]] || die "--trial is for a server without a domain: leave --domain out, or --trial"
  [[ -n $ADDRESS ]] || ADDRESS=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
  # the domain, then whether a public authority can reach it: "203-0-113-7.sslip.io global"
  read -r DOMAIN kind < <(python3 -I -c 'import ipaddress, sys
sys.path.insert(0, sys.argv[1])
import trial
print(trial.name_for(sys.argv[2]), "global" if ipaddress.ip_address(sys.argv[2]).is_global else "private")' "$HERE/pctl" "$ADDRESS" 2>/dev/null) \
    || die "--trial: ${ADDRESS:-no IPv4 address found} is not an IPv4 address: give it with --address"
  [[ $kind == global ]] || TRIAL_CA=internal
elif [[ -n $ADDRESS ]]; then
  die "--address goes with --trial"
fi
if [[ -n $INSTANCE ]]; then
  [[ ${#INSTANCE} -le 60 && $INSTANCE != *'"'* && $INSTANCE != *'\'* && $INSTANCE != *$'\n'* ]] || die "--name: at most 60 characters, no quotes or backslashes"
fi

# The configuration for a first install: the production template with the domain and name filled in.
# Only the domain, the name, the memory budget and the SSH port(s) are touched; everything else stays as shipped and reviewed.
# What the apps may be promised on this machine: its memory minus the platform itself, a page-cache floor, room
# for the platform's own jobs and a kernel margin (the same sum as pctl/hostprofile.py, which re-measures it later).
memory_budget_mb() {
  local total cache b
  total=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null); total=${total:-4096}
  cache=$((total / 10)); ((cache >= 1024)) || cache=1024
  b=$(( (total - 300 - cache - 512 - 256) / 256 * 256 )); ((b >= 512)) || b=512
  echo "$b"
}
render_config() {
  local domain=${DOMAIN:-example.com} name=${INSTANCE:-}
  [[ -n $name ]] || name=$(hostname -s 2>/dev/null || echo "My platform")
  [[ $name != *'"'* && $name != *'\'* ]] || name="My platform"
  local ports; ports=$(ssh_ports | sed 's/ /, /g')
  awk -v domain="$domain" -v name="$name" -v ports="$ports" '
    /^# instance_name = / && !n { print "instance_name = \"" name "\""; n = 1; next }
    /^allowed_public_ports = \[22\]/ && !s { sub(/\[22\]/, "[" ports "]"); s = 1 }
    /^domain = "example\.com"/ && !d { sub(/"example\.com"/, "\"" domain "\""); sub(/[ \t]*# TODO.*$/, ""); d = 1 }
    /^memory_budget = "[0-9a-z]+"/ && !m { sub(/"[0-9a-z]+"/, "\"" budget "m\""); m = 1 }
    { print }
    END { if (!n || !d || !m || !s) exit 3 }' budget="$(memory_budget_mb)" "$TEMPLATE" || die "the configuration template changed: update render_config in install.sh"
}

if [[ $MODE == print ]]; then render_config; exit 0; fi

[[ $EUID -eq 0 ]] || die "run as root (sudo ./install.sh ...)"
[[ -r /etc/os-release ]] || die "cannot read /etc/os-release"
. /etc/os-release
os_supported || die "$(os_wanted)"
[[ ! -e $CONF ]] || ARM=2                         # it runs here already: whoever let it in was told
case $(os_arch):$ARM in
  amd64:* | arm64:2) ;;
  arm64:1) say "An ARM64 server: no release has been tried on one. Keep nothing here that you cannot lose (docs/install.md, \"ARM64\")." ;;
  arm64:0) die "x86_64 is the supported processor and this server has ARM64, on which no release has been tried. For a look at it, on a server you can lose: --try-arm64 (docs/install.md, \"ARM64\")" ;;
  *) die "x86_64 is the supported processor (found $(uname -m)): there are no builds of restic and age for this one here" ;;
esac

ask() {   # ask "question" -> 0 for yes. Unattended runs need --yes: a closed stdin never means consent.
  ((YES)) && return 0
  [[ -t 0 ]] || die "$1 - answer needed: run in a terminal, or pass --yes"
  local a; read -r -p "$1 [y/N] " a; [[ $a == y || $a == Y || $a == yes ]]
}

# Over another release this would change the version with none of an upgrade's safety: no copy of /etc/paas, no test, no
# way back. get.sh did just that when it was run on a server that had the platform
have=$("${PAAS_PCTL:-/usr/local/sbin/pctl}" --json version 2>/dev/null | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["version"])' 2>/dev/null || true)
this=$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$HERE/pctl/pctl.py" | head -1)
if [[ -n $have && $have != "$this" && $REPAIR == 0 && $MODE == finish ]]; then
  die "$have is installed here, and this checkout holds $this: git checkout v$have first, or upgrade (sudo ./install.sh --upgrade)"
elif [[ -n $have && $have != "$this" && $REPAIR == 0 && $MODE == install ]]; then
  tag=$(git -C "$HERE" describe --tags --exact-match HEAD 2>/dev/null || true)
  [[ $tag == "v$this" ]] || die "$have is installed here, and this is $this. To change to it: sudo ./install.sh --upgrade --to <its tag or commit>
         (--repair installs this tree over it, without a check and without a way back)"
  say "$have is installed here: this is an upgrade to $tag"
  set -- --to "$tag"; ((YES)) && set -- --yes "$@"
  exec "$HERE/host/upgrade.sh" "$@"
fi

PRODUCT_NAME=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import product; print(product.PRODUCT["name"])' "$HERE/pctl")
CONSOLE_NAME=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import product; print(product.PRODUCT["console"])' "$HERE/pctl")

# What the closing text says below `ssh -L`, where a guide for hardened servers was followed: the one way to the console was refused with
# "administratively prohibited", and nothing had said so.
forwards_nothing() {
  ssh_forwards || cat <<EOF

   SSH on this server refuses that line as it is set (AllowTcpForwarding). Allow it for the account you come with, in a file of its own below
   /etc/ssh/sshd_config.d/, then: systemctl reload ssh
     Match User ${SUDO_USER:-root}
         AllowTcpForwarding local
   Or reach the console over WireGuard: pctl access enable
EOF
}

# Said where the installation ends: what follows is `sudo pctl …`, which refuses an account that is in none of its groups (host/os.sh)
your_role() {
  [[ ${SUDO_USER:-root} == root || -n ${SUDO_UID:-} ]] || printf '\n%s\n' "First give your account its role, or \`sudo pctl\` refuses it:   sudo usermod -aG paas-admin $SUDO_USER"
}

# What an installation that was removed left here (host/uninstall.sh keeps the data): what starts it again. The removal closed the
# ways in as well, and nothing opens those by itself.
kept_data() {      # kept_data CHECKOUT ETC STATE: says it; 1 when there is nothing
  local etc=$2 active=("$3"/apps/*/*/active.json) off=()
  [[ -e ${active[0]} ]] || return 1
  shut() { ! systemctl is-enabled -q "$1" 2>/dev/null; }
  if [[ -s $etc/keys/tunnel/token ]] && shut paas-tunnel.service; then
    off+=("     sudo systemctl enable --now paas-tunnel.service     # the Cloudflare Tunnel"); fi
  if [[ $(sed -n 's/^[[:space:]]*direct_https[[:space:]]*=[[:space:]]*\([a-z]*\).*/\1/p' "$etc/platform.toml" 2>/dev/null) == true ]] && shut paas-ingress.service; then
    off+=("     sudo pctl ingress --apply                           # direct HTTPS"); fi
  if [[ -s $etc/keys/wg/paas-wg.conf ]] && shut paas-wg.service; then
    off+=("     sudo pctl access enable                             # private access over WireGuard"); fi
  printf '\n%s is installed, with what was here before: %s app environment(s).\n\n' "$PRODUCT_NAME" "${#active[@]}"
  printf '%s\n' "1. If they do not run yet: the image registry, then the data services and the apps" \
    "     sudo pctl setup --apply && sudo systemctl start paas-boot"
  ((${#off[@]} == 0)) || printf '%s\n' "2. The way in for visitors, which is off:" "${off[@]}"
  printf '%s\n' "$((${#off[@]} ? 3 : 2)). Automation, if it is off:" "     cd $1 && sudo ./install.sh --finish" "" \
    "Anything left then:   pctl doctor"
}

# ------------------------------------------------------------------ finish
# `systemctl enable --now` answers 0 for a unit that did not start (R14-318)
not_started() {
  local units; units=$(systemctl list-units --failed --plain --no-legend 'paas-*' 2>/dev/null | awk '{ print $1 }' | xargs)
  [[ -z $units ]] || say "  warn  did not start: $units. Why: systemctl status ${units%% *}"
}
automation_on() { PAAS_MODE=production PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 PAAS_MANAGE_UFW=0 "$HERE/host/bootstrap.sh"; not_started; }
if [[ $MODE == finish ]]; then
  [[ -f $CONF ]] || die "$CONF does not exist: run the install first"
  grep -qE '^domain = "example\.com"' "$CONF" && die "the platform domain is still example.com: put yours in $CONF (domain = \"your-domain.tld\"), then run this again"
  grep -qE '^repo_url = ".*[:/]OWNER/' "$CONF" && die "desired state has no repository yet. Set it up first:  sudo pctl setup   (shows the plan; then --apply)"
  step "Switching automation on"
  automation_on
  say; /usr/local/sbin/pctl status || true
  exit 0
fi

if ((TRIAL)) && [[ $MODE == install ]]; then
  if [[ -f $CONF ]] && ! grep -qF "domain = \"$DOMAIN\"" "$CONF"; then
    die "this server has a domain already ($(sed -n 's/^domain = "\([^"]*\)".*/\1/p' "$CONF" | head -1), $CONF): --trial is for a first installation"
  fi
  # its own way in, when it is a trial already, may have them
  has=$(ss -Htlnp '( sport = :80 or sport = :443 )' 2>/dev/null | awk '$4 !~ /^(127\.|\[::1\])/' | grep -oE '"[^"]+"' | tr -d '"' | sort -u | paste -sd, || true)
  [[ -z $has ]] || systemctl is-active -q paas-ingress 2>/dev/null \
    || die "--trial needs ports 80 and 443, and on this server $has has them. Nothing was changed: take a server without a web server of its own, or install with --domain (docs/install.md), where a tunnel needs neither port"
  step "A trial"
  say "  names       below $DOMAIN, answered by sslip.io: a public DNS service of other people. It learns this server's"
  say "              address and who asks for its names; for production use a domain of your own"
  if [[ -z $TRIAL_CA ]]; then
    say "  web         ports 80 and 443 open to the internet, certificates from Let's Encrypt (every name is public in its log)"
  else
    say "  web         ports 80 and 443 open; $ADDRESS is not a public address, so the certificates come from this server itself"
    say "              and a browser warns about them"
  fi
  say "  desired state  in a repository on this server, signed with a key on this server"
  say "  a first app    a page that says what comes next"
  say "  Leave it later with: sudo pctl setup --domain <your domain>"
  ask "Go ahead?" || die "stopped, nothing was changed"
fi

# ---------------------------------------------------- firewall prerequisites
# The preflight insists on an active ufw and on fail2ban, because the platform assumes a host that is already closed. A
# fresh server often has neither, so offer to set them up - never silently. A ufw that is on is its owner's: up to 0.26 one that
# lets SSH in from a few addresses or over one network got a rule for everybody beside it, with --yes without a word (R14-319)
harden() {
  local need_ufw=0 need_f2b=0
  [[ $(ufw status 2>/dev/null) == *"Status: active"* ]] || need_ufw=1
  systemctl is-active -q fail2ban 2>/dev/null || need_f2b=1
  ((need_ufw || need_f2b)) || return 0
  if ((!HARDEN)); then say "  note  firewall prerequisites missing and --no-harden given: the preflight will report them"; return 0; fi
  # Enabling a firewall on a remote host can cut the session that runs this: allow exactly the ports sshd uses.
  local ports port; ports=$(ssh_ports)
  for port in $ports; do
    listening_on "$port" || die "sshd is configured for port $port but nothing listens there. Fix SSH first, or set up ufw yourself and re-run with --no-harden"
  done
  if ((need_ufw)); then
    local shut keep="Let in what has to stay (ufw allow PORT/tcp; it counts from the moment ufw is on) and run this again"
    shut=$(ufw_closes) || shut="(the list of open ports could not be read)"
    [[ -z $shut || $YES == 0 ]] || die "ufw is not active, and with it on these do not answer from outside any more: $shut. Nobody is asked with --yes, so nothing was changed. $keep, or switch ufw on yourself"
    ask "ufw is not active. Enable it now, allowing only SSH (${ports// /, }/tcp) and what has a rule already in, and everything out?${shut:+ These do not answer from outside any more then: $shut.}" \
      || die "stopped, nothing was changed: the firewall is a prerequisite. $keep (or with --no-harden)"
    export DEBIAN_FRONTEND=noninteractive
    command -v ufw >/dev/null || { apt_get update -qq; apt_get install -y -qq --no-install-recommends ufw >/dev/null; }
    ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
    for port in $ports; do ufw allow "$port/tcp" comment SSH >/dev/null; done   # the rules exist before the firewall goes up
    ufw --force enable >/dev/null
    say "  done  ufw enabled (SSH ${ports// /, }/tcp in, all out)"
  fi
  if ((need_f2b)); then
    ask "fail2ban is not running. Install and start it (bans addresses that keep failing SSH logins)?" || die "stopped: fail2ban is a prerequisite (or re-run with --no-harden)"
    export DEBIAN_FRONTEND=noninteractive
    # Debian 12 logs to the journal only (no /var/log/auth.log), and fail2ban's default sshd jail then finds nothing
    # to read and does not start: read the journal instead. Written before the package, whose first start would
    # otherwise fail once.
    if [[ ! -e /var/log/auth.log ]]; then
      dpkg-query -W -f='${Status}' python3-systemd 2>/dev/null | grep -q "install ok installed" \
        || { apt_get update -qq; apt_get install -y -qq --no-install-recommends python3-systemd >/dev/null; }
      mkdir -p /etc/fail2ban/jail.d
      printf '# %s\n[sshd]\nenabled = true\nbackend = systemd\n' "written by install.sh: this host logs to the journal only" \
        > /etc/fail2ban/jail.d/paas-sshd-journal.conf
    fi
    command -v fail2ban-client >/dev/null || { apt_get update -qq; apt_get install -y -qq --no-install-recommends fail2ban >/dev/null; }
    systemctl enable -q fail2ban; systemctl restart fail2ban
    say "  done  fail2ban running"
  fi
}

did_not_pass() {
  say
  say "The host did not pass. Fix the lines marked FAIL above and run this again; nothing was installed."
  say "Common fixes:  clock -> timedatectl set-ntp true   |   busy package manager -> wait for unattended-upgrades"
  exit 1
}
step "Checking this host"
if [[ $MODE != check ]] && ((HARDEN)); then
  # the firewall is a change too: what stands in the way of an installation is said before it. Up to 0.26 a server that was refused, with
  # "nothing was installed", had its firewall on from then on (R14-317)
  found=$(PAAS_PREFLIGHT_INSTALLER=1 "$HERE/host/preflight.sh") || { say "$found"; did_not_pass; }
fi
if [[ $MODE != check ]]; then harden; fi
PLAN=0; [[ $MODE == check ]] && ((HARDEN)) && PLAN=1
PAAS_PREFLIGHT_INSTALLER=$PLAN "$HERE/host/preflight.sh" || did_not_pass
[[ $MODE == check ]] && { say; say "This host is ready (lines marked todo are set up by the installer, after asking). Install with: sudo ./install.sh --domain <your domain>"; exit 0; }

# ------------------------------------------------------------- configuration
step "Configuration"
if [[ -f $CONF ]]; then
  say "  kept  $CONF (already exists; never rewritten)"
else
  [[ -n $DOMAIN ]] || {
    [[ -t 0 && $YES == 0 ]] || die "--domain is required for a first install (or --trial, to look at it without one)"
    read -r -p "Your domain (a zone you control, e.g. example.com): " DOMAIN; DOMAIN=${DOMAIN,,}
    [[ $DOMAIN =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || die "not a domain name: $DOMAIN"
  }
  tmp=$(mktemp); render_config > "$tmp"
  install -d -m 0700 /etc/paas
  install -m 0600 "$tmp" "$CONF"; rm -f "$tmp"
  say "  wrote $CONF (domain $DOMAIN)"
fi

# ---------------------------------------------------------------- install
step "Installing $PRODUCT_NAME"
MANAGE_UFW=$HARDEN
if ((MANAGE_UFW)); then
  ask "Install Docker (from Docker's repository), restic, age and the platform's systemd units, and add the firewall rule that stops containers from reaching this host's own services?" \
    || die "stopped before any change to the system"
else
  ask "Install Docker (from Docker's repository), restic, age and the platform's systemd units on this host?" || die "stopped before any change to the system"
fi
# Timers stay off until the state repository is configured (--finish): the runbook's order.
PAAS_MODE=production PAAS_ENABLE_TIMERS=0 PAAS_ENABLE_CONSOLE=1 PAAS_MANAGE_UFW=$MANAGE_UFW "$HERE/host/bootstrap.sh"
not_started
if ((!MANAGE_UFW)); then
  say "  note  --no-harden: add this rule yourself so containers cannot reach the host's services:"
  say "        ufw insert 1 deny from 172.30.0.0/16 to any comment 'containers -> host'"
  say "        and, above it, for apps with an egress list (docs/egress.md):"
  say "        ufw insert 1 allow in from 172.30.0.0/16 to 169.254.53.53 port 15353"
fi

# Releases are trusted from here on by the keys this checkout lists (release-signers): an upgrade verifies the
# next release against this copy, never against keys the new release brings along.
if [[ ! -e /etc/paas/release_signers ]] && grep -qvE '^[[:space:]]*(#|$)' "$HERE/release-signers" 2>/dev/null; then
  install -m 0644 "$HERE/release-signers" /etc/paas/release_signers
  say "  trusted release keys: /etc/paas/release_signers (from release-signers)"
fi
if git -C "$HERE" rev-parse --git-dir >/dev/null 2>&1; then     # where this installation came from (pctl version)
  commit=$(git -C "$HERE" rev-parse HEAD)
  python3 -I -c 'import json, os, sys, tempfile, datetime   # a fresh name, then a rename: never through a link (R9-4)
d = json.dumps({"checkout": sys.argv[1], "commit": sys.argv[2], "release": sys.argv[3], "version": sys.argv[4],
                "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, indent=1)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(sys.argv[5]), prefix=".install.")
with os.fdopen(fd, "w") as f:
    f.write(d)
os.chmod(tmp, 0o644)
os.replace(tmp, sys.argv[5])' \
    "$HERE" "$commit" "$(git -C "$HERE" describe --tags --exact-match HEAD 2>/dev/null || echo "${commit:0:12}")" \
    "$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$HERE/pctl/pctl.py" | head -1)" /var/lib/paas/install.json || true
fi
# the console broker's entries on that record, a new file made after bootstrap set them: last of root's writes
ba=$(/usr/local/sbin/pctl broker-access apply 2>&1) || say "  warn  the console broker's access was not set: $ba"

if ((TRIAL)); then
  step "Desired state on this server, automation, direct HTTPS"
  /usr/local/sbin/pctl setup --apply
  automation_on
  /usr/local/sbin/pctl ingress --apply ${TRIAL_CA:+--ca "$TRIAL_CA"}
  step "A first app"
  /usr/local/sbin/pctl catalog launch welcome
  url=https://welcome.$DOMAIN/; code=""
  for _ in $(seq 1 90); do
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 20 --resolve "welcome.$DOMAIN:443:127.0.0.1" "$url" || true)
    [[ $code == 200 ]] && break
    sleep 1
  done
  [[ $code == 200 ]] || die "the platform is installed, but the first app does not answer at $url ($code): pctl explain welcome production, and pctl ingress --check"
  /usr/local/sbin/pctl version || true
  your_role
  REFUSED=$(forwards_nothing)
  cat <<EOF

$PRODUCT_NAME runs and serves its first app, $SECONDS seconds after you started this:
     $url

$CONSOLE_NAME (the console), from your computer:
     ssh -L 7070:127.0.0.1:7070 root@$ADDRESS      then, in that session:   pctl console     (prints a one-time link)$REFUSED
Your own app: Launch in $CONSOLE_NAME, with your repository's address. It gets a name below $DOMAIN too.
What comes next, at any time:   pctl guide
A domain of your own ends the trial:   sudo pctl setup --domain <your domain>
Remove it again:   sudo host/uninstall.sh
EOF
  exit 0
fi

REFUSED=$(forwards_nothing)
step "Installed"
/usr/local/sbin/pctl version || true
your_role
kept_data "$HERE" /etc/paas /var/lib/paas || cat <<EOF

$PRODUCT_NAME is installed. Nothing is deployed yet and automation is still off.

1. Open $CONSOLE_NAME (the console). It listens on this server's loopback only, so forward it from your computer:
     ssh -L 7070:127.0.0.1:7070 root@<this server>$REFUSED
   then, in that session:   pctl console        (prints a one-time link)
2. Ask what comes next, at any time:   pctl guide
   It lists what is set up and the one next step: where desired state lives, how visitors reach your apps
   (a Cloudflare Tunnel, or direct HTTPS with \`sudo pctl ingress\`), automation, a first app, backups.
     pctl readiness           the stricter list: what production still lacks
     pctl doctor              anything that needs attention, with the reason and the next step
3. When the state repository is set, switch automation on:
     cd $HERE && sudo ./install.sh --finish

Upgrade later:                sudo ./install.sh --upgrade   (newest signed release; goes back by itself if it fails)
Remove it again:              sudo host/uninstall.sh        (shows what goes, asks, keeps your data unless --purge-data)
EOF
