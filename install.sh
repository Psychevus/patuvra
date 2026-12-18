#!/usr/bin/env bash
# One-command installer: checks the host, offers to close its firewall gaps, installs the platform and
# opens the console. It wraps host/preflight.sh and host/bootstrap.sh; it adds no logic of its own to either.
#
#   git clone https://github.com/Psychevus/patuvra platform && cd platform
#   sudo ./install.sh --domain example.com          # install (asks before each change to the host)
#   sudo ./install.sh --check                       # read-only: would this host pass? changes nothing
#   sudo ./install.sh --finish                      # after the state repository is set: switch automation on
#   sudo ./install.sh --upgrade                     # to the newest signed release (docs/upgrade.md)
#
# Options:
#   --domain NAME     your domain (a zone you control); written to /etc/paas/platform.toml on first install
#   --name TEXT       how this installation names itself in the console (default: the host name)
#   --yes             answer yes to every question (unattended installs)
#   --no-harden       never touch ufw or fail2ban; the preflight then requires that you set them up yourself
#   --check           preflight only
#   --finish          enable the timers (reconcile, watchdog, metrics, backup, audit, maintenance, vault)
#   --print-config    print the configuration that would be written and exit (no root needed, changes nothing)
#   --upgrade         upgrade to the newest release tag, verified against the release keys trusted at install
#                     (--to vX.Y.Z for a given release; --unsigned for a commit you vouch for yourself)
#                     (--from COMMIT when the installation runs code from another tree: docs/upgrade.md)
#   -h, --help        this text
#
# Safe to re-run: every step is idempotent and an existing /etc/paas/platform.toml is never rewritten.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
DOMAIN=""; NAME=""; YES=0; HARDEN=1; MODE=install
CONF=/etc/paas/platform.toml
TEMPLATE="$HERE/host/files/platform.production.toml"

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die()  { printf 'install: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,23p' "${BASH_SOURCE[0]:-$0}" | sed -E 's/^# ?//'; }

while (($#)); do
  case $1 in
    --domain) [[ $# -ge 2 ]] || die "--domain needs a value"; DOMAIN=$2; shift ;;
    --domain=*) DOMAIN=${1#*=} ;;
    --name) [[ $# -ge 2 ]] || die "--name needs a value"; NAME=$2; shift ;;
    --name=*) NAME=${1#*=} ;;
    --yes|-y) YES=1 ;;
    --no-harden) HARDEN=0 ;;
    --check) MODE=check ;;
    --finish) MODE=finish ;;
    --print-config) MODE=print ;;
    --upgrade) shift; ((YES)) && set -- --yes "$@"; exec "$HERE/host/upgrade.sh" "$@" ;;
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
if [[ -n $NAME ]]; then
  [[ ${#NAME} -le 60 && $NAME != *'"'* && $NAME != *'\'* && $NAME != *$'\n'* ]] || die "--name: at most 60 characters, no quotes or backslashes"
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
  local domain=${DOMAIN:-example.com} name=${NAME:-}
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
[[ $(uname -m) == x86_64 ]] || die "x86_64 is the supported architecture (found $(uname -m)): the pinned restic and age builds are amd64"

ask() {   # ask "question" -> 0 for yes. Unattended runs need --yes: a closed stdin never means consent.
  ((YES)) && return 0
  [[ -t 0 ]] || die "$1 - answer needed: run in a terminal, or pass --yes"
  local a; read -r -p "$1 [y/N] " a; [[ $a == y || $a == Y || $a == yes ]]
}

PRODUCT_NAME=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import product; print(product.PRODUCT["name"])' "$HERE/pctl")
CONSOLE_NAME=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import product; print(product.PRODUCT["console"])' "$HERE/pctl")

# ------------------------------------------------------------------ finish
if [[ $MODE == finish ]]; then
  [[ -f $CONF ]] || die "$CONF does not exist: run the install first"
  grep -qE '^domain = "example\.com"' "$CONF" && die "the platform domain is still example.com: put yours in $CONF (domain = \"your-domain.tld\"), then run this again"
  grep -qE '^repo_url = ".*[:/]OWNER/' "$CONF" && die "desired state has no repository yet. Set it up first:  sudo pctl setup   (shows the plan; then --apply)"
  step "Switching automation on"
  PAAS_MODE=production PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 PAAS_MANAGE_UFW=0 "$HERE/host/bootstrap.sh"
  say; /usr/local/sbin/pctl status || true
  exit 0
fi

# ---------------------------------------------------- firewall prerequisites
# The preflight insists on an active ufw that allows SSH and on fail2ban, because the platform assumes a host
# that is already closed. A fresh server often has neither, so offer to set them up - never silently.
harden() {
  local need_ufw=0 need_f2b=0
  ufw status 2>/dev/null | grep -q "Status: active" || need_ufw=1
  systemctl is-active -q fail2ban 2>/dev/null || need_f2b=1
  ((need_ufw || need_f2b)) || return 0
  if ((!HARDEN)); then say "  note  firewall prerequisites missing and --no-harden given: the preflight will report them"; return 0; fi
  # Enabling a firewall on a remote host can cut the session that runs this: allow exactly the ports sshd uses.
  local ports port; ports=$(ssh_ports)
  for port in $ports; do
    listening_on "$port" || die "sshd is configured for port $port but nothing listens there. Fix SSH first, or set up ufw yourself and re-run with --no-harden"
  done
  if ((need_ufw)); then
    ask "ufw is not active. Enable it now, allowing only SSH (${ports// /, }/tcp) in and everything out?" || die "stopped: the firewall is a prerequisite (or re-run with --no-harden)"
    export DEBIAN_FRONTEND=noninteractive
    command -v ufw >/dev/null || { apt-get update -qq; apt-get install -y -qq --no-install-recommends ufw >/dev/null; }
    ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
    for port in $ports; do ufw allow "$port/tcp" comment SSH >/dev/null; done   # the rules exist before the firewall goes up
    ufw --force enable >/dev/null
    say "  done  ufw enabled (SSH ${ports// /, }/tcp in, all out)"
  else
    for port in $ports; do
      ufw_allows "$port" || { ask "ufw is active but has no rule for SSH ($port/tcp). Add it?" && ufw allow "$port/tcp" comment SSH >/dev/null; }
    done
  fi
  if ((need_f2b)); then
    ask "fail2ban is not running. Install and start it (bans addresses that keep failing SSH logins)?" || die "stopped: fail2ban is a prerequisite (or re-run with --no-harden)"
    export DEBIAN_FRONTEND=noninteractive
    # Debian 12 logs to the journal only (no /var/log/auth.log), and fail2ban's default sshd jail then finds nothing
    # to read and does not start: read the journal instead. Written before the package, whose first start would
    # otherwise fail once.
    if [[ ! -e /var/log/auth.log ]]; then
      dpkg-query -W -f='${Status}' python3-systemd 2>/dev/null | grep -q "install ok installed" \
        || { apt-get update -qq; apt-get install -y -qq --no-install-recommends python3-systemd >/dev/null; }
      mkdir -p /etc/fail2ban/jail.d
      printf '# %s\n[sshd]\nenabled = true\nbackend = systemd\n' "written by install.sh: this host logs to the journal only" \
        > /etc/fail2ban/jail.d/paas-sshd-journal.conf
    fi
    command -v fail2ban-client >/dev/null || { apt-get update -qq; apt-get install -y -qq --no-install-recommends fail2ban >/dev/null; }
    systemctl enable -q fail2ban; systemctl restart fail2ban
    say "  done  fail2ban running"
  fi
}

step "Checking this host"
if [[ $MODE != check ]]; then harden; fi
PLAN=0; [[ $MODE == check ]] && ((HARDEN)) && PLAN=1
if ! PAAS_PREFLIGHT_INSTALLER=$PLAN "$HERE/host/preflight.sh"; then
  say
  say "The host did not pass. Fix the lines marked FAIL above and run this again; nothing was installed."
  say "Common fixes:  clock -> timedatectl set-ntp true   |   busy package manager -> wait for unattended-upgrades"
  exit 1
fi
[[ $MODE == check ]] && { say; say "This host is ready (lines marked todo are set up by the installer, after asking). Install with: sudo ./install.sh --domain <your domain>"; exit 0; }

# ------------------------------------------------------------- configuration
step "Configuration"
if [[ -f $CONF ]]; then
  say "  kept  $CONF (already exists; never rewritten)"
else
  [[ -n $DOMAIN ]] || {
    [[ -t 0 && $YES == 0 ]] || die "--domain is required for a first install"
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
if ((!MANAGE_UFW)); then
  say "  note  --no-harden: add this rule yourself so containers cannot reach the host's services:"
  say "        ufw insert 1 deny from 172.30.0.0/16 to any comment 'containers -> host'"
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
# the console broker's entries on that record, a new file made after bootstrap set them (R11-46): last of root's writes
ba=$(/usr/local/sbin/pctl broker-access apply 2>&1) || say "  warn  the console broker's access was not set: $ba"

step "Installed"
/usr/local/sbin/pctl version || true
cat <<EOF

$PRODUCT_NAME is installed. Nothing is deployed yet and automation is still off.

1. Open $CONSOLE_NAME (the console). It listens on this server's loopback only, so forward it from your computer:
     ssh -L 7070:127.0.0.1:7070 root@<this server>
   then, in that session:   pctl console        (prints a one-time link)
2. Ask what comes next, at any time:   pctl guide
   It lists what is set up and the one next step: where desired state lives, how visitors reach your apps
   (a Cloudflare Tunnel, or direct HTTPS with `sudo pctl ingress`), automation, a first app, backups.
     pctl readiness           the stricter list: what production still lacks
     pctl doctor              anything that needs attention, with the reason and the next step
3. When the state repository is set, switch automation on:
     cd $HERE && sudo ./install.sh --finish

Upgrade later:                sudo ./install.sh --upgrade   (newest signed release; goes back by itself if it fails)
Remove everything again:      sudo host/uninstall.sh        (keeps your data unless --purge-data)
EOF
