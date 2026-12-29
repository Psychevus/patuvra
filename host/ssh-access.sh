#!/usr/bin/env bash
# Patuvra Phase 1b: key-based SSH for the owner (root) and the AI operations account (patuvra-agent).
#
#   check-key FILE.pub                 validate one public key (no changes; no root needed)
#   install-keys ADMIN.pub [AGENT.pub] ADDITIVE: owner key -> root; optional agent key -> root-owned file +
#                                      limits for the agent's sessions. Password login is NOT changed.
#   password-clients [DAYS]            who would be locked out: user@address pairs whose latest login in the
#                                      last DAYS (default 14) used a password, not a key (no changes)
#   disable-passwords [MINUTES] [--despite-password-clients]
#                                      OWNER REQUEST ONLY (ADR-0009): key-only login, root prohibit-password.
#                                      Refuses while password-clients is not empty (e.g. an agent or IDE's SSH
#                                      connection still using the password). Reverts after MINUTES (default 15)
#                                      unless 'confirm' follows a root key login.
#   confirm                            cancel the automatic revert (requires a root key login since stage B)
#   revert-passwords                   password login back on (removes the stage B drop-in)
#   revoke-agent                       kill switch: remove every agent key (open agent sessions: see runbook)
#   status                             keys, effective settings, advertised methods, pending revert
#
# Every change: backup first (host/backup-config.sh), `sshd -t` before reload, reload (never restart),
# existing sessions untouched. Runbook: docs/runbooks/ssh-access.md
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
REPO_DIR=$(cd "$(dirname "$0")/.." && pwd)
D=${SSHD_DROPIN_DIR:-/etc/ssh/sshd_config.d}
AGENT=patuvra-agent
KEYDIR=/etc/ssh/patuvra
AGENT_KEYS=$KEYDIR/$AGENT.keys
ROOT_KEYS=/root/.ssh/authorized_keys
AUTH_DROPIN=$D/01-patuvra-auth.conf
AGENT_DROPIN=$D/10-patuvra-agent.conf
REVERT=patuvra-ssh-revert
MARK=${SSH_STAGEB_MARK:-/run/patuvra-ssh-stageb.since}
AGENT_OPTS='no-agent-forwarding,no-X11-forwarding,no-user-rc'
KEYRE='^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-rsa) [A-Za-z0-9+/]+={0,3}( .*)?$'

die() { echo "error: $*" >&2; exit 1; }
say() { echo "==> $*"; }
need_root() { [[ $EUID -eq 0 ]] || die "run as root"; }

# prints "type base64 comment" (comment reduced to safe characters) or dies
norm_key() {
  local f=$1 line n info bits type
  [[ -f $f && -r $f ]] || die "$f: not found"
  grep -q 'PRIVATE KEY' "$f" && die "$f is a PRIVATE key. Send only the .pub file; keep the private key on your machine."
  n=$(grep -cEv '^[[:space:]]*(#|$)' "$f" || true)
  [[ $n == 1 ]] || die "$f: expected exactly one key line, found $n"
  line=$(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr -d '\r')
  [[ $line =~ $KEYRE ]] || die "$f: not an OpenSSH public key line (options or unknown type?)"
  info=$(ssh-keygen -lf /dev/stdin <<<"$line" 2>/dev/null) || die "$f: ssh-keygen rejects this key"
  bits=${info%% *}; type=${info##* }
  [[ $type != "(RSA)" ]] || (( bits >= 3072 )) || die "$f: RSA key has $bits bits; use ed25519 (or RSA >= 3072)"
  read -r t k c <<<"$line"
  c=$(tr ' ' '-' <<<"${c:-}" | tr -cd 'A-Za-z0-9@._+-' | cut -c1-64)
  echo "$t $k${c:+ $c}"
}
fp() { ssh-keygen -lf /dev/stdin <<<"$1" | awk '{print $2" "$NF}'; }

reload_sshd() {
  sshd -t || return 1
  if systemctl is-active -q ssh.service; then systemctl reload ssh.service; fi
}

advertised() {  # what the server offers to a client that has no credentials
  local out
  out=$(ssh -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 "$1@127.0.0.1" 2>&1 || true)
  grep -o 'Permission denied ([^)]*)' <<<"$out" || echo "unknown"
}

effective() { sshd -T -C "user=$1,host=check,addr=203.0.113.1" | grep -E "^($2) " | tr '\n' ' '; echo; }

backup() { local b; b=$("$REPO_DIR/host/backup-config.sh" "$1"); tar -C / -czf "$b/root-ssh.tar.gz" root/.ssh; echo "$b"; }

cmd_check_key() { local k; k=$(norm_key "$1"); echo "ok: $(fp "$k")"; }

# user@address whose latest accepted login in the window used a password (or keyboard-interactive)
# rather than a key: key-only mode would lock that client out at its next connection.
# Output: "user@address password_logins last_password_epoch last_key_epoch(0=never)"
password_clients() {
  journalctl -u ssh.service --since "-${1:-14} days" --no-pager -o short-unix 2>/dev/null | awk '
    / Accepted [^ ]+ for [^ ]+ from [^ ]+ port / {
      for (i = 1; i <= NF; i++) if ($i == "Accepted") break
      m = $(i+1); k = $(i+3) "@" $(i+5); t = $1 + 0          # microseconds: a key and a password login can share a second
      if (m == "publickey") key[k] = t; else { pw[k] = t; n[k]++ }
    }
    END { for (k in pw) if (pw[k] > key[k] + 0) printf "%s %d %d %d\n", k, n[k], pw[k], key[k] + 0 }' | sort
}

show_password_clients() {  # human table on stdout; returns 1 when there are any
  local rows; rows=$(password_clients "${1:-14}")
  [[ -z $rows ]] && { echo "  none: every client's latest login used a key"; return 0; }
  while read -r who n lp lk; do
    printf '  %-34s %3s password login(s), last %s; key: %s\n' "$who" "$n" "$(date -u -d "@$lp" '+%F %H:%M UTC')" \
      "$( ((lk)) && date -u -d "@$lk" '+%F %H:%M UTC' || echo never)"
  done <<<"$rows"
  return 1
}

cmd_password_clients() {
  need_root
  local days=${1:-14}
  [[ $days =~ ^[0-9]+$ ]] && (( days >= 1 && days <= 90 )) || die "DAYS must be 1..90"
  echo "clients whose latest login (last $days days) used a password:"
  show_password_clients "$days" && return 0
  cat <<EOF

Key-only mode would lock each of these out at its next connection, for example an agent's or an
IDE's SSH connection after a reboot or a network drop. Point each one at your key (its SSH
connection settings, or IdentityFile in ~/.ssh/config on that computer), connect once, and check
again: the client then disappears from this list.
EOF
  return 1
}

cmd_install_keys() {
  need_root
  local admin agent=""
  admin=$(norm_key "$1")
  if [[ -n ${2:-} ]]; then
    agent=$(norm_key "$2")
    [[ $(cut -d' ' -f2 <<<"$admin") != $(cut -d' ' -f2 <<<"$agent") ]] \
      || die "admin and agent must be two different keys (the agent key is revoked separately)"
    id "$AGENT" >/dev/null 2>&1 || die "$AGENT account missing (run host/bootstrap.sh first)"
  fi
  say "backup: $(backup pre-ssh-keys)"

  install -d -o root -g root -m 0700 /root/.ssh
  touch "$ROOT_KEYS"; chmod 0600 "$ROOT_KEYS"
  if grep -qF "$(cut -d' ' -f2 <<<"$admin")" "$ROOT_KEYS"; then say "owner key already present for root"
  else echo "$admin" >> "$ROOT_KEYS"; say "owner key added for root: $(fp "$admin")"; fi

  if [[ -z $agent ]]; then
    say "verified: owner key installed; password login and every other SSH setting unchanged"
    printf '\nTest from YOUR computer (keep this session open):  ssh -i ~/.ssh/patuvra_admin root@<server> true\n'
    return 0
  fi
  install -d -o root -g root -m 0755 "$KEYDIR"
  local tmp; tmp=$(mktemp "$KEYDIR/.keys.XXXXXX")
  echo "$AGENT_OPTS $agent" > "$tmp"; chmod 0644 "$tmp"; mv -f "$tmp" "$AGENT_KEYS"
  say "agent key installed (root-owned, read-only for the agent): $(fp "$agent")"

  install -o root -g root -m 0600 "$REPO_DIR/host/files/ssh/10-patuvra-agent.conf" "$AGENT_DROPIN"
  if ! reload_sshd; then rm -f "$AGENT_DROPIN"; reload_sshd || true; die "sshd -t failed; agent limits removed, nothing else changed"; fi

  local e; e=$(effective "$AGENT" 'authorizedkeysfile|authenticationmethods|allowagentforwarding|permitlisten')
  [[ $e == *"authorizedkeysfile $KEYDIR/%u.keys"* && $e == *"authenticationmethods publickey"* && $e == *"allowagentforwarding no"* ]] \
    || die "effective agent settings unexpected: $e"
  if su -s /bin/sh "$AGENT" -c "test -w '$AGENT_KEYS' || test -w '$KEYDIR'"; then die "agent can modify its own keys"; fi
  say "verified: agent session limits active, agent cannot change its keys; password login unchanged"
  cat <<EOF

Next (from YOUR computer, keep the current session open):
  ssh -i ~/.ssh/patuvra_admin root@<server>            # must log in without a password prompt
  ssh -i ~/.ssh/patuvra_agent $AGENT@<server> 'sudo -n pctl status'
Then: $0 disable-passwords
EOF
}

cmd_disable_passwords() {
  need_root
  local min=15 despite="" a
  for a in "$@"; do case $a in --despite-password-clients) despite=1 ;; *) min=$a ;; esac; done
  [[ $min =~ ^[0-9]+$ ]] && (( min >= 5 && min <= 120 )) || die "MINUTES must be 5..120"
  ssh-keygen -lf "$ROOT_KEYS" >/dev/null 2>&1 || die "root has no valid authorized key: this would lock the owner out"
  systemctl is-active -q "$REVERT.timer" && die "an automatic revert is already pending ($0 status)"
  if [[ -n $(password_clients 14) ]]; then
    echo "clients whose latest login (last 14 days) used a password:" >&2
    show_password_clients 14 >&2 || true
    [[ -n $despite ]] || die "refusing: these would be locked out at their next connection; switch them to the key and connect once ($0 password-clients), or add --despite-password-clients"
    echo "warning: continuing despite password clients (--despite-password-clients)" >&2
  fi
  [[ $(passwd -S root | awk '{print $2}') == P ]] || echo "warning: root has no usable password; provider console login would not work" >&2
  say "backup: $(backup pre-ssh-keyonly)"

  install -o root -g root -m 0600 "$REPO_DIR/host/files/ssh/01-patuvra-auth.conf" "$AUTH_DROPIN"
  sshd -t || { rm -f "$AUTH_DROPIN"; die "sshd -t failed; nothing changed"; }
  date +%s > "$MARK"
  systemd-run --quiet --unit="$REVERT" --on-active="${min}m" --timer-property=AccuracySec=1s \
    /bin/sh -c "rm -f '$AUTH_DROPIN' && /usr/sbin/sshd -t && { systemctl is-active -q ssh.service && systemctl reload ssh.service; true; } \
                && logger -t patuvra 'ssh: key-only login reverted automatically (not confirmed)'"
  reload_sshd || { rm -f "$AUTH_DROPIN"; systemctl stop "$REVERT.timer" || true; die "reload failed; reverted"; }

  local adv; adv=$(advertised root)
  [[ $adv == "Permission denied (publickey)" ]] || say "warning: server still advertises: $adv"
  say "key-only login active: $adv"
  say "automatic revert in $min minutes unless confirmed"
  cat <<EOF

Now, from YOUR computer, open a NEW connection with your key:  ssh -i ~/.ssh/patuvra_admin root@<server>
In that session run:  $0 confirm
If you cannot get in, do nothing: password login comes back in $min minutes.
EOF
}

cmd_confirm() {
  need_root
  systemctl is-active -q "$REVERT.timer" || die "no automatic revert pending"
  local since; since=$(cat "$MARK" 2>/dev/null || echo 0)
  if ! grep -q 'Accepted publickey for root ' <<<"$(journalctl -u ssh.service --since "@$since" --no-pager -o cat 2>/dev/null)"; then
    [[ ${1:-} == --force ]] || die "no key login as root since key-only mode started; log in with your key first (or --force)"
  fi
  systemctl stop "$REVERT.timer"; rm -f "$MARK"
  say "confirmed: key-only SSH is permanent (undo: $0 revert-passwords)"
  if [[ -n $(password_clients 14) ]]; then
    echo "warning: these clients last logged in with a password and cannot reconnect until they use a key:" >&2
    show_password_clients 14 >&2 || true
  fi
}

cmd_revert_passwords() {
  need_root
  rm -f "$AUTH_DROPIN"; systemctl stop "$REVERT.timer" 2>/dev/null || true; rm -f "$MARK"
  reload_sshd || die "sshd -t failed after removing $AUTH_DROPIN"
  say "password login restored: $(advertised root)"
}

cmd_revoke_agent() {
  need_root
  [[ -f $AGENT_KEYS ]] && : > "$AGENT_KEYS"
  say "agent keys removed; new agent logins are refused"
  say "open agent sessions: pkill -u $AGENT   (ends them now)"
}

cmd_status() {
  echo "root keys:";  { ssh-keygen -lf "$ROOT_KEYS" 2>/dev/null || echo "none"; } | sed 's/^/  /'
  echo "agent keys:"; { ssh-keygen -lf "$AGENT_KEYS" 2>/dev/null || echo "none"; } | sed 's/^/  /'
  echo "drop-ins:";   for f in "$AUTH_DROPIN" "$AGENT_DROPIN"; do printf '  %-45s %s\n' "$f" "$([[ -f $f ]] && echo present || echo absent)"; done
  echo "root:  $(effective root 'passwordauthentication|permitrootlogin')"
  echo "agent: $(effective "$AGENT" 'authenticationmethods|authorizedkeysfile|allowagentforwarding')"
  echo "advertised to clients: $(advertised root)"
  if systemctl is-active -q "$REVERT.timer"; then
    echo "automatic revert PENDING: $(systemctl show "$REVERT.timer" -p NextElapseUSecRealtime --value)"
  else echo "automatic revert: none pending"; fi
  echo "clients whose latest login (14 days) used a password:"; show_password_clients 14 || true
}

case ${1:-} in
  check-key)         [[ $# == 2 ]] || die "usage: $0 check-key FILE.pub"; cmd_check_key "$2" ;;
  install-keys)      [[ $# == 2 || $# == 3 ]] || die "usage: $0 install-keys ADMIN.pub [AGENT.pub]"; cmd_install_keys "$2" "${3:-}" ;;
  password-clients)  cmd_password_clients "${2:-14}" ;;
  disable-passwords) shift; cmd_disable_passwords "$@" ;;
  confirm)           cmd_confirm "${2:-}" ;;
  revert-passwords)  cmd_revert_passwords ;;
  revoke-agent)      cmd_revoke_agent ;;
  status)            need_root; cmd_status ;;
  *) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
