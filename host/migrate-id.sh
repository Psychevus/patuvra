#!/usr/bin/env bash
# Move an existing installation from one install-path identifier to another (pctl/product.py PRODUCT["id"]),
# for example an installation made under a working name before the product had its public one.
#
#   sudo host/migrate-id.sh OLD [NEW]            # shows what would change; changes nothing
#   sudo host/migrate-id.sh OLD [NEW] --apply    # does it; a copy of every file it touches is kept first
#   sudo host/migrate-id.sh OLD [NEW] --back     # the same move in the other direction (NEW back to OLD)
#
# NEW defaults to the identifier of this checkout. What carries the identifier, and what moves:
#   /usr/local/lib/<id>, /usr/local/share/<id>        the control plane (pctl's symlinks follow)
#   systemd units under /etc/systemd/system/paas-*   paths into those folders
#   <id>-agent                                        the AI operations account: name, group, home folder
#   /etc/ssh/<id>/<id>-agent.keys                     its keys (sshd reads them by user name)
#   /etc/ssh/sshd_config.d/01-<id>-auth.conf          key-only login; 10-<id>-agent.conf, the account's limits
#   /etc/sudoers.d/<id>                               the role-based pctl rule
#   /etc/audit/rules.d/50-<id>.rules                  the control plane's audit watches
# Runtime names (paas-* units, labels, /etc/paas, /var/lib/paas) carry no brand and do not change. Apps keep
# running throughout. sshd and sudo are checked (sshd -t, visudo -c) before they are used; on a failed check
# the files are put back and nothing else is done. Root's own login does not depend on anything moved here.
#
# Run it before `./install.sh --upgrade` of a release with the new identifier (docs/upgrade.md).
set -euo pipefail

# PAAS_MIGRATE_ROOT exists for tests (tests/unit/test_migrate_id.py): every path below sits under it
R=${PAAS_MIGRATE_ROOT:-}
VAR=${PAAS_VAR:-$R/var/lib/paas}
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
say()  { printf '%s\n' "$*"; }
die()  { printf 'migrate-id: %s\n' "$*" >&2; exit 1; }

OLD=""; NEW=""; MODE=plan; BACK=0
for a in "$@"; do
  case $a in
    --apply) MODE=apply ;;
    --back) BACK=1 ;;
    -h|--help) sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $a" ;;
    *) if [[ -z $OLD ]]; then OLD=$a; elif [[ -z $NEW ]]; then NEW=$a; else die "too many arguments"; fi ;;
  esac
done
[[ -n $OLD ]] || die "usage: migrate-id.sh OLD [NEW] [--apply] [--back]"
if [[ -z $NEW ]]; then
  NEW=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import product; print(product.PRODUCT["id"])' "$HERE/pctl")
fi
for v in "$OLD" "$NEW"; do [[ $v =~ ^[a-z][a-z0-9-]{1,30}$ ]] || die "not an identifier: $v"; done
[[ $OLD != "$NEW" ]] || die "OLD and NEW are the same ($OLD)"
((BACK)) && { t=$OLD; OLD=$NEW; NEW=$t; }
[[ -n $R || $(id -u) == 0 ]] || die "run it as root (sudo)"

LIB=$R/usr/local/lib; SHARE=$R/usr/local/share; SBIN=$R/usr/local/sbin; UNITS=$R/etc/systemd/system
SSHD=$R/etc/ssh/sshd_config.d; SUDOERS=$R/etc/sudoers.d; AUDIT=$R/etc/audit/rules.d
OA=$OLD-agent; NA=$NEW-agent

# ------------------------------------------------------------------------------------------------ plan
plan=()          # one line per change, in the order they are made
add() { plan+=("$*"); }
[[ -e $LIB/$NEW && -e $LIB/$OLD ]] && die "both $LIB/$OLD and $LIB/$NEW exist: an earlier run stopped half way? Check them, keep one."
[[ -d $LIB/$OLD ]] && add "move   $LIB/$OLD -> $LIB/$NEW"
[[ -d $SHARE/$OLD && ! -e $SHARE/$NEW ]] && add "move   $SHARE/$OLD -> $SHARE/$NEW"
links=()
for l in "$SBIN"/*; do
  [[ -L $l ]] || continue
  t=$(readlink "$l"); [[ $t == "/usr/local/lib/$OLD/"* ]] || continue
  links+=("$l"); add "link   $l -> /usr/local/lib/$NEW/${t#/usr/local/lib/"$OLD"/}"
done
units=()
for u in "$UNITS"/paas-*; do
  [[ -f $u && ! -L $u ]] || continue
  grep -qE "/usr/local/(lib|share)/$OLD/" "$u" && { units+=("$u"); add "edit   $u (paths)"; }
done
has_user() { if [[ -n $R ]]; then grep -q "^$1:" "$R/etc/passwd" 2>/dev/null; else id "$1" >/dev/null 2>&1; fi; }
user=0
if has_user "$OA"; then
  has_user "$NA" && die "both accounts $OA and $NA exist: remove the one that is not in use first"
  user=1; add "user   $OA -> $NA (group and home /var/lib/$NA follow)"
fi
[[ -d $R/etc/ssh/$OLD ]] && add "move   $R/etc/ssh/$OLD -> $R/etc/ssh/$NEW (keys file $OA.keys -> $NA.keys)"
[[ -f $SSHD/01-$OLD-auth.conf ]] && add "move   $SSHD/01-$OLD-auth.conf -> 01-$NEW-auth.conf"
[[ -f $SSHD/10-$OLD-agent.conf ]] && add "move   $SSHD/10-$OLD-agent.conf -> 10-$NEW-agent.conf (user and keys path)"
[[ -f $SUDOERS/$OLD ]] && add "move   $SUDOERS/$OLD -> $SUDOERS/$NEW"
[[ -f $AUDIT/50-$OLD.rules ]] && add "move   $AUDIT/50-$OLD.rules -> 50-$NEW.rules (paths and key)"

say "Install identifier: $OLD -> $NEW"
if ((${#plan[@]} == 0)); then say "Nothing carries \"$OLD\": nothing to do."; exit 0; fi
for p in "${plan[@]}"; do say "  $p"; done
if [[ $MODE == plan ]]; then
  say ""; say "Nothing was changed. Run again with --apply to make these changes."; exit 0
fi

# ------------------------------------------------------------------------------------------------ apply
if [[ -z $R ]]; then
  if ((user)) && pgrep -u "$OA" >/dev/null 2>&1; then
    # a closed SSH session leaves the account's own systemd (systemd --user, sd-pam) behind for a while: that is
    # ended here; anything else means someone or something is working as this account right now
    others() { pgrep -u "$OA" -a | grep -vE '/systemd --user$|\(sd-pam\)$' || true; }
    for _ in $(seq 1 10); do [[ -z $(others) ]] && break; sleep 2; done
    busy=$(others)
    [[ -z $busy ]] || die "$OA is in use (an open session?): end it first. Its processes: $(tr '\n' ';' <<<"$busy" | head -c 300)"
    loginctl terminate-user "$OA" >/dev/null 2>&1 || pkill -u "$OA" || true
    for _ in $(seq 1 10); do pgrep -u "$OA" >/dev/null 2>&1 || break; sleep 1; done
    pgrep -u "$OA" >/dev/null 2>&1 && die "$OA still has processes after its session ended: $(pgrep -u "$OA" -a | head -c 300)"
    say "  ended the leftover session processes of $OA"
  fi
  systemctl is-active --quiet paas-build.service 2>/dev/null && die "a build is running: wait until it ends"
fi
# the copy goes beside the state tree, in a directory only root writes: /var/lib/paas is the console broker's to
# write, and up to 0.21.0 a link planted at upgrades/ or at the predictable file name made this tar overwrite any
# file as root (R9-4)
KEEP=$(dirname "$VAR")/paas-upgrades
[[ -L $KEEP ]] && die "$KEEP is a symbolic link: refusing to keep the copy there"
install -d -m 0700 "$KEEP" && chmod 0700 "$KEEP"
keep=$KEEP/$(date -u +%Y%m%dT%H%M%SZ)-migrate-id-$OLD-$NEW.tgz
[[ -e $keep || -L $keep ]] && die "$keep exists already: run it again in a second"
saved=()
for f in "$UNITS"/paas-* "$R/etc/ssh/$OLD" "$SSHD/01-$OLD-auth.conf" "$SSHD/10-$OLD-agent.conf" "$SUDOERS/$OLD" "$AUDIT/50-$OLD.rules" "${links[@]}"; do
  [[ -e $f || -L $f ]] && saved+=("${f#"$R"/}")
done
((${#saved[@]})) || saved=("${KEEP#"$R"/}")      # tar keeps nothing empty
(umask 077; tar -C "${R:-/}" -czf "$keep" "${saved[@]}")
say "  kept  $keep"

# the control plane: folders, then the links and units that point into them
[[ -d $LIB/$OLD ]] && mv "$LIB/$OLD" "$LIB/$NEW"
[[ -d $SHARE/$OLD && ! -e $SHARE/$NEW ]] && mv "$SHARE/$OLD" "$SHARE/$NEW"
for l in "${links[@]}"; do
  t=$(readlink "$l"); ln -sfn "/usr/local/lib/$NEW/${t#/usr/local/lib/"$OLD"/}" "$l"
done
for u in "${units[@]}"; do
  sed -i -E "s#/usr/local/(lib|share)/$OLD/#/usr/local/\\1/$NEW/#g" "$u"
done
((${#units[@]})) && [[ -z $R ]] && systemctl daemon-reload

# sudo: the new rule is checked and in place before the old one goes, so pctl's rule never disappears
if [[ -f $SUDOERS/$OLD ]]; then
  cp -p "$SUDOERS/$OLD" "$SUDOERS/.$NEW.tmp"
  if [[ -n $R ]] || visudo -cqf "$SUDOERS/.$NEW.tmp"; then
    mv "$SUDOERS/.$NEW.tmp" "$SUDOERS/$NEW"; rm -f "$SUDOERS/$OLD"
  else
    rm -f "$SUDOERS/.$NEW.tmp"; die "the sudoers rule did not pass visudo; it was left as it was ($SUDOERS/$OLD)"
  fi
fi

# SSH: account, keys and drop-ins together, then sshd -t; a failed check puts the files back
restore_ssh() {
  tar -C "${R:-/}" -xzf "$keep" $(printf '%s\n' "${saved[@]}" | grep -E '^etc/ssh/' || true)
  rm -f "$SSHD/01-$NEW-auth.conf" "$SSHD/10-$NEW-agent.conf"
  [[ -d $R/etc/ssh/$NEW && -d $R/etc/ssh/$OLD ]] && rm -rf "$R/etc/ssh/$NEW"
  if ((user)); then
    if [[ -z $R ]]; then usermod -l "$OA" -d "/var/lib/$OA" -m "$NA"; getent group "$NA" >/dev/null && groupmod -n "$OA" "$NA"
    else sed -i "s/^$NA:/$OA:/; s#/var/lib/$NA:#/var/lib/$OA:#" "$R/etc/passwd"; mv "$R/var/lib/$NA" "$R/var/lib/$OA" 2>/dev/null || true; fi
  fi
}
if ((user)); then
  if [[ -z $R ]]; then
    usermod -l "$NA" -d "/var/lib/$NA" -m "$OA"
    getent group "$OA" >/dev/null && groupmod -n "$NA" "$OA"
  else
    sed -i "s/^$OA:/$NA:/; s#/var/lib/$OA:#/var/lib/$NA:#" "$R/etc/passwd"; mv "$R/var/lib/$OA" "$R/var/lib/$NA" 2>/dev/null || true
  fi
fi
if [[ -d $R/etc/ssh/$OLD ]]; then
  mv "$R/etc/ssh/$OLD" "$R/etc/ssh/$NEW"
  [[ -f $R/etc/ssh/$NEW/$OA.keys ]] && mv "$R/etc/ssh/$NEW/$OA.keys" "$R/etc/ssh/$NEW/$NA.keys"
fi
[[ -f $SSHD/01-$OLD-auth.conf ]] && mv "$SSHD/01-$OLD-auth.conf" "$SSHD/01-$NEW-auth.conf"
if [[ -f $SSHD/10-$OLD-agent.conf ]]; then
  sed -e "s/\\b$OA\\b/$NA/g" -e "s#/etc/ssh/$OLD/#/etc/ssh/$NEW/#g" "$SSHD/10-$OLD-agent.conf" > "$SSHD/10-$NEW-agent.conf"
  chmod --reference="$SSHD/10-$OLD-agent.conf" "$SSHD/10-$NEW-agent.conf"; rm -f "$SSHD/10-$OLD-agent.conf"
fi
if [[ -z $R ]]; then
  err=$(mktemp)
  if ! sshd -t 2>"$err"; then
    restore_ssh; die "sshd -t failed after the move ($(head -c 300 "$err")); the SSH files and the account were put back"
  fi
  rm -f "$err"
  # a socket-activated sshd (ssh.socket) reads its configuration for each connection: nothing to reload
  if systemctl is-active -q ssh.service; then systemctl reload ssh.service
  elif systemctl is-active -q sshd.service; then systemctl reload sshd.service; fi
fi

# audit: same watches under the new paths and key
if [[ -f $AUDIT/50-$OLD.rules ]]; then
  sed -E -e "s#/usr/local/(lib|share)/$OLD/#/usr/local/\\1/$NEW/#g" -e "s/-k $OLD\$/-k $NEW/" "$AUDIT/50-$OLD.rules" > "$AUDIT/50-$NEW.rules"
  chmod --reference="$AUDIT/50-$OLD.rules" "$AUDIT/50-$NEW.rules"; rm -f "$AUDIT/50-$OLD.rules"
  [[ -z $R ]] && command -v augenrules >/dev/null && { augenrules --load >/dev/null 2>&1 || say "  note  augenrules --load failed: the new rules load at the next boot"; }
fi

say "  done  the installation now uses \"$NEW\". Back: host/migrate-id.sh $OLD $NEW --back --apply (copy in $keep)"
# what still names the old identifier is left alone, but said, so a person can look at it
left=$(grep -rlsE "(/usr/local/(lib|share)/$OLD/|\\b$OA\\b)" "$R/etc/systemd/system" "$R/etc/paas" "$R/etc/cron.d" "$SSHD" "$SUDOERS" "$SBIN" 2>/dev/null || true)
[[ -z $left ]] || { say "  note  these files still mention \"$OLD\"; look at them:"; sed 's/^/          /' <<<"$left"; }
exit 0
