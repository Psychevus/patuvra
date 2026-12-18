#!/usr/bin/env bash
# Upgrade an installation to a newer release of this repository, from the checkout it was installed from.
# Run through the installer:   sudo ./install.sh --upgrade [--to TAG] [--yes] [--unsigned] [--allow-older]
#
#   1. checks: an installation exists, this is a clean git checkout
#   2. fetches tags from origin (when there is one) and picks the newest release tag v<major>.<minor>.<patch>
#   3. verifies the tag's signature against /etc/paas/release_signers, the release keys this server trusted at
#      install time (never against the keys in the new release itself)
#   4. shows what changes and asks; keeps a copy of /etc/paas and the commit it came from
#   5. checks the release out and runs its own installer steps (preflight, bootstrap); timers and the console
#      stay as they were; apps keep running (only the control plane is replaced)
#   6. waits until the front door and every app that served before serve again; otherwise it goes back to the
#      previous commit, puts /etc/paas back as it was before step 5, runs that bootstrap, and says so
#
# The second half (from step 5) always runs the TARGET's copy of this script, from a temporary file, so the
# checkout can change under it. Its interface between versions: `upgrade.sh --continue` with the environment
# variables PAAS_UPGRADE_HERE, PAAS_UPGRADE_FROM, PAAS_UPGRADE_TO, PAAS_UPGRADE_LABEL (see docs/interfaces.md).
set -euo pipefail

# the PAAS_* overrides exist for tests (tests/unit/test_upgrade.py); an installation uses the defaults
ETC=${PAAS_ETC:-/etc/paas}
SIGNERS=$ETC/release_signers
CONF=$ETC/platform.toml
VAR=${PAAS_VAR:-/var/lib/paas}
RECORD=$VAR/install.json
# copies of /etc/paas live beside the state tree, not in it: the console broker can write /var/lib/paas, and up to
# 0.21.0 it could replace the copy a failed upgrade puts back, or plant names the pruning below handed to rm (R9-4)
KEEP=$(dirname "$VAR")/paas-upgrades
PCTL=${PAAS_PCTL:-/usr/local/sbin/pctl}
FRONT=${PAAS_FRONT:-http://127.0.0.1:8080}
CONSOLE=${PAAS_CONSOLE:-http://127.0.0.1:7070/}
say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die()  { printf 'upgrade: %s\n' "$*" >&2; exit 1; }

PHASE=plan; TO=""; YES=0; UNSIGNED=0; FROMREF=""; OLDER=0
while (($#)); do
  case $1 in
    --to) [[ $# -ge 2 ]] || die "--to needs a tag"; TO=$2; shift ;;
    --to=*) TO=${1#*=} ;;
    --yes|-y) YES=1 ;;
    --unsigned) UNSIGNED=1 ;;
    --allow-older) OLDER=1 ;;
    --from) [[ $# -ge 2 ]] || die "--from needs a commit"; FROMREF=$2; shift ;;
    --from=*) FROMREF=${1#*=} ;;
    --continue) PHASE=continue ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done
[[ $EUID -eq 0 ]] || die "run as root (sudo ./install.sh --upgrade)"

ask() {
  ((YES)) && return 0
  [[ -t 0 ]] || die "$1 - answer needed: run in a terminal, or pass --yes"
  local a; read -r -p "$1 [y/N] " a; [[ $a == y || $a == Y || $a == yes ]]
}
version_of() {   # version_of REF -> VERSION in that commit's pctl/pctl.py
  git -C "$HERE" show "$1:pctl/pctl.py" 2>/dev/null | sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' | head -1
}
serving() {      # app environments whose containers all run and are healthy, as "app/env" lines
  "$PCTL" --json status 2>/dev/null | python3 -I -c '
import json, sys
try:
    st = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for a in st.get("apps", []):
    cs = a.get("containers") or []
    if cs and all(c.get("state") == "running" and c.get("health") in (None, "healthy") for c in cs):
        print(a["app"] + "/" + a["env"])'
}
event() {        # event KIND key=value...: into the platform's own event log (Bridge > Activity)
  python3 -I - "$@" <<'PY' >/dev/null 2>&1 || true
import importlib.util, os, sys
lib = os.path.dirname(os.path.realpath(os.environ.get("PAAS_PCTL", "/usr/local/sbin/pctl")))
sys.path.insert(0, lib)
spec = importlib.util.spec_from_file_location("pctl", os.path.join(lib, "pctl.py"))
pctl = importlib.util.module_from_spec(spec); spec.loader.exec_module(pctl)
pctl.Ctx().event(sys.argv[1], **dict(a.split("=", 1) for a in sys.argv[2:]))
PY
}
has_keys() { [[ -f $1 ]] && grep -qvE '^[[:space:]]*(#|$)' "$1"; }
signed_release() {   # signed_release TAG: signed by a key this server trusts, and the signed tag names itself
  git -C "$HERE" -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c "gpg.ssh.allowedSignersFile=$SIGNERS" verify-tag "$1" >/dev/null 2>&1 \
    && [[ $(git -C "$HERE" cat-file tag "$1" 2>/dev/null | sed -n 's/^tag //p' | head -1) == "$1" ]]
}
semver() { [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
older() {        # older A B: release A comes before release B
  [[ $1 != "$2" && $(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1) == "$1" ]]
}
front_door() { [[ $(curl -s -o /dev/null -m 5 -w '%{http_code}' "$FRONT/__paas/health") == 200 ]]; }
console_code() {   # what Bridge's front answers on loopback; nothing when its socket is not enabled here
  systemctl is-enabled -q paas-console.socket 2>/dev/null || return 0
  curl -s -o /dev/null -m 5 -w '%{http_code}' "$CONSOLE" || true
}
record() {       # record COMMIT LABEL: where this installation came from (pctl version shows it)
  # made where it is missing, never chmod'ed: the state tree carries the console broker's ACL, whose mask a chmod
  # sets to the mode's group bits; up to 0.23.0 every upgrade left the broker unable to write it (R11-46)
  [[ -d $(dirname "$RECORD") ]] || install -d -m 0755 "$(dirname "$RECORD")"
  # a new file of a random name, then a rename: never through a name the broker may have made a link (R9-4)
  python3 -I -c 'import json, os, sys, tempfile, datetime
d = json.dumps({"checkout": sys.argv[1], "commit": sys.argv[2], "release": sys.argv[3], "version": sys.argv[4],
                "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, indent=1)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(sys.argv[5]), prefix=".install.")
with os.fdopen(fd, "w") as f:
    f.write(d)
os.chmod(tmp, 0o644)
os.replace(tmp, sys.argv[5])' "$HERE" "$1" "$2" "$(version_of "$1")" "$RECORD"
  broker_access
}
broker_access() {   # the broker's entries, after this script's own writes in its trees: bootstrap sets them last of
  # its steps, and the record above came after it, a new file without them (R11-46). Not on a version from before
  # the broker had a user of its own (0.23.0): that pctl has no such command, and going back may install one.
  "$PCTL" broker-access --help >/dev/null 2>&1 || return 0
  local ba; ba=$("$PCTL" broker-access apply 2>&1) || say "  warn  the console broker's access was not set: $ba" >&2
}

# ------------------------------------------------------------------------------------------------ plan
if [[ $PHASE == plan ]]; then
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  [[ -x $PCTL && -f $CONF ]] || die "nothing is installed here yet: run ./install.sh first"
  git -C "$HERE" rev-parse --git-dir >/dev/null 2>&1 \
    || die "$HERE is not a git checkout: upgrades come from the repository (git clone ..., then ./install.sh --upgrade there)"
  [[ -z $(git -C "$HERE" status --porcelain --untracked-files=no) ]] \
    || die "$HERE has local changes to tracked files: commit or stash them first (git status)"

  step "Looking for releases"
  if git -C "$HERE" remote get-url origin >/dev/null 2>&1; then
    git -C "$HERE" fetch -q --tags --force origin || die "could not fetch from origin ($(git -C "$HERE" remote get-url origin))"
  else
    say "  note  no remote named origin: using the tags already in this checkout"
  fi
  if [[ -z $TO ]]; then
    TO=$(git -C "$HERE" tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || true)
    [[ -n $TO ]] || die "no release tags (vX.Y.Z) in this repository"
  fi
  target=$(git -C "$HERE" rev-parse -q --verify "$TO^{commit}") || die "unknown release: $TO"
  # --from: the installation runs another commit than the one checked out here (it was installed from another
  # tree, e.g. before it moved to this repository); going back after a failed upgrade returns to that commit
  if [[ -n $FROMREF ]]; then
    from=$(git -C "$HERE" rev-parse -q --verify "$FROMREF^{commit}") || die "unknown commit for --from: $FROMREF"
  else
    from=$(git -C "$HERE" rev-parse HEAD)
  fi
  installed=$(python3 -I -c 'import json, os, stat, sys     # the broker can write it: no link, no FIFO (R9-4)
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK); st = os.fstat(fd)
d = json.loads(os.read(fd, 1 << 20)) if stat.S_ISREG(st.st_mode) and st.st_size < 1 << 20 else {}
print(d.get("commit", ""))' "$RECORD" 2>/dev/null || true)
  now_version=$("$PCTL" --json version 2>/dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["version"])' 2>/dev/null || echo "?")
  to_version=$(version_of "$target")
  if [[ $target == "$from" && ( -z $installed || $installed == "$target" ) && $now_version == "$to_version" ]]; then
    say "  Already at $TO ($to_version). Nothing to do."; exit 0
  fi

  is_tag=0; git -C "$HERE" rev-parse -q --verify "refs/tags/$TO" >/dev/null && is_tag=1
  if ((UNSIGNED)); then
    say "  warn  --unsigned: $TO is NOT verified; you vouch for this commit yourself"
  else
    ((is_tag)) || die "$TO is not a tag: only signed release tags are installed (or pass --unsigned for a commit you vouch for)"
    has_keys "$SIGNERS" || die "no release keys are trusted on this server ($SIGNERS is missing or empty). Releases cannot be verified;
         add the maintainers' key there (docs/upgrade.md), or pass --unsigned to install $TO without verification"
    git -C "$HERE" -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c "gpg.ssh.allowedSignersFile=$SIGNERS" verify-tag "$TO" >/dev/null 2>&1 \
      || die "the signature of $TO does not verify against $SIGNERS: refusing it (nothing was changed)"
    # a signed tag names itself, and the release names its version: a tag name moved onto another release's
    # signed tag (a mirror, or a repository someone else controls) is not that release (B-INSTALL)
    named=$(git -C "$HERE" cat-file tag "$TO" 2>/dev/null | sed -n 's/^tag //p' | head -1)
    [[ $named == "$TO" ]] || die "$TO points at the signed tag of ${named:-something else}, not its own: refusing it (nothing was changed)"
    if [[ $TO =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && $to_version != "${TO#v}" ]]; then
      die "$TO holds version ${to_version:-unknown}, not ${TO#v}: refusing it (nothing was changed)"
    fi
    say "  ok    $TO is signed by a release key this server trusts"
  fi
  # going back returns to what runs, never to whatever the checkout holds: one moved to the new tag before the upgrade
  # (git checkout v0.23.0, then --upgrade) made "from" the target itself, so a failed upgrade would have gone back to
  # the release that failed (the live server's upgrade to 0.23.0 recorded from = to, R11-48). Root's own pctl says
  # which version runs, and that release's signed tag which commit; the record is not asked (the broker can write it)
  if [[ -z $FROMREF ]] && semver "$now_version" && [[ $(version_of "$from") != "$now_version" ]]; then
    back="v$now_version"
    git -C "$HERE" rev-parse -q --verify "refs/tags/$back" >/dev/null \
      || die "this checkout ($(git -C "$HERE" rev-parse --short HEAD)) is not the $now_version that runs, and there is no tag $back: pass --from <the commit that runs now> (nothing was changed)"
    if has_keys "$SIGNERS"; then
      signed_release "$back" || die "$back, the release that runs now, does not verify against $SIGNERS: pass --from <the commit that runs now> (nothing was changed)"
    fi
    from=$(git -C "$HERE" rev-parse "$back^{commit}")
    say "  note  the checkout is at $(git -C "$HERE" rev-parse --short HEAD), but $now_version runs: a failed upgrade goes back to $back (${from:0:12})"
  fi
  # an older release only on purpose: one that was removed from the repository, or a tag moved onto an older one,
  # must not take a server back to the bugs a newer release fixed (B-INSTALL)
  if semver "$now_version" && semver "$to_version" && older "$to_version" "$now_version"; then
    ((OLDER)) || die "$TO ($to_version) is older than what runs now ($now_version): pass --allow-older to go back on purpose"
    say "  warn  --allow-older: going back from $now_version to $to_version"
  fi
  ahead=$(git -C "$HERE" rev-list --count "$from..$target" 2>/dev/null || echo 0)
  behind=$(git -C "$HERE" rev-list --count "$target..$from" 2>/dev/null || echo 0)
  ((behind == 0)) || say "  warn  $TO does not contain the commit checked out now ($behind commit(s) would go away)"

  step "Plan"
  say "  installed  $now_version  (commit ${installed:-${from}})"
  say "  upgrade to $to_version  ($TO, commit ${target:0:12}, $ahead commit(s) newer)"
  say "  apps keep running; the control plane (pctl, units, proxy config) is replaced; timers stay as they are"
  say "  /etc/paas is copied to $KEEP first; if the platform does not serve afterwards, it goes back to ${from:0:12}"
  ask "Upgrade to $TO?" || die "stopped, nothing changed"

  tmp=$(mktemp /tmp/paas-upgrade.XXXXXX)
  if git -C "$HERE" cat-file -e "$target:host/upgrade.sh" 2>/dev/null; then
    git -C "$HERE" show "$target:host/upgrade.sh" > "$tmp"
  else
    cp "$HERE/host/upgrade.sh" "$tmp"      # an older target without this script: finish with this copy
  fi
  chmod 0700 "$tmp"
  export PAAS_UPGRADE_HERE=$HERE PAAS_UPGRADE_FROM=$from PAAS_UPGRADE_TO=$target PAAS_UPGRADE_LABEL=$TO
  exec bash "$tmp" --continue $( ((YES)) && echo --yes)
fi

# -------------------------------------------------------------------------------------------- continue
HERE=${PAAS_UPGRADE_HERE:?}; FROM=${PAAS_UPGRADE_FROM:?}; TARGET=${PAAS_UPGRADE_TO:?}; LABEL=${PAAS_UPGRADE_LABEL:-$TARGET}
trap 'rm -f "$0"' EXIT              # this file is the temporary copy

step "Saving the current state"
[[ -L $KEEP ]] && die "$KEEP is a symbolic link: refusing to keep the configuration there"
install -d -m 0700 "$KEEP" && chmod 0700 "$KEEP"
snap="$KEEP/$(date -u +%Y%m%dT%H%M%SZ)-${FROM:0:12}"
tar -C "$(dirname "$ETC")" -czf "$snap.etc-paas.tgz" "$(basename "$ETC")" && chmod 0600 "$snap.etc-paas.tgz"
snap_sha=$(sha256sum "$snap.etc-paas.tgz" | cut -d' ' -f1)      # going back extracts only these bytes
# the last five, by modification time; names separated by NUL, never split on spaces
find "$KEEP" -maxdepth 1 -type f -name '*.etc-paas.tgz' -printf '%T@\t%p\0' | sort -zrn | tail -zn +6 | cut -zf2- \
  | xargs -0r rm -f --
before=$(serving | sort)
say "  kept  $snap.etc-paas.tgz; $(grep -c . <<<"$before" || true) app environment(s) serving"
# Bridge answered before, so it must answer after: 0.22.0's freeze could not start the console front at all, and
# the upgrade, which looked only at the front door, called that a success (release gate 0.22.0 r1, R9-8)
console_before=$(console_code)
[[ $console_before =~ ^(200|302|401)$ ]] || console_before=""

timers=0; systemctl is-enabled -q paas-reconcile.timer 2>/dev/null && timers=1
run_bootstrap() {     # run_bootstrap [back]: going back skips the preflight, which ran for that version before
  local ufw=0; ufw status 2>/dev/null | grep -q "172.30.0.0/16" && ufw=1
  # (an older preflight does not know what a newer version left behind, e.g. the front door holding 8080)
  if [[ ${1:-} != back ]]; then
    local pf; pf=$("$HERE/host/preflight.sh" 2>&1) || { grep -E 'FAIL' <<<"$pf" >&2 || true; return 1; }
  fi
  PAAS_MODE=production PAAS_ENABLE_TIMERS=$timers PAAS_ENABLE_CONSOLE=1 PAAS_MANAGE_UFW=$ufw "$HERE/host/bootstrap.sh"
}
healthy() {     # the front door answers and everything that served before serves again
  local missing
  [[ ${PAAS_UPGRADE_FAULT:-} != health ]] || { echo "simulated failure (PAAS_UPGRADE_FAULT=health)"; return 1; }
  front_door || { echo "the front door does not answer"; return 1; }
  [[ -z $console_before || $(console_code) =~ ^(200|302|401)$ ]] || { echo "Bridge (the console on $CONSOLE) does not answer"; return 1; }
  missing=$(comm -23 <(printf '%s\n' "$before" | sed '/^$/d') <(serving | sort))
  [[ -z $missing ]] || { echo "not serving: $(tr '\n' ' ' <<<"$missing")"; return 1; }
}

# The installer steps replace pctl's modules one file at a time. A timer that fired meanwhile ran half of one version
# and half of the other (release gate 0.22.0 r1: the minutely paas-jobs run during the upgrade failed). The
# platform's timers are held from here until this script ends, whichever way it ends, and the runs they had started
# finish first (R9-9). What a timer would have started in between runs at its next time; scheduled jobs whose minute
# fell inside are recorded as missed (docs/upgrade.md).
held=""
release_timers() { [[ -z $held ]] || systemctl start $held 2>/dev/null || true; held=""; }
trap 'release_timers; rm -f "$0"' EXIT
held=$(systemctl list-units --type=timer --state=active --plain --no-legend 'paas-*.timer' 2>/dev/null | awk '{print $1}' | xargs || true)
if [[ -n $held ]]; then
  systemctl stop $held 2>/dev/null || true
  runs=$(for t in $held; do systemctl show -p Triggers --value "$t" 2>/dev/null || true; done | xargs || true)
  for _ in $(seq 1 "${PAAS_UPGRADE_DRAIN:-120}"); do
    states=$([[ -z $runs ]] || systemctl show -p ActiveState --value $runs 2>/dev/null || true)
    grep -qx 'activating' <<<"$states" || break
    sleep 1
  done
  say "  held  $(wc -w <<<"$held") timer(s) while the control plane is replaced"
fi

step "Installing $LABEL"
git -C "$HERE" -c advice.detachedHead=false checkout -q --detach "$TARGET"
ok=1; why=""
if ! run_bootstrap; then ok=0; why="the installer steps of $LABEL failed"; fi
if ((ok)); then
  for _ in $(seq 1 "${PAAS_UPGRADE_WAIT:-60}"); do why=$(healthy) && break; [[ ${PAAS_UPGRADE_FAULT:-} == health ]] && break; sleep 2; done
  [[ -z $why ]] || ok=0
fi

if ((ok)); then
  # release keys rotate only through a release the old keys signed: the verified tree's list replaces ours
  if has_keys "$HERE/release-signers"; then install -m 0644 "$HERE/release-signers" "$SIGNERS"; fi
  record "$TARGET" "$LABEL"
  event upgrade.succeeded from="${FROM:0:12}" to="${TARGET:0:12}" release="$LABEL"
  step "Upgraded"
  "$PCTL" version || true
  say "  previous configuration: $snap.etc-paas.tgz"
  exit 0
fi

restore_etc() {   # the configuration exactly as it was before: the newer version may have rewritten or added files
  local base stage; base=$(basename "$ETC")
  tar -C "$(dirname "$ETC")" -czf "$snap.failed.tgz" "$base" && chmod 0600 "$snap.failed.tgz" || true   # for the post-mortem
  if [[ $(sha256sum "$snap.etc-paas.tgz" 2>/dev/null | cut -d' ' -f1) != "$snap_sha" ]]; then
    say "  warn  $snap.etc-paas.tgz is not the copy made before the upgrade (changed or gone): not extracted" >&2
    return 1
  fi
  stage=$(mktemp -d "$(dirname "$ETC")/.$base.restore.XXXXXX") || return 1
  if ! tar -C "$stage" -xpzf "$snap.etc-paas.tgz" || [[ ! -d $stage/$base ]]; then rm -rf "$stage"; return 1; fi
  rm -rf "$ETC.upgrade-failed"; mv "$ETC" "$ETC.upgrade-failed" && mv "$stage/$base" "$ETC" || return 1
  rm -rf "$ETC.upgrade-failed" "$stage"
}

step "Going back: $why"
git -C "$HERE" -c advice.detachedHead=false checkout -q --detach "$FROM"
if restore_etc; then
  say "  restored $ETC from $snap.etc-paas.tgz (as $LABEL left it: $snap.failed.tgz)"
else
  say "  warn  could not restore $ETC from $snap.etc-paas.tgz; going back with the configuration as $LABEL left it" >&2
fi
if run_bootstrap back && { for _ in $(seq 1 "${PAAS_UPGRADE_WAIT:-60}"); do front_door && break; sleep 2; done; front_door; }; then
  record "$FROM" "$(git -C "$HERE" describe --tags --exact-match "$FROM" 2>/dev/null || echo "${FROM:0:12}")"
  event upgrade.rolled_back from="${FROM:0:12}" to="${TARGET:0:12}" release="$LABEL" reason="$why"
  say "  back on ${FROM:0:12}; nothing of $LABEL stays installed. Reason: $why"
  exit 1
fi
say "  the previous version did not come back cleanly either. The configuration from before is in $snap.etc-paas.tgz;" >&2
say "  run 'pctl doctor' and see docs/upgrade.md (Recovering from a failed upgrade)." >&2
exit 2
