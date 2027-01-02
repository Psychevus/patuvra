#!/usr/bin/env bash
# Upgrade an installation to a newer release of this repository, from the checkout it was installed from.
# Run through the installer:   sudo ./install.sh --upgrade [--to TAG] [--yes] [--unsigned] [--allow-older] [--offline]
#                              sudo ./install.sh --rollback      (to the release the last upgrade came from; no network)
#
#   1. checks: an installation exists, this is a clean git checkout
#   2. fetches tags from origin (when there is one) and picks the newest release tag v<major>.<minor>.<patch>
#   3. verifies the tag's signature against /etc/paas/release_signers, the release keys this server trusted at
#      install time (never against the keys in the new release itself)
#   4. shows what changes and asks
#   5. prepares, with nothing changed yet: the release as a directory of its own beside the one that runs
#      (host/releases.sh), its own checks on this server, everything it has to download; a copy of /etc/paas
#   6. holds the timers, the autodeploy trigger and Bridge's broker, waits for runs that are going, checks the release out and
#      runs its installer steps; apps keep running (only the control plane is replaced)
#   7. waits until that release is what runs, and the front door, Bridge and every app that served before serve again;
#      otherwise it goes back: the release from before, /etc/paas as it was, no unit of the newer one, the same test
#
# An upgrade that was interrupted (power, kill -9) is taken up by itself: root's own journal,
# /var/lib/paas-upgrades/unfinished.json, says from before the first change until the new release passed the test what it
# came from and how far it was, and paas-upgrade-resume.service (there for just as long) reads it when the upgrade dies
# and at the next boot. If the new release was in place it is tested as in 7; before that, it goes back. Running the
# same command again does it too. The commands work in between: they start from one whole release or the other.
#
# The second half (from step 5) runs the TARGET's copy of this script, or this one when the target is older, from
# $KEEP/run-*, so the checkout can change under it. Its interface between versions: `upgrade.sh --continue` with the
# environment variables PAAS_UPGRADE_HERE, PAAS_UPGRADE_FROM, PAAS_UPGRADE_TO, PAAS_UPGRADE_LABEL and, since 0.26,
# PAAS_UPGRADE_FROM_GIVEN=1 when --from named it and PAAS_UPGRADE_FORCE=1 (see docs/interfaces.md). It runs as a unit of
# its own (paas-upgrade.service) and writes to a log beside the journal: a terminal that goes away (an SSH connection
# that drops) does not end it halfway.
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
id -nGz -- "${SUDO_USER:-root}" 2>/dev/null | grep -qzxE 'paas-admin|sudo|admin|wheel' || unset SUDO_UID      # who may start this may do all of it (host/os.sh)
git() { command git -c safe.directory='*' "$@"; }      # the checkout may be the owner's own, not root's (host/os.sh)

# the PAAS_* overrides exist for tests (tests/unit/test_upgrade.py); an installation uses the defaults
ETC=${PAAS_ETC:-/etc/paas}
SIGNERS=$ETC/release_signers
CONF=$ETC/platform.toml
VAR=${PAAS_VAR:-/var/lib/paas}
RECORD=$VAR/install.json
# copies of /etc/paas live beside the state tree, not in it: the console broker can write /var/lib/paas, and up to
# 0.21.0 it could replace the copy a failed upgrade puts back, or plant names the pruning below handed to rm
KEEP=$(dirname "$VAR")/paas-upgrades
JOURNAL=$KEEP/unfinished.json
PREVIOUS=$KEEP/previous.json           # where the last upgrade came from (--rollback)
UNITS=${PAAS_UNITS:-/etc/systemd/system}
RESUME=paas-upgrade-resume.service
BROKER=${PAAS_BROKER_SOCKET:-/run/paas-console/broker.sock}
LOCKS=${PAAS_RUN:-/run/paas}
PCTL=${PAAS_PCTL:-/usr/local/sbin/pctl}
FRONT=${PAAS_FRONT:-http://127.0.0.1:8080}
CONSOLE=${PAAS_CONSOLE:-http://127.0.0.1:7070/}
say()  { printf '%s\n' "$*"; }
DOING="starting"
step() { DOING=$*; printf '\n==> %s\n' "$*"; }
die()  { printf 'upgrade: %s\n' "$*" >&2; exit 1; }
# set -e ends the script without a word where a command fails that nobody asked about: this names it
trap 'printf "upgrade: stopped unexpectedly (exit %s) at line %s, during: %s\n" "$?" "$LINENO" "$DOING" >&2' ERR

PHASE=plan; TO=""; YES=0; UNSIGNED=0; FROMREF=""; OLDER=0; OFFLINE=0; ROLLBACK=0; FORCE=${PAAS_UPGRADE_FORCE:-}
while (($#)); do
  case $1 in
    --to) [[ $# -ge 2 ]] || die "--to needs a tag"; TO=$2; shift ;;
    --to=*) TO=${1#*=} ;;
    --yes|-y) YES=1 ;;
    --unsigned) UNSIGNED=1 ;;
    --allow-older) OLDER=1 ;;
    --offline) OFFLINE=1 ;;
    --rollback) ROLLBACK=1; OFFLINE=1; OLDER=1 ;;
    --force) FORCE=1 ;;
    --from) [[ $# -ge 2 ]] || die "--from needs a commit"; FROMREF=$2; shift ;;
    --from=*) FROMREF=${1#*=} ;;
    --continue) PHASE=continue ;;
    --resume) PHASE=resume ;;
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
tried() {        # tried REF RAN TO: what the release REF says of the way from RAN to it in one go (release/upgrades.json): "yes", or
                 # the releases it was tried from and the one to stop at. Nothing from a release that does not say
  git -C "$HERE" show "$1:release/upgrades.json" 2>/dev/null | python3 -I -c 'import json, re, sys
d, ran, to = json.load(sys.stdin), *sys.argv[1:]
if d["to"] == to and all(re.fullmatch(r"[0-9]{1,4}([.][0-9]{1,4}){2}", v) for v in [ran, *d["from"]]):
    num = lambda v: [int(n) for n in v.split(".")]
    ways = sorted(d["from"], key=num)
    print("yes" if ran in ways else "{}\n{}".format(", ".join(ways), next((v for v in ways if num(v) > num(ran)), "")))' "$2" "$3" 2>/dev/null || true
}
runs() {         # the version pctl says is installed; nothing when it cannot say
  "$PCTL" --json version 2>/dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["version"])' 2>/dev/null || true
}
installed_is() { # installed_is REF: that commit's version runs, and every module of it is what is installed
  local lib f; lib=$(dirname "$(readlink -f "$PCTL")")
  [[ -n $(version_of "$1") && $(runs) == "$(version_of "$1")" ]] || return 1
  while IFS= read -r f; do
    [[ $f != *.py ]] || git -C "$HERE" show "$1:$f" | cmp -s - "$lib/${f##*/}" || return 1
  done < <(git -C "$HERE" ls-tree --name-only "$1" pctl/)
}
serving() {      # app environments whose containers all run and are healthy, as "app/env" lines, sorted
  { "$PCTL" --json status 2>/dev/null || true; } | python3 -I -c '
import json, subprocess, sys
up = set()
try:
    for a in json.load(sys.stdin).get("apps", []):
        cs = a.get("containers") or []
        if cs and all(c.get("state") == "running" and c.get("health") in (None, "healthy") for c in cs):
            up.add(a["app"] + "/" + a["env"])
except (ValueError, AttributeError, KeyError):   # pctl cannot say (half replaced, broken): ask Docker itself
    fmt = "{{.Label \"paas.app\"}}/{{.Label \"paas.env\"}}\t{{.Status}}"
    try:
        ps = subprocess.run(["docker", "ps", "--filter", "label=paas.app", "--format", fmt], capture_output=True, text=True,
                            timeout=60).stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        ps = []
    down = set()
    for name, _, st in (x.partition("\t") for x in ps):
        (up if st.startswith("Up ") and not any(w in st for w in ("unhealthy", "starting", "Paused")) else down).add(name)
    up -= down
print("\n".join(sorted(up)))' | sed '/^$/d'
}
read_key() {     # read_key FILE KEY: one value of a record of root's own (lists as lines); nothing without one
  python3 -I -c 'import json, sys
try:
    v = json.load(open(sys.argv[1])).get(sys.argv[2])
except (OSError, ValueError, AttributeError):
    sys.exit(0)
print("\n".join(map(str, v)) if isinstance(v, list) else "" if v is None else v)' "$1" "$2"
}
journal() { read_key "$JOURNAL" "$1"; }      # journal KEY: of the unfinished upgrade
unfinished() {   # an earlier upgrade was cut off, and what it came from is not what is installed: its commit
  local from; [[ -f $JOURNAL && ! -L $JOURNAL ]] || return 1
  from=$(journal from)
  [[ -n $from ]] && git -C "$HERE" rev-parse -q --verify "$from^{commit}" && ! installed_is "$from"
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
number_of() {    # number_of REF FILE NAME: the number a module of that commit gives NAME; nothing when it has none
  { git -C "$HERE" show "$1:pctl/$2" 2>/dev/null || true; } | sed -nE "s/^$3 *= *([0-9]+).*/\1/p" | head -1
}
broker_answers() {   # Bridge's API side answers as itself: the page alone came up while every request got a 503 (UPG-06)
  [[ -S $BROKER ]] || return 0
  timeout 40 python3 -I - "$BROKER" "$(dirname "$(readlink -f "$PCTL")")" <<'PY' 2>/dev/null
import socket, sys
sys.path.insert(0, sys.argv[2])
import console
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(30); s.connect(sys.argv[1])
    if hasattr(console, "_send_origin"):
        console._send_origin(s, None)
    console._send_frame(s, {"op": "config"})
    sys.exit(not isinstance(console._recv_frame(s, 1 << 22).get("config"), dict))
PY
}
record() {       # record COMMIT LABEL: where this installation came from (pctl version shows it)
  # made where it is missing, never chmod'ed: the state tree carries the console broker's ACL, whose mask a chmod
  # sets to the mode's group bits; up to 0.23.0 every upgrade left the broker unable to write it
  [[ -d $(dirname "$RECORD") ]] || install -d -m 0755 "$(dirname "$RECORD")"
  # a new file of a random name, then a rename: never through a name the broker may have made a link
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
  # its steps, and the record above came after it, a new file without them. Not on a version from before
  # the broker had a user of its own (0.23.0): that pctl has no such command, and going back may install one.
  "$PCTL" broker-access --help >/dev/null 2>&1 || return 0
  local ba; ba=$("$PCTL" broker-access apply 2>&1) || say "  warn  the console broker's access was not set: $ba" >&2
}

# ------------------------------------------------------------------------------------------------ plan
if [[ $PHASE == plan ]]; then
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  [[ -f $CONF && ( -x $PCTL || -f $JOURNAL ) ]] || die "nothing is installed here yet: run ./install.sh first"
  dot=$(git -C "$HERE" rev-parse --absolute-git-dir 2>/dev/null) \
    || die "$HERE is not a git checkout: upgrades come from the repository (git clone ..., then ./install.sh --upgrade there)"
  # A git that was killed or lost its power left its lock file, and every later one refuses to work here until it is gone.
  # What is older than this start of the server, or than a quarter of an hour, has no owner
  find "$dot" -type f -name '*.lock' \( -mmin +15 -o ! -newermt "$(uptime -s 2>/dev/null || echo 1970-01-01)" \) -delete || true
  if [[ ! -f $JOURNAL ]]; then           # with one, what is half done here is the upgrade's own, and written again (checkout)
    [[ ! -e $dot/index.lock ]] || die "another git is at work in $HERE ($dot/index.lock): run this again when it has ended"
    # an index that cannot be read (a power cut again) says nothing: made anew from the commit, it shows what was changed
    git -C "$HERE" ls-files >/dev/null 2>&1 || { rm -f -- "$dot/index"; git -C "$HERE" read-tree HEAD; }
    [[ -z $(git -C "$HERE" status --porcelain --untracked-files=no) ]] \
      || die "$HERE has local changes to tracked files: commit or stash them first (git status)"
  fi

  if ((ROLLBACK)); then
    TO=$(read_key "$PREVIOUS" from)
    [[ -n $TO ]] || die "no upgrade is on record here, so there is no release to go back to (--upgrade --to vX.Y.Z --allow-older names one)"
    say "  the last upgrade ($(read_key "$PREVIOUS" ts)) came from $(read_key "$PREVIOUS" from_version) (${TO:0:12}), which ran here"
    git -C "$HERE" cat-file -e "$TO^{commit}" 2>/dev/null || die "$HERE does not hold that commit any more"
    # its release tag, where the checkout has it: what the record and the messages then call it
    back=$(git -C "$HERE" describe --tags --exact-match "$TO" 2>/dev/null || true)
    [[ ! $back =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || TO=$back
    UNSIGNED=1
  fi
  step "Looking for releases"
  if ((OFFLINE)); then
    say "  note  offline: the releases this checkout already has"
  elif git -C "$HERE" remote get-url origin >/dev/null 2>&1; then
    git -C "$HERE" -c core.fsync=all fetch -q --tags --force origin || die "could not fetch from origin ($(git -C "$HERE" remote get-url origin)); --offline uses what is here"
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
  cut=""
  if [[ -n $FROMREF ]]; then
    from=$(git -C "$HERE" rev-parse -q --verify "$FROMREF^{commit}") || die "unknown commit for --from: $FROMREF"
  elif from=$(unfinished); then
    cut=1       # the checkout and pctl may both name the release that was being installed: the journal does not
    say "  note  the upgrade to $(journal label) that started $(journal started) did not finish; what ran before it is $(journal from_version) (${from:0:12})"
  else
    from=$(git -C "$HERE" rev-parse HEAD)
  fi
  installed=$(python3 -I -c 'import json, os, stat, sys     # the broker can write it: no link, no FIFO (R9-4)
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK); st = os.fstat(fd)
d = json.loads(os.read(fd, 1 << 20)) if stat.S_ISREG(st.st_mode) and st.st_size < 1 << 20 else {}
print(d.get("commit", ""))' "$RECORD" 2>/dev/null || true)
  now_version=$(runs); now_version=${now_version:-"?"}
  to_version=$(version_of "$target")
  if [[ $target == "$from" && ( -z $installed || $installed == "$target" ) && $now_version == "$to_version" ]]; then
    say "  Already at $TO ($to_version). Nothing to do."; exit 0
  fi

  is_tag=0; git -C "$HERE" rev-parse -q --verify "refs/tags/$TO" >/dev/null && is_tag=1
  if ((ROLLBACK)); then :
  elif ((UNSIGNED)); then
    say "  warn  --unsigned: $TO is NOT verified; you vouch for this commit yourself"
  else
    ((is_tag)) || die "$TO is not a tag: only signed release tags are installed (or pass --unsigned for a commit you vouch for)"
    has_keys "$SIGNERS" || die "no release keys are trusted on this server ($SIGNERS is missing or empty). Releases cannot be verified;
         add the maintainers' key there (docs/upgrade.md), or pass --unsigned to install $TO without verification"
    git -C "$HERE" -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c "gpg.ssh.allowedSignersFile=$SIGNERS" verify-tag "$TO" >/dev/null 2>&1 \
      || die "the signature of $TO does not verify against $SIGNERS: refusing it (nothing was changed)"
    # a signed tag names itself, and the release names its version: a tag name moved onto another release's
    # signed tag (a mirror, or a repository someone else controls) is not that release
    named=$(git -C "$HERE" cat-file tag "$TO" 2>/dev/null | sed -n 's/^tag //p' | head -1)
    [[ $named == "$TO" ]] || die "$TO points at the signed tag of ${named:-something else}, not its own: refusing it (nothing was changed)"
    if [[ $TO =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && $to_version != "${TO#v}" ]]; then
      die "$TO holds version ${to_version:-unknown}, not ${TO#v}: refusing it (nothing was changed)"
    fi
    say "  ok    $TO is signed by a release key this server trusts"
  fi
  # going back returns to what runs, never to whatever the checkout holds: one moved to the new tag before the upgrade
  # (git checkout v0.23.0, then --upgrade) made "from" the target itself, so a failed upgrade would have gone back to
  # the release that failed (the live server's upgrade to 0.23.0 recorded from = to). Root's own pctl says
  # which version runs, and that release's signed tag which commit; the record is not asked (the broker can write it)
  if [[ -z $FROMREF && -z $cut ]] && semver "$now_version" && [[ $(version_of "$from") != "$now_version" ]]; then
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
  # must not take a server back to the bugs a newer release fixed
  ran=$now_version; [[ -z $cut ]] || ran=$(journal from_version)      # what an unfinished one left installed never ran
  if semver "$ran" && semver "$to_version" && older "$to_version" "$ran"; then
    ((OLDER)) || die "$TO ($to_version) is older than what runs now ($ran): pass --allow-older to go back on purpose"
    say "  warn  --allow-older: going back from $ran to $to_version"
  fi
  # what an older release cannot read is not given to it (pctl/stateformat.py; none has had to raise it so far)
  needs=$(read_key "$KEEP/format.json" min_reader); knows=$(number_of "$target" stateformat.py FORMAT); knows=${knows:-1}
  if [[ $needs =~ ^[0-9]+$ ]] && ((knows < needs)); then
    die "$TO reads this platform's state up to format $knows, and what runs now ($now_version) has written format $needs: it would read it wrong (nothing was changed)"
  fi
  raises=$(number_of "$target" stateformat.py MIN_READER); knew=$(number_of "$from" stateformat.py FORMAT)
  ahead=$(git -C "$HERE" rev-list --count "$from..$target" 2>/dev/null || echo 0)
  behind=$(git -C "$HERE" rev-list --count "$target..$from" 2>/dev/null || echo 0)
  ((behind == 0 || ROLLBACK)) || say "  warn  $TO does not contain the commit checked out now ($behind commit(s) would go away)"

  step "Plan"
  say "  installed  $now_version  (commit ${installed:-${from}})${cut:+, not complete}"
  say "  upgrade to $to_version  ($TO, commit ${target:0:12}, $ahead commit(s) newer)"
  say "  apps keep running; the control plane (pctl, units, proxy config) is replaced; timers stay as they are"
  r_from=$(number_of "$from" pctl.py RENDER_VERSION); r_to=$(number_of "$target" pctl.py RENDER_VERSION)
  if [[ $r_from != "$r_to" ]]; then
    say "  every app is deployed again at the first reconcile after it ($(find "$VAR/apps" -mindepth 3 -maxdepth 3 -name active.json 2>/dev/null | wc -l) environment(s)): $to_version writes their containers another way"
  fi
  if ((${raises:-1} > ${knew:-1})); then
    say "  once it has passed its checks there is NO way back to $now_version: $to_version writes the platform's state in a form it cannot read"
  fi
  if ((ROLLBACK == 0)) && [[ $from != "$target" ]]; then
    { read -r ways; read -r stop; } < <(tried "$target" "$ran" "$to_version") || true
    if [[ $ways == yes ]]; then say "  tried      from $ran to $to_version in one go, there and back (docs/upgrade.md of $TO)"
    elif [[ -n $ways ]]; then
      say "  warn  nobody has tried the way from $ran to $to_version in one go; tried were the ones from $ways"
      [[ -z $stop ]] || say "        safer: stop at one of them first (sudo ./install.sh --upgrade --to v$stop), then go on"
    fi
  fi
  if [[ $from == "$target" ]]; then
    say "  /etc/paas is copied to $KEEP first; this installs again what is checked out here, so there is no other release to go back to"
  else
    say "  /etc/paas is copied to $KEEP first; if the platform does not serve afterwards, it goes back to ${from:0:12} ($(version_of "$from"))"
  fi
  if ((ROLLBACK == 0)) && [[ $from != "$target" ]] && ! older "$to_version" "$ran" && git -C "$HERE" cat-file -e "$target:pctl/upgradelist.py" 2>/dev/null; then
    # the new release's own list of what it asks of this server and its apps, looked at from its own files; nothing is written
    step "What it asks of this server"
    looker=$(mktemp -d "${TMPDIR:-/tmp}/paas-look.XXXXXX"); git -C "$HERE" archive "$target" pctl | tar -x -C "$looker"
    timeout 120 python3 -I "$looker/pctl/pctl.py" upgrade-list --look --from "$ran" 2>&1 | sed 's/^/  /' || true
    rm -r -- "${looker:?}"
    say "  the same list afterwards, with what is done of it: pctl upgrade-list"
  elif semver "$ran" && semver "$to_version" && older "$to_version" "$ran" && "$PCTL" upgrade-list --help 2>/dev/null | grep -- --back-to >/dev/null; then
    # what runs now knows what it brought and an older one does not; it is asked before anything changes, while its words can still be acted on
    step "What $to_version does not know"
    timeout 120 "$PCTL" upgrade-list --look --back-to "$to_version" 2>&1 | sed 's/^/  /' || true
  fi
  ask "Upgrade to $TO?" || die "stopped, nothing changed"

  tmp=$(mktemp -d /tmp/paas-upgrade.XXXXXX)
  script=$target      # an older target gets this script: only the newer of the two knows what the newer release left
  if ! git -C "$HERE" cat-file -e "$target:host/upgrade.sh" 2>/dev/null \
     || { semver "$now_version" && semver "$to_version" && older "$to_version" "$now_version"; } \
     || { ((ROLLBACK)) && ! older "$now_version" "$to_version"; }; then script=""; fi
  for f in upgrade.sh releases.sh; do
    if [[ -n $script ]]; then git -C "$HERE" show "$script:host/$f" > "$tmp/$f" 2>/dev/null || rm -f "$tmp/$f"
    else cp "$HERE/host/$f" "$tmp/$f"; fi
  done
  export PAAS_UPGRADE_HERE=$HERE PAAS_UPGRADE_FROM=$from PAAS_UPGRADE_TO=$target PAAS_UPGRADE_LABEL=$TO
  export PAAS_UPGRADE_FROM_GIVEN=${FROMREF:+1} PAAS_UPGRADE_FORCE=$FORCE PAAS_PREFLIGHT_OFFLINE=$OFFLINE
  export PAAS_UPGRADE_OLDER=$([[ -n $script ]] || echo 1)
  exec bash "$tmp/upgrade.sh" --continue $( ((YES)) && echo --yes)
fi

# ---------------------------------------------------------------------------------------- continue, resume
SELF=$(readlink -f "$0"); HOME_DIR=$(dirname "$SELF")
if [[ $PHASE == resume ]]; then
  [[ -f $JOURNAL && ! -L $JOURNAL ]] || { say "nothing to take up: no upgrade is unfinished"; exit 0; }
  if [[ $(journal phase) == needs-person ]]; then
    say "the upgrade to $(journal label) went wrong both ways: a person has to look (docs/upgrade.md, Recovering from a failed upgrade)"; exit 0
  fi
  PAAS_UPGRADE_HERE=$(journal checkout); PAAS_UPGRADE_FROM=$(journal from); PAAS_UPGRADE_TO=$(journal to)
  PAAS_UPGRADE_LABEL=$(journal label); FORCE=1
fi
HERE=${PAAS_UPGRADE_HERE:?}; FROM=${PAAS_UPGRADE_FROM:?}; TARGET=${PAAS_UPGRADE_TO:?}; LABEL=${PAAS_UPGRADE_LABEL:-$TARGET}

[[ -L $KEEP ]] && die "$KEEP is a symbolic link: refusing to keep the configuration there"
install -d -m 0700 "$KEEP" && chmod 0700 "$KEEP"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
# A name nothing in $KEEP begins with. Two tries within one second, or a clock that was set back, wrote over the copy from
# before the first of them, which is the way back.
unused() { local n=""; while compgen -G "$KEEP/$1$n.*" >/dev/null; do n=-$((${n#-} + 1)); done; printf '%s' "$KEEP/$1$n"; }
gone() { [[ $HOME_DIR != "$KEEP"/run-* ]] || rm -r -- "${HOME_DIR:?}"; }
if [[ $PHASE == continue && -z ${PAAS_UPGRADE_LOG:-} ]]; then     # from here on in a unit of its own; this process only shows its log
  PAAS_UPGRADE_LOG=$(unused "$stamp").log; export PAAS_UPGRADE_LOG
  ( umask 077; : > "$PAAS_UPGRADE_LOG" ) || die "cannot write to $KEEP (is the disk full?): nothing was changed"
  run=$(mktemp -d "$KEEP/run-XXXXXX")
  cp "$SELF" "$run/upgrade.sh"
  cp "$HOME_DIR/releases.sh" "$run/releases.sh" 2>/dev/null \
    || git -C "$HERE" show "$TARGET:host/releases.sh" > "$run/releases.sh" 2>/dev/null \
    || { rm -r -- "${run:?}"; die "$LABEL has no host/releases.sh: nothing was changed"; }      # called by 0.25's script
  if [[ $HOME_DIR == /tmp/paas-upgrade.* ]]; then rm -r -- "${HOME_DIR:?}"; elif [[ $SELF == /tmp/paas-upgrade.* ]]; then rm -f -- "${SELF:?}"; fi
  if [[ -d /run/systemd/system && -z ${PAAS_UPGRADE_NO_UNIT:-} ]] && command -v systemd-run >/dev/null; then
    vars=(); while IFS= read -r v; do vars+=("--setenv=$v"); done \
      < <(compgen -e | grep -E '^(PAAS_|PATH$|GIT_|HOME$|[a-zA-Z]+_[pP][rR][oO][xX][yY]$|[A-Z]+_CA_BUNDLE$|SSL_CERT_FILE$)')
    # one that was cut off may be on its last steps right now, and systemd forgets the unit of a killed one a moment
    # after it is told to: up to then its name is taken
    for _ in $(seq "${PAAS_UPGRADE_DRAIN:-120}"); do
      [[ $(systemctl show -p ActiveState --value "$RESUME" 2>/dev/null || true) == activating ]] || break; sleep 1; done
    systemctl reset-failed paas-upgrade.service 2>/dev/null || true
    for _ in $(seq 25); do
      [[ $(systemctl show -p LoadState --value paas-upgrade.service 2>/dev/null || true) == loaded ]] || break; sleep 0.2; done
    # killed (OOM, kill -9), it is taken up at once by the unit the next boot would have used
    systemd-run --unit=paas-upgrade --description="Upgrade to $LABEL" --collect --wait --quiet -p "OnFailure=$RESUME" \
      -p "StandardOutput=append:$PAAS_UPGRADE_LOG" -p "StandardError=append:$PAAS_UPGRADE_LOG" "${vars[@]}" \
      bash "$run/upgrade.sh" --continue "$@" </dev/null &
  else
    setsid bash "$run/upgrade.sh" --continue "$@" >"$PAAS_UPGRADE_LOG" 2>&1 </dev/null &
  fi
  worker=$!
  trap 'printf "\nupgrade: it goes on without this terminal: tail -f %s\n" "$PAAS_UPGRADE_LOG" >&2; exit 130' INT TERM
  tail -n +1 -s 0.2 --pid="$worker" -f "$PAAS_UPGRADE_LOG" 2>/dev/null || true
  rc=0; wait "$worker" || rc=$?
  exit "$rc"
fi
KEEP_SCRIPT=""; trap '[[ -n $KEEP_SCRIPT ]] || gone' EXIT        # while a journal names this copy, it stays
exec 9<"$KEEP"
flock -n 9 || die "another upgrade is running (its log is the newest one in $KEEP): nothing was changed"
. "$HOME_DIR/releases.sh"
PRODUCT_ID=$({ git -C "$HERE" show "$TARGET:pctl/product.py" 2>/dev/null || true; } | sed -n 's/^ *"id": "\([a-z][a-z0-9-]*\)".*/\1/p' | head -1)
[[ -n ${PAAS_LIB:-}$PRODUCT_ID ]] || die "$LABEL does not say where it is installed (pctl/product.py): nothing was changed"
LIB=${PAAS_LIB:-/usr/local/lib/$PRODUCT_ID}
BIN=${PAAS_BIN:-/usr/local/bin}

tree_of() {     # tree_of REF: that commit's release directory, made where it is missing; nothing for one from before 0.26
  local tree id rc=0
  git -C "$HERE" cat-file -e "$1:host/releases.sh" 2>/dev/null || return 0
  tree=$(mktemp -d "$KEEP/.tree.XXXXXX") || return 1
  if git -C "$HERE" archive "$1" | tar -x -C "$tree" && id=$(stage_release "$tree"); then echo "$LIB/releases/$id"; else rc=1; fi
  rm -r -- "${tree:?}"
  return $rc
}
units_of() { git -C "$HERE" ls-tree --name-only "$1" host/systemd/ 2>/dev/null | sed 's|.*/||' | sort -u; }
strangers() {    # strangers REF OTHER: units only OTHER has, installed here. Up to 0.25 they stayed: a timer of the newer
  # release went on failing on schedule after going back, under "nothing of it stays installed"
  local u
  while IFS= read -r u; do
    [[ $u == paas-* && -f $UNITS/$u ]] || continue
    systemctl disable --now "$u" 2>/dev/null || true
    rm -f -- "${UNITS:?}/${u:?}"; say "  removed  $u (not part of $(version_of "$1"))"
  done < <(comm -13 <(units_of "$1") <(units_of "$2"))
  systemctl daemon-reload 2>/dev/null || true
}
run_bootstrap() {     # run_bootstrap [TREE]: that release's own installer steps, from its directory or the checkout
  local ufw=0 rc=0 tree=${1:-$HERE} was=; [[ ! $(ufw status 2>/dev/null) =~ DENY[^$'\n']*172\.30\.0\.0/16 ]] || ufw=1
  [[ -f $tree/pctl/dockerconf.py ]] || was=$(owners_docker "$tree") || was=
  PAAS_MODE=production PAAS_ENABLE_TIMERS=$timers PAAS_TIMERS_HELD=1 PAAS_ENABLE_CONSOLE=1 PAAS_MANAGE_UFW=$ufw \
    "$tree/host/bootstrap.sh" 9<&- || rc=$?
  [[ -z $was ]] || { cat "$was" > "$tree/host/files/docker-daemon.json"; rm -f -- "$was"; }
  [[ $tree != "$HERE" ]] || git -C "$HERE" checkout -q -- host/files/docker-daemon.json 2>/dev/null || true   # also what a run that was cut off left
  return "$rc"
}
owners_docker() {     # owners_docker TREE: a release up to 0.26 puts its own file in the place of /etc/docker/daemon.json. With `data-root` on a
  # larger disk Docker then began with an empty directory (R14-309). So for as long as its steps run, its own file says
  # what the owner's does, and nothing is changed. Prints where that file is kept meanwhile
  local ref own=$1/host/files/docker-daemon.json kept tool
  [[ -f $own ]] && kept=$(mktemp "$KEEP/.daemon.XXXXXX") && cp "$own" "$kept" || return 1
  tool=$(mktemp "$KEEP/.dockerconf.XXXXXX") || return 1
  for ref in "$TARGET" "$FROM"; do git -C "$HERE" show "$ref:pctl/dockerconf.py" > "$tool" 2>/dev/null && break; done
  if [[ -s $tool ]] && python3 -I "$tool" merge "$kept" "${PAAS_DOCKER_DAEMON:-/etc/docker/daemon.json}" > "$kept.new" 2>/dev/null && [[ -s $kept.new ]]; then
    cat "$kept.new" > "$own"; echo "$kept"
  else rm -f -- "$kept"; fi
  rm -f -- "$tool" "$kept.new"
}
checkout() {     # checkout REF: the tree the commands are typed in. `half` is the release an upgrade that was cut off was
  # bringing here: files of both are there then, or empty ones, an index that cannot be read, the lock file of a git that is
  # gone. Nobody's own changes are among them (the plan refuses those). So every file is written again, and what only the
  # other release has goes: git takes that for somebody's own, and would refuse to put it there the next time
  local dot other
  if [[ -n $half ]]; then
    dot=$(git -C "$HERE" rev-parse --absolute-git-dir) || return 1
    for other in "$FROM" "$TARGET" "$half"; do
      rm -f -- "$dot/index.lock" "$dot/HEAD.lock" "$dot/index"          # an index that says: all of that release is here, ...
      git -C "$HERE" read-tree "$other" 2>/dev/null || continue         # ... and that git has not looked at one file of it yet
      git -C "$HERE" -c advice.detachedHead=false checkout -q --force --detach "$1" 2>/dev/null || true
    done
  fi
  git -C "$HERE" -c advice.detachedHead=false checkout -q ${half:+--force} --detach "$1"
}
cut_here() {    # PAAS_UPGRADE_FAULT=kill-at-PLACE: a power cut at that place (tests, the release gate)
  [[ ${PAAS_UPGRADE_FAULT:-} != "kill-at-$1" ]] || { echo "simulated power cut at: $1"; kill -9 $$; }
}
wait_healthy() { # wait_healthy REF: sets why to what is missing, empty when healthy in time
  for _ in $(seq 1 "${PAAS_UPGRADE_WAIT:-60}"); do
    why=$(healthy "$1") && { why=""; return 0; }
    [[ ${PAAS_UPGRADE_FAULT:-} != health || $1 != "$TARGET" ]] || break
    sleep 2
  done
  return 1
}
healthy() {     # healthy REF: that release is what is installed, the front door answers, and all that served serves again
  local missing
  [[ ${PAAS_UPGRADE_FAULT:-} != health || $1 != "$TARGET" ]] || { echo "simulated failure (PAAS_UPGRADE_FAULT=health)"; return 1; }
  installed_is "$1" || { echo "what is installed is not $(version_of "$1") (pctl says: $(runs))"; return 1; }
  front_door || { echo "the front door does not answer"; return 1; }
  [[ -z $console_before || $(console_code) =~ ^(200|302|401)$ ]] || { echo "Bridge (the console on $CONSOLE) does not answer"; return 1; }
  [[ -z $console_before ]] || broker_answers || { echo "Bridge's API does not answer (systemctl status paas-console-broker)"; return 1; }
  missing=$(comm -23 <(printf '%s\n' "$before" | sed '/^$/d') <(serving))
  [[ -z $missing ]] || { echo "not serving: $(tr '\n' ' ' <<<"$missing")"; return 1; }
}
write_journal() {    # write_journal PHASE: on disk before the first change; root's own directory, a new name and a rename
  python3 -I -c 'import json, os, sys, tempfile
path, *rest = sys.argv[1:]
keys = ("phase", "from", "from_version", "to", "label", "started", "copy", "copy_sha256", "console", "checkout", "script",
        "from_tree", "to_tree", "tools")
d = dict(zip(keys, rest))
d["serving"], d["timers"] = [[x for x in v.split() if x] for v in rest[len(keys):]]
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".unfinished.")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=1); f.flush(); os.fsync(f.fileno())
os.replace(tmp, path)
dfd = os.open(os.path.dirname(path), os.O_RDONLY); os.fsync(dfd); os.close(dfd)' "$JOURNAL" \
    "$1" "$FROM" "$(version_of "$FROM")" "$TARGET" "$LABEL" "$started" "$back" "$back_sha" "$console_before" "$HERE" "$HOME_DIR" \
    "$from_tree" "$to_tree" "$tools" "$before" "$held"
}
arm() {         # the unit that takes an upgrade up that died, for as long as its journal is there
  printf '%s\n' "[Unit]" "Description=An upgrade that was cut off: tested and finished, or taken back" \
    "ConditionPathExists=$JOURNAL" "After=docker.service paas-boot.service network.target" "[Service]" "Type=oneshot" \
    "ExecStart=/bin/bash $HOME_DIR/upgrade.sh --resume" "TimeoutStartSec=2h" "StandardOutput=append:$KEEP/resume.log" \
    "StandardError=append:$KEEP/resume.log" "[Install]" "WantedBy=multi-user.target" > "$UNITS/.$RESUME.new" \
    && chmod 0644 "$UNITS/.$RESUME.new" && mv -f "$UNITS/.$RESUME.new" "$UNITS/$RESUME" || return 1
  systemctl daemon-reload 2>/dev/null || true; systemctl enable -q "$RESUME" 2>/dev/null || true
  on_disk
}
on_disk() { timeout 300 sync || true; }      # a power cut now must find it: the kernel writes files out when it likes
settled() {     # the end of it, either way: nothing is left to take up. Up to here the journal is there: killed at any place
  # before, all of this is done again. The timers run by then, or nobody would start them
  on_disk       # what it put in place, before the record that says so goes: units and configuration came by plain copies
  release_timers
  cut_here settling
  rm -f -- "${JOURNAL:?}"; KEEP_SCRIPT=""
  [[ $PHASE != resume ]] || systemctl reset-failed paas-upgrade.service 2>/dev/null || true       # the one that was killed
  systemctl disable -q "$RESUME" 2>/dev/null || true
  rm -f -- "${UNITS:?}/${RESUME:?}"; systemctl daemon-reload 2>/dev/null || true
  [[ $tools != "$KEEP"/tools-* ]] || rm -r -- "${tools:?}"
}

# The timers run what they start from one whole release or the other. They are held all the same, with the autodeploy
# trigger, and Bridge's broker is stopped: a run must not see /etc/paas change under it, and the broker's unit changes
# its user and access in between (one request a second on Bridge took it to its start limit, for good: UPG-06). What a
# timer would have started in between runs at its next time; scheduled jobs whose minute fell inside are recorded as
# missed (docs/upgrade.md).
holding=""
hold() {
  holding=1
  [[ -n $held ]] || return 0
  systemctl stop $held 2>/dev/null || true
  say "  held  $(wc -w <<<"$held") timer(s) while the control plane is replaced"
}
drained() {     # the runs they had started, and a deploy or anything else that holds pctl's lock, have ended; else: busy
  # And a job that runs, where the release from before is one up to 0.26: the installation starts the Docker guard anew, and such a release calls the
  # job failed then and removes its container in the middle of its work. A later one waits for it (jobs.outlived)
  local triggers t
  triggers=$(for t in $held; do systemctl show -p Triggers --value "$t" 2>/dev/null || true; done | xargs || true)
  for _ in $(seq 1 "${PAAS_UPGRADE_DRAIN:-120}"); do
    busy=$(for t in $triggers; do
      [[ $(systemctl show -p ActiveState --value "$t" 2>/dev/null || true) != activating ]] || echo "$t"; done | xargs || true)
    [[ -n $busy || ! -f $LOCKS/pctl.lock || -L $LOCKS/pctl.lock ]] || flock -n "$LOCKS/pctl.lock" true 2>/dev/null \
      || busy="a pctl command that changes something"
    [[ -n $busy ]] || grep -qs '^def outlived' "${from_tree:-}/pctl/jobs.py" \
      || busy=$(timeout 10 docker ps --filter label=paas.job --format '{{.Names}}' 2>/dev/null | head -n 1 || true)
    [[ -n $busy ]] || return 0
    sleep 1
  done
  return 1
}
broker_off() { systemctl stop paas-console-broker.socket paas-console-broker.service 2>/dev/null || true; }
broker_on() {
  systemctl is-enabled -q paas-console-broker.socket 2>/dev/null || return 0
  systemctl reset-failed paas-console-broker.service paas-console-broker.socket paas-hostctl.service 2>/dev/null || true
  systemctl start paas-console-broker.socket 2>/dev/null || true
}
release_timers() {   # the ones that ran, now or before a try that was cut off, and every one that is enabled: a timer the
  # owner paused is disabled. One that is enabled and off was left so by a try that was killed while it held them: up to
  # 0.25 the next, successful upgrade said "Upgraded" over a server without backups, watchdog and jobs until its reboot
  local all t off=""
  [[ -n $holding ]] || return 0
  holding=""
  broker_on
  all=$({ xargs -n1 <<<"$held"; systemctl list-unit-files --state=enabled --plain --no-legend 'paas-*.timer' 'paas-*.path' 2>/dev/null \
    | awk '{print $1}'; } | sed '/^$/d' | sort -u | while IFS= read -r t; do
      [[ $(systemctl show -p LoadState --value "$t" 2>/dev/null || true) == not-found ]] || echo "$t"; done | xargs || true)
  [[ -n $all ]] || return 0
  systemctl start $all 2>/dev/null || true
  for t in $all; do systemctl is-active -q "$t" 2>/dev/null || off+=" $t"; done
  [[ -z $off ]] || say "  warn  not running:$off (systemctl status$off)" >&2
}
trap 'release_timers; [[ -n $KEEP_SCRIPT ]] || gone' EXIT

timers=0; systemctl is-enabled -q paas-reconcile.timer 2>/dev/null && timers=1
held=$(systemctl list-units --type=timer,path --state=active --plain --no-legend 'paas-*.timer' 'paas-*.path' 2>/dev/null | awk '{print $1}' | xargs || true)
retry=""; half=""; tools=""; from_tree=""; to_tree=""; started=$(date -u +%Y-%m-%dT%H:%M:%SZ); why=""; ok=0; busy=""

if [[ $PHASE == resume ]]; then
  KEEP_SCRIPT=1; retry=1; half=$TARGET; phase=$(journal phase)
  step "The upgrade to $LABEL that started $(journal started) was cut off (phase: $phase)"
  back=$(journal copy); back_sha=$(journal copy_sha256); before=$(journal serving); console_before=$(journal console)
  from_tree=$(journal from_tree); to_tree=$(journal to_tree); tools=$(journal tools); started=$(journal started)
  held=$({ xargs -n1 <<<"$held"; journal timers; } | sed '/^$/d' | sort -u | xargs || true)
  snap=$(unused "$stamp-${FROM:0:12}")
  hold; drained || say "  warn  still running: $busy" >&2
  if [[ $phase == judging ]]; then
    broker_on
    step "$LABEL was in place: testing it"
    if wait_healthy "$TARGET"; then ok=1; fi
  else
    why="it was cut off before $LABEL was in place"
  fi
else
  # the new release's own checks and everything it has to download, with nothing changed: up to 0.25 an apt run in progress
  # cost a whole going-back, and what the older release needed again was downloaded in the middle of going back
  step "Preparing $LABEL"
  if [[ ! -f $JOURNAL ]]; then       # git would refuse in the middle of it, with Bridge and the timers stopped
    own=$(comm -12 <(git -C "$HERE" ls-files --others | sort) <(git -C "$HERE" ls-tree -r --name-only "$TARGET" | sort) | sed -n 1,5p | xargs)
    [[ -z $own ]] || die "in $HERE there are files that are not of the release checked out there, where $LABEL has some: $own. Move them away first: nothing was changed"
  fi
  # what runs left that were cut off before their first change; what the journal of an unfinished one names stays
  while IFS= read -r -d '' d; do
    [[ $d == "$HOME_DIR" || $d == "$(journal script)" || $d == "$(journal tools)" ]] || rm -r -- "${d:?}"
  done < <(find "$KEEP" -mindepth 1 -maxdepth 1 -type d \( -name '.tree.*' -o -name 'run-*' -o -name 'tools-*' \) -print0)
  to_tree=$(tree_of "$TARGET") || die "$LABEL could not be unpacked to $LIB/releases: nothing was changed"
  checks_from=$to_tree
  if [[ -n $to_tree ]]; then
    says=$(python3 -I "$to_tree/pctl/pctl.py" --json version 2>&1 | tail -20) || true
    [[ $(python3 -I -c 'import json,sys; print(json.load(sys.stdin)["version"])' <<<"$says" 2>/dev/null) == "$(version_of "$TARGET")" ]] \
      || die "$LABEL does not start on this server ($(tail -1 <<<"$says" | cut -c1-200)): nothing was changed"
    [[ ! -x $to_tree/host/tools.sh ]] || LIB=$LIB "$to_tree/host/tools.sh" fetch || die "a program $LABEL needs could not be downloaded: nothing was changed"
    say "  ok    $LABEL is on disk ($to_tree); nothing uses it yet"
  else
    checks_from=$(mktemp -d "$KEEP/.tree.XXXXXX"); git -C "$HERE" archive "$TARGET" host | tar -x -C "$checks_from"
  fi
  for image in $({ git -C "$HERE" show "$TARGET:edge/compose.yaml" 2>/dev/null || true; } | sed -nE 's/^ *image: *"?([^" #]+@sha256:[0-9a-f]{64})"?.*/\1/p' | sort -u); do
    docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null 2>&1 \
      || die "$image, which $LABEL needs, could not be pulled: nothing was changed"
  done
  # an older target's own checks do not know what the newer release set up, and ask the network even to go back
  checker=$checks_from; [[ -z ${PAAS_UPGRADE_OLDER:-} || ! -x $HERE/host/preflight.sh ]] || checker=$HERE
  if ! checks=$("$checker/host/preflight.sh" 2>&1); then
    grep -E 'FAIL' <<<"$checks" >&2 || printf '%s\n' "$checks" >&2
    die "$LABEL does not install on this server as it is now: nothing was changed"
  fi
  [[ $checks_from != "$KEEP"/.tree.* ]] || rm -r -- "${checks_from:?}"

  step "Saving the current state"
  # An upgrade that was cut off left its journal: what it came from, the copy of /etc/paas made before its first change,
  # and what served and ran then. All of that is still the way back; what is there now is half of each release.
  [[ ! -f $JOURNAL ]] || { half=$(journal to); half=${half:-$TARGET}; }
  if j_from=$(unfinished); then
    retry=1
    [[ -n ${PAAS_UPGRADE_FROM_GIVEN:-} ]] || FROM=$j_from
  fi
  snap=$(unused "$stamp-${FROM:0:12}")
  tar -C "$(dirname "$ETC")" -czf "$snap.etc-paas.tgz" "$(basename "$ETC")" 2>/dev/null \
    && tar -tzf "$snap.etc-paas.tgz" >/dev/null 2>&1 && chmod 0600 "$snap.etc-paas.tgz" && sync -f "$snap.etc-paas.tgz" \
    || { rm -f -- "${snap:?}.etc-paas.tgz"; die "$ETC could not be copied to $KEEP (is the disk full?): nothing was changed"; }
  back=$snap.etc-paas.tgz                                          # going back extracts only these bytes
  back_sha=$(sha256sum "$back" | cut -d' ' -f1)
  if [[ -n $retry ]]; then
    if [[ -f $(journal copy) && $(sha256sum "$(journal copy)" | cut -d' ' -f1) == "$(journal copy_sha256)" ]]; then
      back=$(journal copy); back_sha=$(journal copy_sha256)
    else
      say "  warn  the copy of $ETC from before the unfinished upgrade is gone: going back would use it as it is now"
    fi
  fi
  # the last five of each, by modification time (the way back is one of them whatever its age); names separated by NUL,
  # never split on spaces
  prune() { find "$KEEP" -maxdepth 1 -type f -name "*.$1" ! -path "$back" -printf '%T@\t%p\0' | sort -zrn | tail -zn "+$2" \
    | cut -zf2- | xargs -0r rm -f --; }
  prune etc-paas.tgz 5
  prune log 6
  before=$(serving) || { before=""; say "  warn  neither pctl nor Docker says which apps serve now"; }
  if [[ -n $retry ]]; then                   # what served before the first try counts too, unless it was removed since
    before=$({ printf '%s\n' "$before"; journal serving | while IFS= read -r x; do
      [[ -z $x || ! -e $VAR/apps/$x/active.json ]] || printf '%s\n' "$x"; done; } | sed '/^$/d' | sort -u)
  fi
  say "  kept  $snap.etc-paas.tgz; $(grep -c . <<<"$before" || true) app environment(s) serving"
  [[ -z $retry ]] || say "  note  going back would use $back, from before the unfinished upgrade"
  # Bridge answered before, so it must answer after: 0.22.0's freeze could not start the console front at all, and
  # the upgrade, which looked only at the front door, called that a success (release gate 0.22.0 r1)
  console_before=$(console_code)
  [[ $console_before =~ ^(200|302|401)$ ]] || console_before=$([[ -z $retry ]] || journal console)
  # the release that runs, as a directory going back can start from without the checkout; and the programs beside it
  from_tree=$(tree_of "$FROM") || die "the release that runs now could not be kept in $LIB/releases: nothing was changed"
  tools=$([[ -z $retry ]] || journal tools)
  if [[ -z $tools || ! -d $tools ]]; then
    tools=$(mktemp -d "$KEEP/tools-XXXXXX")
    for f in restic age age-keygen age-inspect; do [[ ! -f $BIN/$f ]] || cp -p "$BIN/$f" "$tools/$f"; done
  fi
  [[ -z $retry ]] || held=$({ xargs -n1 <<<"$held"; journal timers; } | sed '/^$/d' | sort -u | xargs || true)

  old_script=$([[ -z $retry ]] || journal script); KEEP_SCRIPT=1
  write_journal switching || { KEEP_SCRIPT=""; die "$JOURNAL could not be written (is the disk full?): nothing was changed"; }
  arm || { settled; die "$UNITS/$RESUME could not be written: nothing was changed"; }
  [[ $old_script != "$KEEP"/run-* || $old_script == "$HOME_DIR" || ! -d $old_script ]] || rm -r -- "${old_script:?}"
  hold
  if ! drained; then
    if [[ -z $FORCE && -z $retry ]]; then
      settled
      die "$busy is still going after ${PAAS_UPGRADE_DRAIN:-120} s: nothing was changed. Run this again when it has ended, or with --force to go on beside it"
    fi
    say "  warn  $busy is still going after ${PAAS_UPGRADE_DRAIN:-120} s; it may see $ETC change under it" >&2
  fi
  broker_off

  step "Installing $LABEL"
  cut_here before-checkout
  if said=$(checkout "$TARGET" 2>&1); then ok=1; else half=$TARGET; why="$HERE could not be brought to $LABEL ($(tr '\n' ' ' <<<"$said" | cut -c1-300))"; fi
  cut_here checked-out
  if ((ok)) && ! run_bootstrap "$to_tree"; then ok=0; why="the installer steps of $LABEL failed"; fi
  if ((ok)); then write_journal judging || true; broker_on; fi
  cut_here installed
  if ((ok)); then wait_healthy "$TARGET" || ok=0; fi
fi

if ((ok)); then
  [[ $PHASE != resume ]] || checkout "$TARGET" || say "  warn  the checkout $HERE could not be brought to $LABEL, which is what runs (git status)" >&2
  strangers "$TARGET" "$FROM"
  rm -f -- "${KEEP:?}/taken-back.json"
  [[ -z $to_tree || ! -f $to_tree/pctl/stateformat.py ]] || python3 -I "$to_tree/pctl/stateformat.py" record "$KEEP" || true
  # release keys rotate only through a release the old keys signed: the verified tree's list replaces ours
  keys=$(mktemp); git -C "$HERE" show "$TARGET:release-signers" > "$keys" 2>/dev/null || : > "$keys"
  if has_keys "$keys"; then install -m 0644 "$keys" "$SIGNERS"; fi; rm -f -- "${keys:?}"
  if [[ $FROM != "$TARGET" ]]; then
    python3 -I -c 'import json, os, sys, tempfile
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(sys.argv[1]), prefix=".previous.")
with os.fdopen(fd, "w") as f:
    json.dump(dict(zip(("from", "from_version", "to", "ts"), sys.argv[2:])), f, indent=1)
os.replace(tmp, sys.argv[1])' "$PREVIOUS" "$FROM" "$(version_of "$FROM")" "$TARGET" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" || true
  fi
  record "$TARGET" "$LABEL"
  event upgrade.succeeded from="${FROM:0:12}" to="${TARGET:0:12}" release="$LABEL"
  [[ -z $to_tree ]] || forget_releases 2 "${PAAS_SHARE:-/usr/local/share/$(basename "$LIB")}"
  settled          # from here on this is the release a later upgrade comes from
  step "Upgraded"
  "$PCTL" version || true
  say "  previous configuration: $back"
  needs=$(read_key "$KEEP/format.json" min_reader); knew=$(number_of "$FROM" stateformat.py FORMAT)
  if [[ $FROM != "$TARGET" ]] && ((${needs:-1} <= ${knew:-1})); then
    was=$(version_of "$FROM")
    if git -C "$HERE" show "$TARGET:install.sh" 2>/dev/null | grep -- "--rollback)" >/dev/null; then
      say "  to go back to $was: sudo ./install.sh --rollback   (it needs no network)"
    else             # the release that is here now is one from before 0.26: its installer has no such word
      ref=v$was; [[ $(git -C "$HERE" rev-parse -q --verify "refs/tags/$ref^{commit}" 2>/dev/null) == "$FROM" ]] || ref=${FROM:0:12}
      say "  to go back to $was: sudo ./install.sh --upgrade --to $ref"
    fi
  fi
  if [[ -z ${PAAS_UPGRADE_OLDER:-} && $FROM != "$TARGET" && -f $(dirname "$(readlink -f "$PCTL")")/upgradelist.py ]]; then
    timeout 120 "$PCTL" upgrade-list >/dev/null 2>&1 || true       # the first look afterwards; root's hourly audit goes on with it
    say "  what it asks of this server and its apps, and what of that is done: $(basename "$PCTL") upgrade-list"
  fi
  exit 0
fi

restore_etc() {   # the configuration exactly as it was before: the newer version may have rewritten or added files
  local base stage; base=$(basename "$ETC")
  tar -C "$(dirname "$ETC")" -czf "$snap.failed.tgz" "$base" && chmod 0600 "$snap.failed.tgz" || true   # for the post-mortem
  if [[ $(sha256sum "$back" 2>/dev/null | cut -d' ' -f1) != "$back_sha" ]]; then
    say "  warn  $back is not the copy made before the upgrade (changed or gone): not extracted" >&2
    return 1
  fi
  stage=$(mktemp -d "$(dirname "$ETC")/.$base.restore.XXXXXX") || return 1
  if ! tar -C "$stage" -xpzf "$back" || [[ ! -d $stage/$base ]]; then rm -r -- "${stage:?}"; return 1; fi
  rm -rf -- "${ETC:?}.upgrade-failed"; mv "$ETC" "$ETC.upgrade-failed" && mv "$stage/$base" "$ETC" || return 1
  rm -rf -- "${ETC:?}.upgrade-failed" "${stage:?}"
}

failed=$why
if [[ $FROM == "$TARGET" ]]; then
  step "Not healthy: $failed"
  settled
  say "  $LABEL was installed over itself, so there is no other release to go back to; it stays as it is." >&2
  say "  Run 'pctl doctor' and see docs/upgrade.md (Recovering from a failed upgrade)." >&2
  exit 2
fi
step "Going back: $failed"
write_journal going-back || true
broker_off
checkout "$FROM" \
  || { [[ -n $from_tree ]] && say "  warn  the checkout stays at $LABEL; what is installed comes from $from_tree" >&2; }
if [[ -n $from_tree ]] && ! release_whole "$from_tree"; then from_tree=$(tree_of "$FROM") || from_tree=""; fi
if [[ ! -e $ETC && -d $ETC.upgrade-failed ]]; then mv "$ETC.upgrade-failed" "$ETC"; fi       # cut off between the two renames
if restore_etc; then
  say "  restored $ETC from $back (as $LABEL left it: $snap.failed.tgz)"
else
  say "  warn  could not restore $ETC from $back; going back with the configuration as $LABEL left it" >&2
fi
for f in "$tools"/*; do      # the programs as they were: an older installer would download its own versions here
  [[ ! -f $f ]] || cmp -s "$f" "$BIN/${f##*/}" || install -m 0755 "$f" "$BIN/${f##*/}" || true
done
cut_here going-back
# held to the same test as the upgrade: the front door alone answered on a server where no pctl command ran any more
if run_bootstrap "$from_tree"; then
  strangers "$FROM" "$TARGET"; broker_on
  if wait_healthy "$FROM"; then
    record "$FROM" "$(git -C "$HERE" describe --tags --exact-match "$FROM" 2>/dev/null || echo "${FROM:0:12}")"
    event upgrade.rolled_back from="${FROM:0:12}" to="${TARGET:0:12}" release="$LABEL" reason="$failed"
    # whoever started it may not have seen its end: the doctor says it until an upgrade passes (pctl/attention.py)
    python3 -I -c 'import json, sys
with open(sys.argv[1], "w") as f:
    json.dump(dict(zip(("label", "from_version", "reason", "log", "ts"), sys.argv[2:])), f, indent=1)' "$KEEP/taken-back.json" \
      "$LABEL" "$(version_of "$FROM")" "$failed" "${PAAS_UPGRADE_LOG:-$KEEP/resume.log}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" || true
    settled
    say "  back on $(version_of "$FROM") (${FROM:0:12}), with the configuration from before. Reason: $failed"
    [[ $PHASE != resume ]] || exit 0          # taking it back was this run's work, and it is done
    exit 1
  fi
fi
write_journal needs-person || true
say "  the previous version did not come back cleanly either: ${why:-its installer steps failed}." >&2
say "  The configuration from before is in $back. Run 'pctl doctor', then this command again:" >&2
say "  it still knows what ran before ($(version_of "$FROM"); docs/upgrade.md, Recovering from a failed upgrade)." >&2
exit 2
