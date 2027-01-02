#!/usr/bin/env bash
# Publishes a release, on the maintainer's machine (the one with the release key; Git Bash on Windows works too).
#   tools/release/publish.sh --check                 everything that must be true first; changes nothing, signs nothing
#   tools/release/publish.sh --publish [--key FILE]  the same checks, then the signed tag, the release files, the release
# It refuses unless: the checkout is clean and is the public main; the release gate proved this very tree (its evidence
# and its logs are in it, PAAS_RELEASE=1 tests/unit/test_publication.py); GitHub enforces the rulesets of
# tools/release/rulesets.json (REL-PROTECTED); and no such tag exists yet. The key's passphrase is asked for by git and by
# ssh-keygen and goes nowhere else. Run it again after a failure: what is done already is checked and not done twice.
# Checked means compared with what this tag makes (tools/release/assets.py; R-03 of the review of 0.27.0): the release files
# are made again on every run, a file here or on GitHub that is another one, or none of this release, stops it by name, and
# what is only missing is put there. Nothing that is on GitHub already is replaced or deleted.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
MODE="" KEY=~/.ssh/patuvra_release REMOTE=origin
while (($#)); do case $1 in
  --check|--publish) MODE=${1#--} ;;
  --key) [[ $# -ge 2 && -f $2 ]] || { echo "--key needs the release key's file" >&2; exit 2; }; KEY=$2; shift ;;
  --remote) [[ $# -ge 2 ]] || { echo "--remote needs a name" >&2; exit 2; }; REMOTE=$2; shift ;;
  *) echo "unknown option: $1" >&2; exit 2 ;;
esac; shift; done
[[ -n $MODE ]] || { sed -n '2,4p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
PY=""      # on Windows `python3` can be the Store's placeholder, which is there and runs nothing
for c in python3 python py; do "$c" -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1 && { PY=$c; break; }; done
[[ -n $PY ]] || { echo "Python 3.11 or newer is missing" >&2; exit 1; }
export PYTHONUTF8=1
VERSION=$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' pctl/pctl.py | head -1)
product() { "$PY" -I -c 'import runpy, sys; print(runpy.run_path("pctl/product.py")["PRODUCT"][sys.argv[1]] or "")' "$1"; }
REPO_URL=$(product repository) NAME=$(product name)
REPO=${REPO_URL#https://github.com/} TAG=v$VERSION
fail() { echo "not published: $*" >&2; exit 1; }
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -n $REPO ]] || fail "no version or no public repository in this tree"

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

echo "== $TAG for $REPO =="
[[ -z $(git status --porcelain --untracked-files=no) ]] || fail "the checkout has uncommitted changes"
HEAD=$(git rev-parse HEAD)
url=$(git remote get-url "$REMOTE") || fail "no remote $REMOTE"
[[ ${url%.git} == "$REPO_URL" || -n ${PAAS_PUBLISH_TEST:-} ]] || fail "$REMOTE is $url, not $REPO_URL"
main=$(git ls-remote "$REMOTE" refs/heads/main | cut -f1)
[[ $main == "$HEAD" ]] || fail "$REMOTE's main is ${main:0:12}, this checkout is ${HEAD:0:12}"
echo "ok    the checkout is clean and is the public main (${HEAD:0:12})"
"$PY" -I tools/release/evidence.py check || fail "the release gate has not proved this tree (docs/release-gate.md)"
PAAS_RELEASE=1 "$PY" -m unittest tests/unit/test_publication.py || fail "something is open before publication"
echo "ok    the release gate proved this tree, and nothing is open before publication"
"$PY" -I tools/release/rulesets.py check "$REPO" ${PAAS_PUBLISH_API:+--api "$PAAS_PUBLISH_API"} \
  || fail "GitHub does not enforce the rulesets (docs/governance.md)"
"$PY" -I tools/release/keys.py show > "$WORK/keys" || { cat "$WORK/keys" >&2; fail "release-signers and get.sh do not list the same usable keys"; }
grep '^one key' "$WORK/keys" | sed 's/^/note  /' || true
"$PY" -I tools/competitors.py check --within 7 > /dev/null 2> "$WORK/others" || sed 's/^/note  /' "$WORK/others"      # no reason to hold a fix back
there=$(git ls-remote "$REMOTE" "refs/tags/$TAG^{}" | cut -f1)
[[ -z $there || $there == "$HEAD" ]] || fail "$TAG exists and names another commit (${there:0:12}): a release tag is never moved"
[[ -z $there ]] && echo "ok    $TAG does not exist yet" || echo "ok    $TAG is there already and names this commit"
# the notes: all since the last release people could have, which its public tag says (U-01: 0.27.0's sent them to 0.26.0
# "below", and that was not there)
since=$(git ls-remote --tags "$REMOTE" 'refs/tags/v*' | sed -n 's|.*refs/tags/v\([0-9]*\.[0-9]*\.[0-9]*\)$|\1|p' \
  | "$PY" -I -c 'import sys; n = lambda v: tuple(map(int, v.split("."))); print(max((v for v in sys.stdin.read().split() if n(v) < n(sys.argv[1])), key=n, default=""))' "$VERSION")
"$PY" -I tools/release/notes.py --version "$VERSION" --tag "$TAG" ${since:+--since "$since"} > "$WORK/notes.md" \
  || fail "the release's notes send the reader to what is not there (CHANGELOG.md)"
# the tag names whoever made the commit on main, which is public already, and not this machine's git identity (N-08: the
# first tag of 0.27.0 carried a private address)
WHO=$(git log -1 --format=%an HEAD) MAIL=$(git log -1 --format=%ae HEAD)
[[ $MODE == publish ]] || { echo "everything is ready: tools/release/publish.sh --publish"; exit 0; }

if [[ -n $there ]]; then      # signed and pushed by an earlier run, here or on another machine: that object, not a new one
  theirs=$(git ls-remote "$REMOTE" "refs/tags/$TAG" | cut -f1)
  git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || git fetch -q --no-tags "$REMOTE" "refs/tags/$TAG:refs/tags/$TAG"
  [[ $(git rev-parse "refs/tags/$TAG") == "$theirs" ]] || fail "the local tag $TAG is another object than $REMOTE's: git tag -d $TAG, then again"
fi
verify_tag() { git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=release-signers verify-tag "$TAG" >/dev/null 2>&1; }
if ! git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  GIT_COMMITTER_NAME=$WHO GIT_COMMITTER_EMAIL=$MAIL git -c gpg.format=ssh -c user.signingkey="$KEY" tag -s "$TAG" -m "$NAME $VERSION"
fi
tagger=$(git for-each-ref --format='%(taggeremail)' "refs/tags/$TAG"); tagger=${tagger//[<>]/}
[[ -n $there || $tagger == "$MAIL" ]] || fail "the local tag $TAG carries the address $tagger, the commit $MAIL: git tag -d $TAG, then again"
[[ $(git rev-parse "$TAG^{commit}") == "$HEAD" ]] || fail "the local tag $TAG names another commit: git tag -d $TAG"
verify_tag || fail "$TAG is not signed by a key in release-signers: git tag -d $TAG, then again with --key"
echo "ok    $TAG is signed by a key in release-signers"
OUT=${PAAS_PUBLISH_OUT:-../release-$VERSION}
same() {   # same HAVE WHERE: 0 all there, 3 some missing; anything else in it stops here, each file named
  local rc=0; "$PY" -I tools/release/assets.py compare "$WORK/made" "$1" > "$WORK/said" || rc=$?
  ((rc == 0 || rc == 3)) || { sed 's/^/  /' "$WORK/said" >&2; fail "$2 has files that are not this release's: look at them, nothing was changed"; }
  return "$rc"
}
"$PY" -I tools/release/attest.py --tag "$TAG" --out "$WORK/made" >/dev/null
mkdir -p "$OUT"; rm -f "$OUT/.notes.md"          # up to 0.27 the notes were kept beside the files
if ! same "$OUT" "$OUT"; then
  while read -r f; do [[ -e $OUT/$f || ! -e $WORK/made/$f ]] || cp "$WORK/made/$f" "$OUT/$f"; done < <("$PY" -I tools/release/assets.py list "$WORK/made" | tr -d '\r')
fi
if ! tools/release/verify.sh "$OUT" >/dev/null 2>&1; then
  rm -f "$OUT/SHA256SUMS.sig"
  ssh-keygen -Y sign -f "$KEY" -n patuvra-release "$OUT/SHA256SUMS"
  "$PY" -I tools/release/dsse.py sign "$OUT/patuvra-$VERSION.provenance.json" --key "$KEY" --out "$OUT/patuvra-$VERSION.intoto.jsonl"
fi
tools/release/verify.sh "$OUT"
FILES=(); while read -r f; do FILES+=("$f"); done < <("$PY" -I tools/release/assets.py list "$OUT" | tr -d '\r')
[[ -n $there ]] || git push "$REMOTE" "refs/tags/$TAG"

on_github() {   # what the release holds, into $WORK/theirs; 0 it exists, 1 it does not. An answer that cannot be read is neither
  rm -rf "$WORK/theirs"; mkdir "$WORK/theirs"; DRAFT=false
  local all; if ! all=$(gh release view "$TAG" --repo "$REPO" --json isDraft,assets --jq '.isDraft, .assets[].name' 2>"$WORK/err"); then
    grep -qi 'release not found' "$WORK/err" && return 1
    cat "$WORK/err" >&2; fail "GitHub did not say whether the release $TAG exists"
  fi
  { read -r DRAFT; } <<<"$all"
  [[ $(wc -l <<<"$all") -le 1 ]] || gh release download "$TAG" --repo "$REPO" --dir "$WORK/theirs" || fail "the files of the release $TAG could not be read back"
}
if on_github; then
  if ! same "$WORK/theirs" "the release $TAG on GitHub"; then
    echo "the release $TAG on GitHub is not whole:"; sed 's/^/  /' "$WORK/said"
    more=(); for f in "${FILES[@]}"; do [[ -e $WORK/theirs/$f ]] || more+=("$OUT/$f"); done
    gh release upload "$TAG" --repo "$REPO" "${more[@]}"
  fi
else
  gh release create "$TAG" --repo "$REPO" --verify-tag --title "$NAME $VERSION" --notes-file "$WORK/notes.md" "${FILES[@]/#/$OUT/}"
fi
on_github || fail "the release $TAG is not on GitHub"
same "$WORK/theirs" "the release $TAG on GitHub" || { sed 's/^/  /' "$WORK/said" >&2; fail "the release $TAG on GitHub is still not whole: run this again"; }
tools/release/verify.sh "$WORK/theirs" >/dev/null || fail "the release $TAG on GitHub is not signed by a key in release-signers"
[[ $DRAFT != true ]] || gh release edit "$TAG" --repo "$REPO" --draft=false      # gh makes a draft first: one that was cut off is still one
echo "published: $REPO_URL/releases/tag/$TAG, its ${#FILES[@]} files read back and the same"
