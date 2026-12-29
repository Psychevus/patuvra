#!/usr/bin/env bash
# Publishes a release, on the maintainer's machine (the one with the release key; Git Bash on Windows works too).
#   tools/release/publish.sh --check                 everything that must be true first; changes nothing, signs nothing
#   tools/release/publish.sh --publish [--key FILE]  the same checks, then the signed tag, the release files, the release
# It refuses unless: the checkout is clean and is the public main; the release gate proved this very tree (its evidence
# and its logs are in it, PAAS_RELEASE=1 tests/unit/test_publication.py); GitHub enforces the rulesets of
# tools/release/rulesets.json (REL-PROTECTED); and no such tag exists yet. The key's passphrase is asked for by git and by
# ssh-keygen and goes nowhere else. Run it again after a failure: what is done already is checked and not done twice.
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
there=$(git ls-remote "$REMOTE" "refs/tags/$TAG^{}" | cut -f1)
[[ -z $there || $there == "$HEAD" ]] || fail "$TAG exists and names another commit (${there:0:12}): a release tag is never moved"
[[ -z $there ]] && echo "ok    $TAG does not exist yet" || echo "ok    $TAG is there already and names this commit"
[[ $MODE == publish ]] || { echo "everything is ready: tools/release/publish.sh --publish"; exit 0; }

verify_tag() { git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=release-signers verify-tag "$TAG" >/dev/null 2>&1; }
if ! git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  git -c gpg.format=ssh -c user.signingkey="$KEY" tag -s "$TAG" -m "$NAME $VERSION"
fi
[[ $(git rev-parse "$TAG^{commit}") == "$HEAD" ]] || fail "the local tag $TAG names another commit: git tag -d $TAG"
verify_tag || fail "$TAG is not signed by a key in release-signers: git tag -d $TAG, then again with --key"
echo "ok    $TAG is signed by a key in release-signers"
OUT=${PAAS_PUBLISH_OUT:-../release-$VERSION}
if ! tools/release/verify.sh "$OUT" >/dev/null 2>&1; then
  "$PY" -I tools/release/attest.py --tag "$TAG" --out "$OUT"
  rm -f "$OUT/SHA256SUMS.sig"
  ssh-keygen -Y sign -f "$KEY" -n patuvra-release "$OUT/SHA256SUMS"
fi
tools/release/verify.sh "$OUT"
awk -v v="## $VERSION" 'index($0, v) == 1 {on = 1; next} on && /^## / {exit} on' CHANGELOG.md > "$OUT/.notes.md"
[[ -s $OUT/.notes.md ]] || fail "CHANGELOG.md has no section for $VERSION"
[[ -n $there ]] || git push "$REMOTE" "refs/tags/$TAG"
if gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then echo "ok    the release $TAG exists on GitHub already"; exit 0; fi
gh release create "$TAG" --repo "$REPO" --verify-tag --title "$NAME $VERSION" --notes-file "$OUT/.notes.md" \
  "$OUT"/patuvra-"$VERSION".* "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.sig"
echo "published: $REPO_URL/releases/tag/$TAG"
