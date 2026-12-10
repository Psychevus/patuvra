#!/usr/bin/env bash
# The public repository with a fresh history (docs/publishing.md): one first commit holding exactly the files of a
# reviewed ref of this private repository, checked before it exists anywhere else. Never pushes.
#
#   tools/publish/fresh-history.sh --ref REF --out DIR --author "Name <address>" [--deny-file FILE]
#
#   --ref        the commit, branch or tag to publish (its files only: no history, no other branch, no tag)
#   --out        a new, empty directory for the public repository
#   --author     author and committer of the first commit: the public project identity, not a personal address
#   --deny-file  words that must not appear (this installation's IPs, domains, names), one per line, kept outside
#                the repository (tools/publish/hygiene.py)
#
# Then: the hygiene scan, the release gate (PAAS_RELEASE=1) and the unit tests run in DIR. Every one must pass.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REF="" OUT="" AUTHOR="" DENY=""
die() { echo "fresh-history: $*" >&2; exit 1; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --ref) REF=${2:-}; shift ;;
    --out) OUT=${2:-}; shift ;;
    --author) AUTHOR=${2:-}; shift ;;
    --deny-file) DENY=${2:-}; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done
[[ -n $REF && -n $OUT && -n $AUTHOR ]] || die "--ref, --out and --author are required (see --help)"
[[ $AUTHOR =~ ^([^<>]+)\ \<([^<>@[:space:]]+@[^<>[:space:]]+)\>$ ]] || die "--author must look like: Name <address>"
NAME=${BASH_REMATCH[1]} MAIL=${BASH_REMATCH[2]}
[[ -z $DENY || -f $DENY ]] || die "--deny-file $DENY does not exist"
SHA=$(git -C "$HERE" rev-parse --verify "$REF^{commit}") || die "no such ref: $REF"
[[ ! -e $OUT || -z $(ls -A "$OUT" 2>/dev/null) ]] || die "$OUT exists and is not empty"
case "$(cd "$(dirname "$OUT")" 2>/dev/null && pwd)/" in "$HERE"/*) die "--out must be outside this repository" ;; esac

mkdir -p "$OUT"
git -C "$HERE" archive --format=tar "$SHA" | tar -x -C "$OUT"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$OUT/pctl/pctl.py")
git -C "$OUT" init -q -b main
git -C "$OUT" add -A
GIT_AUTHOR_NAME=$NAME GIT_AUTHOR_EMAIL=$MAIL GIT_COMMITTER_NAME=$NAME GIT_COMMITTER_EMAIL=$MAIL \
  git -C "$OUT" -c commit.gpgsign=false commit -q -m "Patuvra ${VERSION:-} (first public release)"
echo "fresh-history: $OUT holds $(git -C "$OUT" ls-files | wc -l) files of ${SHA:0:12} in one commit ($(git -C "$OUT" rev-parse --short HEAD))"

fail=0
echo "== hygiene"
python3 -I "$OUT/tools/publish/hygiene.py" --history ${DENY:+--deny-file "$DENY"} "$OUT" || fail=1
echo "== release gate"
(cd "$OUT" && PAAS_RELEASE=1 GIT_CONFIG_GLOBAL=/dev/null python3 -m unittest tests/unit/test_publication.py 2>&1 | tail -n 4) || fail=1
(cd "$OUT" && PAAS_RELEASE=1 GIT_CONFIG_GLOBAL=/dev/null python3 -m unittest tests/unit/test_publication.py >/dev/null 2>&1) || fail=1
echo "== unit tests"
(cd "$OUT" && GIT_CONFIG_GLOBAL=/dev/null python3 -m unittest discover -s tests/unit >/dev/null 2>&1) && echo "unit tests: ok" \
  || { echo "unit tests: FAILED"; fail=1; }
if ((fail)); then
  echo "fresh-history: NOT ready to publish (see above). $OUT is left for inspection; nothing was pushed."
  exit 1
fi
echo "fresh-history: ready. Nothing was pushed. To publish, create the public repository, then:"
echo "  git -C $OUT remote add origin <public repository URL> && git -C $OUT push -u origin main"
