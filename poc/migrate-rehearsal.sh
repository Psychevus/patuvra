#!/usr/bin/env bash
# Rehearse moving an existing installation to this repository, in the throwaway install-test VM (never on the
# host itself): install the OLD code the way the live server was installed, deploy test apps, then do exactly
# what the live upgrade will do (host/migrate-id.sh, install.sh --upgrade --from), check that the apps kept
# serving without a restart, and finally go back the documented way. poc/migrate-rehearsal-guest.sh has the steps.
#
#   poc/migrate-rehearsal.sh --old-tree DIR --old-id ID --bundle FILE --from COMMIT --to COMMIT [--keep]
#     --old-tree  the code the live installation runs, as a plain tree (git archive of it)
#     --old-id    its install-path identifier (PRODUCT["id"] in that tree)
#     --bundle    a git bundle of this repository (git bundle create FILE --all)
#     --from      the commit in this repository that matches the old tree (going back returns to it)
#     --to        the commit to upgrade to
#     --keep      leave the VM running afterwards (poc/install-test.sh --destroy removes it)
# The VM, its port (127.0.0.1:47222) and its limits are poc/install-test.sh's; logs go to $PAAS_TEST_LOGS.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OLD_TREE=""; OLD_ID=""; BUNDLE=""; FROM=""; TO=""; KEEP=0
while (($#)); do
  case $1 in
    --old-tree) OLD_TREE=$2; shift ;; --old-id) OLD_ID=$2; shift ;; --bundle) BUNDLE=$2; shift ;;
    --from) FROM=$2; shift ;; --to) TO=$2; shift ;; --keep) KEEP=1 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ -d $OLD_TREE && -f $OLD_TREE/host/bootstrap.sh ]] || { echo "--old-tree DIR (with host/bootstrap.sh) is required" >&2; exit 2; }
[[ $OLD_ID =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { echo "--old-id ID is required" >&2; exit 2; }
[[ -f $BUNDLE ]] || { echo "--bundle FILE is required" >&2; exit 2; }
[[ -n $FROM && -n $TO ]] || { echo "--from and --to are required" >&2; exit 2; }
git bundle verify -q "$BUNDLE" 2>/dev/null || git bundle list-heads "$BUNDLE" >/dev/null || { echo "not a git bundle: $BUNDLE" >&2; exit 2; }
[[ $EUID == 0 ]] || { echo "run as root" >&2; exit 1; }

export PAAS_POC_DIR=${PAAS_POC_DIR:-/var/lib/paas-install-test}
D=$PAAS_POC_DIR; S="ssh -F $D/ssh/config poc"
# a fresh VM with this tree in /opt/platform and no install-test steps run
INSTALL_TEST_ONLY=__no_step__ "$REPO/poc/install-test.sh" --keep
done_() { ((KEEP)) || "$REPO/poc/install-test.sh" --destroy; }
trap done_ EXIT

tar -C "$OLD_TREE" --exclude=.git -czf - . | $S 'sudo rm -rf /opt/old-platform && sudo mkdir -p /opt/old-platform && sudo tar -xzf - -C /opt/old-platform && sudo chown -R root:root /opt/old-platform'
$S 'sudo tee /opt/patuvra.bundle >/dev/null' < "$BUNDLE"
set +e
$S "sudo OLD_ID='$OLD_ID' FROM='$FROM' TO='$TO' bash /opt/platform/poc/migrate-rehearsal-guest.sh" | tee "$D/migrate-rehearsal.log"
rc=${PIPESTATUS[0]}
set -e
install -d -m 0700 "$D/logs"
cp "$D/migrate-rehearsal.log" "$D/logs/"
$S 'sudo tar -C /var/lib/paas-test -czf - migrate 2>/dev/null' > "$D/logs/migrate-rehearsal.tgz" 2>/dev/null || true
exit "$rc"
