#!/usr/bin/env bash
# What the unit suite needs beyond a plain Ubuntu 24.04 or Debian 12, so that CI checks what an installed host has instead
# of skipping it (TST-08 of the reassessment of 0.25.0: restic round trips, post-quantum vault encryption and direct HTTPS
# were never run there, and nothing said so). Everything pinned comes from where the platform itself takes it: restic and
# age from host/tools.sh, the proxy from the image edge/compose.yaml names. As root on a throw-away machine.
#   sudo tools/ci/unit-tools.sh      prints the proxy binary's path as its last line (PAAS_TEST_CADDY)
# PAAS_CI_CADDY=FILE: the proxy binary of that image, where there is no Docker to take it out with (a container).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssh-client openssh-server git gnupg rsync ufw acl curl bzip2 ca-certificates openssl \
  postgresql postgresql-client python3 python3-cryptography python3-prometheus-client util-linux iproute2 >/dev/null
# the account an installation gives the panel's service: what it can reach is tested as that user (host/bootstrap.sh)
id paas-broker >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paas-broker
export LIB=/opt/paas-ci
mkdir -p "$LIB"
host/tools.sh fetch
for t in "$LIB"/tools/restic-*/restic "$LIB"/tools/age-*/age "$LIB"/tools/age-*/age-keygen "$LIB"/tools/age-*/age-inspect; do
  install -m 0755 "$t" /usr/local/bin/
done
if [[ -n ${PAAS_CI_CADDY:-} ]]; then install -m 0755 "$PAAS_CI_CADDY" "$LIB/caddy"
else
  image=$(sed -n 's/^ *image: *\([^ ]*caddy:[^ ]*@sha256:[0-9a-f]*\).*/\1/p' edge/compose.yaml | head -1)
  [[ -n $image ]] || { echo "edge/compose.yaml names no pinned proxy" >&2; exit 1; }
  c=$(docker create "$image")
  docker cp "$c:/usr/bin/caddy" "$LIB/caddy" >/dev/null
  docker rm "$c" >/dev/null
fi
{ restic version; age --version; "$LIB/caddy" version; } >&2
echo "$LIB/caddy"
