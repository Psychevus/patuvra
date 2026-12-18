#!/usr/bin/env bash
# Seeds the PoC VM (run as root inside the VM after host/bootstrap.sh):
#  - a loopback-only registry standing in for GHCR
#  - test images v1, v2, v3-broken built locally (standing in for CI)
#  - a signed desired-state repo at /srv/git/state.git with encrypted secrets
# Canary secret values are kept only on tmpfs (/run/poc/canaries) for leak tests.
set -euo pipefail
P=${PAAS_REPO:-/opt/platform}
REG=127.0.0.1:5000
REGISTRY_IMAGE=docker.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c

if ! docker inspect poc-registry >/dev/null 2>&1; then
  docker run -d --name poc-registry --restart unless-stopped -p 127.0.0.1:5000:5000 \
    --label paas.platform=true --log-driver journald -e REGISTRY_LOG_LEVEL=info -e REGISTRY_STORAGE_DELETE_ENABLED=false \
    -v poc-registry:/var/lib/registry "$REGISTRY_IMAGE" >/dev/null
fi
for _ in $(seq 1 40); do curl -fs "http://$REG/v2/" >/dev/null && break; sleep 0.5; done

build() { local tag=$1; shift
  # SEED_PREBUILT=1: images were built elsewhere (PoC VM) and loaded here - no builds on production
  if [[ ${SEED_PREBUILT:-0} == 1 ]]; then docker image inspect "$REG/testapp:$tag" >/dev/null
  else docker build -q -t "$REG/testapp:$tag" "$@" "$P/poc/testapp" >/dev/null; fi
  docker push -q "$REG/testapp:$tag" >/dev/null
  docker inspect --format '{{index .RepoDigests 0}}' "$REG/testapp:$tag"; }
V1=$(build v1 --build-arg APP_VERSION=v1)
V2=$(build v2 --build-arg APP_VERSION=v2)
V3=$(build v3-broken --build-arg APP_VERSION=v3 --build-arg FAIL_HEALTH=1)
printf 'V1=%s\nV2=%s\nV3=%s\n' "$V1" "$V2" "$V3" > /root/poc-images.env

install -d -m 0700 /root/.poc
[[ -f /root/.poc/signing ]] || ssh-keygen -q -t ed25519 -N '' -C platform-ci -f /root/.poc/signing
echo "platform-ci namespaces=\"git\" $(cat /root/.poc/signing.pub)" > /etc/paas/allowed_signers
install -m 0400 /root/.poc/signing /etc/paas/keys/poc-signing && install -m 0444 /root/.poc/signing.pub /etc/paas/keys/poc-signing.pub
[[ -f /root/.poc/recovery.agekey ]] || age-keygen -o /root/.poc/recovery.agekey 2>/dev/null

[[ -d /srv/git/state.git ]] || git init -q --bare -b main /srv/git/state.git
W=/root/state
rm -rf "$W"; git clone -q /srv/git/state.git "$W" 2>/dev/null
cd "$W"
git config user.name platform-ci; git config user.email ci@poc.test
git config gpg.format ssh; git config user.signingkey /root/.poc/signing; git config commit.gpgsign true
cp -r "$P/examples/state/apps" .
sed -i "s|__IMAGE__|$V1|" apps/hello/compose.yaml apps/other/compose.yaml

umask 077; install -d -m 0700 /run/poc
TOKEN="CANARY-TOKEN-$(head -c12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
DBPW="CANARYPW$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf 'API_TOKEN=%s\nDATABASE_URL=postgres://app:%s@db.internal:5432/app\n' "$TOKEN" "$DBPW" > /run/poc/hello.env
printf '%s\n%s\n' "$TOKEN" "$DBPW" > /run/poc/canaries
mkdir -p keys
{ cat /etc/paas/keys/host.recipient; age-keygen -y /root/.poc/recovery.agekey; } > keys/recipients.txt
pctl secrets encrypt --scope hello/production --recipients keys/recipients.txt --out apps/hello/secrets.production.env.age < /run/poc/hello.env >/dev/null
shred -u /run/poc/hello.env
git add -A
git commit -q -m "seed: hello v1 (production+staging), other v1"
git push -q origin main
# what `pctl setup --apply` does when it makes the state repository: the broker's read entries on it (R11-26), so the
# acceptance suite's second bootstrap run (T01) has nothing to set
/usr/local/sbin/pctl broker-access apply >/dev/null
echo "seeded: $(git log --oneline -1) | images: v1 ${V1##*@sha256:} v2 ${V2##*@sha256:} v3 ${V3##*@sha256:}" | cut -c1-200
