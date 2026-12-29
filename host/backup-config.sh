#!/usr/bin/env bash
# Snapshot host configuration before a platform change (root-only, on this host).
# Usage: sudo host/backup-config.sh [label]   -> prints the backup directory
set -euo pipefail
export LC_ALL=C.UTF-8 PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; unset LANGUAGE CDPATH; umask 022      # the same for whoever calls (host/os.sh)
for v in ${!DOCKER_@} ${!COMPOSE_@}; do [[ $v == DOCKER_CONFIG ]] || unset "$v"; done; export DOCKER_CONTEXT=default
label=${1:-manual}
B=/root/backups/$(date -u +%Y%m%dT%H%M%SZ)-$label
umask 077; mkdir -p "$B"
# Private keys and password hashes never sit in a checkpoint in plaintext. age refuses to mix post-quantum and
# classic recipients in one file (that would make the file quantum-vulnerable), so there are two copies:
#   keys.owner.age  to the owner's vault recipients (post-quantum hybrid where enrolled): survives a lost host key
#   keys.host.age   to this host's age key: a rollback on this machine needs nobody else
# Fail closed: a copy that cannot be encrypted is left out (the keys stay in place on the host), and keys.list says so.
mapfile -t KEYS < <(cd / && ls -d etc/paas/keys etc/paas/backup.env etc/ssh/ssh_host_*_key etc/letsencrypt/archive \
  etc/letsencrypt/keys etc/shadow etc/gshadow etc/wireguard 2>/dev/null)
EXCL=(); for k in "${KEYS[@]}"; do EXCL+=("--exclude=$k"); done
tar -C / "${EXCL[@]}" -czf "$B/etc.tar.gz" etc 2>/dev/null
RCP=$(mktemp -d); trap 'rm -rf "$RCP"' EXIT
python3 -c 'import json; [print(r["key"]) for r in json.load(open("/etc/paas/vault.json")).get("recipients", [])]' \
  > "$RCP/owner" 2>/dev/null || true
cp /etc/paas/keys/host.recipient "$RCP/host" 2>/dev/null || true
printf '%s\n' "${KEYS[@]}" > "$B/keys.list"
for who in owner host; do
  if command -v age >/dev/null && [[ -s $RCP/$who ]] && tar -C / -cz "${KEYS[@]}" 2>/dev/null | age -R "$RCP/$who" -o "$B/keys.$who.age"; then
    echo "sealed: keys.$who.age" >> "$B/keys.list"
  else
    rm -f "$B/keys.$who.age"; echo "NOT sealed for $who (age or recipient unavailable)" >> "$B/keys.list"
  fi
done
dpkg --get-selections > "$B/dpkg-selections.txt"
dpkg-query -W -f '${Package}\t${Version}\n' > "$B/packages.txt"      # what to go back to: `apt-get install PACKAGE=VERSION`
apt-mark showmanual > "$B/apt-manual.txt"
iptables-save > "$B/iptables.rules" 2>/dev/null || true
ip6tables-save > "$B/ip6tables.rules" 2>/dev/null || true
ufw status verbose > "$B/ufw-status.txt" 2>&1 || true
systemctl list-unit-files --no-legend --no-pager > "$B/unit-files.txt"
systemctl list-units --state=running --no-legend --no-pager > "$B/running-units.txt"
sysctl -a 2>/dev/null > "$B/sysctl.txt"
ss -tulpnH > "$B/listening.txt"
ip addr > "$B/ip-addr.txt"; ip route > "$B/ip-route.txt"
findmnt -l > "$B/mounts.txt"
(cd "$B" && sha256sum ./* > SHA256SUMS)
echo "$B"
