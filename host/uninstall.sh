#!/usr/bin/env bash
# Roll back the platform foundation. Keeps Docker data unless --purge-data is given.
#   sudo host/uninstall.sh               # stop platform, remove units/config hooks, keep docker + data
#   sudo host/uninstall.sh --purge-docker # also remove Docker CE packages and its apt source
#   sudo host/uninstall.sh --purge-data   # ALSO delete /var/lib/docker, /var/lib/paas and every /var/lib/paas-*
#                                         # (root's own copies of /etc/paas and the state repository too: destructive)
set -euo pipefail
PURGE_DOCKER=0; PURGE_DATA=0
for a in "$@"; do case $a in --purge-docker) PURGE_DOCKER=1 ;; --purge-data) PURGE_DOCKER=1; PURGE_DATA=1 ;; esac; done
echo "[uninstall] stopping timers and units"
# by name: `disable` takes no glob, so a pattern stopped nothing and every timer outlived its service file
mapfile -t timers < <(systemctl list-unit-files --no-legend 'paas-*.timer' 2>/dev/null | awk '{print $1}')
((${#timers[@]} == 0)) || systemctl disable --now "${timers[@]}" 2>/dev/null || true
systemctl stop 'paas-*.service' 2>/dev/null || true                    # a run in progress (stop matches loaded units)
systemctl disable --now paas-boot.service 2>/dev/null || true
systemctl disable paas-registry-fence.service 2>/dev/null || true   # its table stays until reboot (no open registry meanwhile)
if systemctl is-enabled -q paas-ingress.service 2>/dev/null || systemctl is-active -q paas-ingress.service 2>/dev/null; then
  systemctl disable --now paas-ingress.service 2>/dev/null || true     # direct HTTPS (pctl ingress): close what it opened
  if command -v ufw >/dev/null; then for port in 80 443; do ufw delete allow "$port/tcp" >/dev/null 2>&1 || true; done; fi
  echo "[uninstall] direct HTTPS stopped; ports 80 and 443 closed in ufw"
fi
if command -v docker >/dev/null && systemctl is-active -q docker; then
  for p in $(docker compose ls -a --format json 2>/dev/null | python3 -c 'import json,sys; print(" ".join(x["Name"] for x in json.load(sys.stdin)))'); do
    docker compose -p "$p" down --remove-orphans >/dev/null 2>&1 || true
  done
fi
rm -f /etc/systemd/system/paas-*.service /etc/systemd/system/paas-*.timer
rm -rf /etc/systemd/system/paas-ingress.service.d
rm -f /etc/systemd/system/docker.service.d/paas-secrets.conf
rm -f /etc/systemd/journald.conf.d/paas.conf /etc/apt/apt.conf.d/52paas-unattended-upgrades
rm -f /usr/local/sbin/pctl /usr/local/sbin/paas-console-front /usr/local/sbin/paas-routewatch /usr/local/sbin/paas-intake \
  /usr/local/sbin/paas-metrics-export /etc/sudoers.d/paas
systemctl daemon-reload; systemctl restart systemd-journald
if ((PURGE_DOCKER)); then
  echo "[uninstall] removing Docker CE"
  apt-get purge -y docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin >/dev/null || true
  rm -f /etc/apt/sources.list.d/docker.sources /etc/apt/keyrings/docker.asc /etc/docker/daemon.json
fi
if ((PURGE_DATA)); then
  echo "[uninstall] deleting /var/lib/docker /var/lib/paas /var/lib/paas-* /etc/paas (keys included!)"
  rm -rf /var/lib/docker /var/lib/containerd /var/lib/paas /etc/paas /run/paas
  # Every directory of the platform's own beside them (R10-1: up to 0.22.0 the purge left root's copies of /etc/paas in
  # /var/lib/paas-upgrades, keys and secrets included, the state repository in /var/lib/paas-git, the network-change
  # records and the build worker's tree): certificates and the ACME account key, the intake's, the standby's, the
  # ledger's mirror; and what is on tmpfs under /run (gone at the next boot anyway).
  rm -rf /var/lib/paas-* /var/lib/private/paas-* /run/paas-*
fi
echo "[uninstall] done. Host config snapshots: /root/backups/"
