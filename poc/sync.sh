#!/usr/bin/env bash
# Copy the working tree (not .git) into the PoC VM at /opt/platform. Run on the host.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSHCFG=${POC_SSH_CONFIG:-/var/lib/paas-poc/ssh/config}
tar -C "$REPO" --exclude=.git -czf - . | ssh -F "$SSHCFG" poc \
  'sudo rm -rf /opt/platform.new && sudo mkdir -p /opt/platform.new && sudo tar -xzf - -C /opt/platform.new \
   && sudo rm -rf /opt/platform && sudo mv /opt/platform.new /opt/platform && sudo chown -R root:root /opt/platform && sudo chmod 755 /opt/platform'
echo "synced $(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo uncommitted) -> poc:/opt/platform"
