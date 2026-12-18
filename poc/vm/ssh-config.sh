#!/usr/bin/env bash
# The ssh configuration for a disposable VM made by poc/vm/create.sh (the same as poc/install-test.sh writes):
# `ssh -F $PAAS_POC_DIR/ssh/config poc`. Reads PAAS_POC_DIR and PAAS_POC_SSH_PORT.
set -euo pipefail
D=${PAAS_POC_DIR:-/var/lib/paas-poc}
install -d -m 0700 "$D" "$D/ssh"
cat > "$D/ssh/config" <<CFG
Host poc
  HostName 127.0.0.1
  Port ${PAAS_POC_SSH_PORT:-2222}
  User poc
  IdentityFile $D/ssh/poc_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile $D/ssh/known_hosts
  StrictHostKeyChecking accept-new
  LogLevel ERROR
  ConnectTimeout 8
  ServerAliveInterval 30
CFG
