# Runbook: bootstrap a host

## PoC VM (isolated, no approvals needed)
```bash
sudo poc/vm/create.sh                      # nested KVM VM, SSH on 127.0.0.1:2222 only
poc/sync.sh                                # copy repo to /opt/platform in the VM
ssh -F /var/lib/paas-poc/ssh/config poc 'cd /opt/platform && sudo PAAS_MODE=poc PAAS_MANAGE_UFW=1 host/bootstrap.sh'
ssh -F /var/lib/paas-poc/ssh/config poc 'sudo bash /opt/platform/poc/seed.sh'
ssh -F /var/lib/paas-poc/ssh/config poc 'sudo bash /opt/platform/tests/acceptance/run.sh'
```
Re-running bootstrap must print `changed=0` (idempotency, test T01).

## Production host - APPROVAL GATES
Do not run until each gate is approved by the owner:
1. Provider moved the disk to virtio (or the owner accepts the IDE limits).
2. SSH key login verified; password login disabled (separate change).
3. Approve: adding download.docker.com apt repo, installing Docker + restic, enabling
   `paas-*` units, docker.service drop-in, journald limits (persistent host changes).
4. Approve firewall change: `ufw insert 1 deny from 172.30.0.0/16` (containers -> host).
5. Cloudflare: tunnel created, credentials placed at /run/paas/tunnel (from age file),
   wildcard DNS record created (DNS change).
Then:
```bash
sudo PAAS_MODE=production PAAS_MANAGE_UFW=0 host/bootstrap.sh     # firewall handled by hand
sudoedit /etc/paas/platform.toml                                    # domain, repo_url, registries
sudo install -m600 deploy_key /etc/paas/keys/deploy_key             # read-only deploy key
ssh-keyscan github.com | sudo tee /etc/paas/ssh_known_hosts          # then verify fingerprints
sudo tee /etc/paas/allowed_signers                                   # CI + owner signing keys
sudo PAAS_ENABLE_TIMERS=1 PAAS_ENABLE_CONSOLE=1 PAAS_MODE=production host/bootstrap.sh   # timers + console last
```
Check: `pctl status` shows `automation: on (5/5 timers)`; a failed job appears in `pctl doctor`.
Pause for maintenance: `systemctl stop 'paas-*.timer'` (start them again after).
Recovery if bootstrap misbehaves: `systemctl disable --now 'paas-*.timer'`; Docker can be
stopped without affecting the existing host services (nothing else depends on it).
