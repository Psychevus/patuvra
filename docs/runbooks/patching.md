# Runbook: security patching and Docker maintenance (policy since 0.4.0)

| What | When | How | Verified by |
|---|---|---|---|
| Ubuntu security updates | daily, automatic | unattended-upgrades (Ubuntu origins) | `host/maintenance.sh status` |
| Docker CE, containerd | weekly window Sun 04:30 UTC, or now for an urgent fix | `paas-maintenance.timer` -> `host/maintenance.sh docker --if-pending` | result in `/var/lib/paas/maintenance.json`; doctor (high) if it failed |
| Reboots (kernel, libc) | owner schedules | never automatic | doctor: low, medium after 7 days |
| Patuvra itself | on release | `host/checkpoint.sh pre-X` -> `host/bootstrap.sh` | `pctl doctor`, acceptance suite |
| App base images | in the app's CI | rebuild + new digest in Git | release history |

Why Docker is not in the daily run: every Docker CE upgrade restarts dockerd. Containers keep running
(live-restore) but traffic on published ports stalls for 1-5 s (measured, risk 10 in report.md). The
window run pauses the platform timers, upgrades, waits for dockerd, checks that every managed
container is back and healthy and that drift is clean, then resumes the timers and records the
result. A failure leaves a high doctor finding and the details in `journalctl -u paas-maintenance`.

Urgent Docker fix (a CVE that cannot wait for Sunday):
```bash
host/checkpoint.sh pre-docker-fix && host/maintenance.sh docker
```
Rollback of a bad Docker release: `apt-get install docker-ce=<previous version> ...` (versions in
`host/maintenance.sh status` output and in the checkpoint's packages list), then `pctl doctor`.
