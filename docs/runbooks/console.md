# Runbook: Bridge console

The console API listens on loopback only (127.0.0.1:7070, socket-activated; the process exits
after 10 idle minutes). It is never exposed directly.

```bash
sudo pctl console                  # read-only session link (12 h)
sudo pctl console --role deploy    # allows rollback/approve from the UI (deploy role required)
ssh -N -L 7070:127.0.0.1:7070 root@<host>  # on your computer; keep it open, then open the printed link
```
* Local port 7070 taken or reserved on your computer (Windows: `bind [127.0.0.1]:7070: Permission
  denied`, `cannot listen to port: 7070`)? Use any other local port and the same link with that
  port: `ssh -N -L 17070:127.0.0.1:7070 root@<host>`, then `http://127.0.0.1:17070/#k=...`
  (`sudo pctl console --local-port 17070` prints it that way). Windows check:
  `netsh interface ipv4 show excludedportrange protocol=tcp` and `Get-NetTCPConnection -LocalPort 7070`.
* The token is removed from the address bar immediately and kept only in session storage.
* Enabled on production since 2026-12-02 (A4). On a new host: `PAAS_ENABLE_CONSOLE=1 host/bootstrap.sh`.
* The Platform page lists the background jobs (schedule, last and next run, state).
* Later: put `ops.<domain>` behind Cloudflare Access and add it to `console_hosts` in platform.toml.

Troubleshooting: 401 = token expired (mint a new one); 421 = wrong Host header (use 127.0.0.1);
409 = another operation holds the lock (retry); "Can't reach the platform API" = `systemctl status paas-console.socket`.
