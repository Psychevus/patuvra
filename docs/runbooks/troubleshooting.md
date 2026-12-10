# Runbook: troubleshooting

| Symptom | Check | Fix |
|---|---|---|
| Site returns 404 "no route" | `pctl status`, `cat /var/lib/paas/routes.json` | `pctl edge up` (re-applies routes) |
| 502 from Caddy | container health: `docker ps --filter label=paas.app=<app>` | `pctl watchdog`; `pctl logs <app> <env>` |
| Deploy stuck "awaiting-approval" | `pctl status` -> pending | `pctl approve <app> <env> <rid>` |
| Deploy "blocked" | `pctl validate <app>` | fix compose/paas.toml (policy message) |
| Reconcile does nothing | `journalctl -u paas-reconcile -n 50` | signature failure? check allowed_signers; repo access? deploy key |
| Secrets missing after reboot | `ls /run/paas/secrets` | `pctl secrets-restore && pctl boot` |
| Proxy admin socket missing | `ls -l /run/paas/caddy-admin` | `pctl edge up` |
| Memory admission denied | `pctl capacity` | lower limits, retire previews, raise budget deliberately |
| Unexpected exposure | `pctl audit` | remove the container/port; investigate who created it |
| Drift | `pctl drift` | `pctl reconcile`; manual changes are reverted by design |
| Backups failing | `journalctl -u paas-backup`, `pctl backup verify` | credentials/quota; restic `unlock` only if no backup is running |
