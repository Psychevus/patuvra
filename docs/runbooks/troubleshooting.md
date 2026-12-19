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

## What waits for a person

Some states are held on purpose: the platform refuses to guess and waits. `pctl doctor` (and the Bridge's Doctor
page) names each one with the command that resolves it (pctl/attention.py, 0.25):

| Finding | What it means | Resolve |
|---|---|---|
| "canary ... is held: the database does not allow a retreat" (high) | the canary's migration changed the schema the previous release ran on; its share of traffic stays, nothing steps it | `pctl canary status <app> <env>`, then `sudo pctl canary promote <app> <env>`, or `sudo pctl canary abort <app> <env> --schema-changed-ok` after checking the old release runs on the new schema |
| "release ...'s release command was cut off" (high) | the ledger says "started" more than two hours ago and nothing since; the deploy of that release waits | `pctl release-step status <app> <env>`; `sudo pctl release-step done <app> <env> --release <rid>` if it completed, `... rerun ...` if it is safe to repeat |
| "the release-command ledger cannot be read" (high) | an unreadable ledger is never taken for an empty one: every deploy of the environment waits | look at `release-steps.jsonl` in the environment's state directory |
| "the serving release's migration did not do what it declared" (high) | `[migration]` in paas.toml said `none` or `expand`, the measured schema says otherwise | `pctl releases <app> <env>`; correct the declaration (docs/rollback.md) |
| "a deploy was undone by recovery after its migration ran" (urgent) | the host stopped mid deploy; the release serving now may not run on the database as the migration left it | `pctl explain <app> <env>` |
| "container(s) kept: what ran in them is not recorded yet" (high) | an outcome could not be written (a full disk); the container is the only record | free the disk, then `sudo pctl reconcile` (its GC; the timer runs it too) |

A check that cannot read its record is logged (`doctor: a check of what waits for a person failed`) and the others
still speak.
