# Runbook: deploy, approve, roll back

Normal path: merge a signed commit to the state repo -> `paas-reconcile.timer` applies it
within ~60 s. Watch it with:
```bash
pctl plan                       # what would change + risk score, no side effects
journalctl -u paas-reconcile -f # structured JSON log lines
pctl status                     # releases, health, memory per app
```
High-risk changes (new hostnames, more resources, secrets + resources, low headroom) wait for
approval: `pctl status` shows `pending`, then `pctl approve <app> <env> <release>`.

Manual deploy of what Git says: `pctl deploy <app> <env>` (`--approve` to skip the risk gate).

Rollback (does not need Git or the registry if images are still local):
```bash
pctl releases <app> <env>               # history with release ids
pctl rollback <app> <env>               # previous healthy release
pctl rollback <app> <env> --to <rid>    # specific release
```
Then fix forward in Git; a release that failed health is never retried automatically
(`pctl reconcile --retry-failed` forces it).

Failed deploy forensics: `pctl releases` shows the failing stage (policy, pull, health,
proxy-verify) and the last 30 log lines (redacted).
