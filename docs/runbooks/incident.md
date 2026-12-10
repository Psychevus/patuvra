# Runbook: incident response

1. **Orient** (1 min): `sudo pctl doctor` - findings are sorted by severity, each with evidence.
2. **Explain** the failing environment: `sudo pctl explain <app> <env>` (failure class + evidence + recovery).
3. **Contain**: `sudo pctl rollback <app> <env>` (previous healthy release, works without GitHub/GHCR).
   Compare first if unsure: `sudo pctl rollback <app> <env> --dry-run`.
4. **Verify**: `sudo pctl signals <app> <env>` (5xx rate/latency per release), `sudo pctl status`.
5. **Fix forward in Git**; a release that failed health is never retried automatically
   (`pctl reconcile --retry-failed` forces it once fixed).
6. **Record**: `sudo pctl events -n 100` is the audit trail for the post-mortem.

Interrupted deploys (power loss, SIGKILL, unit timeout) need no manual action: the next reconcile,
watchdog or boot run finishes or undoes them (`deploy.recovered` events). To force it now:
`sudo pctl watchdog`.

AI-agent requests: `sudo pctl actions` lists pending requests (15 min TTL);
`sudo pctl confirm <id>` executes one. Requests never execute on their own.
