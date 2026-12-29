# Runbook: incident response

1. **Orient** (1 min): `sudo pctl doctor` - findings are sorted by severity, each with evidence.
2. **Explain** the failing environment: `sudo pctl explain <app> <env>` (failure class + evidence + recovery).
3. **Contain**: `sudo pctl rollback <app> <env>` (previous healthy release, works without GitHub/GHCR).
   Compare first if unsure: `sudo pctl rollback <app> <env> --dry-run`. It stays until the next change in Git or
   `sudo pctl resume <app> <env>`; nothing has to be paused for it.
   "Automatic rollback waits for you" (`rollback.held`): the crashing release still serves. The message says what could
   not be compared or what changed; decide with the command it names.
4. **Verify**: `sudo pctl signals <app> <env>` (5xx rate/latency per release), `sudo pctl status`.
5. **Fix forward in Git.** A release that failed its health check is tried again twice by itself (after 5 minutes and after
   30 more), only where a try costs nothing: the release before it still serves and no data was changed. One that a crash
   loop or a failed release command took out stays out; `pctl explain` says which it is and what its log ended with.
   `sudo pctl reconcile --retry-failed` tries at once.
6. **Record**: `sudo pctl events -n 100` is the audit trail for the post-mortem.

A deploy that was interrupted (power loss, SIGKILL, unit timeout) is finished or undone by the next reconcile, watchdog or
boot run (`deploy.recovered` events); `sudo pctl watchdog` does it now. **One case waits for you:** a release command (a
migration) that was cut off half way. Nobody can know from outside what it did to the database, so nothing runs it a
second time: look, then `sudo pctl release-step done APP ENV` or `rerun APP ENV`
([troubleshooting.md](troubleshooting.md#what-waits-for-a-person)).

A whole server is gone: [disaster-recovery.md](disaster-recovery.md). Data was damaged:
[backup-restore.md](backup-restore.md#restore-something).

AI-agent requests: `sudo pctl actions` lists pending requests (15 min TTL);
`sudo pctl confirm <id>` executes one. Requests never execute on their own.
