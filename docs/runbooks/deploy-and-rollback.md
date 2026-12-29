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

Manual deploy of what Git says: `pctl deploy <app> <env>` (`--approve` to skip the risk gate). It reads the state repository
first, also while the reconcile job is paused; a `note` in its answer says when that was not possible and which commit it used.
`pctl plan` reads nothing in: its `note` names a commit in Git that the plan does not show yet.

Rollback (does not need Git or the registry if images are still local):
```bash
pctl releases <app> <env>               # history with release ids
pctl rollback <app> <env> --dry-run     # where it goes, what differs, whether the database changed
pctl rollback <app> <env>               # previous healthy release (a second time: the one before that)
pctl rollback <app> <env> --to <rid>    # specific release
```
It holds: reconcile does not put the release back that you left. Then fix forward in Git; the next change deploys
as usual. To take the same release again without a change: `pctl resume <app> <env>` (or `pctl deploy <app> <env>`).
`pctl status` shows a rollback that still holds, with who and when. Details: [rollback.md](../rollback.md).

**A release that did not become healthy** is tried again by itself after five minutes and once more after another thirty:
its database may have been restarting. Then it stays out until its files change or you say `pctl reconcile --retry-failed`.
It is not tried again where a try could cost something: when it changed the database, when every try would stop the release
that serves (`strategy = "recreate"`), or when it writes to a volume the serving release uses too. `pctl explain <app> <env>`
says which of these it is, and when the next try is due.

An app with an order of environments (`[autodeploy] envs`): reconcile brings an image to production only when the
environment before it serves that image. `pctl plan` says `waits for staging: ...` until then; `pctl deploy <app>
production` goes ahead without it, by your decision.

Failed deploy forensics: `pctl releases` shows the failing stage (policy, pull, health,
proxy-verify) and the last 30 log lines (redacted). `proxy-verify`: it is healthy to its own check and did not answer `health_path`
as it should. That is asked before any visitor is sent to it, and once more through the proxy after the switch.
