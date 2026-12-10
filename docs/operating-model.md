# Operating model: humans, AI agents and least privilege

Security boundaries are enforced by the operating system and by pctl - never by prompts,

## Roles
| Role | Who | How it is enforced | Can |
|---|---|---|---|
| **development** | an AI coding agent / humans on app repos and the state repo | no host access at all; changes are PRs; CI runs `pctl validate`; only signed merges deploy | write code, propose manifests |
| **read** (`paas-ops`) | `patuvra-agent` (AI diagnostics), on-call humans | Unix group + sudo rule for `pctl` only; pctl maps `SUDO_UID` -> role; state 0700, keys 0400, no docker group | status, logs (redacted), doctor, explain, signals, diff, plan, drift, capacity, events, MCP (read tools), **request** a rollback |
| **deploy** (`paas-deploy`) | humans | same, deploy role | deploy, rollback, approve, reconcile, `confirm` agent requests, console deploy sessions |
| **admin** (`paas-admin`, full-sudo users, root) | the owner | password sudo / root | bootstrap, secrets, backups, edge, destroy |

An AI agent can investigate everything and change nothing on its own: MCP `rollback` creates
a request (`pctl actions`) that only a human with the deploy role can execute
(`sudo pctl confirm <id>`, valid 15 min, single use). Verified by acceptance tests T26 and T32.

an AI coding agent keeps root on the host while Patuvra is being built. Accountability comes from the
operations trail ([runbooks/operations-trail.md](runbooks/operations-trail.md)):
* auditd records every command from login sessions;
* etckeeper keeps /etc history;
* `host/checkpoint.sh` runs before anything disruptive.

Approval is still required for:
* destructive or irreversible operations;
* anything that could interrupt administrative access;
* production DNS;
* financial commitments;
* real production data or credentials;
* enabling automatic reconciliation or new persistent services on production.

The role model below is the production design. It is installed and tested, but not enforced on
an AI coding agent during development.

## Current state and migration
Status 2026-12-01 (Phase 1b started): `patuvra-agent` exists. It is a system account with a locked
password, member of `paas-ops` only. `/etc/sudoers.d/patuvra` grants the paas-* groups `pctl` and
nothing else. The guard hook is now a **managed** an AI coding agent setting
`/usr/local/share/patuvra/docs/`.

The switch itself is `host/ssh-access.sh`, see [runbooks/ssh-access.md](runbooks/ssh-access.md):
1. `install-keys ADMIN.pub AGENT.pub`: the owner key goes to root. The agent key goes to a
   root-owned keys file, and a `Match User patuvra-agent` block allows key login only and turns off
   agent, X11, tunnel and remote forwarding. Password login stays on.
2. an AI coding agent connects as `patuvra-agent@host`. Root sessions are kept for break-glass admin work.
3. `disable-passwords`: key-only login with an automatic revert, then `confirm` from a new key login
   as root.
4. Kill switch: `revoke-agent` and `pkill -u patuvra-agent`.

Until step 2 is done, an AI coding agent runs as **root** on this host and could read any secret.
Nothing real may land on the host before then.

## Why sudo + groups (and not a daemon with an API for privilege separation)
* no long-running privileged process, nothing listening for privileged requests
* sudo already provides authentication, logging (`/var/log/auth.log`) and environment scrubbing
  (`env_reset`, `!setenv` - `sudo -E` is refused, verified in T26)
* pctl runs with `python3 -I` (ignores PYTHON* variables and user site-packages)
