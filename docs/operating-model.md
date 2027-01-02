# Operating model: people, agents and least privilege

Who may do what is enforced by the operating system and by `pctl`, never by an instruction in a prompt or a rule in a
document. A role is membership in a Unix group; `pctl` reads it from the user who called `sudo`.

## Roles
| Role | Who | How it is enforced | Can |
|---|---|---|---|
| **development** | people and coding agents, on the apps' repositories and the state repository | no access to the server; changes are pull requests, CI runs `pctl validate`, and only signed commits deploy | write code, propose manifests |
| **read** (`paas-ops`) | on-call people, an agent for diagnostics (`patuvra-agent`) | a sudo rule for `pctl` alone; `pctl` maps `SUDO_UID` to the role; the state directory is 0700, keys are 0400, nobody is in the `docker` group | status, logs (redacted), doctor, explain, signals, diff, plan, drift, capacity, events, the MCP read tools; **request** a rollback |
| **deploy** (`paas-deploy`) | people | the same, deploy role | deploy, roll back, resume, approve, reconcile, confirm an agent's request, Bridge sessions with the deploy role |
| **admin** (`paas-admin`, users with full sudo, root) | the owner | a password for sudo, or root | install, secrets, backups and restores, the edge, destroy |

An agent can look at everything in the read role and change nothing on its own: the MCP tool `rollback` makes a request
(`pctl actions`) that a person with the deploy role carries out (`sudo pctl confirm ID`, valid for 15 minutes, once).
Acceptance tests T26 and T32 check this. People in Bridge have the same three roles: [team.md](team.md).

What a login session does on the server is recorded by auditd, `etckeeper` keeps the history of `/etc` without the keys,
and `pctl events` is the platform's own record: [audit.md](audit.md).

## Which commands ask a person
A command that deletes, that moves traffic to a data state it cannot compare, or that cannot be undone wants more than
its name: `--confirm` with the name of what goes, a flag that says what was checked (`--schema-changed-ok`), or
`--yes` after a plan. `pctl COMMAND --help` says which. What the platform holds and leaves to a person is in
[runbooks/troubleshooting.md](runbooks/troubleshooting.md#what-waits-for-a-person).

## A key for an agent, and a way to take it back
[runbooks/ssh-access.md](runbooks/ssh-access.md) gives an agent its own login: key only, no forwarding, member of `paas-ops`
and of nothing else. `host/ssh-access.sh revoke-agent` ends it. An agent that logs in as root can read every secret on
the server; never give it that key.

## What runs with privileges
The `pctl` command itself is not a service: `sudo` starts it, authenticates, logs to `/var/log/auth.log` and clears the
environment (`sudo -E` is refused), and it runs with `python3 -I`, which ignores `PYTHON*` variables and user packages.

Four small processes stand between the network and root, because Bridge answers people and must not be root itself. Each
is started by its socket when somebody opens Bridge, and ends about ten minutes after the last request:

| Process | Runs as | Why it exists |
|---|---|---|
| Bridge's front (`paas-console`) | `paas-console`, no capabilities | answers the browser; no key and no state of its own, it hands every request on |
| the broker (`paas-console-broker`) | `paas-broker`, no capabilities | reads the state and writes the part of it Bridge may change |
| the Docker guard (`paas-docker-guard`) | root | passes on only those Docker requests that fit a fixed list; nobody else has the socket |
| host control (`paas-hostctl`) | root | starts the units on a fixed list for the broker, and nothing else |
| the name server for apps with an [egress list](egress.md) (`paas-names`), only where there is one | an account of its own; power over the network (CAP_NET_ADMIN), no other | answers those apps, and tells the kernel the addresses of the names in their lists |
| the relay for apps with a [TCP port](ports.md) (`paas-ports`), only where there is one | an account of its own; power over ports below 1024, no other | takes the connections of those who may connect, and hands their bytes on to the app |
| the log relay (`paas-logs`) | root, no capabilities, no network | reads what containers write out of their files and puts it into the journal, as text of the container it is from |

What Bridge asks for that needs root (a deploy, a rollback, a backup) becomes a unit of its own that checks the request
again. [architecture.md](architecture.md) has the picture, [threat-model.md](threat-model.md) what each of them is trusted with.
