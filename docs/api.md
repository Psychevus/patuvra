# Bridge HTTP API

Everything Bridge shows comes from this API, so anything Bridge does can be scripted. A program that is to go on working for years takes the
[versioned API](api-v1.md) instead, which is smaller and has keys of its own. It is served by the console
(`pctl console`, `paas-console.socket`) on the same address as Bridge: loopback `127.0.0.1:7070` by default, or
the published name (`pctl ingress --console`, the Cloudflare Tunnel). Code: `pctl/console.py`.

## Sessions and roles
Every call carries a session token: `Authorization: Bearer <token>`. A token comes from
`sudo pctl console [--role read|deploy|admin]` (printed once, as a link), a web sign-in by an account (a passkey,
a password and one-time code, or single sign-on: [team.md](team.md)), or a registered WireGuard device. Tokens expire; `GET /api/session` says when.

| Role | May |
|---|---|
| read | every `GET` except `/api/sessions` |
| deploy | also roll back, approve held releases, open previews and private apps, retry an automatic deploy |
| admin | everything else: integrations, launches, app settings, domains, backups, services, ready-made apps, sessions |

A request above the session's role gets `403`. Writes are `POST` with a JSON object body; unknown keys and wrong
types are refused with `400` before any handler runs. Answers are JSON. Secret values never appear in an answer:
every response passes the same redaction as the logs. Errors look like
`{"error": "...", "hint": "..."}`. Requests through Cloudflare must also carry a verified Access token.

### When Bridge asks you again
What outlives a session, or changes what the server is connected to, needs the person and not only their session. A web
sign-in session gets `400` with what to answer with:

```json
{"error": "...", "again": {"what": "inviting someone", "code": true, "key": {"id": "...", "options": {}}, "said": null}}
```

Send the same request once more with one field added: `"again": {"id": key.id, "credential": {}}`, where the credential
is WebAuthn's answer to `key.options`, or `"again": {"code": "123456"}` with the next code of the authenticator app. A
passkey's answer is good for this request with these fields, once, for five minutes. A wrong one is asked again with the
reason in `said`, and counts towards the limits of the sign-in. An account that has neither (single sign-on alone) gets
`"sign_in_again": true` when its sign-in is older than 10 minutes. Sessions of `pctl console`, a WireGuard device or
Cloudflare Access are not asked, so scripts are not either ([team.md](team.md)).

## Reading (role read)
| Endpoint | Query | Answer |
|---|---|---|
| `GET /api/session` | | role, expiry, how the session was opened, product names |
| `GET /api/sessions` | | open sessions (admin) |
| `GET /api/people` | | accounts, open invitations, single sign-on and the web sign-in address (admin); never a hash, secret or key |
| `GET /api/account` | | the signed-in person's own account: name, email, role, ways to sign in, passkeys |
| `GET /api/overview` | | host, apps and their health, capacity, recent events and findings |
| `GET /api/deployments` | | every app's automatic deploys: commit, build, per-environment state |
| `GET /api/app` | `app`, `env` | one environment: releases, containers, routes, history |
| `GET /api/mcp` | | remote MCP: on or off, its address, and the connected AI clients (never their tokens) |
| `GET /api/mcp/request` | `id` | an AI client's waiting sign-in: its name, who vouches for it, where the browser returns, what this session may grant |
| `GET /api/orgs` | | the organizations ([organizations.md](organizations.md)): all of them for an admin, else those the account is in, with their people only for a manager |
| `GET /api/servers` | | the other servers of this Bridge ([servers.md](servers.md)), each with what it said last (`said`), when (`at`), and, when it does not answer, why and since when (`failed`, `since`) |
| `GET /api/usage` | `month`, `since`, `until`, `by`, `org` | what each app used ([usage.md](usage.md)); an account limited to some apps gets those, without `customer` |
| `GET /api/laptops` | | the laptops that signed in with `pctl login` ([laptop.md](laptop.md)): one's own, for an admin everybody's; never their keys |
| `GET /api/laptop/request` | `code` | the laptop that shows this code: its name, where it asks from, whether this browser is there too, what this session may give it |
| `GET /api/diff` | `app`, `env`, `from`, `to`, optional `back` | what changed between two releases; with `back=1` what a rollback from the live release `from` to `to` changes now, what `stays` as it is, and why it would be `refused` |
| `GET /api/logs` | `app`, `env`, `service`, `n`, `q`, `since`, `until` | the last lines of a service's log, redacted; without `service` the one visitors reach. With `q` (a text), `since` or `until` (`2h`, or a time) root looks back in time: `lines`, `looked_at`, `back_to`, `complete`, `why`, `lost` ([logs.md](logs.md)) |
| `GET /api/build-log` | `app`, `sha` | the log of a build on this server (latest, or of a commit) |
| `GET /api/events` | `limit` | the event journal, oldest first |
| `GET /api/signals` | `app`, `env`, `minutes` | traffic per release: requests, errors, latency |
| `GET /api/traffic` | `minutes` (1 to 180, default 30) | live traffic for the Overview: requests and 5xx errors per minute for every routed app environment (plus `other` for hosts no route owns), the last minute as `per_second`, and the window's latency percentiles; only complete minutes, read from the proxy's own access log |
| `GET /api/metrics` | `scope` (`host` or `APP/ENV`), `range` (`1h`, `6h`, `24h`, `7d`, `30d`) | resource history from the minutely samples: CPU, memory, disk and load of the host, or CPU and memory of one environment, averaged per bucket with the peak, and the limits |
| `GET /api/doctor` | | findings with evidence and the next step (`pctl doctor`) |
| `GET /api/readiness` | | production readiness from verified facts (`pctl readiness`) |
| `GET /api/guide` | | getting started: what is set up and the next step (`pctl guide`) |
| `GET /api/situation` | | the briefing of the last privileged run (`pctl situation`) |
| `GET /api/recovery` | | backups, restores and drills |
| `GET /api/machine` | | measured host profile: disk, CPU, memory budget, network |
| `GET /api/services` | | databases and other managed services |
| `GET /api/integrations` | | providers, what each one unlocks, connection state |
| `GET /api/domain` | | the platform domain and its DNS/tunnel state |
| `GET /api/catalog` | | ready-made apps and whether each image is on this server (`paas.catalog/v1`) |
| `GET /api/onboarding/progress` | `app`, `env`, `commit`, `unit`, `since` | live stages of a launch, an import or a settings change (from `/api/onboarding/apply`, `/api/import/apply`, `/api/app/settings/apply`) |
| `GET /api/import/status` | `app` | a Compose import: fetching (each image's state), committing, deploying (with the commit and unit for `/api/onboarding/progress`) or failed |
| `GET /api/platform/settings` | | the server settings Bridge may change (`pctl config`): value, default, bounds, whether `platform.toml` sets it, when a change takes effect |
| `GET /api/ask/status` | | Ask Bridge: whether it is on (`cloud`) or `off`, the connected AI provider and model, the actions it can prepare |
| `GET /api/ask` | `id` | one question in progress: `status` (`loading`, `thinking`, `writing`, `done`, `error`), the answer so far, the steps it took, a prepared action (`proposal`) |
| `GET /api/canary` | `app` (optional) | running canaries: share of traffic, step, time left in the step, its `objective` and the `segment` (0.28), the live comparison against the previous release and the evidence of finished steps ([canary.md](canary.md)) |
| `GET /api/jobs` | `app`, and `env` + `job` for its history | the scheduled jobs of the live releases: schedule, time zone, next run, last result, the runs that are `open` (their end is not proven; `unknown`: since when Docker does not say), recent counts of failed, skipped and missed runs ([jobs.md](jobs.md)) |
| `GET /api/actions` | | changes an agent (Ask Bridge, an MCP client) prepared that wait for a person, each valid for 15 minutes |
| `GET /api/app/settings` | `app`, `env` | what Bridge can change for one environment (memory, CPUs, host names, private, variables), the state repository's version of it (`base`) and how a change is made (`mode`) |

## Changing (role deploy)
| Endpoint | Body | Does |
|---|---|---|
| `POST /api/rollback` | `app`, `env`, `release` | switches back to an earlier release |
| `POST /api/approve` | `app`, `env`, `release` | lets a release held by the risk gate continue |
| `POST /api/servers/act` | `action`, `server`, `app`, `env`, `confirm`, `release`, `schema_changed_ok` | asks another server for a change: `deploy`, `approve` (with `release`), `rollback` or `restart`; `confirm` is `SERVER/app/env`. `action` = `look` alone asks all of them how they are |
| `POST /api/onboarding/approve` | `app`, `env`, `release` | the same, from the launch screen |
| `POST /api/preview-link` | `app`, `env` | a one-time link that opens a preview or private environment in this browser |
| `POST /api/autodeploy/retry` | `app` | tries the current commit of an automatic deploy again |
| `POST /api/canary` | `app`, `env`, `action` (`promote` or `abort`), `confirm` (the environment's name) | promotes a running canary now or retreats it: all traffic back to the previous release, the canary removed and marked failed ([canary.md](canary.md)) |
| `POST /api/jobs/run` | `app`, `env`, `job`, `confirm` (the job's name) | runs a scheduled job now on the live release, as its own unit; the result lands in the job's history |
| `POST /api/actions/confirm` | `id` | carries out a change an agent prepared (`pctl confirm`) |
| `POST /api/actions/dismiss` | `id` | drops a prepared change |
| `POST /api/mcp/decide` | `id`, `allow`, `role` (`read` or `deploy`) | answers an AI client's sign-in; the answer has the address to send the browser back to. Declining works from any session, allowing needs deploy or admin and never grants more than the session has; [asks you again](#when-bridge-asks-you-again) |
| `POST /api/laptop/decide` | `code`, `allow`, `role` (`read` or `deploy`), `days` (1 to 90) | lets a laptop in, or not; never with more than the session has; [asks you again](#when-bridge-asks-you-again) |
| `POST /api/laptop/end` | `id` (or `all`) | ends a laptop's key: one's own, an admin anybody's |
| `POST /api/mcp/revoke` | `id` (or `all`) | disconnects an AI client: its tokens stop working at once |

## Asking (role read)
| Endpoint | Body | Does |
|---|---|---|
| `POST /api/ask` | `q`, `history` (up to six earlier `{q, a}` pairs) | starts an answer and returns its `id`; one answer is written at a time. The model reads this server's data through read-only tools and can only prepare a rollback, never carry one out |

## Changing (role admin)
| Endpoint | Body | Does |
|---|---|---|
| `POST /api/repo/connect` | `app`, `url`, `fingerprint` (optional) | one step of connecting a repository: makes the app's deploy key, returns an unknown SSH host's fingerprints to compare (`state: "host"`; send the one that matches as `fingerprint`), the key to add (`state: "key"`) or the branches once it reads (`state: "ok"`) |
| `POST /api/onboarding/analyze` | `source`: `{"type": "url", "url", "ref", "subdir", "app"}` or `{"type": "catalog", "id"}` | reads a repository (never runs it) or a ready-made app: https from any public host, or SSH with `app`'s deploy key after `/api/repo/connect`; the answer's `id` names it for an hour |
| `POST /api/onboarding/propose` | `id`, `options` | `compose.yaml` and `paas.toml`, policy check, capacity, risk and the path to production; writes nothing |
| `POST /api/onboarding/apply` | `id`, `options`, `secrets` | commits and signs the proposal (local state repository only) and starts reconcile; `options.without` names the secrets the app starts without |
| `POST /api/ask/engine` | `engine`: `cloud` or `off` | switches Ask Bridge on or off; `cloud` needs an AI provider in Integrations and sends questions and the data they need to it |
| `POST /api/catalog/fetch` | `id` | copies a ready-made app's pinned image into this server's registry, in the background |
| `POST /api/import/propose` | `text`, `options` | reviews a Docker Compose file (up to 64 KB): services, findings, variables, secrets, the two files, the validator's result and memory; writes nothing |
| `POST /api/import/apply` | `text`, `options` | checks again, seals the secrets and starts `pctl import finish` as its own unit: copy and pin the images, commit signed, deploy (local state repository only) |
| `POST /api/platform/settings/propose` | `changes` | the checked changes (old and new value, when each takes effect) and notes; writes nothing |
| `POST /api/platform/settings/apply` | `changes` | writes them to `platform.toml` through `pctl config set` (its own unit: the console cannot write /etc); [asks you again](#when-bridge-asks-you-again) |
| `POST /api/app/settings/propose` | `app`, `env`, `changes` | the new `paas.toml`, its diff, the validator's findings, risks and memory needed; writes nothing |
| `POST /api/app/settings/apply` | `app`, `env`, `changes`, `base` | commits and signs that `paas.toml` (standalone servers: state repository and signer on this host) and starts reconcile; refused when `base` is no longer the state repository's version |
| `POST /api/env/clone/propose` | `app`, `from`, `env`, optional `hosts`, `private` (default true), `secrets` (`none`/`copy`), `data` | the new `paas.toml` with `[env.<env>]` copied from `from`, the files to commit, the validator's findings, risks, memory and what a data copy moves; writes nothing ([environments.md](environments.md)) |
| `POST /api/env/clone/apply` | the same, plus `base` | admin; standalone servers: commits the clone (and the copied secrets file when asked), signed, and starts reconcile |
| `POST /api/integrations/connect` | `provider`, `fields` | tests a credential with read-only calls, then stores it encrypted (not R2: the backups' key is root's, in backup.env); [asks you again](#when-bridge-asks-you-again) |
| `POST /api/integrations/check` | `provider` | tests a stored credential again |
| `POST /api/integrations/disconnect` | `provider`, `confirm` | forgets a credential; [asks you again](#when-bridge-asks-you-again) |
| `POST /api/integrations/verify-lock` | | root proves this month's bucket lock of the backups with backup.env's key, in its own unit; Bridge adds whether its Cloudflare token could change the lock rules; answers the R2 card's status |
| `POST /api/integrations/github/start` | `origin`, `org` | starts creating the GitHub App that shows each deploy in the repository: it may write deployment statuses and nothing else |
| `POST /api/integrations/github/finish` | `state`, `code` | finishes it after GitHub's redirect |
| `POST /api/domain` | `action`, `domain`, `emails`, `confirm` | plans, applies or verifies the platform domain |
| `POST /api/backup` | `action` | runs a backup or a restore drill |
| `POST /api/vault` | `action`, `proof`, `gen`, `code` | the off-site vault (docs/vault.md) |
| `POST /api/services/create` | `kind`, `name`, `memory` | creates a managed service |
| `POST /api/services/backup` | `name` | backs a service up now |
| `POST /api/services/drill` | `name` | restores a service's backup into a scratch copy and compares it |
| `POST /api/sessions/revoke` | `id` | ends a session |
| `POST /api/mcp/key` | `name`, `role`, `days` | a remote MCP connection key for clients that send a header instead of signing in; shown once; [asks you again](#when-bridge-asks-you-again) |
| `POST /api/people/invite` | `email`, `role`, `days`, `name` | an invitation link (shown once; it works once, 1 to 14 days); [asks you again](#when-bridge-asks-you-again) |
| `POST /api/people/update` | `id`, `role`, `active`, `apps` | changes an account's role, turns it off (which ends its sessions) or limits it to some apps (`{"shop": "deploy"}`; `{}` lifts it; ends its sessions); never the last active admin, never your own; more access (a higher role, turning it on, more apps) [asks you again](#when-bridge-asks-you-again) |
| `POST /api/people/remove` | `id` | removes an account and ends its sessions |
| `POST /api/people/reset` | `id`, `days` | clears every way the account signs in, ends its sessions and returns a link to set new ones; [asks you again](#when-bridge-asks-you-again) |
| `POST /api/org/make` | `org`, `name`, `customer`, `apps` | an organization with these apps (admin) |
| `POST /api/org/change` | `org`, `name`, `customer`, `apps` | its name, its customer number, exactly these apps (admin); an app more [asks you again](#when-bridge-asks-you-again) |
| `POST /api/org/remove` | `org` | the organization ends; its apps and accounts stay (admin) |
| `POST /api/org/invite` | `org`, `email`, `name`, `role` (`read`, `deploy`, `manager`), `apps`, `days` | a link for somebody new, who sees this organization only (admin, or a manager of it); [asks you again](#when-bridge-asks-you-again) |
| `POST /api/org/person` | `org`, `id`, `role`, `apps` | somebody's role in it, and another one on single apps (`none`, `read`, `deploy`); an admin adds an account that is here already the same way; more access [asks you again](#when-bridge-asks-you-again) |
| `POST /api/org/leave` | `org`, `id` | takes somebody out: from then on they see nothing of it |
| `POST /api/org/withdraw` | `org`, `id` | an open invitation to it stops working |
| `POST /api/people/revoke-invite` | `id` | the invitation's link stops working |
| `POST /api/people/sso` | `issuer`, `client_id`, `client_secret`, `label`, `domains`, `join_role`, `allow_unverified_email` | turns single sign-on on after reading the provider's discovery document; an empty `client_secret` keeps the stored one; [asks you again](#when-bridge-asks-you-again) |
| `POST /api/people/sso-off` | | turns single sign-on off |
| `POST /api/mcp/remote` | `enabled`, `host`, `role`, `bridge` | turns remote MCP on or off, as `pctl mcp remote on/off`; `bridge` must be an address this console answers on and the one the request came in on; routes the host through the tunnel when Cloudflare is connected |

## Sign-in (no session yet)
| Endpoint | Body | Does |
|---|---|---|
| `POST /api/session/access` | | exchanges a registered WireGuard device or a verified Cloudflare Access identity for a session |
| `POST /api/session/login` | `email`, `password`, `code` | web sign-in with a password and a code from an authenticator app; rate-limited |
| `POST /api/session/passkey/begin` | | WebAuthn request options and the id of their single-use challenge |
| `POST /api/session/passkey/finish` | `id`, `credential` | signs in with the passkey's assertion (`navigator.credentials.get`, binary fields base64url) |
| `POST /api/session/sso/begin` | `invite` (optional) | the provider's sign-in address (state, nonce, PKCE); with `invite`, the account the invitation makes |
| `POST /api/session/sso/finish` | `code`, `state` | what the provider sent back to `/sso/callback`: exchanged and checked here, then a session |
| `POST /api/session/invite` | `token` | what an invitation is for, with the passkey creation options and an authenticator secret and QR code to enrol |
| `POST /api/session/invite/accept` | `token`, `method` (`passkey` or `password`), `name`, `id`, `credential`, `key_name`, `password`, `code` | makes the account (or, after a reset, gives it new ways in) and signs in |
| `POST /api/session/logout` | | ends this session |

Every sign-in attempt above, including an unknown invitation link, counts towards the web sign-in limits.

## Your own account (any role, web sign-in only)
| Endpoint | Body | Does |
|---|---|---|
| `POST /api/account/passkey/begin` | | WebAuthn creation options for one more passkey; [asks you again](#when-bridge-asks-you-again) |
| `POST /api/account/passkey/finish` | `id`, `credential`, `name` | registers it (the same) |
| `POST /api/account/passkey/remove` | `id` | removes a passkey (never the account's last way in) and ends the account's other sessions |
| `POST /api/account/password` | `current`, `password` | changes the password (the code stays the same) and ends the account's other sessions |
| `POST /api/account/sessions/end-others` | | ends every other session of this account: `{"ended": n}` |

## Stability
Paths and body keys listed here are stable; answers only gain fields (docs/interfaces.md). Anything not listed is
internal and may change. `tests/unit/test_api_doc.py` fails when a route is added without a line here.
