# Public interfaces, stability and migrations

What apps, operators, agents and scripts may rely on, and what happens when a name changes. Internal
identifiers (unit names, file paths, labels) are listed only where something outside the platform can
see them. Rule: a public name is never removed in the release that replaces it. The old name keeps
working, is marked deprecated here, and goes away only at a major version (1.0 at the earliest).

## Interfaces

| Interface | Current name / form | Stability | Since | Notes |
|---|---|---|---|---|
| App environment: release identity | `PAAS_RELEASE`, `PAAS_APP`, `PAAS_ENV` | stable | 0.5.1 | set in every routed container |
| App manifest | `apps/<app>/paas.toml` + `compose.yaml` in the state repository | stable | 0.1 | policy in docs/architecture.md |
| Front door | `http://127.0.0.1:8080`, `Host:` selects the app | stable | 0.1 | served by systemd (`paas-edge.socket`) since 0.6 |
| Response header | `X-Paas-Release: <release id>` | stable | 0.1 | |
| Host directories | paas.toml `[env.<env>] host_dirs = { NAME = "/srv/target" }` + platform.toml `[host_dirs.NAME] path`, `grants = ["app/env:rw\|ro"]` | experimental | 0.13 | both sides required; route service only; in backups; never for previews |
| Response header rewrite | a `Cache-Control` made only of `public`, `s-maxage`, `stale-while-revalidate`, `stale-if-error` (with `stale-while-revalidate`) reaches the browser as `public, max-age=0, must-revalidate` | stable | 0.13 | as on Vercel and Netlify; any other value passes unchanged (`BROWSER_SWR_RE` in pctl.py) |
| Platform health path | `/__paas/health` on the front door | stable | 0.1 | |
| CLI | `pctl <verb>` (`pctl help`), `--json` output | stable verbs; JSON fields additive | 0.1 | new in 0.6: `pctl broker`, `pctl edge tunnel-binary` |
| Console API | `/api/*` on 127.0.0.1:7070 (bearer token) | internal to the console; may change | 0.3 | the console front and broker are split since 0.6 (same URLs); request bodies are schema-checked since 0.7 (unknown fields refused) |
| Console tunnel listener | `/run/paas-console-public/http.sock` (group `paas-tunnel`) | stable | 0.7 | Cloudflare Access always required there; the tunnel's `bridge.` ingress points here |
| Service bindings | `[bindings.NAME]` in paas.toml: `service`, `kind`, `database`, `inject` (file/env), `checks` (0.9) | stable | 0.8 | the database and role are always `<name or app>_<env>`; URLs: `postgres://…:5432/<db>?sslmode=disable`, `redis://<user>:…@…:6379/0`; `checks` only changes the release id when declared |
| Environment sealing | `egress = "none"` in `[env.<env>]`: own Docker *internal* network (`paas.<app>.<env>.sealed`), compose project networks internal too | experimental | 0.13 | not part of the release id unless declared |
| Platform compatibility | `compat = "vercel"` in `[env.<env>]`: `VERCEL_ENV` (production/preview), `VERCEL_URL`, `VERCEL_GIT_COMMIT_SHA` (= release id), `VERCEL_REGION=self-hosted`; never `VERCEL` | experimental | 0.13 | the launch analysis lists the lines that gate on it (`platform_contract`) |
| Held scheduled jobs | `pctl service jobs NAME [--hold\|--resume]`; an import leaves jobs held | experimental | 0.13 | |
| Per-environment bindings, Supabase outputs | `[env.<env>.bindings.NAME]` (adds to or replaces an app-wide binding); `outputs = {url, publishable_key, secret_key, anon_key, service_role_key, db_url}` → env names; `PAAS_SUPABASE_CA` file | experimental | 0.13 | only in the release identity when declared; one supabase plane belongs to one app environment |
| Service data commands | `pctl service migrate NAME --dir DIR [--dry-run] [--baseline]`; `pctl service import NAME --source-url-file FILE\|- [--dry-run] [--accept vault\|storage] [--source-network NET]` | experimental | 0.13 | supabase kind; ledger `paas.migrations(name, sha256, applied_at, applied_by, mode)` |
| Stateful services CLI | `pctl service list|show|create KIND NAME|backup|drill|start|stop|delete NAME` | stable verbs; JSON additive | 0.8 | console: `/api/services` and `/api/services/{create,backup,drill}`. 0.9: drill result has `proved` (levels) and per-database `proof` (`content` or `counts`); a failed drill exits 3 |
| Image intake | `https://<panel>/_paas/v1/*`: `health`, `begin`, `sessions/<id>/blobs/<digest>`, `sessions/<id>/commit`, `ci`, `status`, `build-env` (GitHub OIDC bearer token; docs/autodeploy.md) | versioned path (`v1`); JSON additive | 0.13 | the CI half is `templates/github/ship.py`; an incompatible change gets `/_paas/v2` |
| Push-to-deploy config | `[autodeploy]` in paas.toml: `repo` (`ssh-alias:Owner/repo.git` with a deploy key, or `https://github.com/Owner/repo.git` for a public repository), `branch`, `envs`, `service`, `require_ci`, `build_env`, `image`; an image digest of 64 zeros (`pctl.UNBUILT`) means "not built yet": reconcile waits instead of deploying; host side: platform.toml `build_isolation` (`"vm"` default, `"container"` opt-in), `build_container_memory_mb`, `build_container_cpus`, `build_container_image` and `build_container_probe_image` (pinned by digest) | stable keys; new keys optional | 0.13 | console: `/api/deployments` (Bridge > Deployments) |
| Backups' record | `pctl backup facts` (root) writes `/var/lib/paas/backup/facts.json`: `ts`, `configured`, `target` (classified, no credentials), `key_digests`, `snapshots` (newest 12: `id`, `time`, `paths` count); `pctl backup restore-test` answers `foreign_paths` for a snapshot holding paths the backup never takes | experimental | 0.23 | Bridge, the MCP tools and Ask read it instead of the credentials, which the broker cannot read (R10-5); `backup_status` in the broker adds `recorded_at` |
| Backup manifest | `/var/lib/paas/services/<name>/backups.jsonl`: per database `fingerprint` {data, sequences, schema}, `consistent`; `roles_fingerprint` | stable fields; additive | 0.9 | older lines without fingerprints stay valid (count-only drills) |
| Network intelligence | `pctl net [--probe]` (exit 1 on critical/high findings), `/var/lib/paas/network.json` | stable fields; additive | 0.9 | events `network.changed`, `network.degraded`, `network.recovered`; console `/api/machine` |
| Host profile | `pctl host [--measure]` (admin), `/var/lib/paas/host-profile.json`, `host-history.jsonl` (≤400 samples), `host-drift.json` | stable fields; additive | 0.9 | events `host.profiled`, `host.changed`, `host.degraded`; new PostgreSQL services take `planner` hints from it |
| Outside-in watch | `pctl watch [--now]`, `watch_hosts = [...]` and `[platform.watch_plans]` (host = owner's plan, 0.10) in platform.toml, `/var/lib/paas/external.json` | stable fields; additive | 0.7 | events `external.down` / `external.up` |
| Standalone setup | `pctl setup [--apply \| --move-signer]` (plan: read, apply: admin); state repository `/srv/git/state.git`, key `/etc/paas/keys/state-signing`, registry container `paas-registry` on `127.0.0.1:5000` | stable verbs; JSON additive | 0.13 | event `setup.standalone`; refused when `repo_url` names a remote repository; edits only `repo_url`, `onboarding_local_commit`, `allowed_registries` |
| Registry fence | `pctl registry-fence [status \| apply \| remove]` (status: read; apply, remove: admin); unit `paas-registry-fence.service` (before docker.service); nftables table `inet paas_registry`: port 5000 on loopback and into the default bridge answers uid 0 and `paas-intake` only | stable verbs; JSON additive | 0.22 | events `registry.fenced`, `registry.unfenced`, `registry.fence_failed`; audit finding `registry_open` |
| Getting started | `pctl guide` and Bridge `GET /api/guide` (read), schema `paas.guide/v1` | additive | 0.13 | changes nothing; gathers the plans of `pctl setup` and `pctl ingress`, web sign-in, timers, active apps and backup status |
| Upgrades | `install.sh --upgrade [--to vX.Y.Z] [--yes] [--unsigned] [--allow-older]` (an older release than the one running, or than `get.sh`'s `FLOOR`, only with `--allow-older`; a signed tag must name itself and its release's version); release tags `vX.Y.Z` signed with SSH keys listed in `release-signers` (git allowed-signers format), trusted copy `/etc/paas/release_signers`; record `/var/lib/paas/install.json` {checkout, commit, release, version, ts} (`pctl version` shows it); copies of `/etc/paas` in `/var/lib/paas-upgrades/` (last five, mode 0700; `/var/lib/paas/upgrades/` up to 0.21.0); between versions: `host/upgrade.sh --continue` with `PAAS_UPGRADE_HERE`, `PAAS_UPGRADE_FROM`, `PAAS_UPGRADE_TO`, `PAAS_UPGRADE_LABEL` | stable verbs and continuation contract | 0.13 | events `upgrade.succeeded`, `upgrade.rolled_back`; exit 1 = went back, 2 = going back failed |
| Notifications | `pctl notify [--set URL [--format json\|ntfy\|slack\|discord\|auto] \| --off \| --test]` (status: read; change, test: admin); platform.toml `notify_url`, `notify_format` (empty: follows the address); schema `paas.notify/v1` | stable verbs; JSON additive; the `json` format body is the event record with header `Title: paas: <event>` (since 0.6) | 0.13 | events `notify.configured`, `notify.tested`; the hourly audit emits `doctor.finding` / `doctor.resolved` for critical and high doctor findings (state `<state_dir>/alerts.json`); the address is shown without its secret part |
| Ready-made apps | `pctl catalog [list \| fetch ID \| launch ID [--name N] [--host H] [--public]]` (list: read; fetch, launch: admin); Bridge `GET /api/catalog` (read), `POST /api/catalog/fetch {id}` (admin); entries `templates/catalog/apps.toml`; images `127.0.0.1:5000/catalog/<id>:<tag>` (= the pinned digest); state `<state_dir>/catalog/<id>.json`; onboarding source `{"type": "catalog", "id": ID}` | stable verbs; JSON additive (`paas.catalog/v1`) | 0.13 | events `catalog.fetch_started`, `catalog.fetched`, `catalog.fetch_failed`; launches are ordinary `onboarding.launched` commits |
| Compose import | `pctl import compose FILE [--name N] [--host H] [--route S] [--port P] [--health PATH] [--memory M] [--set VAR=VALUE] [--secret VAR] [--plain VAR] [--public] [--yes \| --out DIR]`, `pctl import status NAME` (admin); Bridge `POST /api/import/propose {text, options}`, `POST /api/import/apply {text, options}` (admin), `GET /api/import/status?app=NAME`; images `127.0.0.1:5000/import/<app>/<service>@<digest>`; jobs `<state_dir>/imports/` (root only); paas.toml `secrets_env = {ENV_NAME = "SECRET_KEY"}` | stable verbs; JSON additive | 0.13 | events `import.started`, `import.committed`, `import.failed`; the deploy is an ordinary signed commit followed by `/api/onboarding/progress` |
| Direct HTTPS | `pctl ingress [--apply [--console \| --no-console] [--intake [--intake-host NAME] \| --no-intake] [--email A] [--ca URL] \| --off \| --check]` (plan and check: read; apply, off: admin); platform.toml `direct_https`, `direct_https_console`, `direct_https_intake`, `intake_audience`, `direct_https_bind`, `acme_email`, `acme_ca`; drop-in `paas-ingress.service.d/console.conf` while Bridge or the intake is published; with `--intake` only `/_paas/*` of the intake name goes to `/run/paas-intake/http.sock`; `paas-ingress.service`, `/etc/paas/ingress/caddy.json`, state `/var/lib/paas-ingress`; front-door path `/__paas/tls-ask` (not reachable from outside) | stable verbs; JSON additive (`paas.ingress/v1`, `paas.ingress.check/v1`) | 0.13 | event `ingress.direct`; opens and closes 80/tcp and 443/tcp in ufw; edits only its own platform.toml keys |
| Builds without a Dockerfile | `[autodeploy] builder = "auto" \| "dockerfile" \| "recipe"`, `[autodeploy.recipe]` `start`, `build_command`, `output`, `main`; `pctl build recipe APP [--ref R] [--eject DIR]` (plan: read; eject: admin) | stable keys; JSON additive | 0.17 | the written Dockerfile is in the build log; docs/recipes.md |
| Repositories on any Git host | `[autodeploy] repo` = any `https://` or SSH address; per-app deploy key `/etc/paas/keys/deploy/<app>` and pinned host keys there; `pctl repo connect\|key\|check\|trust\|forget-key` (check: read; others: admin); Bridge `POST /api/repo/connect` (admin) | stable verbs; JSON additive | 0.17 | non-GitHub repositories build on this server (`build = "server"`); docs/repositories.md |
| Team accounts | `pctl users [list\|invite\|role\|disable\|enable\|remove\|reset\|set\|revoke-invite\|sso status\|set\|off]` (list, sso status: read; others: admin); `/etc/paas/keys/users/users.json` (root, 0600); invitation links `https://<web host>/#/invite/<token>`; single sign-on redirect URI `https://<web host>/sso/callback`; Bridge `/api/people*`, `/api/account*`, `/api/session/{passkey,sso,invite}/*` | stable verbs; JSON additive | 0.17 | events `user.*`, `access.sso.on`, `access.sso.off`; `console.session` carries `user` and `how`; docs/team.md |
| Rollbacks and data | `pctl rollback APP ENV [--to R] [--dry-run] [--schema-changed-ok]`; Bridge `POST /api/rollback` with `schema_changed_ok`; history lines carry `data` (per bound PostgreSQL database: schema fingerprint and migration ledgers) | stable flags; JSON additive | 0.17 | a rollback across a changed schema is refused without the flag (Bridge: 409 with the changes); events `deploy.schema_changed`, `rollback.schema`, `rollback.held`; docs/rollback.md. 0.23: Bridge's rollback, canary promote/abort and confirmed requests run as transient root units `paas-bridge-<action>-<id>.service` (`pctl --json bridge ...`: internal, started by the broker only; one JSON line `{ok, result \| error, hint, schema, busy}`); so do Bridge's backup run and check, a service's creation, backup and drill, and the vault's push (`paas-bridge-backup-run-<id>` and so on, up to 59 minutes) |
| Release-command ledger | `pctl release-step APP ENV [status\|rerun\|done] [--release ID]` (status: read; rerun, done: deploy); `/var/lib/paas/state/release-steps.jsonl` (phases `started`, `done`, `failed`, `interrupted`, `resolved-rerun`, `resolved-done`); witnesses: root's mirror `/var/lib/paas-ledger/<app>/<env>.jsonl` (same lines, mode 0600 in 0700 directories) and journal records `SYSLOG_IDENTIFIER=paas-ledger` with fields `PAAS_STATE`, `PAAS_LEDGER` (app/env), `PAAS_RELEASE`, `PAAS_PHASE`, `PAAS_MIRRORED`, a witness only when sent by uid 0 from a unit other than the broker's (0.23) | experimental | 0.19 | events `deploy.release_step_interrupted`, `deploy.release_step_resolved` |
| Recovery mode | `recovery = "integrity" \| "availability"` in `[env.<env>]` (default integrity) | experimental | 0.19 | only the watchdog's automatic rollback reads it; read from the active release, so setting it takes effect with the next release |
| Docker guard check | `pctl docker-guard check` (read; exit 1 when an existing container would be refused) | experimental | 0.19 | run before upgrading to a stricter guard |
| Environment report | `pctl report` (read), schema `paas.report/v1` | additive | 0.17 | meant to be pasted into a beta report or an issue; holds no addresses, names or secrets |
| Release files | a release `vX.Y.Z` comes with `patuvra-X.Y.Z.tar.gz`, `patuvra-X.Y.Z.sbom.cdx.json` (CycloneDX 1.6), `patuvra-X.Y.Z.evidence.json`, `patuvra-X.Y.Z.provenance.json` (in-toto Statement, SLSA provenance v1), `SHA256SUMS` and `SHA256SUMS.sig` (namespace `patuvra-release`); `tools/release/verify.sh DIR` | stable file names; JSON additive | 0.17 | rebuilt byte for byte from the tag by `tools/release/attest.py`; docs/release-gate.md, docs/release-keys.md |
| Failed upgrade record | `/var/lib/paas-upgrades/<stamp>.failed.tgz` (`/var/lib/paas/upgrades/` up to 0.21.0): `/etc/paas` as the failed upgrade left it, kept when an upgrade goes back | operator-facing | 0.17 | the configuration itself is put back from the copy taken before the upgrade |
| Agent context | `pctl context` / MCP `platform_context`, schema `paas.context/v1` | stable fields; additive | 0.5.1 | |
| MCP tools | 17 tools (`pctl mcp`, and the remote endpoint `https://<mcp host>/mcp`); all read-only except `rollback`, which only prepares a rollback for a person to confirm | names stable; new tools additive | 0.2 | remote endpoint and its OAuth since 0.16; docs/mcp.md |
| CI template | `templates/github/deploy.yml` | template (copied into app repos) | 0.5.1 | |
| Container labels | `paas.app`, `paas.env`, `paas.release`, `paas.managed`, `paas.service` | stable; reserved for the platform | 0.1 | apps may not set `paas.*` (policy) |
| Cloud resources | tunnel `paas-<instance id>`, Access apps `<instance> <host>`, DNS comment `managed by paas instance <id>` | stable | 0.5.1 | |
| Browser storage | `paas.token` (session), `paas.theme` | internal | 0.5.1 | |
| Proxy access log | `/var/log/paas-edge/access.log` (JSON lines, rotated at 16 MB, 4 kept) | operator-facing | 0.6 | |

## Changing a public name (procedure)

1. Add the new name next to the old one; both work in the same release.
2. Record both here, the old one as deprecated, with its removal version.
3. Say so in the CHANGELOG, and where it can be detected, have `pctl doctor` name each remaining use.
4. Remove only at a major version, after `pctl doctor` has warned about remaining use where that can be
   detected.

## Compatibility promise from 1.0

Until 1.0 this table already holds, with one difference: a 0.x release may still change an *experimental*
interface without a deprecation period. From 1.0 on:

**What each word in the Stability column promises**

- **stable**: kept for every 1.x release. A change that could break a caller (a renamed or removed name, a
  field that changes meaning or type, a flag that changes behaviour) waits for 2.0 and follows the procedure
  above. Bug fixes are not breaking changes, even when something relied on the bug; the CHANGELOG names them.
- **additive** / **JSON additive**: new fields, keys, events and enum values may appear in any release.
  Readers must ignore what they do not know. Existing fields keep their name, type and meaning.
- **experimental**: usable, and documented, but may change in a minor release. The change is in the
  CHANGELOG, and an experimental interface never becomes the only way to do something a stable one did.
- **internal**, **operator-facing**: no promise. Shown here because something outside the platform can see
  it. Read them, never build on them.
- **versioned path** (`/_paas/v1`): an incompatible change gets a new version next to the old one.

**Upgrades and the data they keep**

- An upgrade is tested from the release before it (the release gate runs exactly that path on a virtual
  machine with live traffic and a database, docs/release-gate.md). Skipping releases works when each release in
  between only added things; the CHANGELOG says when a release must not be skipped.
- Everything Patuvra writes (`/etc/paas`, `/var/lib/paas`, the state repository, backups and their manifests)
  stays readable by every later 1.x release. A backup taken by 1.x restores on any later 1.x.
- Going back to an older version is done only by the upgrade itself, when it fails: it restores the copy of
  `/etc/paas` it took before starting. Downgrading by hand to an older release is not supported.
- The trusted release keys are the ones in `/etc/paas/release_signers`. A key is retired over two releases,
  as docs/release-keys.md describes, so an upgrade never meets a release it cannot verify.

**What is not covered**

The look and wording of Bridge and of the human output of `pctl` (use `--json`), the console API under
`/api/*` (internal to Bridge), Python module and function names inside `pctl/`, log line formats, and the
contents of build logs. Third-party components (Docker, Caddy, PostgreSQL images, cloudflared) follow their own
policies; a release that moves one of them a major version says so in the CHANGELOG.
