<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/patuvra-mark-dark.svg">
    <img src="docs/brand/patuvra-mark.svg" alt="Patuvra" width="280">
  </picture>
</p>

<p align="center">
  <b>Your own server, run like a platform.</b><br>
  Push to Git, and your server builds, checks, ships and keeps your apps running. No cloud account, no lock-in.
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-6ee7c8?style=flat-square"></a>
  <a href="docs/install.md"><img alt="Ubuntu 24.04 | Debian 12" src="https://img.shields.io/badge/runs%20on-Ubuntu%2024.04%20%7C%20Debian%2012-a5b4fc?style=flat-square"></a>
  <a href="CONTRIBUTING.md"><img alt="Python standard library only" src="https://img.shields.io/badge/control%20plane-Python%20stdlib%20only-f2c12e?style=flat-square"></a>
  <a href="docs/mcp.md"><img alt="MCP" src="https://img.shields.io/badge/AI%20agents-MCP-b5bec4?style=flat-square"></a>
</p>

<p align="center">
  <img src="docs/images/bridge-overview.jpg" alt="Bridge, Patuvra's web console: what needs you with its one-click answer, the server and every app on one shared 30-minute clock, and what happened since your last visit" width="100%">
</p>

Patuvra turns one Linux server into a private platform for your apps. You describe what should run in a Git
repository; the server builds it, proves it healthy, switches visitors over without dropping a connection, and
keeps it running. It has no database of its own and no third-party code in its control plane. Its own memory at
rest, measured by the 0.27.0 release gate on a fresh Ubuntu 24.04 install with one app, is 278 MB including the Docker
engine and 130 MB without it; with Bridge open (its console front and broker running), 328 MB and 180 MB (Debian 12:
305 and 141 at rest, 364 and 195 with Bridge open; [release/evidence](release/evidence/0.27.0.json),
[how it is measured](docs/footprint.md)).

**Bridge**, its web console, answers "is everything fine?" in one sentence and shows the evidence behind every
claim. **Ask Bridge** answers questions about your server in plain language (English or Persian) with the AI
provider you connect. Coding agents get the same picture over **MCP**; they can propose, a person confirms.

## Install

One Ubuntu 24.04 or Debian 12 server (x86_64; [ARM64](docs/install.md#arm64) can be tried, not relied on), root over SSH, a domain:

```bash
curl -fsSL https://psychevus.com/patuvra/get.sh | sudo bash -s -- --domain example.com
```

[`get.sh`](get.sh) fetches the newest release, **verifies its signature** against the project's release keys,
and runs [`install.sh`](install.sh), which checks the host and asks before every change. Prefer to read before
you run (you should, for anything that runs as root):

```bash
curl -fsSLO https://psychevus.com/patuvra/get.sh && less get.sh && sudo bash get.sh --domain example.com
```

**No domain yet?** `--trial` instead of `--domain example.com` makes a name of the server's address, deploys a first app
and prints its HTTPS address; `pctl setup --domain` moves it to your own domain later
([what that means](docs/install.md#try-it-first)).

Then `pctl guide` says what is set up and the one next step: where desired state lives, how visitors reach your
apps (a Cloudflare Tunnel with no open ports, or direct HTTPS), your first app from Bridge, and backups.
Everything else: [docs/install.md](docs/install.md).

## What you get

| | |
|---|---|
| **Deploys from Git** | A push reaches production by itself. The server builds the commit in a throwaway VM (or a hardened container), or takes an image from CI. Only signed desired state is accepted. |
| **No Dockerfile needed** | Next.js, Nuxt, SvelteKit, Astro, Remix, Vite, Django, FastAPI, Flask, Go, Rust and static sites build as they are. The Dockerfile Patuvra writes is shown in full, pins every base image by digest and runs the app as an ordinary user; take it over with one command. |
| **Any Git host** | GitHub, GitLab, Gitea, Forgejo, Codeberg, Bitbucket or your own server. Private repositories are read with a read-only key per app and a pinned host key. |
| **Team accounts** | Invite people by email with a role (read, deploy, admin). They sign in with a passkey, single sign-on through Google Workspace, Microsoft Entra ID, Okta, Keycloak or any OpenID Connect provider, or a password and a one-time code. Every action is recorded under the person's name. |
| **Several customers on one server** | An organization has some of the apps and its own people, whose manager invites them without being an admin of anything. What its apps used is counted by the hour, for a bill, and goes to your billing signed. It can get its own signed part of the audit trail. |
| **Releases that cannot break the site** | A new version must pass its health check, and answer where visitors will ask, before any of them sees it. The switch is atomic, the proxy is not reloaded, open connections stay open. One step back to the previous release, also offline, and it stays there until you say otherwise. |
| **Previews** | Every pull request can get its own private environment and address. |
| **Live traffic** | Requests, errors and the slowest 5% per app, from the proxy's own log: no agent, no external service. |
| **Ready-made apps and Compose import** | Uptime Kuma and Gitea in two clicks, pinned by digest. Or paste a `compose.yaml`: every change shown before it is made, passwords sealed as secrets, a non-root user per service. |
| **HTTPS, your choice** | Through a Cloudflare Tunnel with no open web ports, or direct HTTPS with automatic certificates. |
| **Databases** | PostgreSQL, MariaDB, Valkey, S3 buckets and a Supabase-compatible data plane, with their own lifecycle and backups. |
| **Secrets** | Encrypted in Git with age, decrypted only into memory on the server, never in logs or environment listings. |
| **Backups you can trust** | Encrypted restic backups, databases and volumes together, and a proof every week that they restore. A lost server comes back on a new one [with one command](docs/runbooks/disaster-recovery.md). |
| **It explains itself** | `pctl doctor`, `pctl explain` and `pctl situation` say what was observed, the likely cause and the next step, without any AI. |
| **AI, on a leash** | Ask Bridge (Claude, Gemini, ChatGPT or any OpenAI-compatible endpoint, including one you host) and remote MCP with sign-in through Bridge. Agents read freely and can prepare a rollback; a person confirms anything that changes production. |

<table>
  <tr>
    <td width="50%"><img src="docs/images/bridge-app.jpg" alt="An app in Bridge: a canary measured against the live release, requests over 30 minutes, errors, latency and memory"></td>
    <td width="50%"><img src="docs/images/bridge-doctor.jpg" alt="Doctor: every finding from a check, with the cause and the next step"></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/bridge-ask.jpg" alt="Ask Bridge: questions about the server in plain language"></td>
    <td width="50%" align="center"><img src="docs/images/bridge-phone.jpg" alt="Bridge on a phone" width="46%"></td>
  </tr>
</table>

## How it works

```
your repository --push--> build (throwaway VM or CI) --image--> state repository (signed)
                                                                      |
visitor --HTTPS--> tunnel or direct ingress --> front door --> proxy --> release (blue/green)
                                                                      |
                                              pctl: reconcile, health gate, switch, rollback
```

The server is a cache of what Git says. Every running release can be rebuilt from a commit and an image digest,
and nothing is clicked into existence. More in [docs/architecture.md](docs/architecture.md) and
[docs/operating-model.md](docs/operating-model.md).

## Security first

`pctl` runs as root and controls every workload, so the rules are strict and tested: policy is an allow-list; no
container gets the Docker socket; secrets exist in plaintext only on tmpfs; desired state is accepted only from
signed commits; releases and upgrades are verified against signed tags; roles are enforced by the operating
system, not by the console. Twelve adversarial reviews done inside the project, and one review of 0.24.0 sent from outside it
with a script that reproduces its findings, found issues; each is fixed and covered by a regression test (from
Review #8 on, each test is also shown to fail on the code before the fix), and what each fix leaves is written next
to it. No independent audit has been done yet ([the brief for one](docs/audit-brief.md)). Read [SECURITY.md](SECURITY.md) and the [threat model](docs/threat-model.md); report vulnerabilities
privately as described there.

## Documentation

[Five pages to run a server, then everything else by subject](docs/README.md). The same by topic:

| Topic | Where |
|---|---|
| Install, remove, upgrade | [install](docs/install.md), [upgrade](docs/upgrade.md) |
| Launch an app, push-to-deploy | [onboarding](docs/onboarding.md), [autodeploy](docs/autodeploy.md), [builds without a Dockerfile](docs/recipes.md), [repositories on any Git host](docs/repositories.md) |
| Ready-made apps, Compose import | [catalog](docs/catalog.md), [compose import](docs/compose-import.md), [signed images](docs/image-signatures.md), [known faults in images](docs/image-scan.md) |
| Domains, tunnel, direct HTTPS | [domains](docs/domains.md), [network](docs/network.md) |
| Signing in to Bridge, team accounts, audit trail | [access](docs/access.md), [team accounts and single sign-on](docs/team.md), [organizations](docs/organizations.md), [usage for a bill](docs/usage.md), [audit](docs/audit.md) |
| Databases and caches, rollbacks and your data | [services](docs/services.md), [rollbacks](docs/rollback.md) |
| Backups and restore, taking your data with you | [backup and restore](docs/runbooks/backup-restore.md), [a server is lost](docs/runbooks/disaster-recovery.md), [any second back](docs/pitr.md), [warm standby](docs/standby.md), [vault](docs/vault.md), [export](docs/export.md) |
| Alerts on your phone | [notifications](docs/notifications.md) |
| When something breaks | [troubleshooting](docs/runbooks/troubleshooting.md), [incidents](docs/runbooks/incident.md), [situation](docs/situation.md) |
| Ask Bridge, MCP, coding agents | [Ask Bridge](docs/ask-bridge.md), [MCP](docs/mcp.md), [agents](docs/agents.md) |
| Commands, files and their stability | [interfaces](docs/interfaces.md), [API for programs](docs/api-v1.md), [Bridge's HTTP API](docs/api.md) |
| Why it is built this way | [architecture](docs/architecture.md), [decisions](docs/adr/) |
| What the platform itself costs | [footprint](docs/footprint.md), [benchmarks](docs/benchmarks.md) |
| How far it is from 1.0, item by item | [assessment](docs/assessment.md), [engineering register](docs/register.md) |

## Limits today

- One active server, Ubuntu 24.04 or Debian 12 on x86_64; a warm standby can take over ([docs/standby.md](docs/standby.md)).
- Pre-release (0.x, before 1.0): the interfaces in [docs/interfaces.md](docs/interfaces.md) are kept stable, everything
  else may change before 1.0.
- With direct HTTPS alone, wildcard routes are not served ([docs/network.md](docs/network.md)).

## Development

```bash
python3 -m unittest tests.unit.test_decide     # one module: seconds, no root, no network
python3 tools/unittest_clean.py                # all of them, as CI runs them: 10 to 20 minutes, most of it the deploy model
E2E_AUTOMATION=1 poc/e2e.sh                    # fresh VM (nested KVM) -> install -> acceptance suite
poc/install-test.sh                            # fresh VM -> public installer, setup, first app, direct HTTPS, uninstall
node tests/browser/mock_console.js --fixtures tests/browser/fixtures/demo   # Bridge without a server
```

```
pctl/        control plane (Python standard library only): CLI, reconcile, deploy, policy, backups, console, MCP
console/     Bridge web console (no build step, no third-party JavaScript)
edge/        proxy (Caddy) compose file
host/        bootstrap, systemd units, maintenance, checkpoints, benchmarks
templates/   CI workflow and the ready-made app catalog
examples/    a sample desired-state repository
poc/         disposable test VM and sample apps
tests/       unit, acceptance, browser, reliability (fault injection), realistic workloads
docs/        architecture, decisions, runbooks, threat model, interfaces
```

Runtime dependencies: Docker CE (from Docker's repository), restic, age and systemd; Caddy and the optional
cloudflared are images pinned by digest. Nothing is vendored except two small algorithms adapted from published
specifications ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md) first. Your first pull request asks you to
agree to the [contributor licence agreement](CLA.md). Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md). Questions and ideas: [SUPPORT.md](.github/SUPPORT.md).

## Licence

Patuvra Community is free software under the GNU Affero General Public License, version 3 (`AGPL-3.0-only`,
[LICENSE](LICENSE)). `templates/` and `examples/` are Apache-2.0, so what you copy into your own repositories puts
no condition on your code. Running your applications on the platform does not make them subject to the AGPL.

A **commercial licence** is available from Psychevus for organisations that cannot use the AGPL, and
**Patuvra Pro** (in preparation) adds what teams and agencies need: [psychevus.com/patuvra](https://psychevus.com/patuvra).
The names and the logo are not covered by these licences. Details: [docs/licensing.md](docs/licensing.md),
[NOTICE](NOTICE).
