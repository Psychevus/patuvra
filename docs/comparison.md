# How this compares with other platforms

What the platforms closest to this one do, read from their own source at the release named here, not from their web pages. Each cell stands in
`release/competitors.json` with the file it was read in, and `tools/competitors.py verify` looks every one up again: what is said to be there
has to be there, and what is said to be missing may be named nowhere in that source. A page like this one is out of date within
weeks: this was read on 2026-12-31, it is read again before a release is frozen (`tools/competitors.py tags` names what came out since), and
publishing says so when it is older than seven days.

"In part" and "no" are not judgements of a project: several of these are choices, and each project is the better one for somebody. Something
wrong here? Say so in an issue; it is corrected with the next commit.

| Project | Read at | Released | Licence | What it is |
|---|---|---|---|---|
| [Coolify](https://github.com/coollabsio/coolify) | v4.7.13 (`cd400c4d1364`) | 2026-12-19 | Apache-2.0 | a panel (PHP, Laravel) that manages this and other servers over SSH; Traefik or Caddy in front |
| [Dokploy](https://github.com/Dokploy/dokploy) | v0.32.2 (`f7bab576076c`) | 2026-12-31 | Apache-2.0, a commercial licence for parts of it | a panel (TypeScript, Next.js) on Docker Swarm; Traefik in front |
| [CapRover](https://github.com/caprover/caprover) | v1.17.0 (`f71490a7ed59`) | 2026-12-11 | Apache-2.0, paid extras | a panel (TypeScript) on Docker Swarm; nginx in front |
| [Kamal](https://github.com/basecamp/kamal) | v2.13.0 (`a0a494d69aa2`) | 2026-12-18 | MIT | a command on your own machine (Ruby) that deploys over SSH; its own proxy; no panel |
| [Dokku](https://github.com/dokku/dokku) | v0.38.34 (`fe93f24a8aa1`) | 2026-10-30 | MIT | commands on the server (Bash, Go), `git push` to deploy, plugins for the rest; no panel |

## Releases

| | This platform | Coolify | Dokploy | CapRover | Kamal | Dokku |
|---|---|---|---|---|---|---|
| **A new version that does not work, while people visit** | yes: the old one keeps serving, in both cases tried below; a version nobody can reach is refused before anyone is sent to it ([rollback](rollback.md), [canary](canary.md)) | in part: with its health check on, the old one stays; that check is off unless you turn it on, and then a version that ends at once took the old one's place [tried 2026-12-31] | in part: Swarm goes back when the new container ends at once; a version that runs and answers nobody took the old one's place (no health check unless you write one) [tried 2026-12-31] | in part: Swarm keeps the old one when the new container ends at once, and the panel says the deploy is done; a version that runs and answers nobody took its place [tried 2026-12-31] | yes: its proxy asks a health path before it sends anyone there | in part: checks written in app.json; without them it waits ten seconds and takes the new one |
| **Back to an earlier version** | yes: the exact image, one command or one press; asks first when the database has moved on ([rollback](rollback.md)) | yes: to an image that is still there | yes: when it is turned on, by images in a registry | yes: to an earlier image from the list | yes: `kamal rollback VERSION` | in part: on Kubernetes when a deploy fails; else an older image or commit is deployed again |
| **A new version for a share of the visitors first** | yes: in steps, judged by errors and response times, goes back by itself ([canary](canary.md)) | no | no: weights can be written by hand in Traefik's own file | no | no | no |
| **Copies of an app that follow the load** | yes: between two numbers, on one server ([replicas](replicas.md)) | no | no | no | no | in part: on Kubernetes (k3s) with KEDA |
| **An address of its own for every branch or pull request** | yes: for every branch, with a database of its own when asked ([environments](environments.md)) | yes: for pull requests | yes: for pull requests | no | no | no: `apps:clone` by hand |
| **Builds an app that has no Dockerfile** | yes: recipes for the common languages, each step readable ([recipes](recipes.md)) | yes: Nixpacks, Railpack | yes: Nixpacks, Railpack, Buildpacks | in part: four templates (Node, PHP, Python, Ruby) | in part: with Cloud Native Buildpacks | yes: Herokuish, Buildpacks, Nixpacks, Railpack |
| **Runs a Docker Compose file as it is** | in part: imported once into an app of the platform; what it cannot take is named ([compose-import](compose-import.md)) | yes: as a resource | yes: as a resource, plain or as a stack | in part: a part of the format, for its one-click apps | no | no |

## Data

| | This platform | Coolify | Dokploy | CapRover | Kamal | Dokku |
|---|---|---|---|---|---|---|
| **Databases it runs** | in part: PostgreSQL, MariaDB, Valkey (Redis), S3 buckets, whole Supabase projects ([services](services.md)) | yes: PostgreSQL, MySQL, MariaDB, MongoDB, Redis, KeyDB, Dragonfly, ClickHouse, SQLite | yes: PostgreSQL, MySQL, MariaDB, MongoDB, Redis, libSQL | in part: as one-click apps, without anything of their own | in part: as accessories: a container with a volume | in part: a plugin for each |
| **Backups to storage elsewhere** | yes: databases, files, state and secrets, encrypted, and tried by restoring them ([product](product.md)) | yes: databases, to S3, SFTP, WebDAV | yes: databases and volumes, to S3 and others | no: of its own settings only | no | in part: by hand, or by each database's plugin |
| **Backups proven by restoring them, by itself** | yes: every week, into a database of its own, compared with what was recorded ([backup-restore](runbooks/backup-restore.md)) | no | no | no | no | no |
| **A database as it was at any moment** | yes: PostgreSQL, MariaDB, Valkey ([pitr](pitr.md)) | no | no | no | no | no |
| **A second server that follows and can take over** | yes: with one command after a loss, or as a planned move that loses nothing ([standby](standby.md)) | no | no | no | no | no |

## Servers

| | This platform | Coolify | Dokploy | CapRover | Kamal | Dokku |
|---|---|---|---|---|---|---|
| **Several servers in one panel** | yes: looked at together, each keeping its own rights and going on without the panel ([servers](servers.md)) | yes: over SSH, as root or with sudo | yes: over SSH | in part: nodes of one Swarm | yes: one file names them all; no panel | in part: one server; several as one Kubernetes |
| **One app across several servers** | no: one app runs on one server; a standby takes over | in part: Docker Swarm | yes: Docker Swarm | yes: Docker Swarm | yes: the same container on every host, behind your own balancer | yes: Kubernetes (k3s) |
| **Builds on another machine** | yes: as an account without rights there; the image comes back checked ([remote-builds](remote-builds.md)) | yes: a server set aside for it | yes: a server set aside for it | no | yes: a remote Docker | no |
| **TCP and UDP ports for the outside** | in part: TCP, behind the firewall and with a list of who may come in ([ports](ports.md)) | yes: published by Docker | yes: published by Docker | yes: published by Docker | yes: published by Docker, for accessories | in part: by Docker options; its proxy takes HTTP and gRPC only |

## People

| | This platform | Coolify | Dokploy | CapRover | Kamal | Dokku |
|---|---|---|---|---|---|---|
| **Signing in to the panel** | yes: passkeys, OpenID Connect, or a password with a code; no account that several share ([team](team.md)) | yes: password, passkeys, second factor, OAuth and OpenID Connect | yes: password, passkeys, second factor; single sign-on is paid | paid: one password for everybody; a second factor is paid | does not apply: no panel: your SSH key | does not apply: no panel: SSH keys |
| **Who may do what** | yes: per app and per organization, down to reading only ([organizations](organizations.md)) | yes: teams; owner, admin, member | yes: organizations; owner, admin, member and per project | no: one account | does not apply: whoever has the SSH key | no: whoever has an SSH key; a plugin restricts |
| **A record of who did what** | yes: chained, so that a missing line shows, and signed on request ([audit](audit.md)) | yes: in a log file | paid: in the panel | no | in part: a file on each server | no: event log only |
| **An API, and a Terraform provider made by the project** | yes: both; what changes something can be held for a person ([api-v1](api-v1.md), [terraform](terraform.md)) | in part: an API; a provider is made by others | in part: an API; a provider is made by others | in part: the panel's own, not described | does not apply: a file in your repository | does not apply: commands over SSH |
| **For AI assistants (MCP)** | yes: reading, and actions that wait for a person's yes ([mcp](mcp.md)) | yes: reading and writing | yes: reading and writing | no | no | no |

## Watching

| | This platform | Coolify | Dokploy | CapRover | Kamal | Dokku |
|---|---|---|---|---|---|---|
| **Messages when something is wrong** | yes: to ntfy, a Slack address or any other that takes a POST, signed; a second one when the first does not take it ([notifications](notifications.md)) | yes: mail, Slack, Discord, Telegram, Pushover, webhook | yes: mail, Slack, Discord, Telegram, webhook and more | paid: mail, for subscribers | in part: your own script at each step | in part: by plugins, or your own trigger |
| **Metrics, logs and traces to a system of your own** | yes: OpenTelemetry, OpenMetrics ([metrics-export](metrics-export.md)) | in part: logs, by Fluent Bit | yes: logs and metrics, by Vector, to nine systems | in part: NetData beside it | in part: the log of a deploy, by OpenTelemetry | in part: logs, by Vector |
| **Jobs on a schedule** | yes: each slot once, a run that was missed is said ([jobs](jobs.md)) | yes: a command in a container | yes: a command in a container or on the server | no | no: a role with cron in it | yes: from app.json |

## Safety

| | This platform | Coolify | Dokploy | CapRover | Kamal | Dokku |
|---|---|---|---|---|---|---|
| **What an app's container may do unless told otherwise** | yes: a user of its own, no capabilities, no new privileges, a read-only file system, limits for memory and processes ([threat-model](threat-model.md)) | in part: Docker's defaults: root of the container, its fourteen capabilities, no limit [tried 2026-12-31] | in part: Docker's defaults [tried 2026-12-31] | in part: Docker's defaults [tried 2026-12-31] | in part: Docker's defaults, and any option you write | in part: Docker's defaults, and any option you write |
| **What whoever takes over the panel has** | yes: an account without rights: a short list of requests that a root program checks one by one ([threat-model](threat-model.md)) | in part: the server: an SSH key for root, and those of every other server [tried 2026-12-31] | in part: the server: Docker's socket, as root [tried 2026-12-31] | in part: the server: Docker's socket, as root [tried 2026-12-31] | does not apply: no panel | does not apply: no panel |
| **Which addresses an app may reach** | yes: a list per app ([egress](egress.md)) | no | no | no | no | no |
| **Known weaknesses in the images that run** | yes: with Trivy or Grype on another machine or this one; can stop a deploy ([image-scan](image-scan.md)) | yes: with Trivy; can stop a deploy | no | no | no | no |
| **An upgrade that proves where it comes from** | yes: a signed tag and signed files, checked before anything runs; goes back by itself ([upgrade](upgrade.md)) | no: by HTTPS alone | no: by HTTPS alone | no: by HTTPS alone | in part: a Ruby gem | yes: a signed package repository |
| **Secrets from a vault of your own** | no: the secrets lie encrypted on the server, open only to the app they are for | yes: Infisical, Doppler | yes: eight kinds | no | yes: read on your machine at each deploy | no |

## Getting started

| | This platform | Coolify | Dokploy | CapRover | Kamal | Dokku |
|---|---|---|---|---|---|---|
| **Ready-made apps** | in part: a short list, each pinned and tried ([catalog](catalog.md)) | yes: about 400 | yes: some hundreds, from a repository of their own | yes: some hundreds, from a repository of their own | no | no |
| **People who run it** | no: nobody outside the project is known to run it | yes: years of use, a large community, a company behind it | yes: a large community, a company behind it | yes: since 2017 | yes: made and used by 37signals | yes: since 2013 |

## What this platform lacks, and what is meant to happen

| Gap | Disposition |
|---|---|
| Runs a Docker Compose file as it is | By intention: a file run as it is would carry host mounts, privileges and ports past every rule here. The import names each line it leaves out. |
| Databases it runs | MySQL's own server, MongoDB, ClickHouse, SQLite and others run as an app with a volume, without the backups and restore tests of a service. MongoDB is next when somebody asks for it: each engine costs a tested backup, restore and upgrade. |
| One app across several servers | Not planned before 1.0. A cluster moves every promise about data to a scheduler this project would have to test as hard as its own; the standby answers the loss of a server. |
| TCP and UDP ports for the outside | UDP is refused with a message. It comes when an app needs it: the way in would have to keep the visitor's address and the limits that TCP has. |
| Secrets from a vault of your own | Later, when somebody asks for it: every deploy would then depend on a second server, and a restore on what it says that day. |
| Ready-made apps | By intention short: each entry is an image by digest that is tried and updated here. A long list needs people who care for it; proposals are taken. |
| People who run it | X-BETA in docs/register.md. The others here have years of use and many people who answer questions; that is a reason to choose them which no feature here outweighs. |

## Tried by hand

Coolify 4.7.13, Dokploy 0.32.1 and CapRover 1.17.0 were installed on 31 December 2026, each by its own installer's steps on a fresh Ubuntu 24.04
of its own, with nothing changed that has to do with deploys (Dokploy 0.32.2 came out while they ran; its source is what the table was read in). One small web app was deployed from a Dockerfile or an image, asked about thirty times
a second by six clients, and replaced three times: by a good version, by one that ends at once, and by one that runs and answers on no port. Then the
rights of its container and of the panel were read from Docker. The figures are in `release/evidence/review17/competitors_tried.json`.

What the place changed: these were systemd containers on one machine whose kernel has neither IPv6 nor the load balancer of Docker Swarm (IPVS). Dokploy
has a mode for such a kernel (`ENDPOINT_MODE=dnsrr`), used here; CapRover was given the same setting for the app. Requests lost by Swarm's own way of
turning traffic over were therefore not counted against either.
