# Threat model and security boundaries

Scope: one Ubuntu 24.04 or Debian 12 host running the platform, its desired-state repo, CI, registry,
Cloudflare edge, backups, and the humans/AI agents operating it.

## Assets
| Asset | Why it matters |
|---|---|
| Host root | controls everything (Docker daemon and pctl run as root) |
| App secrets (`*.env.age` plaintext) | database/API credentials of every app |
| Host age identity `/etc/paas/keys/host.agekey` | decrypts all app secrets |
| State repo integrity | whatever is merged is deployed |
| App data volumes, backups | user data |
| Cloudflare / GitHub / R2 credentials | takeover of traffic, code, backups |
| Availability | 10-15 production apps share one host |

## Trust boundaries and controls
```
Internet | Cloudflare edge | tunnel | Caddy | app network | container | kernel/host
   CI    |  GHCR           | host pull (digest, allowed registry)
   devs/AI | GitHub PR -> signed merge | pctl reconcile (signature + policy + risk)
   operator/AI | SSH | sudo/pctl | MCP (stdio, mutations gated)
   host | restic (encrypted) | R2 (bucket lock, scoped token)
```

| # | Threat | Control (enforced by) | Verified |
|---|---|---|---|
| 1 | Direct attack on origin services | no inbound web ports (tunnel); ufw allows 22 only; Docker default bind 127.0.0.1; `pctl audit` | T14 |
| 2 | App container escapes to host | userns-remap (root -> uid 100000+), cap_drop ALL, no-new-privileges, seccomp/AppArmor defaults, read-only rootfs, policy forbids privileged/host ns/devices/caps/binds/docker.sock | T08, T10, config |
| 3 | App A attacks app B | per app/env bridge networks (Docker isolation); only Caddy joins all; policy forbids external/named networks and volumes | T09 |
| 4 | Container attacks host services (sshd) | ufw `deny from 172.30.0.0/16` | T09 |
| 5 | App bypasses Cloudflare Access to reach ops UI via shared Caddy | `ops.*` route restricted to edge-network source IPs; 403 otherwise | T09, T21 |
| 6 | Noisy neighbour / DoS | memory = swap limit, CPU quota, pids limit per container; memory admission control; OOM contained | T10 |
| 7 | Malicious commit via stolen CI token | signed-commit verification (allowed_signers); policy gate; risk gate for hostnames/resources/secrets | T07, T08 |
| 8 | Malicious/vulnerable image | digest pinning, registry allow-list, CI scanning (roadmap: signature verification) | partial |
| 9 | Secret leakage via env/inspect/logs/Git/AI output | files on tmpfs only, 0400, mapped uid; never env; redaction in pctl/MCP output | T03, T15, T20 |
| 10 | Secrets lost on reboot -> outage | `ExecStartPre=pctl secrets-restore` before dockerd | reboot test |
| 11 | Bad release takes site down | health gate + proxy verification + no retry of failed releases + auto-rollback on crash loop | T04-T06, T13 |
| 12 | AI agent performs destructive action | agents run as their own account with the read role (sudo rule for `pctl` only); MCP mutations only create a request a person confirms; one role table decides before anything runs (roles.py) | T26, T32, test_roles |
| 13 | Backup theft | restic encryption; host keys excluded; offline recovery identity | T16 |
| 14 | Ransomware deletes backups | append-only server (PoC) / R2 bucket lock + token without config rights (prod) | T16 |
| 15 | Supply chain of the platform itself | releases are signed tags checked against keys the server already trusts; every image pinned by digest, restic and age by SHA-256, Docker's repository key by fingerprint; the SBOM lists every pin (a test fails on a pin it does not know); release files are reproducible from the tag and signed (docs/release-keys.md); key rotation through two releases, a standby key for compromise | test_release_signing, test_upgrade, release gate |
| 16 | Drift / manual tampering | reconcile converges; `pctl drift` + `pctl audit` (unmanaged containers, public ports) | T18 |

## Remote MCP (0.16)
- **Boundary:** off by default. When on, one host name answers the MCP endpoint and its OAuth endpoints over the
  tunnel-only listener, with no Cloudflare Access in front (AI clients cannot pass it). Nothing else answers on that
  name; Bridge's names never answer MCP.
- **Authorization:** OAuth 2.1 with PKCE S256, exact redirect checks, single-use 60 s codes, resource-bound tokens.
  Approval happens in Bridge with a deploy or admin session and never exceeds it; admin is never granted.
- **Token theft:** tokens are stored as SHA-256 hashes; access tokens live one hour; refresh tokens rotate and a
  reused one ends the grant; a reused code ends what it produced. Disconnecting in Bridge takes effect at the next call.
- **Client metadata fetch (SSRF):** https only, public addresses only, connected to the checked address, no redirects,
  8 KB cap, 4 s timeout.
- **Prompt injection:** every tool result is redacted and logs are marked untrusted; the only mutation is a rollback
  proposal that a person confirms. Residual: an agent can read everything a read session can read.

## Residual risks (accepted or open)
1. **Root on the host is total.** pctl and dockerd run as root; anyone with root (including an
   AI agent running as root, as today) can read every secret. Mitigation implemented: `patuvra-agent`
   read role + sudo-scoped pctl + human-confirmed actions (docs/operating-model.md); switching the agent
   Code to that account needs the owner's SSH key.
2. **Shared router.** Caddy is attached to every app network; a Caddy RCE would reach all apps.
   It runs as container uid 10100 (host uid 110100, reserved: apps may not use it), read-only, no caps, patched >= 2.11.9, and is not reachable from
   the internet except through the tunnel.
   With direct HTTPS (`pctl ingress`, docs/network.md) the first proxy the internet reaches is a second copy of the
   same binary, running as a host service with no access to Docker, app networks or secrets; it can only speak to
   the front door (and, only while the owner publishes Bridge through it, to the console's internet-facing
   socket, where password and one-time code are still required). Its compromise exposes TLS keys and plaintext
   traffic, not the hosts' containers. The origin
   address is public in that mode and no third party filters floods: accepted by the owner when switching it on.
3. **Only the tip commit signature is verified.** An unsigned commit in the history becomes
   deployable if a trusted signer later signs a descendant. Acceptable because signers endorse
   the full tree they sign; enforce "require signed commits" in GitHub branch protection too.
4. **Unrestricted egress.** A compromised app can exfiltrate data to the internet (roadmap:
   per-app egress allow-list).
5. **Disk I/O not isolated.** cgroup io limits not set while on the emulated IDE disk.
6. **Docker daemon/containerd vulnerabilities.** Mitigated by upstream packages and
   unattended upgrades; live-restore keeps apps up during upgrades.
7. **Single node.** Host loss = outage until DR (target RTO 60 min).
8. **Cloudflare is a hard dependency** for DNS and ingress (documented break-glass direct mode).
9. **Provider has guest access.** qemu-guest-agent runs without RPC restrictions; the provider
   (and anyone who compromises the provider panel) can execute commands in the VM.

## Review #3 (2026-12-11): the root broker and who may run what

Scope: the console's front/broker split, every authorization path of the broker (loopback, tunnel, WireGuard,
web sign-in, remote MCP), and the role checks of every `pctl` command and action.

| ID | Sev | Finding | Fix (verified by) |
|---|---|---|---|
| R3-1 | high | The broker took the listener (`via`) and the WireGuard peer address from the front's request. The front parses HTTP from the internet and is the process the split exists to contain: had it been taken over, it could have said that a request came from an admin's WireGuard device and received an admin session, or presented a tunnel request as one from SSH. | The front now passes the visitor's connection itself (SCM_RIGHTS). The broker reads the listener and the peer address from the kernel (`console.origin_of`) and refuses a request from the front without one. The front cannot open INET sockets (`RestrictAddressFamilies=AF_UNIX`), and the WireGuard listener is bound to the interface, so these values cannot be made up. (`tests/unit/test_broker_origin.py`: real sockets, a forged device claim gets 403, a real device connection gets its session, end to end through the front) |
| R3-2 | medium | Role checks for actions and flags lived inside each command. `pctl mcp` treated an unknown subcommand as read. A new action could ship without a check. | One table decides before any command runs: `pctl.required_role` with `ACTION_ROLE` and `MCP_ROLE`. Anything not listed needs admin. The commands keep their own checks as a second line. (`tests/unit/test_roles.py` resolves every command and action of the real parser against the full list of what read and deploy may do) |
| R3-3 | low | The local registry (127.0.0.1:5000) has no authentication, so any local account can read app images and push blobs. Deploys are pinned by digest, so a push cannot change what runs. | Open: limit the registry port to root and the intake's user with an nftables owner match, after a build-VM and intake test round on a real host. |

## Independent review (2026-12-01) and fixes
A read-only reviewer audited commit 3461c3e. All findings were confirmed against the code and
fixed; each has an automated regression test (unit `test_review_findings_are_blocked`,
acceptance T24).

| ID | Sev | Finding | Fix |
|---|---|---|---|
| C1 | critical | `volumes_from: container:paas-edge-caddy-1` gave an app the proxy admin socket (and other apps' secrets) | policy is now an **allow-list** of service keys; raw `volumes_from` rejected; Caddy runs as dedicated uid 10100 (reserved, apps cannot use it); audit flags VolumesFrom |
| H1 | high | Compose merged `env_file` into `environment` before the check (could read /etc/paas/backup.env) | `config --no-env-resolution --no-interpolate`; raw `env_file/include/extends/label_file` and any `$` interpolation rejected; symlinks in app dirs rejected |
| H2 | high | `secrets` path could point at another app's ciphertext; previews could inherit secrets | file must be `secrets.<env>.env.age` inside the app dir (resolved, no symlinks); ciphertext bound by `PAAS_SCOPE=<app>/<env>` checked after decryption; previews never get secrets; preview TOML key allow-list |
| H3 | high | Another app could claim an existing hostname | one owner per host enforced at deploy; hosts must be under `allowed_domains`; `--` and `ops.` reserved |
| H4 | high | Ambiguous `paas-<app>-<env>-<vol>` names let apps adopt others' networks/volumes; env names unvalidated (path traversal) | names `paas.<app>.<env>[.<vol>]` (dots impossible in names); env/volume name regexes; label ownership check before reusing networks/volumes; `under()` path containment |
| H5 | high | MCP rollback accepted a path as release id and skipped policy | release ids must match `^[0-9a-f]{16}$` and be previously active; stored releases are re-checked against current policy |
| H6 | high | `security_opt` (apparmor=runc, seccomp file), hooks, sysctls, runtime, etc. unchecked | covered by the allow-list (all rejected) |
| M1 | medium | memory/cpus/pids 0 meant unlimited; unbounded timeouts held the lock | min/max bounds for memory, cpus, pids, drain, wait_timeout; `ulimits` rejected |
| M2 | medium | force-push to an older signed commit was accepted | last applied commit persisted; new target must descend from it |
| M3 | medium | MCP logs did not redact the app's secrets | MCP logs load the app's secret values into the redactor first |
| L1 | low | `trusted_proxies` trusted all Docker ranges | only the edge network is trusted |
| L2 | low | only the first key in the Docker apt key file was checked | the full set of primary fingerprints must equal the pinned one |
| L3 | low | state files world-readable | `umask 077`, `UMask=0077` in units, traverse-only dirs for the proxy |
| L4 | low | network aliases could shadow upstream names | network attachment options (aliases, static IPs) rejected |

Still open from the review: an out-of-band human confirmation for MCP mutations (today:
operator-enabled session + typed confirmation); production container->host firewall rule
(needs approval).

## Independent review #2 (2026-12-01): privileged paths, concurrency, interruption
All findings fixed; regression coverage in unit tests and acceptance T24-T33.

| ID | Sev | Finding | Fix (verified by) |
|---|---|---|---|
| N1 | high | route switch and active record not atomic; interrupted deploys leaked state | intent journal + active.json-first commit + derived routes + recover/gc (T27 fault injection) |
| N2 | high | one torn/corrupt state file or bad manifest halted everything | fsync'd atomic writes, tolerant readers, per-app isolation, date-safe preview expiry (T28, unit) |
| N3 | high | hostile tenant files (sparse, symlink races, FIFOs) could kill backups silently | fwalk + O_NOFOLLOW + regular-file check + chunked hashing + size cap + failure events (T30) |
| N4 | high | compose service names are DNS aliases and could shadow another app's upstream | service names `^[a-z][a-z0-9_]{0,30}$` (no '-') (T24, unit) |
| N5 | med | `plan` mutated the repo unlocked; GPG keyring trust | plan is read-only; SSH signatures only; scrubbed git env (empty GNUPGHOME, no hooks/global config) |
| N6 | med | symlinks in the state repo | `core.symlinks=false`, commits with symlinks/submodules refused, app dir symlink check |
| N7 | med | flow-style/quoted `extends`/`include` bypass; compose as root | unanchored key check, `.env` files rejected, compose config sandboxed (nobody, 256 MB, 60 s, tmpfs copy) |
| N8 | med | watchdog used lifetime restart counts; flapping; missing containers | restart deltas, failed releases skipped by rollback, revive missing containers, periodic re-alerts |
| N9 | med | infra failures marked releases failed forever | app-caused vs infrastructure classification + backoff |
| N10 | med | tenant exhaustion (networks, healthcheck abuse, previews, event spam) | healthcheck bounds, preview count + memory budget, once-per-hour reporting, history rotation |
| N11 | med | redaction gaps (JSON escaping, truncation, backup creds) | escaped forms redacted, redact-then-truncate, backup.env values registered |
| N12 | med | 64-bit release ids allowed approval collisions | full 256-bit sha256 ids; approve only what is pending |
| N13 | med | MCP prompt injection could trigger rollbacks | OS role check + out-of-band human confirmation + untrusted-content labelling (T26, T32) |
| low | low | destroy prefix matching, path-following chmod/chown, admin socket swap | exact matching, fchmod/fchown on fds, root-owned secrets dirs, lstat socket check |

## Changes in 0.2.1 and their security relevance
| Change | Relevance | Control |
|---|---|---|
| Incremental signals store `/run/paas/cache/signals.json` | aggregates of proxy logs (host, release, counts, latency buckets) - no URLs, IPs or headers | tmpfs, root 0600, bounded to 24 h of minute buckets; journal read streamed (no memory growth with traffic) |
| Console warm-up folds signals every 120 s while a session is open | CPU only while the console runs (socket-activated, idle exit) | read-only; same process and privileges as before |
| Preflight accepts port 8080 when held by Patuvra's own edge container | could mask a foreign listener only if it were named `paas-edge-caddy-1` *and* published 127.0.0.1:8080 | exact container-name + port-mapping match; anything else still fails |
| `pull_failed` stage classification | explanation text only | no new actions; suggested commands are labelled and need the deploy role |
| Edge container sets `net.ipv4.tcp_migrate_req=1` | availability: queued connections survive Caddy reloads | per network namespace (edge container only; host value unchanged); no new privileges or capabilities |
| Production upgrade 0.1.0 -> 0.2.1 | new sudoers rule + `patuvra-agent` account on the real host | visudo-validated, pctl-only grant; account locked, no key, read role; SSH/UFW verified unchanged (sha256/diff) |
