# Engineering register

Generated from `release/register.json` by `tools/register.py render`; edit the JSON, not this file. `tools/register.py check` (run by the unit suite and the release gate) refuses a register that drops an item or calls one verified without evidence in the tree.

Product version 0.22.0, updated 2026-12-15. awaiting-independent: 2, blocked-external: 2, open: 8, partial: 21, verified: 33.

| Status | Meaning |
|---|---|
| verified | implemented and verified by the evidence listed (tests in this repository, measured runs) |
| implemented | implemented; its verification is still to run |
| partial | part of it is implemented and verified; the residual says what is not |
| awaiting-independent | needs validation by people outside this project |
| blocked-external | needs something outside the code: an approval, a machine, a setting |
| excluded | decided out of scope; the residual says why |
| open | not started |

## P0 privilege boundary

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R8-1 | P0 | Job and release-command overrides read by root's Compose from a broker-writable folder (critical) | verified | `tests/unit/test_jobs.py`<br>`tests/realistic/apex_boundary_e2e.py`<br>`release/evidence/review8/apex_boundary_e2e-0.20.0.jsonl`<br>`release/evidence/review8/apex_boundary_e2e-fixed.jsonl` | - | - |
| R8-2 | P0 | Teardown ran compose down with broker-writable lifecycle hooks (privileged pre_stop) (high) | verified | `tests/realistic/apex_boundary_e2e.py`<br>`release/evidence/review8/apex_boundary_e2e-0.20.0.jsonl`<br>`release/evidence/review8/apex_boundary_e2e-fixed.jsonl` | - | - |
| R8-3 | P0 | Docker guard name TOCTOU: request forwarded by name after a check by name (high) | verified | `tests/unit/test_dockerguard.py`<br>`tests/realistic/apex_boundary_e2e.py`<br>`release/evidence/review8/apex_boundary_e2e-fixed.jsonl` | bind-source check to mount: create-to-start window remains (dockerd has no O_NOFOLLOW mount) | - |
| R8-11 | P0 | Root ran git in broker-writable repositories (config names programs: fsmonitor, alternateRefsCommand) (critical) | verified | `tests/unit/test_gittrust.py`<br>`tests/realistic/git_trust_e2e.py`<br>`release/evidence/review8/git_trust_e2e-0.20.0.jsonl`<br>`release/evidence/review8/git_trust_e2e-fixed.jsonl` | - | - |
| R8-12 | P0 | Writes below broker trees followed links (build tree unchecked; check-then-open race; hard links) (high) | verified | `tests/unit/test_safefs.py`<br>`tests/realistic/build_tree_links_probe.py`<br>`release/evidence/review8/build_tree_links-0.20.0.jsonl`<br>`release/evidence/review8/build_tree_links-fixed.jsonl` | reads below broker trees still follow links (a broker can already read what root reads) | - |
| R8-13 | P0 | Signature check trusted a PGP-signed commit carrying the SSH marker, with a broker-writable keyring (high) | verified | `tests/unit/test_gittrust.py`<br>`tests/realistic/git_trust_e2e.py`<br>`release/evidence/review8/git_trust_e2e-0.20.0.jsonl`<br>`release/evidence/review8/git_trust_e2e-fixed.jsonl` | - | - |
| R8-14 | P0 | Applied-commit record in the state tree: a broker could mark an unsigned head already applied (signature skipped) or lower the floor (high) | verified | `tests/unit/test_gittrust.py`<br>`tests/realistic/applied_floor_probe.py`<br>`release/evidence/review8/applied_floor-0.20.0.jsonl`<br>`release/evidence/review8/applied_floor-fixed.jsonl` | needs push access to the state repository as well; the first run after an upgrade adopts the old copy as a floor and checks its signature once | - |
| R8-15 | P0 | A FIFO, a device link or JSON nested too deep in broker-writable state hung or crashed root's readers (watchdog, fencing) (medium) | verified | `tests/unit/test_bounded_reads.py` | read_json, read_text, history, events and the release ledger are bounded; other direct reads in modules are not all converted | - |
| R9-1 | P0 | The image registry answered every account on the host (agent account, cloudflared, ingress) and, with Docker's defaults, the default bridge's containers (medium) | verified | `tests/unit/test_regfence.py`<br>`tests/realistic/registry_fence_e2e.py`<br>`release/evidence/review9/registry_fence_e2e-0.21.0.jsonl`<br>`release/evidence/review9/registry_fence_e2e-fixed.jsonl` | the intake keeps read and push access to every app's repositories; the unit's order before docker.service is not yet shown on a real boot | - |
| R9-4 | P0 | Root's install, upgrade, maintenance and network scripts used the broker-writable state tree as their own: a swapped /etc/paas copy put back by a failed upgrade, space-split pruning deleting directories, records written through links, FIFOs hanging bootstrap (high) | verified | `tests/unit/test_upgrade.py`<br>`tests/unit/test_host_writes.py`<br>`release/evidence/review9/install_upgrade-0.21.0.txt`<br>`release/evidence/review9/install_upgrade-fixed.txt`<br>`release/evidence/review9/maintenance_fifo.txt` | checked by unit tests that run the scripts' own code on scratch trees; the real upgrade and its way back run in the VM gate's upgrade suite | - |
| R9-5 | P0 | Root's locks, appends and scratch files below the broker's trees followed links (autodeploy's lock truncated any file, the host self-test overwrote one with 64 MiB) and blocked on FIFOs (high) | verified | `tests/unit/test_root_opens.py`<br>`release/evidence/review9/root_opens-0.21.0.txt`<br>`release/evidence/review9/root_opens-fixed.txt` | tests/unit/test_no_raw_opens.py refuses new unlisted opens for writing in pctl/, but it sees only direct call forms and its list of reviewed opens was judged by reading, not proven; services' edge-function bundles are written into a volume mounted read-only in its container (hardened, not reachable by the broker) | - |
| B-WATCHDOG-BOOT | P0 | Watchdog and boot render from checked specs into root-only staging (R7-1) | verified | `tests/realistic/broker_tamper_e2e.py`<br>`release/evidence/review8/broker_tamper_e2e.jsonl` | - | - |
| B-SPECS | P0 | Root reads release specs from the broker-writable tree, re-checked against policy | partial | `tests/unit/test_review7.py` | a broker can choose among policy-compliant releases; it can already deploy those through Bridge | - |
| B-MONOTONIC | P0 | last_commit and last_trust.json live in the state tree: a broker can lower the fast-forward floor | verified | `tests/unit/test_gittrust.py` | closed by R8-14: root's floor is below git_home; last_trust.json stays a copy for readers | - |
| B-ENV | P0 | Subprocess environment injection across every root helper | partial | `tests/unit/test_entrypoints.py` | reviewed by reading: Python entry points run -I (no user site from HOME=/var/lib/paas), git ignores global config, Docker's client reads /etc/paas/docker (paas-vault.service did not set it: fixed), restic's cache is content-addressed, ssh reads root's own home; no harness runs every helper | - |
| B-REGISTRY | P0 | Registry credential isolation between apps (R3-3) | partial | `tests/unit/test_regfence.py`<br>`release/evidence/review9/registry_fence_e2e-fixed.jsonl` | R9-1: other accounts and containers are fenced off; the intake still reads every app's repositories (no per-repository accounts without a token server) | - |
| B-EXHAUST | P0 | Resource exhaustion of root's parsers on broker-written state (size, depth) | partial | `tests/unit/test_bounded_reads.py`<br>`tests/unit/test_root_opens.py`<br>`tests/unit/test_host_writes.py`<br>`tests/unit/test_record_growth.py` | R8-15, R9-5 and R9-6: the shared readers, root's locks and appends, pctl.py's small reads and the record files' growth are bounded and never block on a FIFO; open: other modules' reads were reviewed by search only (the static check covers writes, not reads) | - |
| B-INSTALL | P0 | install.sh and upgrade as an adversary sees them | partial | `tests/unit/test_upgrade.py`<br>`tests/unit/test_host_writes.py`<br>`release/evidence/review9/install_upgrade-fixed.txt` | R9-4 fixed for the broker as adversary (every host/*.sh path into /var/lib/paas and /run/paas reviewed); open: get.sh is trusted as fetched over HTTPS (the release keys written in it are the root of trust for a first install), and copies 0.21.0 left in /var/lib/paas/upgrades stay until the operator deletes them | - |
| B-BACKUP | P0 | Backup and restore paths re-reviewed with the broker assumed taken over | partial | `tests/unit/test_backup_manifest.py`<br>`release/evidence/review9/backup_manifest_e2e-fixed.jsonl` | R9-2 fixed; open: the broker reads the restic credentials (it runs Back up now and the check from Bridge), so a broker compromise can delete or corrupt backups without object lock; status records are broker-writable | - |
| B-HOSTCTL | P0 | Host control: settings keys are a closed list, units allow-listed | verified | `tests/unit/test_hostctl.py` | - | - |

## P0 release correctness

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R8-4 | P0 | Release-command outcome lost on removal; interrupted runs recorded as failed (medium) | verified | `tests/unit/test_jobs.py`<br>`tests/unit/test_release_step.py`<br>`tests/realistic/jobs_e2e.py`<br>`release/evidence/review8/jobs_e2e.jsonl` | exactly-once is not promised: a command with outside side effects can have run | - |
| R8-5 | P0 | Missing database binding classified as no database (automatic rollback went ahead) (high) | verified | `tests/unit/test_datastate.py` | - | - |
| R9-3 | P0 | A job stopped by its release's retirement (deploy, teardown, GC) was recorded as a failure; GC removed release-command containers without settling them (low) | verified | `tests/unit/test_job_retire.py`<br>`tests/realistic/jobs_e2e.py`<br>`release/evidence/review9/jobs_e2e-0.21.0.jsonl`<br>`release/evidence/review9/jobs_e2e-fixed.jsonl` | a retired release's job is stopped, not drained: what it had done is unknown and it is not re-run (no exactly-once claim) | - |
| R9-6 | P0 | An unreadable release-command ledger or release history read as empty: a finished release command could run again; record files grew for ever and rotation read through links (medium) | verified | `tests/unit/test_record_growth.py`<br>`release/evidence/review9/record_growth-0.21.0.txt`<br>`release/evidence/review9/record_growth-fixed.txt` | the ledger stays in the broker's tree: a broker can delete it, and a deleted ledger with a deleted history reads as a first run (needs the deploy out of the broker: A-CONSOLIDATE) | - |
| R9-9 | P0 | An upgrade replaced the modules one by one while the timers fired: a run in between mixed two versions (a paas-jobs run failed in gate round 1) (low) | verified | `tests/unit/test_upgrade.py`<br>`release/evidence/review9/upgrade_hold-0.22.0.txt`<br>`release/evidence/review9/gate-0.22.0-r1.txt`<br>`poc/upgrade-test-guest.sh` | only timers are held: a person's pctl command, a Bridge action, an autodeploy upload or a job run that began before can still mix versions; the modules are still replaced one by one; the cause of round 1's failed run is inferred from code and timing (its error was not kept) | - |
| B-GC | P0 | GC against the release ledger, recovery and teardown (no removal of evidence still needed) | partial | `tests/unit/test_job_retire.py`<br>`release/evidence/review9/jobs_e2e-fixed.jsonl` | R9-3 fixed (jobs and release commands settled before removal); open: registry blobs and old release directories are never collected (disk), images of rollback targets are kept by nothing but the absence of a pruner | - |

## P0 database integrity

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R8-6 | P0 | PITR copy-back over an unsettled journal replaced the live DB and lost the journal (high) | verified | `tests/unit/test_pitr.py`<br>`tests/realistic/pitr_e2e.py`<br>`release/evidence/review8/pitr_e2e-0.20.0.jsonl`<br>`release/evidence/review8/pitr_e2e.jsonl` | - | - |
| R9-7 | P0 | PITR base backups (pg_basebackup -X fetch) failed on a database that keeps writing: the WAL they needed was removed before the end (medium) | verified | `tests/realistic/pitr_base_busy_e2e.py`<br>`release/evidence/review9/pitr_base_busy_e2e-0.21.0.jsonl`<br>`release/evidence/review9/pitr_base_busy_e2e-fixed.jsonl`<br>`release/evidence/review9/pitr_base_busy_e2e-control.jsonl`<br>`release/evidence/review9/standby_e2e-fixed.jsonl`<br>`release/evidence/bench/pitr_restore-sandbox-0.21.0.txt` | the temporary slot holds one backup's WAL up to max_slot_wal_keep_size (1 GiB): a backup during which more is written still fails, loudly; measured in a sandbox at up to 1.3 GiB, not on a production-sized database | - |

## P0 standby

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R8-7 | P0 | Promote pointed at warm, which refuses after a promotion; engine restart now in promote (medium) | verified | `tests/unit/test_standby.py`<br>`tests/realistic/standby_e2e.py`<br>`release/evidence/review8/standby_e2e.jsonl` | - | - |
| R8-8 | P0 | Promotion reported done despite failed boot; four readiness levels (medium) | verified | `tests/unit/test_standby.py`<br>`tests/realistic/standby_e2e.py`<br>`release/evidence/review8/standby_e2e.jsonl` | external readiness (DNS, tunnel, outside reachability) is never verified by promote | - |
| R8-9 | P0 | No exclusivity check before starting a standby engine on a data volume (high) | verified | `tests/unit/test_standby.py` | - | - |
| R8-10 | P0 | Fencing: STONITH fence command in promote, lease self-fencing on the primary (high) | partial | `tests/unit/test_fencing.py`<br>`tests/unit/test_standby.py` | a frozen primary that resumes, and Docker restarts at daemon start, are not covered by the lease; only a provider fence gives exclusive writes; not exercised on two real servers; two separate servers and a provider API for a real fence test | 1.0 |

## P0 data integrity

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R9-2 | P0 | The restore test trusted the broker-writable live manifest: an emptied, redirected or swapped manifest made a restore count as proven (medium) | verified | `tests/unit/test_backup_manifest.py`<br>`tests/realistic/backup_manifest_e2e.py`<br>`release/evidence/review9/backup_manifest_e2e-0.21.0.jsonl`<br>`release/evidence/review9/backup_manifest_e2e-fixed.jsonl` | backup/status.json (last run, drill, restore test) still lives in the state tree, so the broker can forge what Bridge and readiness show; the restic credentials are readable by the broker, which runs backups from Bridge | - |

## Release integrity

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R9-8 | P0 | Bridge's front could not start on the 0.22.0 freeze (python3 -I and a sibling import at the top of console.py); no install step asked it, and the upgrade called it a success (high) | verified | `tests/unit/test_entry_points.py`<br>`tests/unit/test_upgrade.py`<br>`poc/install-test-guest.sh`<br>`poc/upgrade-test-guest.sh`<br>`release/evidence/review9/entry_points-0.22.0.txt`<br>`release/evidence/review9/upgrade_hold-0.22.0.txt`<br>`release/evidence/review9/gate-0.22.0-r1.txt` | found by the release gate, never released; the install test's new Bridge step and the upgrade's new check run on real machines only in the gate's next round | - |
| V-VMGATE-0.21 | P0 | VM release gate (Ubuntu, Debian, upgrade from 0.20.0) on the 0.21.0 tree | verified | `release/evidence/0.21.0.json` | sealed for the 0.21.0 tree only (digest c03be341); everything after it (Review #9, R9-1 to R9-7, C-PQ, the benchmarks) is not covered | - |
| V-VMGATE-NEXT | P0 | VM release gate on the next release's tree (Review #9 fixes: registry fence, upgrade copies, streamed base backups) | open | - | disposition: round 1 (2026-12-15, tree e0a03a0f): 5 of 7 suites; Debian's unit tests (a test fixture) and the upgrade (R9-8) failed, fixed with R9-9 (release/evidence/review9/gate-0.22.0-r1.txt). Next: round 2 on the fixed tree, on the VPS as before | 0.22.0 |
| REL-PROTECTED | P0 | Enforced protected release: branch protection, required checks, signed tags only | blocked-external | - | GitHub settings on Psychevus/patuvra (owner only) | 1.0 |
| REL-EVIDENCE | P0 | Release evidence sealed by the gate, digest over the tree, checked before publishing | verified | `tools/release/evidence.py`<br>`release/evidence/0.20.0.json` | - | - |
| REL-REGISTER | P0 | This register: no item silently disappears, verified needs evidence | verified | `tools/register.py`<br>`tests/unit/test_register.py` | - | - |

## Verification

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| V-REGRESSION | P0 | A regression test failing on the vulnerable code for every Review #8 finding | verified | `release/evidence/review8/apex_boundary_e2e-0.20.0.jsonl`<br>`release/evidence/review8/git_trust_e2e-0.20.0.jsonl`<br>`release/evidence/review8/pitr_e2e-0.20.0.jsonl`<br>`release/evidence/review8/build_tree_links-0.20.0.jsonl`<br>`release/evidence/review8/applied_floor-0.20.0.jsonl` | findings before Review #6 have tests, not all were run against the vulnerable tree | - |

## P1 architecture

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| A-CONSOLIDATE | P1 | Split pctl.py (about 6000 lines) along the trust boundaries | open | - | disposition: next: split along the trust boundaries (root's code, the broker's, shared parsers); it is also what moves the release-command ledger out of the broker's reach (R9-6) | - |

## P1 auth and crypto

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| C-AUTH | P1 | WebAuthn, OIDC, JOSE/COSE verifiers with differential tests (R6-11) | partial | `tests/unit/test_crypto_vectors.py` | not re-reviewed in 0.21 | - |
| C-PQ | P1 | Post-quantum migration plan (hybrid TLS at the edge, signatures) | partial | `docs/crypto.md`<br>`pctl/tlsprobe.py`<br>`tests/unit/test_tlsprobe.py`<br>`tests/realistic/pq_tls_e2e.py`<br>`release/evidence/review9/pq_tls_e2e.jsonl` | plan per channel written and TLS measured from the server side (Bridge: X25519 on Ubuntu 24.04, X25519MLKEM768 on 26.04 with the same code; pinned Caddy: X25519MLKEM768); still classical: Bridge on Ubuntu 24.04 and Debian 12 until the host's OpenSSL is 3.5, every signature until OpenSSH and the authenticators ship post-quantum ones (external); the tunnel's key exchange is not measured; no quantum-resistance claim is made anywhere | - |

## P1 progressive delivery

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| D-CANARY | P1 | Canary with an exact test; false alarms measured by simulation | verified | `tests/realistic/canary_e2e.py`<br>`release/evidence/review8/canary_e2e.jsonl`<br>`tools/bench/canary_sim.py` | - | - |
| D-PROGRESSIVE | P1 | Weighted traffic steps, automatic promotion by SLO, feature flags | partial | `docs/canary.md`<br>`tests/unit/test_canary.py`<br>`tests/realistic/canary_e2e.py`<br>`release/evidence/review9/canary_e2e-objective.jsonl`<br>`tools/bench/canary_sim.py`<br>`release/evidence/bench/canary_objective_sim.txt` | weighted sticky steps (up to 5) and automatic promotion on evidence exist since 0.18; an absolute objective (5xx rate, p95) per release now gates every step; one objective for all steps, latency counted in the edge's buckets; no traffic mirroring or header-based segments; feature flags are not planned (an application concern); disposition: later, on demand: per-step objectives and segment canaries (a header or cookie picks who gets the canary) | - |

## P1 environment lifecycle

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| L-ENVCLONE | P1 | Environment clone with resealed secrets and seed-only data | verified | `tests/realistic/clone_e2e.py`<br>`release/evidence/review8/clone_e2e.jsonl` | - | - |
| L-SOVEREIGNTY | P1 | Data export, residency statement, deletion proofs | partial | `docs/export.md`<br>`pctl/export.py`<br>`tests/unit/test_export.py`<br>`tests/realistic/export_e2e.py`<br>`release/evidence/sovereignty/export_e2e.jsonl` | pctl export writes configuration, PostgreSQL (plain SQL), Valkey (RDB) and volumes (tar) with a manifest and a residency statement from the server's own configuration; Supabase stacks are listed, not exported; volumes are not a snapshot; no deletion proof is offered (a filesystem cannot give one); disposition: later: Supabase stacks in the export; deletion stays stated as unprovable | - |

## P1 competitive

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| W-A-REMOTE-BUILD | P1 | Remote builders (build on another machine) | open | - | disposition: later: builds already run in a throw-away VM on the host; a remote builder would reuse the standby's pinned SSH link | - |
| W-B-ARM64 | P1 | ARM64 hosts | open | - | no ARM64 support is claimed without execution evidence; disposition: next: multi-architecture pins (install, build VM, recipes) and a VM release gate on an ARM64 host before any claim | - |
| W-C-FLEET | P1 | Fleet: many servers from one Bridge | open | - | disposition: later, on demand: one active host with a warm standby is the product; a fleet waits for operators who ask for it | - |
| W-D-SCALE | P1 | Scaling: replicas (up to 8) on one host | partial | `tests/realistic/replicas_e2e.py`<br>`release/evidence/review8/replicas_e2e.jsonl` | no multi-host scaling or autoscaling; disposition: not planned beyond one host: autoscaling across hosts needs a scheduler, which the design leaves to Kubernetes | - |
| W-E-API-IAC | P1 | Public API (documented), Terraform provider | partial | `docs/api.md` | no Terraform provider; disposition: later: a Terraform provider once the API has a versioned compatibility promise | - |
| W-F-SUPPLY | P1 | Supply chain: SBOM and provenance, signed tags; Sigstore, in-toto, SLSA level | partial | `tools/release/sbom.py`<br>`tools/release/attest.py`<br>`tools/release/verify.sh` | the provenance is already an in-toto Statement v1 with an SLSA provenance v1 predicate, covered by the signed SHA256SUMS and rebuilt byte for byte from the tag; it is not in a DSSE envelope of its own, the release is built on the maintainer's machine rather than a hosted build platform, so no SLSA build level is claimed; no Sigstore; disposition: later: a DSSE envelope signed with the release key; a hosted builder or keyless Sigstore would put an outside service in the release path, which is the owner's call | - |
| W-G-OBSERVE | P1 | Observability: OpenMetrics, events, Doctor | partial | `tests/unit/test_openmetrics.py` | no traces, no log search; disposition: later: OTLP export of release events and traces; log search stays journald and Bridge's logs | - |
| W-H-EDGE | P1 | Networking: TCP/UDP ingress, per-app egress allow-list | open | - | disposition: next: TCP ingress for a service port through the edge; per-app egress allow-lists after it | - |
| W-I-DATA | P1 | Data services beyond PostgreSQL (Redis, MySQL, object storage) with PITR-grade recovery | open | - | disposition: later: Valkey is in the catalog with backups and drills but no point-in-time recovery; MySQL and object storage after demand | - |
| W-J-DX | P1 | Developer experience: CLI login from a laptop, preview URLs per PR, logs streaming | partial | `docs/autodeploy.md` | previews and push-to-deploy exist; no laptop CLI login, no log streaming to a laptop; disposition: later: a laptop CLI login through the remote MCP's OAuth, then log streaming over it | - |
| W-K-ORG | P1 | Organizations, roles per app, audit export, billing hooks | partial | `docs/team.md`<br>`docs/access.md`<br>`docs/audit.md`<br>`pctl/auditlog.py`<br>`tests/unit/test_auditlog.py`<br>`tests/realistic/audit_journal_e2e.py`<br>`release/evidence/sovereignty/audit_journal_e2e.jsonl` | users, passkeys, SSO and per-app access exist; every event also goes to journald with the sender's trusted fields and `pctl events export` reports file-only and journal-only events (real journald 4 of 4; _SYSTEMD_UNIT needs the VM gate); the journal's own durability and sealing are the operator's journald settings; no organizations or billing hooks; disposition: later: organizations and billing hooks, when a second team asks; Forward Secure Sealing stays the operator's choice (its key must live off the server) | - |
| W-L-PORTABLE | P1 | Portable cloud: same app spec on another provider, migration tooling | partial | `docs/migrate.md` | importers from other platforms exist; moving a running platform to another provider is not tooled; disposition: later: moving to another provider is a standby promotion onto a server there, measured first by X-STANDBY-2HOST | - |
| W-MATRIX | P1 | Competitive matrix with a disposition for every gap, refreshed with current sources | partial | `release/evidence/review9/competitors-2026-12-15.md` | competitor versions and dates rechecked from their own git tags on 2026-12-15 (the 12 Dec matrix line was stale); rows are read from changelogs and docs, never tested hands-on; disposition: this register: every open competitive gap carries a disposition; recheck from tags before each release | - |

## P1 AI-native operations

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| AI-SAFETY | P1 | Platform safety independent of AI: MCP mutations only create requests a person confirms | verified | `tests/unit/test_roles.py` | - | - |

## Performance

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| P-BENCH | P2 | Benchmarks: deploy latency, footprint, guard overhead, PITR restore time | partial | `docs/footprint.md`<br>`docs/benchmarks.md`<br>`tools/bench/guard_overhead.py`<br>`tools/bench/pitr_restore.py`<br>`release/evidence/bench/guard_overhead-sandbox-run2.jsonl`<br>`release/evidence/bench/pitr_restore-sandbox.jsonl` | footprint is measured in every VM gate; guard overhead (~0.23 ms per request) and PITR restore time (to 1.3 GiB) are measured in a sandbox only; deploy latency is not measured; disposition: next: deploy latency with a fixed reference app, and guard and restore figures on the VM gate's machine | - |

## External validation

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| X-BETA | P0 | Independent beta with at least 10 real external operators | awaiting-independent | - | real operators; simulated users do not count | 1.0 |
| X-AUDIT | P1 | Independent security review of the trusted core | awaiting-independent | - | - | 1.0 |
| X-STANDBY-2HOST | P0 | Standby between two real servers: RPO and RTO measured | blocked-external | - | a second server | 1.0 |

## Definition of done

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| DOD-1.0 | P0 | 1.0 criteria met (acceptance matrix, beta, protected release, residual register) | open | - | 1.0 cannot be claimed: zero beta users, items above open; disposition: waits on X-BETA and X-AUDIT (independent people); nothing here can be done by the platform's own work | 1.0 |
