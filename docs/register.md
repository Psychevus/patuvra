# Engineering register

Generated from `release/register.json` by `tools/register.py render`; edit the JSON, not this file. `tools/register.py check` (run by the unit suite and the release gate) refuses a register that drops an item or calls one verified without evidence in the tree.

Product version 0.21.0, updated 2026-12-14. awaiting-independent: 2, blocked-external: 3, open: 15, partial: 13, verified: 23.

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
| B-WATCHDOG-BOOT | P0 | Watchdog and boot render from checked specs into root-only staging (R7-1) | verified | `tests/realistic/broker_tamper_e2e.py`<br>`release/evidence/review8/broker_tamper_e2e.jsonl` | - | - |
| B-SPECS | P0 | Root reads release specs from the broker-writable tree, re-checked against policy | partial | `tests/unit/test_review7.py` | a broker can choose among policy-compliant releases; it can already deploy those through Bridge | - |
| B-MONOTONIC | P0 | last_commit and last_trust.json live in the state tree: a broker can lower the fast-forward floor | verified | `tests/unit/test_gittrust.py` | closed by R8-14: root's floor is below git_home; last_trust.json stays a copy for readers | - |
| B-ENV | P0 | Subprocess environment injection across every root helper | partial | `tests/unit/test_entrypoints.py` | reviewed by reading: Python entry points run -I (no user site from HOME=/var/lib/paas), git ignores global config, Docker's client reads /etc/paas/docker (paas-vault.service did not set it: fixed), restic's cache is content-addressed, ssh reads root's own home; no harness runs every helper | - |
| B-REGISTRY | P0 | Registry credential isolation between apps (R3-3) | open | - | - | - |
| B-EXHAUST | P0 | Resource exhaustion of root's parsers on broker-written state (size, depth) | partial | `tests/unit/test_bounded_reads.py` | see R8-15: the shared readers are bounded; per-module reads and jsonl writers' growth are not | - |
| B-INSTALL | P0 | install.sh and upgrade as an adversary sees them | open | - | - | - |
| B-BACKUP | P0 | Backup and restore paths re-reviewed with the broker assumed taken over | open | - | - | - |
| B-HOSTCTL | P0 | Host control: settings keys are a closed list, units allow-listed | verified | `tests/unit/test_hostctl.py` | - | - |

## P0 release correctness

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R8-4 | P0 | Release-command outcome lost on removal; interrupted runs recorded as failed (medium) | verified | `tests/unit/test_jobs.py`<br>`tests/unit/test_release_step.py`<br>`tests/realistic/jobs_e2e.py`<br>`release/evidence/review8/jobs_e2e.jsonl` | exactly-once is not promised: a command with outside side effects can have run | - |
| R8-5 | P0 | Missing database binding classified as no database (automatic rollback went ahead) (high) | verified | `tests/unit/test_datastate.py` | - | - |
| B-GC | P0 | GC against the release ledger, recovery and teardown (no removal of evidence still needed) | open | - | - | - |

## P0 database integrity

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R8-6 | P0 | PITR copy-back over an unsettled journal replaced the live DB and lost the journal (high) | verified | `tests/unit/test_pitr.py`<br>`tests/realistic/pitr_e2e.py`<br>`release/evidence/review8/pitr_e2e-0.20.0.jsonl`<br>`release/evidence/review8/pitr_e2e.jsonl` | - | - |

## P0 standby

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| R8-7 | P0 | Promote pointed at warm, which refuses after a promotion; engine restart now in promote (medium) | verified | `tests/unit/test_standby.py`<br>`tests/realistic/standby_e2e.py`<br>`release/evidence/review8/standby_e2e.jsonl` | - | - |
| R8-8 | P0 | Promotion reported done despite failed boot; four readiness levels (medium) | verified | `tests/unit/test_standby.py`<br>`tests/realistic/standby_e2e.py`<br>`release/evidence/review8/standby_e2e.jsonl` | external readiness (DNS, tunnel, outside reachability) is never verified by promote | - |
| R8-9 | P0 | No exclusivity check before starting a standby engine on a data volume (high) | verified | `tests/unit/test_standby.py` | - | - |
| R8-10 | P0 | Fencing: STONITH fence command in promote, lease self-fencing on the primary (high) | partial | `tests/unit/test_fencing.py`<br>`tests/unit/test_standby.py` | a frozen primary that resumes, and Docker restarts at daemon start, are not covered by the lease; only a provider fence gives exclusive writes; not exercised on two real servers; two separate servers and a provider API for a real fence test | 1.0 |

## Verification

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| V-REGRESSION | P0 | A regression test failing on the vulnerable code for every Review #8 finding | verified | `release/evidence/review8/apex_boundary_e2e-0.20.0.jsonl`<br>`release/evidence/review8/git_trust_e2e-0.20.0.jsonl`<br>`release/evidence/review8/pitr_e2e-0.20.0.jsonl`<br>`release/evidence/review8/build_tree_links-0.20.0.jsonl`<br>`release/evidence/review8/applied_floor-0.20.0.jsonl` | findings before Review #6 have tests, not all were run against the vulnerable tree | - |

## Release integrity

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| V-VMGATE-0.21 | P0 | VM release gate (Ubuntu, Debian, upgrade from 0.20.0) on this tree | blocked-external | - | his typed approval to run the gate on the VPS | 0.21.0 |
| REL-PROTECTED | P0 | Enforced protected release: branch protection, required checks, signed tags only | blocked-external | - | GitHub settings on Psychevus/patuvra (owner only) | 1.0 |
| REL-EVIDENCE | P0 | Release evidence sealed by the gate, digest over the tree, checked before publishing | verified | `tools/release/evidence.py`<br>`release/evidence/0.20.0.json` | - | - |
| REL-REGISTER | P0 | This register: no item silently disappears, verified needs evidence | verified | `tools/register.py`<br>`tests/unit/test_register.py` | - | - |

## P1 architecture

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| A-CONSOLIDATE | P1 | Split pctl.py (about 6000 lines) along the trust boundaries | open | - | - | - |

## P1 auth and crypto

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| C-AUTH | P1 | WebAuthn, OIDC, JOSE/COSE verifiers with differential tests (R6-11) | partial | `tests/unit/test_crypto_vectors.py` | not re-reviewed in 0.21 | - |
| C-PQ | P1 | Post-quantum migration plan (hybrid TLS at the edge, signatures) | open | - | no quantum-resistance claim is made anywhere | - |

## P1 progressive delivery

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| D-CANARY | P1 | Canary with an exact test; false alarms measured by simulation | verified | `tests/realistic/canary_e2e.py`<br>`release/evidence/review8/canary_e2e.jsonl`<br>`tools/bench/canary_sim.py` | - | - |
| D-PROGRESSIVE | P1 | Weighted traffic steps, automatic promotion by SLO, feature flags | open | - | - | - |

## P1 environment lifecycle

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| L-ENVCLONE | P1 | Environment clone with resealed secrets and seed-only data | verified | `tests/realistic/clone_e2e.py`<br>`release/evidence/review8/clone_e2e.jsonl` | - | - |
| L-SOVEREIGNTY | P1 | Data export, residency statement, deletion proofs | open | - | - | - |

## P1 competitive

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| W-A-REMOTE-BUILD | P1 | Remote builders (build on another machine) | open | - | - | - |
| W-B-ARM64 | P1 | ARM64 hosts | open | - | no ARM64 support is claimed without execution evidence | - |
| W-C-FLEET | P1 | Fleet: many servers from one Bridge | open | - | - | - |
| W-D-SCALE | P1 | Scaling: replicas (up to 8) on one host | partial | `tests/realistic/replicas_e2e.py`<br>`release/evidence/review8/replicas_e2e.jsonl` | no multi-host scaling or autoscaling | - |
| W-E-API-IAC | P1 | Public API (documented), Terraform provider | partial | `docs/api.md` | no Terraform provider | - |
| W-F-SUPPLY | P1 | Supply chain: SBOM and provenance, signed tags; Sigstore, in-toto, SLSA level | partial | `tools/release/sbom.py`<br>`tools/release/attest.py` | no Sigstore or in-toto attestation, no SLSA level claimed | - |
| W-G-OBSERVE | P1 | Observability: OpenMetrics, events, Doctor | partial | `tests/unit/test_openmetrics.py` | no traces, no log search | - |
| W-H-EDGE | P1 | Networking: TCP/UDP ingress, per-app egress allow-list | open | - | - | - |
| W-I-DATA | P1 | Data services beyond PostgreSQL (Redis, MySQL, object storage) with PITR-grade recovery | open | - | - | - |
| W-J-DX | P1 | Developer experience: CLI login from a laptop, preview URLs per PR, logs streaming | partial | `docs/autodeploy.md` | previews and push-to-deploy exist; no laptop CLI login, no log streaming to a laptop | - |
| W-K-ORG | P1 | Organizations, roles per app, audit export, billing hooks | partial | `docs/team.md`<br>`docs/access.md` | users, passkeys, SSO and per-app access exist; no organizations, audit export or billing hooks | - |
| W-L-PORTABLE | P1 | Portable cloud: same app spec on another provider, migration tooling | partial | `docs/migrate.md` | importers from other platforms exist; moving a running platform to another provider is not tooled | - |
| W-MATRIX | P1 | Competitive matrix with a disposition for every gap, refreshed with current sources | open | - | - | - |

## P1 AI-native operations

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| AI-SAFETY | P1 | Platform safety independent of AI: MCP mutations only create requests a person confirms | verified | `tests/unit/test_roles.py` | - | - |

## Performance

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| P-BENCH | P2 | Benchmarks: deploy latency, footprint, guard overhead, PITR restore time | partial | `docs/footprint.md` | only footprint is measured (0.17); the rest are open | - |

## External validation

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| X-BETA | P0 | Independent beta with at least 10 real external operators | awaiting-independent | - | real operators; simulated users do not count | 1.0 |
| X-AUDIT | P1 | Independent security review of the trusted core | awaiting-independent | - | - | 1.0 |
| X-STANDBY-2HOST | P0 | Standby between two real servers: RPO and RTO measured | blocked-external | - | a second server | 1.0 |

## Definition of done

| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |
|---|---|---|---|---|---|---|
| DOD-1.0 | P0 | 1.0 criteria met (acceptance matrix, beta, protected release, residual register) | open | - | 1.0 cannot be claimed: zero beta users, items above open | 1.0 |
