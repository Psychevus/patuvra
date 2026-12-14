# Review #8 evidence (2026-12-14)

JSON lines written by the harnesses in `tests/realistic/`, run as root in a disposable container: Docker 29.9.3 with
Compose 5.7.1 (a second daemon on its own socket for the standby), PostgreSQL 17 (`mirror.gcr.io/library/postgres:17-alpine`),
busybox 1.37, git 2.43, GnuPG 2.4.4, OpenSSH. Not the VM release gate: that runs on fresh VMs and seals
`release/evidence/<version>.json` (docs/release-gate.md).

`*-0.20.0.jsonl` is the same harness run against the 0.20.0 tree (private dev 24748a1), showing the finding;
the others are the 0.21 tree. Paths: `<tree>` is the checkout, `<0.20.0 tree>` the 0.20.0 one.

| File | Harness | 0.20.0 | 0.21 |
|---|---|---|---|
| apex_boundary_e2e | R8-1..R8-3 (job/release overrides, teardown hooks, guard pin, 10 real races) | 0/5 | 5/5 |
| git_trust_e2e | R8-11, R8-13 (state repo, build cache, guard, signature) | 0/4 | 4/4 |
| build_tree_links | R8-12 (records and worker lock through planted links) | written | refused |
| applied_floor | R8-14 (an unsigned head written into the state copy of last_commit) | applied | refused |
| pitr_e2e | R8-6 and the PITR suite on PostgreSQL 17 | unsettled-holds fails | 11/11 |
| standby_e2e | R8-7, R8-8 and the standby suite (two daemons, real SSH) | - | 9/9 |
| broker_tamper_e2e, jobs_e2e, docker_guard_e2e, clone_e2e, canary_e2e, replicas_e2e | earlier findings, rerun on 0.21 | - | 3/3, 12/12, 32 ok, 6/6, ok, ok |
