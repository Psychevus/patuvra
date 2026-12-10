# ADR-0006: restic 0.20 (upstream, signature-verified, hash-pinned) to Cloudflare R2

Status: accepted (PoC verified against append-only rest-server: T16) - 2026-12-01

Ubuntu's restic 0.16.4 lacks 0.20.0 restore fixes (including writes outside the restore
target). The upstream binary is pinned by SHA256 in bootstrap; the release checksums were
verified against the maintainer GPG key CF8F18F2844575973F79D4E191A6868BD3F7A907.
Target: R2 (10 GB free, no egress fees) with bucket-lock retention; the host's R2 token must
not be able to change bucket configuration (separate admin token kept offline), since R2 locks
can be removed by tokens with config-edit permission. Pruning runs with a separate credential.
Every backup run is followed by `restic check --read-data-subset=10%`; `pctl backup
restore-test` restores into a temp dir and compares SHA256 manifests.
