# Review #9 evidence (after 0.21.0)

Raw output of the realistic tests, one JSON line per check, from a disposable container with Docker 29.9.3,
nftables 1.0.9 and restic 0.16.4. They are not VM release gate results: the gate for the next release reruns what it covers.

| File | Tree | Docker settings | Result |
|---|---|---|---|
| `registry_fence_e2e-0.21.0.jsonl` | 0.21.0 (8051e57) | this platform's (`userland-proxy: false`, `icc: false`, `ip: 127.0.0.1`) | 5 of 8: another account lists every repository and starts a blob upload, on loopback and on the container's address |
| `registry_fence_e2e-fixed.jsonl` | with `pctl/regfence.py` | the same | 9 of 9 |
| `registry_fence_e2e-0.21.0-docker-defaults.jsonl` | 0.21.0 | Docker's defaults | 4 of 8: also a container on the default bridge |
| `registry_fence_e2e-fixed-docker-defaults.jsonl` | with `pctl/regfence.py` | Docker's defaults | 9 of 9 |
| `backup_manifest_e2e-0.21.0.jsonl` | 0.21.0 | restic 0.16.4 (the platform pins 0.20.0) | 1 of 5: an emptied or rewritten live manifest, or one swapped during the backup, made the restore test report a proven restore; one entry read `/etc/hostname` outside the restore. `untagged` is the snapshot format of 0.21.0 itself, listed to show the new verdict on it |
| `backup_manifest_e2e-fixed.jsonl` | with the manifest digest tag | restic 0.16.4 | 5 of 5 |
| `jobs_e2e-0.21.0.jsonl` | 0.21.0 | Docker's defaults | 11 of 12: `retire` recorded the stopped run as `failed` with `job.failed` |
| `jobs_e2e-fixed.jsonl` | with the retirement note | Docker's defaults | 12 of 12 |
| `install_upgrade-0.21.0.txt` | 0.21.0, with this tree's `tests/unit/test_upgrade.py` and `test_host_writes.py` | no Docker | 8 of 20 pass. All 10 attack cases (7 tests, one of them over three scripts) fail, i.e. each attack works: a swapped copy of `/etc/paas` put back (`platform.toml` reads `evil`), a planted name that deletes a file and a directory in the upgrade's folder, `install.json` (twice) and `maintenance.json` written through links, a linked record copied into a readable file, `chmod 0711` through a link, and three readers (bootstrap, upgrade plan, maintenance) still waiting on a FIFO after 5 s. The other 4 fail because the copies and records are not where root alone writes |
| `install_upgrade-fixed.txt` | with R9-4 | no Docker | 20 of 20 |
| `root_opens-0.21.0.txt` | 0.21.0, with this tree's `tests/unit/test_root_opens.py` | no Docker | 0 of 9: every one of the 8 attack tests fails (the autodeploy lock empties a file a link names, the host self-test fills one with 64 MiB, four locks follow links, three FIFOs hang root); the ninth uses the new lock helper |
| `root_opens-fixed.txt` | with R9-5 | no Docker | 9 of 9 |
| `record_growth-0.21.0.txt` | 0.21.0, with this tree's `tests/unit/test_record_growth.py` | no Docker | 1 of 12: an unreadable ledger or history gives `run` for a finished command, rotation reads through a link, a FIFO hangs the backup-manifest and job-history readers, a torn last line stops the drill, the service records are never cut; the one that passes checks that rotation keeps the newest lines |
| `record_growth-fixed.txt` | with R9-6 | no Docker | 12 of 12 |
| `pq_tls_e2e.jsonl` | this tree's `pctl/console.py` TLS context and `pctl/tlsprobe.py` | Docker, Ubuntu 24.04 and 26.04 images, the pinned Caddy | Bridge's TLS: X25519 on Ubuntu 24.04 (OpenSSL 3.0.13; X25519MLKEM768 alone refused), X25519MLKEM768 on Ubuntu 26.04 (OpenSSL 3.5.5); Caddy 2.11.9: X25519MLKEM768. A measurement, not a finding |
| `pitr_base_busy_e2e-0.21.0.jsonl` | 0.21.0, with this tree's `tests/realistic/pitr_base_busy_e2e.py` | Docker's defaults, PostgreSQL 17 | 0 of 3: the base backup fails while the database writes ("requested WAL segment … has already been removed"); the other two checks need that base. An earlier run without the third check: 0 of 2, the same error |
| `pitr_base_busy_e2e-fixed.jsonl` | with R9-7 | the same | 3 of 3: the busy base finishes (12.0 s), it alone opens with no archive (14 streamed segments unpacked), and a restore through it brings back exactly the 245760 committed rows |
| `pitr_base_busy_e2e-control.jsonl` | with R9-7, `--skip-streamed-wal` | the same | 2 of 3, as intended: unpacking only `base.tar.gz` leaves the base unable to open without the archive, so `self_contained` is a real check |
| `standby_e2e-fixed.jsonl` | with R9-7 (the standby unpacks the streamed WAL) | two Docker daemons and a real SSH hop | 9 of 9 |
| `canary_e2e-objective.jsonl` | with the canary objective (D-PROGRESSIVE) | the pinned Caddy, real upstreams | 9 of 9: the split, labels, stickiness and opt-in as before; a healthy canary meets an objective of 1 % 5xx and p95 1000 ms, a 5xx canary breaks it. A feature, not a finding |
| `maintenance_fifo.txt` | both | no Docker | a FIFO in place of `maintenance.json`: 0.21.0 still waiting after 5 s, the fix done in 0.03 s |

Run: `sudo python3 tests/realistic/registry_fence_e2e.py` (add `--no-fence` to see the unfenced state) and
`python3 tests/realistic/backup_manifest_e2e.py` (needs restic); R9-4: `sudo python3 -m unittest -v tests.unit.test_upgrade
tests.unit.test_host_writes`; R9-5: `sudo python3 -m unittest -v tests.unit.test_root_opens`; R9-6:
`python3 -m unittest -v tests.unit.test_record_growth`; post-quantum TLS: `python3 tests/realistic/pq_tls_e2e.py`; R9-7: `sudo python3
tests/realistic/pitr_base_busy_e2e.py` (add `--skip-streamed-wal` for the control) and `sudo python3
tests/realistic/standby_e2e.py --standby-docker unix:///PATH/docker.sock` (a second daemon).
