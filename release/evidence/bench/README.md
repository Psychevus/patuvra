# Benchmark output

Raw output of `tools/bench/`, one JSON line per measure and a last line about the machine. Taken in a disposable
sandbox (4 vCPU Xeon @ 2.10 GHz, kernel 6.18, Docker 29.9.3), not on a production server and not in the VM release
gate. What they mean and how they are taken: docs/benchmarks.md.

| File | Script | When |
|---|---|---|
| `guard_overhead-sandbox-run1.jsonl`, `-run2.jsonl` | `tools/bench/guard_overhead.py` | 2026-12-14 |
| `canary_objective_sim.txt` | `tools/bench/canary_sim.py 2000 --objective` (seed 1) | 2026-12-15 |
| `pitr_restore-sandbox.jsonl` | `tools/bench/pitr_restore.py --sizes 64,256,1024` with R9-7 (`-X stream`) | 2026-12-15 |
| `pitr_restore-sandbox-0.21.0.txt` | the same on 0.21.0's `-X fetch`: five rows, then the failed base backup (the traceback's last lines, repository paths shortened) | 2026-12-15 |

The first run of the restore benchmark, on 0.21.0's `-X fetch`, stopped when the base backup at 1.3 GiB failed; that is
finding R9-7 (docs/threat-model.md). Its rows up to that point are within a second of the run with the fix.
