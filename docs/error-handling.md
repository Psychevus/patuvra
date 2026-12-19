# Error handling and resource lifecycle

How Patuvra's own code treats failures it catches, and the resources it opens (§14 of the review after 0.24.0).

## The rules

- A failure the operation depends on is never suppressed: it is raised, returned as an explicit outcome
  (`unknown`, `None` for "cannot be told", an `error` field), or reported as an event, and the operation's own
  answer says so. "Previous release keeps serving" is written only when the edge was put back to it.
- A broad handler (`except Exception`, `contextlib.suppress(Exception)`) is kept only where what it guards is
  display, a best-effort refresh that runs again on its own, or a report about a failure that is already
  reported elsewhere. Each such handler in a correctness-critical path is listed below with its reason.
- Files, sockets, databases and temporary directories are closed on every path, the failing ones included:
  `with`, `contextlib.closing`, or `try/finally`. A generator over an open file is not a way to read it.

## The policy, mechanically

- **Warnings.** CI runs the unit suite through `tools/unittest_clean.py`: every `ResourceWarning` shown, with
  where the resource was opened (tracemalloc), and the run fails on any of them. An allowed one goes into
  `release/resource-warnings.json` with its reason; the list is empty.
- **Silent handlers.** `tools/excepts.py check` (run by `tests/unit/test_silent_failures.py`) counts the silent
  broad handlers per module and fails when a module has more than `release/broad-handlers.json` allows. Raising a
  count is a reviewed change with a reason here. `tools/excepts.py list` prints the inventory: 270 broad handlers,
  147 of them silent, when this was written (0.25).

## What 0.25 changed

| Where | What was suppressed | Effect | Now |
|---|---|---|---|
| deploy, after a failed switch | putting the edge back to `active.json` | availability, operator visibility: the message said the previous release served | `restore_routes`: urgent event `edge.routes_not_restored`, the error in the message and the history record |
| recovery of a "switching" journal, and after any recovery | the same | availability | the recovery's action says the edge was not put back |
| canary that could not start | the same | availability | `restore_routes`, the start's own error still raised |
| rootcall's audit event | the event | observability | said on the unit's journal; root's durable record (R11-69) is written before acting |
| point-in-time restore, per database | its table counts | operator visibility: a database was left out of the result | `{"error": ...}` for that database |
| promotion's first base backup | the backup | recovery: no recovery window on the new server, unsaid | `FAILED (...)`: the promotion's log names the command to run |
| base backup size | the size | operator visibility | `None` (unknown), never 0 bytes |
| imagegc: note_settled | root's record of the registry's settle (R11-56) | operator visibility: the doctor's finding needs it | logged as an error |
| samples database (capacity, doctor, situation, collection) | closing on failure | availability: an open read connection holds a lock | `contextlib.closing` / `finally` |
| environment report, OS mirror, server settings | closing files | resource lifetime | read whole inside `with` |

## Broad handlers kept in correctness-critical paths

| Module: function | Guards | Why it may stay silent |
|---|---|---|
| fencing: enforce | `docker update --restart no`, `docker kill` | the outcome is read back (restart policies, running containers) and that read decides; the exit code does not |
| jobs: note_retiring, settle_before_removal | the warning and event about kept evidence | the evidence is kept (False returned); the report is the extra |
| pctl: deploy | `refresh_live` before start | re-addresses releases; the health wait that follows decides |
| pctl: recover | the per-journal loop | logged as an error per journal; one broken journal must not block the others |
| pctl: fenced_now | `renew()` | the check that follows reads the lease itself; a renewal that failed leaves it as it was |
| canary: judge | refreshing the split's upstreams | a refresh; the split stays as it was |
| pitr: restore | `pg_is_in_recovery` while waiting | polled until the deadline, which raises |
| standby: replay | the replay query | answers `None` (unknown), never "not in recovery" |
| imagegc: collect | the record of a failed collection | the failure is raised and sent as `images.collect_failed` |
| autodeploy, situation, console, openmetrics | display, status pages, GitHub deployment mirroring | shown as unknown or left out of a page; nothing is decided from it |

Not yet reviewed one by one: the silent handlers outside these paths. The ratchet keeps the number from growing
until they are.
