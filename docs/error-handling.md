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
  count is a reviewed change with a reason here. `tools/excepts.py list` prints the inventory: 306 broad handlers,
  80 of them silent (0.28; 288 and 81 in 0.27, 306 and 133 in 0.26, 270 and 147 in 0.25).
- **Work that rides on another command's run** goes into `with aside.part(p, ctx, "what it is"):`. Its error ends the part,
  not the run; the journal has it with its place, and the doctor names a part that failed three times in a row for more
  than ten minutes.
- **"Could not be read" is not "there is none".** What a person is shown, or a copy depends on, says `not known` (or is a
  failure) when its source could not be read; an empty list is only for a source that answered and had nothing.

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

## What 0.26 changed

The reassessment of 0.25.0 ([threat-model.md](threat-model.md#review-14)) found the same pattern one level up: nothing
was suppressed, but the answer of the whole did not follow from its parts.

| Where | What was said | Effect | Now |
|---|---|---|---|
| a backup run | `backup.failed` for the part, "succeeded" for the run | recovery: levels, doctor, metrics and the unit stayed green | the run is `ok`, `partial` or `failed`; anything but `ok` raises after every part was tried |
| the files of a backup | one file that vanished failed them all, before the dumps | recovery: no database was dumped | a file that is gone by now, or that an app makes anew at every write, is counted (`vanished`); one that is there and unreadable is a failure, by name |
| a dump streamed into restic | the source's exit code, after restic had stored what came | recovery: half a dump under a whole one's tags | the destination is stopped before its input ends: no snapshot; the message names the side that failed and its cause |
| the content proof of a dump | an error in the proof ended the snapshot pg_dump was about to read | recovery: the database was not dumped | dumped without the proof, `consistent: false`, with the reason |
| an app manifest that does not parse | the error, and an empty list of previews | data: every live preview was removed | what cannot be read removes nothing |
| the rollback guard on data it cannot read | "no database" | data: older code on rewritten data | "not compared": automatic retreats hold |
| the automatic rollback | `rollback.auto` before it was tried | operator visibility | `rollback.started`, then `rollback.auto`, `rollback.held` or `rollback.failed` |
| an upgrade that could not copy /etc/paas, or whose way back met copy errors | a warning | recovery | the first stops the upgrade before any change; the second is a failed way back (exit 2) |

## What 0.27 changed

| Where | What was said | Effect | Now |
|---|---|---|---|
| Bridge's doctor, on what only root may read | the refusal was taken for a damaged note, a mount its sandbox sees read-only for a broken disk | operator visibility: false alarms on every healthy server (R14-150, in no release) | root leaves what it sees in the state tree; a refusal is no answer, and a disk is judged by its file system's own state |
| the pair of a primary and a standby, in Bridge | nothing: its record is root's, and "cannot be read" was "there is none" | operator visibility: a takeover stood in the terminal only (R14-149) | the same way: root says it, Bridge repeats it |
| a fence that cannot be written down | an error, and nothing was stopped | integrity: two servers wrote (R14-147) | everything is stopped, the state is `attempted` with the error |

## Broad handlers kept in correctness-critical paths

Every silent one in the modules that deploy, switch, fence, restore or remove. The test of the ratchet
(`tests/unit/test_silent_failures.py`) fails when one is missing here, or when one named here is gone.

| Module: function | Guards | Why it may stay silent |
|---|---|---|
| fencing: enforce | `docker update --restart no`, `docker kill` | the outcome is read back (restart policies, running containers) and that read decides; the exit code does not |
| hostboot: edge_up | whether an app's network is closed to the outside | only for the name of its network; an app whose release cannot be read gets its own network when it is started |
| hostboot: fenced_now | renewing the lease | the check that follows reads the lease itself; a renewal that failed leaves it as it was |
| jobs: note_retiring, settle_before_removal | the warning and event about kept evidence | the evidence is kept (False returned); the report is the extra |
| rollout: start | putting the proxy's addresses right before the new container starts | the health wait and the switch that follow decide |
| routing: restore_routes | the log line and the event | the error itself is returned, and every caller puts it into its own answer |
| transitions: evidence_kept | the log line | the list is made again at the next look; the container stays |
| transitions: releases_in_flight | the journal, the waiting approval, the canary | a record that cannot be read names no release; what is younger than an hour is never removed, nor what serves and the one before it |
| canary: _refresh | refreshing the split's upstreams | a refresh; the split stays as it was |
| canary: status | the measured evidence | shown as missing |
| services: record_valkey_info | one Valkey service's reading | the reading that is missing or old is a finding of that service |
| rootcall: audit | the line on the unit's journal, when the audit event itself could not be written | root's own record of the request is written before anything is done |
| standby: replay | the replay query | answers `None` (unknown) with the engine's own error, never "not in recovery" |
| standby: _public_hosts, _probe | asking public names whether the primary still answers | the takeover's plan says how many names it could ask, how many answered, and whether this server reaches anything outside at all |
| imagegc: forget, collect, note_settled, publish_status, status | records of a collection for the doctor and Bridge | the failure itself is raised and sent as `images.collect_failed` |
| imagegc: catalog_text | the list of the ready-made apps | one that runs is kept by its release; one that does not is fetched again |
| imagegc: wait_ready | one question to a registry that starts | asked again until the time is up, which is an error |

The silent handlers outside these paths were read one by one for 0.27. What was left silent is of four kinds: cleaning up
after an outcome that is already decided (stopping a build VM, closing a session), the report of a failure that is itself
reported (an event beside the journal line), a value for display that is then shown as missing or unknown, and a
time in a record that somebody else wrote. The others became `aside.part`, an explicit "not known" or an error (R14-102,
R14-103). The ratchet keeps the number from growing.
