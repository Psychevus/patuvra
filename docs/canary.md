# Canary releases, judged on evidence

`strategy = "canary"` gives a new release a share of real traffic first. The edge measures it against the release
it would replace, on the same hosts and at the same time. The release is promoted only when the numbers say so, and
it retreats on its own when they do not.

```toml
[env.production]
strategy = "canary"
canary_steps = [10, 50]        # percent of traffic at each step; promotion follows the last one
canary_step_seconds = 300      # how long each step is watched (60 .. 86400)
canary_min_requests = 50       # requests per release and step before a step can pass (10 or more)
canary_require_traffic = false # true: never pass a step on thin evidence
canary_slo_error_rate = 0.01   # optional objective: at most 1 % of answers may be 5xx
canary_slo_p95_ms = 800        # optional objective: p95 latency at most 800 ms
canary_step_rules = [{}, { slo_error_rate = 0.005, seconds = 900 }]     # optional: what one step asks for otherwise
canary_segment = { header = "X-Beta", value = "yes" }                   # optional: who gets the canary at every step
```

## What happens

1. The new release starts beside the live one, must pass its health checks and answer `health_path`, exactly as in blue/green.
2. The edge splits the environment's hosts: `canary_steps[0]` percent of new browsers get the canary. The split is
   sticky (a cookie names the release), so nobody flips between versions mid-session. Every answer's
   `X-Paas-Release` header names the release that really produced it. These are the names the live release answers on: a
   name that only the new release has answers from its promotion on. When the two have no name in common there is
   nothing to split, and the new release goes live without a canary, as in blue/green. So does the release that opens an
   environment which was private until then: it had no visitors to share.
3. Every 30 seconds the watchdog compares the two releases over the current step. It uses the edge's own access
   log, which is the same comparison `pctl signals` and Bridge's Signals tab show:
   * **regression**: the canary's 5xx rate is significantly above what the previous release would allow, or its p95
     is more than 1.5x and 50 ms above it (the p95 rule only once the step has `canary_min_requests` requests).
     The allowed rate is twice the previous release's (smoothed: `(errors + 1) / (requests + 2)`) and at least half
     a point above it; "significantly" is an exact one-sided binomial test at p < 0.01. It holds at any traffic
     size: 10 failures in 10 requests is a regression, 1 in 10 against a clean baseline is not yet. The canary
     retreats at once.
   * **objective broken** (only when `canary_slo_*` is set): the canary's own numbers are significantly worse than
     the objective, whatever the previous release does (see [Objectives](#objectives)). The canary retreats at once.
   * **unhealthy containers**: the canary also retreats at once. Not while the server itself is short of time and no app's
     check can pass ([rollback.md](rollback.md#when-the-server-itself-is-short-of-time)): then it stays where it is.
   * **ok**: when the step's time is up, the next step starts.
   * **too few requests**: no finding could be made either way (no significant error rate, too few requests for a
     latency comparison). The step waits up to three times its length and then passes, with its evidence marked
     *thin*. With `canary_require_traffic = true` it keeps waiting.
4. After the last step the release is promoted like a blue/green switch: active.json, drain, the previous release
   stopped, and the database state recorded ([rollback.md](rollback.md)). The history entry keeps the evidence of every step (requests, 5xx rate, p50/p95/p99 on both sides).

A retreat sends all traffic back to the previous release, removes the canary and marks it failed, so reconcile
does not start it again. It also sends `deploy.canary_aborted`, and `deploy.schema_changed` when the canary's
release command changed the database the previous release now serves from. A new commit pushed while a canary runs replaces
the canary. A rollback while a canary runs is a retreat.

## Objectives

The comparison above asks "is the new release worse than the old one?". An objective asks "is the new release good
enough?", and it holds even when the previous release was just as bad. Set either or both:

* `canary_slo_error_rate`: the share of answers that may be 5xx, more than 0 and under 0.5 (`0.01` is 1 %).
* `canary_slo_p95_ms`: the p95 latency in milliseconds, from 10 to 120000.

A breach needs evidence, as a regression does. For errors, the test is an exact one-sided binomial test that the
objective's rate could explain what was seen. For latency, it is the same test on the share of requests slower than
the objective: if the true p95 is within it, at most 5 % of requests are slower. The edge counts latency in buckets
(0, 1, 2, 3, 5, 7, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750 ms, 1, 1.5, 2, 3, 5, 10, 30 and 120 s). Only
requests certainly slower than the objective are counted, so the count is exact when the objective is one of those
values and can only be too low otherwise. A canary has no margin above its objective, since a release exactly at its
objective meets it. To keep false alarms under 1 % even so, each look is held to p < 0.001 instead of 0.01 (below).

Each step's evidence in the release's history carries the objective and its verdict. A step with too few canary
requests to judge the objective waits, as thin evidence does.

### One for each step

What is good enough for a few visitors may not be for half of them. `canary_step_rules` has one table for each of `canary_steps`, in the same order,
`{}` for a step without its own. A table may say `slo_error_rate`, `slo_p95_ms`, `seconds`, `min_requests` and `require_traffic`; what it does not say is the
release's own (the `canary_*` setting).

```toml
canary_steps = [5, 25, 60]
canary_slo_error_rate = 0.02
canary_step_rules = [
  { seconds = 120, min_requests = 20 },                      # a short look: does it answer at all
  {},                                                        # the release's own
  { slo_error_rate = 0.005, slo_p95_ms = 500, seconds = 1800 },
]
```

## Who gets it first

`canary_segment` names one header or one cookie with its value. Whoever sends it gets the canary at every step, everybody else by the share. With a segment the
first step may be `0`: then nobody but the segment has the new release, and it goes on to a share of all visitors only when it did well there. Test programs, your own
browser or the staff's app can go first in this way.

```toml
canary_steps = [0, 10, 50]
canary_segment = { cookie = "beta", value = "1" }          # or { header = "X-Beta", value = "yes" }
```

The value is compared exactly. **It is not a lock**: anybody can send a header or a cookie, so a release that nobody else may see belongs into a private environment. Headers that
have a meaning already (`Host`, `Authorization`, `X-Forwarded-*`, …) are refused.

## What each decision was made on

`pctl canary history APP [ENV]` lists the canaries that ended. For each step it shows what was seen on both sides, the test it was held to with its limit and its p value, what was
decided (`on to 50%`, `promoted`, `taken back`, `held`), when, and by whom:

```
2026-12-30T18:04:52Z  shop/production  3f1c22ab9e40  taken back: objective broken: 5xx rate 5.9% (34 of 581) above the objective 1.00%: p = 5.9e-16
  step 2, 40%, 300 s: on to 60% by watchdog (error rate and p95 within thresholds)
    5xx against the release before: 4 of 161, allowed 3.97%, p = 0.89 (fails below 0.01)
    5xx against the objective: 4 of 161, allowed 20.00%, p = 1 (fails below 0.001)
    p95 10.0 ms, at most 59.4 ms
```

It is part of the release's history (`canary` in its line, with `--json` all of it), so it stays as long as the release does.

## Trying it before your share comes

Any browser with the cookie `paas_canary=always` gets the canary on every request.

## By hand

* `pctl canary status [APP]` lists running canaries: share, step, time left, this step's objective, and the live comparison.
* `pctl canary history APP [ENV]` tells how earlier ones ended, and why.
* `pctl canary promote APP ENV` skips the remaining steps (deploy role).
* `pctl canary abort APP ENV --reason "..." [--schema-changed-ok]` retreats now (deploy role); see below for a
  database that changed.
* In Bridge, the environment's Overview shows a canary card with **Promote now** and **Retreat**. You confirm by
  typing the environment's name.
* The API routes are `GET /api/canary` and `POST /api/canary` ([api.md](api.md)).

## A retreat the database does not allow

A release that declares a `destructive` or `irreversible` migration ([rollback.md](rollback.md), "Migration
declarations") is not started as a canary at all (refused at admission): a canary exists to retreat.

A retreat puts the previous release's code back in front of every request. If the canary's release command (or
the canary itself) changed the database's schema since the previous release went live, that older code meets a
schema it never ran on. Before anything changes, the retreat compares the database with what the previous release
saw, under the same rule as a rollback (`datastate.retreat_decision`, [rollback.md](rollback.md)):

| the database | the watchdog (regression, unhealthy canary) | a person (`pctl canary abort`, Bridge's **Retreat**) |
|---|---|---|
| the canary's release declares a `destructive` or `irreversible` migration (0.25) | **holds** the canary, whatever the fingerprint shows | refused unless `--schema-changed-ok` |
| the same, or no data that a release command could have changed | retreats | retreats |
| not seen (0.26): the canary's release ran a release command and the app has no PostgreSQL binding | holds, unless the release declares `kind = "none"` or `recovery = "availability"` | retreats, and says so |
| changed | **holds** the canary | refused unless `--schema-changed-ok` (Bridge: the box) |
| changed, the release declares `kind = "expand"`, and everything the previous release ran with is still there | holds, unless `recovery = "availability"` | retreats, and says so |
| could not be compared | holds, unless `recovery = "availability"` | retreats, and says so; refused when a database the previous release ran on cannot be read now |

A held canary keeps its containers and its share of traffic, stops stepping, and is not judged again;
`deploy.canary_held` is sent (urgent) and `pctl canary status` and Bridge show why. You decide: promote it (the
schema moved forward with it), or retreat anyway if the older code reads the new schema.

**A newer release while a canary runs** (0.25, R11-61) replaces the canary only once the newer release is admitted
(not blocked by policy, approved or under the automatic limit), and only if the canary may retreat under the rule
above, as the watchdog would. A held canary is never replaced: the newer release waits (`deploy.waits_for_canary`,
reconcile lists it as waiting, autodeploy as `held`) and nothing of the canary, the routes or the newer release is
touched. A canary whose retreat the database does not allow is held there and then. Until 0.24 a newer release
aborted the canary first thing and skipped the rule ("a step forward"): an independent review showed a held canary
removed and the older code given every request for a release that then only waited for approval. A previous release
whose stored specification is missing or refused counts as "could not be compared", never as "no database".

Order of a retreat that goes ahead: the database decision, then the failed mark (a crash after it finishes the retreat
and never redeploys the canary), then the canary's end in its record, then the routes, then the canary's containers, then the history and the events.
0.23 changed the routes and removed the canary first and compared the database last.

**When the platform's own record of a canary is lost or damaged** (0.28; `pctl/canarystate.py`) the canary does not end. It is
written down twice, in the environment's directory and in root's ledger (first there), each time with a number that grows, and the
front door's last routes say a third time what share was served. A file that is gone, torn, lacks a field, or is older than
the other is written again from what counts. Beside each stands a small note (`canary.both`, `ENV.canary.both`) that says which
record both have; it is taken away before a hold is written. So a hold that only one of them took, on a full disk or because the
power went between the two, is not lost with that one: the other, from before it, does not count alone. When what was decided last cannot be told from them, the canary goes on at the share
the front door served, held for you: `deploy.canary_record_lost` is sent (urgent), and the doctor, `pctl canary status` and
Bridge say so. Promote it, or retreat it (`pctl canary abort`, under the rule above). Its end is written down before
the front door is told, so a server that stops in the middle finishes it when it is back, and an old file that is put back does
not start it again. Up to 0.27 a record that was gone meant "no canary": everybody went to the previous release, held or not.

To make retreats safe on purpose, use expand/contract migrations: a release only adds (columns, tables, indexes)
and the release after it, once nothing older can come back, removes. Say it with `[migration] kind = "expand"`: the platform
checks that everything the previous release ran with is still there, but not what a release did to the data, so a changed
schema that nobody declared always needs a person's word.

`tools/model/canary_model.py` drives `canary.abort` and `pctl.deploy` through every sequence of up to three events
(the watchdog's or a person's retreat with or without `--schema-changed-ok`, a newer release that waits for approval,
is blocked or is admitted, the database changing) from a canary declared unknown, expand or destructive: the canary is
removed only when the rule allows it, and a newer release that is not admitted touches nothing. On the 0.24.0 tree it
finds R11-61 at depth 1 (`release/evidence/apex3/models-0.25.txt`). With `--records N` it searches what is written down of a canary
instead: up to N passes of the watchdog, decisions of a person, files that are lost, torn or put back from before, and a hold for
which there is room in one of the two files only.
On the 0.27.0 tree that finds a lost share, a lost hold and a canary that comes back, each within two events.

## Limits

* The canary needs public hosts. Private environments and previews keep blue/green.
* Stateful images with named volumes are refused, as for blue/green: two copies would run on the same data.
* During the canary both releases hold memory. Admission counts both.
* The evidence is the edge's view: status codes and latency. An error the app answers with a 200 is invisible to
  it, as it is to `pctl signals`.
* With little or no traffic on the previous release its rate is barely known, so only a high error rate on the
  canary (well above twice an uninformed guess) counts as a regression; such a canary waits and is then promoted
  with its evidence marked thin (`canary_require_traffic = true` holds it instead).

## How good the test is

The 5xx rule is tested every 30 s on the growing window of each step, and the canary stops at the first
regression. Repeated tests can inflate false alarms, so this was measured, not assumed:
`python3 tools/bench/canary_sim.py 600` runs 600 simulated canaries per case through the real
`intel.regression_verdict` (steps 10 % for 5 min, then 50 % for 5 min). Seed 1, 0.20.0:

| Case | Stopped as a regression |
|---|---|
| same 1 % rate, 2 requests/s | 0.83 % (false alarm) |
| same 1 % rate, 10 requests/s | 0.50 % (false alarm) |
| same 5 % rate, 0.2 requests/s | 0.33 % (false alarm) |
| 1 % -> 5 %, 2 requests/s | 66 % caught |
| 1 % -> 3 %, 10 requests/s | 67 % caught |
| 0.5 % -> 2 %, 20 requests/s | 94 % caught |
| 1 % -> 100 %, 0.2 requests/s | 100 % caught |

The margin (twice the old rate and half a point more) keeps false alarms under 1 % despite the repeated looks. A
sequential test with alpha spending was tried and rejected: no false alarms, but it caught under 1 % of the
1 % -> 5 % cases. Simulated traffic is independent requests at a constant rate; bursts and correlated failures are
not modelled.

For an objective, `python3 tools/bench/canary_sim.py 2000 --objective` runs the same loop on the absolute test
(seed 1, `release/evidence/bench/canary_objective_sim.txt`). A canary whose true rate equals its objective meets it, so
a stop there is a false alarm:

| Case (objective 1 % 5xx, or p95 300 ms) | Stopped |
|---|---|
| exactly at the 1 % objective, 2 / 10 / 50 requests/s | 0.55 % / 0.50 % / 0.70 % (false alarm) |
| 0.5 %, under the objective, 10 requests/s | 0.00 % |
| 2 %, 10 requests/s | 67 % caught |
| 3 %, 2 requests/s | 45 % caught |
| 5 %, 2 requests/s | 94 % caught |
| p95: 5 % of requests slower, exactly at the objective, 10 requests/s | 0.65 % (false alarm) |
| p95: 10 % of requests slower, 10 requests/s | 100 % caught |

At p < 0.01 per look, the false alarms exactly at the objective were 3 % to 6 %. That is why the objective uses
p < 0.001.

Proof:
* `tests/unit/test_canary.py` covers the settings, the routes, and the life of a canary on real signal math.
* `tests/realistic/canary_e2e.py` runs the platform's own rendered config on the pinned Caddy image with real
  upstreams. On Docker 29.9.3 it measured a 10.0 % share at 10 %, sticky browsers, correct labels and the opt-in
  cookie. At 50 % it measured 50.0 %. A healthy canary gave verdict `ok` and a 5xx canary gave `regression`.
  With an objective (1 % 5xx, p95 1000 ms), the healthy canary met it and the 5xx canary broke it, judged on the
  edge's real access log and latency buckets (`release/evidence/review9/canary_e2e-objective.jsonl`, 9 of 9).
