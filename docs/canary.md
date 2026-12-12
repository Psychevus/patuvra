# Canary releases, judged on evidence

`strategy = "canary"` gives a new release a share of real traffic first. The edge measures it against the release
it would replace, on the same hosts and at the same time. The release is promoted only when the numbers say so, and
it retreats on its own when they do not.

```toml
[env.production]
strategy = "canary"
canary_steps = [10, 50]        # percent of traffic at each step; promotion follows the last one
canary_step_seconds = 300      # how long each step is watched (60 .. 86400)
canary_min_requests = 50       # requests per release and step before a step can pass
canary_require_traffic = false # true: never pass a step on thin evidence
```

## What happens

1. The new release starts beside the live one and must pass its health checks, exactly as in blue/green.
2. The edge splits the environment's hosts: `canary_steps[0]` percent of new browsers get the canary. The split is
   sticky (a cookie names the release), so nobody flips between versions mid-session. Every answer's
   `X-Paas-Release` header names the release that really produced it.
3. Every 30 seconds the watchdog compares the two releases over the current step. It uses the edge's own access
   log, which is the same comparison `pctl signals` and Bridge's Signals tab show:
   * **regression**: the canary's 5xx rate is significantly above what the previous release would allow, or its p95
     is more than 1.5x and 50 ms above it (the p95 rule only once the step has `canary_min_requests` requests).
     The allowed rate is twice the previous release's (smoothed: `(errors + 1) / (requests + 2)`) and at least half
     a point above it; "significantly" is an exact one-sided binomial test at p < 0.01. It holds at any traffic
     size: 10 failures in 10 requests is a regression, 1 in 10 against a clean baseline is not yet. The canary
     retreats at once.
   * **unhealthy containers**: the canary also retreats at once.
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

## Trying it before your share comes

Any browser with the cookie `paas_canary=always` gets the canary on every request.

## By hand

* `pctl canary status [APP]` lists running canaries: share, step, time left, and the live comparison.
* `pctl canary promote APP ENV` skips the remaining steps (deploy role).
* `pctl canary abort APP ENV --reason "..."` retreats now (deploy role).
* In Bridge, the environment's Overview shows a canary card with **Promote now** and **Retreat**. You confirm by
  typing the environment's name.
* The API routes are `GET /api/canary` and `POST /api/canary` ([api.md](api.md)).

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

Proof:
* `tests/unit/test_canary.py` covers the settings, the routes, and the life of a canary on real signal math.
* `tests/realistic/canary_e2e.py` runs the platform's own rendered config on the pinned Caddy image with real
  upstreams. On Docker 29.9.3 it measured a 10.0 % share at 10 %, sticky browsers, correct labels and the opt-in
  cookie. At 50 % it measured 50.0 %. A healthy canary gave verdict `ok` and a 5xx canary gave `regression`.
