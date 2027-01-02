# What an app promises its visitors

An app can say what its visitors may expect. The platform then watches that promise and tells you when it is broken, with the numbers, and when it is kept again.

```toml
[env.production]
slo_error_rate = 0.01     # at most 1 % of the answers may be errors (5xx)
slo_p95_ms = 800          # 95 % of the answers come within 800 ms
```

Either of them is enough. Without them nothing is watched and nothing changes. With them, or with another number, the app gets a new release, as with
every setting.

## What is counted

Everything the front door answered under the app's own names in the last day, minute by minute, whichever release answered. A 502 of the front door
itself counts as an error of the app it was meant for. Latency is what the front door measured, from the request to the end of the answer. It is counted in
steps (…, 300, 500, 750, 1000, 1500 ms, …), and only requests that certainly took longer count as late: exact when your number is one of those steps.

## When it is broken

Not at the first error: 1 % allowed means that some fail. It is broken when the errors come so fast that they would use up far more than is allowed, for
long, and still do so now:

| so much faster than allowed | over | and in its last |
|---|---|---|
| 14.4 times | an hour | 5 minutes |
| 6 times | six hours | 30 minutes |
| 3 times | a day | 2 hours |

With `slo_error_rate = 0.01`, an app all of whose answers fail is called out after about nine minutes, one that fails one request in ten after three and a half hours, one
that fails one in thirty within a day. These speeds are the ones of [Google's SRE workbook](https://sre.google/workbook/alerting-on-slos/), chapter 5. An app that is down altogether you
hear about sooner, from the watchdog and the look from outside.

An app with few visitors is judged by the same rule, from ten requests on, and only when chance does not explain what was seen (less than one in a
thousand). With no visitor in the last minutes nothing is known, so a breach stays open and none begins.

## What you hear

* `objective.breached`, to your [notification address](notifications.md): once at the beginning, once more if it then reaches the first line of the table,
  and once a day while it lasts.
* `objective.met` when no line of the table has held for fifteen minutes in a row. After an outage of a few minutes that is soon where a day of good answers stands
  beside it. For an app that went live an hour ago the same outage is a large part of all it ever answered, and it takes up to two hours and a quarter.
* Bridge shows it on the app's page and, with the numbers of the last day, under Signals. `pctl objectives [APP]` says the same, the doctor lists what is
  broken, and the [metrics](metrics-export.md) have `paas_objective_breached` and `paas_objective_used_ratio`.

A [canary](canary.md) has objectives of its own (`canary_slo_error_rate`, `canary_slo_p95_ms`): they decide whether it goes on. These here decide nothing. They tell you.

## Limits

* The counts are kept in memory and made again from the front door's log after a restart of the server; the log holds up to 80 MB, so on a busy server a day may not be all there.
* Root looks once a minute. While that run is held up, `pctl objectives` says when it last looked, and Bridge says "Not looked at".
