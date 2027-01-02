# Replicas

An environment can run several copies of its routed service on this server. The edge spreads requests over them
(least connections) and gives a request that finds no connection to another copy, for up to 5 seconds. A copy that
crashes or is killed for memory is restarted by Docker; the others keep serving.

```toml
# apps/shop/paas.toml
[env.production]
replicas = 3            # 1 to 8, default 1
```

## What it is for

- **No single process in the way.** A crash or an out-of-memory kill in one copy costs at most the requests that copy
  was serving at that moment; new requests go to the others. A copy that hangs costs the requests it gets until its
  health check says so (below).
- **Using the cores.** A single-threaded runtime (Node.js, most Python servers) uses one core per process. Three
  copies use three.
- **Steady deploys.** A new release starts all of its copies and waits until every one is healthy before the edge
  moves (blue/green), then the old copies stop. A canary splits its share over the copies of both releases, so
  `canary_steps = [10, 50]` still means 10 % and 50 % of the traffic.

## By itself

The number can follow the load, between two limits (since 0.28):

```toml
[env.production]
replicas = 1            # at least (default 1)
replicas_max = 4        # at most, 2 to 8; without it the number is fixed
scale_cpu = 70          # how much of its copies' `cpus` is meant to be in use, in percent (10 to 95, default 70)
scale_requests = 40     # and how many requests a second one copy is meant to answer (default 0: not asked)
scale_down_after = 600  # seconds of less load before copies go (at least 60, default 600)
```

The watchdog looks twice a minute at what all copies together use, and reckons how many would carry it at `scale_cpu`, and at `scale_requests` when
that is set; the larger number counts. Within a tenth of what is meant nothing changes.

- **More**, when two looks in a row ask for it, at once as many as both ask for. A new copy gets requests as soon as it is healthy. The work of its first
  minute does not count as load.
- **Fewer**, when the load was watched for `scale_down_after` seconds and no look of that time asked for more. When nothing could be measured for longer
  than a fifth of it (but for 90 seconds at least, and never for more than five minutes), that time begins anew. It goes to the most that any of them asked for, so a pause between two waves
  takes nothing away. A copy that goes gets no more requests, has `drain_seconds` for those it is answering, and then its own stop grace. No request is lost
  either way.
- **What cannot be measured decides nothing:** the number stays. With `scale_requests` set, one of the two measures alone can bring more copies, and never
  takes one away. So it does while a canary has a part of the load, on a fenced server and on a standby.
- **Only where there is room.** More copies come only as far as `memory_budget` has room for them, the server has the memory free, and its processors are not
  all in use: then a copy more would only take from the others. When a load would need more copies than it may have, the doctor names the app, and one message
  says why (`scale.limited`, at most every six hours).
- **A release comes first.** Copies above `replicas` never stand in the way of a deploy, of this app or another: they are given back when it needs their memory. A
  new release starts with as many copies as run now, or with as many as fit beside them, and then follows the load.

`pctl scale` shows how many run, what was measured and what was changed last; so do the app's page in Bridge and `paas_app_copies` in the
[metrics](metrics-export.md). How many run now is no part of the release: a rollback runs as many as run at that moment. The five settings are part of it, so
changing one is a new release.

It is for an app whose work is in its own processes. When the time goes into a database, more copies only ask it more. And give the app `cpus` that one copy
can use: a single-threaded program with `cpus = 2` never uses more than half of them, and `scale_cpu = 70` is never reached.

## What it is not

- It is one server. Replicas protect against a process failing, not the machine. For the machine: a warm standby
  ([standby.md](standby.md)).
- Copies share nothing but the network and the bound services. An app that keeps state in memory (sessions,
  WebSocket rooms, caches) needs it in a bound database or Valkey. Sticky sessions are not offered on purpose.

## Rules

- Only the routed service is copied; workers and other services run once. `also` services (autodeploy) and jobs run
  on the same image as before.
- Each copy gets the environment's `memory` and `cpus`: three copies of a 512m app reserve 1.5 GB, and capacity
  admission counts them (twice during a blue/green switch).
- Not with `strategy = "recreate"`, and not when the routed service mounts a volume: the copies would write the
  same files at once. Previews run one copy.
- With `replicas_max` admission counts the copies that run now, and for a new release those of `replicas`.
- Changing `replicas` is a new release. Apps that do not set it keep their release ids.

## Who gets the requests

- **Copies that are well.** A copy that was stopped, that Docker calls unhealthy, that has only just been started or
  that is about to be stopped has no share of the requests while another copy is well; what it had goes to the others.
  Docker's word counts within about a second. So give the service a health check that notices a hang: with
  `timeout: 2s` in its Compose file, for Docker's own default is 30 seconds, three times in a row. The watchdog starts
  such a copy again.
- **None is well:** each keeps its share, and a request waits up to 5 seconds for one that takes the connection.
- **No answer.** A request that reached a copy and got no answer is given up: whoever sent it gets 502 at once, and
  nobody else notices, however often it happens. Nothing is sent again, except that HTTP lets a proxy repeat a GET when
  a connection that was used before ends without an answer. So a GET that ends a copy can end a second one, never a
  third; a POST ends one. This holds for apps with one copy too, which a GET can end twice.
- **Between two looks.** A copy that takes no connection is left out for half a second at a time, and every app has its
  own memory for that. Until 0.26 it was ten seconds, shared by all apps with copies, and an answer that did not come
  counted too: one broken address of an app, or another app that was down, was enough for 503 to everybody.

## Starting it again

`pctl restart APP ENV` starts the release that serves once more, copy by copy: a copy gets no more requests, has
`drain_seconds` for those it is answering and its own stop grace, and the next one follows when the new container is
healthy. A copy that does not come up ends it; the others go on as they were. (An app with one copy answers nothing
while it starts. A deploy of a new release has no such gap.)

## How it works

The platform renders `scale = N` for the routed service into the release's own Compose override, so every start
of the release (deploy, restore after a reboot, the watchdog reviving containers) runs N copies. The route has a
share for each copy; `pctl` finds the containers by their labels (Compose numbers one that it makes for a missing one
on, `-web-4`, not with the free number), takes their addresses on the app network and writes one live file per share
(`.up1` ... `.upN`), which the edge reads per request: moving to another release, or a copy coming back on a new
address, rewrites files and never reloads the proxy. The watchdog revives a release that has fewer containers than its
services plus copies, and Doctor reports `2/4 containers running`.

With `replicas_max` the number that runs now stands beside the release (`scale.json` in the environment's directory), written before anything is started or
stopped: cut off in between, the next look of the watchdog brings what is missing or takes what is too many. A number outside the two limits counts as the
nearer one. The rule is in `pctl/scalerule.py`, by itself, and is tried against random loads (`tests/unit/test_scaling.py`).

Verified on an installed server with real load: `tests/realistic/autoscale_e2e.py` (one copy to four and back, a memory budget that has room for two, a
release in the middle of it, every visitor answered). On a real Docker daemon and the pinned Caddy image: `tests/realistic/replicas_e2e.py` (three copies,
spread, label, a stopped copy skipped with no failed request, a copy coming back on a new address reached again
without a reload, another app that is down, a request that gets no answer, one address that never gives one while others
ask, a POST that waits for its app).
