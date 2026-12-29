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

Verified on a real Docker daemon and the pinned Caddy image: `tests/realistic/replicas_e2e.py` (three copies,
spread, label, a stopped copy skipped with no failed request, a copy coming back on a new address reached again
without a reload, another app that is down, a request that gets no answer, one address that never gives one while others
ask, a POST that waits for its app).
