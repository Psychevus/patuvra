# Replicas

An environment can run several copies of its routed service on this server. The edge spreads requests over them
(least connections), skips a copy that refuses connections for 10 seconds, and retries a request on another copy
within 5 seconds. A copy that crashes or is killed for memory is restarted by Docker; the others keep serving.

```toml
# apps/shop/paas.toml
[env.production]
replicas = 3            # 1 to 8, default 1
```

## What it is for

- **No single process in the way.** A crash, a deadlock or an out-of-memory kill in one copy costs at most the
  requests that copy was serving at that moment; new requests go to the others.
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

## How it works

The platform renders `scale = N` for the routed service into the release's own Compose override, so every start
of the release (deploy, restore after a reboot, the watchdog reviving containers) runs N copies. The route names
each copy (`<project>-web-1` ... `-N`); `pctl` resolves each to its address on the app network and writes one live
file per copy (`.up1` ... `.upN`), which the edge reads per request: moving to another release, or a copy coming
back on a new address, rewrites files and never reloads the proxy. The watchdog revives a release that has fewer
containers than its services plus copies, and Doctor reports `2/4 containers running`.

Verified on a real Docker daemon and the pinned Caddy image: `tests/realistic/replicas_e2e.py` (three copies,
spread, label, a stopped copy skipped with no failed request, a copy coming back on a new address reached again
without a reload).
