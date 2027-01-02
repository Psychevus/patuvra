# Sending requests, deploys and events to your own collector

If you use Grafana, Honeycomb, Datadog, Jaeger or anything else that takes [OpenTelemetry](https://opentelemetry.io/docs/specs/otlp/), this server can send it what it knows. Nothing is
sent until you name an address, and until then this costs nothing: the code is not even loaded.

```bash
pctl telemetry --set https://otlp.example.com/otlp --headers /root/otlp-headers
pctl telemetry                       # how it stands: what was taken, what was not, and why
pctl telemetry --requests 0.1        # one request in ten, and every one that failed
pctl telemetry --test                # one record and one span now
pctl telemetry --off
```

The file for `--headers` has lines like `Authorization: Bearer …`; `-` reads them from the input. They are kept in `/etc/paas/keys/otlp-headers`, which only root reads. Neither
Bridge nor the event log shows them, only their names. A new address without `--headers` forgets the old ones: the key of one service is never sent to another.

Give the address without `/v1/traces`. It must be `https://`; plain `http://` is taken only for this machine and for private addresses, for example a collector that runs beside the apps.

## What is sent

| | as | service name |
|---|---|---|
| every request that the front door answered for an app | a span of kind server: method, path, name, status, duration, the release that answered | `APP-edge` |
| every deploy that ended | a span over the time it took, with the release, and why it failed | `APP` |
| every event ([audit.md](audit.md)) | a log record with the words of the [notification](notifications.md), if it has any, and all its fields as `paas.…` | `APP`, or `patuvra` |

All of them carry the environment as `deployment.environment.name`. The records of a deploy and its span have the same trace id, so a tool shows them together.

**Not sent:** what a visitor asked with (everything after `?`), their address, their browser and their other headers; requests to names that no app has. Known secrets of the app and what looks like a
key are taken out of the rest. A path can still say something about a person (`/users/ada`), and events name who did what: choose a receiver that may have that. Bodies are never in
the front door's log, so they cannot be sent.

## One trace, from the front door into your app

While requests are sent, each one reaches the app with a [`traceparent`](https://www.w3.org/TR/trace-context/) header. An app that uses OpenTelemetry joins it by itself, and its own
spans, sent to the same place by the app, appear under the one of the front door. A visitor's own `traceparent` is left as it is, and the front door's span becomes a part of that trace.
`--traceparent off` leaves requests as they came. Changing it, or beginning and ending, gives the front door a new configuration once ([architecture.md](architecture.md), "A reload is not quite free").

## When something goes wrong

Root sends what is new once a minute, in requests of at most 1,000 lines, for at most ten seconds.

* **The address does not answer**, or answers 408, 429, 502, 503 or 504: it is asked again after one, two, five, then every 15 minutes, or when its `Retry-After` says. Then sending goes on where it
  stopped. Nothing is lost as long as the logs reach back: 80 MB of requests and 5 to 10 MB of events.
* **It refuses the key, or there is nothing at that path** (401, 403, 404): the same, and the doctor says so after 15 minutes.
* **It refuses what it got**: a request that is too large is cut until it fits. A single line that is refused is counted, named in `pctl telemetry`, and not sent again.
* **More comes than can be sent**: a run sends about 100,000 requests where we measured it, less to a slow receiver. The doctor says how late it is; `--requests 0.1` helps.

A record can arrive twice, when the receiver took it and its answer was lost. Both have the same trace, span and `log.record.uid`, so that it can tell.

## Limits

* Every minute, not at once. For a page that shows what happens now, use Bridge; to be told, use [notifications](notifications.md).
* Only OTLP over HTTP with JSON. A receiver that takes only gRPC or protobuf needs the [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/) between.
* No metrics: those are for [Prometheus](metrics-export.md) to fetch. No logs of the apps.
* The events of a [standby](standby.md) are its own: set the address there too if you want them.
