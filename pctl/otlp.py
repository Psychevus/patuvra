"""OpenTelemetry's own form (OTLP/HTTP with JSON, https://opentelemetry.io/docs/specs/otlp/) of what this server knows: a request that the
front door answered, a deploy, an event. Rules only: nothing here reads a file or sends anything (telemetry.py does)."""
import hashlib
import json
import math
import re

METHODS = {"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "QUERY", "TRACE"}
SERVER, INTERNAL, ERROR = 2, 1, 2                   # SpanKind and StatusCode, as numbers: the JSON form has no names for them
SEVERITY = {"urgent": (18, "ERROR2"), "high": (17, "ERROR"), "default": (13, "WARN"), "low": (9, "INFO")}
PARENT = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}")                      # https://www.w3.org/TR/trace-context/, version 00
RUN = re.compile(r"(?!0{32})[0-9a-f]{32}")
LONGEST = 2000                                      # characters of a value that is not a plain one


def traced(conf: dict) -> bool:
    """Whether a request takes a trace with it to the app, so that the app's own spans are parts of it."""
    return bool(conf.get("otlp_url")) and conf.get("otlp_requests") != "none" and conf.get("otlp_traceparent", True) is not False


def value(v) -> dict:
    if isinstance(v, bool):
        return {"boolValue": v}
    if isinstance(v, int) and abs(v) < 1 << 63:
        return {"intValue": str(v)}
    if isinstance(v, float) and math.isfinite(v):
        return {"doubleValue": v}
    if isinstance(v, (dict, list)):
        v = json.dumps(v, ensure_ascii=False)
    return {"stringValue": str(v)[:LONGEST]}


def attributes(of: dict) -> list[dict]:
    return [{"key": k, "value": value(v)} for k, v in of.items() if v is not None and v != ""]


def nano(t: float) -> str:
    return str(round(t * 1_000_000) * 1000)


def made(n: int, *of) -> str:
    """An id of n hexadecimal digits that is the same whenever the same thing is sent: a receiver can tell a repetition."""
    said = hashlib.sha256("\n".join(map(str, of)).encode()).hexdigest()[:n]
    return said if int(said, 16) else "1" * n


def kept(trace: str, share: float) -> bool:
    """Whether a trace is among the share that is sent: by its id, so that every part of one goes the same way."""
    return int(trace[-14:], 16) < share * (1 << 56)


def _parent(headers: dict) -> tuple[str, str] | None:
    said = headers.get("Traceparent")
    m = PARENT.fullmatch(said[0]) if isinstance(said, list) and len(said) == 1 and isinstance(said[0], str) else None
    return (m[1], m[2]) if m and int(m[1], 16) and int(m[2], 16) else None


def request(rec: dict, again: str, *at) -> dict | None:
    """A line of the front door's access log as a span. `at`: where the line stands, which names it when nothing else does; `again`: the header of
    a request that the front door handed to itself (routing.py): its Traceparent is ours and no visitor's."""
    req = rec.get("request")
    if not isinstance(req, dict) or not isinstance(rec.get("ts"), (int, float)):
        return None
    heads, said = req.get("headers") or {}, rec.get("resp_headers") or {}
    ours, theirs = PARENT.fullmatch(str(rec.get("trace") or "")), _parent(heads) if again not in heads else None
    trace = theirs[0] if theirs else ours[1] if ours else made(32, *at)
    method, status, proto = str(req.get("method") or ""), rec.get("status") or 0, str(req.get("proto") or "")
    known = method if method in METHODS else "_OTHER"
    failed = str(status) if status >= 500 else "_OTHER" if not status else None                    # no status: it ended before there was an answer
    span = {"traceId": trace, "spanId": ours[2] if ours and not theirs else made(16, *at), **({"parentSpanId": theirs[1]} if theirs else {}),
            "name": "HTTP" if known == "_OTHER" else known, "kind": SERVER, "startTimeUnixNano": nano(rec["ts"] - (rec.get("duration") or 0)), "endTimeUnixNano": nano(rec["ts"]),
            "attributes": attributes({
                "http.request.method": known, "http.request.method_original": method[:40] if known == "_OTHER" else None,
                "url.path": str(req.get("uri") or "").split("?", 1)[0], "url.scheme": "https" if (heads.get("X-Forwarded-Proto") or [""])[0] == "https" else "http",
                "server.address": re.sub(r":\d*$", "", str(req.get("host") or "")),
                "http.response.status_code": int(status) or None, "error.type": failed, "network.protocol.version": proto.removeprefix("HTTP/").removesuffix(".0") or None,
                "paas.release": (said.get("X-Paas-Release") or said.get("X-Paas-Unreached") or [None])[0]})}
    return {**span, **({"status": {"code": ERROR}} if failed else {})}


def failed(span: dict) -> bool:
    return bool(span.get("status"))


def deploy(ev: dict, t: float) -> dict | None:
    """An event that ends a deploy as a span over the time it took. Its trace is the run's: every event of that run names it."""
    took = ev.get("seconds")
    if ev.get("event") not in ("deploy.succeeded", "deploy.failed") or not ev.get("app") or isinstance(took, bool) or not isinstance(took, (int, float)):
        return None
    bad = ev["event"] == "deploy.failed"
    why = str(ev.get("own") or ev.get("health") or ev.get("error") or ev.get("reason") or "")[:300]
    return {"traceId": _run(ev) or made(32, "deploy", ev["app"], ev.get("env"), ev.get("ts")), "spanId": made(16, "deploy", ev["app"], ev.get("env"), ev.get("ts")),
            "name": "deploy", "kind": INTERNAL, "startTimeUnixNano": nano(t - took), "endTimeUnixNano": nano(t),
            "attributes": attributes({"paas.release": ev.get("release"), "paas.reason": ev.get("reason"), "paas.risk": ev.get("risk"), "error.type": ev.get("stage") or "deploy.failed" if bad else None}),
            **({"status": {"code": ERROR, "message": why}} if bad else {})}


def _run(ev: dict) -> str | None:
    said = ev.get("run")
    return said if isinstance(said, str) and RUN.fullmatch(said) else None


def record(ev: dict, t: float, priority: str | None, words: str, *at) -> dict:
    """An event as a log record: what a person would be told, and every field of it."""
    number, name = SEVERITY.get(priority or "low", SEVERITY["default"])
    kind, run = str(ev.get("event") or "unknown"), _run(ev)
    return {"timeUnixNano": nano(t), "observedTimeUnixNano": nano(t), "severityNumber": number, "severityText": name, "eventName": kind, "body": value(words or kind),
            "attributes": attributes({"event.name": kind, "log.record.uid": made(32, *at), **{f"paas.{k}": v for k, v in ev.items() if k not in ("ts", "event")}}),
            **({"traceId": run} if run else {})}


def resource(service: str, env: str | None, host: str, by: str, version: str) -> dict:
    return {"attributes": attributes({"service.name": service, "deployment.environment.name": env, "host.name": host, "telemetry.sdk.name": by, "telemetry.sdk.language": "python",
                                      "telemetry.sdk.version": version})}


SIGNALS = {"traces": ("resourceSpans", "scopeSpans", "spans", "rejectedSpans"), "logs": ("resourceLogs", "scopeLogs", "logRecords", "rejectedLogRecords")}


def body(signal: str, groups: dict[tuple[str, str | None], list[str]], host: str, by: str, version: str) -> str:
    """One request. The items come as JSON already (telemetry._said)."""
    outer, inner, items, _ = SIGNALS[signal]
    scope = json.dumps({"name": by, "version": version})
    return "{%s: [%s]}" % (json.dumps(outer), ", ".join('{"resource": %s, "%s": [{"scope": %s, "%s": [%s]}]}' % (json.dumps(resource(service, env, host, by, version)), inner, scope, items, ", ".join(them))
                                                        for (service, env), them in groups.items()))


def rejected(signal: str, answer) -> tuple[int, str]:
    """What the receiver did not take of a request that it answered with 200, and why."""
    said = answer.get("partialSuccess") if isinstance(answer, dict) else None
    if not isinstance(said, dict):
        return 0, ""
    try:
        n = int(said.get(SIGNALS[signal][3]) or 0)
    except (TypeError, ValueError):
        n = 0
    return max(0, n), str(said.get("errorMessage") or "")[:300]
