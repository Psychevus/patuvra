"""Notifications (`pctl notify`): the events an owner wants to hear about, sent to one address of theirs.

platform.toml `notify_url` names it; `notify_format` says what it expects, or is left empty and follows from the
address: ntfy (ntfy.sh or a server named ntfy.*: a plain message with title, priority and tags), Slack and
Mattermost-style incoming webhooks (`text`), Discord webhooks (`content`), and otherwise the event itself as JSON
with a `Title` header (the format since 0.6). Every body is redacted. Sending never blocks or breaks the operation
that recorded the event: one attempt, five seconds. What does not arrive is sent again later (unsent.py).
"""
from __future__ import annotations

import http.client
import json
import re
import secrets
import ssl
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

FORMATS = ("json", "ntfy", "slack", "discord")

# what reaches the owner: failures, things waiting for them, and outcomes they asked to hear about
EVENTS = {
    "deploy.failed": ("Deploy failed", "high"), "rollback.auto": ("Rolled back automatically", "high"),
    "rollback.failed": ("Automatic rollback failed: the release keeps crashing", "urgent"),
    "watchdog.giveup": ("App keeps failing", "urgent"),
    "watchdog.revive_refused": ("App is down: this server's rules refuse its release", "urgent"),
    "watchdog.revive_failed": ("App is down and cannot be started", "urgent"), "backup.failed": ("Backup failed", "high"),
    "vault.failed": ("Vault copy failed", "default"), "audit.violation": ("Security audit finding", "high"),
    "external.down": ("Unreachable from outside", "urgent"), "autodeploy.failed": ("Automatic deploy failed", "high"),
    "autodeploy.ci_failed": ("CI failed", "default"), "autodeploy.build_failed": ("Build failed", "high"),
    "deploy.awaiting_approval": ("Release waits for approval", "default"),
    "autodeploy.awaiting_approval": ("Release waits for approval", "default"),
    "autodeploy.deployed": ("New version live", "low"), "preview.deployed": ("Preview ready", "low"),
    "preview.build_failed": ("Preview build failed", "default"),
    "upgrade.rolled_back": ("Upgrade went back", "high"), "job.failed": ("Scheduled job failed", "high"),
    "job.missed": ("Scheduled job missed", "default"),
    "job.uncertain": ("Scheduled job ended in an unknown state", "high"),
    "job.duplicate_refused": ("A scheduled slot was not run twice", "default"), "notify.test": ("Test notification", "low"),
    "doctor.finding": ("Needs attention", "high"), "doctor.resolved": ("Resolved", "low"),
    "rollback.held": ("Automatic rollback waits for you", "urgent"),
    "deploy.schema_changed": ("A failed release changed the database", "urgent"),
    "data.serving_release_may_not_read_it": ("A failed release may have left data the serving one misreads", "urgent"),
    "deploy.canary_started": ("Canary started", "low"), "deploy.canary_aborted": ("Canary retreated", "high"),
    "deploy.canary_promoted": ("Canary promoted", "low"),
    "objective.breached": ("An app does not keep its objective", "high"), "objective.met": ("An app keeps its objective again", "low"),
    "scale.limited": ("An app has more load than its copies are meant to carry", "high"),
    "teardown.evidence_kept": ("A container was kept: the outcome of what ran in it is not recorded yet", "high"),
    "job.evidence_kept": ("A scheduled job's container was kept: its retirement could not be recorded", "high"),
    "release_step.evidence_kept": ("A release command's container was kept: its outcome is not recorded yet", "high"),
    "deploy.canary_held": ("Canary held: the database does not allow a retreat", "urgent"),
    "deploy.canary_record_lost": ("Canary held: what was decided about it last is not known", "urgent"),
    "deploy.waits_for_canary": ("A new release waits: the canary it would replace is held", "high"),
    "deploy.migration_contradicted": ("A release's migration did not do what it declared", "high"),
    "edge.routes_not_restored": ("The edge could not be put back to the serving release", "urgent"),
    "deploy.recovered_on_migration": ("An interrupted deploy was undone after its migration ran", "urgent"),
    "deploy.release_step_interrupted": ("A release command was stopped part way: say what it did", "urgent"),
    "host.docker_down": ("Docker does not answer", "urgent"), "host.docker_up": ("Docker answers again", "low"),
    "host.docker_restarted": ("Docker did not answer and was started again", "high"),
    "host.docker_networks_lost": ("Docker lost its networks: no app could be reached", "urgent"),
    "host.docker_rules_lost": ("Docker's own rules were gone from this server's firewall", "urgent"),
    "host.forwarding_off": ("The apps had no way out of this server", "high"),
    "host.overloaded": ("This server is short of time: health checks fail, and nothing is started again for it", "high"),
    "host.overload_over": ("This server has its time again", "low"),
    "host.docker_data_away": ("Docker's data is not on this server: nothing of it can run", "urgent"),
    "host.docker_data_back": ("Docker's data is on this server again", "low"),
    "volume.lost": ("A volume was gone, and an app began on a new, empty one", "high"),
    "app.unreached": ("Nobody gets through to it, though it runs", "urgent"), "app.reached": ("Visitors get through to it again", "low"),
    "container.out_of_memory": ("Out of memory", "high"), "container.keeps_restarting": ("Keeps being started again", "urgent"),
    "host.disk_unwritable": ("The platform cannot write to its disk", "urgent"),
    "external.up": ("Reachable from outside again", "low"), "repo.moved": ("Another state repository is followed now", "default"),
    "repo.recloned": ("The damaged copy of the state repository was made again", "low"),
    "autodeploy.cache_remade": ("The damaged copy of an app's repository was fetched again", "low"),
    "jobs.from_a_copy": ("This server was made from a copy: which scheduled jobs ran elsewhere is not known", "high"),
    "job.state_rebuilt": ("A scheduled job's record of its runs was damaged and is made again", "default"),
    "jobs.clock_back": ("The server's clock was ahead; scheduled jobs go on", "default"),
    "job.interrupted": ("Scheduled job was stopped part way", "high"),
    "edge.down": ("The edge proxy does not come back: no app can be reached", "urgent"), "edge.up": ("The edge proxy answers again", "low"),
    "registry.down": ("This server's image registry does not come back: nothing new can be deployed", "high"),
    "registry.up": ("This server's image registry runs again", "low"),
    "service.restore_undone": ("A restore was cut off: the service holds what it held before", "high"),
    "door.closed": ("The public addresses of this server are down", "urgent"), "door.open": ("The public addresses are back", "low"),
    "boot.edge_failed": ("The edge proxy did not start after a reboot", "urgent"),
    "boot.app_failed": ("An app did not start with this server", "high"), "service.failed": ("A data service did not start with this server", "urgent"),
    "standby.fenced": ("This server stopped its own writes: its standby took over, or cannot be seen", "urgent"),
    "standby.fence_unconfirmed": ("The standby fence could not be confirmed", "urgent"),
    "standby.unsafe_override": ("The standby was promoted past a safety check", "urgent"),
    "standby.promotion_stopped": ("A takeover stopped before anything was moved", "urgent"),
    "standby.handed_over": ("This server has handed over and serves nobody from now on: the other one takes over", "high"),
    "standby.hand_over_failed": ("A planned move stopped: this server goes on serving", "high"),
    "standby.primary_silent": ("The primary server is silent", "urgent"), "standby.primary_back": ("The primary server is back", "low"),
    "notify.late": ("Messages that could not be delivered before", "high"),
    # who can get in: what Bridge says of itself (unsent.FROM_BRIDGE), and a device root lets in
    "console.signin_closed": ("Signing in with a password is closed for an hour: too many wrong attempts", "high"),
    "mcp.code_reuse": ("An AI client's sign-in was used twice and is ended: somebody may have copied it", "high"),
    "mcp.refresh_reuse": ("An AI client's access was used twice and is ended: somebody may have copied it", "high"),
    "mcp.granted": ("An AI client was given access", "default"), "laptop.signed_in": ("A laptop was let in", "default"), "user.joined": ("Somebody joined Bridge", "default"),
    "user.reset_done": ("An account was set up again", "default"), "user.passkey_added": ("An account has a new passkey", "default"),
    "user.password_changed": ("An account has a new password", "default"), "access.device.added": ("A device was given access", "default"),
}
TAGS = {"urgent": "rotating_light", "high": "warning", "default": "bell", "low": "white_check_mark"}


UA = "paas-notify"                                    # Python's own name is refused by the browser check many addresses have in front (Cloudflare: 403)
REACHED_S, PATIENCE = 5, 2                            # to be reached, and so many times that to answer: a relay hands a mail on before it answers
UNHURRIED_S = 10                                      # to be reached, where nobody waits: a message sent again, and `pctl notify --test`


class NotifyError(Exception):
    pass


def wanted(kind: str) -> bool:
    return kind in EVENTS


def format_for(url: str, configured: str | None = None) -> str:
    if configured:
        if configured not in FORMATS:
            raise NotifyError(f"notify_format must be one of {', '.join(FORMATS)} (or empty to follow the address)")
        return configured
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    if host == "hooks.slack.com":
        return "slack"
    if host in ("discord.com", "discordapp.com") and u.path.startswith("/api/webhooks/"):
        return "discord"
    if host == "ntfy.sh" or host.startswith("ntfy."):
        return "ntfy"
    return "json"


def check_url(url: str) -> str:
    """https anywhere; plain http only to this machine (a self-hosted relay on the loopback address)."""
    u = urllib.parse.urlsplit(url.strip())
    if u.scheme == "https" and u.hostname:
        return url.strip()
    if u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1"):
        return url.strip()
    raise NotifyError("the address must be https://... (plain http only to 127.0.0.1 or localhost)")


def shown(url: str) -> str:
    """The address without what makes it secret: topic names and webhook tokens are credentials."""
    u = urllib.parse.urlsplit(url)
    tail = u.path.rstrip("/").rpartition("/")[2]
    hidden = "/…" + (tail[-4:] if len(tail) > 4 else "") if tail else ""
    return f"{u.scheme}://{u.hostname}{':' + str(u.port) if u.port else ''}{hidden}" if u.hostname else ""


def settings(p: dict, source: str) -> dict:
    """The addresses a table of settings names: platform.toml's, Bridge's, or what a standby has of the primary's. Each is
    tried by itself; the second one only where the first did not take a message."""
    def one(url, fmt) -> dict:
        return {"notify_url": url, "notify_format": str(fmt or ""), "notify_source": source} if isinstance(url, str) and url else {}
    second = one(p.get("notify_second_url"), p.get("notify_second_format"))
    return {**one(p.get("notify_url"), p.get("notify_format")), **({"second": second} if second else {})}


def addresses(conf: dict) -> list[tuple[int, dict]]:
    """(0, the first) and (1, the second), as far as there are any."""
    return [(n, c) for n, c in ((0, conf), (1, conf.get("second") or {})) if c.get("notify_url")]


def one_fate(conf: dict, here: set[str]) -> str | None:
    """What takes every address away at once: "here", this server itself; "host", one machine elsewhere. `here`: the names this
    server serves. None: they fail one by one, or there is none."""
    hosts = [(urllib.parse.urlsplit(c["notify_url"]).hostname or "").lower() for _, c in addresses(conf)]
    if hosts and all(h in here or h in ("localhost", "::1") or h.startswith("127.") for h in hosts):
        return "here"
    return "host" if len(hosts) == 2 and hosts[0] == hosts[1] else None


def message(rec: dict, instance: str | None = None) -> tuple[str, str, str]:
    """(title, one-line text, priority) for a person reading it on a phone."""
    kind = rec.get("event", "")
    title, prio = EVENTS.get(kind, (kind, "default"))
    target = "/".join(str(rec[k]) for k in ("app", "env") if rec.get(k)) or str(rec.get("service") or rec.get("host") or rec.get("email") or rec.get("client")
                                                                                         or rec.get("device") or ", ".join(map(str, rec.get("apps") or []))[:200])
    # what the app said, then its health check, come before what Compose said about it; what happens next after it
    why = str(rec.get("own") or rec.get("health") or rec.get("reason") or rec.get("error") or rec.get("detail") or rec.get("why") or "")[:300]
    if rec.get("then"):
        why = f"{why} - {rec['then']}"[:480]
    extra = str(rec.get("subject") or rec.get("release") or "")[:120]
    text = " - ".join(x for x in (target, why or extra) if x) or kind
    if kind == "notify.test":
        text = "Notifications from this server reach you."
    if kind in ("doctor.finding", "doctor.resolved"):           # the doctor's own words: what, and what to do
        title = f"{title}: {rec.get('title', '')}"[:140]
        prio = "urgent" if rec.get("severity") == "critical" else prio
        text = (str(rec.get("detail") or "")[:300] + (f" Next: {rec['next']}" if rec.get("next") else "")).strip() \
            if kind == "doctor.finding" else f"still there, no longer serious ({rec['now']}): pctl doctor" if rec.get("now") else "no longer found by the doctor"
        text = text or "see pctl doctor"
    if kind == "notify.late":                                    # several that waited (unsent.py), the most urgent first
        them = [m for m in rec.get("messages") or [] if isinstance(m, dict)]
        title, prio = f"{rec.get('count')} messages that could not be delivered since {rec.get('since')}", str((them or [{}])[0].get("priority") or prio)
        lines = [f"{m.get('ts')} {m.get('title')}: {m.get('text')}"[:200] for m in them[:8]]
        text = "\n".join([*lines, *([f"and {rec['count'] - len(lines)} more: pctl events"] if rec.get("count", 0) > len(lines) else [])])
    elif rec.get("late"):
        text = f"(from {rec.get('ts')}, {'sent before without an answer: you may have it already' if rec.get('perhaps') else 'delivered late'}) {text}"
    where = f"\n(sent here because {rec['instead_of']} did not take it)" if rec.get("instead_of") else ""        # is itself news
    return (f"{instance}: " if instance else "") + title, text + where, prio


def request(url: str, fmt: str, rec: dict, instance: str | None, redact=lambda s: s) -> urllib.request.Request:
    title, text, prio = message(rec, instance)
    title, text, named = redact(title), redact(text), {"User-Agent": UA, "Idempotency-Key": (one := rec.get("id") or secrets.token_hex(16))}
    if fmt == "ntfy":                                            # with one sequence id a repetition replaces the message on the phone
        return urllib.request.Request(url, data=text.encode(), method="POST", headers={
            "Title": title.encode("utf-8").decode("latin-1", "replace"), "Priority": prio, "Tags": TAGS[prio],
            "Content-Type": "text/plain; charset=utf-8", "X-Sequence-ID": one, **named})
    if fmt == "slack":
        return urllib.request.Request(url, data=json.dumps({"text": f"*{title}*\n{text}"}).encode(), method="POST",
                                      headers={"Content-Type": "application/json", **named})
    if fmt == "discord":
        return urllib.request.Request(url, data=json.dumps({"content": f"**{title}**\n{text}"[:2000],
                                                            "allowed_mentions": {"parse": []}}).encode(),
                                      method="POST", headers={"Content-Type": "application/json", **named})
    # json: the event record as it was always sent (receivers written for it keep working), and `id`
    return urllib.request.Request(url, data=redact(json.dumps({**rec, "id": one})).encode(), method="POST",
                                  headers={"Title": f"paas: {rec.get('event')}", "Content-Type": "application/json", **named})


class _NoOtherWay(urllib.request.HTTPRedirectHandler):
    """A message sent on by a redirect arrives as a question without its text, and the page it leads to (a sign-in, for
    example) answers 200: it counted as delivered."""

    def redirect_request(self, *a):                               # None: the redirect is the answer, an HTTPError
        return None


class _Patient:
    """urllib knows one limit for everything. Here a machine that is not there is given up soon, and one that has the message
    gets its time to say so: whoever hangs up on it sends the same message again."""

    def getresponse(self):
        self.sock.settimeout(PATIENCE * self.timeout)
        return super().getresponse()


class _Plain(_Patient, http.client.HTTPConnection):
    pass


class _Tls(_Patient, http.client.HTTPSConnection):
    pass


class _PlainWay(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_Plain, req)


class _TlsWay(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_Tls, req)


def opener() -> urllib.request.OpenerDirector:
    """What sends to an address of the owner's: no redirect is followed, and a machine that is not there is given up soon."""
    return urllib.request.build_opener(_NoOtherWay, _PlainWay, _TlsWay)


def unanswered(e: BaseException) -> bool:
    """The message was handed over and no answer came: it may have arrived. (urllib wraps what goes wrong before that in a
    URLError.) A gateway that says its receiver took too long (504, Cloudflare's 524) knows no more than that either."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code in (504, 524)
    return isinstance(e, (TimeoutError, ConnectionError, ssl.SSLError, http.client.HTTPException))


def send(p: dict, rec: dict, instance: str | None, redact=lambda s: s, timeout: float = REACHED_S) -> int:
    url = p.get("notify_url") or ""
    if not url:
        raise NotifyError("no notify_url is set")
    try:
        with opener().open(request(url, format_for(url, p.get("notify_format") or None), rec, instance, redact), timeout=timeout) as r:
            return int(getattr(r, "status", 200) or 200)
    except TimeoutError as e:
        raise TimeoutError(f"it took the message and did not answer within {PATIENCE * timeout:g} seconds") from e


def test(conf: dict, rec: dict, instance: str | None, redact=lambda s: s) -> dict:
    """What the address answers now, and how long that takes it: one that needs too long gets messages twice."""
    t = time.monotonic()
    try:
        code = send(conf, rec, instance, redact, UNHURRIED_S)
        out = {"sent": code, "ok": 200 <= code < 300}
    except Exception as e:      # noqa: BLE001 - the answer of the address is the result
        out = {"sent": 0, "ok": False, "error": redact(str(e))[:200]}
    return {**out, "seconds": round(time.monotonic() - t, 1)}


def _about(p: dict) -> dict:
    url = p.get("notify_url") or ""
    out = {"configured": bool(url), "address": shown(url) if url else None, "source": (p.get("notify_source") or "platform.toml") if url else None}
    if url:
        try:
            out["format"] = format_for(url, p.get("notify_format") or None)
        except NotifyError as e:
            out["format"], out["error"] = None, str(e)
    return out


def status(p: dict) -> dict:
    return {"schema": "paas.notify/v1", **_about(p), "events": sorted(k for k in EVENTS if k != "notify.test"), "second": _about(p.get("second") or {})}


def edit_conf(text: str, url: str | None, fmt: str | None, alive: str | None = None, second: tuple[str, str] | None = None) -> tuple[str, list[str]]:
    """platform.toml with notify_url / notify_format / alive_url, and the second address and its format, set ("" clears), and
    what changed. Only these keys move."""
    want = {k: v for k, v in (("notify_url", url), ("notify_format", fmt), ("alive_url", alive),
                               *zip(("notify_second_url", "notify_second_format"), second or ())) if v is not None}
    try:
        return edit_platform(text, want)
    except ValueError as e:
        raise NotifyError(str(e)) from e


def edit_platform(text: str, want: dict) -> tuple[str, list[str]]:
    """platform.toml with these keys of [platform] written, and which of them changed. Nothing else in it moves."""
    try:
        before = (tomllib.loads(text).get("platform") or {})
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"platform.toml does not parse: {e}") from e
    lines, changed = text.splitlines(), []
    start = next((i for i, l in enumerate(lines) if l.strip() == "[platform]"), None)
    if start is None:
        raise ValueError("platform.toml has no [platform] section")
    for key, value in want.items():
        if before.get(key, "") == value:
            continue
        end = next((i for i in range(start + 1, len(lines)) if re.match(r"\s*\[", lines[i])), len(lines))
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        at = next((i for i in range(start + 1, end) if re.match(rf"\s*{key}\s*=", lines[i])), None)
        line = f"{key} = {json.dumps(value)}"
        if at is None:
            lines.insert(end, line)
        else:
            lines[at] = line
        changed.append(key)
    out = "\n".join(lines) + "\n"
    after, was = tomllib.loads(out), tomllib.loads(text)
    if {k: v for k, v in after.items() if k != "platform"} != {k: v for k, v in was.items() if k != "platform"} or \
            {k: v for k, v in after["platform"].items() if k not in want} != {k: v for k, v in was["platform"].items() if k not in want}:
        raise ValueError(f"editing platform.toml would change other settings; edit {', '.join(want)} by hand")
    return out, changed


def _waits(wait: dict | None) -> list[str]:
    return [f"NOT ARRIVING since {wait['since']} ({wait['error']}): {wait['count']} wait, and are sent when the address answers"] if wait else []


def _tested(r: dict) -> list[str]:
    if not r.get("ok"):
        return [f"the test notification to {r['address']} failed: {r.get('error')}"]
    took, most = r.get("seconds") or 0, PATIENCE * REACHED_S
    slow = [f"  it took {took:g} seconds to answer. Past {most} the message is sent again, and arrives twice: let it answer first and do its "
            "work afterwards, or drop what carries an Idempotency-Key it has seen"] if took > most / 2 else []
    return [f"sent a test notification to {r['address']} ({r['format']}): HTTP {r['sent']}", *slow]


def human(r: dict) -> str:
    second = r.get("second") or {}
    late = [f"{r['delivered_late']} that had waited arrived now"] if r.get("delivered_late") else []
    late += _waits(r.get("waiting"))
    if r.get("sent") is not None:
        return "\n".join([*_tested(r), *late, *(_tested(second) + _waits(second.get("waiting")) if second.get("sent") is not None else [])])
    if not r["configured"] and not second.get("configured"):
        return ("Notifications: off. Nothing tells you when a deploy fails, an app keeps crashing or a backup fails.\n"
                "Set an address you read on your phone, for example a private ntfy topic:\n"
                "    sudo pctl notify --set https://ntfy.sh/<a long random topic name>\n"
                "    pctl notify --test\n"
                "Slack, Mattermost and Discord incoming webhooks work as well (the format follows the address).")
    lines = [f"Notifications: on, to {r['address']} ({r.get('format') or 'invalid format'})" if r["configured"] else "Notifications: on, to the second address alone"]
    if r.get("source") == "Bridge":
        lines.append("  set in Bridge (Integrations > Notifications); `sudo pctl notify --set URL` here would take precedence")
    lines += [f"  {x}" for x in late]
    if r.get("error"):
        lines.append(f"  problem: {r['error']}")
    if second.get("configured"):
        lines += [f"  when it does not take a message: to {second['address']} ({second.get('format') or 'invalid format'})", *(f"    {x}" for x in _waits(second.get("waiting"))),
                  *([f"    problem: {second['error']}"] if second.get("error") else [])]
    else:
        lines.append("  no second address: while this one does not answer, messages wait here (sudo pctl notify --second URL)")
    if r.get("changed") is not None:
        lines.append("  changed: " + (", ".join(r["changed"]) or "nothing"))
    lines.append("  sent for: " + ", ".join(r["events"]))
    lines.append("  try it: pctl notify --test")
    return "\n".join(lines)
