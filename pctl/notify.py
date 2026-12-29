"""Notifications (`pctl notify`): the events an owner wants to hear about, sent to one address of theirs.

platform.toml `notify_url` names it; `notify_format` says what it expects, or is left empty and follows from the
address: ntfy (ntfy.sh or a server named ntfy.*: a plain message with title, priority and tags), Slack and
Mattermost-style incoming webhooks (`text`), Discord webhooks (`content`), and otherwise the event itself as JSON
with a `Title` header (the format since 0.6). Every body is redacted. Sending never blocks or breaks the operation
that recorded the event: one attempt, five seconds. What does not arrive is sent again later (unsent.py).
"""
from __future__ import annotations

import json
import re
import tomllib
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
    "teardown.evidence_kept": ("A container was kept: the outcome of what ran in it is not recorded yet", "high"),
    "job.evidence_kept": ("A scheduled job's container was kept: its retirement could not be recorded", "high"),
    "release_step.evidence_kept": ("A release command's container was kept: its outcome is not recorded yet", "high"),
    "deploy.canary_held": ("Canary held: the database does not allow a retreat", "urgent"),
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
    "standby.primary_silent": ("The primary server is silent", "urgent"), "standby.primary_back": ("The primary server is back", "low"),
    "notify.late": ("Messages that could not be delivered before", "high"),
    # who can get in: what Bridge says of itself (unsent.FROM_BRIDGE), and a device root lets in
    "console.signin_closed": ("Signing in with a password is closed for an hour: too many wrong attempts", "high"),
    "mcp.code_reuse": ("An AI client's sign-in was used twice and is ended: somebody may have copied it", "high"),
    "mcp.refresh_reuse": ("An AI client's access was used twice and is ended: somebody may have copied it", "high"),
    "mcp.granted": ("An AI client was given access", "default"), "user.joined": ("Somebody joined Bridge", "default"),
    "user.reset_done": ("An account was set up again", "default"), "user.passkey_added": ("An account has a new passkey", "default"),
    "user.password_changed": ("An account has a new password", "default"), "access.device.added": ("A device was given access", "default"),
}
TAGS = {"urgent": "rotating_light", "high": "warning", "default": "bell", "low": "white_check_mark"}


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
    if not u.hostname:
        return ""
    path = u.path.rstrip("/")
    tail = path.rsplit("/", 1)[-1] if path else ""
    hidden = ("/" + "…" + tail[-4:]) if len(tail) > 4 else ("/…" if tail else "")
    return f"{u.scheme}://{u.hostname}{':' + str(u.port) if u.port else ''}{hidden}"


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
            if kind == "doctor.finding" else "no longer found by the doctor"
        text = text or "see pctl doctor"
    if kind == "notify.late":                                    # several that waited (unsent.py), the most urgent first
        them = [m for m in rec.get("messages") or [] if isinstance(m, dict)]
        title, prio = f"{rec.get('count')} messages that could not be delivered since {rec.get('since')}", str((them or [{}])[0].get("priority") or prio)
        lines = [f"{m.get('ts')} {m.get('title')}: {m.get('text')}"[:200] for m in them[:8]]
        text = "\n".join([*lines, *([f"and {rec['count'] - len(lines)} more: pctl events"] if rec.get("count", 0) > len(lines) else [])])
    elif rec.get("late"):
        text = f"(from {rec.get('ts')}, delivered late) {text}"
    prefix = f"{instance}: " if instance else ""
    return prefix + title, text, prio


def request(url: str, fmt: str, rec: dict, instance: str | None, redact=lambda s: s) -> urllib.request.Request:
    title, text, prio = message(rec, instance)
    title, text = redact(title), redact(text)
    if fmt == "ntfy":
        return urllib.request.Request(url, data=text.encode(), method="POST", headers={
            "Title": title.encode("utf-8").decode("latin-1", "replace"), "Priority": prio, "Tags": TAGS[prio],
            "Content-Type": "text/plain; charset=utf-8"})
    if fmt == "slack":
        return urllib.request.Request(url, data=json.dumps({"text": f"*{title}*\n{text}"}).encode(), method="POST",
                                      headers={"Content-Type": "application/json"})
    if fmt == "discord":
        return urllib.request.Request(url, data=json.dumps({"content": f"**{title}**\n{text}"[:2000],
                                                            "allowed_mentions": {"parse": []}}).encode(),
                                      method="POST", headers={"Content-Type": "application/json"})
    # json: the event record as it was always sent (receivers written for it keep working)
    return urllib.request.Request(url, data=redact(json.dumps(rec)).encode(), method="POST",
                                  headers={"Title": f"paas: {rec.get('event')}", "Content-Type": "application/json"})


def send(p: dict, rec: dict, instance: str | None, redact=lambda s: s, timeout: float = 5) -> int:
    url = p.get("notify_url") or ""
    if not url:
        raise NotifyError("no notify_url is set")
    req = request(url, format_for(url, p.get("notify_format") or None), rec, instance, redact)
    r = urllib.request.urlopen(req, timeout=timeout)             # noqa: S310 - the owner's own address, https checked
    try:
        return int(getattr(r, "status", 200) or 200)
    finally:
        r.close()


def tell(ctx, rec: dict, instance: str | None, redact, log) -> None:
    if wanted(rec["event"]) and rec["event"] != "notify.test":
        try:
            if (conf := ctx.notify_conf()).get("notify_url"):
                send(conf, rec, instance, redact)
        except Exception as e:  # noqa: BLE001 - alerting must never break deploys
            log("warn", "notify failed", error=str(e)[:200])


def status(p: dict) -> dict:
    url = p.get("notify_url") or ""
    out = {"schema": "paas.notify/v1", "configured": bool(url), "address": shown(url) if url else None,
           "source": (p.get("notify_source") or "platform.toml") if url else None,
           "events": sorted(k for k in EVENTS if k != "notify.test")}
    if url:
        try:
            out["format"] = format_for(url, p.get("notify_format") or None)
        except NotifyError as e:
            out["format"], out["error"] = None, str(e)
    return out


def edit_conf(text: str, url: str | None, fmt: str | None, alive: str | None = None) -> tuple[str, list[str]]:
    """platform.toml with notify_url / notify_format / alive_url set ("" clears), and what changed. Only these keys move."""
    try:
        before = (tomllib.loads(text).get("platform") or {})
    except tomllib.TOMLDecodeError as e:
        raise NotifyError(f"platform.toml does not parse: {e}") from e
    want = {k: v for k, v in (("notify_url", url), ("notify_format", fmt), ("alive_url", alive)) if v is not None}
    lines, changed = text.splitlines(), []
    start = next((i for i, l in enumerate(lines) if l.strip() == "[platform]"), None)
    if start is None:
        raise NotifyError("platform.toml has no [platform] section")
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
        raise NotifyError("editing platform.toml would change other settings; edit notify_url by hand")
    return out, changed


def human(r: dict) -> str:
    wait = r.get("waiting")
    late = [f"{r['delivered_late']} that had waited arrived now"] if r.get("delivered_late") else []
    late += [f"NOT ARRIVING since {wait['since']} ({wait['error']}): {wait['count']} wait, and are sent when the address answers"] if wait else []
    if r.get("sent") is not None:
        return "\n".join([f"sent a test notification to {r['address']} ({r['format']}): HTTP {r['sent']}" if r.get("ok") else
                          f"the test notification to {r['address']} failed: {r.get('error')}", *late])
    if not r["configured"]:
        return ("Notifications: off. Nothing tells you when a deploy fails, an app keeps crashing or a backup fails.\n"
                "Set an address you read on your phone, for example a private ntfy topic:\n"
                "    sudo pctl notify --set https://ntfy.sh/<a long random topic name>\n"
                "    pctl notify --test\n"
                "Slack, Mattermost and Discord incoming webhooks work as well (the format follows the address).")
    lines = [f"Notifications: on, to {r['address']} ({r.get('format') or 'invalid format'})"]
    if r.get("source") == "Bridge":
        lines.append("  set in Bridge (Integrations > Notifications); `sudo pctl notify --set URL` here would take precedence")
    lines += [f"  {x}" for x in late]
    if r.get("error"):
        lines.append(f"  problem: {r['error']}")
    if r.get("changed") is not None:
        lines.append("  changed: " + (", ".join(r["changed"]) or "nothing"))
    lines.append("  sent for: " + ", ".join(r["events"]))
    lines.append("  try it: pctl notify --test")
    return "\n".join(lines)
