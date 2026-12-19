"""Notifications (`pctl notify`): the events an owner wants to hear about, sent to one address of theirs.

platform.toml `notify_url` names it; `notify_format` says what it expects, or is left empty and follows from the
address: ntfy (ntfy.sh or a server named ntfy.*: a plain message with title, priority and tags), Slack and
Mattermost-style incoming webhooks (`text`), Discord webhooks (`content`), and otherwise the event itself as JSON
with a `Title` header (the format since 0.6). Every body is redacted. Sending never blocks or breaks the operation
that recorded the event: one attempt, five seconds, a warning in the log when it fails.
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
    "watchdog.giveup": ("App keeps failing", "urgent"), "backup.failed": ("Backup failed", "high"),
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
    "rollback.held": ("Rollback waits for you: the database changed", "urgent"),
    "deploy.schema_changed": ("A failed release changed the database", "urgent"),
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
    "boot.edge_failed": ("The edge proxy did not start after a reboot", "urgent"),
    "standby.fenced": ("This server stopped its own writes (standby lease)", "urgent"),
    "standby.fence_unconfirmed": ("The standby fence could not be confirmed", "urgent"),
    "standby.unsafe_override": ("The standby was promoted past a safety check", "urgent"),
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
    target = "/".join(str(rec[k]) for k in ("app", "env") if rec.get(k)) or str(rec.get("service") or rec.get("host") or "")
    why = str(rec.get("reason") or rec.get("error") or rec.get("detail") or rec.get("why") or "")[:300]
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


def edit_conf(text: str, url: str | None, fmt: str | None) -> tuple[str, list[str]]:
    """platform.toml with notify_url / notify_format set ("" clears), and what changed. Only these keys move."""
    try:
        before = (tomllib.loads(text).get("platform") or {})
    except tomllib.TOMLDecodeError as e:
        raise NotifyError(f"platform.toml does not parse: {e}") from e
    want = {k: v for k, v in (("notify_url", url), ("notify_format", fmt)) if v is not None}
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
    if r.get("sent") is not None:
        return (f"sent a test notification to {r['address']} ({r['format']}): HTTP {r['sent']}" if r.get("ok") else
                f"the test notification to {r['address']} failed: {r.get('error')}")
    if not r["configured"]:
        return ("Notifications: off. Nothing tells you when a deploy fails, an app keeps crashing or a backup fails.\n"
                "Set an address you read on your phone, for example a private ntfy topic:\n"
                "    sudo pctl notify --set https://ntfy.sh/<a long random topic name>\n"
                "    pctl notify --test\n"
                "Slack, Mattermost and Discord incoming webhooks work as well (the format follows the address).")
    lines = [f"Notifications: on, to {r['address']} ({r.get('format') or 'invalid format'})"]
    if r.get("source") == "Bridge":
        lines.append("  set in Bridge (Integrations > Notifications); `sudo pctl notify --set URL` here would take precedence")
    if r.get("error"):
        lines.append(f"  problem: {r['error']}")
    if r.get("changed") is not None:
        lines.append("  changed: " + (", ".join(r["changed"]) or "nothing"))
    lines.append("  sent for: " + ", ".join(r["events"]))
    lines.append("  try it: pctl notify --test")
    return "\n".join(lines)
