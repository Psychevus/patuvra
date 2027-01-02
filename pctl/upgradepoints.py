"""What a release asks of a server that comes to it, and how a list of it goes on from one look to the next (R15-42).

It was prose: "Before you upgrade" of three releases and four guides, told to whoever read it and not to whoever does the work, and nobody
could say afterwards what of it was done. Here each point is a row with a rule of its own for whether it is done on this server
(upgradelist.py looks; this module imports nothing of the platform).

A row is `done`, `open` (seen here, and somebody has to act), `later` (comes by itself with an app's next deploy), `look` (nobody can see it
from here: a person says when it is done) or `unknown` (it could not be read, which is not the same as done).
"""
from __future__ import annotations

import re

RELEASE = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}\Z")
WAITS = ("open", "look", "unknown")                             # what somebody still has to do something about
GRAVE = ("db-jobs",)                                            # a way that the release closed stays open until it is done
# id, since which release, what holds when it is done, what to do, where it is written
POINTS = (
    ("logs", "0.28.0", "each app writes its log into a file of its own", "nothing: with its next deploy", "CHANGELOG.md, R15-35"),
    ("fence", "0.28.0", "the fence command of the standby has a check", "pctl standby fence-command --run … --check …", "docs/standby.md"),
    ("db-jobs", "0.28.0", "scheduled SQL (cron.job) runs with its own app's rights and nobody else's", "take this release's: install -m 0755 host/db-jobs/paas-db-jobs /usr/local/sbin/, "
     "then systemctl restart paas-db-jobs. No installer put it there, so none replaces it", "docs/services.md"),
    ("health-path", "0.27.0", "what serves the web answers at its health_path", "let it answer there, or name another health_path in paas.toml: a release that has only "
     "errors there is refused", "docs/runbooks/troubleshooting.md"),
    ("health-check", "0.27.0", "the service that serves the web has a health check", "give it one, or take the line out and keep the image's own", "docs/runbooks/troubleshooting.md"),
    ("neighbours", "0.27.0", "no app reaches another app's containers by a name or an address of the inside", "use the other app's public name: the network of a data service "
     "they share no longer carries it", "docs/services.md"),
    ("scripts", "0.27.0", "scripts and alarms of yours read pctl's exit status as it is now", "a misspelt app and a check that found something end with 1 (they ended with 0)", "docs/interfaces.md"),
    ("alert-rules", "0.27.0", "your own Prometheus has the rules of this release", "copy them again: the old one never noticed an app without containers", "docs/metrics-export.md"),
    ("ship", "0.26.0", "the repository delivers with the ship.py that says which image it delivers", "cp templates/github/ship.py YOUR-REPOSITORY/.github/deploy/ship.py", "docs/autodeploy.md"),
    ("kit", "0.26.0", "a recovery kit of the keys in use is away from this server, and its code was typed here", "pctl recovery-kit --passphrase, put it away, open it there, "
     "then pctl recovery-kit --confirm CODE", "docs/runbooks/disaster-recovery.md"),
    ("crash-loops", "0.26.0", "the platform knows what a release does to the app's data", "[data], [migration] kind = \"none\" or recovery in paas.toml; without it a crash loop waits for you", "docs/rollback.md"),
    ("own-paths", "0.26.0", "nothing on this server runs a file of the platform by its old path", "take it from current/pctl/ in the same directory", "docs/upgrade.md"),
)
# the way back (R15-86): what came with a release and is in use on this server, told before it goes to one that is older.
# id, since which release, the settings it is about (knownkeys.py), what the older release makes of it, what to do before
BACK = (
    ("stores", "0.28.0", (), "it knows no such service: no backup, no start when it has stopped, and no deploy of an app that uses it. The data is left alone and what runs goes on, until the server starts again: then the apps that use one stay down, and an S3 service too",
     "a backup now (pctl backup run --wait), and stay there no longer than you must"),
    ("history", "0.28.0", (), "it says that the recovery to any moment is off: nothing is copied into the archive, and the engine's own log only grows",
     "turn it off: pctl service pitr NAME off"),
    ("places", "0.28.0", ("egress", "egress_try"), "the app finds none of its names and cannot be deployed, and once the server has started again NOTHING limits where it may go",
     "take the list out of paas.toml and deploy, or stop the app"),
    ("signatures", "0.28.0", ("image_signatures",), "an image without the signature you ask for is let in", "let nobody deliver images while the older release runs"),
    ("organizations", "0.28.0", (), "it knows none: their people see no app at all, and open invitations to one do not work", "give them their apps by name: pctl users apps EMAIL APP=read"),
    ("ports", "0.28.0", ("ports", "app_ports"), "nothing answers at the port; the firewall leaves it open", "take it out of paas.toml and app_ports, then pctl ports --apply"),
    ("copies", "0.28.0", ("replicas_max", "scale_cpu", "scale_requests", "scale_down_after"), "the number of copies follows nothing: it is what replicas says", "set replicas to what the app needs at its busiest"),
    ("canaries", "0.28.0", ("canary_step_rules", "canary_segment"), "a canary goes by canary_steps and the app's one objective: no rules for single steps, and nobody is led to it by a header or a cookie", "nothing, unless a canary is under way: end it"),
    ("promises", "0.28.0", ("slo_error_rate", "slo_p95_ms"), "nobody counts, and nobody hears when an app breaks its promise", "nothing"),
    ("builds", "0.28.0", (), "builds run on this server again, and need its memory", "nothing, if it has the room"),
    ("programs", "0.28.0", (), "there is no /api/v1 and no `pctl login`: what uses a key of it gets 404", "stop what deploys through it"),
    ("sent", "0.28.0", ("notify_second_url", "notify_second_format", "otlp_url", "otlp_events", "otlp_requests", "otlp_traceparent", "usage", "usage_url", "image_scan"),
     "nothing is sent there, or counted or looked at; hours without a count stay without one", "nothing"),
)


def number(v) -> tuple[int, ...] | None:
    return tuple(int(n) for n in v.split(".")) if isinstance(v, str) and RELEASE.match(v) else None


def asked(frm: str | None, to: str) -> list[tuple]:
    """The points a server that comes from FRM to TO has not been asked before. Not known where from: all of them."""
    a, b = number(frm), number(to)
    return [x for x in POINTS if (a is None or number(x[1]) > a) and (b is None or number(x[1]) <= b)]


def unknown_to(older: str) -> list[tuple]:
    """What the release OLDER does not know yet. A version nobody can read: all of it."""
    o = number(older)
    return [x for x in BACK if o is None or number(x[1]) > o]


def start(was: dict | None, came_from: str | None) -> str | None:
    """From which release on the list asks. A server that goes on to the next release with rows still open keeps them: it asks from where that list began."""
    was = was if isinstance(was, dict) else {}
    old = was.get("from")
    waits = any(isinstance(r, dict) and r.get("state") in WAITS for r in was.get("rows") or [])
    if waits and number(old) and (number(came_from) is None or number(old) < number(came_from)):
        return old
    return came_from


def merge(was: list, now: list[tuple[str, str, str, str]], at: str) -> list[dict]:
    """The rows as they are: NOW is (point, subject, state, detail) of this look. A row keeps since when it is there, and when it was done and by whom; one that is
    not there any more is left out; what only a person can say stays as that person left it."""
    before = {(r.get("point"), r.get("subject")): r for r in was if isinstance(r, dict)}
    out = []
    for point, subject, state, detail in now:
        old = before.get((point, subject)) or {}
        row = {"point": point, "subject": subject, "state": state, "detail": detail, "since": old.get("since") or at}
        if state == "look" and old.get("state") == "done" and old.get("by"):
            row.update(state="done", done=old.get("done"), by=old["by"])
        elif state == "unknown" and old.get("state") == "done":
            row.update(state="done", done=old.get("done"), **({"by": old["by"]} if old.get("by") else {}))
        elif state == "done":
            row["done"] = old.get("done") if old.get("state") == "done" and old.get("done") else at
        out.append(row)
    return out


def say_done(rows: list[dict], point: str, subject: str | None, who: str, at: str) -> tuple[list[dict], str | None]:
    """A person says that it is done: (rows, None), or (rows, why not). What this server can see for itself is not a matter of saying so."""
    mine = [r for r in rows if r["point"] == point and subject in (None, r["subject"])]
    if not mine:
        return rows, f"there is no such row: {point}{f' of {subject}' if subject else ''}"
    seen = [r["subject"] for r in mine if r["state"] in ("open", "later")]
    if seen:
        return rows, f"{point} of {', '.join(seen[:5])} is seen here as not done: the row turns by itself once it is"
    return [{**r, "state": "done", "done": at, "by": who} if r in mine and r["state"] != "done" else r for r in rows], None


def waiting(rows) -> list[dict]:
    return [r for r in rows or [] if isinstance(r, dict) and r.get("state") in WAITS]
