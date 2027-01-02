"""An export of the audit trail that says who made it and that nothing in it was changed since (docs/audit.md, "Signed exports").

    sudo pctl events export --since last --out december.jsonl --sign [--org acme]      december.jsonl and december.jsonl.sig
    pctl events verify november.jsonl december.jsonl --key audit-signing.pub           on any machine; ssh-keygen -Y verify says the same

The signature is an SSH signature with a key of its own, made on this server the first time. Each export has a number and names the file before it by its
SHA-256, so that a missing or a replaced one shows, and `--since last` goes on where that one ended, so that no second lies between them.

What it does not say: that the server told the truth. Root on this server can write into the journal and has the key. Whoever keeps the exports elsewhere
sees a later change of what they already have, and nothing more than that."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

import auditlog
import clock
import safefs
from product import PRODUCT, instance

KEY, RECORD = "audit-signing", "audit/exports.jsonl"
NAMESPACE = f"{PRODUCT['id']}-audit"
SETTLED_S = 10                          # what an event's sender had in hand when the export was made has arrived by then
LAST_LINE = 4 << 20


class AuditError(Exception):
    pass


def key_file(p) -> Path:
    return p.CONF_PATH.parent / "keys" / KEY


def public(p) -> str:
    """`ssh-ed25519 AAAA...` of this server."""
    f = key_file(p).with_suffix(".pub")
    try:
        return " ".join(safefs.read_text(f).split()[:2])
    except FileNotFoundError:
        raise AuditError("this server has signed nothing yet: its key is made with the first signed export") from None
    except PermissionError:
        raise AuditError(f"{f} is for root: give --key FILE") from None


def _made(p) -> Path:
    f = key_file(p)
    if not f.exists():
        with contextlib.suppress(FileNotFoundError):
            f.with_suffix(".pub").unlink()
        p.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", NAMESPACE, "-f", str(f)])        # readable for root alone
    return f


def fingerprint(line: str) -> str:
    import gitrepo
    return gitrepo.fingerprint(line)


def before(p, ctx, scope: str) -> dict | None:
    """The last signed export of the same scope."""
    out = None
    with contextlib.suppress(FileNotFoundError), safefs.ropen(ctx.state / RECORD) as f:
        for line in f:
            with contextlib.suppress(ValueError):
                d = json.loads(line)
                out = d if isinstance(d, dict) and d.get("scope") == scope else out
    return out


def _of(ctx, org: str):
    """Whether an event is about this organization: its apps, or itself."""
    import orgs
    import users
    import weblogin
    apps = set(orgs.need(users.load(legacy=weblogin.load()), org)["apps"])
    return lambda e: e.get("org") == org or e.get("app") in apps


def export(p, ctx, since: str, until: str | None, out: str, org: str | None, who: str, runner=subprocess.run) -> dict:
    """One after the other: two that begin at once would have the same number and the same one before them, which reads as a forgery."""
    with p.locked(ctx, "audit-export"):
        return _export(p, ctx, since, until, out, org, who, runner)


def _export(p, ctx, since: str, until: str | None, out: str, org: str | None, who: str, runner) -> dict:
    scope, now = f"organization {org}" if org else "server", p.now()
    was = before(p, ctx, scope)
    if since == "last":
        if not was:
            raise AuditError(f"nothing of this {'organization' if org else 'server'} was exported with a signature before: give --since a time")
        since = p.iso(clock.epoch(was["until"]) + 1)
    end = auditlog.window_time(until, runner)[0] if until else now - SETTLED_S
    if end > now - SETTLED_S:
        raise AuditError("a signed export is of a time that is over: --until must lie before now")
    if auditlog.window_time(since, runner)[0] > end:
        raise AuditError(f"nothing to export yet: the last one ends {was['until']}" if was and clock.epoch(was["until"]) >= end - 1 else "that time ends before it begins")
    events, summary = auditlog.gathered(ctx, since, p.iso(end), runner, _of(ctx, org) if org else None)
    key = _made(p)
    made = {"number": (was or {}).get("number", 0) + 1, "scope": scope, "instance": instance(ctx.p)["id"], "since": summary["since"], "until": summary["until"], "events": len(events), "made": p.iso(now),
            "by": who, "key": fingerprint(public(p)), "previous": {k: was[k] for k in ("number", "sha256", "until")} if was else None}
    body = "".join(json.dumps(e, sort_keys=True, default=str) + "\n" for e in [*events, {"summary": summary, "export": made}]).encode()
    sig, wrote = Path(out + ".sig"), []
    try:
        for f, data in ((Path(out), lambda: body), (sig, lambda: _signed(key, body))):
            content = data()
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            wrote.append(f)
            with os.fdopen(fd, "wb") as h:
                h.write(content)
                h.flush()
                os.fsync(h.fileno())
    except BaseException:
        for f in wrote:                                  # half an export is none
            f.unlink(missing_ok=True)
        raise
    made["sha256"] = hashlib.sha256(body).hexdigest()
    p.ensure_dir(ctx.state / "audit", 0o700)
    p.append_jsonl(ctx.state / RECORD, {**made, "file": str(Path(out).absolute())})
    ctx.event("audit.exported", number=made["number"], scope=scope, since=made["since"], until=made["until"], events=made["events"], sha256=made["sha256"], by=who, **({"org": org} if org else {}))
    return {"file": out, "signature": str(sig), **made, **{k: summary[k] for k in ("only_in_file_count", "only_in_journal_count", "by_source")}}


def _signed(key: Path, body: bytes) -> bytes:
    r = subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(key), "-n", NAMESPACE], input=body, capture_output=True, timeout=120, check=False)
    if r.returncode or not r.stdout.startswith(b"-----BEGIN SSH SIGNATURE-----"):
        raise AuditError(f"signing failed: {r.stderr.decode('utf-8', 'replace').strip()[-200:]}")
    return r.stdout


# ------------------------------------------------------------------------------------------------- checking, on any machine
def _checked(f: Path, line: str) -> dict:
    """What the file says of itself, after its signature was found good."""
    try:
        body = safefs.read_bytes(f, limit=1 << 30)
        f.with_name(f.name + ".sig").stat()
    except OSError as e:
        raise AuditError(f"cannot be read: {e.strerror} ({e.filename})") from None
    with tempfile.NamedTemporaryFile("w", suffix=".signers") as allowed:
        allowed.write(f'{NAMESPACE} namespaces="{NAMESPACE}" {line}\n')
        allowed.flush()
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed.name, "-I", NAMESPACE, "-n", NAMESPACE, "-s", str(f) + ".sig"], input=body, capture_output=True, timeout=120, check=False)
    if r.returncode:
        raise AuditError("the signature is not of this file and this key: it was changed, or another server made it")
    lines = body.splitlines()
    try:
        made = json.loads(lines[-1])["export"]
        said = made["scope"], int(made["number"]), made["since"], made["until"]
    except (IndexError, ValueError, KeyError, TypeError):
        raise AuditError("signed, but no export of the audit trail") from None
    if made.get("events") != len(lines) - 1:
        raise AuditError(f"it says {made.get('events')} events and has {len(lines) - 1}")
    return {**made, "scope": said[0], "number": said[1], "sha256": hashlib.sha256(body).hexdigest()}


def verify(files: list[str], line: str) -> dict:
    """Each file by itself, then what lies between them."""
    rows, good = [], []
    for name in files:
        try:
            m = _checked(Path(name), line)
            good.append(m)
            rows.append({"file": name, "ok": True, **{k: m[k] for k in ("scope", "number", "since", "until", "events", "sha256")}})
        except (AuditError, OSError, subprocess.SubprocessError) as e:
            rows.append({"file": name, "ok": False, "why": str(e)})
    gaps, open_ = [], []
    for scope in sorted({m["scope"] for m in good}):
        chain = sorted((m for m in good if m["scope"] == scope), key=lambda m: (m["number"], m["until"]))
        if chain[0]["number"] != 1:
            open_.append(f"{scope}: these begin with number {chain[0]['number']}")
        for a, b in zip(chain, chain[1:], strict=False):
            was = b.get("previous") or {}
            if b["number"] == a["number"]:
                if a["sha256"] != b["sha256"]:
                    gaps.append(f"{scope}: there are two different exports with number {a['number']}")
            elif b["number"] > a["number"] + 1:
                gaps.append(f"{scope}: number {a['number'] + 1}{'' if b['number'] == a['number'] + 2 else ' to ' + str(b['number'] - 1)} is missing")
            elif was.get("sha256") != a["sha256"]:
                gaps.append(f"{scope}: number {b['number']} follows another file than this number {a['number']}")
            elif (clock.epoch(b["since"]) or 0) > (clock.epoch(a["until"]) or 0) + 1:
                gaps.append(f"{scope}: nothing covers the time from {a['until']} to {b['since']}")
    return {"ok": all(r["ok"] for r in rows) and not gaps, "files": rows, "gaps": gaps, "notes": open_, "key": fingerprint(line)}


def human(r: dict) -> str:
    out = [f"{'good ' if x['ok'] else 'BAD  '} {x['file']}  " + (f"{x['scope']}, number {x['number']}: {x['events']} events from {x['since']} to {x['until']}" if x["ok"] else x["why"]) for x in r["files"]]
    return "\n".join([*out, *(f"MISSING  {g}" for g in r["gaps"]), *(f"note  {n}" for n in r["notes"]), f"checked with the key {r['key']}"])
