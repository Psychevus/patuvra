"""Is there a newer release of the platform? (CMP-3 of the reassessment of 0.25.0)

Every release of a control plane that runs as root closes findings of its reviews, and up to 0.25 nothing told a server's
owner that one was out. Once a day the hourly audit (root) asks the public repository for its tags, and the doctor names
the newest one with the command that installs it. Nothing is downloaded for use and nothing is installed by itself.

What the answer is worth: a tag is only a name anyone who controls the repository can make. So the tag is fetched into a
repository of its own, thrown away afterwards, and its signature is checked against the release keys this server trusted
when it was installed (/etc/paas/release_signers), the same check as the upgrade itself. A tag those keys did not sign is
reported as that and never recommended. A signed tag whose message has a line "Security: ..." is told as serious.

Settings (platform.toml, [platform]): `release_check = false` turns it off; `release_repository = "https://…"` asks
another repository (a mirror). Without a connection the last answer stays; the doctor says so after OLD_ANSWER_DAYS.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import issues

RECORD = Path("/var/lib/paas-upgrades/newest-release.json")      # root's own
COPY = "newest-release.json"      # in the state tree, for Bridge: its broker cannot see root's; root never reads this one
LIST = "upgrade-list.json"        # what the last upgrade asked of this server (upgradelist.py), beside it: shown, and root decides nothing by it
SIGNERS = Path("/etc/paas/release_signers")
EVERY = 23 * 3600                 # the audit runs every hour; an hour of slack keeps "once a day" from drifting
OLD_ANSWER_DAYS = 30
TAG = re.compile(r"^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})\Z")


def number(tag: str) -> tuple[int, int, int] | None:
    m = TAG.match(tag if tag.startswith("v") else f"v{tag}")
    return tuple(int(x) for x in m.groups()) if m else None


def older(this, than) -> bool:
    """False too when one of the two is not a version."""
    a, b = number(str(this or "")), number(str(than or ""))
    return bool(a and b and a < b)


def repository(ctx) -> str:
    import product
    return str(ctx.p.get("release_repository") or product.PRODUCT["repository"])


def record(p, ctx) -> dict:
    d = p.read_json(ctx.state / COPY if p.in_broker() else RECORD, {})
    return d if isinstance(d, dict) else {}


def newest(listing: str) -> tuple[str, str] | None:
    """(tag, object) of the highest vX.Y.Z in `git ls-remote --tags --refs`; everything else in it is ignored."""
    best = None
    for line in listing.splitlines()[:20000]:
        obj, _, ref = line.partition("\t")
        tag = ref.removeprefix("refs/tags/")
        if re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", obj) and (n := number(tag)) and tag.startswith("v"):
            if best is None or n > best[0]:
                best = (n, tag, obj)
    return (best[1], best[2]) if best else None


def judge(p, ctx, url: str, tag: str, obj: str) -> dict:
    """Who signed the tag: {"signed": True|False|None, "why": …, "security": the line of the signed message or ""}."""
    import gittrust
    if not SIGNERS.is_file():
        return {"signed": None, "why": f"this server has no release keys ({SIGNERS})", "security": ""}
    tmp = Path(tempfile.mkdtemp(prefix="newest-release-", dir=gittrust.tmp_base(ctx)))
    try:
        p.git(ctx, "init", "-q", "--bare", str(tmp / "r"))
        # the tag and its commit; no trees and no files
        p.git(ctx, "-C", str(tmp / "r"), "fetch", "-q", "--depth", "1", "--filter=tree:0", "--no-tags", url,
              f"refs/tags/{tag}:refs/tags/{tag}", timeout=60)
        got = p.git(ctx, "-C", str(tmp / "r"), "rev-parse", f"refs/tags/{tag}").stdout.strip()
        if got != obj:
            return {"signed": False, "why": "the tag changed between two questions", "security": ""}
        ok = p.git(ctx, "-C", str(tmp / "r"), "-c", "gpg.format=ssh", "-c", "gpg.ssh.program=ssh-keygen", "-c",
                   f"gpg.ssh.allowedSignersFile={SIGNERS}", "verify-tag", tag, check=False)
        if ok.returncode != 0:
            return {"signed": False, "why": "its signature is not one of this server's release keys", "security": ""}
        text = p.git(ctx, "-C", str(tmp / "r"), "cat-file", "tag", tag).stdout.split("-----BEGIN SSH SIGNATURE-----")[0]
        sec = re.search(r"^Security:[ \t]*(\S[^\r\n]{0,300})$", text, re.M | re.I)
        return {"signed": True, "why": "", "security": "".join(c for c in sec[1] if c.isprintable()) if sec else ""}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def look(p, ctx, at: float | None = None) -> dict:
    """Ask, at most once a day. Returns the record; a question without an answer keeps the last one."""
    at = time.time() if at is None else at
    if ctx.p.get("release_check") is False or p.in_broker():
        return {}
    url = repository(ctx)
    old = record(p, ctx)
    if old.get("repository") != url:
        old = {}
    if 0 <= at - float(old.get("asked") or 0) < EVERY:
        return old
    rec = {**old, "repository": url, "asked": at}
    rec.setdefault("since", at)
    try:
        if not re.match(r"(?:https|ssh)://|/|file:///|[\w.-]+@[\w.-]+:", url):
            raise p.PctlError(f"platform.release_repository is no address git can ask: {url[:80]}")
        found = newest(p.git(ctx, "ls-remote", "--tags", "--refs", url, timeout=30).stdout)
        if found and found != (old.get("tag"), old.get("object")):
            higher = number(found[0]) > number(p.VERSION)
            rec.update(judge(p, ctx, url, *found) if higher else {"signed": None, "why": "", "security": ""})
        rec.update({"tag": found[0] if found else None, "object": found[1] if found else None, "answered": at, "error": ""})
    except (p.PctlError, subprocess.SubprocessError, OSError, ValueError) as e:
        rec["error"] = str(e)[:300]
    RECORD.parent.mkdir(mode=0o700, exist_ok=True)
    for f in (RECORD, ctx.state / COPY):
        p.write_atomic(f, json.dumps(rec, indent=1))
    return rec


def findings(p, ctx, at: float | None = None) -> list[dict]:
    at = time.time() if at is None else at
    if ctx.p.get("release_check") is False:
        return []
    rec = record(p, ctx)
    if not rec or rec.get("repository") != repository(ctx):
        return []
    silent = at - float(rec.get("answered") or rec.get("since") or at)
    if silent > OLD_ANSWER_DAYS * 86400:
        return [issues.finding(
            "info", "Nobody could say for a month whether a newer release exists",
            [f"{rec['repository']} did not answer for {int(silent // 86400)} days: {rec.get('error') or 'no answer'}"], [],
            [issues.act("release_check = false  (platform.toml, [platform])", "changes-state",
                       "on a server without a way out; or release_repository = the address of your mirror")],
            subject="newer-release")]
    tag = str(rec.get("tag") or "")
    if not number(tag) or number(tag) <= number(p.VERSION):
        return []
    if rec.get("signed") is False:
        return [issues.finding(
            "medium", f"The repository offers {tag}, which this server's release keys did not sign",
            [f"{rec['repository']}: {rec.get('why')}", "do not install it: --upgrade refuses it too"],
            [{"text": "the release keys changed, or somebody else made the tag", "confidence": "low"}],
            [issues.act("docs/release-keys.md", "safe", "how a change of the release keys is announced")],
            subject="newer-release")]
    how = issues.act(f"sudo ./install.sh --upgrade --to {tag}", "changes-state",
                    "in the checkout, after git fetch --tags; it shows its plan first and goes back by itself when its checks fail")
    seen = [f"this server runs {p.VERSION}; {rec['repository']} has {tag}",
            "signed by a release key this server trusts" if rec.get("signed") else f"not verified: {rec.get('why')}"]
    if rec.get("security"):
        return [issues.finding("high", f"{tag} closes a security problem of the release this server runs",
                              [*seen, f"Security: {rec['security']}"], [], [how], subject="newer-release")]
    return [issues.finding("low", f"A newer release exists: {tag}", seen, [], [how], subject="newer-release")]


def asked(p, ctx) -> dict:
    d = p.read_json(ctx.state / LIST, {})
    return d if isinstance(d, dict) and isinstance(d.get("rows"), list) else {}


def left(p, ctx) -> list[dict]:
    import upgradepoints as points
    d = asked(p, ctx)
    rows = sorted(points.waiting(d.get("rows")) if d.get("to") == p.VERSION else [], key=lambda r: r["point"] not in points.GRAVE)
    if not rows:
        return []
    says = {x[0]: x[2] for x in points.POINTS}
    n = len(rows)
    return [issues.finding(
        "high" if rows[0]["point"] in points.GRAVE and rows[0]["state"] == "open" else "low", f"The upgrade from {d.get('from')} to {d['to']} left {n} thing{'s' if n > 1 else ''} to do or to look at",
        [f"{r['subject']}: {says.get(r['point'], r['point'])}: {'not seen from here' if r['state'] == 'look' else r['detail']}" for r in rows[:8]] + ([f"and {n - 8} more"] if n > 8 else []),
        actions=[issues.act("pctl upgrade-list", "safe", "all of them, with what to do; a row turns to done by itself, or with --done where only you can see it")], subject="upgrade-list")]
