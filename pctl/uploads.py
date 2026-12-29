"""What the image intake hands over, judged by root (docs/autodeploy.md, "What it guarantees").

The intake (intake.py) is the one service that strangers reach with files in their hands. It has a user of its own, and
root does not take its word. Up to 0.25 that was the intention and not the fact (R14-88): root looked GitHub's keys up in
the copy the intake keeps, so a taken-over intake could sign for GitHub; and the token on record said which commit a job
ran for, not which image it had delivered, so that any image could be put in its place.

Now a job makes statements. For the image it delivers, and for the CI run that passed, it asks GitHub for a token whose
audience says it: "<this server>/says/sha256:…", "<this server>/says/ci-success". GitHub signs the audience with the
repository, the branch and the commit, and root checks that signature with keys it fetched itself. The intake can keep a
statement back; it can neither change one nor make one.

A repository whose ship.py is older makes none. Its uploads are taken as before, the doctor says so, and from an app's
first statement on none of its uploads is taken without: the ledger, which only root writes, remembers it."""
from __future__ import annotations

import json
import time
from pathlib import Path

import intake
import safefs

LEDGER = "intake.json"               # app -> the repository whose jobs make statements, and since when
KEYS = "github-keys.json"            # GitHub's signing keys as root fetched them
RECORDS_MAX = 4 << 20
CI_PASSED = "ci-success"


def _told(state: Path, name: str, kind: type):
    """A record of the intake's: a file another user writes (no link, no FIFO, bounded), of the shape asked for."""
    try:
        got = safefs.load_json(state / "records" / name, limit=RECORDS_MAX, trees={state})
    except (OSError, ValueError):
        return kind()
    return got if isinstance(got, kind) else kind()


def _plain(r: dict) -> dict:
    """What root shows and writes into the state commit's message is one line, and a link leads to GitHub."""
    line = lambda v: isinstance(v, str) and len(v) <= 300 and v.isprintable()
    out = {k: v for k, v in r.items() if k in ("token", "proof") or not isinstance(v, str) or line(v)}
    if not str(out.get("run_url") or "").startswith("https://github.com/"):
        out.pop("run_url", None)
    return out


def records(state: Path, app: str) -> list[dict]:
    return [_plain(r) for r in _told(state, f"{app}.json", list) if isinstance(r, dict)]


def ci_marks(state: Path, app: str) -> dict[str, dict]:
    return {k: _plain(v) for k, v in _told(state, f"{app}.ci.json", dict).items() if isinstance(v, dict)}


def judge(ctx, app: str, cfg: dict, entry: dict, mark: dict | None, audience: str, keys=None) -> bool:
    """Refused, unless GitHub signed for this upload (and, where the app asks for it, for its CI run). True: the job
    said which image it is, too."""
    import jobs
    home = jobs.make_ledger(ctx)
    keys = keys or intake.Jwks(home / KEYS)
    pins = {k: cfg[k] for k in ("workflow", "events") if cfg.get(k)}            # root checks the pins itself too
    repo, digest = cfg["github"].lower(), str(entry.get("digest") or "")
    if not intake.DIGEST_RE.match(digest):
        raise intake.Refused(400, "the upload record has no usable digest")
    book = safefs.record(home / LEDGER) or {}
    before = book.get(app) if isinstance(book.get(app), dict) and book[app].get("repo") == repo else None
    says = bool(entry.get("proof"))
    if before and not says:
        raise intake.Refused(403, f"it does not say which image it is, and the jobs of {repo} have said so since "
                                  f"{before.get('since')}: put templates/github/ship.py of this version in the repository")
    intake.recheck(entry, audience, repo, cfg["branch"], keys, says=digest if says else None, **pins)
    if cfg.get("require_ci"):
        intake.recheck(mark or {}, audience, repo, cfg["branch"], keys, says=CI_PASSED if says else None, **pins)
    if says and not before:
        book[app] = {"repo": repo, "since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        safefs.write_atomic(home / LEDGER, json.dumps(book, indent=1), trees=())
    return says


def unsaid(ctx) -> list[str]:
    """Apps whose newest image came with no statement (autodeploy's records say so), for the doctor."""
    out = []
    for f in sorted((ctx.state / "autodeploy").glob("*.json")):
        try:
            rec = safefs.load_json(f)
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("image_said") is False:
            out.append(f.stem)
    return out
