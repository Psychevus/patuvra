#!/usr/bin/env python3
"""Does GitHub enforce what the release promises (REL-PROTECTED, docs/governance.md)? Reads the rulesets of the public
repository back from GitHub's API and compares them with tools/release/rulesets.json: main is never rewritten or deleted
and takes only a commit whose checks passed, a release tag is never moved or deleted, and nobody is exempt.

    tools/release/rulesets.py check OWNER/REPO [--profile strict] [--api URL]
    tools/release/rulesets.py show main|tags [--profile strict]        one ruleset, as GitHub's API takes it
    tools/release/rulesets.py passed OWNER/REPO COMMIT [--api URL]     did every required check pass on this commit?

The profile "strict" asks for what needs a second person as well: an approval by somebody else than who pushed last, signed
commits, checks on the newest main (R-05 of the review of 0.27.0). It is the owner's to apply, and nothing here requires it.

tools/release/publish.sh runs it before it makes a tag and refuses to go on when it fails. GH_TOKEN or GITHUB_TOKEN is
used when it is there; a public repository answers without one, but only an administrator is shown who may bypass a
ruleset, so without that answer the check says it could not see it (--need-bypass makes that a failure). Exit 0: every
rule is there and enforced; 1: something is not, or could not be read."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
WANTED = HERE / "rulesets.json"


def get(api: str, path: str):
    req = urllib.request.Request(f"{api}/{path}", headers={"Accept": "application/vnd.github+json",
                                                            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "rulesets-check"})
    if token := os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"):
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


PROFILES = ("base", "strict")
YES_OR_MORE = ("required_approving_review_count", "dismiss_stale_reviews_on_push", "require_code_owner_review", "require_last_push_approval",
               "required_review_thread_resolution", "strict_required_status_checks_policy")      # more of it is stricter


def wanted(path: Path = WANTED, profile: str = "base") -> list[dict]:
    """The rulesets of the file; a profile's rules are added to them, or their parameters to a rule that is there."""
    d = json.loads(path.read_text())
    out = {k: v for k, v in d.items() if isinstance(v, dict) and "target" in v}
    for key, more in (d[profile] if profile != "base" else {}).items():
        if key not in out:                                      # its "about"
            continue
        have = {r["type"]: r for r in out[key]["rules"]}
        for rule in more["rules"]:
            was = have.setdefault(rule["type"], {"type": rule["type"]})
            if "parameters" in rule:
                was["parameters"] = {**was.get("parameters", {}), **rule["parameters"]}
        out[key]["rules"] = list(have.values())
    return list(out.values())


def parameters(ruleset: dict) -> dict[str, dict]:
    return {str(r.get("type")): r.get("parameters") or {} for r in ruleset.get("rules") or []}


def required_checks(ruleset: dict) -> dict:
    """The checks this ruleset asks of a commit before the branch may take it: {name: the app that must have reported it}."""
    return {str(c.get("context")): c.get("integration_id") for r in ruleset.get("rules") or [] if r.get("type") == "required_status_checks"
            for c in (r.get("parameters") or {}).get("required_status_checks") or []}


def covers(have: dict, want: dict) -> list[str]:
    """What this ruleset lacks of the wanted one (empty: it enforces at least that)."""
    out = []
    if have.get("enforcement") != "active":
        out.append(f"enforcement is {have.get('enforcement')}")
    refs = (have.get("conditions") or {}).get("ref_name") or {}
    include, exclude = set(refs.get("include") or []), set(refs.get("exclude") or [])
    if missing := set(want["conditions"]["ref_name"]["include"]) - include - ({"~DEFAULT_BRANCH"} if "~ALL" in include else set()):
        out.append(f"it does not cover {', '.join(sorted(missing))}")
    if exclude:
        out.append(f"it leaves out {', '.join(sorted(exclude))}")
    if missing := {r["type"] for r in want["rules"]} - {r.get("type") for r in have.get("rules") or []}:
        out.append(f"it lacks {', '.join(sorted(missing))}")
    asked = required_checks(have)
    for name, app in required_checks(want).items():
        if asked and name not in asked:
            out.append(f"it does not require the check {name}")
        elif asked and app and asked[name] != app:
            out.append(f"it takes the check {name} from anyone, not only from app {app}")
    got = parameters(have)
    for kind, asks in parameters(want).items():
        for name in YES_OR_MORE:
            if kind in got and asks.get(name) and not (got[kind].get(name) or 0) >= asks[name]:
                out.append(f"{kind}: {name} is {json.dumps(got[kind].get(name))}, and {json.dumps(asks[name])} is asked for")
    if have.get("bypass_actors"):
        out.append(f"{len(have['bypass_actors'])} may bypass it")
    return out


def check(api: str, repo: str, want: list[dict]) -> tuple[list[str], list[str]]:
    """What is wrong, and what could not be seen."""
    bad, unseen = [], []
    have = [get(api, f"repos/{repo}/rulesets/{int(r['id'])}") for r in get(api, f"repos/{repo}/rulesets?per_page=100")]
    for w in want:
        same = [h for h in have if h.get("target") == w["target"]]
        lacks = {str(h.get("name")): covers(h, w) for h in same}
        if good := [h for h in same if not lacks[str(h.get("name"))]]:
            if all("bypass_actors" not in h for h in good):
                unseen.append(f"{w['name']}: GitHub does not show this token who may bypass it")
        elif not same:
            bad.append(f"{w['name']}: no ruleset for a {w['target']}")
        else:
            bad.append(f"{w['name']}: " + "; ".join(f"{n}: {', '.join(x)}" for n, x in lacks.items()))
    return bad, unseen


def passed(api: str, repo: str, commit: str, want: list[dict]) -> list[str]:
    """The required checks that did not pass on this commit, each with what it says instead. GitHub counts skipped and
    neutral as passed; only the newest run of a name counts, and only the app's that the ruleset names."""
    runs, page = [], 1
    while True:
        got = get(api, f"repos/{repo}/commits/{commit}/check-runs?filter=latest&per_page=100&page={page}")["check_runs"]
        runs += got
        if len(got) < 100:
            break
        page += 1
    out = []
    for name, app in {k: v for w in want for k, v in required_checks(w).items()}.items():
        mine = [r for r in runs if r.get("name") == name and (not app or (r.get("app") or {}).get("id") == app)]
        if not mine:
            out.append(f"{name}: did not run")
        elif bad := [r for r in mine if r.get("conclusion") not in ("success", "skipped", "neutral")]:
            out.append(f"{name}: {bad[0].get('conclusion') or bad[0].get('status')}")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("what", choices=["check", "passed", "show"])
    ap.add_argument("repo", help="OWNER/REPO; for show: main or tags")
    ap.add_argument("commit", nargs="?")
    ap.add_argument("--api", default="https://api.github.com")
    ap.add_argument("--need-bypass", action="store_true", help="fail when GitHub does not say who may bypass a ruleset")
    ap.add_argument("--profile", choices=PROFILES, default="base")
    a = ap.parse_args(argv)
    if a.what == "show":
        targets = {"main": "branch", "tags": "tag"}
        if a.repo not in targets or a.commit:
            ap.error("show takes main or tags")
        print(json.dumps(next(w for w in wanted(profile=a.profile) if w["target"] == targets[a.repo]), indent=1))
        return 0
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", a.repo):
        ap.error("the repository is OWNER/REPO")
    if (a.what == "passed") != bool(a.commit) or a.commit and not re.fullmatch(r"[0-9a-f]{40}", a.commit):
        ap.error("'passed' needs a full commit id, 'check' takes none")
    if a.what == "passed":
        try:
            bad = passed(a.api.rstrip("/"), a.repo, a.commit, wanted())
        except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as e:
            print(f"the checks of {a.commit[:12]} could not be read ({e}): not known to have passed", file=sys.stderr)
            return 1
        for x in bad:
            print(x, file=sys.stderr)
        print(f"{a.repo}: " + (f"{len(bad)} required check(s) did not pass on {a.commit[:12]}" if bad else
                               f"every required check passed on {a.commit[:12]}"), file=sys.stderr if bad else sys.stdout)
        return 1 if bad else 0
    try:
        bad, unseen = check(a.api.rstrip("/"), a.repo, wanted(profile=a.profile))
    except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as e:
        print(f"the rulesets of {a.repo} could not be read ({e}): not known to be protected", file=sys.stderr)
        return 1
    for x in unseen:
        print(x, file=sys.stderr)
    if a.need_bypass:
        bad += unseen
    if bad:
        print(f"{a.repo} is not protected as docs/governance.md says{' for the stricter profile' if a.profile == 'strict' else ''}:\n  " + "\n  ".join(bad), file=sys.stderr)
        return 1
    print(f"{a.repo}: main and the release tags are protected, read back from GitHub")
    return 0


if __name__ == "__main__":
    sys.exit(main())
