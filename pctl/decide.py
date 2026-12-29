"""What the platform does with the release Git asks for: the rules alone, in their order.

A leaf without a clock, files or Docker (LEAD-8 and design 1 of the reassessment of 0.25.0). What a rule needs to know comes in
`facts`; `holds.decision` gathers it. A fact may be a function: it is asked only when no rule before it has decided, since
some cost a Git read or a rendering. A new rule goes here, with its row in tests/unit/test_decide.py, and every surface
that shows a decision (reconcile, plan, drift, status, the doctor, Bridge, MCP) has it at once.

    app, env, release    what Git asks for, and where
    serving              the release that serves now, or None
    enabled              false: switched off in Git
    first_image          no image was built yet
    canary               a canary of this release is running
    held                 why a person's rollback keeps this release away, or None
    failed               None, or {"said", "again": it is tried once more by itself}
    cut                  its release command was cut off: what is known, or None
    waits                {"env", "why"}: the environment that has to serve this image first, or None
    backoff              the platform tried a moment ago and waits
    approval             a person has to approve it, and nobody has yet
    heir                 {"host", "to"}: a name it is to let go of, and the environment Git gives it to, which does not answer
                         on it yet; or None
"""
from __future__ import annotations

NOTHING, WAIT, SKIP, DEPLOY = "none", "wait", "skip", "deploy"


def decide(facts: dict) -> dict:
    """{"action", "kind", "why", "next", "serving"}; the first rule that applies."""
    def f(k):
        v = facts.get(k)
        return v() if callable(v) else v
    app, env, serving = facts["app"], facts["env"], facts.get("serving")

    def d(action, kind, why="", next_=None):
        return {"action": action, "kind": kind, "why": why, "next": next_, "serving": serving}
    if not facts.get("enabled", True):
        return d(NOTHING, "off", "switched off (enabled = false)", f"pctl destroy {app} {env}" if serving else None)
    if serving == facts["release"]:
        return d(NOTHING, "unchanged")
    if f("first_image"):
        return d(WAIT, "first-image", "no image yet: it is built on the next push or autodeploy run")
    if f("canary"):
        return d(DEPLOY, "canary", "its canary is running", f"pctl canary status {app}")
    if held := f("held"):
        return d(WAIT, "held", f"held: {held}; a different release in Git deploys as usual", f"pctl resume {app} {env}")
    if bad := f("failed"):
        return d(WAIT if bad.get("again") else SKIP, "failed", bad["said"], f"pctl explain {app} {env}")
    if cut := f("cut"):
        return d(WAIT, "release-command", f"{cut}; check the database, then say what it did: pctl release-step rerun|done",
                 f"pctl release-step rerun {app} {env}")
    if w := f("waits"):
        return d(WAIT, "order", f"waits for {w['env']}: {w['why']}", f"pctl explain {app} {w['env']}")
    if f("backoff"):
        return d(WAIT, "backoff", "retry backoff", f"pctl explain {app} {env}")
    if f("approval"):
        return d(DEPLOY, "approval", "waits for approval", f"pctl approve {app} {env} {facts['release']}")
    if h := f("heir"):
        return d(WAIT, "handover", f"keeps {h['host']} until {h['to']} answers on it", f"pctl explain {h['to'].replace('/', ' ')}")
    return d(DEPLOY, "deploy")
