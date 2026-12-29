"""The form of a finding: what the doctor, the audit and every module's own checks hand on.

A leaf: it imports nothing of the platform, so that a module can report without importing the ones that judge."""
from __future__ import annotations

SEVERITIES = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def finding(severity: str, title: str, observations: list[str], hypotheses: list[dict] | None = None,
            actions: list[dict] | None = None, subject: str = "platform") -> dict:
    if severity not in SEVERITIES:          # one with a severity of its own sorted last, left the exit code 0 and was
        raise ValueError(f"no such severity: {severity!r} ({title})")                        # never sent
    for h in hypotheses or []:              # one that called its text "cause" ended `pctl doctor` in a stack trace
        if set(h) != {"text", "confidence"}:
            raise ValueError(f"a hypothesis is a text and a confidence, not {sorted(h)} ({title})")
    return {"severity": severity, "title": title, "subject": subject, "observations": observations,
            "hypotheses": hypotheses or [], "actions": actions or []}


def act(cmd: str, risk: str = "safe", why: str = "") -> dict:
    return {"command": cmd, "risk": risk, "why": why}
