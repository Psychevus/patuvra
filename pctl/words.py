"""Words for people: counted nouns without "(s)". Used by every text that reaches Bridge, a notification or a commit."""
from __future__ import annotations

import re


def plural(n: int, noun: str, many: str | None = None) -> str:
    """plural(1, "service") -> "1 service"; plural(2, "service") -> "2 services"; many for irregular plurals."""
    return f"{n} {noun if n == 1 else many or noun + 's'}"


def size_text(v) -> str:
    """A size as paas.toml writes it ("384m", "1g", "1536m") the way people read it: 384 MB, 1 GB, 1.5 GB."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmg]?)i?b?\s*", str(v), re.I)
    if not m:
        return str(v)
    n = float(m[1]) * {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[m[2].lower()]
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return (f"{n:.0f}" if unit == "B" else f"{n:.1f}".removesuffix(".0")) + " " + unit
        n /= 1024
    return str(v)


# Deploy stages and the ids events carry for who started something, in words (Bridge's app.js has the same table).
STAGES = {"desired-state": "the desired state", "history": "the history check", "signature": "the signature check",
          "policy": "the policy check", "pull": "the image pull", "prepare": "preparation", "secrets": "the secrets",
          "start": "the start", "health": "the health check", "switch": "the switch", "bind": "the address binding",
          "manifest": "the manifest", "verify": "verification", "repo": "the repository", "boot": "boot"}


def stage_text(stage) -> str:
    """stage_text("health") -> "the health check"; unknown stages as written, without dashes."""
    return STAGES.get(str(stage), str(stage).replace("-", " "))


def actor_text(actor) -> str:
    """"console:3f2a" -> "a Bridge session"; "mcp:admin" -> "admin over MCP"; anything else as written."""
    a = str(actor or "")
    if a.startswith("console:") or a == "console":
        return "a Bridge session"
    if a.startswith("mcp:"):
        return a[4:] + " over MCP"
    return a


def rollback_how(reason) -> str:
    """The part after "rollback" in a deploy reason, in words: "rollback:console" -> "from Bridge"."""
    r = str(reason or "")
    rest = r.split(":", 1)[1] if ":" in r else ""
    if rest == "console":
        return "from Bridge"
    if rest == "manual":
        return "from the command line"
    if rest == "watchdog":
        return "by the watchdog"
    if rest.startswith("confirmed:"):
        return "confirmed by " + actor_text(rest[len("confirmed:"):])
    return rest
