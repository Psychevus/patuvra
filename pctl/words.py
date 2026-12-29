"""Words for people: counted nouns without "(s)". Used by every text that reaches Bridge, a notification or a commit."""
from __future__ import annotations

import re


SIZE_RE = re.compile(r"([1-9]\d{0,2}g|[1-9]\d{1,5}m)\Z")             # memory as a person writes it: 512m, 1g


def plural(n: int, noun: str, many: str | None = None) -> str:
    """plural(1, "service") -> "1 service"; plural(2, "service") -> "2 services"; many for irregular plurals."""
    return f"{n} {noun if n == 1 else many or noun + 's'}"


def a(word: str) -> str:
    """a("destructive") -> "a destructive"; a("irreversible") -> "an irreversible"."""
    return f"{'an' if word[:1] in 'aeiou' else 'a'} {word}"


def in_days(d: float) -> str:
    """in_days(0.4) -> "in less than a day"; in_days(3.6) -> "in about 4 days"."""
    return "in less than a day" if d < 0.75 else f"in about {plural(round(d), 'day')}"


def tail_text(text: str, limit: int) -> str:
    """The end of a long message, where a tool says what went wrong: cut at a word, never mid-token, and marked."""
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    cut = text[-(limit - 2):]
    m = re.search(r"\s", cut[:60])
    return "… " + (cut[m.end():] if m else cut).lstrip()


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


def recovered(e: dict) -> str:
    """How the recovery after an interruption ended a deploy (event deploy.recovered)."""
    if e.get("outcome") in ("finished", "undone"):
        return e["outcome"]
    return "undone" if "rolled back" in str(e.get("action") or "") else "finished"      # events written before 0.26
