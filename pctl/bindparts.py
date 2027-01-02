"""`outputs` of a binding to a database or a cache: an app that wants host, name and password each for itself (WordPress, most PHP programs) gets them
under the names it knows, beside the one address or instead of it. The parts of a data plane are its own (supabase.parse_outputs)."""
from __future__ import annotations

import re

PARTS = ("url", "host", "port", "user", "password", "database")
_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,62}$")


def asked(b: dict) -> bool:
    """Whether a binding's outputs are these: its kind says so, or, without one, a part that only these have."""
    raw = b.get("outputs")
    if b.get("kind") == "supabase" or raw is None:
        return False
    return b.get("kind") is not None or isinstance(raw, dict) and bool(set(raw) & set(PARTS[1:]))


def parse(name: str, raw) -> tuple[dict[str, str], list[str]]:
    """outputs = {host = "DB_HOST", password = true, url = false} -> {part: the name it is delivered under}. The address stays under the binding's
    own name unless it is moved or refused."""
    out, bad = {"url": name}, []
    if not isinstance(raw, dict):
        return out, [f"binding {name}: outputs must be a table"]
    for k, v in raw.items():
        if k not in PARTS:
            bad.append(f"binding {name}: unknown output {k!r} (known: {', '.join(PARTS)})")
        elif v is False:
            out.pop(k, None)
        elif v is True:
            out[k] = name if k == "url" else f"{name}_{k.upper()}"
        elif isinstance(v, str) and _NAME.match(v):
            out[k] = v
        else:
            bad.append(f"binding {name}: output {k} must be true, false or an environment variable name")
    if len(set(out.values())) != len(out):
        bad.append(f"binding {name}: two outputs share a name")
    if not out:
        bad.append(f"binding {name}: outputs leaves nothing to deliver")
    return out, bad


def deliver(outputs: dict[str, str], url: str, ip: str, port: int, role: str, password: str, database: str) -> dict[str, str]:
    has = {"url": url, "host": ip, "port": str(port), "user": role, "password": password, "database": database}
    return {name: has[part] for part, name in outputs.items()}
