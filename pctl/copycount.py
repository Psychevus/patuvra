"""How many copies of an app run now: its own `replicas`, or, where it has `replicas_max`, the number its load asked for (scaling.py writes it)."""
from __future__ import annotations

import safefs

STATE = "scale.json"


def limits(envc: dict) -> tuple[int, int] | None:
    """(least, most), or None for an app whose number is fixed."""
    n, most = envc.get("replicas", 1), envc.get("replicas_max")
    ok = all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 8 for x in (n, most))
    return (n, most) if ok and most > n else None


def read(ctx, app: str, env: str) -> dict:
    try:
        d = safefs.load_json(ctx.env_dir(app, env) / STATE, limit=65536)
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def copies(ctx, spec: dict) -> int | None:
    """What a loaded release is given as `_copies`: None where the number is its own `replicas`."""
    if not (lim := limits(spec.get("env_config") or {})):
        return None
    n = read(ctx, spec["app"], spec["env"]).get("copies")
    return max(lim[0], min(lim[1], n)) if isinstance(n, int) and not isinstance(n, bool) else lim[0]


def with_copies(ctx, spec: dict | None) -> dict | None:
    if spec and (n := copies(ctx, spec)):
        spec["_copies"] = n
    return spec


def now(p, spec: dict) -> int:
    """Of a release that was loaded (or is about to start)."""
    return spec.get("_copies") or p.replicas(spec.get("env_config") or {})
