"""Fencing for the warm standby (docs/standby.md, "Fencing"): who may write, and what a takeover can prove.

A silent heartbeat proves that shipping stopped, not that the primary stopped writing (Review #8, R8-10). Two
mechanisms, each opt-in, each with what it actually guarantees:

* **The standby fences the primary itself (STONITH).** `pctl standby fence-command -- ARGV...` on the standby stores a
  command (a provider's API: power the old primary off, detach its network) and optionally a second one that checks it
  worked. `promote` runs them before anything moves and stops when they fail. Guarantee: as strong as that provider
  call. With it, a promotion does not depend on the old primary's cooperation or clock.

* **The primary fences itself when its lease runs out.** `pctl standby lease 600` on the primary: every successful
  heartbeat renews a lease; when the primary has not renewed it for that long (measured on CLOCK_BOOTTIME, which a wall
  clock step cannot move and which keeps counting through a suspend), it stops writing: it kills the containers of its
  apps and services and turns their restart policy off, and nothing starts them again (watchdog, boot, deploy) until a
  person runs `pctl standby unfence --confirm UNFENCE` on a primary that can ship again. The heartbeat carries the
  lease, and the standby refuses to promote before it has heard nothing for lease + LEASE_MARGIN by its own clock.
  Guarantee: a split brain lasts at most about LEASE_MARGIN past the lease while the primary's timers run. It is not
  a proof of exclusive write authority: a primary whose host freezes (a paused VM) and resumes can write until its next
  timer run notices (at most a minute), and dockerd may restart containers at daemon start before the platform looks
  (a reboot after the lease ran out without fencing). Both limits are stated in docs/standby.md.

Without either, promote says so: the standby is then a witness, not a fence, and the operator keeps the old primary off.

State: the lease and the fenced marker live in /etc/paas/keys/standby (root-only; the Bridge broker cannot write
there), never in the state tree.
"""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import time
from pathlib import Path
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

LEASE_MIN, LEASE_MAX = 300, 86400
LEASE_MARGIN = 180       # the primary's timer (60 s) + killing its containers + the standby's own observation (60 s)
UNFENCE = "UNFENCE"
FENCE_TIMEOUT = 180


class FenceError(Exception):
    pass


def _boot_id() -> str:
    with contextlib.suppress(OSError):
        return safefs.read_text(Path("/proc/sys/kernel/random/boot_id")).strip()
    return ""


def _boottime() -> float:
    with contextlib.suppress(AttributeError, OSError):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def _dir(ctx) -> Path:
    import standby
    return standby.key_dir(ctx)


def lease_path(ctx) -> Path:
    return _dir(ctx) / "lease.json"


def fenced_path(ctx) -> Path:
    return _dir(ctx) / "fenced.json"


def _write(p, path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    p.write_atomic(path, json.dumps(obj, indent=1), mode=0o600)


def _read(path: Path) -> dict | None:
    with contextlib.suppress(OSError, ValueError):
        v = safefs.load_json(path)
        return v if isinstance(v, dict) else None
    return None


# ------------------------------------------------------------------------------------------------- the primary
def lease_seconds(conf: dict | None) -> int | None:
    v = (conf or {}).get("lease_seconds")
    return int(v) if isinstance(v, int) and LEASE_MIN <= v <= LEASE_MAX else None


def set_lease(p, ctx, seconds: int | None) -> dict:
    import standby
    conf = standby.load_conf(ctx)
    if not conf:
        raise FenceError("no standby paired (pctl standby pair HOST)")
    if seconds is not None and not (LEASE_MIN <= int(seconds) <= LEASE_MAX):
        raise FenceError(f"a lease is between {LEASE_MIN} and {LEASE_MAX} seconds")
    if seconds is None:
        conf.pop("lease_seconds", None)
    else:
        conf["lease_seconds"] = int(seconds)
    p.write_atomic(standby.conf_path(ctx), json.dumps(conf, indent=1))
    if seconds is not None:
        renewed(p, ctx)                       # starts from now, not from a renewal days ago
    return {"lease_seconds": conf.get("lease_seconds"),
            "note": ("the standby promotes only after hearing nothing for the lease + "
                     f"{LEASE_MARGIN} s; this server stops its apps and services when it could not renew for the lease")
            if seconds else "lease off: the standby is a witness, not a fence"}


def renewed(p, ctx, now: float | None = None) -> None:
    _write(p, lease_path(ctx), {"boot": _boot_id(), "boottime": _boottime(), "wall": time.time() if now is None else now})


def lease_state(ctx, conf: dict | None = None) -> dict:
    """{"on": bool, "seconds", "valid": bool, "age": seconds since renewal or None, "why"}."""
    import standby
    conf = standby.load_conf(ctx) if conf is None else conf
    secs = lease_seconds(conf)
    if not secs:
        return {"on": False}
    rec = _read(lease_path(ctx))
    if not rec:
        return {"on": True, "seconds": secs, "valid": False, "age": None, "why": "never renewed"}
    if rec.get("boot") != _boot_id() or not isinstance(rec.get("boottime"), (int, float)):
        # renewed in an earlier boot: how long this server was down is not known by a clock it can trust
        return {"on": True, "seconds": secs, "valid": False, "age": None,
                "why": "renewed before this server last started; renew it first (a heartbeat the standby accepts)"}
    age = _boottime() - float(rec["boottime"])
    return {"on": True, "seconds": secs, "valid": age <= secs, "age": round(age, 1),
            "why": None if age <= secs else f"not renewed for {round(age)} s (lease {secs} s)"}


def fenced(ctx) -> dict | None:
    return _read(fenced_path(ctx))


def fence_self(p, ctx, why: str) -> dict:
    """Stop writing now: every app and service container is killed (no grace: a grace period is time to write) and
    its restart policy turned off, so that dockerd does not bring it back either. Idempotent."""
    _write(p, fenced_path(ctx), {**(fenced(ctx) or {"at": p.iso(), "why": why}), "checked": p.iso()})
    ids: set[str] = set()
    for label in ("paas.app", "paas.stateful"):
        r = p.run(["docker", "ps", "-aq", "--no-trunc", "--filter", f"label={label}"], check=False)
        ids |= set((getattr(r, "stdout", "") or "").split())
    ids = sorted(ids)
    if ids:
        p.run(["docker", "update", "--restart", "no", *ids], check=False, timeout=120)
        p.run(["docker", "kill", *ids], check=False, timeout=120)
    ctx.event("standby.fenced", why=why, containers=len(ids))
    return {"fenced": True, "why": why, "containers": len(ids)}


def check(p, ctx) -> dict | None:
    """The primary's lease, enforced: called after every ship and at the start of every watchdog and boot run. Returns
    the fenced record when this server must not write, else None."""
    cur = fenced(ctx)
    if cur:
        return cur
    st = lease_state(ctx)
    if st.get("on") and not st.get("valid"):
        fence_self(p, ctx, st.get("why") or "lease expired")
        return fenced(ctx)
    return None


def unfence(p, ctx, confirm: str, ship=None) -> dict:
    """A person lifts the fence, only on a primary the standby still accepts: one heartbeat must ship now (a standby
    that was promoted has revoked this server's key, so the ship fails and the fence stays)."""
    if confirm != UNFENCE:
        raise FenceError(f"type {UNFENCE} to confirm (--confirm {UNFENCE})")
    if not fenced(ctx) and lease_state(ctx).get("valid", True):
        return {"fenced": False, "note": "not fenced"}
    import standby
    r = (ship or (lambda: standby.ship(p, ctx, force=False)))()
    if not r.get("heartbeat"):
        raise FenceError("the standby did not accept a heartbeat: it may have been promoted. The fence stays; check "
                         "`pctl standby status` on the standby before anything else")
    renewed(p, ctx)
    with contextlib.suppress(FileNotFoundError):
        fenced_path(ctx).unlink()
    ctx.event("standby.unfenced")
    return {"fenced": False, "note": "the fence is lifted: `pctl boot` starts the apps and services again"}


# ------------------------------------------------------------------------------------------------- the standby
def fence_conf_path(ctx, etc: Path | None = None) -> Path | None:
    import standby
    if etc is None and not getattr(ctx, "p", None):
        return None
    return (Path(etc) if etc else standby.etc_dir(ctx)) / "standby-fence.json"


def fence_conf(ctx, etc: Path | None = None) -> dict | None:
    path = fence_conf_path(ctx, etc)
    rec = _read(path) if path else None
    if rec and isinstance(rec.get("command"), list) and rec["command"] and all(isinstance(x, str) for x in rec["command"]):
        return rec
    return None


def set_fence_command(p, ctx, command: list[str], check_cmd: list[str] | None = None) -> dict:
    if fence_conf_path(ctx) is None:
        raise FenceError("no platform configuration here")
    if not command:
        with contextlib.suppress(FileNotFoundError):
            fence_conf_path(ctx).unlink()
        return {"fence": None}
    if not command[0].startswith("/") or not os.access(command[0], os.X_OK):
        raise FenceError(f"{command[0]}: the fence command must be an executable given by its absolute path")
    if check_cmd and (not check_cmd[0].startswith("/") or not os.access(check_cmd[0], os.X_OK)):
        raise FenceError(f"{check_cmd[0]}: the check command must be an executable given by its absolute path")
    rec = {"command": list(command), "check": list(check_cmd or []) or None}
    p.write_atomic(fence_conf_path(ctx), json.dumps(rec, indent=1), mode=0o600)
    return {"fence": rec}


def fence_other(p, ctx, conf: dict | None = None) -> dict:
    """Run the stored fence command (and its check). Raises FenceError unless both exit 0."""
    conf = conf or fence_conf(ctx)
    if not conf:
        raise FenceError("no fence command is set here (pctl standby fence-command -- ARGV...)")
    out = {}
    for what in ("command", "check"):
        argv = conf.get(what)
        if not argv:
            continue
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=FENCE_TIMEOUT, env={
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
        except (OSError, subprocess.TimeoutExpired) as e:
            raise FenceError(f"the fence {what} could not finish: {e}") from e
        out[what] = {"exit": r.returncode, "output": ((r.stdout or "") + (r.stderr or ""))[-300:]}
        if r.returncode != 0:
            raise FenceError(f"the fence {what} exited {r.returncode}: {out[what]['output'][-200:]}")
    return {"fenced": True, **out}


def required_silence(hb: dict | None, stale: int) -> int:
    """How long the standby must have heard nothing before it may promote: the primary's lease plus the margin when
    the primary advertises one, otherwise the plain witness rule."""
    secs = lease_seconds({"lease_seconds": (hb or {}).get("lease_seconds")})
    return max(stale, secs + LEASE_MARGIN) if secs else stale


def level(ctx, hb: dict | None, etc: Path | None = None) -> str:
    if fence_conf(ctx, etc):
        return "stonith"
    if lease_seconds({"lease_seconds": (hb or {}).get("lease_seconds")}):
        return "lease"
    return "none"
