"""Fencing for the warm standby (docs/standby.md, "Fencing"): who may write, and what a takeover can prove.

A silent heartbeat proves that shipping stopped, not that the primary stopped writing. Two
mechanisms, each opt-in, each with what it actually guarantees:

* **The standby fences the primary itself (STONITH).** `pctl standby fence-command -- ARGV...` on the standby stores a
  command (a provider's API: power the old primary off, detach its network) and optionally a second one that checks it
  worked. `promote` runs them before anything moves and stops when they fail. Guarantee: as strong as that provider
  call. With it, a promotion does not depend on the old primary's cooperation or clock.

* **The primary fences itself when the standby says that it took over.** Always on, nothing to configure: a promoted
  standby keeps the old primary's key for one answer (TOOK_OVER), and the primary, which asks every minute and before
  it starts anything at boot, stops writing when it hears it. A primary that comes back from the dead does not serve
  its old data beside the new one. A standby that is off, unreachable or refuses the key says nothing: the primary goes
  on serving. Guarantee: none while the two cannot reach each other.

* **The primary fences itself when its lease runs out.** `pctl standby lease 600` on the primary, for a server that
  must rather stop than write beside a standby it cannot see: **a standby that is off for longer than the lease then
  stops this server too**, which is why it is off by default and not recommended. Every successful
  heartbeat renews the lease; when the primary has not renewed it for that long (measured on CLOCK_BOOTTIME, which a wall
  clock step cannot move and which keeps counting through a suspend), it stops writing: it kills the containers of its
  apps and services and turns their restart policy off, and nothing starts them again (watchdog, boot, deploy) until a
  person runs `pctl standby unfence --confirm UNFENCE` on a primary the standby answers, or, when the standby is gone for
  good, `pctl standby unfence --standby-is-gone --confirm STANDBY-IS-GONE` (which turns the lease off). The heartbeat carries the
  lease, and the standby refuses to promote before it has heard nothing for lease + LEASE_MARGIN by its own clock.
  Guarantee: a split brain lasts at most about LEASE_MARGIN past the lease while the primary's timers run. It is not
  a proof of exclusive write authority: a primary whose host freezes (a paused VM) and resumes can write until its next
  timer run notices (at most a minute), and dockerd may restart containers at daemon start before the platform looks
  (a reboot after the lease ran out without fencing). Both limits are stated in docs/standby.md.

Without the first or the third, promote says so: the standby is then a witness, not a fence, and the operator keeps the
old primary off.

State: the lease and the fenced marker live in /var/lib/paas-standby (root-only; the Bridge broker cannot write
there), never in the state tree, which travels to the standby. Up to 0.26 they were below /etc/paas, which is read-only for
every timer (ProtectSystem=full in its unit): only a person at the shell could fence a server, and a primary whose
standby had taken over went on serving.
"""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import time
from pathlib import Path
import handnote
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

LEASE_MIN, LEASE_MAX = 300, 86400
LEASE_MARGIN = 180       # the primary's timer (60 s) + killing its containers + the standby's own observation (60 s)
UNFENCE, GONE = "UNFENCE", "STANDBY-IS-GONE"
TOOK_OVER = "PAAS-STANDBY-TOOK-OVER"      # all a promoted standby still answers to the old primary's key (standby.revoke_primary)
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


def _file(ctx, name: str) -> Path:
    """Where it is: beside the state tree, or where 0.26 put it."""
    import standby
    new, old = Path(f"{ctx.state}-standby") / name, standby.key_dir(ctx) / name
    return old if not new.exists() and old.exists() else new


def lease_path(ctx) -> Path:
    return _file(ctx, "lease.json")


def fenced_path(ctx) -> Path:
    return _file(ctx, "fenced.json")


def _write(p, ctx, name: str, obj: dict) -> None:
    home = Path(f"{ctx.state}-standby")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    p.write_atomic(home / name, json.dumps(obj, indent=1), mode=0o600)


def _record(p, ctx, rec: dict) -> str | None:
    """The fence on disk; what kept it from getting there, or None. A full or read-only disk is no reason to go on writing: whoever
    calls this goes on and stops the containers all the same."""
    try:
        _write(p, ctx, "fenced.json", rec)
    except (OSError, p.PctlError) as e:
        return f"the fence could not be written down ({str(e)[:160]}): it holds until this server is started again"
    return None


def _read(path: Path) -> dict | None:
    with contextlib.suppress(OSError, ValueError):
        v = safefs.load_json(path)
        return v if isinstance(v, dict) else None
    return None


# ------------------------------------------------------------------------------------------------- the primary
def lease_seconds(conf: dict | None) -> int | None:
    v = (conf or {}).get("lease_seconds")
    return int(v) if isinstance(v, int) and LEASE_MIN <= v <= LEASE_MAX else None


def set_lease(p, ctx, seconds: int | None, ask=None) -> dict:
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
    if seconds is not None:
        return {"lease_seconds": conf["lease_seconds"],
                "note": f"the standby promotes only after hearing nothing for the lease + {LEASE_MARGIN} s. This server stops "
                        "its apps and databases when the standby has not answered for that long, also when it is only the "
                        "standby that is off; `pctl standby lease off` ends that"}
    note = "lease off: the standby is a witness, not a fence"
    if fenced(ctx) or fenced_path(ctx).exists():
        # up to 0.25 the fence stayed, and the only way out was a heartbeat from a standby that may be gone
        try:
            note += "; " + unfence(p, ctx, UNFENCE, ask)["note"]
        except FenceError as e:
            note += f". This server is still fenced: {e}"
    return {"lease_seconds": None, "note": note}


def renewed(p, ctx, now: float | None = None, sent: tuple[str, float] | None = None) -> None:
    """The lease renewed. `sent` is (boot id, CLOCK_BOOTTIME) read BEFORE the heartbeat left: the standby starts
    counting no earlier than the heartbeat landed, so the primary's lease must start no later than it was sent. 0.23
    took the time after rsync returned, which can be up to its 120 s timeout after the landing: the primary then went
    on writing for up to that long after the standby's wait (lease + LEASE_MARGIN) had already run out."""
    boot, bt = sent if sent else (_boot_id(), _boottime())
    if boot != _boot_id():
        return                                     # sent in an earlier boot: that time is not on this boot's clock
    _write(p, ctx, "lease.json", {"boot": boot, "boottime": bt, "wall": time.time() if now is None else now})


def stamp() -> tuple[str, float]:
    """(boot id, CLOCK_BOOTTIME) now: taken just before a heartbeat is sent (see renewed)."""
    return _boot_id(), _boottime()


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


# What the fence record says happened (0.24, P0 fencing review). The marker alone was "fenced" before the containers
# were even listed: a Docker that did not answer left a record that said fenced, with 0 containers, and every later
# check returned the record without looking again, so a container that dockerd or a person started afterwards wrote on.
#   requested  the decision is on disk (written first: a crash after it still stops watchdog, boot and deploy). With "stopping"
#              a hand-over is stopping things in order, and nothing is killed while its process lives (handover.py)
#   attempted  restart policies turned off and the kill sent, but whether anything still runs could not be read
#   failed     after the kill, containers of apps or services still run (their ids are in "running")
#   confirmed  Docker lists no running app or service container, read after the kill
# Every check() on a fenced server enforces again (idempotent): one `docker ps`, and the kill only when something runs.
FENCE_STATES = ("requested", "attempted", "failed", "confirmed")
FENCE_LABELS = ("paas.app", "paas.stateful")


def _ids(p, *extra) -> tuple[set[str], str | None]:
    """The ids of app and service containers (with `extra` docker ps filters), or (set(), why) when Docker did not
    answer. A listing that fails is never taken for "nothing runs"."""
    ids: set[str] = set()
    for label in FENCE_LABELS:
        try:
            r = p.run(["docker", "ps", "-aq", "--no-trunc", "--filter", f"label={label}", *extra], check=False, timeout=60)
        except Exception as e:  # noqa: BLE001 - a hung or missing docker is an unknown, not an empty list
            return set(), f"docker ps did not finish: {str(e)[:160]}"
        if getattr(r, "returncode", 1) != 0:
            return set(), f"docker ps exited {getattr(r, 'returncode', '?')}: {(getattr(r, 'stderr', '') or '')[-160:]}"
        ids |= set((getattr(r, "stdout", "") or "").split())
    return ids, None


def _restart_policies(p, ids, wait: int = 120) -> tuple[dict[str, str], str | None]:
    """{container: its restart policy} of those among `ids` whose policy is not "no", read back from Docker, or ({}, why)
    when Docker did not answer. A container that is gone since the listing needs no policy."""
    try:
        r = p.run(["docker", "inspect", "--type", "container", "-f", "{{.Id}} {{.HostConfig.RestartPolicy.Name}}",
                   *sorted(ids)], check=False, timeout=wait)
    except Exception as e:  # noqa: BLE001 - unanswered: not known to be off
        return {}, f"docker inspect did not finish: {str(e)[:160]}"
    out = getattr(r, "stdout", "") or ""
    seen, left = set(), {}
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        seen.add(parts[0])
        if (parts[1] if len(parts) > 1 else "") not in ("no", ""):
            left[parts[0]] = parts[1]
    if getattr(r, "returncode", 1) != 0:
        err = (getattr(r, "stderr", "") or "").lower()
        if any(i not in seen for i in ids) and "no such" not in err:     # removed since the listing is fine
            return {}, f"docker inspect exited {getattr(r, 'returncode', '?')}: {err[-160:]}"
    return left, None


def _start_again_by_themselves(p, policies: dict) -> list[str]:
    """The fence took the restart policy of every container; the one who lifts it gives them back. Those that are here and
    did not get theirs. Without it nothing would start them after a crash or a restart of Docker, for as long as they live."""
    for name in sorted(set(policies.values())):
        with contextlib.suppress(p.PctlError, OSError, subprocess.SubprocessError):     # what counts is what is read back
            p.run(["docker", "update", "--restart", name, *sorted(i for i, n in policies.items() if n == name)], check=False, timeout=120)
    here, err = _ids(p)
    if err:
        return sorted(policies)
    mine = here & set(policies)
    got, err = _restart_policies(p, mine) if mine else ({}, None)
    return sorted(mine if err else mine - set(got))


TUNNEL = "paas-tunnel.service"


def _close_tunnel(p) -> bool:
    """This server's connection to its Cloudflare Tunnel. The server that took over connects with the same token, and the
    provider shares the visitors out between the two: every second one would get an error from a server that runs no app."""
    r = p.run(["systemctl", "show", "-p", "ActiveState", "--value", TUNNEL], check=False, timeout=15)
    if (r.stdout or "").strip() not in ("active", "activating", "reloading"):
        return False
    p.run(["systemctl", "stop", TUNNEL], check=False, timeout=60)
    return True


def hold(p, ctx, why: str) -> dict:
    """The fence of a server that hands over (handover.py): written down before anything stops, so nothing new starts from here on, and
    what runs is not killed: it is being stopped in order, by this process, for as long as it lives."""
    rec = {"at": p.iso(), "why": why, "cause": "hand-over", "state": "requested",
           "stopping": {"boot": _boot_id(), "pid": os.getpid(), "born": _born(os.getpid())}}
    if lost := _record(p, ctx, rec):
        raise FenceError(lost)
    return rec


def _born(pid: int) -> str | None:
    """When this process began, in the kernel's own count: a number that is used again is another process."""
    with contextlib.suppress(OSError, ValueError, IndexError):
        return safefs.read_text(Path(f"/proc/{int(pid)}/stat")).rpartition(")")[2].split()[19]
    return None


def _by_hand_over(p, ctx, rec: dict | None) -> str | None:
    """Where a hand-over stands that has not given its word yet: "runs", or "over" when its process is gone (a power cut, a kill). Then
    the other server was never told, for the word is written down before it leaves: this one goes on as the primary, and whoever asked
    may start what was stopped. None: this fence is no such one, and holds."""
    home = Path(f"{ctx.state}-standby")
    if (rec or {}).get("cause") != "hand-over" or (handnote.record(home) or {}).get("state") != "stopping":
        return None
    s = rec.get("stopping") or {}
    if s.get("born") and s.get("boot") == _boot_id() and _born(s.get("pid") or 0) == s["born"]:
        return "runs"
    lift(p, ctx)
    (home / handnote.RECORD).unlink(missing_ok=True)
    ctx.event("standby.hand_over_failed", why="it was cut off before the standby was told; this server goes on serving")
    return "over"


def enforce(p, ctx, why: str, cause: str = "lease") -> dict:
    """Stop writing now, and say what is known afterwards: every app and service container is killed (no grace: a
    grace period is time to write) and its restart policy turned off, so that dockerd does not bring it back; then
    Docker is asked again what runs. Idempotent: run again by every check while the server is fenced."""
    prev = fenced(ctx)
    rec = dict(prev or {"at": p.iso(), "why": why, "cause": cause})
    if cause == "took-over" and rec.get("cause") != cause:      # fenced by the lease, and now it is known: no longer "may have"
        rec.update(why=why, cause=cause)
    if not prev:
        rec["state"] = "requested"
        _record(p, ctx, rec)                        # the decision first: whatever happens next, nothing starts again
    with contextlib.suppress(p.PctlError, OSError, subprocess.SubprocessError):          # each time: a restart of the server starts it
        if _close_tunnel(p):
            rec["tunnel"] = "stopped"
    every, err = _ids(p)
    killed = 0
    live: set[str] = set()
    restartable: dict[str, str] = {}
    if not err:
        if every:
            had, _ = _restart_policies(p, every, 15)      # what runs writes on meanwhile: not long
            if had:                              # kept before they go: unfence() gives them back
                rec["restart_policies"] = {**(rec.get("restart_policies") or {}), **had}
                _record(p, ctx, rec)
            with contextlib.suppress(Exception):     # what counts is the policy read back below, not this exit code
                p.run(["docker", "update", "--restart", "no", *sorted(every)], check=False, timeout=120)
            restartable, perr = _restart_policies(p, every)
            if perr:
                err = perr
        running, err1 = _ids(p, "--filter", "status=running")
        restarting, err2 = _ids(p, "--filter", "status=restarting")
        err = err or err1 or err2
        live = running | restarting
        if not (err1 or err2) and live:
            killed = len(live)
            try:
                p.run(["docker", "kill", *sorted(live)], check=False, timeout=120)
            except Exception:  # noqa: BLE001
                pass
            left, err1 = _ids(p, "--filter", "status=running")
            left2, err2 = _ids(p, "--filter", "status=restarting")
            err = err or err1 or err2
            live = left | left2
    if not err and restartable:
        # R11-62 (independent review of 0.24.0): the update failed, the kill worked and 0.24 said "confirmed"; a
        # dockerd restart then started the containers again. Nothing runs now, but nothing keeps them stopped
        err = (f"the restart policy of {len(restartable)} container(s) is not 'no' after `docker update` (read back): "
               "dockerd may start them again")
        rec["restart_policy_left"] = sorted(restartable)[:50]
    else:
        rec.pop("restart_policy_left", None)
    if err and not live:
        state, rec["error"] = "attempted", err
        rec.pop("running", None)
    elif live:
        state, rec["running"] = "failed", sorted(live)[:50]
        if err:
            rec["error"] = err
        else:
            rec.pop("error", None)
    else:
        state = "confirmed"
        rec.pop("error", None)
        rec.pop("running", None)
        rec.setdefault("confirmed_at", p.iso())
    was = (prev or {}).get("state")
    rec["state"], rec["checked"] = state, p.iso()
    rec["attempts"] = int((prev or {}).get("attempts") or 0) + 1
    if state != "confirmed":
        rec.pop("confirmed_at", None)
    if lost := _record(p, ctx, rec):
        rec.setdefault("error", lost)
        if state == "confirmed":                # nothing runs, but nothing remembers that nothing may
            rec["state"] = state = "attempted"
    if killed or state != was and not lost:
        if state == "confirmed":                # a planned hand-over says itself what became of it (handover.py)
            if rec.get("cause") != "hand-over":
                ctx.event("standby.fenced", why=rec.get("why"), containers=len(every), killed=killed, state=state)
        else:
            ctx.event("standby.fence_unconfirmed", why=rec.get("why"), state=state,
                      detail=(rec.get("error") or f"{len(rec.get('running') or [])} container(s) still run")[:200])
    return rec


def taken_over(p, ctx) -> dict:
    """The standby answered that it was promoted: this server's data is the older copy from now on, lease or not."""
    return enforce(p, ctx, "the standby answered that it took over", "took-over")


def fence_self(p, ctx, why: str) -> dict:
    """The primary stops its own writes (see enforce()); {"fenced": True, "state", "containers"}."""
    rec = enforce(p, ctx, why)
    return {"fenced": True, "why": rec.get("why"), "state": rec["state"], "containers": len(rec.get("running") or [])
            if rec["state"] == "failed" else None, "error": rec.get("error")}


def check(p, ctx) -> dict | None:
    """The primary's lease, enforced: called after every ship and at the start of every watchdog and boot run. Returns
    the fenced record when this server must not write, else None. A server that is fenced is fenced again each time
    (a container that dockerd or a person started since is killed), so the record never says more than was seen."""
    if fenced(ctx) or fenced_path(ctx).exists():
        rec = fenced(ctx)
        by = _by_hand_over(p, ctx, rec)
        if by == "runs":
            return rec                              # nothing starts, and nothing is killed: it is stopped in order
        if by is None:
            return enforce(p, ctx, (rec or {}).get("why") or "fence record unreadable")
    st = lease_state(ctx)
    if st.get("on") and not st.get("valid"):
        return enforce(p, ctx, st.get("why") or "lease expired")
    return None


def unfence(p, ctx, confirm: str, ship=None, gone: bool = False) -> dict:
    """A person lifts the fence: on a primary whose standby takes a heartbeat now, or, with `gone`, on one whose standby
    does not answer at all and never will (its own typed word; the lease goes off, or it would fence again within the
    minute). Never on one whose standby answers that it took over: that is no longer a question."""
    want = GONE if gone else UNFENCE
    if confirm != want:
        raise FenceError(f"type {want} to confirm (--confirm {want})")
    if not fenced_path(ctx).exists() and lease_state(ctx).get("valid", True):
        return {"fenced": False, "note": "not fenced"}
    if (fenced(ctx) or {}).get("cause") == "hand-over":
        raise FenceError("this server handed over to its standby, which may take over with what it was told: pctl standby hand-over --undo")
    import standby
    r = (ship or (lambda: standby.beat(p, ctx)))()
    if r.get("took_over"):
        raise FenceError("the standby answers that it took over: it serves now, and this server's data is the older copy. "
                         "The fence stays while that server is up (docs/standby.md, \"After a takeover\")")
    if not r.get("heartbeat") and not gone:
        raise FenceError("the standby did not accept a heartbeat: it may have been promoted. The fence stays; check "
                         "`pctl standby status` on the standby before anything else. When that server is gone for good and "
                         f"was not promoted: pctl standby unfence --standby-is-gone --confirm {GONE}")
    if gone and not r.get("heartbeat"):
        no_lease(p, ctx)
    else:
        renewed(p, ctx)
    left = lift(p, ctx)
    ctx.event("standby.unfenced", standby="gone" if gone and not r.get("heartbeat") else "answers")
    return {"fenced": False, "note": "the fence is lifted: `pctl boot` starts the apps and services again"
            + (f"; {len(left)} container(s) did not get their restart policy back (docker update --restart unless-stopped "
               + " ".join(i[:12] for i in left) + ")" if left else "")
            + ("; the lease is off (pctl standby pair HOST pairs another standby)" if gone and not r.get("heartbeat") else "")}


def no_lease(p, ctx) -> None:
    """Nobody is there any more to renew it."""
    import standby
    conf = standby.load_conf(ctx) or {}
    if conf.pop("lease_seconds", None) is not None:
        p.write_atomic(standby.conf_path(ctx), json.dumps(conf, indent=1))


def lift(p, ctx) -> list[str]:
    """The fence goes, whoever decided it: the restart policies and the tunnel as they were. Those without theirs."""
    left = _start_again_by_themselves(p, (fenced(ctx) or {}).get("restart_policies") or {})
    if (fenced(ctx) or {}).get("tunnel"):
        p.run(["systemctl", "start", TUNNEL], check=False, timeout=60)
    while fenced_path(ctx).exists():                # here, and where 0.26 put it
        fenced_path(ctx).unlink()
    return left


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
    return {"fence": rec, **({"note": f"{NO_CHECK}: a takeover stops at it until --check names a command that reads whether "
                                      "the old primary is off"} if not check_cmd else {})}


NO_CHECK = "the fence command has no check, so its success says only that the request was taken"
CHECK_EVERY, CHECK_FOR = 5, 180      # a provider takes a while to power a server off: its check is asked again for this long


def _ran(what: str, argv: list[str]) -> dict:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=FENCE_TIMEOUT, env={
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
    except (OSError, subprocess.TimeoutExpired) as e:
        raise FenceError(f"the fence {what} could not finish: {e}") from e
    return {"exit": r.returncode, "output": ((r.stdout or "") + (r.stderr or "")).strip()[-300:]}


def fence_other(p, ctx, conf: dict | None = None) -> dict:
    """Run the stored fence command (and its check). Raises FenceError unless both exit 0. The check is asked again until it
    says yes or CHECK_FOR is over: right after the request most providers still show the server as running.

    {"fenced": True, "outcome": "confirmed" | "unconfirmed"}: "confirmed" only when a separate check command ran after
    the fence command and exited 0 (the postcondition was read); a fence command alone that exits 0 said it sent the
    request, which is "unconfirmed" (0.23 reported both as "stonith"). The commands must be idempotent: an
    interrupted promotion runs them again."""
    conf = conf or fence_conf(ctx)
    if not conf:
        raise FenceError("no fence command is set here (pctl standby fence-command -- ARGV...)")
    out = {"command": _ran("command", conf["command"])}
    if out["command"]["exit"] != 0:
        raise FenceError(f"the fence command exited {out['command']['exit']}: {out['command']['output'][-200:]}")
    if conf.get("check"):
        t0, asked = time.monotonic(), 1
        while (got := _ran("check", conf["check"]))["exit"] != 0:
            if time.monotonic() - t0 + CHECK_EVERY > CHECK_FOR:
                raise FenceError(f"the fence check exited {got['exit']}, asked {asked} time(s) in {round(time.monotonic() - t0)} s: "
                                 + got["output"][-200:])
            time.sleep(CHECK_EVERY)
            asked += 1
        out["check"] = {**got, "asked": asked}
    return {"fenced": True, "outcome": "confirmed" if conf.get("check") else "unconfirmed", **out}


def outcome_level(outcome: str | None, configured: str) -> str:
    """What a promotion may say about the old primary, from what its fence step saw (never from the configuration
    alone): stonith (confirmed by the check), stonith-unconfirmed (the command exited 0, nothing checked it),
    stonith-failed (it failed and the promotion was forced past it), else the configured lease or none."""
    return {"confirmed": "stonith", "unconfirmed": "stonith-unconfirmed", "failed": "stonith-failed"}.get(
        outcome or "", configured if configured != "stonith" else "stonith-unconfirmed")


def required_silence(hb: dict | None, stale: int) -> int:
    """How long the standby must have heard nothing before it may promote: the primary's lease plus the margin when
    the primary advertises one, otherwise the plain witness rule."""
    secs = lease_seconds({"lease_seconds": (hb or {}).get("lease_seconds")})
    return max(stale, secs + LEASE_MARGIN) if secs else stale


def proves_nothing(ctx, etc: Path | None = None) -> str | None:
    """Why the stored fence command could never confirm a fence, else None. Known before anything is asked of a provider: a
    takeover that will stop at it says so first, and powers nobody off for nothing."""
    conf = fence_conf(ctx, etc)
    return NO_CHECK if conf and not conf.get("check") else None


def level(ctx, hb: dict | None, etc: Path | None = None) -> str:
    if fence_conf(ctx, etc):
        return "stonith"
    if lease_seconds({"lease_seconds": (hb or {}).get("lease_seconds")}):
        return "lease"
    return "none"
