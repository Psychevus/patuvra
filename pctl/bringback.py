"""An environment that serves and has lost containers, or their secret files: the watchdog starts what is missing.

What cannot be started is written down with its reason, for the doctor, and told. An app that was down for good used to look
like any other from outside: nothing says "unhealthy" of a container that is not there, and a start that failed was
reported as done every minute."""
from __future__ import annotations

import json
import re

import clock
import issues
import recovery
import registrykeep
import standalone
import succession

PASSES, AGAIN, PULL_EVERY = 2, 6 * 3600, 600      # told after two passes, a minute apart, and every six hours; seconds between pulls
_NO_VOLUME = re.compile(r'external volume "?paas\.([^."\s]{1,63})\.([^."\s]{1,63})\.([^"\s]{1,200})"? not found')       # Compose
_NO_IMAGE = re.compile(rf"No such image: {re.escape(standalone.REGISTRY)}/([^\s@]{{1,300}}@sha256:[0-9a-f]{{64}})")     # Docker, of this server's own registry


def bring_back(p, ctx, app: str, env: str, rel: str, had: int, expected: int, lost: int, down: dict) -> str:
    """What was done, in words. `down`: the environments that could not be started, kept by the caller from pass to pass."""
    key = f"{app}/{env}"
    was = down.get(key) if (down.get(key) or {}).get("release") == rel else {}
    kind, why, pulled = _start(p, ctx, app, env, rel, (was or {}).get("pulled"))
    if kind == "":
        down.pop(key, None)
        ctx.event("watchdog.revived", app=app, env=env, release=rel, had=had, expected=expected, **({"tmpfs_lost": lost} if lost else {}))
        return f"{key}: revived " + (f"{lost} container(s) whose secret files were gone" if lost else f"{expected - had} missing container(s)")
    rec = down[key] = {"release": rel, "since": (was or {}).get("since") or p.iso(), "passes": int((was or {}).get("passes") or 0) + 1,
                       "had": had, "expected": expected, "kind": kind, "why": why, "pulled": pulled}
    if rec["passes"] >= PASSES and p.once_per(ctx, app, env, f"revive-{kind}:{rel}", AGAIN):
        ctx.event(f"watchdog.revive_{kind}", app=app, env=env, release=rel, had=had, expected=expected, error=why)
    return f"{key}: not revived: {why}"


def at_start(p, ctx, app: str, env: str, rel: str, spec: dict | None, why: str) -> None:
    """What could not be started with the server. The watchdog looks for the first time three minutes later: until then the doctor did not
    speak of it, and `pctl explain` called it what serves."""
    f = ctx.state / "watchdog.json"
    state = p.read_json(f, {}) or {}
    down, key = state.setdefault("_down", {}), f"{app}/{env}"
    was = down[key] if (down.get(key) or {}).get("release") == rel else {}
    down[key] = {"release": rel, "since": was.get("since") or p.iso(), "passes": int(was.get("passes") or 0), "had": 0,
                 "expected": p.expected_containers(spec) if (spec or {}).get("compose") else 1,
                 "kind": "refused" if (spec or {}).get("violations") else "failed", "why": why, "pulled": was.get("pulled")}
    p.write_atomic(f, json.dumps(state))


def look_now(p, what: str) -> str:
    """What it waited for is here again, and somebody waits for `what`: the watchdog's next pass is now, not in a minute, and after a start of
    the server not in three. For the person: what happens."""
    if p.run(["systemctl", "is-active", "--quiet", "paas-watchdog.timer"], check=False, timeout=30).returncode != 0:
        return f"the watchdog is off here; {what} with it: pctl watchdog"
    p.run(["systemctl", "start", "--no-block", "paas-watchdog.service"], check=False, timeout=30)
    return f"the watchdog starts {what} with it now"


def anew(p, ctx, app: str, env: str, rel: str, cs: list[dict], expected: int, down: dict) -> str:
    """Docker cannot start one that is there: its network went while it was stopped (making.started), or its files are damaged. Those that
    do not run are removed and made again. Up to 0.26 each pass said "restarted", three times, and nothing ran."""
    dead = [c["Name"].lstrip("/") for c in cs if not c["State"]["Running"]]
    p.run(["docker", "rm", *dead], check=False)
    return bring_back(p, ctx, app, env, rel, len(cs) - len(dead), expected, 0, down)


def _start(p, ctx, app: str, env: str, rel: str, pulled: float | None) -> tuple[str, str, float | None]:
    """("", "", ...) when its containers were started, else ("refused" or "failed", why, ...). `pulled`: when a pull did not help last."""
    try:
        full = p.load_release(ctx, app, env, rel)
        if full["violations"]:                               # never revive what current policy refuses
            return "refused", "; ".join(full["violations"][:3]), pulled
        p.materialize_secrets(ctx, full)
        # what runs is left alone. Compose makes a container anew whose settings are not the ones in the file, and after an upgrade they often
        # are not: up to 0.26 one lost copy took the others down with it, once (R14-254)
        up = p.compose_cmd(full["project"], xdir := p.stage_release(ctx, full), "up", "-d", "--no-recreate", "--pull", "never")
        r = p.run(up, check=False, timeout=600)
        if r.returncode != 0 and not clock.within(pulled, PULL_EVERY, p.now()) and _to_be_fetched(p, full):
            pulled = p.now()
            p.run(p.compose_cmd(full["project"], xdir, "pull", "--quiet"), check=False, timeout=300)        # pinned by digest
            r = p.run(up, check=False, timeout=600)
        return ("", "", None) if r.returncode == 0 else ("failed", p.tail_text(once(p.redact(r.stderr or r.stdout or "no word from Docker")), 300), pulled)
    except Exception as e:  # noqa: BLE001 - it is written down and told; the other apps have their turn
        return "failed", f"{type(e).__name__}: {p.redact(str(e))[:300]}", pulled


def once(said: str) -> str:
    """Compose says what went wrong beside the container's name, and once more at the end."""
    lines = [x.strip() for x in said.strip().splitlines()[-20:] if x.strip()]
    return "\n".join(x for i, x in enumerate(lines) if not any(x.endswith(y) for y in lines[i + 1:]))


def _to_be_fetched(p, spec: dict) -> bool:
    """An image is gone, and there is somebody to ask. This server's own registry may be away as well (registrykeep.py starts it): a
    pull that is tried meanwhile fails, and the next one would come ten minutes later."""
    gone = [s["image"] for s in spec["compose"]["services"].values()
            if p.run(["docker", "image", "inspect", s["image"]], check=False).returncode != 0]
    return bool(gone) and (registrykeep.answers(wait=1) or not any(i.startswith(standalone.REGISTRY + "/") for i in gone))


def findings(p, ctx, apps: list[dict]) -> list[dict]:
    """For the doctor: what the watchdog's last pass could not start, as far as it still serves nothing."""
    down = (p.read_json(ctx.state / "watchdog.json", {}) or {}).get("_down") or {}
    out = []
    for a in apps:
        key, rec = f"{a['app']}/{a['env']}", down.get(f"{a['app']}/{a['env']}")
        n = len(a.get("containers") or [])
        if not rec or a.get("unknown") or rec.get("release") != a.get("release") or n >= int(rec.get("expected") or 1):
            continue
        refused, why = rec.get("kind") == "refused", str(rec["why"])
        cause, ways = _missing(p, ctx, a["app"], why)
        out.append(issues.finding(
            "high" if n else "critical", f"{key} is down and cannot be started" if not n else f"A part of {key} is gone and cannot be started",
            [f"{n} of {rec['expected']} containers since {rec['since']}; the watchdog tries every minute", why],
            [{"text": "This server's rules do not allow its release any more" if refused
              else cause or "Its image, its secrets or something it needs is not on this server", "confidence": "high" if refused or cause else "medium"}],
            [*([issues.act(f"pctl validate {a['app']}", "safe", "what this server refuses")] if refused
               else ways or [issues.act("journalctl -u paas-watchdog -n 50", "safe", "what each try said")]),
             issues.act("pctl watchdog", "changes-state", "try now, when that is mended")], subject=key))
    return out


def _missing(p, ctx, app: str, why: str) -> tuple[str, list[dict]]:
    """What is gone from this server, and what brings it back: up to R14-308 the one advice was to read the watchdog's log."""
    if m := _NO_VOLUME.search(why):
        name = "/".join(m.groups())
        return "Its volume was removed from this server", [
            issues.act(f"pctl recovery files {name} --put-back", "changes-state", "as its last backup has it"),
            issues.act(f"pctl recovery files {name} --new", "changes-state", "an empty one: only when nobody needs what was in it")]
    if m := _NO_IMAGE.search(why):
        gone = "Its image is gone from this server and from its registry"
        if pt := recovery.with_image(p, ctx, m[1]):
            return gone, [issues.act("pctl recovery images", "changes-state", f"every image that is missing, out of the backups (this one: {pt['id']})")]
        cmd, how = succession.made_again(p, ctx, app, f"{standalone.REGISTRY}/{m[1]}")
        return gone + ", and in no backup" + ("" if cmd else f": {how}"), [issues.act(cmd, "changes-state", how)] if cmd else []
    return "", []
