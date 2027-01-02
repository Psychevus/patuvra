"""What a warm standby has to look after beside the copying (standby.py): that each database really moves, that the primary is
still heard from, and what a promotion needs to know of the other server. Only the standby can see that its primary went
silent, and only it can see that a database stands still: both are said here, in the status, by the doctor and once to
the owner.

    engines.json    of each recovering engine: the base it was built from, where it stands and since when (this server's
                    CLOCK_BOOTTIME, as in standby.observe)
    told.json       that the silence of the primary was told, until it is heard from again
    images.json     the images that could not be pulled here ahead of a takeover, and when that was tried
    role.json       in the state tree, for Bridge: what root last saw of all this (this directory is root's alone)
    facts/          shipped by the primary every 15 minutes: the numbers of the platform's users, its switched-on units,
                    the labels of its volumes, its granted directories, and what is not copied (succession.py)"""
from __future__ import annotations

import contextlib
import json
import os
import tomllib
import urllib.parse
from pathlib import Path

import fetching
import handnote
import issues
import safefs
import succession
from standbyrole import ROLE, SILENT, in_short, stopped_path

STANDING = 900          # an engine that has something to replay and did not move for this long is told, or built anew
RETRY = 3600            # an image that could not be pulled is tried again after this long
TRIES = 5               # starts without an answer before a newer base is tried
TIMER = "paas-standby-warm.timer"
SENTRIES = ("paas-watchdog.timer", "paas-audit.timer")     # the messages that did not arrive are sent again, and the doctor's findings sent at all


# ------------------------------------------------------------------------------------------ primary: what travels beside the data
def facts(p, ctx, volumes: list[str]) -> dict:
    """What a promotion has to know of this server and no file says: as in a recovery point (recovery.make_point)."""
    import backuprun
    left = [f"{app}: the volume {v} is in no backup and is not copied here ([backup] volumes in its paas.toml)"
            for app, vols in backuprun.not_backed_up(p, ctx).items() for v in vols]
    return {"v": 1, "ts": p.iso(), "ids": succession.ids(), "units": succession.units(p), "remap_base": succession.remap(ctx),
            "files": {"volumes": succession.volume_labels(p, volumes), "host_dirs": p.host_dir_paths(ctx)}, "images": succession.images(p, ctx),
            "not_copied": left}


def write_facts(p, ctx, folder: Path, volumes: list[str]) -> None:
    p.ensure_dir(folder, 0o700)
    p.write_atomic(folder / "facts.json", json.dumps(facts(p, ctx, volumes), indent=1))


def last_release(p, ctx) -> float:
    """When a release here last began to serve."""
    at = 0.0
    for app, env in p.all_active(ctx):
        with contextlib.suppress(OSError):
            at = max(at, (ctx.env_dir(app, env) / "active.json").stat().st_mtime)
    return at


def dir_stream(path: str) -> str:
    """The name a granted directory travels under: one folder, whatever the path."""
    return "hostdirs/" + urllib.parse.quote(path, safe="")


def dir_of(name: str) -> str:
    return urllib.parse.unquote(name)


def shipped_facts(incoming: Path) -> dict:
    """{} from a primary before 0.27, which said none of it."""
    with contextlib.suppress(OSError, ValueError):
        f = safefs.load_json(incoming / "facts" / "facts.json")
        if isinstance(f, dict):
            return f
    return {}


# ------------------------------------------------------------------------------------------ standby: does each database move?
def segment(lsn: str | None) -> int | None:
    """The WAL segment a position lies in, counted as pitr.seg_number counts names (segments of 16 MiB)."""
    with contextlib.suppress(ValueError, AttributeError):
        hi, lo = lsn.split("/")
        return (int(hi, 16) << 8) | (int(lo, 16) >> 24)
    return None


class Engines:
    """engines.json: what is known of each recovering engine from one minute to the next."""

    def __init__(self, p, home: Path, clock: tuple[str, float]) -> None:
        self.p, self.path, (self.boot, self.now) = p, home / "engines.json", clock
        self.all: dict = {}
        with contextlib.suppress(OSError, ValueError):
            got = safefs.load_json(self.path)
            self.all = {k: v for k, v in got.items() if isinstance(v, dict)} if isinstance(got, dict) else {}

    def of(self, name: str) -> dict:
        return self.all.setdefault(name, {})

    def built(self, name: str, base: str) -> None:
        self.all[name] = {"base": base, "built": self.p.iso(), "boot": self.boot, "since": self.now, "lsn": None, "starts": 0}

    def started(self, name: str) -> None:
        rec = self.of(name)
        rec["starts"] = int(rec.get("starts") or 0) + 1

    def seen(self, name: str, r: dict) -> None:
        """Where it stands now; the clock starts again when it moved, or when this server was started again."""
        rec, lsn = self.of(name), r.get("lsn")
        if lsn:
            rec["starts"] = 0
        if rec.get("boot") != self.boot or not isinstance(rec.get("since"), (int, float)) or (lsn and lsn != rec.get("lsn")):
            rec.update(boot=self.boot, since=self.now)
        if lsn:
            rec["lsn"] = lsn
        rec.update({k: r[k] for k in ("system", "timeline") if r.get(k)})

    def said(self, name: str, last: dict) -> None:
        """What kept the last run from an engine that follows: the status would only see that there is none."""
        self.of(name).pop("said", None)
        if last["state"] in ("waiting", "failed"):
            self.of(name)["said"] = f"{last['state']}: {last['why']}"

    def stands(self, name: str) -> int:
        rec = self.of(name)
        return max(0, round(self.now - rec["since"])) if rec.get("boot") == self.boot and isinstance(rec.get("since"), (int, float)) else 0

    def save(self, names) -> None:
        self.p.write_atomic(self.path, json.dumps({k: v for k, v in self.all.items() if k in names}, indent=1), mode=0o600)


def strays(r: dict, wal: Path) -> str | None:
    """Why the engine that stands as `r` says is no copy of the database the primary has now (`wal`: what arrived of that one's
    archive), else None. Such an engine replays nothing of the new one, waits for ever, and says of itself that all is well: up
    to 0.26 a takeover brought back the database from before a restore, and no status said so beforehand."""
    import pitr
    system, at = r.get("system"), segment(r.get("lsn"))
    if not system:
        return None                                    # never asked, or by a version that did not ask
    if not (have := pitr.bases(str(wal))):
        return "the primary has no base backup of it now: the database was restored or made anew there"
    if str(pitr.system_of(str(wal)) or system) != str(system):
        return "the primary has another database under this name now: it was restored or made anew there"
    begins = str(have[-1].get("start_wal") or "")      # its first eight digits are the timeline: every recovery begins one
    if r.get("timeline") and pitr.WAL_RE.match(begins) and int(begins[:8], 16) != r["timeline"]:
        return "the primary's database was put back from its archive, and goes on from there on a line of its own"
    last = max((pitr.seg_number(n) for n, _, _ in pitr.segments(str(wal))), default=at)
    if at is not None and at > last + 1:
        return "it is ahead of all that the primary has archived: the database was put back in time there"
    return None


def outdated(rec: dict, stands: int, newest: dict | None, strayed: str | None = None) -> str | None:
    """Why this engine has to be built again from the newest base, else None. The archive it replays keeps what the primary
    keeps: a standby that was off for longer than that asks for a segment nobody has any more, and stands for ever; only
    from a base newer than its own, and only when it stands. A copy of another database at once, but never from the same base twice."""
    import pitr
    if strayed and newest and str(newest.get("id") or "") != str(rec.get("base") or ""):
        return strayed
    if not newest or str(newest.get("id") or "") <= str(rec.get("base") or "") or stands < STANDING:
        return None
    at, begins = segment(rec.get("lsn")), str(newest.get("start_wal") or "")
    if int(rec.get("starts") or 0) >= TRIES:
        return f"it was started {rec['starts']} times and never answered"
    if at is not None and pitr.WAL_RE.match(begins) and at < pitr.seg_number(begins):
        return f"it stands at {rec['lsn']} for {stands // 60} minutes, and what comes next is no longer in the archive"
    return None


def waiting(names, lsn: str | None) -> int:
    """How many whole segments are here that the engine has not replayed."""
    import pitr
    at = segment(lsn)
    return 0 if at is None else len({n[8:24] for n in names
                                       if pitr.WAL_RE.match(n) and ".partial" not in n and pitr.seg_number(n) >= at})


# ------------------------------------------------------------------------------------------ standby: is the primary heard from?
def primarys_address(incoming: Path | None = None) -> dict:
    """A standby with no address of its own tells whom the primary tells: the owner set it once, over there, in
    platform.toml or in Bridge (kept encrypted; its key travels with it). {} on every other server."""
    import integrations as ig
    import notify
    import standby
    incoming = incoming or standby.INCOMING
    if ig.in_broker() or not standby.waiting(incoming):
        return {}
    conf, etc = {}, incoming / "etc"
    with contextlib.suppress(OSError, ValueError):                  # TOMLDecodeError is a ValueError
        conf = tomllib.loads(safefs.read_text(etc / "platform.toml")).get("platform") or {}
    own = notify.settings(conf, "the primary's settings")
    if own.get("notify_url"):
        return own
    got = ig.opened(etc / "integrations" / "notify.age", etc / "keys" / ig.KEY_NAME) or {}
    return {**notify.settings({f"notify_{k}": got.get(k) for k in ("url", "format", "second_url", "second_format")}, "the primary's settings"), **own}


def watch_primary(p, ctx, incoming: Path, age: float | None) -> None:
    """Told once when it went silent, and once when it is back. A primary that is down tells nobody itself."""
    import standby
    f = incoming.parent / "told.json"
    told = p.read_json(f, {}) or {}
    hb = standby.heartbeat(incoming) or {}
    if age is None or bool(told.get("silent")) == (age >= SILENT) or hb.get("ended") or handnote.given(hb):
        return
    if age >= SILENT:
        ctx.event("standby.primary_silent", detail=f"nothing heard from it for {round(age / 60)} minutes; if it is down, this server can take "
                  "over: pctl standby promote --plan")
    else:
        ctx.event("standby.primary_back", detail="it is heard from again")
    p.write_atomic(f, json.dumps({"silent": age >= SILENT, "at": p.iso()}), mode=0o600)


# ------------------------------------------------------------------------------------------ standby: the images, ahead of time
def fetch_images(p, incoming: Path, now: float) -> list[str]:
    """What the primary runs is pulled here now, not in the hour in which its registry may be what is down. Not what its own
    registry holds: that is copied, and started by the takeover. One that cannot be had is tried again after an hour."""
    f = incoming.parent / "images.json"
    was, out, got, silent = p.read_json(f, {}) or {}, {}, [], set()
    env = {**os.environ, "DOCKER_CONFIG": str(incoming / "etc" / "docker")}            # the primary's sign-ins to its registries
    for img in shipped_facts(incoming).get("images") or []:
        if not isinstance(img, str) or img.startswith(("-", "127.0.0.1:", "localhost:")) or \
                p.run(["docker", "image", "inspect", img], check=False).returncode == 0:
            continue
        old = was.get(img) or {}
        if 0 <= now - float(old.get("epoch") or 0) < RETRY:
            out[img] = old
            continue
        if why := fetching.fetch(p, img, silent, 2 * fetching.PULL, env):
            out[img] = {"epoch": now, "error": why}
        else:
            got.append(img)
    if out != was:
        p.write_atomic(f, json.dumps(out, indent=1), mode=0o600)
    return got


def images_missing(p, home: Path) -> dict:
    return {k: v.get("error") for k, v in (p.read_json(home / "images.json", {}) or {}).items()}


# ------------------------------------------------------------------------------------------ what is said


def fence(p, ctx) -> dict | None:
    if p.in_broker():
        return (p.read_json(ctx.state / ROLE, {}) or {}).get("fence")
    import fencing
    return fencing.fenced(ctx)


def role(p, ctx) -> dict:
    """What this server is in a pair: {"waiting": a standby nobody asked to take over, "standby": how that one stands (in_short),
    "fence": the record of its fence, "findings": what either of the two has to say}. Bridge's broker cannot look: it is told what
    root saw last."""
    if p.in_broker():
        return p.read_json(ctx.state / ROLE, {}) or {}
    import services
    import standby
    here, stopped = standby.INCOMING, fence(p, ctx)
    there, st = here.is_dir(), {}
    j = standby.promotion(here) if there else None
    if j and j["status"] == "done":                       # asked every minute: no engine follows here any more
        st = {"findings": findings({"incoming": str(here), "promotion": j})}
    elif there:
        st = standby.standby_status(services, p, ctx, here)
    waits = there and standby.waiting(here)
    return {"waiting": waits, "fence": stopped, **({"standby": in_short(st, bool(ctx.notify_conf().get("notify_url")))} if waits else {}),
            "findings": [issues.finding(f["severity"], f["title"], f["observations"] + [f["why"]], [], [issues.act(f["action"], "safe", "")])
                         for f in standby.primary_status(p, ctx, fence=stopped)["findings"]] + st.get("findings", [])}


def tell_bridge(p, ctx) -> None:
    """After each `pctl standby` that changes something, and with the rest of what only root sees (attention.tell_bridge)."""
    f, now = ctx.state / ROLE, role(p, ctx)
    if now["fence"]:
        now["fence"] = {k: v for k, v in now["fence"].items() if k in ("at", "why", "cause", "state", "error")}
    if now != (p.read_json(f, None) or {"waiting": False, "fence": None, "findings": []}):
        f.parent.mkdir(parents=True, exist_ok=True)
        p.write_atomic(f, json.dumps(now, indent=1))


def timer_on(p) -> bool | None:
    r = p.run(["systemctl", "show", "-p", "ActiveState", "--value", TIMER], check=False, timeout=10)
    return (r.stdout or "").strip() == "active" if r.returncode == 0 else None


def stopped(p, incoming: Path, heard: float | None) -> dict | None:
    """The takeover that was asked for and stopped with nothing moved, until the primary is `heard` from again after it."""
    was = p.read_json(stopped_path(incoming), None)
    return was if isinstance(was, dict) and float(was.get("epoch") or 0) > (heard or 0) else None


def past_a_check(j: dict) -> list[dict]:
    """What a takeover went past, for as long as the copy it was made from is here: two servers may have written since."""
    o = j.get("override") or {}
    if not o:
        return []
    unproven = j.get("fencing") in ("stonith-unconfirmed", "stonith-failed")
    return [issues.finding("high" if unproven else "medium",
                           "This server took over and nothing proved that the old primary had stopped" if unproven else
                           "This server took over past a safety check",
                           [f"{o.get('by') or 'somebody'} went past it at {o.get('at')}. Reason: {o.get('reason') or 'none was given'}", *o.get("risks", [])[:5]],
                           [{"text": "If the old primary served on, each server has writes the other lacks", "confidence": "medium"}],
                           [issues.act("pctl standby status", "safe", "on the old primary: it says whether it stopped, and when"),
                            issues.act("sudo rm -rf /var/lib/paas-standby/incoming", "destructive",
                                       "once the old primary is known to be off and nothing is missing here: this message ends with it")], subject="standby")]


def findings(here: dict) -> list[dict]:
    """The standby's own (standby.standby_status), for its status and its doctor."""
    j, hb, out = here.get("promotion"), here.get("heartbeat"), []
    if j and j.get("status") == "done":
        return past_a_check(j) + [issues.finding("low", "The copy this server was made from is still here", [f"{here['incoming']}: the old primary's data and keys, once more"], [],
                               [issues.act(f"sudo rm -rf {here['incoming']}", "destructive", "once you are content with what serves here")], subject="standby")]
    if j:
        return past_a_check(j) + [issues.finding("critical", "A promotion was started here and is not finished",
                               [f"it stands at {j['failed']['step']}: {j['failed']['error']}"] if j.get("failed") else ["it was cut off"], [],
                               [issues.act("sudo pctl standby promote --confirm PROMOTE", "changes-state", "goes on from the step it stopped at")],
                               subject="standby")]
    if was := here.get("stopped"):
        out.append(issues.finding("high", "A takeover was asked for here and stopped before anything moved",
                                  [f"asked at {was.get('at')} by {was.get('by')}: {was.get('why')}", "this server follows the primary as before"], [],
                                  [issues.act("pctl standby promote --plan", "safe", "what a takeover would do now, and what blocks it")], subject="standby"))
    if no := here.get("fence_proves_nothing"):
        out.append(issues.finding("medium", "A takeover would stop at its fence command", [no], [],
                                  [issues.act("sudo pctl standby fence-command --run … --check …", "changes-state",
                                              "the check reads from the provider whether the old primary is off: exit 0 when it is")], subject="standby"))
    if here.get("timer") is False:
        out.append(issues.finding("high", "Nothing keeps the standby warm: its timer is off",
                                  [f"{TIMER} is not active, so no database here follows the primary"], [],
                                  [issues.act(f"sudo systemctl enable --now {TIMER}", "changes-state")], subject="standby"))
    if not hb:
        out.append(issues.finding("medium", "The standby has received nothing yet", ["no heartbeat of a primary has arrived"], [],
                                  [issues.act("sudo pctl standby ship --force", "changes-state", "on the primary; it names what fails")],
                                  subject="standby"))
    elif hb.get("ended"):
        out.append(issues.finding("low", "The other server has ended this pair", ["it ships nothing here any more; its copy, with its keys, is still here"], [],
                                  [issues.act("sudo pctl standby unpair", "destructive", "deletes that copy, and this server is one of its own")], subject="standby"))
    elif word := here.get("handed_over"):
        out.append(issues.finding("critical", "The other server has handed over to this one, and waits", [f"since {word['at']} it serves nobody, and everything it had is here"], [],
                                  [issues.act("sudo pctl standby promote --confirm PROMOTE", "changes-state", "this server takes over"),
                                   issues.act("sudo pctl standby hand-over --undo --confirm TAKE-BACK", "changes-state", "on the other server, to go back instead")], subject="standby"))
    elif hb["age"] >= SILENT:
        out.append(issues.finding("high", "The primary is silent", [f"last heard from {round(hb['age'] / 60)} minutes ago"], [],
                                  [issues.act("pctl standby promote --plan", "safe", "if it is down for good: what a takeover would do, and what blocks it"),
                                   issues.act("pctl standby status", "safe", "on the primary, if it runs: why nothing arrives")], subject="standby"))
    if here.get("other_processor"):
        out.append(issues.finding("high", "This standby has another processor than its primary",
                                  [here["other_processor"], "the apps' images were made for the primary's: after a takeover none of them would start"], [],
                                  [issues.act("sudo pctl standby unpair --confirm UNPAIR", "changes-state", "then pair a server with the primary's processor")], subject="standby"))
    if here.get("older"):
        out.append(issues.finding("medium", "This standby runs an older release than its primary",
                                  [here["older"], "a takeover would read with the older one what the newer one wrote"], [],
                                  [issues.act("sudo ./install.sh --upgrade", "changes-state", "here, in the checkout it was installed from; next time "
                                              "before the primary")], subject="standby"))
    if lack := here.get("images_missing"):
        out.append(issues.finding("medium", "Images the primary runs cannot be pulled here", [f"{k.split('@')[0]}: {v}" for k, v in list(lack.items())[:4]],
                                  [], [issues.act("pctl standby warm", "changes-state", "tries again once an hour; a takeover needs them")], subject="standby"))
    for name, s in here.get("services", {}).items():
        stuck = s.get("in_recovery") and s.get("waiting", 0) > 1 and s.get("stands", 0) >= STANDING
        if s.get("in_recovery") and not stuck and not s.get("strays"):
            continue
        seen = [s["strays"]] if s.get("strays") else [f"it stands at {s.get('lsn')} for {s['stands'] // 60} minutes, with {s['waiting']} segments to replay"] if stuck else \
            [s.get("why") or "no engine that answers"]
        out.append(issues.finding("high", f"{name} is not kept warm here", [*seen, "a takeover now would stop at it, or lose what it has not replayed"],
                                  [], [issues.act("sudo pctl standby warm", "changes-state", "says what is wrong"),
                                       issues.act(f"sudo pctl standby warm --rebuild {name}", "changes-state",
                                                  "throws this copy away and builds it from the newest base backup")], subject=f"service/{name}"))
    return out
