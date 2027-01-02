"""Bridge's changes to what runs, done by root outside the broker (R10-2's residual).

Bridge's broker authenticates the person, checks their role and the typed confirmation, and used to do the change
itself: a rollback ran the whole deploy engine (image checks, the release command, containers, the route switch,
the teardown) inside the broker's sandbox. A change that starts, stops or switches an app's containers now runs as
its own transient root unit, ``pctl --json bridge ACTION ...``, started through paas-hostctl, and the broker reads
the answer back. So do the actions that start a stateful service's containers or read and write the backups: a
backup run or check, a service's creation, backup or restore drill, and the vault's off-site push. And so do Bridge's
changes to the desired state, which commit to the state repository signed with this host's key: an app's settings, an
environment's clone, a Compose import and a launch from a repository, and the reviews before them (A-CONSOLIDATE
step 3). Their request is more than
a few names, so it travels as one JSON object on the unit's standard input (PAYLOADS), checked for its shape here, and
root does with it what the broker did: propose again from the request and the state repository, every check again,
then commit. The broker no longer needs the signing key, and its unit hides it. One module holds the three sides of
that contract, so that they cannot drift apart:

* ``argv()``: the command the broker asks for (one of the shapes in SHAPES, arguments in a fixed order);
* ``check()``: what paas-hostctl accepts, nothing else (the same shapes, every value against its pattern);
* ``execute()``: what root does with it, answering with one JSON envelope (``check_payload()`` for a request's body).

What a broker taken over gains from these: nothing it did not have. It could run these changes itself before, and
root's watchdog already rolls back from the same state (stage_release renders the release in a root-only directory and
load_release re-checks it against the current policy). What changes is where the code runs: the release
command of a rolled-back release is now started and witnessed by root (the ledger's mirror), and the broker's
process no longer starts or switches an app's containers for these changes. For the desired state it loses something:
up to 0.22.0 it could read /etc/paas/keys/state-signing, the key reconcile trusts, and sign any commit (a new image for
an app that already has its secrets, say), here or anywhere it copied the key to. Now it can ask only for the four
changes Bridge offers a person, each checked and derived again by root.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import shutil
import sys
from pathlib import Path

import safefs

NAME = r"[a-z0-9][a-z0-9-]{0,62}"
WHO = r"(?:console|user):[A-Za-z0-9_.@+-]{1,120}"
RID = r"[0-9a-f]{4,64}"
AID = r"[0-9a-f]{10}"
SVC = r"[a-z][a-z0-9-]{0,30}"           # services.NAME_RE
KIND = r"[a-z][a-z0-9-]{0,30}"          # services.create checks it against its catalog
SIZE = r"[0-9]{1,6}(?:\.[0-9]{1,3})?[kmgKMG]?(?:i?[bB])?"
# action -> positional patterns, optional flags (in this order), each flag's value pattern (None: no value)
SHAPES = {
    "rollback": ((NAME, NAME), (("--to", RID), ("--schema-changed-ok", None))),
    "canary-promote": ((NAME, NAME), ()),
    "canary-abort": ((NAME, NAME), (("--schema-changed-ok", None),)),
    "confirm": ((AID,), ()),
    "approve": ((NAME, NAME, RID), ()),          # the release that waits: what root records is root's
    "backup-run": ((), ()),
    "backup-verify": ((), ()),
    "backup-verify-lock": ((), ()),           # root proves this month's bucket lock with backup.env's key
    "service-create": ((KIND, SVC), (("--memory", SIZE),)),
    "service-backup": ((SVC,), ()),
    "service-drill": ((SVC,), ()),
    "vault-push": ((), ()),
    "settings-propose": ((NAME, NAME), ()),      # app, environment
    "settings-apply": ((NAME, NAME), ()),
    "clone-propose": ((NAME, NAME), ()),         # app, the new environment
    "clone-apply": ((NAME, NAME), ()),
    "import-propose": ((), ()),
    "import-apply": ((), ()),
    "onboard-propose": ((), ()),
    "onboard-apply": ((), ()),
    "app-review": ((NAME,), ()),              # both files of an app, for the API (appfiles.py)
    "app-apply": ((NAME,), ()),
    "app-remove": ((NAME,), ()),
    "server-look": ((), ()),                    # the other servers of this Bridge (servers.py): only root has the key for them
    "server-deploy": ((SVC, NAME, NAME), ()),
    "server-approve": ((SVC, NAME, NAME, RID), ()),
    "server-rollback": ((SVC, NAME, NAME), (("--to", RID), ("--schema-changed-ok", None))),
    "server-restart": ((SVC, NAME, NAME), ()),
}
# The actions whose request is a JSON object on standard input: its keys (all of them, no other) and their types.
# Each value is checked again where it is used (appsettings.clean, envclone.propose, composeimport.parse and plan,
# onboarding.propose); this is only the envelope, so that root never takes an argument it does not expect.
_CLONE = {"from": str, "hosts": (list, type(None)), "private": bool, "secrets": str, "data": bool,
          "drop": (list, type(None))}
PAYLOADS = {
    "settings-propose": {"changes": dict},
    "settings-apply": {"changes": dict, "base": str},
    "clone-propose": _CLONE,
    "clone-apply": {**_CLONE, "base": str},
    "import-propose": {"text": str, "options": dict},
    "import-apply": {"text": str, "options": dict},
    "onboard-propose": {"analysis": dict, "options": dict},
    "onboard-apply": {"analysis": dict, "options": dict, "secrets": dict},
    "app-review": {"files": dict},
    "app-apply": {"files": dict, "base": str, "end": list, "key": str},      # an admin's API key: root looks at it itself
    "app-remove": {"confirm": str, "key": str},
}
# The reviews change nothing: no lock (two people may look at once), and a shorter time limit.
REVIEWS = frozenset({"settings-propose", "clone-propose", "import-propose", "onboard-propose", "app-review"})
REVIEW_TIMEOUT = 300
PAYLOAD_MAX = 1 << 20   # an analysis or a 64 KB Compose file, with their options and secrets
TIMEOUT = 1200          # a rollback health-checks the release it starts; the unit ends at RuntimeMaxSec either way
LONG = 3540             # a backup, a check, a drill, a push: as long as paas-hostctl waits for a command (3600 s)
TIMEOUTS = {"backup-run": LONG, "backup-verify": LONG, "service-backup": LONG, "service-drill": LONG,
            "vault-push": LONG}
PCTL = "/usr/local/sbin/pctl"


def lock_name(action: str, words: list[str]) -> str | None:
    """The lock root takes for an action: the one Bridge took for it in the broker, so that the CLI, the timers and
    Bridge still exclude each other the same way (the platform's for changes to what runs)."""
    if action.startswith("backup-"):
        return "backup"
    if action == "service-create":
        return "services"
    if action in ("service-backup", "service-drill"):
        return f"service-{words[0]}"
    if action == "vault-push":
        return "vault"
    if action in REVIEWS or action == "approve" or action.startswith("server-"):        # a person's answer waits for no deploy, and another server has its own lock
        return None
    if action in PAYLOADS:
        return "state-commit"           # one of Bridge's commits at a time (each also checks its base, and never forces)
    return "pctl"


def timeout(action: str) -> int:
    return REVIEW_TIMEOUT if action in REVIEWS else TIMEOUTS.get(action, TIMEOUT)


class Refused(ValueError):
    pass


def argv(action: str, words: list[str], who: str, **flags) -> list[str]:
    """The pctl part of the command, as the broker asks for it (checked here too, so a wrong one fails early)."""
    if action not in SHAPES:
        raise Refused(f"no root action {action[:40]!r}")
    pos, opts = SHAPES[action]
    out = ["--json", "bridge", action, *[str(w) for w in words], "--by", str(who)]
    for flag, pat in opts:
        val = flags.get(flag.lstrip("-").replace("-", "_"))
        if pat is None and val:
            out.append(flag)
        elif pat is not None and val:
            out += [flag, str(val)]
    check(out[2:])
    return out


def check(rest: list[str]) -> None:
    """paas-hostctl's side: ``rest`` is what follows ``pctl --json bridge``; raise Refused for anything but a shape."""
    if not rest or rest[0] not in SHAPES:
        raise Refused(f"bridge {str(rest[:1])[:40]} is not one of Bridge's root actions")
    pos, opts = SHAPES[rest[0]]
    i = 1
    for pat in pos:
        if i >= len(rest) or not re.fullmatch(pat, rest[i]):
            raise Refused(f"bridge {rest[0]}: argument {i} is not valid")
        i += 1
    if rest[i:i + 1] != ["--by"] or i + 1 >= len(rest) or not re.fullmatch(WHO, rest[i + 1]):
        raise Refused(f"bridge {rest[0]}: --by WHO must follow the arguments")
    i += 2
    for flag, pat in opts:                      # optional flags, each at most once, in SHAPES' order
        if rest[i:i + 1] == [flag]:
            if pat is None:
                i += 1
            elif i + 1 < len(rest) and re.fullmatch(pat, rest[i + 1]):
                i += 2
            else:
                raise Refused(f"bridge {rest[0]}: {flag} needs a valid value")
    if i != len(rest):
        raise Refused(f"bridge {rest[0]}: unexpected {str(rest[i])[:40]}")


def check_payload(action: str, data) -> dict:
    """The request of a PAYLOADS action: exactly its keys, each of its type; lists of at most 200 strings and, for
    secrets, a mapping of strings. Raise Refused for anything else."""
    want = PAYLOADS.get(action)
    if want is None:
        raise Refused(f"bridge {action[:40]} takes no request")
    if not isinstance(data, dict) or set(data) != set(want):
        raise Refused(f"bridge {action}: the request must have {', '.join(sorted(want))} and nothing else")
    for k, t in want.items():
        v = data[k]
        if not isinstance(v, t) or (isinstance(v, bool) and t is not bool):
            raise Refused(f"bridge {action}: {k} has the wrong type")
        if isinstance(v, list) and (len(v) > 200 or not all(isinstance(x, str) and len(x) <= 255 for x in v)):
            raise Refused(f"bridge {action}: {k} must be a list of at most 200 short strings")
    if action == "onboard-apply" and not all(isinstance(k, str) and isinstance(v, str) for k, v in data["secrets"].items()):
        raise Refused("bridge onboard-apply: secrets must map names to values")
    return data


def read_payload(stream) -> dict:
    """Root's side: the request from standard input, at most PAYLOAD_MAX bytes, one JSON object."""
    raw = stream.read(PAYLOAD_MAX + 1)
    if len(raw) > PAYLOAD_MAX:
        raise Refused(f"the request is larger than {PAYLOAD_MAX} bytes")
    try:
        data = json.loads(raw or b"null")
    except ValueError:
        raise Refused("the request is not JSON") from None
    if not isinstance(data, dict):
        raise Refused("the request is not a JSON object")
    return data


def unit_argv(rest: list[str], *, pctl_bin: str | None = None) -> list[str]:
    """The whole systemd-run command: a transient root unit with the properties hostctl allows for root commands."""
    action = rest[2]
    return ["systemd-run", "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec",
            f"--unit=paas-bridge-{action}-{secrets.token_hex(4)}",
            "--description", f"Bridge: {action} {' '.join(w for w in rest[3:5] if w != '--by')[:80]}".rstrip(),
            "-p", "After=docker.service", "-p", "Requires=docker.service", "-p", "NoNewPrivileges=yes",
            "-p", "ProtectHome=yes", "-p", "PrivateTmp=yes", "-p", "UMask=0077", "-p", f"RuntimeMaxSec={timeout(action)}",
            "--setenv=DOCKER_CONFIG=/etc/paas/docker", "--setenv=HOME=/var/lib/paas-home", "--setenv=PYTHONNOUSERSITE=1",
            pctl_bin or os.environ.get("PAAS_PCTL_BIN") or shutil.which("pctl") or PCTL, *rest]


def has_systemd() -> bool:
    return bool(shutil.which("systemd-run")) and Path("/run/systemd/system").is_dir()


def run(p, action: str, words: list[str], who: str, payload: dict | None = None, **flags) -> dict:
    """The broker's side: ask root for the change and give back its answer, or raise what Bridge shows. A PAYLOADS
    action sends its request on the unit's standard input (systemd-run --pipe passes it through paas-hostctl).

    Always through a unit, never in-process, also for ``pctl serve`` (tests, development): without systemd Bridge
    cannot make these changes, and ``sudo pctl rollback`` and the like still can."""
    rest = argv(action, words, who, **flags)
    data = None
    if action in PAYLOADS or payload is not None:
        data = json.dumps(check_payload(action, payload))
        if len(data.encode()) > PAYLOAD_MAX:
            raise p.PctlError(f"{action}: the request is larger than {PAYLOAD_MAX} bytes")
    if not has_systemd():
        raise p.PctlError("Bridge's changes to what runs are made by root units, and this host has no systemd",
                          hint=f"sudo pctl {action.replace('-', ' ')} ... does the same from a shell")
    r = p.run(unit_argv(rest), check=False, timeout=timeout(action) + 60, input=data)
    for line in (r.stderr or "").splitlines()[-400:]:     # the run's log lines (its stderr comes back through the pipe)
        print(line[:4000], file=sys.stderr, flush=True)
    env = None
    for line in reversed((r.stdout or "").strip().splitlines()):
        if line.startswith("{"):
            try:
                env = json.loads(line)
            except ValueError:
                env = None
            break
    if not isinstance(env, dict) or "ok" not in env:
        why = ((r.stderr or "").strip().splitlines() or [f"the root unit ended with {r.returncode}"])[-1]
        raise p.PctlError(f"{action}: {why[:400]}", hint="journalctl -u 'paas-bridge-*' shows the run")
    if env.get("busy"):
        raise BlockingIOError(env.get("error") or "busy")
    if not env["ok"]:
        if env.get("schema"):
            raise p.RollbackHeld(env.get("error") or "held", env["schema"], hint=env.get("hint"))
        raise p.PctlError(env.get("error") or f"{action} failed", hint=env.get("hint"))
    return env["result"]


def execute(p, ctx, action: str, words: list[str], who: str, flags: dict, payload: dict | None = None) -> dict:
    """Root's side (``pctl --json bridge``): do the change under its lock; one envelope, never a traceback."""
    rest = argv(action, words, who, **flags)            # the same check hostctl made, on root's side too
    del rest
    if action in PAYLOADS or payload is not None:
        payload = check_payload(action, payload)
    ctx.actor = who
    lock = lock_name(action, words)
    out = {"ok": False, "error": "the root unit stopped before it answered"}
    unit = os.environ.get("INVOCATION_ID", "")[:32] or None
    try:                                 # durable before the change: no record, no change (section 8 of the directive)
        record(ctx, {"phase": "asked", "action": action, "words": list(words)[:4], "asserted_by": who, "unit": unit,
                     "flags": sorted(k for k, v in flags.items() if v)})
    except OSError as e:
        out = {"ok": False, "error": f"refused: root could not record this request durably ({e.strerror or e})",
               "hint": "pctl doctor (the disk, /var/lib/paas-ledger)"}
        audit(ctx, action, words, who, out)
        return out
    try:
        with p.locked(ctx, lock, blocking=False) if lock else contextlib.nullcontext():
            out = {"ok": True, "result": _do(p, ctx, action, words, who, flags, payload)}
    except BlockingIOError:
        out = {"ok": False, "busy": True, "error": "another operation is in progress - retry in a moment"}
    except p.RollbackHeld as e:
        out = {"ok": False, "error": str(e), "hint": e.hint, "schema": e.check}
    except (p.PctlError, ValueError) as e:
        out = {"ok": False, "error": str(e), "hint": getattr(e, "hint", None)}
    finally:
        audit(ctx, action, words, who, out)
        with contextlib.suppress(OSError):
            record(ctx, {"phase": "answered", "action": action, "unit": unit, "ok": bool(out.get("ok")),
                         "busy": bool(out.get("busy")), "held": bool(out.get("schema")),
                         "error": (str(out.get("error"))[:200] if not out.get("ok") else None)})
    return out


RECORD = "bridge-actions.jsonl"
RECORD_MAX = 32 << 20


def record(ctx, rec: dict) -> None:
    """Root's own record of Bridge's root actions: /var/lib/paas-ledger/bridge-actions.jsonl (the release-command
    ledger's mirror directory, outside every tree the broker may write), appended and fsynced, one line per request
    before root acts ("asked") and one after ("answered"). Up to 0.24 the only records were the event file, which the
    broker can write, and the journal, which may drop a message under its rate limit: the audit of a change was best
    effort. Now a request root cannot record is refused. `asserted_by` is still the broker's word; `unit` is systemd's,
    and journald's copy of the event names the broker's unit as the sender (docs/audit.md)."""
    import jobs
    import time
    d = jobs.mirror_dir(ctx)
    jobs._own_dir(d)
    path = d / RECORD
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        import stat as _stat
        if not _stat.S_ISREG(st.st_mode):
            raise OSError(f"{path} is not a regular file")
        if st.st_size > RECORD_MAX:                  # kept, not cut: moved aside whole, a new file begins
            os.rename(path, path.with_name(f"{RECORD}.{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"))
            os.close(fd)
            fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **rec}, sort_keys=True)
        safefs.append_whole(fd, (line + "\n").encode())
    finally:
        os.close(fd)


def audit(ctx, action: str, words: list[str], who: str, out: dict, via: str = "paas-broker") -> None:
    """One record per root action, whatever it did (0.24, P0 audit correlation). ``who`` is what the broker says:
    root has no way to check it (the broker authenticated the person), so the record calls it ``asserted_by`` and
    names the unit that ran (systemd's INVOCATION_ID, which the broker does not choose), so that a broker that lies
    about the person is still tied to the root unit it started and the time it ran."""
    try:
        ctx.event("bridge.root_action", action=action, words=list(words)[:4], asserted_by=who,
                  via=via, unit=os.environ.get("INVOCATION_ID", "")[:32] or None,
                  ok=bool(out.get("ok")), busy=bool(out.get("busy")), held=bool(out.get("schema")),
                  error=(str(out.get("error"))[:200] if not out.get("ok") else None))
    except Exception as e:  # noqa: BLE001 - the record must never change the answer, but its loss is said
        with contextlib.suppress(Exception):         # to the unit's journal, which root's own record backs
            print(json.dumps({"level": "error", "msg": "rootcall: the audit event was not written", "action": action,
                              "error": f"{type(e).__name__}: {str(e)[:200]}"}), file=sys.stderr, flush=True)


def _do(p, ctx, action: str, words: list[str], who: str, flags: dict, payload: dict | None = None):
    if action in PAYLOADS:
        return _state(p, ctx, action, words, who, payload)
    if action.startswith("server-"):
        import servers
        do = action.removeprefix("server-")
        if do == "look":
            return {"servers": len(servers.look(p, ctx))}
        return servers.act(p, ctx, words[0], do, words[1], words[2], who, release=words[3] if do == "approve" else flags.get("to") or None,
                           schema_changed_ok=bool(flags.get("schema_changed_ok")))
    if action.startswith(("backup-", "service-", "vault-")):
        return _data(p, ctx, action, words, who, flags)
    if action == "rollback":
        app, env = words
        p.validate_target(app, env)
        return p.rollback(ctx, app, env, flags.get("to") or None, reason="console",
                          schema_changed_ok=bool(flags.get("schema_changed_ok")))
    if action == "confirm":
        return p.confirm_action(ctx, words[0])
    if action == "approve":
        return {"approved": p.approve(ctx, *words)}
    import canary
    app, env = words
    p.validate_target(app, env)
    st = canary.load(p, ctx, app, env)
    if not st:
        raise ValueError(f"{app}/{env}: no canary is running")
    if action == "canary-abort":
        return canary.abort(p, ctx, app, env, f"stopped in Bridge by {who}", by=who, automatic=False,
                            schema_changed_ok=bool(flags.get("schema_changed_ok")))
    ev = canary.evidence(p, ctx, app, env, st)
    return {"promoted": st["release"], "result": canary.advance(p, ctx, app, env, st, ev, by=who, forced=True)}


def _data(p, ctx, action: str, words: list[str], who: str, flags: dict):
    """Backups, stateful services and the vault: what Bridge did for them in the broker, now done here."""
    import services as sv
    import vault
    try:
        if action == "backup-run":
            return p.backup_run(ctx)
        if action == "backup-verify":
            return p.backup_verify(ctx, timeout=LONG - 60)
        if action == "backup-verify-lock":
            return {"lock": p.backup_lock_check(ctx)}
        if action == "service-create":
            svc = sv.create(p, ctx, words[0], words[1], flags.get("memory") or None, who=who)
            return {"created": svc["name"], "kind": svc["kind"], "ip": svc["ip"]}
        if action == "service-backup":
            r = sv.backup(p, ctx, words[0])
            return {"ok": r["ok"], "seconds": r["seconds"], "databases": len(r["items"])}
        if action == "service-drill":
            return sv.drill(p, ctx, words[0], who=who)
        if action == "vault-push":
            return vault.push(p, ctx)
    except (sv.ServiceError, vault.VaultError, vault.vr.VaultError) as e:
        raise p.PctlError(str(e)) from None
    raise Refused(f"no root action {action[:40]!r}")


def _state(p, ctx, action: str, words: list[str], who: str, q: dict):
    """Bridge's changes to the desired state, signed here with the host's key (the broker's unit hides it), and their
    reviews. Each apply proposes again from the request and the state repository as it is now, refuses what the
    review would refuse, then commits and starts reconcile: the request names a change, root writes the files. The
    review is the same proposal without the commit: it runs here too, because it reads what the broker should not
    (an environment's secrets, to show what a clone copies) and runs the validator the apply relies on."""
    import apikeys
    import appfiles
    import appsettings
    import composeimport as ci
    import envclone
    import onboarding as ob
    clone = {k: q[k] for k in ("hosts", "private", "secrets", "data", "drop") if k in q}
    try:
        if action == "settings-propose":
            return appsettings.propose(p, ctx, words[0], words[1], q["changes"])
        if action == "settings-apply":
            app, env = words
            return appsettings.apply(p, ctx, app, env, q["changes"], q["base"], who)
        if action == "clone-propose":
            return envclone.public(envclone.propose(p, ctx, words[0], q["from"], words[1], **clone))
        if action == "clone-apply":
            app, dst = words
            return envclone.apply(p, ctx, app, q["from"], dst, q["base"], who, **clone)
        if action == "import-propose":
            return ci.public(ci.propose(p, ctx, q["text"], q["options"]))
        if action == "import-apply":
            return ci.apply(p, ctx, q["text"], q["options"], who)
        if action == "onboard-propose":
            return ob.propose(p, ctx, q["analysis"], q["options"])
        if action == "onboard-apply":
            return ob.apply(p, ctx, q["analysis"], q["options"], q["secrets"], who)
        if action == "app-review":
            return appfiles.propose(p, ctx, words[0], q["files"])
        if action == "app-apply":
            return appfiles.apply(p, ctx, words[0], q["files"], q["base"], q["end"], apikeys.admin(ctx, q["key"]))
        if action == "app-remove":
            return appfiles.remove(p, ctx, words[0], q["confirm"], apikeys.admin(ctx, q["key"]))
    except (appsettings.SettingsError, envclone.CloneError, ci.ImportError_) as e:
        raise p.PctlError(str(e)) from None
    raise Refused(f"no root action {action[:40]!r}")
