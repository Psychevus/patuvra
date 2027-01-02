"""An app's secrets after its launch: which there are, a new value, one that goes (docs/onboarding.md, "Change a secret").

A secret travels like a setting: the state repository holds secrets.<env>.env.age, encrypted, and what runs is what was
committed there. So a change opens that file here, encrypts it again with the new value and, where this server signs its
state repository itself, commits it and starts reconcile; elsewhere it writes the new file for the owner to commit and
sign. Values come from a terminal that does not show them or from a pipe, never from the command line: every user of the
host can read that. No value is printed or written to a disk, and no name goes into the commit's message or the event log;
paas.toml names those the app gets as variables (secrets_env)."""
from __future__ import annotations

import contextlib
import hashlib
import sys
import tomllib

import appsecrets
import appsettings
import bindparts
import envclone
from product import PRODUCT
import safefs
from words import plural

MAX_VALUE = 32768
MAX_INPUT = 1 << 20
CLI = PRODUCT["cli"]


def _now(p, ctx, app: str, env: str) -> dict:
    """The environment as the state repository has it: its settings, its secrets file and what is in it."""
    p.validate_target(app, env)
    if env == "preview" or "--" in env or p.PREVIEW_RE.match(env):
        raise p.PctlError("previews never get an app's secrets: they run code nobody has reviewed yet")
    f, text = appsettings._file(p, ctx, app)
    envc = p.env_config(ctx, tomllib.loads(text), env)
    name = envc.get("secrets") or f"secrets.{env}.env.age"
    path = f.parent / name
    sealed = safefs.read_bytes(path) if path.is_file() and not path.is_symlink() else None
    return {"text": text, "envc": envc, "name": name, "sealed": sealed,
            "values": p.decrypt_secrets(ctx, sealed, f"{app}/{env}") if sealed is not None else {}}


def _sha(data: bytes | None) -> str | None:
    return None if data is None else hashlib.sha256(data).hexdigest()


def look(p, ctx, app: str, env: str) -> dict:
    """The names of an environment's secrets, never their values, and whether the release that runs has this file."""
    now, act, live = _now(p, ctx, app, env), ctx.active(app, env), None
    if act:
        with contextlib.suppress(p.PctlError):
            live = (p.stored_spec(ctx, app, env, act["release"]) or {}).get("secrets_sha256") == _sha(now["sealed"])
    also: dict = {}
    for var, key in (now["envc"].get("secrets_env") or {}).items():
        also.setdefault(key, []).append(var)
    return {"app": app, "env": env, "file": f"apps/{app}/{now['name']}", "live": live,
            "names": [{"name": k, "variables": sorted(also.get(k, []))} for k in sorted(now["values"])]}


def ask(p, app: str, env: str, keys: list[str]) -> dict:
    """The new values: typed without being shown, or from a pipe (one KEY's value, or KEY=VALUE lines when no KEY is named)."""
    if len(set(keys)) != len(keys):
        raise p.PctlError("a name is there twice")
    if sys.stdin.isatty():
        import getpass
        return {k: getpass.getpass(f"{k} for {app}/{env} (not shown): ", stream=sys.stderr) for k in keys}
    data = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(keys) > 1 or len(data) > MAX_INPUT:
        raise p.PctlError("from a pipe: the value of one KEY, or KEY=VALUE lines without naming any" if len(keys) > 1 else "that is too much for secrets")
    try:
        if keys:
            text = data.decode()
            return {keys[0]: text.removesuffix("\n").removesuffix("\r")}
        put = p.parse_dotenv(data)
    except UnicodeDecodeError:
        raise p.PctlError("a secret is text (UTF-8)", hint="anything else goes in as base64: base64 -w0 FILE, and the app decodes it") from None
    if put.pop("PAAS_SCOPE", f"{app}/{env}") != f"{app}/{env}":
        raise p.PctlError("those lines are another environment's: their PAAS_SCOPE says so")
    if not put:
        raise p.PctlError("no KEY=VALUE line came in")
    return put


def human(r: dict) -> str:
    head = f"{r['app']}/{r['env']}: {plural(len(r['names']), 'secret')}" + (f" in {r['file']}" if r["names"] else "")
    state = [] if r["live"] in (True, None) else [f"the release that runs was made from another version of this file: {CLI} plan"]
    return "\n".join([head] + [f"  {n['name']}" + (f"  (also the variable {', '.join(n['variables'])})" if n["variables"] else "")
                               for n in r["names"]] + state)


def _elsewhere(p, now: dict, app: str, env: str) -> dict:
    """Names the app already gets from another place: a secret under one of them would never be seen, or stop the deploy."""
    import services
    raw, _ = services.effective_bindings(tomllib.loads(now["text"]), dict(now["envc"]))
    bound, _ = services.parse_bindings(raw, app, env, False)
    out = {k: f"the variable {k} in paas.toml" for k in now["envc"].get("variables") or {}}
    for name, b in bound.items():
        out |= {k: f"the binding {name} (service {b['service']})" for k in (b["outputs"].values() if bindparts.asked(raw[name]) else [name, *(b.get("outputs") or {}).values()])}
    return out


def plan(p, ctx, app: str, env: str, put: dict, drop: list[str]) -> dict:
    """The files a change makes, checked as a deploy will check them. Nothing is written yet."""
    now = _now(p, ctx, app, env)
    for k in [*put, *drop]:
        if not p.SECRET_KEY_RE.match(k) or k == "PAAS_SCOPE":
            raise p.PctlError(f"{k!r} is not a secret's name: capital letters, digits and _, at most 64")
    if gone := sorted(set(drop) - set(now["values"])):
        raise p.PctlError(f"{app}/{env} has no secret {', '.join(gone)}", hint=f"{CLI} secrets list {app} {env}")
    taken = _elsewhere(p, now, app, env)
    for k in put:
        if k in taken:
            raise p.PctlError(f"{app}/{env} gets {k} from {taken[k]}: a secret of that name would not reach it")
        if not put[k] or len(put[k].encode("utf-8", "replace")) > MAX_VALUE:
            raise p.PctlError(f"{k}: a value of 1 to {MAX_VALUE} bytes", hint=f"{CLI} secrets unset {app} {env} {k} removes it")
    new = {k: v for k, v in {**now["values"], **put}.items() if k not in drop}
    if new == now["values"]:
        raise p.PctlError("nothing to change: that is the value it has")
    wanted = now["envc"].get("secrets_env") or {}
    if lost := sorted(f"{key} as {var}" for var, key in wanted.items() if key not in new and var.rpartition(".")[2] != key):
        raise p.PctlError(f"secrets_env in paas.toml gives the app {', '.join(lost)}: take that line out first")
    # variables follow the environment's own way: where secrets are variables already, and for a first secret, a new one is
    # a variable as well; where the app reads files only, it stays a file
    given = {var: key for var, key in wanted.items() if key in new}
    if wanted or not now["values"]:
        given.update({k: k for k in put if k not in now["values"]})
    path, toml = f"apps/{app}/{now['name']}", f"apps/{app}/paas.toml"
    files, base = {path: appsecrets.seal(p, ctx, f"{app}/{env}", new)[0]}, [(path, _sha(now["sealed"]))]
    edits = {**({} if now["envc"].get("secrets") else {"secrets": now["name"]}), **({"secrets_env": given} if given != wanted else {})}
    if edits:                                              # its first secret, or another variable: paas.toml says so
        try:
            files[toml] = appsettings.edit_text(now["text"], env, edits)
        except appsettings.SettingsError as e:
            raise p.PctlError(str(e)) from e
        base.append((toml, _sha(now["text"].encode())))
    spec = envclone._spec_with(p, ctx, app, env, files.get(toml, now["text"]), files)
    if spec.get("violations"):
        raise p.PctlError("the platform's policy refuses it: " + "; ".join(str(v) for v in spec["violations"][:3]))
    plain = {at + k for s in now["envc"]["secrets_for"] for k in (spec["compose"]["services"].get(s) or {}).get("environment") or {} for at in ("", f"{s}.")}
    if hidden := sorted(plain & {var for var, key in given.items() if key in put}):
        raise p.PctlError(f"compose.yaml gives the app {', '.join(hidden)} itself, and that wins over a secret: take it out there first")
    return {"files": files, "base": base, "names": sorted(new), "set": sorted(put), "removed": sorted(drop),
            "files_only": sorted(set(put) - set(given.values()))}


def change(p, ctx, app: str, env: str, put: dict, drop: list[str], who: str, out=None) -> dict:
    """Commit the change and deploy it, or write the new files into `out` for the owner to commit."""
    pl = plan(p, ctx, app, env, put, drop)
    done = {"app": app, "env": env, "set": pl["set"], "removed": pl["removed"], "names": pl["names"], "files": sorted(pl["files"]),
            **({"files_only": pl["files_only"]} if pl["files_only"] else {})}
    if out is not None:
        return {**done, "out": str(out), "next": appsettings.write_out(pl["files"], out)}
    if appsettings.write_mode(p, ctx) != "local-commit":
        raise p.PctlError("this server does not sign the state repository itself",
                          hint="the same command with --out DIR writes the encrypted file there: commit it to the state repository and sign the commit")
    what = " and ".join(f"{plural(len(pl[k]), 'secret')} {word}" for k, word in (("set", "set"), ("removed", "removed")) if pl[k])
    try:
        sha, unit = appsettings.commit_and_reconcile(p, ctx, pl["files"], pl["base"], f"{app}/{env}: {what} by {who}",
                                                     f"secrets of {app}/{env}", f"paas-settings-{app}")
    except appsettings.SettingsError as e:
        raise p.PctlError(str(e)) from e
    ctx.event("app.secrets_changed", app=app, env=env, set=len(pl["set"]), removed=len(pl["removed"]), commit=sha[:12], by=who)
    return {**done, "commit": sha, "unit": unit}


def said(r: dict) -> str:
    """What was done, and what a new value does not do by itself."""
    app, env = r["app"], r["env"]
    what = "; ".join(f"{', '.join(r[k])} {word}" for k, word in (("set", "set"), ("removed", "removed")) if r[k])
    if r.get("out"):
        return f"{app}/{env}: {what}, {r['next']}"
    only = f"As a file only (/run/secrets), like its other secrets; secrets_env in paas.toml makes a variable: {', '.join(r['files_only'])}.\n" \
        if r.get("files_only") else ""
    return (f"{app}/{env}: {what}. Committed as {r['commit'][:12]}; a new release with it is on its way ({CLI} status).\n{only}"
            f"The releases before it keep what they had: a rollback brings that back. A key that leaked also has to be revoked where it was issued.")
