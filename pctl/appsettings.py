"""Change an app environment's settings from Bridge: memory, CPUs, host names, private, plain variables.

A change is a new paas.toml in the state repository, nothing else. It is checked with the same validator a deploy
uses, and it travels like a launch from Bridge: on a standalone server (the state repository on this host, its
signing key here, `onboarding_local_commit`) Bridge commits and signs it and reconcile deploys it; everywhere else
Bridge hands over the file and its diff, for a commit the owner signs. Secrets are not edited here."""
import contextlib
import difflib
import hashlib
import json
import math
import os
import re
import secrets as _secrets
import shutil
import tempfile
import tomllib
from pathlib import Path

import hostclaims
from product import PRODUCT
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

EDITABLE = ("memory", "cpus", "hosts", "private", "variables")
MAX_HOSTS = 20


class SettingsError(Exception):
    pass


# ------------------------------------------------------------------------------------------ input
def clean(pctl, changes: dict) -> dict:
    """The asked-for values, typed and normalised. Anything else is refused before the file is touched; the policy
    (bounds, domains, reserved names) is checked later by the real validator."""
    if not isinstance(changes, dict):
        raise SettingsError("changes must be an object")
    extra = sorted(set(changes) - set(EDITABLE))
    if extra:
        raise SettingsError(f"these settings cannot be changed from {PRODUCT['console']}: {', '.join(extra)}")
    out: dict = {}
    if "memory" in changes:
        m = str(changes["memory"]).strip().lower()
        if not re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,3})?[kmg]?", m):
            raise SettingsError(f"memory: a size such as 256m or 1g, not {changes['memory']!r}")
        try:
            pctl.parse_size(m)
        except Exception as e:
            raise SettingsError(f"memory: {e}") from e
        out["memory"] = m
    if "cpus" in changes:
        c = changes["cpus"]
        if isinstance(c, bool) or not isinstance(c, (int, float, str)):
            raise SettingsError("cpus: a number such as 0.5")
        try:
            c = float(c)
        except ValueError as e:
            raise SettingsError(f"cpus: a number such as 0.5, not {changes['cpus']!r}") from e
        if not math.isfinite(c) or c <= 0:
            raise SettingsError("cpus: a positive number")
        out["cpus"] = round(c, 3)
    if "hosts" in changes:
        hs = changes["hosts"]
        if not isinstance(hs, list) or not all(isinstance(h, str) for h in hs):
            raise SettingsError("hosts: a list of host names")
        seen: list[str] = []
        for h in hs:
            h = h.strip().lower().rstrip(".")
            if h and h not in seen:
                seen.append(h)
        if len(seen) > MAX_HOSTS:
            raise SettingsError(f"hosts: at most {MAX_HOSTS}")
        out["hosts"] = seen
    if "private" in changes:
        if not isinstance(changes["private"], bool):
            raise SettingsError("private: true or false")
        out["private"] = changes["private"]
    if "variables" in changes:
        vs = changes["variables"]
        if not isinstance(vs, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in vs.items()):
            raise SettingsError('variables: a table of NAME = "value"')
        bad = pctl.variable_violations(vs)
        if bad:
            raise SettingsError("; ".join(bad[:3]))
        out["variables"] = dict(vs)
    return out


# ------------------------------------------------------------------------------------------ the file
BARE_RE = re.compile(r"[A-Za-z0-9_-]+")


def _toml(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(float(v))
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)        # a TOML basic string: the same escapes
    if isinstance(v, list):
        return "[" + ", ".join(_toml(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{k if BARE_RE.fullmatch(k) else json.dumps(k)} = {_toml(x)}" for k, x in v.items()) + " }" if v else "{}"
    raise SettingsError(f"cannot write {type(v).__name__}")


def _header(line: str) -> str | None:
    s = line.split("#", 1)[0].strip()
    if not s.startswith("["):
        return None
    return re.sub(r"[\s\"']", "", s)


def _bounds(lines: list[str], table: str) -> tuple[int, int] | None:
    start = next((i for i, ln in enumerate(lines) if _header(ln) == f"[{table}]"), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(lines)) if _header(lines[i]) is not None), len(lines))
    return start, end


def _single_line(line: str) -> bool:
    body = line.split("=", 1)[1]
    return body.count("[") == body.count("]") and body.count("{") == body.count("}") and '"""' not in body \
        and "'''" not in body


def edit_text(text: str, env: str, changes: dict) -> str:
    """paas.toml with `changes` written into [env.<env>]; everything else, comments included, stays as it was. The
    result is read back and must be exactly the old file plus the change, or nothing is written."""
    old = tomllib.loads(text)
    if env not in (old.get("env") or {}):
        raise SettingsError(f"paas.toml has no [env.{env}]")
    lines = text.splitlines()
    table = f"env.{env}"

    def body_end(start: int, end: int) -> int:            # after the last non-blank line of the table
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        return end

    for key in ("memory", "cpus", "hosts", "private", "secrets", "secrets_env"):
        if key not in changes:
            continue
        start, end = _bounds(lines, table) or (None, None)
        if start is None:
            raise SettingsError(f"[env.{env}] is not a plain table in paas.toml: edit it in the state repository")
        at = next((i for i in range(start + 1, end) if re.match(rf"\s*{key}\s*=", lines[i])), None)
        new = f"{key} = {_toml(changes[key])}"
        if at is None:
            lines.insert(body_end(start, end), new)
        elif not _single_line(lines[at]):
            raise SettingsError(f"{key} spans several lines in paas.toml: edit it in the state repository")
        elif changes[key] == {} and not (old.get("defaults") or {}).get(key):       # the last one went: a table without a line in it is none
            del lines[at]
        else:
            lines[at] = new
    if "variables" in changes:
        want = changes["variables"]
        sub = _bounds(lines, f"{table}.variables")
        start, end = _bounds(lines, table) or (None, None)
        inline = next((i for i in range(start + 1, end) if re.match(r"\s*variables\s*=", lines[i])), None) \
            if start is not None else None
        defaults_vars = bool((old.get("defaults") or {}).get("variables"))
        if sub:
            s, e = sub
            e = body_end(s, e)
            if want or not defaults_vars:
                lines[s + 1:e] = [f"{k} = {_toml(v)}" for k, v in want.items()]
                if not want:                                  # an empty table: drop it
                    del lines[s]
            else:
                lines[s + 1:e] = []
        elif inline is not None:
            if not _single_line(lines[inline]):
                raise SettingsError("variables span several lines in paas.toml: edit them in the state repository")
            if want or defaults_vars:
                lines[inline] = f"variables = {_toml(want)}"
            else:
                del lines[inline]
        elif want or defaults_vars:
            if start is None:
                raise SettingsError(f"[env.{env}] is not a plain table in paas.toml: edit it in the state repository")
            if want:
                at = body_end(start, end)
                lines[at:at] = ["", f"[{table}.variables]", *(f"{k} = {_toml(v)}" for k, v in want.items())]
            else:
                lines.insert(body_end(start, end), "variables = {}")
    out = "\n".join(lines).rstrip("\n") + "\n"
    expect = json.loads(json.dumps(old))
    envt = expect["env"][env]
    for k, v in changes.items():
        envt[k] = v
    if changes.get("secrets_env") == {} and not (old.get("defaults") or {}).get("secrets_env"):
        envt.pop("secrets_env")
    if "variables" in changes and not changes["variables"] and not (old.get("defaults") or {}).get("variables"):
        envt.pop("variables", None)
    try:
        got = tomllib.loads(out)
    except tomllib.TOMLDecodeError as e:
        raise SettingsError(f"paas.toml is laid out in a way {PRODUCT['console']} cannot edit safely ({e}): edit it "
                            "in the state repository") from e
    if got != expect:
        raise SettingsError(f"paas.toml is laid out in a way {PRODUCT['console']} cannot edit safely: edit it in the "
                            "state repository")
    return out


# ------------------------------------------------------------------------------------------ propose
def write_mode(pctl, ctx) -> str:
    """How a change reaches the state repository: the same rule as a launch from Bridge (onboarding.propose)."""
    go = pctl.gitops_status(ctx)
    if go["repo"]["kind"] == "remote":
        return "pull-request"
    if any(s.get("signing_key") for s in go["signers"]) and ctx.p.get("onboarding_local_commit"):
        return "local-commit"
    return "manual"


def _file(pctl, ctx, app: str) -> tuple[Path, str]:
    pctl.load_paas(ctx.repo, app)                      # name, symlinks, plaintext env files: as a deploy checks them
    f = ctx.repo / "apps" / app / "paas.toml"
    return f, safefs.read_text(f)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def current(pctl, ctx, app: str, env: str) -> dict:
    """What this environment is set to in the state repository now, and how a change would be made."""
    pctl.validate_target(app, env)
    f, text = _file(pctl, ctx, app)
    paas = tomllib.loads(text)
    envc = pctl.env_config(ctx, paas, env)
    return {"app": app, "env": env, "base": _sha(text), "file": f"apps/{app}/paas.toml", "mode": write_mode(pctl, ctx),
            "settings": {"memory": str(envc["memory"]), "cpus": envc["cpus"], "hosts": list(envc.get("hosts") or []),
                         "private": bool(envc.get("private")), "variables": dict(envc.get("variables") or {})},
            "domains": [d.lower() for d in (ctx.p.get("allowed_domains") or [ctx.p["domain"]])]}


def _spec(pctl, ctx, app: str, env: str, paas_text: str) -> dict:
    """The release this paas.toml would make, from a scratch copy of the app's directory (the real validator)."""
    with tempfile.TemporaryDirectory(prefix="paas-settings-") as tmp:
        repo = Path(tmp)
        src, dst = ctx.repo / "apps" / app, repo / "apps" / app
        dst.mkdir(parents=True)
        for f in src.iterdir():
            if f.is_symlink():
                continue
            if f.is_file():
                shutil.copyfile(f, dst / f.name)
            elif f.is_dir() and f.name == "previews":
                shutil.copytree(f, dst / f.name, symlinks=True)
        (dst / "paas.toml").write_text(paas_text)
        return pctl.build_spec(ctx, app, env, repo=repo)


def propose(pctl, ctx, app: str, env: str, changes: dict) -> dict:
    pctl.validate_target(app, env)
    if env == "preview" or "--" in env:
        raise SettingsError("previews take their settings from the app's [env.preview]: change that environment")
    want = clean(pctl, changes)
    f, text = _file(pctl, ctx, app)
    now = current(pctl, ctx, app, env)["settings"]
    want = {k: v for k, v in want.items() if v != now.get(k) and not (k == "cpus" and float(now[k]) == v)}
    new = edit_text(text, env, want) if want else text
    valid = {"ok": True, "errors": []}
    old_spec = new_spec = None
    try:
        old_spec = _spec(pctl, ctx, app, env, text)
        new_spec = _spec(pctl, ctx, app, env, new)
        valid["errors"] = [str(v) for v in new_spec.get("violations", [])] + hostclaims.refusals(pctl, ctx, app, env, want.get("hosts"))
        valid["ok"] = not valid["errors"]
    except pctl.PctlError as e:
        valid = {"ok": False, "errors": [str(e)]}
    except Exception as e:                              # the validator must never take Bridge down
        valid = {"ok": False, "errors": [f"validator error: {type(e).__name__}: {str(e)[:120]}"]}
    risks = []
    if "hosts" in want:
        gone = [h for h in now["hosts"] if h not in want["hosts"]]
        if gone:
            risks.append({"level": "medium", "text": f"{', '.join(gone)} will no longer reach this app"})
        if not want["hosts"]:
            risks.append({"level": "medium", "text": "no host name left: nothing outside this server reaches the app"})
    if want.get("private") is True:
        risks.append({"level": "info", "text": "private: only a browser opened from Bridge reaches it"})
    if want.get("private") is False:
        risks.append({"level": "medium", "text": "public as soon as the change is live"})
    capacity = None
    with contextlib.suppress(Exception):
        if old_spec and new_spec and "memory" in want:
            st = pctl.status(ctx)
            budget, committed = st["host"]["memory_budget"], st["host"]["committed_app_memory"]
            old_m = pctl.services_memory(old_spec["compose"], old_spec["env_config"])
            new_m = pctl.services_memory(new_spec["compose"], new_spec["env_config"])
            peak = committed + new_m if new_spec["env_config"]["strategy"] == "blue-green" else committed - old_m + new_m
            capacity = {"before": old_m, "after": new_m, "peak": peak, "budget": budget, "fits": peak <= budget}
            if new_m < old_m:
                risks.append({"level": "info", "text": "less memory: if the app needs more, it is restarted"})
            if peak > budget:
                risks.append({"level": "high", "text": f"needs {pctl.fmt_bytes(peak)} while the new release starts, "
                                                       f"the memory budget is {pctl.fmt_bytes(budget)}"})
    diff = "".join(difflib.unified_diff(text.splitlines(keepends=True), new.splitlines(keepends=True),
                                        f"a/apps/{app}/paas.toml", f"b/apps/{app}/paas.toml"))
    return {"app": app, "env": env, "base": _sha(text), "changes": want, "nothing": not want,
            "redeploys": bool(old_spec and new_spec and old_spec["release"] != new_spec["release"]),
            "file": f"apps/{app}/paas.toml", "content": new, "diff": diff, "validation": valid, "risks": risks,
            "capacity": capacity, "mode": write_mode(pctl, ctx)}


# ------------------------------------------------------------------------------------------ apply
def apply(pctl, ctx, app: str, env: str, changes: dict, base: str, who: str) -> dict:
    """Standalone servers only: commit the new paas.toml, signed with this host's key, then start reconcile."""
    pr = propose(pctl, ctx, app, env, changes)
    if pr["mode"] != "local-commit":
        raise SettingsError("this server does not sign the state repository itself: commit the file shown here to "
                            "your state repository and sign the commit")
    if pr["nothing"]:
        raise SettingsError("nothing to change")
    if not pr["validation"]["ok"]:
        raise SettingsError("fix these first: " + "; ".join(pr["validation"]["errors"][:3]))
    if pr["capacity"] and not pr["capacity"]["fits"]:
        raise SettingsError("not enough memory on this server for that while the new release starts")
    if not re.fullmatch(r"[0-9a-f]{64}", base or "") or base != pr["base"]:
        raise SettingsError("the app's settings changed since this page loaded: review the change again")
    sha, unit = commit_and_reconcile(pctl, ctx, {f"apps/{app}/paas.toml": pr["content"]}, (f"apps/{app}/paas.toml", base),
                                     f"{app}/{env}: {', '.join(sorted(pr['changes']))} via {PRODUCT['console']} by {who}",
                                     f"settings of {app}/{env}", f"paas-settings-{app}")
    ctx.event("app.settings_changed", app=app, env=env, settings=sorted(pr["changes"]), commit=sha[:12], by=who)
    return {"app": app, "env": env, "commit": sha, "unit": unit, "since": pctl.iso(), "changes": pr["changes"]}


def hand_over(files: dict, out: Path) -> None:
    """Files that a person takes away to commit. None is secret as it is, so the account that used sudo can read them too:
    under root's umask it could not copy to its own computer what it had been told to."""
    before = os.umask(0o022)
    try:
        out.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (out / name).write_bytes(content if isinstance(content, bytes) else content.encode())
    finally:
        os.umask(before)


def write_out(files: dict, out: Path) -> str:
    """The files of a change, for a state repository this server does not sign, and what their owner does with them."""
    hand_over({rel.rpartition("/")[2]: content for rel, content in files.items()}, out)
    app = next(iter(files)).rpartition("/")[0]                             # all of them are one app's
    return (f"not committed. Next: copy {' and '.join(f'{out}/' + rel.rpartition('/')[2] for rel in sorted(files))} to {app}/ in your state "
            "repository, commit signed, push")


def commit_and_reconcile(pctl, ctx, files: dict, base: tuple[str, str | None] | list, message: str, what: str,
                         unit_prefix: str) -> tuple[str, str]:
    """Standalone servers: write `files` (path in the state repository -> text or bytes) in a fresh clone, commit them
    signed with this host's key, push, and start reconcile. `base` = (path, sha256 it must still have; None:
    the file must not exist yet), or a list of them. Returns (commit, reconcile unit)."""
    go = pctl.gitops_status(ctx)
    if go["reconcile_paused"]:
        raise SettingsError(f"automatic deploys are paused by the owner: resume them first "
                            f"({PRODUCT['cli']} automation resume reconcile)")
    key, principal = next((s["signing_key"], s["principal"]) for s in go["signers"] if s.get("signing_key"))
    with tempfile.TemporaryDirectory(prefix="paas-settings-", dir=__import__("gittrust").tmp_base(ctx)) as tmp:
        wd = Path(tmp) / "state"
        pctl.git(ctx, "clone", "--quiet", "--branch", ctx.p["repo_branch"], ctx.p["repo_url"], str(wd))
        for path, sha in base if isinstance(base, list) else [base]:
            bf = wd / path
            if sha is None:
                if bf.exists() or bf.is_symlink():
                    raise SettingsError(f"the state repository already has {path}: review the change again")
            elif not bf.is_file() or bf.is_symlink() or hashlib.sha256(safefs.read_bytes(bf)).hexdigest() != sha:
                raise SettingsError(f"the state repository has a newer {path} than this server has applied: wait for "
                                    "the next reconcile, then review the change again")
        for rel, content in files.items():
            dst = wd / rel
            if not str(dst.resolve()).startswith(str(wd.resolve()) + "/") or dst.is_symlink():
                raise SettingsError(f"refusing to write {rel}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                dst.write_bytes(content)
            else:
                dst.write_text(content)
            pctl.git(ctx, "-C", str(wd), "add", "--", rel)
        pctl.git(ctx, "-C", str(wd), "-c", f"user.name={PRODUCT['name']} {PRODUCT['console']}", "-c",
                 f"user.email={principal}", "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "commit", "-q",
                 "-S", "-m", message)
        sha = pctl.git(ctx, "-C", str(wd), "rev-parse", "HEAD").stdout.strip()
        pctl.git(ctx, "-C", str(wd), "push", "--quiet", "origin", f"HEAD:{ctx.p['repo_branch']}")
    unit = f"{unit_prefix}-{_secrets.token_hex(3)}"
    pctl.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description",
              f"{PRODUCT['name']} {what}", shutil.which(PRODUCT["cli"]) or f"/usr/local/sbin/{PRODUCT['cli']}",
              "reconcile"])
    return sha, unit
