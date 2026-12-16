"""Clone an app environment: a new [env.<to>] that is a copy of [env.<from>] (docs/environments.md).

A clone is a change to paas.toml in the state repository, like a settings change from Bridge, and travels the same way
(a signed commit on a standalone server, otherwise a file and its diff for the owner to commit). What it copies:

* every setting of the source environment, its tables ([env.<from>.variables], [env.<from>.bindings.NAME], ...)
  included, with the host names replaced and `private = true` unless asked otherwise;
* the sealed secrets, only when asked (`secrets = "copy"`): resealed for the new environment under
  secrets.<to>.env.age (decrypted on this server with the source's scope checked, the scope line changed to the new
  environment, encrypted again to the state repository's recipients); `drop` leaves named keys out. 0.18 and 0.19
  copied the ciphertext, whose scope line names the source, so the clone's every deploy was refused (R7-6);
* the data, only when asked (`data = true`): `seed = "<from>"`, so each new PostgreSQL database and each volume of the
  clone starts as a copy of the source's, once, when the clone's first release creates it. Never over existing data.

Bindings stay environment-scoped: the clone gets databases and roles of its own (<db>_<to>), never the source's."""
import contextlib
import difflib
import json
import re
import tomllib

import appsettings as _as
from product import PRODUCT
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

SECRETS = ("none", "copy")
# Values that act on real money or real people: a clone that keeps them pays, mails and posts like production does.
# Only the key NAMES are ever reported.
LIVE_VALUE = re.compile(r"^(sk_live_|rk_live_|pk_live_|whsec_|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|xox[abposr]-|SG\.|"
                        r"key-[0-9a-f]{32}|re_[A-Za-z0-9]{8,}|live_[A-Za-z0-9]{8,}|AC[0-9a-f]{32}|SK[0-9a-f]{32})")
LIVE_NAME = re.compile(r"(STRIPE|PAYPAL|BRAINTREE|ADYEN|SQUARE|MOLLIE|SMTP|MAIL|SENDGRID|POSTMARK|RESEND|TWILIO|"
                       r"VONAGE|SLACK|DISCORD|TELEGRAM|WEBHOOK|FIREBASE|APNS|FCM|ONESIGNAL|SEGMENT|OPENAI|ANTHROPIC)")


class CloneError(Exception):
    pass


def _blocks(lines: list[str], src: str) -> list[tuple[int, int]]:
    """Line ranges of [env.<src>] and every table below it ([env.<src>.x], [[env.<src>.x]]), each without the blank
    and comment lines that close it (those usually introduce the next table)."""
    out = []
    for i, ln in enumerate(lines):
        hd = _as._header(ln)
        if hd is None:
            continue
        name = hd.strip("[]")
        if name == f"env.{src}" or name.startswith(f"env.{src}."):
            end = next((j for j in range(i + 1, len(lines)) if _as._header(lines[j]) is not None), len(lines))
            while end > i + 1 and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
                end -= 1
            out.append((i, end))
    return out


def _set_key(lines: list[str], table: str, key: str, value) -> None:
    """Set (value not None) or remove (None) a single-line key of a plain table."""
    start, end = _as._bounds(lines, table)
    at = next((i for i in range(start + 1, end) if re.match(rf"\s*{key}\s*=", lines[i])), None)
    if at is not None and not _as._single_line(lines[at]):
        raise CloneError(f"{key} spans several lines in [{table}]: clone it in the state repository")
    if value is None:
        if at is not None:
            del lines[at]
        return
    new = f"{key} = {_as._toml(value)}"
    if at is None:
        stop = end
        while stop > start + 1 and not lines[stop - 1].strip():
            stop -= 1
        lines.insert(stop, new)
    else:
        lines[at] = new


def clone_text(text: str, src: str, dst: str, hosts: list[str], private: bool, secrets: str, data: bool) -> str:
    """paas.toml with [env.<dst>] added as a copy of [env.<src>]; everything else stays exactly as it was. The result is
    read back and must be the old file plus the expected new environment, or nothing is written."""
    old = tomllib.loads(text)
    envs = old.get("env") or {}
    if src not in envs or src == "preview":
        raise CloneError(f"paas.toml has no environment {src!r} to clone")
    if dst in envs:
        raise CloneError(f"{dst!r} already exists")
    lines = text.splitlines()
    blocks = _blocks(lines, src)
    if not blocks or _as._header(lines[blocks[0][0]]).strip("[]") != f"env.{src}":
        raise CloneError(f"[env.{src}] is not a plain table in paas.toml: clone it in the state repository")
    new = []
    for s, e in blocks:
        head = _as._header(lines[s])
        dbl = head.startswith("[[")
        name = head.strip("[]")
        name = f"env.{dst}" + name[len(f"env.{src}"):]
        new += ["", f"[[{name}]]" if dbl else f"[{name}]", *lines[s + 1:e]]
    out_lines = lines + new
    table = f"env.{dst}"
    _set_key(out_lines, table, "hosts", list(hosts))
    _set_key(out_lines, table, "private", True if private else None)
    _set_key(out_lines, table, "secrets", f"secrets.{dst}.env.age" if secrets == "copy" and envs[src].get("secrets") else None)
    _set_key(out_lines, table, "seed", src if data else None)
    out = "\n".join(out_lines).rstrip("\n") + "\n"
    expect = json.loads(json.dumps(old))
    want = json.loads(json.dumps(envs[src]))
    want["hosts"] = list(hosts)
    want.pop("private", None)
    if private:
        want["private"] = True
    want.pop("secrets", None)
    if secrets == "copy" and envs[src].get("secrets"):
        want["secrets"] = f"secrets.{dst}.env.age"
    want.pop("seed", None)
    if data:
        want["seed"] = src
    expect["env"][dst] = want
    try:
        got = tomllib.loads(out)
    except tomllib.TOMLDecodeError as e:
        raise CloneError(f"paas.toml is laid out in a way {PRODUCT['console']} cannot clone safely ({e}): clone the "
                         "environment in the state repository") from e
    if got != expect:
        raise CloneError(f"paas.toml is laid out in a way {PRODUCT['console']} cannot clone safely: clone the "
                         "environment in the state repository")
    return out


def _sizes(pctl, ctx, app: str, src: str, spec: dict | None) -> dict:
    """What a data copy would move: each volume of the source and each PostgreSQL database it binds (best effort)."""
    out = {"volumes": {}, "databases": {}}
    if not spec:
        return out
    for vname in (spec["compose"].get("volumes") or {}):
        with contextlib.suppress(Exception):
            info = json.loads(pctl.run(["docker", "volume", "inspect", pctl.vol_name(app, src, vname)]).stdout)[0]
            out["volumes"][vname] = pctl.tree_bytes(info["Mountpoint"])
    import services as _svc
    for name, b in (spec["meta"].get("bindings") or {}).items():
        with contextlib.suppress(Exception):
            svc = _svc.load(ctx, b["service"])
            if svc and svc.get("kind") == "postgres":
                n = _svc._exec(pctl, svc, f"SELECT pg_database_size('{b['database']}')").strip()
                out["databases"][name] = int(n)
    return out


def _recipients(pctl, ctx) -> tuple[list[str], str]:
    """Who the resealed file is encrypted to: the state repository's keys/recipients.txt (so its owners can still
    open and edit it), and always this server's own key (so it can deploy it)."""
    from pathlib import Path
    out, where = [], "this server's key"
    rec = ctx.repo / "keys" / "recipients.txt"
    if rec.is_file() and not rec.is_symlink():
        out = [ln.strip() for ln in safefs.read_text(rec).splitlines() if ln.strip() and not ln.startswith("#")]
        where = "keys/recipients.txt"
    ident = Path(ctx.p["age_identity"])
    host = next((f for f in (ident.with_suffix(".recipient"), ident.parent / "host.recipient") if f.is_file()), None)
    host_key = safefs.read_text(host).strip() if host else \
        pctl.run(["age-keygen", "-y", str(ident)]).stdout.strip()
    if host_key and host_key not in out:
        out.append(host_key)
    if out:
        pctl.native_age_recipients(out)
    return out, where


def reseal(pctl, ctx, ct: bytes, app: str, src: str, dst: str, drop: list[str] | tuple = ()) -> dict:
    """The source's secrets for the new environment: {"ciphertext", "keys", "dropped", "live", "recipients"}. The
    source's scope line is checked before anything is read (decrypt_secrets), and the new file carries the new scope:
    a ciphertext is never valid for two environments, so the isolation that R2/H2 built stays an invariant."""
    try:
        values = pctl.decrypt_secrets(ctx, ct, f"{app}/{src}")
    except pctl.PctlError as e:
        raise CloneError(f"{src}'s secrets could not be opened on this server for resealing: {e}") from e
    unknown = sorted(set(drop) - set(values))
    if unknown:
        raise CloneError(f"--drop-secret names keys {src} does not have: {', '.join(unknown)}")
    kept = {k: v for k, v in values.items() if k not in set(drop)}
    live = sorted(k for k, v in kept.items() if LIVE_VALUE.match(v or "") or LIVE_NAME.search(k))
    body = f"PAAS_SCOPE={app}/{dst}\n" + "".join(f'{k}="{v}"\n' for k, v in sorted(kept.items()))
    recips, where = _recipients(pctl, ctx)
    if not recips:
        raise CloneError("no age recipient to seal the clone's secrets to (keys/recipients.txt or this server's key)")
    out = pctl.run(["age", *sum((["-r", r] for r in recips), [])], input=body.encode(), binary=True).stdout
    check = pctl.decrypt_secrets(ctx, out, f"{app}/{dst}")           # the server can open it under the new scope
    if check != kept:
        raise CloneError("the resealed secrets did not read back the same: nothing written")
    return {"ciphertext": out, "keys": sorted(kept), "dropped": sorted(drop), "live": live, "recipients": where}


def propose(pctl, ctx, app: str, src: str, dst: str, hosts: list[str] | None = None, private: bool = True,
            secrets: str = "none", data: bool = False, drop: list[str] | None = None) -> dict:
    pctl.validate_target(app, src)
    if not isinstance(dst, str) or not pctl.ENV_RE.match(dst) or dst == "preview":
        raise CloneError(f"the new environment's name must match {pctl.ENV_RE.pattern} (letters and digits)")
    if pctl.PREVIEW_RE.match(src) or "--" in src:
        raise CloneError("previews are not cloned: clone the environment the preview was made from")
    if secrets not in SECRETS:
        raise CloneError(f"secrets: one of {', '.join(SECRETS)}")
    if hosts is None:
        hosts = [f"{app}-{dst}.{str(ctx.p['domain']).lower()}"]
    hs = [str(h).strip().lower().rstrip(".") for h in hosts if str(h).strip()]
    if len(hs) > _as.MAX_HOSTS or not all(pctl.HOST_RE.match(h) for h in hs):
        raise CloneError("hosts: up to 20 host names such as app-staging.example.org")
    f, text = _as._file(pctl, ctx, app)
    paas = tomllib.loads(text)
    new = clone_text(text, src, dst, hs, bool(private), secrets, bool(data))
    files = {f"apps/{app}/paas.toml": new}
    src_secret = (paas["env"][src].get("secrets") or None)
    sealed = None
    if drop and secrets != "copy":
        raise CloneError("--drop-secret goes with --secrets copy")
    if secrets == "copy" and src_secret:
        sp = ctx.repo / "apps" / app / src_secret
        if sp.is_symlink() or not sp.is_file():
            raise CloneError(f"{src_secret} is missing in the state repository")
        if (ctx.repo / "apps" / app / f"secrets.{dst}.env.age").exists():
            raise CloneError(f"secrets.{dst}.env.age already exists in the state repository")
        sealed = reseal(pctl, ctx, safefs.read_bytes(sp), app, src, dst, tuple(drop or ()))
        files[f"apps/{app}/secrets.{dst}.env.age"] = sealed["ciphertext"]
    valid = {"ok": True, "errors": []}
    src_spec = new_spec = None
    try:
        src_spec = _as._spec(pctl, ctx, app, src, text)
        new_spec = _spec_with(pctl, ctx, app, dst, new, files)
        valid["errors"] = [str(v) for v in new_spec.get("violations", [])]
        valid["ok"] = not valid["errors"]
    except pctl.PctlError as e:
        valid = {"ok": False, "errors": [str(e)]}
    except Exception as e:                              # the validator must never take Bridge down
        valid = {"ok": False, "errors": [f"validator error: {type(e).__name__}: {str(e)[:120]}"]}
    risks = []
    if src_secret and secrets == "copy":
        risks.append({"level": "medium", "text": f"the clone gets {src}'s secrets, resealed for {dst} "
                                                 f"({len(sealed['keys'])} keys, sealed to {sealed['recipients']}): payment, "
                                                 "mail and API keys act on the same accounts as the source does"})
        if sealed["live"]:
            risks.append({"level": "high", "text": "these look like live payment, mail or messaging credentials: "
                                                   f"{', '.join(sealed['live'])}. Leave them out with --drop-secret KEY "
                                                   "(or replace them with test keys) unless the copy must act for real"})
    elif src_secret:
        risks.append({"level": "info", "text": f"no secrets: add secrets.{dst}.env.age before the app needs them"})
    if not private:
        risks.append({"level": "medium" if data else "info",
                      "text": "public as soon as it is live" + (", with a copy of the source's data" if data else "")})
    sizes = _sizes(pctl, ctx, app, src, src_spec) if data else {"volumes": {}, "databases": {}}
    if data:
        risks.append({"level": "info", "text": f"the clone's databases and volumes start as copies of {src}'s; scheduled "
                                               "database jobs in the copy are switched off"})
        if new_spec and not new_spec["meta"].get("bindings") and not (new_spec["compose"].get("volumes") or {}):
            risks.append({"level": "info", "text": "this app keeps no data in a database or volume: nothing to copy"})
    jobs = sorted((new_spec or {}).get("meta", {}).get("jobs") or {})
    if jobs:
        risks.append({"level": "info", "text": f"scheduled jobs that list {dst} run there too: {', '.join(jobs)}"})
    capacity = None
    with contextlib.suppress(Exception):
        if new_spec:
            st = pctl.status(ctx)
            budget, committed = st["host"]["memory_budget"], st["host"]["committed_app_memory"]
            need = pctl.services_memory(new_spec["compose"], new_spec["env_config"])
            capacity = {"after": need, "peak": committed + need, "budget": budget, "fits": committed + need <= budget}
            if committed + need > budget:
                risks.append({"level": "high", "text": f"needs {pctl.fmt_bytes(need)}; {pctl.fmt_bytes(budget - committed)} "
                                                       "of the memory budget is left"})
    diff = "".join(difflib.unified_diff(text.splitlines(keepends=True), new.splitlines(keepends=True),
                                        f"a/apps/{app}/paas.toml", f"b/apps/{app}/paas.toml"))
    return {"app": app, "from": src, "env": dst, "base": _as._sha(text), "hosts": hs, "private": bool(private),
            "secrets": secrets if src_secret else "none", "data": bool(data), "sizes": sizes,
            "secret_keys": sealed["keys"] if src_secret and secrets == "copy" else [],
            "dropped_secrets": sealed["dropped"] if src_secret and secrets == "copy" else [],
            "files": sorted(files), "content": new, "diff": diff, "validation": valid, "risks": risks,
            "capacity": capacity, "mode": _as.write_mode(pctl, ctx), "_files": files}


def _spec_with(pctl, ctx, app: str, env: str, paas_text: str, files: dict) -> dict:
    """The clone's first release, from a scratch copy of the app's directory with the new files in it."""
    import shutil
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory(prefix="paas-clone-") as tmp:
        repo = Path(tmp)
        src, dst = ctx.repo / "apps" / app, repo / "apps" / app
        dst.mkdir(parents=True)
        for fl in src.iterdir():
            if fl.is_symlink():
                continue
            if fl.is_file():
                shutil.copyfile(fl, dst / fl.name)
            elif fl.is_dir() and fl.name == "previews":
                shutil.copytree(fl, dst / fl.name, symlinks=True)
        for rel, content in files.items():
            p = repo / rel
            if isinstance(content, bytes):
                p.write_bytes(content)
            else:
                p.write_text(content)
        (dst / "paas.toml").write_text(paas_text)
        return pctl.build_spec(ctx, app, env, repo=repo)


def public(pr: dict) -> dict:
    return {k: v for k, v in pr.items() if not k.startswith("_")}


def apply(pctl, ctx, app: str, src: str, dst: str, base: str, who: str, **kw) -> dict:
    """Standalone servers only: commit the clone (paas.toml, and the copied secrets when asked), then reconcile."""
    pr = propose(pctl, ctx, app, src, dst, **kw)
    if pr["mode"] != "local-commit":
        raise CloneError("this server does not sign the state repository itself: commit the files shown here to your "
                         "state repository and sign the commit")
    if not pr["validation"]["ok"]:
        raise CloneError("fix these first: " + "; ".join(pr["validation"]["errors"][:3]))
    if pr["capacity"] and not pr["capacity"]["fits"]:
        raise CloneError("not enough memory on this server for another environment of this size")
    if not re.fullmatch(r"[0-9a-f]{64}", base or "") or base != pr["base"]:
        raise CloneError("the app's settings changed since this page loaded: review the clone again")
    try:
        sha, unit = _as.commit_and_reconcile(
            pctl, ctx, pr["_files"], (f"apps/{app}/paas.toml", base),
            f"{app}/{dst}: clone of {src}{' with its data' if pr['data'] else ''} via {PRODUCT['console']} by {who}",
            f"clone of {app}/{src}", f"paas-settings-{app}")
    except _as.SettingsError as e:
        raise CloneError(str(e)) from e
    ctx.event("env.cloned", app=app, env=dst, source=src, data=pr["data"], secrets=pr["secrets"], commit=sha[:12], by=who)
    return {"app": app, "env": dst, "from": src, "commit": sha, "unit": unit, "since": pctl.iso(), "hosts": pr["hosts"]}
