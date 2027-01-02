"""An app's secrets on their way from the encrypted file to its containers, in memory only."""
from __future__ import annotations

import contextlib
import os
import re
import shutil
from pathlib import Path

BINDING_ENV_FILE, BINDING_RAW_FILE = ".binding.env", ".binding.raw"


def decrypt_secrets(pctl, ctx, ciphertext: bytes, scope: str) -> dict[str, str]:
    """Decrypt and check the embedded PAAS_SCOPE=<app>/<env> binding: every
    ciphertext is encrypted to the same host key, so without it app A could ship a copy of
    app B's secrets file and receive B's plaintext."""
    ident = ctx.p["age_identity"]
    p = pctl.run(["age", "-d", "-i", ident], input=ciphertext, binary=True)
    values = pctl.parse_dotenv(p.stdout)
    got = values.pop("PAAS_SCOPE", None)   # not a secret: must not enter the redaction set
    pctl._KNOWN_SECRETS.update(v for v in values.values() if v and len(v) >= 6)
    if got != scope:
        raise pctl.PctlError(f"secrets scope mismatch: file is bound to {got!r}, expected {scope!r}")
    return values


def dotenv(pctl, scope: str, values: dict) -> bytes:
    """What is encrypted: the scope line, then a quoted value on each line. Each is read back first, so that the app gets
    what was given: unquoted, a value that itself begins and ends with a quote lost both, and spaces at its ends went too."""
    def same(k, v) -> bool:
        with contextlib.suppress(pctl.PctlError, UnicodeError):
            return pctl.parse_dotenv(f'{k}="{v}"'.encode()) == {k: v}
        return False
    if bad := sorted(k for k, v in values.items() if not same(k, v)):
        raise pctl.PctlError(f"{', '.join(bad)}: a secret is one line of text",
                             hint="a file of several lines (a PEM key) goes in as base64: base64 -w0 FILE, and the app decodes it")
    return (f"PAAS_SCOPE={scope}\n" + "".join(f'{k}="{v}"\n' for k, v in sorted(values.items()))).encode()


def recipients(pctl, ctx) -> tuple[list[str], str]:
    """Who a secrets file is encrypted to: the state repository's keys/recipients.txt (so its owners can still
    open and edit it), and always this server's own key (so it can deploy it)."""
    import safefs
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


def seal(pctl, ctx, scope: str, values: dict) -> tuple[bytes, str]:
    """An environment's secrets file, and who it is encrypted to. Opened again here before anybody commits it."""
    recips, where = recipients(pctl, ctx)
    if not recips:
        raise pctl.PctlError("no age recipient to encrypt to (keys/recipients.txt or this server's key)")
    out = pctl.run(["age", *sum((["-r", r] for r in recips), [])], input=dotenv(pctl, scope, values), binary=True).stdout
    if pctl.decrypt_secrets(ctx, out, scope) != values:
        raise pctl.PctlError("the encrypted secrets did not read back the same: nothing written")
    return out, where


def load_redactions(pctl, ctx, app: str, env: str) -> None:
    """Teach redact() the active secret values of app/env (used before showing logs): the files root materialized for
    the running release (secrets and bindings, on tmpfs; that covers the bindings' passwords, which the secrets file
    does not hold) and the release's secrets file. Root's: the broker's user reads neither since A-BROKER-UID step 3b
    (the files are the containers', the host's age identity is hidden from it), so it asks host control for an app's
    logs and root redacts them there (app_journal, logfollow.follower)."""
    if pctl.in_broker():
        return
    act = ctx.active(app, env)
    if not act or not re.fullmatch(r"[0-9a-f]{12,64}", str(act.get("release") or "")):
        return
    pctl.tmpfs_redactions(ctx, f"{app}-{env}-{act['release'][:12]}")
    with contextlib.suppress(pctl.PctlError):
        spec = pctl.load_release(ctx, app, env, act["release"])
        import services
        for b in ((spec.get("meta") or {}).get("bindings") or {}).values():
            with contextlib.suppress(services.ServiceError, OSError, ValueError):
                services.load(ctx, b.get("service") or "")          # which says what of a binding is a name (redaction.names)
        if spec.get("_secrets_ct"):
            pctl.decrypt_secrets(ctx, spec["_secrets_ct"], f"{app}/{env}")


def tmpfs_redactions(pctl, ctx, project: str) -> int:
    """Register the values of a running release's materialized secret files (each read without following a link, at
    most 64 KB; the bindings' env file line by line). Returns how many values were added."""
    import safefs
    root = ctx.run / "secrets"
    d = root / project
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,140}", project) or d.is_symlink() or not d.is_dir():
        return 0
    found = set()
    for f in sorted(d.iterdir())[:500]:
        try:
            fd = safefs.open_file(f, os.O_RDONLY, 0, {root})
        except OSError:
            continue
        try:
            data = os.read(fd, 65536).decode(errors="replace")
        finally:
            os.close(fd)
        if f.name.startswith((BINDING_ENV_FILE, BINDING_RAW_FILE)):
            for line in data.splitlines():
                k, sep, v = line.partition("=")
                if sep and f.name.startswith(BINDING_RAW_FILE):
                    found.add(v)
                elif sep and len(v) >= 2 and v[0] == v[-1] == "'":
                    found.add(v[1:-1])
        else:
            found.add(data)                              # written as the exact value (materialize_secrets)
    found = {v for v in found if v and len(v) >= 6}
    pctl._KNOWN_SECRETS.update(found)
    return len(found)


def env_bindings(meta: dict | None) -> list[str]:
    """Names of bindings injected as environment variables (no secrets: decided from the manifest)."""
    return sorted(n for n, b in ((meta or {}).get("bindings") or {}).items() if b.get("inject") == "env")


def binding_env_file(pctl, ctx, project: str) -> Path:
    return ctx.run / "secrets" / project / BINDING_ENV_FILE


def _raw(envs: dict) -> bool:
    """Single quotes keep a value literal for every Compose, except one that holds a quote or ends in a backslash."""
    return any("'" in str(v) or str(v).endswith("\\") for v in envs.values())


def env_file(pctl, ctx, project: str, envs: dict, service: str = ""):
    """What `env_file` in the rendered override names: the quoted file, or the raw one, where a line is NAME=VALUE as it stands (Docker
    Compose 2.30). Up to 0.26 a value with a quote was refused, and one that ended in a backslash was a file Compose could not read.
    `service`: the file with what that service alone gets."""
    own = f".{service}" if service else ""
    quoted = binding_env_file(pctl, ctx, project)
    return {"path": str(quoted.with_name(BINDING_RAW_FILE + own)), "format": "raw"} if _raw(envs) else str(quoted.with_name(BINDING_ENV_FILE + own))


def binding_env_text(pctl, envs: dict) -> str:
    """The lines of the file env_file() names."""
    quote = "" if _raw(envs) else "'"
    for k, v in envs.items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) or any(c in str(v) for c in "\n\r\0"):
            raise pctl.PctlError(f"the value of {k} cannot be given as a variable: it has a line break")
    return "".join(f"{k}={quote}{v}{quote}\n" for k, v in sorted(envs.items()))


def materialize_secrets(pctl, ctx, spec: dict, bound: tuple[dict, dict] | None = None) -> list[str]:
    """Write decrypted secrets to tmpfs (/run) only; never to persistent disk. `bound`: other addresses for the bindings (rehearse.py)."""
    ct = spec.get("_secrets_ct")
    bindings = (spec.get("meta") or {}).get("bindings") or {}
    wanted = {} if spec["env_config"].get("preview") else (spec["env_config"].get("secrets_env") or {})
    if wanted and not ct:
        raise pctl.PctlError(f"{spec['app']}/{spec['env']}: secrets_env is set, but this environment has no secrets file")
    if not ct and not bindings:
        spec["_secret_keys"] = []
        return []
    values = pctl.decrypt_secrets(ctx, ct, f"{spec['app']}/{spec['env']}") if ct else {}
    if wanted:                            # secrets_env: the same values as environment variables, through the env file
        missing = sorted({k for k in wanted.values() if k not in values})
        if missing:
            raise pctl.PctlError(f"{spec['app']}/{spec['env']}: secrets_env names {', '.join(missing)}, which the secrets file does not set")
        shared, own = {}, {}
        for name, key in wanted.items():
            service, _, var = name.rpartition(".")
            (own.setdefault(service, {}) if service else shared)[var] = values[key]
        spec["_binding_env"], spec["_own_env"] = shared, own
    if bindings:
        import services as _svc
        files, envs = bound or _svc.binding_secrets(pctl, ctx, bindings)
        values.update(files)
        spec["_binding_env"] = {**(spec.get("_binding_env") or {}), **envs}
        pctl._KNOWN_SECRETS.update(v for v in list(files.values()) + list(envs.values()) if v)
    sdir = pctl.under(ctx.run / "secrets", ctx.run / "secrets" / spec["project"])
    uids = set()
    for name in spec["env_config"]["secrets_for"]:
        user = str(spec["compose"]["services"].get(name, {}).get("user", "0")).split(":")[0]
        uids.add(int(user) if user.isdigit() else 0)
    owner = ctx.host_uid(sorted(uids)[0] if len(uids) == 1 else 0)
    # the apps' secrets are not the broker's (excluded, so private: no ACL); on descriptors, so
    # a link swapped in after under() checked the path is refused, not chmodded. root-owned: the container
    # uid can read its files, never replace them
    pctl.ensure_dir(sdir.parent, 0o711, private=True)
    pctl.ensure_dir(sdir, 0o711, private=True, expect_uid=0)
    for k, val in values.items():
        pctl.write_atomic(sdir / k, val, mode=0o400, uid=owner)
    for service, envs in {"": spec.get("_binding_env"), **(spec.get("_own_env") or {})}.items():
        if envs:                          # read by compose (root) only; the containers get the variables
            f = env_file(pctl, ctx, spec["project"], envs, service)
            pctl.write_atomic(Path(f["path"] if isinstance(f, dict) else f), binding_env_text(pctl, envs), mode=0o400, uid=0)
    spec["_secret_keys"] = sorted(values)
    return spec["_secret_keys"]


def secrets_restore(pctl, ctx) -> dict:
    """Runs as docker.service ExecStartPre: must not call docker."""
    done, failed = [], []
    for app, env in pctl.all_active(ctx):
        act = ctx.active(app, env)
        if not act:          # removed concurrently (destroy/gc) since all_active() listed it
            continue
        try:
            spec = pctl.load_release(ctx, app, env, act["release"])
            # binding-only apps (no secrets file) have files on tmpfs too: restore both
            if spec.get("_secrets_ct") or (spec.get("meta") or {}).get("bindings"):
                pctl.materialize_secrets(ctx, spec)
                done.append(f"{app}/{env}")
        except Exception as e:  # keep going: one bad app must not block the others
            failed.append(f"{app}/{env}: {e}")
    import services as _svc
    for svc in _svc.all_services(ctx):            # data planes: their components' files live on tmpfs too
        if svc.get("kind") in ("supabase", "s3"):
            try:
                import objectstore
                import supabase as _sb
                (_sb if svc["kind"] == "supabase" else objectstore).materialize(_svc, pctl, ctx, svc)
                done.append(f"service {svc['name']}")
            except Exception as e:  # noqa: BLE001
                failed.append(f"service {svc['name']}: {e}")
    if failed:
        pctl.log("error", "secrets-restore incomplete", failed=failed)
    return {"restored": done, "failed": failed}


def remove_secrets(ctx, project: str) -> None:
    shutil.rmtree(ctx.run / "secrets" / project, ignore_errors=True)
