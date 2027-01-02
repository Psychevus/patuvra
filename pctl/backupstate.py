"""What this server knows of its backups: where they go, when each last ran and how it ended, what the storage promises
about them, and what the recovery kit holds. The runs themselves are backuprun.py's."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
from pathlib import Path

import clock
import readmodels
import resticcmd
import safefs

BACKUP_STATUS = "backup/status.json"      # the copy Bridge shows, in the state tree (root writes it)


def backup_env(pctl, ctx) -> dict:
    path, export = Path(ctx.p["backup_env"]), str(getattr(ctx, "repository", None) or "").startswith(resticcmd.EXPORT)
    if not path.exists() and not export:
        raise pctl.PctlError(f"backups are not configured ({path} is missing)", hint="docs/runbooks/backup-restore.md, \"Set it up\"")
    env = dict(os.environ)
    vals = pctl.parse_dotenv(safefs.read_bytes(path)) if path.exists() else {}      # a server without backups has exports all the same
    if getattr(ctx, "repository", None):       # pctl recovery restore --repository: a copy of it, on this machine
        vals = {k: v for k, v in vals.items() if k not in ("RESTIC_EPOCH", "RESTIC_REPOSITORY_BASE")} | {"RESTIC_REPOSITORY": ctx.repository}
    if getattr(ctx, "restic_password", None):  # and the kit's password file, before it is installed
        vals["RESTIC_PASSWORD_FILE"] = ctx.restic_password
    if export:                                 # what is encrypted in one: the kit's key opens it, until that is installed
        import openrepo
        vals[openrepo.IDENTITY] = str(getattr(ctx, "export_identity", None) or ctx.p["age_identity"])
    if monthly_epochs(vals):
        vals["RESTIC_REPOSITORY"] = backup_repository(vals)
    if vals.get("RESTIC_REPOSITORY", "").startswith("sftp:"):          # with the kit's keys while a lost server is put back
        vals[resticcmd.SSH_ARGS] = resticcmd.ssh_args(Path(getattr(ctx, "restic_password", None) or ctx.p["age_identity"]).parent)
    pctl._KNOWN_SECRETS.update(v for k, v in vals.items() if len(v) >= 8 and re.search(r"KEY|SECRET|PASS|TOKEN|REPOSITORY", k))
    env.update(vals)
    return env


def backup_epoch(when: dt.datetime | None = None) -> str:
    return (when or dt.datetime.now(dt.timezone.utc)).strftime("epoch-%Y-%m")


def monthly_epochs(vals: dict) -> bool:
    """Rolling sealed epochs (backup-restore.md): a fresh repository per calendar month below
    RESTIC_REPOSITORY_BASE, so every snapshot references only objects uploaded in its own month and an
    age-based bucket lock covers the newest snapshot completely; old epochs simply expire, no prune is ever needed."""
    return bool(vals.get("RESTIC_REPOSITORY_BASE")) and vals.get("RESTIC_EPOCH") == "monthly"


def backup_repository(vals: dict, when: dt.datetime | None = None) -> str:
    """The repository the backups write to now, from backup.env's values. Every reader of backup.env goes through
    it: until 0.24 only the backup itself knew the monthly layout, and root's record, Bridge, the doctor and the
    recovery kit read RESTIC_REPOSITORY alone, so the documented R2 setup was "a local directory on this host"."""
    if monthly_epochs(vals):
        return f"{vals['RESTIC_REPOSITORY_BASE'].rstrip('/')}/{backup_epoch(when)}"
    return vals.get("RESTIC_REPOSITORY", "")


def lock_rules(pctl, start: dt.date, months: int, lock_days: int) -> dict:
    """R2 bucket-lock rules for the next `months` epochs (applied once from the owner's computer with
    an admin token: `wrangler r2 bucket lock set BUCKET --file rules.json`) plus the lifecycle rule
    that expires epochs after their lock. locks/ is never locked (restic must delete its lock files).
    Each month also locks its own `lockprobe` object, beside the repository (restic reads only its own names
    there): 'Verify deletion protection' proves this month's rules with it, where one lockprobe/ for every month
    stayed locked after the rules for the months ran out."""
    if not 31 <= lock_days <= 400 or not 1 <= months <= 120:
        raise pctl.PctlError("lock days 31..400, months 1..120")
    rules, y, m = [], start.year, start.month
    for _ in range(months):
        ep = f"epoch-{y:04d}-{m:02d}"
        for sub in ("config", "keys/", "data/", "index/", "snapshots/", "lockprobe"):
            rules.append({"id": f"{ep}-{sub.strip('/')}", "enabled": True, "prefix": f"{ep}/{sub}",
                          "condition": {"type": "Age", "maxAgeSeconds": lock_days * 86400}})
        m += 1
        if m == 13:
            y, m = y + 1, 1
    # the probe of versions before 0.24, kept for a host that still runs one
    rules.append({"id": "lockprobe", "enabled": True, "prefix": "lockprobe/", "condition": {"type": "Age", "maxAgeSeconds": lock_days * 86400}})
    return {"lock": {"rules": rules},
            "lifecycle": {"rules": [{"id": "expire-epochs", "enabled": True, "conditions": {"prefix": "epoch-"},
                                     "deleteObjectsTransition": {"condition": {"type": "Age", "maxAge": (lock_days + 35) * 86400}}}]},
            "note": f"{len(rules)} lock rules (max 1000 per bucket); regenerate before {y:04d}-{m:02d}",
            "storage": f"about {round((lock_days + 35) / 30.4, 1)} full copies at most (one per live epoch) + daily changes"}


def recovery_overview(pctl, ctx) -> dict:
    import recovery
    return recovery.overview(pctl, ctx)


def _snapshots(pctl, ctx) -> list[dict] | None:
    """The newest snapshots; None when the repository did not answer. Up to 0.26 that was an empty list: with the backup
    target away for an hour, Bridge said that there were no snapshots."""
    if pctl.in_broker():                 # it cannot open the repository: the newest snapshots root last listed
        known = backup_facts(pctl, ctx).get("snapshots")
        return None if known is None else list(known)[-12:]
    if not Path(ctx.p["backup_env"]).exists():
        return []                        # no backups are configured: nobody to ask
    try:
        p = pctl.run(["restic", "snapshots", "--json", "--tag", "paas", "--no-lock"], env=pctl.backup_env(ctx), check=False, timeout=60)
        if p.returncode == 0:
            return [{"id": s["short_id"], "time": clock.utc(s["time"]), "paths": len(s.get("paths", []))}
                    for s in clock.newest_first(json.loads(p.stdout), lambda s: s["time"])[:12][::-1]]
        why = (p.stderr or "").strip().splitlines()[-1:]
    except Exception as e:               # noqa: BLE001 - no restic, no settings, no answer in time
        why = [f"{type(e).__name__}: {e}"]
    pctl.log("warn", "the snapshots could not be listed", error=pctl.redact("".join(why))[:300])
    return None


def try_build_config(pctl, app: str, paas: dict, dockerfile: str | None) -> dict:
    """The config for `pctl build run` of an app still built by CI: its [autodeploy] table as a server build, without
    the keys that belong to CI deliveries (require_ci, image, and the intake's workflow and events pins). The app's
    settings are not changed."""
    import autodeploy as ad
    if "autodeploy" not in paas:
        raise pctl.PctlError(f"{app} has no [autodeploy] table")
    raw = {k: v for k, v in paas["autodeploy"].items() if k not in ("require_ci", "image", "workflow", "events")}
    try:
        return ad.validate(app, {**raw, "build": "server", **({"dockerfile": dockerfile} if dockerfile else {})}, paas)
    except ad.AutodeployError as e:
        raise pctl.PctlError(str(e)) from e


def backup_run(pctl, ctx) -> dict:
    """Every service's databases, then the files; an error when any part was not stored (pctl/backuprun.py)."""
    import backuprun
    return backuprun.run(pctl, ctx)


def backup_verify(pctl, ctx, timeout: int = 7200, whole: bool = False) -> dict:
    """The repository's structure and a tenth of its data; `whole`: every byte, and without a lock, so that a drill on
    another machine can read a repository this server goes on writing to."""
    how = ["--read-data", "--no-lock"] if whole else ["--read-data-subset=10%"]
    code, said = resticcmd.ask_target(pctl, pctl.backup_env(ctx), "check", *how, limit=timeout * (12 if whole else 1))
    res = {"ok": code == 0, **({"error": pctl.redact(said)} if code else {})}
    ctx.event("backup.failed" if code else "backup.verify", stage="verify", **({"error": res["error"]} if code else {}))
    pctl.backup_note(ctx, "verify", **res, read_data_subset="100%" if whole else "10%")
    return res


BACKUP_LEDGER = "backup-status.json"      # root's own, in the ledger directory: what root judges


BACKUP_IMPORTED = ("kit", "restore_test", "drill")      # taken over once from the older copy (see backup_ledger_data)


def backup_ledger(ctx) -> Path:
    import jobs
    return jobs.mirror_dir(ctx) / BACKUP_LEDGER


def backup_ledger_data(pctl, ctx, take_over: bool = False) -> dict:
    """Root's record of the backups: the last run, check, restore test, drill and recovery kit, and the newest
    snapshot restic listed. Up to 0.24 root judged them from backup/status.json in the state tree and the event log,
    both of which the broker writes: a broker taken over could keep the doctor from saying that the restore keys
    changed since the last kit, or that the last backup is old, and set the backup metric. The ledger
    directory is root's (0700, outside every broker tree).

    The first time it is written (take_over: at an upgrade from 0.23 or older, by bootstrap's `pctl backup facts`) the
    kit, restore test and drill are taken over from the older copy, once: they have no other source, and they only
    decide reminders. Runs and checks are not: the next run says them, and the newest snapshot comes from restic
    itself. Read before that, the ledger is empty."""
    path = backup_ledger(ctx)
    import setaside
    if (d := setaside.load(pctl, ctx, path, 1 << 20)) or path.exists() or not take_over:
        return d
    old = pctl.read_json(ctx.state / BACKUP_STATUS, {}) or {}
    data = {k: old[k] for k in BACKUP_IMPORTED if isinstance(old, dict) and isinstance(old.get(k), dict)}
    if data:
        data["imported"] = {"from": str(ctx.state / BACKUP_STATUS), "at": pctl.iso(), "kinds": sorted(data)}
    return data


def _backup_ledger_write(pctl, ctx, data: dict) -> None:
    import jobs
    jobs.make_ledger(ctx)
    pctl.write_atomic(backup_ledger(ctx), json.dumps(data, indent=1), mode=0o600)
    view = ctx.state / BACKUP_STATUS                  # what Bridge shows: the same, written by root
    view.parent.mkdir(parents=True, exist_ok=True)
    pctl.write_atomic(view, json.dumps(data, indent=1))
    readmodels.cache_file(ctx, "backup_status").unlink(missing_ok=True)      # the doctor's next answer is about this one


INHERITED = ("run", "verify", "restore_test", "drill", "proof")


def from_a_copy(pctl, ctx, whose: str) -> dict | None:
    """The state in place came from another server, and its record of the backups with it: from here on that is what the other
    one did. Up to 0.27 Bridge showed the lost server's backups as this one's until the next hourly audit, and the doctor
    counted that server's newest snapshot as this one's backup for as long as it was young. The kit is taken over: the keys it
    holds came along. Returns the newest run of the other server that is known, for whoever asks what there is to go back to."""
    old = pctl.read_json(ctx.state / BACKUP_STATUS, {}) or {}
    old = old if isinstance(old, dict) else {}
    before = old.get("inherited")
    if not old.get("run") and isinstance(before, dict):         # it had taken over itself, and made none since
        old, whose = {**before, "kit": old.get("kit")}, str(before.get("from") or whose)
    data = {k: old[k] for k in ("kit",) if isinstance(old.get(k), dict)}
    data["inherited"] = {"from": whose, "at": pctl.iso(), **{k: old[k] for k in INHERITED if isinstance(old.get(k), dict)}}
    _backup_ledger_write(pctl, ctx, data)
    return data["inherited"].get("run")


def backup_record(pctl, ctx) -> dict:
    """The backups' status: root's ledger as root, the copy root writes for it in the broker."""
    if pctl.in_broker():
        d = pctl.read_json(ctx.state / BACKUP_STATUS, {}) or {}
        return d if isinstance(d, dict) else {}
    return backup_ledger_data(pctl, ctx)


def backups_judged(pctl, ctx) -> dict:
    """What the backup features of Bridge's integrations are judged from: where the backups write, and root's last
    probe of this month's deletion protection. Root's record in the broker."""
    return {"target": backup_facts(pctl, ctx).get("target"), "lock": pctl.backup_record(ctx).get("lock")}


def backup_lock_check(pctl, ctx) -> dict | None:
    """Root's own proof that this month's repository refuses a delete, with the backups' key from backup.env (no
    integration store, nothing the broker writes), recorded in root's ledger as "lock": what the claim "Backups
    cannot be deleted from this host" is judged from, each night after the backup. For monthly repositories on S3: R2's
    bucket locks at the bucket's root (integrations.py), Object Lock anywhere else (s3lock.py); None for anything else."""
    if pctl.in_broker():
        raise pctl.PctlError("deletion protection is checked by root, with the backups' own key")
    path = Path(ctx.p["backup_env"])
    if not path.exists():
        return None
    vals = pctl.parse_dotenv(safefs.read_bytes(path))
    repo = backup_repository(vals)
    t = backup_target(repo, monthly_epochs(vals))
    r2 = t["provider"] == "Cloudflare R2"
    if t["kind"] != "s3" or not t.get("epoch") or not t.get("bucket") or r2 and t.get("prefix"):
        return None
    import integrations as ig
    import s3lock
    acct = t["endpoint"].split(".", 1)[0]
    rec = {"ts": pctl.iso(), "epoch": t["epoch"], "endpoint": t["endpoint"], "bucket": t["bucket"],
           **({"prefix": t["prefix"]} if t.get("prefix") else {})}
    if r2 and t["endpoint"] != ig.R2_HOST.format(acct):
        rec.update(state="unknown", detail=f"{t['endpoint']} is not probed (only <account>.r2.cloudflarestorage.com)")
    else:
        cfg = {"account_id": acct, "bucket": t["bucket"], "access_key_id": vals.get("AWS_ACCESS_KEY_ID", ""),
               "secret_access_key": vals.get("AWS_SECRET_ACCESS_KEY", "")}
        pctl._KNOWN_SECRETS.update(v for k, v in cfg.items() if k in ("access_key_id", "secret_access_key") and len(v) >= 8)
        try:
            if r2:
                lock = ig.r2_verify_lock(cfg, t["epoch"])["lock"]
            else:
                where = s3lock.location(repo)
                lock = s3lock.verify(s3lock.Bucket(vals, where), f"{where['path']}/lockprobe") if where else {
                    "state": "unknown", "detail": "RESTIC_REPOSITORY_BASE does not read as s3:https://HOST/BUCKET"}
        except (ig.ProbeError, KeyError, ValueError) as e:
            lock = {"state": "unknown", "detail": f"the probe failed: {pctl.redact(str(e))[:200]}"}
        rec.update(state=lock["state"], detail=str(lock.get("detail", ""))[:300],
                   **{k: lock[k] for k in ("mode", "kept_days", "immutable") if lock.get(k) is not None})
    data = backup_ledger_data(pctl, ctx, take_over=True)
    data["lock"] = rec
    _backup_ledger_write(pctl, ctx, data)
    ctx.event("backup.lock_checked", epoch=rec["epoch"], state=rec["state"])
    return rec


def backup_note(pctl, ctx, kind: str, **fields) -> None:
    if pctl.in_broker():         # the backups, checks, restore tests and kits all run as root: nothing to keep here
        raise pctl.PctlError("the backups' status is written by root, outside the broker")
    data = backup_ledger_data(pctl, ctx, take_over=True)
    data[kind] = {"ts": pctl.iso(), **fields}
    if kind == "run" and fields.get("ok"):
        data.pop("inherited", None)                 # this server has a complete one of its own now
    _backup_ledger_write(pctl, ctx, data)
    try:                                    # what Bridge shows follows every backup, check, restore test and kit
        pctl.record_backup_facts(ctx)
    except Exception as e:  # the note itself is written; the record catches up with the hourly audit
        pctl.log("warn", "backups' record not written", error=pctl.redact(str(e))[:200])


def backup_target(repo: str, monthly: bool = False) -> dict:
    """Classify a restic repository string without exposing credentials: where does it live, and what
    does that protect against? 'off-server' never implies deletion protection on its own. For S3 it names the
    bucket and the path inside it (no secrets: the keys are in AWS_* variables), and with monthly repositories
    the month's epoch, which deletion protection is judged against."""
    r = (repo or "").strip()
    if not r:                   # RESTIC_REPOSITORY_BASE without RESTIC_EPOCH=monthly, or nothing: restic refuses to run
        return {"kind": "unset", "provider": "no repository", "endpoint": "backup.env", "where": "nowhere",
                "protects_against": [], "does_not_protect_against": ["anything: no backup can be written"]}
    kind = r.split(":", 1)[0] if ":" in r and not r.startswith("/") else "local"
    host, path, port = "", "", ""
    way = {"local": "none", "sftp": "ssh", **dict.fromkeys(("s3", "rest", "b2", "gs", "azure"), "tls")}.get(kind, "unknown")
    if kind != "local":
        rest = r.split(":", 1)[1]
        if rest.startswith("http://"):                       # restic encrypts what it writes; the names and the way stay open
            way = "plain"
        if rest.startswith("//"):                            # sftp://user@host:port/path
            auth, _, path = rest[2:].partition("/")
        elif "://" in rest:
            auth, _, path = rest.split("://", 1)[1].partition("/")
        elif kind == "s3":                                   # s3:host/bucket/path, restic's form without a scheme
            auth, _, path = rest.partition("/")
        else:
            auth = rest.split(":/", 1)[0]
        auth = auth.rsplit("@", 1)[-1]                       # never keep userinfo (credentials)
        host = auth[: auth.find("]") + 1] if auth.startswith("[") else auth.split(":")[0]
        port = auth[len(host) + 1:]
    loopback = kind == "local" or host in ("127.0.0.1", "localhost", "[::1]", "::1") or host.startswith("127.")
    provider = "Cloudflare R2" if host.rstrip(".").lower().endswith(".r2.cloudflarestorage.com") else \
        {"s3": "S3-compatible", "b2": "Backblaze B2", "sftp": "SFTP", "rest": "restic REST server",
         "local": "local directory"}.get(kind, kind)
    out = {"kind": kind, "provider": provider, "endpoint": host or "local path",
           "where": "this host" if loopback else "off-server",
           "transport": way, **({"port": int(port)} if port.isdigit() else {}),
           "protects_against": ["accidental deletion of app data", "a bad deploy or migration that corrupts volumes"],
           "does_not_protect_against": []}
    if loopback:
        out["does_not_protect_against"] += ["disk failure or loss of this host",
                                             "root compromise or ransomware (root can delete the repository)"]
    else:
        out["protects_against"].append("disk failure or loss of this host")
        out["does_not_protect_against"].append(
            "root compromise or ransomware, unless deletion protection (bucket lock) is configured and verified")
    if kind == "s3":
        parts = [x for x in path.split("?", 1)[0].split("/") if x]
        out["bucket"] = parts[0] if parts else ""
        out["prefix"] = "/".join(parts[1:-1] if monthly else parts[1:])   # above the month's repository
    if monthly:
        out["epoch"] = r.rstrip("/").rsplit("/", 1)[-1]
    return out


OFFSITE_STATUS = "/var/lib/paas-offsite-telegram/status.json"


def offsite_status(pctl, ctx) -> dict | None:
    """Root: the add-on's status file, only the fields offsite_copy reads."""
    try:
        s = safefs.load_json(Path(ctx.p.get("offsite_status") or OFFSITE_STATUS), 1 << 20)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(s, dict):
        return None
    return {k: s[k] for k in ("state", "at", "bytes", "name", "where") if isinstance(s.get(k), (str, int, float))}


def offsite_copy(pctl, ctx, max_age_h: float = 36) -> dict | None:
    """A fresh copy of the whole backup repository delivered off this host by an add-on outside the backup target
    (for example a daily job that sends the encrypted package of `pctl vault package` somewhere the owner keeps).
    The add-on is not part of the platform; it reports through a status file, platform.offsite_status, with
    {"state": "delivered", "at": ISO time, "bytes": n, "name": file, "where": label}. None when there is no
    copy, it failed, or it is older than max_age_h: then the backups count as kept on this host only.

    The file is the add-on's, which the broker's own user may not read: it shows root's copy,
    taken with the backups' record (record_backup_facts: after each backup run and hourly by the audit)."""
    try:
        s = (backup_facts(pctl, ctx).get("offsite_status") if pctl.in_broker() else pctl.offsite_status(ctx)) or {}
        at = dt.datetime.fromisoformat(str(s.get("at")).replace("Z", "+00:00"))
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return None
    age_h = (dt.datetime.now(dt.timezone.utc) - at).total_seconds() / 3600
    if s.get("state") != "delivered" or not -0.1 <= age_h <= max_age_h:
        return None
    return {"where": str(s.get("where") or "Telegram")[:40], "at": s.get("at"), "bytes": s.get("bytes"), "package": s.get("name")}


def backup_status(pctl, ctx) -> dict:
    import backuprun
    st = pctl.backup_record(ctx)
    facts = backup_facts(pctl, ctx)
    out = {"configured": bool(facts.get("configured")), "target": facts.get("target"), "last_run": st.get("run"),
           "last_complete": backuprun.complete(st.get("run")), "last_verify": st.get("verify"), "last_restore_test": st.get("restore_test"), "last_drill": st.get("drill"),
           "proof": st.get("proof"), "recovery_kit": {k: v for k, v in (st.get("kit") or {}).items() if k != "code"} or None, "lock": st.get("lock"), "keys_escrowed": False, "keys_changed_since_kit": False,
           "protected_volumes": 0, "inherited": st.get("inherited")}
    if pctl.in_broker():
        out["recorded_at"] = facts.get("ts")        # root's record (the broker cannot read the files)
    kit, cur = st.get("kit") or {}, facts.get("key_digests") or {}
    import recoverykit
    ks = recoverykit.state(kit, cur)
    out["keys_escrowed"], out["kit_unconfirmed"] = ks["escrowed"], ks["current"] and not ks["confirmed"]
    out["keys_changed_since_kit"] = bool(kit) and kit.get("digests") != cur
    out["offsite_copy"] = pctl.offsite_copy(ctx)
    with contextlib.suppress(Exception):
        out["protected_volumes"] = len(backuprun.volumes(pctl, ctx))
    out["protection"] = backup_protection_levels(ctx, out)
    import datasafety
    out["safety"] = datasafety.judge(out, datasafety.data(pctl, ctx), pctl.now())
    return out


def backup_protection_levels(ctx, status: dict, now: dt.datetime | None = None) -> dict:
    """The backups' protection level from root's records (pctl/backuplevels.py): local, remote, retention
    verified, independently immutable; and whether a restore was proven recently. Bridge's own record of its
    token (r2.unlock.json, which the broker writes) can only lower the claim."""
    import backuplevels
    import integrations
    prot, unlockable = None, None
    with contextlib.suppress(OSError, ValueError, AttributeError, TypeError):
        unlockable = (integrations._read(integrations.state_dir(ctx) / "r2.unlock.json") or {}).get("unlockable")
    unlockable = unlockable if isinstance(unlockable, bool) and integrations.r2_target(status.get("target")) else None
    try:
        prot = integrations.backup_protection(status.get("target"), status.get("lock"), unlockable)
    except Exception as e:  # noqa: BLE001 - level 3 then reads "not verified", with the reason
        prot = {"protected": False, "detail": f"could not be judged: {type(e).__name__}: {str(e)[:120]}"}
    return backuplevels.assess(status, prot, unlockable, now=now)


def recovery_key_digests(ctx) -> dict:
    import recoverykit
    return recoverykit.key_digests(ctx)


BACKUP_FACTS = "backup/facts.json"


def in_broker() -> bool:
    """Inside the console broker's sandbox (PAAS_SANDBOXED=1)."""
    return os.environ.get("PAAS_SANDBOXED") == "1"


def key_present(pctl, key: Path | str) -> bool:
    """Whether a private key in /etc/paas/keys is there. The broker's unit shows it only a list of entries of that
    directory, the public halves among them and the private keys not: there the public half
    stands for the key. Root looks at the key itself."""
    key = Path(key)
    return key.with_name(key.name + ".pub").is_file() if pctl.in_broker() else key.exists()


def backup_facts(pctl, ctx) -> dict:
    """What may be shown about the backups without their credentials: whether they are configured, where they go
    (classified, no credentials), the recovery keys' digests and the newest snapshots.

    Root reads them from the files. The broker cannot (its unit hides /etc/paas/backup.env and the restic
    password, which let it write snapshots, a planted "latest" one included) and reads root's record of them
    instead, written after every backup, check, restore test or kit and hourly by the audit; a record it rewrites
    misleads only what it shows itself."""
    if pctl.in_broker():
        f = pctl.read_json(ctx.state / BACKUP_FACTS, {}) or {}
        return f if isinstance(f, dict) else {}
    path = Path(ctx.p["backup_env"])
    f = {"configured": path.exists(), "target": None, "key_digests": recovery_key_digests(ctx)}
    if f["configured"]:
        vals = pctl.parse_dotenv(safefs.read_bytes(path))
        repo = backup_repository(vals)
        f["target"] = backup_target(repo, monthly_epochs(vals))
        if f["target"]["kind"] == "local" and (exposed := backup_exposure(ctx, repo)):
            f["target"]["exposed"] = exposed
            f["target"]["does_not_protect_against"].insert(0, "Bridge's console broker taken over: " + exposed)
    return f


def backup_exposure(ctx, repo: str) -> str | None:
    """Whether the console broker can remove a local repository: it lies in a tree the broker writes (its state and
    run trees, the /etc/paas directories Bridge manages), or a directory on the way to it lets the broker's own user
    change its entries. Up to 0.24 nothing said so, and the backups' "this host" meant only disk loss and root. Root's view; the doctor names it (high)."""
    import brokeraccess
    p = Path(os.path.realpath(repo))
    for tree in sorted(brokeraccess.shared_trees(ctx)):
        t = Path(os.path.realpath(tree))
        if p == t or t in p.parents:
            return f"{repo} is below {tree}, which the console broker writes"
    d = brokeraccess.changeable_by_broker(p)
    return f"{repo} is below {d}, whose entries the console broker's own user can change" if d else None


def record_backup_facts(pctl, ctx) -> dict:
    """Root's side: write the record the broker shows (the snapshot list asks restic, up to a minute)."""
    if pctl.in_broker():
        raise pctl.PctlError("the backups' record is written by root, outside the broker")
    old = pctl.read_json(ctx.state / BACKUP_FACTS, {}) or {}
    snaps = pctl._snapshots(ctx)
    f = {"ts": pctl.iso(), **backup_facts(pctl, ctx), "snapshots": old.get("snapshots") if snaps is None else snaps,
         "offsite_status": pctl.offsite_status(ctx)}
    pctl.write_atomic(ctx.state / BACKUP_FACTS, json.dumps(f, indent=1))
    led = backup_ledger_data(pctl, ctx, take_over=True)
    if f["snapshots"] or not backup_ledger(ctx).exists():   # restic's own newest snapshot; and the first time,
        if f["snapshots"]:                                  # the ledger itself, with what it took over
            led["snapshots"] = {"ts": f["ts"], "newest": f["snapshots"][-1].get("time"), "listed": len(f["snapshots"])}
        _backup_ledger_write(pctl, ctx, led)
    return f


def kit_files(pctl, ctx) -> dict[str, Path]:
    import recoverykit
    return recoverykit.files(pctl, ctx)


def kit_bytes(pctl, ctx, readme: str | None = None) -> tuple[bytes, str]:
    import recoverykit
    return recoverykit.pack(pctl, ctx, readme)


def recovery_kit(pctl, ctx, to: str | None, passphrase: bool, out: Path | None, drill: bool = False) -> dict:
    import recoverykit
    return recoverykit.create(pctl, ctx, to, passphrase, out, drill)


def foreign_backup_paths(pctl, ctx, paths: list) -> list[str]:
    import recovery
    return recovery.foreign_paths(pctl, ctx, paths)


def backup_restore_test(pctl, ctx) -> dict:
    import recovery
    return recovery.restore_test(pctl, ctx)
