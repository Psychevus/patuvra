"""The recovery kit: what a restore on a new machine needs and no backup holds, in one encrypted file for the owner.

Keys never go into a backup, so without this file a lost server means backups nobody can read. It holds every private
key below /etc/paas/keys (the backups' password, the identity that opens every secret, the key that signs the desired
state, deploy keys, Bridge's users) and the configuration a restore starts from. What it leaves out is said in its
RECOVERY.md by name.

A kit counts once its owner has shown that it can be opened: RECOVERY.md holds a code, and

    pctl recovery-kit --confirm CODE

records it. Up to 0.25 the kit counted as "off this host" the moment the file was written on that same host, and
"survives the loss of this server: yes" was shown for a file in /root."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import hmac
import io
import os
import secrets
import socket
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import safefs

ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
RECOVERY_KEYS = ("restic.pass", "host.agekey", "integrations.agekey")   # the last opens the integration store (0.23)
KEY_FILE_MAX = 256 * 1024
KEY_FILES_MAX = 400
# this server's own pairing with a standby and the certificates it can ask for again; nothing a new machine can use
LEFT_OUT = {"standby": "the pairing with a standby server (pair the new one: pctl standby pair)",
            "build": "the way to a build machine (give the builds to it again: pctl build remote)",
            "servers": "the way to the other servers of this Bridge (add them again: pctl servers add)",
            "tls": "certificates, which are issued again"}
# they change when somebody signs in or adds a device: in the kit, and no reason to ask for a new one
CHANGING = ("keys/users/", "keys/weblogin")


def keys_dir(ctx) -> Path:
    return Path(ctx.p["age_identity"]).parent


def key_digests(ctx) -> dict:
    """SHA-256 of the keys without which no backup can be read: a kit is current while they are the same."""
    out = {}
    for name in RECOVERY_KEYS:
        with contextlib.suppress(OSError):
            out[name] = hashlib.sha256(safefs.read_bytes(keys_dir(ctx) / name)).hexdigest()
    return out


def files(p, ctx) -> dict[str, Path]:
    """{name in the kit: file}. The first ones by name whether they exist or not; then every other key file."""
    kd = keys_dir(ctx)
    out = {f"keys/{n}": kd / n for n in (*RECOVERY_KEYS, "host.recipient", "integrations.recipient", "integrations.moved")}
    out.update({"etc/backup.env": Path(ctx.p["backup_env"]), "etc/platform.toml": ctx.conf_path,
                "etc/allowed_signers": Path("/etc/paas/allowed_signers")})
    for root, dirs, names in os.walk(kd):
        rel = os.path.relpath(root, kd)
        if rel == ".":
            dirs[:] = sorted(d for d in dirs if d not in LEFT_OUT)
        for n in sorted(names):
            f = Path(root) / n
            st = os.lstat(f)
            if stat.S_ISREG(st.st_mode) and st.st_size <= KEY_FILE_MAX and not n.startswith(".") and len(out) < KEY_FILES_MAX:
                out.setdefault("keys/" + (n if rel == "." else f"{rel}/{n}"), f)
    return out


def _signer(p) -> str | None:
    """The vault's manifest signer (SHA256:...), for the owner's offline record: a vault restore asks for it."""
    try:
        import vault
        return (vault.signer() or {}).get("fingerprint")
    except Exception as e:  # noqa: BLE001 - the kit is made without this line
        p.log("warn", "vault signer not known", error=p.redact(str(e))[:200])
        return None


# ssh as the backups themselves have it (resticcmd.ssh_args), with the files where the kit was opened
SFTP = "restic -o sftp.args='-i keys/backup_key -o UserKnownHostsFile=keys/backup_known_hosts'"


def _by_hand(tgt: dict, held: list[str]) -> str:
    """The backups are ordinary restic repositories: every command to read them without the platform, as this target wants it."""
    restic = SFTP if tgt.get("kind") == "sftp" and "keys/backup_key" in held else "restic"
    month = (f"\n   export RESTIC_REPOSITORY=$RESTIC_REPOSITORY_BASE/{tgt['epoch']}\n"
             "   Each month is its own repository, epoch-YYYY-MM; this one is of the day this kit was made: take the newest." if tgt.get("epoch") else "")
    return ("## By hand, with restic alone\n"
            "When the platform cannot be installed: on any computer with restic and age, in the directory of this file. It only reads.\n"
            "1. tar -xzf kit.tgz; set -a; . ./etc/backup.env; RESTIC_PASSWORD_FILE=keys/restic.pass; set +a" + month + "\n"
            "   (A vault restore already rebuilt the repository: restic -r <out>/repo --password-file keys/restic.pass)\n"
            f"2. {restic} check --read-data\n"
            f"   {restic} snapshots --tag paas\n"
            "   Take the newest that lists only the platform's paths: its state directory and ledger, /etc/paas, the state\n"
            "   repository, Docker volumes and granted host directories. One with any other path is not from `pctl backup run`.\n"
            f"3. {restic} restore <id> --target ./restored\n"
            "   Into an empty directory, never onto /. In it: etc/paas and var/lib/paas, the configuration and the releases;\n"
            "   the state repository where one was on the server (git clone ./restored/srv/git/state.git); each app's files in\n"
            "   var/lib/docker/.../volumes/<volume>/_data. A SQLite file that an app was writing is whole only in the copy that\n"
            "   SQLite made of it, in var/lib/paas-ledger; this names each (files.sqlite: its path, and its copy):\n"
            f"   {restic} dump --tag recovery-point latest recovery-point.json\n"
            "4. The databases are snapshots of their own, one for each:\n"
            f"   {restic} dump --tag db:<database> latest services/<service>/<database>.dump > <database>.dump      (pg_restore)\n"
            f"   {restic} dump --tag db:<database> latest services/<service>/<database>.sql > <database>.sql      (MariaDB: mariadb --binary-mode <database>)\n"
            f"   {restic} dump --tag svc:<service> latest services/<service>/dump.rdb > dump.rdb      (Valkey)\n"
            "5. An app's secrets: age -d -i keys/host.agekey apps/<app>/secrets.<environment>.env.age, in the state repository\n\n")


def _readme(p, ctx, held: list[str], code: str | None) -> str:
    st = p.backup_status(ctx)
    inst, tgt = p.instance_identity(ctx.p), st["target"] or {}
    cli = p.PRODUCT["cli"]
    where = (f"{tgt.get('provider')} at {tgt.get('endpoint')}" + (f", bucket {tgt['bucket']}" if tgt.get("bucket") else "")
             + f" ({tgt.get('where')})" if tgt else "not configured when this kit was made")
    vsig = _signer(p)
    return (
        f"# {p.PRODUCT['name']} recovery kit - instance {inst['name']}\ncreated: {p.iso()}\n{cli}: {p.VERSION}\nhost: {socket.gethostname()}\n"
        f"backup target: {where}\n\n"
        "Keep this file offline (password manager or encrypted drive). It is useless without your private key\n"
        "or passphrase, and the backups are useless without it.\n\n"
        + (f"## Confirm it\nYou are reading this, so the kit opens. Tell the server so, once the file is off it:\n\n"
           f"    sudo {cli} recovery-kit --confirm {code}\n\n" if code else "")
        + "## Restore on a new machine\n"
        "1. Open the kit: age -d -i ~/.ssh/<your key> kit.age > kit.tgz   (or: age -d kit.age for a passphrase kit)\n"
        f"2. A new Ubuntu 24.04 or Debian 12 server: install {p.PRODUCT['name']} {p.VERSION} or newer on it, and copy kit.tgz there.\n"
        f"3. sudo {cli} recovery restore --kit kit.tgz\n"
        "   It says what it would put back: the newest complete recovery point, with configuration, desired state, databases,\n"
        "   volumes and the images built on the old server. The same command with --yes does it, compares everything with\n"
        f"   what the backup recorded, and starts the apps. It can be run again if it is cut off ({cli} recovery restore --help).\n"
        "4. Point DNS or the tunnel at the new server, and delete kit.tgz.\n\n"
        + _by_hand(tgt, held)
        + "## In this file\n" + "".join(f"- {k}\n" for k in held)
        + "Not in it: " + "; ".join(f"keys/{k}: {v}" for k, v in LEFT_OUT.items()) + ".\n"
        + (f"\nVault manifest signer: {vsig}\n  a vault restore takes only manifests this key signed:\n"
           f"  vault_restore.py ... --signer {vsig}\n" if vsig else ""))


_PASSWORD = ("the backups' password has to be /etc/paas/keys/restic.pass, and backup.env has to name that file "
             "(RESTIC_PASSWORD_FILE); docs/runbooks/backup-restore.md, \"Set it up\"")


def _same_password(p, have: dict[str, Path]) -> None:
    """A kit with a password that does not open the backups is found out when the server is lost."""
    f = p.parse_dotenv(safefs.read_bytes(have["etc/backup.env"])).get("RESTIC_PASSWORD_FILE") if "etc/backup.env" in have else None
    if f and Path(f) != have["keys/restic.pass"]:
        with contextlib.suppress(OSError):
            if safefs.read_bytes(Path(f)).strip() == safefs.read_bytes(have["keys/restic.pass"]).strip():
                return
        raise p.PctlError(f"the backups are encrypted with the password in {f}, which would not be in the kit", hint=_PASSWORD)


def pack(p, ctx, readme: str | None = None, code: str | None = None) -> tuple[bytes, str]:
    """The kit as a .tgz and a digest of what it holds (the same for the same keys and configuration)."""
    have = {k: f for k, f in files(p, ctx).items() if f.exists()}
    if "keys/restic.pass" not in have:
        raise p.PctlError("nothing to escrow yet: keys/restic.pass missing", hint=_PASSWORD)
    _same_password(p, have)
    blobs = {k: safefs.read_bytes(f) for k, f in sorted(have.items())}
    digest = hashlib.sha256("".join(f"{k}:{hashlib.sha256(v).hexdigest()}\n" for k, v in blobs.items()
                                    if not k.startswith(CHANGING)).encode()).hexdigest()
    readme = readme or _readme(p, ctx, list(blobs), code)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        def add(name, data, mode=0o600):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), mode, int(p.now())
            tar.addfile(ti, io.BytesIO(data))
        add("RECOVERY.md", readme.encode(), 0o644)
        for name, data in blobs.items():
            add(name, data)
    return buf.getvalue(), digest


def _hash(code: str) -> str:
    return hashlib.sha256("".join(c for c in code.upper() if c in ALPHABET).encode()).hexdigest()


def create(p, ctx, to: str | None, passphrase: bool, out: Path | None, drill: bool = False) -> dict:
    """The kit, encrypted to the owner's SSH/age public key (--to) or to a passphrase typed on the terminal
    (--passphrase). Its contents are never printed and never logged."""
    if bool(to) == bool(passphrase):
        raise p.PctlError("choose one: --to <ssh-ed25519/age public key or .pub file>  or  --passphrase")
    code = None if drill else "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(3))
    kit, _ = pack(p, ctx, code=code)
    inst = p.instance_identity(ctx.p)
    out = out or Path(f"/root/{inst['id']}-recovery-kit-{dt.date.today().isoformat()}.age")
    if to:
        import vault_restore as vr
        t = to.strip()
        if not t.startswith(("age1", "ssh-")) and len(t) < 1024 and Path(t).is_file():   # a 1959-char key is not a path
            import vault
            t = vault.read_recipient_file(t)
        try:
            rec = vr.parse_recipient(t)["recipient"]
        except vr.VaultError as e:
            raise p.PctlError(f"--to: {e}") from None
        r = subprocess.run(["age", "-r", rec, "-o", str(out)], input=kit, capture_output=True, timeout=60)
        how = f"public key {rec.split()[0]} {hashlib.sha256(rec.encode()).hexdigest()[:12]}"
    else:
        if not sys.stdin.isatty():
            raise p.PctlError("--passphrase needs an interactive terminal (age asks for the passphrase twice)")
        r = subprocess.run(["age", "-p", "-o", str(out)], input=kit, timeout=600)
        how = "passphrase"
    if r.returncode != 0:
        with contextlib.suppress(OSError):
            out.unlink()
        raise p.PctlError("age failed: " + (r.stderr or b"").decode(errors="replace")[-200:])
    os.chmod(out, 0o600)
    if not drill:   # a drill kit is encrypted to a throwaway key: it must never count as escrow
        p.backup_note(ctx, "kit", digests=key_digests(ctx), encrypted_to=how, file=str(out), code=_hash(code))
    ctx.event("recovery.kit_created", encrypted_to=how, drill=drill)
    return {"file": str(out), "encrypted_to": how, "bytes": out.stat().st_size,
            "next": f"copy it off this host now, e.g. scp root@<host>:{out} . , then delete it here. It counts once you "
                    f"have opened it there and typed the code of its RECOVERY.md: {p.PRODUCT['cli']} recovery-kit --confirm CODE"}


def confirm(p, ctx, code: str) -> dict:
    """The owner opened the kit and typed the code inside back: from now on it counts."""
    kit = dict(p.backup_ledger_data(ctx).get("kit") or {})
    if not kit:
        raise p.PctlError("no recovery kit was made here: pctl recovery-kit --passphrase")
    if not kit.get("code"):
        raise p.PctlError(f"the last kit ({kit.get('ts')}) was made by an older version and has no code inside: make a new one")
    if not hmac.compare_digest(_hash(code), str(kit["code"])):
        raise p.PctlError(f"this is not the code of the last kit, made {kit.get('ts')} (an older file? make a new kit if you "
                          "cannot find it)")
    kit.pop("ts", None)
    made = p.backup_ledger_data(ctx)["kit"]["ts"]
    p.backup_note(ctx, "kit", **{**kit, "made": kit.get("made") or made, "confirmed": p.iso()})
    ctx.event("recovery.kit_confirmed", made=made)
    left = kit.get("file") if kit.get("file") and os.path.exists(str(kit.get("file"))) else None
    return {"confirmed": True, "made": made, **({"next": f"it is still on this server too: rm {left}"} if left else {})}


def used(p, ctx) -> None:
    """This server was restored with a kit, so there is one that opens, and it holds the keys that are in use here."""
    kit, digests = dict(p.backup_ledger_data(ctx).get("kit") or {}), key_digests(ctx)
    if state(kit, digests)["escrowed"]:
        return
    same = {k: v for k, v in kit.items() if k in ("encrypted_to", "made")} if kit.get("digests") == digests else {}
    p.backup_note(ctx, "kit", digests=digests, **same, restored_with=True, confirmed=p.iso())


def state(kit: dict, digests: dict) -> dict:
    """What a kit's record says: {"current": made of the keys in use, "confirmed": opened by its owner, "escrowed"}."""
    current = bool(kit) and kit.get("digests") == digests
    return {"current": current, "confirmed": bool(kit.get("confirmed")), "escrowed": current and bool(kit.get("confirmed"))}


def unpack(p, src: Path, dst: Path) -> dict[str, Path]:
    """A kit's files in a new directory (0700): only the names a kit holds, only regular files, nothing by a link."""
    dst.mkdir(mode=0o700, parents=True)
    out: dict[str, Path] = {}
    try:
        with tarfile.open(src, mode="r:gz") as tar:
            for m in tar:
                parts = m.name.split("/")
                if not m.isreg() or m.size > 4 << 20 or len(out) > KEY_FILES_MAX or parts[0] not in ("keys", "etc", "RECOVERY.md") \
                        or any(x in ("", ".", "..") for x in parts):
                    raise p.PctlError(f"{src} is not a recovery kit: it holds {m.name[:80]!r}")
                f = dst / m.name
                f.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
                with os.fdopen(fd, "wb") as h:
                    h.write(tar.extractfile(m).read())
                out[m.name] = f
    except (tarfile.TarError, EOFError, OSError) as e:
        raise p.PctlError(f"{src} cannot be read as a recovery kit ({type(e).__name__}): decrypt it first, age -d kit.age > kit.tgz") from e
    if "keys/restic.pass" not in out or "keys/host.agekey" not in out:
        raise p.PctlError(f"{src} is not a recovery kit: it has no keys/restic.pass and keys/host.agekey")
    return out
