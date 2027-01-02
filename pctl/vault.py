"""Vault: an experimental, secondary, encrypted off-site copy of the backups in a private Telegram channel.

What it is (docs/vault.md):
* A transport, not a backup engine. `pctl backup run` already makes database-consistent restic
  snapshots; the vault copies the files of that restic repository (already encrypted by restic),
  encrypts them a second time with age to the OWNER's public keys and posts them as documents to
  the owner's private channel through a dedicated bot. The matching private keys never touch this
  server, so neither Telegram nor this server can open the copy.
* Self-describing. Files are packed into volumes of at most 16 MiB (below the 20 MB bot download
  limit); each volume carries its own header, so a folder exported with Telegram Desktop can be
  rebuilt without a bot. One manifest per change, signed with the vault key (ssh-keygen -Y sign) and
  encrypted the same way, indexes everything: message ids, file ids, SHA-256 of every volume and
  file, the restic snapshots it covers and (by default) the recovery kit. One index message, which
  the bot edits and the owner pins once, points at the newest manifest, so the bot needs only
  'Post messages' in the channel.
* Encrypted before it leaves. Every volume and manifest is checked to be an age file encrypted to
  exactly the configured recipients (post-quantum hybrid or classical, never mixed) before upload,
  and the restic repository passes `restic check` before it is packaged.
* Incremental and idempotent. restic files are immutable, so a push uploads only files the vault
  does not hold yet; state is written after every volume, a sequence number is reserved before
  each upload, and an interrupted push resumes where it stopped. 429 waits for retry_after.
* Nothing is deleted automatically. A generation is one complete copy of one repository. A new one
  starts when the repository changes (a monthly epoch), when the recipients change (old volumes
  cannot be re-keyed) or when most of the uploaded bytes became obsolete (a prune). Older
  generations and manifests stay in the channel as older recovery points; Bridge lists them with
  their size, and only the owner's explicit `pctl vault cleanup --delete gN` removes any (bots may
  delete their own messages for 48 hours; older ones are deleted by hand). Growth is forecast.
* Experimental and secondary: Telegram is not durable object storage (no SLA, account or bot bans,
  limits that can change). It never replaces R2, B2, S3-compatible storage or SFTP.

Nothing secret is logged: the bot token lives only in the age-encrypted integration store and in
request URLs, which are never logged; notifications sent to the channel are generic.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import subprocess
import time
from pathlib import Path
import clock
import safefs
import urllib.error
import urllib.parse
import urllib.request

import vault_restore as vr

CONF = Path(os.environ.get("PAAS_VAULT_CONF", "/etc/paas/vault.json"))
SIGN_KEY = Path(os.environ.get("PAAS_VAULT_SIGN_KEY", "/etc/paas/keys/vault_sign"))
CHUNK = 16 * 1024 * 1024
CHUNK_MAX = 19_000_000             # + age overhead stays below the 20 MB bot download limit
DELETE_WINDOW = 47 * 3600          # Bot API: messages can be deleted for 48 hours
FRESH_HOURS = 36
REPO_TYPES = ("snapshots", "index", "keys", "data")     # listing order matters (see Source.list)
DEFAULTS = {"recipients": [], "chunk": CHUNK, "include_kit": True, "rotate_obsolete": 0.6, "full_check_days": 30,
            "sample": 2, "notify": True}


class VaultError(vr.VaultError):
    pass


# ----------------------------------------------------------------------------- config
def _record(path) -> dict | None:
    """Damaged, it was a vault that had never been set up: the next push began another one, and nothing knew the copies in the
    channel any more."""
    try:
        return safefs.record(path)
    except (OSError, ValueError) as e:
        raise VaultError(f"{e}. Put it back from a backup; to begin a new vault, move it away") from e


def load_conf() -> dict:
    c = _record(CONF) or {}
    return {**json.loads(json.dumps(DEFAULTS)), **c}        # a fresh copy: DEFAULTS holds a list


def save_conf(c: dict) -> None:
    CONF.parent.mkdir(parents=True, exist_ok=True)
    safefs.replace_in_dir(CONF, json.dumps({k: c[k] for k in DEFAULTS if k in c}, indent=1) + "\n", 0o644)     # public keys and settings only
    if os.geteuid() == 0:              # what the broker's plan gives it; 0644 reads anyway
        import brokeraccess
        with contextlib.suppress(OSError):
            brokeraccess.share(CONF)


def read_recipient_file(path: str) -> str:
    """A public key kept in a file (one key; comment lines such as age-keygen's '# public key:' are skipped)."""
    lines = [l.strip() for l in safefs.read_text(Path(path)).splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if len(lines) != 1:
        raise VaultError(f"{path}: expected exactly one public key line, found {len(lines)}")
    return lines[0]


def normalize_recipient(key: str) -> dict:
    """The recipient exactly as given, validated (checksum, length, key structure) and accepted by the
    installed age; returns vr.parse_recipient's description. Never treats a key as a file name."""
    try:
        info = vr.parse_recipient(key)
        vr.age_encrypt(b"probe", [info["recipient"]])        # the installed age itself must accept it
    except VaultError:
        raise
    except vr.VaultError as e:
        raise VaultError(str(e))
    return info


def recipient_fingerprint(k: str) -> str:
    try:
        return vr.parse_recipient(k)["fingerprint"]
    except vr.VaultError:
        return "age:" + hashlib.sha256(k.encode()).hexdigest()[:16]


def _mode_or_error(c: dict) -> str | None:
    try:
        return vault_mode(c)
    except vr.VaultError as e:
        return f"invalid: {e}"


def describe_recipient(r: dict) -> dict:
    try:
        i = vr.parse_recipient(r["key"])
    except vr.VaultError as e:
        return {"label": r["label"], "fingerprint": recipient_fingerprint(r["key"]), "type": "invalid", "error": str(e)}
    k = i["recipient"]
    return {"label": r["label"], "fingerprint": i["fingerprint"], "type": i["type"], "kind": i["label"], "pq": i["pq"],
            "chars": len(k), "preview": k if len(k) <= 64 else f"{k[:12]}…{k[-6:]}", "added": r.get("added")}


def vault_mode(c: dict) -> str | None:
    return vr.recipient_mode([r["key"] for r in c["recipients"]]) if c["recipients"] else None


def recipient_add(key: str, label: str, now: str) -> dict:
    c = load_conf()
    info = normalize_recipient(key)
    k = info["recipient"]
    label = label or f"key{len(c['recipients']) + 1}"
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", label):
        raise VaultError("label: letters, digits, . _ - (max 32)")
    if any(r["key"] == k or r["label"] == label for r in c["recipients"]):
        raise VaultError("that key or label is already a recipient")
    try:
        mode = vr.recipient_mode([r["key"] for r in c["recipients"]] + [k])  # refuses mixing kinds
    except vr.VaultError as e:
        raise VaultError(str(e))
    c["recipients"].append({"key": k, "label": label, "added": now, "type": info["type"]})
    save_conf(c)
    return {"recipient": label, "fingerprint": info["fingerprint"], "type": info["type"], "kind": info["label"],
            "chars": len(k), "mode": mode,
            "note": "the next push starts a new generation encrypted to every recipient"}


def recipient_remove(which: str) -> dict:
    c = load_conf()
    keep = [r for r in c["recipients"] if which not in (r["label"], r["key"], recipient_fingerprint(r["key"]))]
    if len(keep) == len(c["recipients"]):
        raise VaultError(f"no recipient {which!r}")
    c["recipients"] = keep
    save_conf(c)
    return {"removed": which, "remaining": len(keep),
            "note": "old volumes stay readable by the removed key until the next generation replaces them"}


def recipients_digest(c: dict) -> str:
    return hashlib.sha256("\n".join(sorted(r["key"] for r in c["recipients"])).encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------- signing
def signer(create: bool = False) -> dict | None:
    pub = SIGN_KEY.with_suffix(".pub")
    # the console broker sees only the public half (its unit lists what it sees of /etc/paas/keys): it shows the signer
    # from that and never makes one (the vault's push and connect run in root's units)
    if os.environ.get("PAAS_SANDBOXED") == "1" and not create:
        if not pub.is_file():
            return None
    elif not SIGN_KEY.exists():
        if not create:
            return None
        SIGN_KEY.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vault manifest signing key",
                        "-f", str(SIGN_KEY)], check=True, capture_output=True, timeout=30)
        os.chmod(SIGN_KEY, 0o400)
    line = safefs.read_text(pub).strip()
    return {"public_key": " ".join(line.split()[:2]), "fingerprint": vr.fingerprint_of(line)}


def sign(body: bytes) -> bytes:
    if not SIGN_KEY.exists():
        raise VaultError("no vault signing key (run pctl vault recipient add ... once)")
    p = subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(SIGN_KEY), "-n", vr.NAMESPACE],
                       input=body, capture_output=True, timeout=30)
    if p.returncode != 0 or vr.SIG_BEGIN not in p.stdout:
        raise VaultError("signing the manifest failed")
    return p.stdout


# ----------------------------------------------------------------------------- source
class Source:
    """The restic repository as files. Listed snapshots first, then index, keys, data: restic writes
    packs before their index and the index before the snapshot, so every snapshot in the listing
    has all of its data in the listing too, even while a backup is running."""

    def list(self) -> list[tuple[str, int]]:
        raise NotImplementedError

    def read(self, path: str) -> bytes:
        raise NotImplementedError

    @staticmethod
    def for_repository(repo: str) -> "Source":
        r = (repo or "").strip()
        if r.startswith("rest:"):
            return RestSource(r[5:])
        if r.startswith("/"):
            return DirSource(Path(r))
        raise VaultError("the vault copies a restic repository this host reads directly (rest-server or a local "
                         "directory); point it at one with RESTIC_REPOSITORY in the backup configuration")


class RestSource(Source):
    def __init__(self, url: str):
        u = urllib.parse.urlsplit(url)
        here = u.hostname in ("127.0.0.1", "localhost", "::1")
        if u.scheme not in ("http", "https") or (u.scheme == "http" and not here):
            raise VaultError("rest-server must be on loopback or behind TLS")
        self.auth = None
        if u.username:
            self.auth = "Basic " + base64.b64encode(f"{urllib.parse.unquote(u.username)}:{urllib.parse.unquote(u.password or '')}".encode()).decode()
        host = u.hostname if ":" not in (u.hostname or "") else f"[{u.hostname}]"
        self.base = f"{u.scheme}://{host}{':' + str(u.port) if u.port else ''}{u.path.rstrip('/')}"
        self._opener = urllib.request.build_opener(*[urllib.request.ProxyHandler({})] if here else [])       # whatever http_proxy says (R15-132)

    def _get(self, path: str, accept: str | None = None) -> bytes:
        h = {"User-Agent": vr.UA, **({"Authorization": self.auth} if self.auth else {}), **({"Accept": accept} if accept else {})}
        try:
            with self._opener.open(urllib.request.Request(f"{self.base}/{path}", headers=h), timeout=120) as r:
                return r.read()
        except (urllib.error.URLError, OSError) as e:
            raise VaultError(f"cannot read the repository ({type(e).__name__})")

    def list(self) -> list[tuple[str, int]]:
        out = []
        for t in REPO_TYPES:
            for it in json.loads(self._get(f"{t}/", "application/vnd.x.restic.rest.v2") or b"[]"):
                out.append((f"{t}/{it['name']}", int(it["size"])))
        cfg = self._get("config")
        return out + [("config", len(cfg))]

    def read(self, path: str) -> bytes:
        return self._get(path)


class DirSource(Source):
    def __init__(self, root: Path):
        self.root = root

    def list(self) -> list[tuple[str, int]]:
        out = []
        for t in REPO_TYPES:
            d = self.root / t
            files = sorted(d.glob("*/*")) if t == "data" else sorted(d.glob("*"))
            out += [(f"{t}/{f.name}", f.stat().st_size) for f in files if f.is_file() and not f.name.endswith(".tmp")]
        return out + [("config", (self.root / "config").stat().st_size)]

    def read(self, path: str) -> bytes:
        return safefs.read_bytes(vr.repo_path(self.root, path), limit=1 << 30)     # restic packs: 128 MiB at most


def read_verified(src: Source, path: str, size: int) -> tuple[bytes, str]:
    if not vr.PATH_RE.match(path):
        raise VaultError(f"unexpected repository path {path!r}")
    data = src.read(path)
    h = hashlib.sha256(data).hexdigest()
    if len(data) != size or (path != "config" and path.rsplit("/", 1)[1] != h):
        raise VaultError(f"repository file {path} is damaged (hash does not match its name): not uploading it")
    return data, h


def plan_volumes(files: list[tuple[str, int]], chunk: int) -> list[list[tuple[str, int, int, int]]]:
    """Greedy packing: [(path, offset, length, size)] per volume; small files share a volume,
    large ones continue in the next."""
    vols, cur, used = [], [], 0
    for path, size in files:
        off = 0
        while True:
            n = min(size - off, chunk - used)
            cur.append((path, off, n, size))
            used, off = used + n, off + n
            if used >= chunk:
                vols.append(cur)
                cur, used = [], 0
            if off >= size:
                break
    if cur:
        vols.append(cur)
    return vols


# ------------------------------------------------------------------------------ state
def state_path(ctx) -> Path:
    d = ctx.state / "vault"
    # on a descriptor, 0770 where the broker shares the tree: a chmod 0700 by name followed a link left here and
    # shut the broker's own user out
    safefs.ensure_dir(d, 0o700)
    return d / "state.json"


def load_state(ctx) -> dict:
    st = _record(state_path(ctx)) or {}
    st.setdefault("vault", secrets.token_hex(8))
    st.setdefault("proof_key", secrets.token_hex(32))
    for k, v in (("gen", None), ("cleanup", []), ("orphans", []), ("manifests", []), ("alerts", [])):
        st.setdefault(k, v)
    return st


def save_state(ctx, st: dict) -> None:
    safefs.replace_in_dir(state_path(ctx), json.dumps(st, separators=(",", ":")))   # the state tree


def new_generation(n: int, ident: str, rdigest: str, ts: float) -> dict:
    return {"n": n, "started": ts, "source": ident, "recipients": rdigest, "seq": 1, "files": {}, "volumes": {},
            "manifest": None, "manifest_n": 0, "kit": None}


def rotation_reason(st: dict, conf: dict, ident: str, listing: list[tuple[str, int]]) -> str | None:
    g = st.get("gen")
    if not g:
        return "first copy"
    if g["source"] != ident:
        return "the repository changed (new epoch or new repository)"
    if g["recipients"] != recipients_digest(conf):
        return "the recipients changed"
    held = sum(f["s"] for f in g["files"].values())
    live = {p for p, _ in listing}
    gone = sum(f["s"] for p, f in g["files"].items() if p not in live)
    if held and gone / held > conf["rotate_obsolete"]:
        return f"{round(100 * gone / held)}% of the copy is obsolete (pruned)"
    return None


# --------------------------------------------------------------------------- telegram
def bot_for(tg: dict, sleep=time.sleep) -> vr.Bot:
    return vr.Bot(tg["bot_token"], os.environ.get("PAAS_INTEGRATION_BASE_TELEGRAM"), sleep=sleep)


def _try_delete(bot: vr.Bot, chat, msg: int) -> bool:
    try:
        return bool(bot.call("deleteMessage", {"chat_id": chat, "message_id": msg}))
    except vr.TgError:
        return False


def notify(bot: vr.Bot | None, chat, st: dict, conf: dict, text: str) -> None:
    """One short, generic line in the channel (no hosts, paths or errors), at most one per problem streak."""
    if not bot or not conf.get("notify") or st.get("alerts"):
        return
    try:
        m = bot.call("sendMessage", {"chat_id": chat, "text": text, "disable_notification": False})
        st["alerts"] = [{"msg": m["message_id"], "ts": time.time()}]
    except vr.TgError:
        pass


def clear_alerts(bot: vr.Bot, chat, st: dict) -> None:
    for a in st.get("alerts", []):
        if time.time() - a["ts"] < DELETE_WINDOW:
            _try_delete(bot, chat, a["msg"])
        else:
            st["cleanup"].append({"what": "alert message", "first": a["msg"], "last": a["msg"], "count": 1, "bytes": 0,
                                  "since": a["ts"]})
    st["alerts"] = []


# ------------------------------------------------------------------------------- push
def configured(ctx, ig) -> tuple[dict, dict | None]:
    conf = load_conf()
    tg = ig.load_secret(ctx, "telegram")
    return conf, tg


def push(pctl, ctx, *, if_configured: bool = False, bot: vr.Bot | None = None, source: Source | None = None,
         now=time.time) -> dict:
    import integrations as ig
    conf, tg = configured(ctx, ig)
    missing = [w for w, ok in (("a Telegram bot and channel (pctl vault connect)", tg and tg.get("chat_id")),
                               ("an owner recipient (pctl vault recipient add age1...)", conf["recipients"]))
               if not ok]
    if missing:
        if if_configured:
            return {"skipped": "vault not configured", "missing": missing}
        raise VaultError("the vault needs " + " and ".join(missing))
    if if_configured and "vault" in (pctl.automation_paused(ctx) or {}):
        return {"skipped": "paused by the owner (pctl automation resume vault)"}
    ig.register_secrets(pctl, tg, "telegram")
    bot = bot or bot_for(tg)
    chat = tg["chat_id"]
    st = load_state(ctx)
    t0 = now()
    stage = "list"
    res = {"uploaded_volumes": 0, "uploaded_bytes": 0, "uploaded_files": 0}
    try:
        stage = "consistency"
        source_check(pctl, ctx)
        stage = "list"
        src = source or Source.for_repository(pctl.backup_env(ctx).get("RESTIC_REPOSITORY", ""))
        listing = src.list()
        ident = hashlib.sha256(src.read("config")).hexdigest()
        recips = [r["key"] for r in conf["recipients"]]
        reason = rotation_reason(st, conf, ident, listing)
        if reason:
            if st["gen"]:
                st.setdefault("retiring", []).append(st["gen"])
            st["gen"] = new_generation((st["gen"] or {}).get("n", st.get("last_gen", 0)) + 1, ident, recipients_digest(conf), now())
            st["last_gen"] = st["gen"]["n"]
            res["new_generation"] = reason
            ctx.event("vault.generation", generation=st["gen"]["n"], reason=reason)
        g = st["gen"]
        if st.get("pending"):                       # an upload interrupted after the request: maybe in the channel
            st["orphans"].append(st.pop("pending"))
        g.pop("partial", None)                         # parts of a file cut off by a crash: the file is re-sent in full
        todo = [(p, s) for p, s in listing if p not in g["files"]]
        stage = "upload"
        cache: dict[str, tuple[bytes, str]] = {}
        for plan in plan_volumes(todo, min(int(conf["chunk"]), CHUNK_MAX)):
            entries = []
            for path, off, n, size in plan:
                if path not in cache:
                    cache.clear()
                    cache[path] = read_verified(src, path, size)
                data, h = cache[path]
                entries.append(({"p": path, "o": off, "n": n, "size": size, "h": h}, data[off:off + n]))
            seq = g["seq"]
            g["seq"] += 1
            plain = vr.build_volume({"v": 1, "vault": st["vault"], "gen": g["n"], "seq": seq, "ts": int(now())}, entries)
            cipher = vr.age_encrypt(plain, recips)
            name = f"pv-g{g['n']}-{seq:06d}.age"
            st["pending"] = {"gen": g["n"], "seq": seq, "name": name, "ts": now()}
            save_state(ctx, st)
            msg = bot.send_document(chat, name, cipher)
            doc = msg.get("document") or {}
            if int(doc.get("file_size") or len(cipher)) != len(cipher):
                raise VaultError("Telegram stored a different size than was sent")
            g["volumes"][str(seq)] = {"msg": msg["message_id"], "fid": doc["file_id"], "uid": doc.get("file_unique_id"),
                                      "name": name, "size": len(cipher), "h": hashlib.sha256(cipher).hexdigest(),
                                      "ts": now(), "files": len(entries)}
            for e, _ in entries:     # a file counts as held only once its last byte is uploaded
                part = g.setdefault("partial", {}).setdefault(e["p"], {"s": e["size"], "h": e["h"], "v": [], "got": 0})
                part["v"].append(seq)
                part["got"] += e["n"]
                if part["got"] >= e["size"]:
                    g["files"][e["p"]] = {"s": e["size"], "h": e["h"], "v": part["v"]}
                    del g["partial"][e["p"]]
                    res["uploaded_files"] += 1
            st.pop("pending", None)
            res["uploaded_volumes"] += 1
            res["uploaded_bytes"] += len(cipher)
            save_state(ctx, st)
        g.pop("partial", None)
        stage = "manifest"
        kit, kit_digest = (pctl.kit_bytes(ctx) if conf["include_kit"] else (None, None))
        if res["uploaded_volumes"] or not g["manifest"] or g.get("kit") != kit_digest:
            publish_manifest(pctl, ctx, bot, chat, st, conf, listing, kit, kit_digest, now)
            res["manifest"] = g["manifest_n"]
        stage = "retire"
        retire(st, now)
        stage = "check"
        full = not clock.within(st.get("last_full_check") or 0, conf["full_check_days"] * 86400, now())
        chk = verify(bot, chat, st, conf, full=full, now=now)
        res["check"] = {k: chk[k] for k in ("checked", "bad", "full", "pinned", "index")}
        if chk["bad"]:
            raise VaultError(f"{len(chk['bad'])} volume(s) unreadable on Telegram: their files are re-sent on the next run")
        live = {p for p, _ in listing}
        res.update(ok=True, generation=g["n"], files=len(live & set(g["files"])), behind=len(live - set(g["files"])),
                   seconds=round(now() - t0, 1), rate_limited_seconds=round(bot.waited, 1))
        st["last_push"] = {"ts": now(), **res}
        st["history"] = (st.get("history", []) + [{"ts": now(), "b": res["uploaded_bytes"], "v": res["uploaded_volumes"],
                                                    "src": sum(sz for _, sz in listing)}])[-400:]
        st["synced"] = {"ts": now(), "latest_snapshot": (manifest_snapshots(pctl, ctx, g) or [{}])[-1].get("time")}
        st["failures"] = 0
        clear_alerts(bot, chat, st)
        save_state(ctx, st)
        ctx.event("vault.pushed", generation=g["n"], volumes=res["uploaded_volumes"], bytes=res["uploaded_bytes"])
        return res
    except (VaultError, vr.VaultError, OSError, subprocess.SubprocessError) as e:
        err = pctl.redact(str(e))[:300]
        st["failures"] = st.get("failures", 0) + 1
        st["last_push"] = {"ts": now(), "ok": False, "stage": stage, "error": err, **res}
        notify(bot, chat, st, conf, f"Vault: the {stage} step failed. Earlier copies are untouched. Details in Bridge > Recovery.")
        save_state(ctx, st)
        ctx.event("vault.failed", stage=stage, error=err)
        raise VaultError(f"vault push failed at {stage}: {err}")


def manifest_snapshots(pctl, ctx, g: dict) -> list[dict]:
    try:
        p = pctl.run(["restic", "snapshots", "--json", "--no-lock"], env=pctl.backup_env(ctx), check=False, timeout=120)
        snaps = json.loads(p.stdout) if p.returncode == 0 else []
    except Exception:
        snaps = []
    return sorted(({"id": s["id"], "time": clock.utc(s["time"]), "tags": s.get("tags", []), "paths": len(s.get("paths", []))}
                   for s in snaps if f"snapshots/{s['id']}" in g["files"]), key=lambda s: s["time"])


def publish_manifest(pctl, ctx, bot, chat, st, conf, listing, kit, kit_digest, now) -> None:
    g = st["gen"]
    g["manifest_n"] += 1
    live = {p for p, _ in listing}
    man = {"v": 1, "vault": st["vault"], "gen": g["n"], "n": g["manifest_n"], "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now())),
           "product": pctl.PRODUCT["name"], "instance": pctl.instance_identity(ctx.p).get("name"),
           "files": {p: f for p, f in g["files"].items() if p in live},
           "volumes": sorted(({"seq": int(s), **{k: v[k] for k in ("msg", "fid", "uid", "name", "size", "h")}}
                              for s, v in g["volumes"].items() if not v.get("bad")), key=lambda v: v["seq"]),
           "snapshots": manifest_snapshots(pctl, ctx, g), "proof_key": st["proof_key"],
           "kit": base64.b64encode(kit).decode() if kit else None, "kit_sha256": hashlib.sha256(kit).hexdigest() if kit else None,
           "chat": chat, "format": "docs/vault.md"}
    _, body = vr.build_manifest(man)
    plain, _ = vr.build_manifest(man, sign(body))
    cipher = vr.age_encrypt(plain, [r["key"] for r in conf["recipients"]])
    if len(cipher) > vr.DOWNLOAD_MAX:
        raise VaultError("the manifest outgrew the bot download limit")
    name = f"pv-g{g['n']}-manifest-{g['manifest_n']:05d}.age"
    msg = bot.send_document(chat, name, cipher)
    doc = msg["document"]
    h = hashlib.sha256(cipher).hexdigest()
    if hashlib.sha256(bot.download(doc["file_id"])).hexdigest() != h:          # retrievable before it is relied on
        raise VaultError("the manifest read back from Telegram differs from what was sent")
    g["manifest"] = {"msg": msg["message_id"], "fid": doc["file_id"], "uid": doc.get("file_unique_id"), "h": h, "name": name,
                     "ts": now(), "size": len(cipher)}
    g["kit"] = kit_digest
    st["manifests"] = (st["manifests"] + [{"gen": g["n"], "n": g["manifest_n"], "ts": now(), "h": h,
                                            "msg": msg["message_id"], "size": len(cipher)}])[-500:]
    update_index(bot, chat, st, g, now)          # older manifests stay: each is an older recovery point


def update_index(bot, chat, st, g, now) -> None:
    """Point the index message at the newest manifest. The bot edits its own message (needs only 'Post
    messages'); if that fails it posts a new index and says so. Pinning is tried once per index: it works
    only if the owner granted the optional right, otherwise the owner pins it once by hand."""
    m = g["manifest"]
    text = vr.index_text(st["vault"], g["n"], g["manifest_n"], m["msg"], m["h"], m["fid"])
    idx = st.get("index")
    if idx:
        try:
            bot.call("editMessageText", {"chat_id": chat, "message_id": idx["msg"], "text": text})
            idx.update(ts=now(), points_to=m["msg"])
            return
        except vr.TgError as e:
            if "not modified" in e.description:
                return
            st.setdefault("index_history", []).append({"msg": idx["msg"], "error": e.description[:120], "ts": now()})
    sent = bot.call("sendMessage", {"chat_id": chat, "text": text, "disable_notification": True})
    st["index"] = {"msg": sent["message_id"], "ts": now(), "points_to": m["msg"], "pinned_by_bot": False}
    try:
        bot.call("pinChatMessage", {"chat_id": chat, "message_id": sent["message_id"], "disable_notification": True})
        st["index"]["pinned_by_bot"] = True
    except vr.TgError:
        pass


def retire(st, now) -> None:
    """Superseded generations are NOT deleted: they stay in the channel as older recovery points. They are
    listed (messages, bytes) so the owner can decide; `cleanup_delete` acts only on the owner's command."""
    if not st["gen"].get("manifest"):
        return
    for old in st.pop("retiring", []):
        msgs = [(v["msg"], v["ts"], v["size"]) for v in old["volumes"].values()]
        msgs += [(m["msg"], m["ts"], m.get("size", 0)) for m in st["manifests"] if m["gen"] == old["n"] and m.get("msg")]
        if old.get("manifest") and old["manifest"]["msg"] not in {m for m, _, _ in msgs}:
            msgs.append((old["manifest"]["msg"], old["manifest"]["ts"], old["manifest"]["size"]))
        msgs.sort()
        st.setdefault("retired", []).append({"gen": old["n"], "first": msgs[0][0] if msgs else None,
                                             "last": msgs[-1][0] if msgs else None, "count": len(msgs),
                                             "bytes": sum(sz for _, _, sz in msgs), "since": now(),
                                             "search": f"pv-g{old['n']}-", "messages": [[m, ts] for m, ts, _ in msgs]})


def verify(bot, chat, st, conf, *, full: bool = False, now=time.time) -> dict:
    """Read back from Telegram: the pinned message is our manifest, and volumes (a sample, or all of
    them every full_check_days) download with the SHA-256 recorded at upload. A bad volume's files
    are forgotten so the next push sends them again."""
    g = st["gen"]
    pinned, index = None, None
    try:
        pm = (bot.call("getChat", {"chat_id": chat}) or {}).get("pinned_message") or {}
        idx = vr.parse_index(pm.get("text") or "")
        if idx and pm.get("message_id") == (st.get("index") or {}).get("msg"):
            index = "pinned, current" if idx["msg"] == (g.get("manifest") or {}).get("msg") else "pinned, outdated"
        else:
            index = "not pinned"
        pinned = index == "pinned, current"
    except vr.TgError:
        pass
    vols = [(s, v) for s, v in g["volumes"].items() if not v.get("bad")]
    pick = vols if full else random.sample(vols, min(len(vols), int(conf["sample"])))
    bad = []
    for seq, v in pick:
        try:
            ok = hashlib.sha256(bot.download(v["fid"])).hexdigest() == v["h"]
        except vr.TgError:
            ok = False
        if not ok:
            bad.append(int(seq))
    for seq in bad:
        for p in [p for p, f in g["files"].items() if seq in f["v"]]:
            del g["files"][p]
        g["volumes"][str(seq)]["bad"] = True
    out = {"ts": now(), "checked": len(pick), "bad": bad, "full": full, "pinned": pinned, "index": index}
    st["last_check"] = out
    if full and not bad:
        st["last_full_check"] = now()
    return out


def check(pctl, ctx, full: bool = False) -> dict:
    import integrations as ig
    conf, tg = configured(ctx, ig)
    st = load_state(ctx)
    if not (tg and st.get("gen")):
        raise VaultError("nothing to check: the vault has not been pushed yet")
    ig.register_secrets(pctl, tg, "telegram")
    with pctl.locked(ctx, "vault"):
        out = verify(bot_for(tg), tg["chat_id"], st, conf, full=full)
        if full and not out["bad"]:
            st["last_full_check"] = out["ts"]
        save_state(ctx, st)
    return out


def record_proof(pctl, ctx, line: str, who: str = "") -> dict:
    st = load_state(ctx)
    p = vr.parse_proof(line)
    want = hmac.new(bytes.fromhex(st["proof_key"]), p["msg"].encode(), hashlib.sha256).hexdigest()[:32]
    if p["vault"] != st["vault"] or not hmac.compare_digest(want, p["mac"]):
        raise VaultError("this proof was not produced from this vault's manifest")
    known = {(m["gen"], m["n"]) for m in st["manifests"]}
    if (p["gen"], p["n"]) not in known:
        raise VaultError("the proof names a manifest this server did not publish")
    rec = {k: p[k] for k in ("gen", "n", "files", "bytes", "check", "at")} | {"recorded": time.time(), "by": who}
    st["last_proof"] = rec
    save_state(ctx, st)
    ctx.event("vault.proof", generation=p["gen"], manifest=p["n"], files=p["files"], check=p["check"])
    return {"recorded": True, **rec}


def cleanup_done(ctx, gen_or_all: str) -> dict:
    st = load_state(ctx)
    before = len(st["cleanup"])
    st["cleanup"] = [] if gen_or_all == "all" else [c for c in st["cleanup"] if str(c.get("gen")) != gen_or_all.lstrip("g")]
    save_state(ctx, st)
    return {"cleared": before - len(st["cleanup"]), "remaining": len(st["cleanup"])}


def cleanup_delete(pctl, ctx, which: str, who: str = "", now=time.time) -> dict:
    """The OWNER's explicit decision to remove a superseded generation (never automatic). The bot deletes
    what it may (its own messages younger than 48 hours); the rest stays listed for deletion by hand."""
    import integrations as ig
    st = load_state(ctx)
    n = which.lstrip("g")
    item = next((r for r in st.get("retired", []) if str(r["gen"]) == n), None)
    if item is None:
        raise VaultError(f"no superseded generation {which!r} (pctl vault status lists them)")
    _, tg = configured(ctx, ig)
    left = []
    if tg:
        ig.register_secrets(pctl, tg, "telegram")
        bot = bot_for(tg)
        for m, ts in item["messages"]:
            if not (now() - ts < DELETE_WINDOW and _try_delete(bot, tg["chat_id"], m)):
                left.append([m, ts])
    else:
        left = item["messages"]
    deleted = len(item["messages"]) - len(left)
    item.update(messages=left, count=len(left), deleted_by_bot=item.get("deleted_by_bot", 0) + deleted,
                owner_decision={"ts": now(), "by": who})
    if not left:
        st["retired"] = [r for r in st["retired"] if r is not item]
    save_state(ctx, st)
    ctx.event("vault.cleanup", generation=item["gen"], deleted=deleted, by_hand=len(left), by=who)
    return {"generation": item["gen"], "deleted_by_bot": deleted, "to_delete_by_hand": len(left),
            "hint": f"in Telegram, search the channel for {item['search']} and delete those messages, then: "
                    f"pctl vault cleanup --done g{item['gen']}" if left else "done"}


def source_check(pctl, ctx) -> None:
    """The restic repository must be consistent before it is packaged: `restic check` (structure and
    index; --read-data runs on the restored copy). A broken source is never copied off-site."""
    env = pctl.backup_env(ctx)
    if not env.get("RESTIC_REPOSITORY"):
        raise VaultError("no restic repository configured (pctl backup)")
    p = pctl.run(["restic", "check", "--no-cache"], env=env, check=False, timeout=3600)
    if p.returncode != 0:
        raise VaultError("restic check failed on the source repository: nothing was packaged")


# ---------------------------------------------------------------------- key check (challenge)
def challenge_create(ctx, out_dir: Path, now=time.time) -> dict:
    """A harmless file encrypted to the vault recipients exactly as the vault is: decrypting it on the
    owner's computer proves the private key works with this mode, before a real restore is needed.
    It holds a random confirmation code and nothing else; the server keeps only the code's hash."""
    c = load_conf()
    recips = [r["key"] for r in c["recipients"]]
    if not recips:
        raise VaultError("add a recipient first (pctl vault recipient add)")
    mode = vr.recipient_mode(recips)
    code = "-".join(secrets.token_hex(2).upper() for _ in range(4))
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now()))
    text = (f"Vault recovery key check\n\nIf you can read this, your private key opens files encrypted for this vault "
            f"({mode}).\n\nConfirmation code: {code}\n\nSend back the code, never the key: Bridge > Recovery, or on the server\n"
            f"  pctl vault challenge verify {code}\n\nCreated {stamp}. This file contains nothing else.\n")
    blob = vr.age_encrypt(text.encode(), recips, armor=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    f = out_dir / f"vault-key-check-{time.strftime('%Y%m%d-%H%M%S', time.gmtime(now()))}.age"
    f.write_bytes(blob)
    os.chmod(f, 0o644)
    st = load_state(ctx)
    st["challenge"] = {"h": hashlib.sha256(code.encode()).hexdigest(), "created": now(), "mode": mode,
                       "recipients": recipients_digest(c), "stanzas": vr.age_stanzas(blob), "verified": None, "file": f.name}
    save_state(ctx, st)
    return {"file": str(f), "mode": mode, "stanzas": st["challenge"]["stanzas"], "bytes": len(blob),
            "decrypt": f"age -d -i vault.key {f.name}"}


def challenge_verify(ctx, code: str, who: str = "", now=time.time) -> dict:
    st = load_state(ctx)
    ch = st.get("challenge")
    if not ch:
        raise VaultError("no key check was created (pctl vault challenge)")
    norm = "-".join(re.findall(r"[0-9A-F]{4}", code.upper().replace(" ", "")))
    if not hmac.compare_digest(hashlib.sha256(norm.encode()).hexdigest(), ch["h"]):
        raise VaultError("that is not the code in the key-check file")
    ch["verified"] = {"ts": now(), "by": who, "current": ch["recipients"] == recipients_digest(load_conf())}
    save_state(ctx, st)
    ctx.event("vault.key_verified", mode=ch["mode"], by=who)
    return {"verified": True, "mode": ch["mode"], "created": ch["created"]}


# --------------------------------------------------------------------- recovery package
PACKAGE_BASE = 1_000_000          # package manifests use generation numbers from here (Telegram ones stay below)


def package(pctl, ctx, out_dir: Path, now=time.time) -> dict:
    """An independent, downloadable recovery package: the restic repository freshly encrypted to the
    owner's recipients as vault volumes, a signed and encrypted manifest (with the recovery kit), the
    restore tool, a PowerShell script and a README. It needs no Telegram, no bot and no server:
    `vault_restore.py folder <unzipped> --identity vault.key --out restore --check`."""
    import zipfile
    conf = load_conf()
    recips = [r["key"] for r in conf["recipients"]]
    if not recips:
        raise VaultError("add a recipient first (pctl vault recipient add)")
    sig = signer(create=True)
    st = load_state(ctx)
    source_check(pctl, ctx)
    src = Source.for_repository(pctl.backup_env(ctx).get("RESTIC_REPOSITORY", ""))
    listing = src.list()
    pn = st.get("packages_n", 0) + 1
    gen = PACKAGE_BASE + pn
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now()))
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    final = out_dir / f"vault-recovery-{stamp}.zip"
    tmp = final.with_suffix(".tmp")
    files, vols, total = {}, [], 0
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as z:
        sums = []
        cache: dict[str, tuple[bytes, str]] = {}
        for seq, plan in enumerate(plan_volumes(listing, min(int(conf["chunk"]), CHUNK_MAX)), 1):
            entries = []
            for path, off, n, size in plan:
                if path not in cache:
                    cache.clear()
                    cache[path] = read_verified(src, path, size)
                data, h = cache[path]
                entries.append(({"p": path, "o": off, "n": n, "size": size, "h": h}, data[off:off + n]))
                f = files.setdefault(path, {"s": size, "h": h, "v": []})
                if seq not in f["v"]:
                    f["v"].append(seq)
            cipher = vr.age_encrypt(vr.build_volume({"v": 1, "vault": st["vault"], "gen": gen, "seq": seq, "ts": int(now())},
                                                    entries), recips)
            name = f"pv-p{pn}-{seq:06d}.age"
            z.writestr(f"vault/{name}", cipher)
            sums.append(f"{hashlib.sha256(cipher).hexdigest()}  vault/{name}")
            vols.append({"seq": seq, "msg": None, "fid": None, "uid": None, "name": name, "size": len(cipher),
                         "h": hashlib.sha256(cipher).hexdigest()})
            total += len(cipher)
        kit, _ = pctl.kit_bytes(ctx) if conf["include_kit"] else (None, None)
        g = {"files": files}
        man = {"v": 1, "vault": st["vault"], "gen": gen, "n": 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now())),
               "product": pctl.PRODUCT["name"], "instance": pctl.instance_identity(ctx.p).get("name"),
               "files": files, "volumes": vols, "snapshots": manifest_snapshots(pctl, ctx, g), "proof_key": st["proof_key"],
               "kit": base64.b64encode(kit).decode() if kit else None, "kit_sha256": hashlib.sha256(kit).hexdigest() if kit else None,
               "chat": None, "package": pn, "format": "docs/vault.md"}
        _, body = vr.build_manifest(man)
        plain, _ = vr.build_manifest(man, sign(body))
        mc = vr.age_encrypt(plain, recips)
        z.writestr(f"vault/pv-p{pn}-manifest.age", mc)
        sums.append(f"{hashlib.sha256(mc).hexdigest()}  vault/pv-p{pn}-manifest.age")
        here = Path(__file__).resolve().parent
        tool = safefs.read_bytes(here / "vault_restore.py")
        ps1 = safefs.read_bytes(here / "Restore-Vault.ps1")
        z.writestr("vault_restore.py", tool)
        z.writestr("Restore-Vault.ps1", ps1)
        sums += [f"{hashlib.sha256(tool).hexdigest()}  vault_restore.py", f"{hashlib.sha256(ps1).hexdigest()}  Restore-Vault.ps1"]
        readme = package_readme(vr.recipient_mode(recips), sig["fingerprint"], len(vols), total, man["ts"]).encode()
        z.writestr("README.txt", readme)
        sums.append(f"{hashlib.sha256(readme).hexdigest()}  README.txt")
        z.writestr("SHA256SUMS", "\n".join(sums) + "\n")
    with safefs.ropen(tmp, "rb") as fh:            # the owner compares this with Get-FileHash before trusting the scripts inside
        zsha = hashlib.file_digest(fh, "sha256").hexdigest()
    os.chmod(tmp, 0o600)
    os.replace(tmp, final)
    st["packages_n"] = pn
    st["manifests"] = (st["manifests"] + [{"gen": gen, "n": 1, "ts": now(), "h": hashlib.sha256(mc).hexdigest(), "package": pn}])[-500:]
    st["last_package"] = {"ts": now(), "n": pn, "file": final.name, "bytes": final.stat().st_size, "volumes": len(vols),
                          "files": len(files), "mode": vr.recipient_mode(recips), "sha256": zsha}
    save_state(ctx, st)
    ctx.event("vault.package", package=pn, bytes=final.stat().st_size, volumes=len(vols), sha256=zsha)
    return {"file": str(final), "bytes": final.stat().st_size, "volumes": len(vols), "files": len(files),
            "mode": vr.recipient_mode(recips), "signer": sig["fingerprint"], "sha256": zsha}


def package_readme(mode: str, signer_fp: str, nvol: int, nbytes: int, ts: str) -> str:
    return f"""Vault recovery package ({ts})
==============================================

What this is: a complete copy of the server's backups, encrypted to your vault key ({mode}),
plus the tools to rebuild them on any computer. Nothing in here is readable without your private
key; README.txt, SHA256SUMS, vault_restore.py and Restore-Vault.ps1 are the only plain files and
contain no secrets. {nvol} encrypted volumes, {nbytes} bytes. It does not need Telegram, a bot or the
server.

Manifest signer (compare with what you wrote down): {signer_fp}

Windows (PowerShell), in the unzipped folder:
  winget install FiloSottile.age restic.restic Python.Python.3.12     (once; age 1.3.0 or newer)
  powershell -ExecutionPolicy Bypass -File .\\Restore-Vault.ps1 -Key C:\\keys\\vault.key -Signer {signer_fp}

Linux / macOS:
  python3 vault_restore.py folder vault --identity vault.key --out restore --check --signer {signer_fp}

The last line printed (PVPROOF1 ...) proves the restore worked; send it back (it reveals nothing).
Then browse or restore files with restic:
  restic -r restore/repo --password-file restore/kit/keys/restic.pass snapshots
"""


def forecast(st: dict, now: float | None = None) -> dict:
    """What the channel holds and where it is heading. Nothing is deleted automatically, so growth is the
    sum of what each push uploads, plus one full copy per new generation."""
    now = now or time.time()
    g = st.get("gen") or {}
    held = sum(v["size"] for v in g.get("volumes", {}).values()) + sum(m.get("size", 0) for m in st.get("manifests", [])
                                                                       if m.get("msg") and not m.get("package"))
    held += sum(r.get("bytes", 0) for r in st.get("retired", []))
    msgs = len(g.get("volumes", {})) + sum(1 for m in st.get("manifests", []) if m.get("msg")) + sum(r.get("count", 0) for r in st.get("retired", []))
    h = [x for x in st.get("history", []) if x["ts"] > now - 30 * 86400]
    per_day = None
    if len(h) >= 2:
        days = max((h[-1]["ts"] - h[0]["ts"]) / 86400, 1.0)
        per_day = sum(x["b"] for x in h[1:]) / days
    src = (st.get("history") or [{}])[-1].get("src")
    return {"held_bytes": held, "messages": msgs, "per_day_bytes": per_day and round(per_day),
            "in_30d_bytes": per_day and round(held + 30 * per_day), "in_365d_bytes": per_day and round(held + 365 * per_day),
            "new_generation_bytes": src, "basis_days": round((h[-1]["ts"] - h[0]["ts"]) / 86400, 1) if len(h) >= 2 else 0}


# ----------------------------------------------------------------------------- status
def status(ctx, ig=None) -> dict:
    """Everything Bridge shows, from local state only (no network)."""
    if ig is None:
        import integrations as ig
    conf = load_conf()
    st = load_state(ctx) if state_path(ctx).exists() else {}
    meta = {}
    try:
        meta = safefs.load_json((ig.state_dir(ctx) / "telegram.json"))
    except (OSError, ValueError):
        pass
    g = st.get("gen") or {}
    sig = signer()
    lp, synced = st.get("last_push") or {}, st.get("synced") or {}
    age_h = (time.time() - synced["ts"]) / 3600 if synced.get("ts") else None
    out = {"provider": "telegram", "experimental": True, "configured": bool(meta and conf["recipients"]),
           "connected": bool(meta), "channel": "private channel" if meta else None,
           "recipients": [describe_recipient(r) for r in conf["recipients"]], "mode": _mode_or_error(conf),
           "age": ".".join(map(str, vr.age_version() or ())) or None,
           "signer": sig and sig["fingerprint"], "include_kit": conf["include_kit"],
           "generation": g.get("n"), "volumes": len(g.get("volumes", {})),
           "bytes": sum(v["size"] for v in g.get("volumes", {}).values()), "files": len(g.get("files", {})),
           "manifest": {"n": g.get("manifest_n"), "ts": g["manifest"]["ts"]} if g.get("manifest") else None,
           "last_push": lp or None, "synced_at": synced.get("ts"), "latest_snapshot": synced.get("latest_snapshot"),
           "fresh": age_h is not None and -0.1 <= age_h <= FRESH_HOURS and lp.get("ok", False),
           "last_check": st.get("last_check"), "last_full_check": st.get("last_full_check"), "last_proof": st.get("last_proof"),
           "cleanup": st.get("cleanup", []), "orphans": len(st.get("orphans", [])), "failures": st.get("failures", 0),
           "retired": [{k: r[k] for k in ("gen", "first", "last", "count", "bytes", "since", "search")} for r in st.get("retired", [])],
           "index": st.get("index"), "challenge": {k: v for k, v in (st.get("challenge") or {}).items() if k != "h"} or None,
           "last_package": st.get("last_package"), "forecast": forecast(st) if st else None,
           "channel_title": meta.get("title") if meta else None}
    nxt = []
    if not meta:
        nxt.append("create a bot and a private channel, then: pctl vault connect (docs/vault.md)")
    if not conf["recipients"]:
        nxt.append("add your age public key: pctl vault recipient add age1... --label laptop")
    if out["configured"] and not lp:
        nxt.append("first copy: pctl vault push")
    if lp and not lp.get("ok"):
        nxt.append(f"last push failed at {lp.get('stage')}: {lp.get('error')}")
    elif out["configured"] and lp and not out["fresh"]:
        nxt.append(f"the vault copy is older than {FRESH_HOURS} h: check paas-vault.timer and pctl vault push")
    if out["configured"] and not out["last_proof"] and g.get("manifest"):
        nxt.append("prove recovery once from your computer: vault_restore.py fetch ... --check, then pctl vault proof '<line>'")
    if conf["recipients"] and not (st.get("challenge") or {}).get("verified"):
        nxt.append("prove your key opens this vault: decrypt the key-check file (pctl vault challenge), send back the code")
    if st.get("index") and (st.get("last_check") or {}).get("index") == "not pinned":
        nxt.append(f"pin the vault index message once in the channel (message {st['index']['msg']}): restores find it there")
    if out["cleanup"]:
        nxt.append(f"{len(out['cleanup'])} old alert message(s) to delete by hand in Telegram, then: pctl vault cleanup --done all")
    out["next"] = nxt
    return out
