"""Buckets for files that speak S3 (`pctl service create s3 NAME`): the Versity Gateway on a volume of its own. An object is a file there and a bucket
a directory; content type, tags, a bucket's owner and its policy are extended attributes of them.

Each app environment gets a bucket and a key pair of its own (`bind`). A key opens what its owner's buckets hold and nothing else: it makes no bucket,
and the gateway's administration listens inside its container only. The keys are sealed on this server like every service's; the gateway reads them
from memory (`materialize`), where a boot writes them again before Docker starts.

A backup is the tree itself, in restic (`dump`). What was there is read before it and after it (`Reading`): what both times have is in the backup, and
a drill proves it, each name with its size, its checksum and all of its attributes. Then an engine without a network serves the copy, and each app's own
key gets a sample of its objects from it, whose MD5 has to be the one that the store told when they were written (`served`).

`S` is services.py, handed over by its callers: it imports this module."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import heapq
import json
import os
import re
import secrets
import stat
import time
from array import array

import deepwalk
import making
import safefs
import resticcmd
import s3sign
import written

PORT, INSIDE, ADMIN, REGION = 9000, 9001, "paas-admin", "us-east-1"          # the region SDKs begin with; the store has one
HEALTH = "/.health"                                                           # no bucket begins with a dot, so this is nobody's
PARTS = ("endpoint", "bucket", "access_key", "secret_key", "region", "public_endpoint")
ALWAYS = PARTS[:5]
KEYS = "/run/secrets"                                                          # in the container
_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,62}$")
OF_PREVIEW = re.compile(r"-pr-[0-9]{1,6}$")
WORK, LOCKS = ".sgwtmp", ".vgwlocks"                 # the gateway's own: uploads that are not whole yet, and its locks
MARKER = "user.delete-marker"                        # on the newest version of an object that was deleted in a bucket with versions
MOVING = 2000                                        # objects that came or went while the backup ran: more of them are only counted
SAMPLE, SAMPLE_BYTES = 16, 64 << 20                  # of each bucket: objects an engine is asked for, none larger
ABANDONED_DAYS = 7                                   # an upload in parts that got none for so long: nobody goes on with it, and its parts take room


# --------------------------------------------------------------------------------------------------------- what an app gets
def bucket(database: str) -> str:
    """The name of an app environment's bucket: that of its database in any other service, as a bucket may be called."""
    return database.replace("_", "-")


def parse_outputs(name: str, raw) -> tuple[dict[str, str], list[str]]:
    """outputs = {endpoint = "AWS_ENDPOINT_URL_S3", region = false} -> {part: the name it is delivered under}. What is not named is NAME_PART."""
    out, bad = {part: f"{name}_{part.upper()}" for part in ALWAYS}, []
    if not isinstance(raw, dict):
        return out, [f"binding {name}: outputs must be a table"]
    for k, v in raw.items():
        if k not in PARTS:
            bad.append(f"binding {name}: unknown output {k!r} (known: {', '.join(PARTS)})")
        elif v is False:
            out.pop(k, None)
        elif v is True:
            out[k] = f"{name}_{k.upper()}"
        elif isinstance(v, str) and _NAME.match(v):
            out[k] = v
        else:
            bad.append(f"binding {name}: output {k} must be true, false or an environment variable name")
    if len(set(out.values())) != len(out):
        bad.append(f"binding {name}: two outputs share a name")
    if not out:
        bad.append(f"binding {name}: outputs leaves nothing to deliver")
    return out, bad


def deliver(name: str, b: dict, ip: str, secret: str, public: str) -> dict[str, str]:
    """`public`: the address its public name has, for links that a browser opens; "" when it has none."""
    has = {"endpoint": f"http://{ip}:{PORT}", "bucket": bucket(b["database"]), "access_key": b["role"], "secret_key": secret, "region": REGION,
           "public_endpoint": public}
    outputs = b.get("outputs") or parse_outputs(name, {"public_endpoint": True} if public else {})[0]
    if "public_endpoint" in outputs and not public:
        raise ValueError(f"binding {name}: {b['service']} has no public name yet (pctl service configure {b['service']} --public-host files.example.com)")
    return {to: has[part] for part, to in outputs.items()}


def public_url(svc: dict) -> str:
    return f"https://{h}" if (h := (svc.get("public") or {}).get("host")) else ""


# --------------------------------------------------------------------------------------------------------- the engine
def keys_dir(ctx, svc: dict):
    return ctx.run / "svc" / svc["name"] / "gateway"


def accounts(keys: dict[str, str]) -> str:
    return json.dumps({"accessAccounts": {k: {"access": k, "secret": v, "role": "user", "userID": 0, "groupID": 0, "projectID": 0}
                                          for k, v in sorted(keys.items())}})


def keys(S, p, ctx, svc: dict) -> dict[str, str]:
    return {f.stem: S._open(p, ctx, f).strip() for f in sorted((S.secret_dir(ctx) / svc["name"] / "roles").glob("*.age"))}


def materialize(S, p, ctx, svc: dict) -> None:
    """Docker-free (boot path, before dockerd): the keys in memory, for the gateway alone. It looks into the file again for each key it does not know."""
    _keys_there(p, ctx, svc, S.CATALOG["s3"]["uid"], S._open(p, ctx, S.secret_dir(ctx) / svc["name"] / "admin.age").strip(), keys(S, p, ctx, svc))


def fed(ctx, svc: dict) -> bool:
    return (keys_dir(ctx, svc) / "users.json").exists()


def _keys_there(p, ctx, svc: dict, uid: int, root: str, users: dict[str, str]) -> None:
    d, owner = keys_dir(ctx, svc), ctx.host_uid(uid)
    for x in (d, d.parent, d.parent.parent):
        safefs.not_dockers(x, ctx.host_uid(0))
    p.ensure_dir(d.parent.parent, 0o711, private=True)
    p.ensure_dir(d.parent, 0o711, private=True, expect_uid=0)
    p.ensure_dir(d, 0o750, uid=0, gid=owner, private=True, expect_uid=0)
    p.write_atomic(d / "admin", root, mode=0o400, uid=owner)
    p.write_atomic(d / "users.json", accounts(users), mode=0o400, uid=owner)


def _gateway(ctx, svc: dict, memory_mb: int, *more: str) -> list[str]:
    """Its last arguments, for the service and for an engine nobody reaches. --fsync: an object that was taken is on the disk."""
    return ["-v", f"{keys_dir(ctx, svc)}:{KEYS}:ro", "-e", f"ROOT_ACCESS_KEY={ADMIN}", "-e", f"GOMEMLIMIT={memory_mb * 3 // 4}MiB",
            "--entrypoint", "/bin/sh", svc["image"], "-c", f'export ROOT_SECRET_KEY="$(cat {KEYS}/admin)"; exec /usr/local/bin/versitygw "$@"', "sh",
            "--port", f":{PORT}", "--admin-port", f"127.0.0.1:{INSIDE}", "--region", REGION, "--health", HEALTH, "--iam-dir", KEYS, "--iam-cache-ttl", "2",
            "--keep-alive", "--quiet", *more, "posix", "--fsync", "--versioning-dir", "/data/versions", "/data/buckets"]


HEALTHY = f"wget -q --spider http://127.0.0.1:{PORT}{HEALTH}"


def run_args(ctx, svc: dict, base: list[str], memory_mb: int) -> list[str]:
    return [*base, "--tmpfs", "/tmp", "--health-cmd", HEALTHY, "--health-interval", "10s", *making.SOON, *_gateway(ctx, svc, memory_mb)]


def isolated(ctx, svc: dict, base: list[str], volume: str, memory_mb: int) -> list[str]:
    """An engine nobody reaches, on a volume of its own, that changes nothing there: a drill's, a restore's (`base` gives it a /tmp)."""
    return [*base, "-v", f"{volume}:/data", *_gateway(ctx, svc, memory_mb, "--readonly")]


def ready(p, container: str, wait: int = 60) -> None:
    end = time.time() + wait
    while p.run(["docker", "exec", container, *HEALTHY.split()], check=False, timeout=30).returncode != 0:
        if time.time() > end or p.run(["docker", "inspect", "-f", "{{.State.Running}}", container], check=False).stdout.strip() != "true":
            log = p.run(["docker", "logs", "--tail", "5", container], check=False)
            raise p.PctlError("the gateway did not start: " + f"{log.stdout or ''}{log.stderr or ''}".strip()[-400:])
        time.sleep(0.3)


def _inside(container: str, script: str, *words: str) -> list[str]:
    return ["docker", "exec", container, "/bin/sh", "-c", script, "sh", *words]


def admin(p, svc: dict, *words: str) -> str:
    """The gateway's own administration, asked inside its container: the key never leaves it."""
    return p.run(_inside(svc["container"], f'ADMIN_ACCESS_KEY={ADMIN} ADMIN_SECRET_KEY="$(cat {KEYS}/admin)" ADMIN_ENDPOINT_URL=http://127.0.0.1:{INSIDE} '
                                           f'ADMIN_REGION={REGION} exec versitygw admin "$@"', *words), timeout=60).stdout


def version(p, svc: dict) -> str:
    m = re.search(r"^Version\s*:\s*v?([0-9.]+)", p.run(["docker", "exec", svc["container"], "versitygw", "--version"], timeout=60).stdout or "", re.M)
    return m[1] if m else ""


def init(p, svc: dict, uid: int) -> None:
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--user", f"{uid}:{uid}", "--cap-drop", "ALL", "-v", f"{svc['volume']}:/d",
           "--entrypoint", "mkdir", svc["image"], "-p", "/d/buckets", "/d/versions"])


def own(p, svc: dict, volume: str, uid: int) -> None:
    """All of a restored tree is the engine's, whatever its number was on the server the backup is of."""
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN",
           "-v", f"{volume}:/d", "--entrypoint", "chown", svc["image"], "-R", "-h", f"{uid}:{uid}", "/d"], timeout=3600)


# --------------------------------------------------------------------------------------------------------- the public name
def public_ip(svc: dict) -> str | None:
    sub = (svc.get("public") or {}).get("subnet")
    return sub.replace(".0/24", ".10") if sub else None


def public_network(svc: dict) -> str:
    """Only the gateway and the edge are in it, so that the edge reaches no other service through it."""
    return f"{svc['network']}-pub"


def join_public(p, svc: dict) -> None:
    net, ip = public_network(svc), public_ip(svc)
    if not ip:
        return
    if p.run(["docker", "network", "inspect", net], check=False).returncode != 0:
        p.run(["docker", "network", "create", "--internal", *making.subnet(svc["public"]["subnet"]), "--label", "paas.platform=true",
               "--label", f"paas.service-name={svc['name']}", "--label", "paas.public=true", net])
    attached = json.loads(p.run(["docker", "network", "inspect", net]).stdout)[0].get("Containers") or {}
    if not any(c.get("Name") == svc["container"] for c in attached.values()):
        with making.way(p, svc["container"], {net: ip}):
            p.run(["docker", "network", "connect", "--ip", ip, net, svc["container"]])


# --------------------------------------------------------------------------------------------------------- buckets and their keys
def owners(p, svc: dict) -> dict[str, str]:
    """{bucket: whose it is}, as the store has it."""
    rows = admin(p, svc, "list-buckets").splitlines()
    return {w[0]: w[1] for x in rows[2:] if len(w := x.split()) == 2}


def bind(S, p, ctx, svc: dict, b: dict) -> bool:
    """The key pair of one app environment and its bucket. Whether the bucket was made now."""
    name, role = bucket(b["database"]), b["role"]
    whose = owners(p, svc).get(name)
    if whose is not None and whose != role:        # an app's paas.toml says what its bucket is called, so a name says nothing about whose it is
        raise S.ServiceError(f"bucket {name} in {svc['name']} belongs to {whose}, not to {role}: an app binds only buckets of its own "
                             "(give this binding another `bucket` in paas.toml)")
    materialize(S, p, ctx, svc)
    if whose is None:
        admin(p, svc, "create-bucket", "--bucket", name, "--owner", role)
    return whose is None


def drop_env(p, svc: dict, role: str, dbs: list[str]) -> list[str]:
    """What a preview's bindings made, a cut-off deploy among them: its buckets with what is in them. Its key is gone before that (the caller)."""
    names = {bucket(d) for d in dbs} | {n for n, who in owners(p, svc).items() if who == role}
    gone = sorted(n for n in names if OF_PREVIEW.search(n) and "/" not in n and not n.startswith("."))
    for n in gone:
        p.run(["docker", "exec", svc["container"], "rm", "-rf", f"/data/buckets/{n}", f"/data/versions/{n}"], timeout=900)
    return gone


# --------------------------------------------------------------------------------------------------------- what is there
@contextlib.contextmanager
def _still_there():
    """An attribute that was taken away between the list of them and the look at it: the object is another one by now."""
    try:
        yield
    except OSError as e:
        if e.errno != errno.ENODATA:
            raise


def _attributes(at) -> dict[str, bytes]:
    link = {} if isinstance(at, int) else {"follow_symlinks": False}
    return {k: os.getxattr(at, k, **link) for k in sorted(os.listxattr(at, **link)) if k.startswith("user.")}


def _mark(*parts: bytes | str | int) -> int:
    h = hashlib.blake2b(digest_size=8)
    for x in parts:
        b = x if isinstance(x, bytes) else os.fsencode(str(x))
        h.update(len(b).to_bytes(8, "big") + b)
    return int.from_bytes(h.digest(), "big")


def _flat(attrs: dict[str, bytes]) -> list[bytes]:
    return [x for k, v in attrs.items() for x in (k.encode(), v)]


class Reading:
    """What a tree of buckets holds: each object, each older version and each bucket as a number of 64 bits, made of its name, its size and all of its
    attributes (what the store says of it: checksum, type, tags, owner, policy). `since`: what was written from then on is only counted. The buckets
    of previews are not looked at: they are in no backup."""

    def __init__(self, root: str, since: float | None = None):
        self.marks, self.buckets, self.versions, self.new, self.bytes, self.too_deep = array("Q"), {}, 0, 0, 0, []
        self.sample: dict[str, list] = {}
        self._since = None if since is None else int(since * 1e9)
        for area in ("buckets", "versions"):
            self._area(area, os.path.join(root, area))
        self.marks = array("Q", sorted(self.marks))

    def _area(self, area: str, top: str) -> None:
        for path, dirs, files, fd in deepwalk.walk(top, over=self.too_deep):
            name, _, inside = path[len(top) + 1:].partition("/")
            if not name:
                dirs[:] = [d for d in dirs if not d.startswith(".") and not OF_PREVIEW.search(d)]
                continue
            if not inside:
                dirs[:] = [d for d in dirs if d != WORK]
                if area == "buckets":
                    self._bucket(name, _attributes(fd))
            elif area == "buckets" and "user.etag" in (attrs := _attributes(fd)):          # "photos/", an object without contents
                self._object(area, name, f"{inside}/", os.fstat(fd).st_mtime_ns, 0, attrs)
            for f in files:
                with contextlib.suppress(FileNotFoundError), _still_there():                 # deleted just now
                    st = os.stat(f, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISREG(st.st_mode):
                        self._object(area, name, f"{inside}/{f}" if inside else f, st.st_mtime_ns, st.st_size, _attributes(f"/proc/self/fd/{fd}/{f}"))

    def _bucket(self, name: str, attrs: dict[str, bytes]) -> None:
        who = None
        with contextlib.suppress(ValueError, AttributeError):
            who = json.loads(attrs.get("user.acl") or b"{}").get("Owner")
        self.buckets[name] = {"owner": who, "objects": 0, "bytes": 0}
        self.marks.append(_mark("bucket", name, *_flat(attrs)))

    def _object(self, area: str, name: str, key: str, at: int, size: int, attrs: dict[str, bytes]) -> None:
        if self._since is not None and at >= self._since:
            self.new += 1
            return
        self.marks.append(mark := _mark(area, name, key, size, *_flat(attrs)))
        self.bytes += size
        if area == "versions":
            self.versions += 1
        elif MARKER not in attrs and name in self.buckets:
            b = self.buckets[name]
            b["objects"], b["bytes"] = b["objects"] + 1, b["bytes"] + size
            if size <= SAMPLE_BYTES:
                one = (-mark, key, size, attrs.get("user.etag", b"").decode("ascii", "replace").strip('"'))
                of = self.sample.setdefault(name, [])
                heapq.heappush(of, one) if len(of) < SAMPLE else heapq.heappushpop(of, one)

    @property
    def objects(self) -> int:
        return sum(b["objects"] for b in self.buckets.values())


def _digest(marks: array) -> str:
    return hashlib.sha256(b"".join(m.to_bytes(8, "big") for m in marks)).hexdigest()


def certain(before: Reading, after: Reading) -> dict:
    """What a copy made between the two readings has to have, and what it may have."""
    a, b, both, moving, i, j = before.marks, after.marks, array("Q"), [], 0, 0
    while i < len(a) or j < len(b):
        if j == len(b) or i < len(a) and a[i] < b[j]:
            moving.append(a[i])
            i += 1
        elif i == len(a) or b[j] < a[i]:
            moving.append(b[j])
            j += 1
        else:
            both.append(a[i])
            i, j = i + 1, j + 1
    known = len(moving) <= MOVING
    return {"things": len(both), "digest": _digest(both) if known else None, "moving": [f"{m:016x}" for m in moving] if known else len(moving)}


def compare(want: dict, got: Reading) -> dict:
    """Whether what came back is what was there: exactly, or, where too much moved while the backup ran, by number."""
    if want.get("digest"):
        moving = {int(x, 16) for x in want["moving"]}
        rest = array("Q", (m for m in got.marks if m not in moving))
        same = _digest(rest) == want["digest"]
        return {"proof": "content", "content_identical": same, "missing": max(0, want["things"] - len(rest)), "in_motion": len(moving)}
    most = want["things"] + int(want.get("moving") or 0)
    return {"proof": "counts", "content_identical": want["things"] <= len(got.marks) <= most, "missing": max(0, want["things"] - len(got.marks)),
            "in_motion": want.get("moving")}


# --------------------------------------------------------------------------------------------------------- backup and proof
def mount(p, volume: str) -> str:
    return json.loads(p.run(["docker", "volume", "inspect", volume]).stdout)[0]["Mountpoint"]


def forget_abandoned(p, svc: dict) -> None:
    """Uploads in parts that nobody went on with: S3 keeps them until somebody ends them, and lists them nowhere people look."""
    p.run(_inside(svc["container"], f'for d in /data/buckets/*/{WORK}/multipart; do [ -d "$d" ] && find "$d" -mindepth 2 -maxdepth 2 -type d '
                                    f'-mtime +{ABANDONED_DAYS - 1} -exec rm -rf {{}} +; done; true'), check=False, timeout=600)


def _left_out(root: str) -> list[str]:
    """What is in no backup: the gateway's own work, and what previews hold."""
    out = [f"{root}/buckets/{LOCKS}"]
    for area in ("buckets", "versions"):
        for n in sorted(os.listdir(f"{root}/{area}")):
            if n != LOCKS:
                out.append(f"{root}/{area}/{n}" if OF_PREVIEW.search(n) else f"{root}/{area}/{n}/{WORK}")
    return out


def _stored(p, r) -> str:
    """The snapshot of a run of restic. It ends with 3 when a file could not be read: one that was deleted while it ran is no loss, any other is."""
    snap, unread = None, []
    for line in f"{r.stdout or ''}\n{r.stderr or ''}".splitlines():
        with contextlib.suppress(json.JSONDecodeError):
            rec = json.loads(line)
            if isinstance(rec, dict) and rec.get("message_type") == "summary":
                snap = rec.get("snapshot_id")
            elif isinstance(rec, dict) and rec.get("message_type") == "error" and rec.get("item"):
                unread.append(str(rec["item"]))
    there = [x for x in unread if os.path.lexists(x)]
    if r.returncode not in (0, 3) or not snap or there or r.returncode == 3 and not unread:
        raise p.PctlError(f"{len(there)} objects could not be read: {', '.join(os.path.basename(x) for x in there[:3])}" if there else
                          f"restic ended with {r.returncode}: {p.tail_text(p.redact(r.stderr or ''), 300)}")
    return snap


def dump(S, p, name: str, svc: dict, env: dict) -> dict:
    """The tree into the repository `env` names, and what a restore of it is compared with."""
    forget_abandoned(p, svc)
    root, at = mount(p, svc["volume"]), p.iso()
    t0 = (written.from_now() - 1000) / 1e9                      # a microsecond less: a number of seconds has no room for the last few hundred nanoseconds
    before = Reading(root, t0)
    if before.too_deep:
        raise S.ServiceError(f"{name}: {len(before.too_deep)} objects have a longer path than a file can have: {before.too_deep[0][len(root) + 9:][:120]}...")
    r = p.run(["restic", "backup", "--json", "--tag", f"svc:{name}", "--tag", "s3:objects", *(x for d in _left_out(root) for x in ("--exclude", d)), root],
              env=env, check=False, timeout=6 * 3600)
    snap, after = _stored(p, r), Reading(root, t0)
    return {"database": "objects", "at": at, "format": "s3", "path": root, "snapshot": snap, "bytes": before.bytes, "objects": before.objects,
            "versions": before.versions, "buckets": before.buckets, "since": t0, "holds": certain(before, after), **({"new": after.new} if after.new else {})}


def put_back(p, env: dict, svc: dict, it: dict, volume: str, uid: int) -> None:
    resticcmd.put_tree(p, env, it["snapshot"], it["path"], mount(p, volume))
    own(p, svc, volume, uid)


def served(S, p, ctx, svc: dict, tag: str, now: Reading) -> dict:
    """The engine `tag` on what came back, asked with each owner's own key: its bucket opens, and what comes out of it is what was once put in."""
    have = keys(S, p, ctx, svc) | {ADMIN: S._open(p, ctx, S.secret_dir(ctx) / svc["name"] / "admin.age").strip()}
    asked, lines = [], []
    for name, b in sorted(now.buckets.items()):
        who = b["owner"] if b["owner"] in have else ADMIN              # its environment is gone, and its bucket is kept
        key = {"access_key_id": who, "secret_access_key": have[who]}
        at = f"http://127.0.0.1:{PORT}/{name}"
        asked.append((name, who, None, b["objects"]))
        lines.append("list " + s3sign.link("GET", f"{at}?list-type=2&max-keys=1", key, region=REGION))
        for _, k, size, etag in now.sample.get(name) or []:
            whole = re.fullmatch(r"[0-9a-f]{32}", etag)                      # of an upload in parts it is no MD5 of the whole
            asked.append((name, who, k, etag if whole else str(size)))
            lines.append(("md5 " if whole else "size ") + s3sign.link("GET", f"{at}/{s3sign.written(os.fsencode(k))}", key, region=REGION))
    script = ('while read -r how url; do case $how in list) wget -q -T 60 -O - "$url" | grep -o "<KeyCount>[0-9]*" | cut -c11-;; '
              'md5) wget -q -T 60 -O - "$url" | md5sum | cut -c1-32;; *) wget -q -T 60 -O - "$url" | wc -c;; esac | tr -d "\\n "; echo; done')
    said = p.run(["docker", "exec", "-i", tag, "/bin/sh", "-c", script], input="\n".join(lines) + "\n", check=False, timeout=3600).stdout.split("\n")
    wrong = []
    for (name, who, k, want), got in zip(asked, [*said, *[""] * len(asked)]):
        if got != (want if k is not None else str(min(1, want))):
            wrong.append(f"{name}/{k}" if k is not None else f"{name}: does not open with the key of {who}")
    apps = sorted({who for _, who, _, _ in asked} - {ADMIN})
    return {"asked": sum(k is not None for _, _, k, _ in asked), "wrong": wrong[:10],
            **({"app": {"role": ", ".join(apps), "login": not any(": does not open" in w for w in wrong), "read_every_table": not wrong}} if apps else {})}


def prove(S, p, ctx, svc: dict, it: dict, volume: str, tag: str, base: list[str]) -> dict:
    """What is in `volume` against the record of the backup it came from, and as an engine serves it."""
    now = Reading(mount(p, volume), it.get("since"))
    chk = {"database": "objects", "format": "s3", "objects": now.objects, "versions": now.versions, "buckets": len(now.buckets), "bytes": now.bytes,
           **compare(it.get("holds") or {"things": len(now.marks) + 1}, now)}
    materialize(S, p, ctx, svc)
    making.named(p, isolated(ctx, svc, base, volume, max(128, S.mb(p, svc["memory"]))))
    ready(p, tag)
    seen = served(S, p, ctx, svc, tag, now)
    p.run(["docker", "stop", "-t", "30", tag], check=False, timeout=60)
    return {**chk, **seen, "ok": chk["content_identical"] and not seen["wrong"]}


def stand_in(p, ctx, live: dict, mine: dict, uid: int, base: list[str], roles: dict[str, str], words: dict[str, str], room, memory_mb: int) -> None:
    """A rehearsal's engine: a copy of the buckets it names (`roles`: {database: whose}), under keys of its own (`words`)."""
    import livecopy
    src, dst = mount(p, live["volume"]), mount(p, mine["volume"])
    for name in map(bucket, roles):
        for area in ("buckets", "versions"):
            if os.path.isdir(at := f"{src}/{area}/{name}"):
                room(p.tree_bytes(at))
                os.makedirs(f"{dst}/{area}/{name}", exist_ok=True)
                livecopy.files(p, at, f"{dst}/{area}/{name}")
    own(p, mine, mine["volume"], uid)
    _keys_there(p, ctx, mine, uid, secrets.token_urlsafe(24), words)
    making.named(p, [*base, *_gateway(ctx, mine, memory_mb)])
    ready(p, mine["container"])
    have = owners(p, mine)
    for db, role in roles.items():
        if bucket(db) not in have:                              # a new binding's: the deploy would make it
            admin(p, mine, "create-bucket", "--bucket", bucket(db), "--owner", role)


# --------------------------------------------------------------------------------------------------------- how it is
def health(S, p, ctx, svc: dict) -> dict:
    """The buckets there are now, and what was in them at the last backup: counting them all takes too long for a page."""
    last = next(iter((S.last_backup_manifest(ctx, svc["name"]) or {}).get("items") or []), {})
    then = last.get("buckets") or {}
    return {"buckets": [{"name": n, "owner": who, **{k: (then.get(n) or {}).get(k) for k in ("objects", "bytes")}} for n, who in sorted(owners(p, svc).items())],
            "counted": last.get("at"), "endpoint": f"http://{svc['ip']}:{PORT}", "public": (svc.get("public") or {}).get("host")}
