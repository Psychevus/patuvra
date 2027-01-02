#!/usr/bin/env python3
"""Buckets for files as a managed service, on a real Docker with the server's own commands (docs/services.md, R15-77).

    sudo python3 tests/realistic/s3_e2e.py

The app is rclone, as it is published: its remote control takes and gives files over HTTP and speaks S3 with AWS's own library. It gets nothing but the
names its paas.toml asks for. What a file holds is compared with what was sent, and with the checksum rclone reads from the store.

  made         the gateway runs as its own user on a read-only image, publishes nothing and is healthy; the doctor has nothing to say about it
  bound        an app goes live with a bucket and a key of its own; a file of 24 MB in parts, odd names and an empty file come back as they were sent
  apart        another app in the same store cannot list, read or write that bucket, and may not name it as its own
  public       a public name: links that the app signs open through the front door, for reading and for writing; without a signature nothing opens
  proved       a backup while the app writes without pause, and a drill that says files and the apps' keys
  lost         container, volume and network are gone: `pctl service restore` brings back every file with its type and time, and the app goes on with its key
  replaced     files changed and deleted: `service restore --replace` puts the bucket back
  killed       the engine is killed while the app writes: every file that was taken is there whole
  booted       /run is empty, as after a boot: the keys are back before the containers start
  fed          Docker started before they were: the gateway ends again and again, and the watchdog gives it its keys
  preview      a preview has a bucket of its own; it is in no backup, and it goes with its preview
  rehearsed    a release is tried on a copy of the files
  exported     the tar in `pctl export` holds every file, for anybody's tar
  resized      more memory, and the app is still served
  purged       without its apps the service goes with `delete --purge`, and nothing of it stays

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import objectstore  # noqa: E402
import pctl  # noqa: E402
import s3sign  # noqa: E402
import services  # noqa: E402
import svcrevive  # noqa: E402

CHECKS, NAME, APP, OTHER = 14, "filese2e", "filesappe2e", "filesothere2e"
REPO, ENGINE, BUCKET = "127.0.0.1:5000/filesapp-e2e", f"paas-svc-{NAME}", f"{APP}-production"
RCLONE = "mirror.gcr.io/rclone/rclone:1.75"
check, ctl = ci.check, ci.ctl
OUTPUTS = ('{endpoint = "RCLONE_CONFIG_STORE_ENDPOINT", access_key = "RCLONE_CONFIG_STORE_ACCESS_KEY_ID", secret_key = "RCLONE_CONFIG_STORE_SECRET_ACCESS_KEY", '
           'region = "RCLONE_CONFIG_STORE_REGION", bucket = "BUCKET"}')


def sh(*cmd: str, ok: bool = True, **kw) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600, **kw)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:5])}: {r.stderr.strip()[-300:]}")
    return r.stdout.strip()


def told(*args: str) -> dict:
    r = subprocess.run(["pctl", "--json", *args], capture_output=True, text=True, timeout=900)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"error": (r.stdout + r.stderr)[-600:]}


def asks(ctx, path: str, app: str = APP, body: bytes | None = None, kind: str = "application/json") -> tuple[int, bytes]:
    """What the app says through the front door."""
    r = ci.request(ctx, app, path)
    if body is not None:
        r.data, r.method = body, "POST"
        r.add_header("Content-Type", kind)
    try:
        with urllib.request.urlopen(r, timeout=120) as a:
            return a.status, a.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def put(ctx, key: str, data: bytes, app: str = APP, bucket: str = BUCKET) -> tuple[int, bytes]:
    where, _, name = key.rpartition("/")
    mark = secrets.token_hex(12)
    head = f'--{mark}\r\nContent-Disposition: form-data; name="file0"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
    return asks(ctx, "/operations/uploadfile?" + urllib.parse.urlencode({"fs": f"store:{bucket}", "remote": where}), app, head + data + f"\r\n--{mark}--\r\n".encode(),
                f"multipart/form-data; boundary={mark}")


def got(ctx, key: str, app: str = APP, bucket: str = BUCKET) -> tuple[int, bytes]:
    return asks(ctx, "/" + urllib.parse.quote(f"[store:{bucket}]/{key}"), app)


def do(ctx, what: str, app: str = APP, **words) -> tuple[int, dict]:
    code, body = asks(ctx, f"/{what}", app, json.dumps(words).encode())
    return code, json.loads(body or b"{}")


def there(ctx, app: str = APP, bucket: str = BUCKET) -> dict[str, tuple]:
    """{name: (size, MD5, type, time)} as rclone has it from the store; the time is in the object's own metadata, where the app put it."""
    code, r = do(ctx, "operations/list", app, fs=f"store:{bucket}", remote="", opt={"recurse": True, "showHash": True, "filesOnly": True})
    if code != 200:
        raise RuntimeError(f"list: {code} {str(r.get('error'))[:300]}")
    return {x["Path"]: (x["Size"], (x.get("Hashes") or {}).get("md5"), x["MimeType"], x["ModTime"]) for x in r["list"] or []}


def write(ctx, image: str, version: str, **apps: dict) -> None:
    """These apps in Git, and one pass of the timer that deploys them: what a unit may not do shows only there."""
    def edit(repo: Path) -> None:
        for app, more in apps.items():
            d = repo / "apps" / app
            d.mkdir(parents=True, exist_ok=True)
            web = {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=80m"],
                   "command": ["rcd", "--rc-addr", ":8080", "--rc-no-auth", "--rc-serve", "--config", "/tmp/rclone.conf", "--cache-dir", "/tmp", "--s3-upload-cutoff", "8M", "--retries", "1"],
                   "healthcheck": {"test": ["CMD", "wget", "-q", "--spider", "http://127.0.0.1:8080/"], "interval": "15s", "start_interval": "1s", "start_period": "20s", "timeout": "5s", "retries": 3},
                   "environment": {"VERSION": version, "RCLONE_CONFIG_STORE_TYPE": "s3", "RCLONE_CONFIG_STORE_PROVIDER": "Other", "RCLONE_CONFIG_STORE_NO_CHECK_BUCKET": "true"}}
            (d / "compose.yaml").write_text(json.dumps({"services": {"web": web}}))
            bind = "".join(f"{k} = {v if v[:1] == '{' else json.dumps(v)}\n" for k, v in {"service": NAME, "kind": "s3", "inject": "env", "outputs": OUTPUTS, **more.get("bind", {})}.items())
            (d / "paas.toml").write_text(f'name = "{app}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "256m"\ncpus = 1.0\npids = 200\n\n'
                                         f'[bindings.FILES]\n{bind}\n[env.production]\nhosts = ["{app}.{ctx.p["domain"]}"]\n\n{more.get("rest", "")}')
    ci.commit(ctx, f"{version}: {' and '.join(apps)}", edit)
    ci.a_pass()


def release(ctx, app: str = APP) -> str | None:
    return (ctx.active(app, "production") or {}).get("release")


LARGE = os.urandom(24 << 20)
SENT = {"plain.txt": b"hello\n", "a b/ü+%&?=.txt": b"odd " * 999, "پوشه/فایل.pdf": os.urandom(5000), "empty": b"", "deep/" * 60 + "x.json": b"{}", "large.bin": LARGE,
        **{f"many/{i % 7}/{i:03}.jpg": os.urandom(i * 37) for i in range(1, 200)}}
WHOLE = re.compile(r"[0-9a-f]{32}")


class Writer(threading.Thread):
    """The app stores a file again and again, and writes down which it was told are in."""

    def __init__(self, ctx, below: str):
        super().__init__(daemon=True)
        self.ctx, self.below, self.sure, self.refused, self.on, self.n = ctx, below, {}, [], True, 0
        self.start()

    def run(self) -> None:
        while self.on:
            self.n += 1
            key, data = f"{self.below}/{self.n}", os.urandom(20_000 + self.n)
            try:
                code, _ = put(self.ctx, key, data)
            except OSError:
                code = 0
            if code == 200:
                self.sure[key] = hashlib.md5(data, usedforsecurity=False).hexdigest()
            else:
                self.refused.append(key)

    def until(self, n: int, wait: int = 60) -> None:
        end = time.monotonic() + wait
        while len(self.sure) < n and time.monotonic() < end:
            time.sleep(0.1)

    def ends(self) -> None:
        self.on = False
        self.join(120)


def first_steps(ctx, image: str) -> None:
    ill = lambda: [f for f in (lambda d: d if isinstance(d, list) else d.get("findings") or [])(told("doctor")) if f.get("severity") in ("high", "critical")]
    before = {f.get("title") for f in ill()}
    rc, out = ctl("service", "create", "s3", NAME)
    c = json.loads(sh("docker", "inspect", ENGINE))[0]
    seen, findings = told("service", "show", NAME), [f for f in ill() if f.get("title") not in before]
    check("made", rc == 0 and c["Config"]["User"] == "10081:10081" and c["HostConfig"]["ReadonlyRootfs"] and not c["HostConfig"]["PortBindings"] and seen.get("health") == "healthy"
          and seen.get("version") == services.CATALOG["s3"]["version"] and not findings, rc=rc, out=out[-400:], seen=seen, findings=findings)
    write(ctx, image, "v1", **{APP: {}, OTHER: {}})
    if not release(ctx):
        raise RuntimeError("the app does not run: " + sh("journalctl", "-u", "paas-reconcile.service", "-n", "30", "--no-pager", "-o", "cat")[-1800:])
    said = {k: put(ctx, k, v) for k, v in SENT.items()}
    back, held = {k: got(ctx, k)[1] == v for k, v in SENT.items()}, there(ctx)
    sums = {k: held.get(k, (0, ""))[1] for k in SENT}
    check("bound", all(c == 200 for c, _ in said.values()) and all(back.values()) and set(held) == set(SENT)
          and all(sums[k] in (None, hashlib.md5(v, usedforsecurity=False).hexdigest()) for k, v in SENT.items()) and sum(x is None for x in sums.values()) <= 1,
          refused={k: str(b[-200:]) for k, (c, b) in said.items() if c != 200}, back=[k for k, ok in back.items() if not ok], names=sorted(set(held) ^ set(SENT))[:5])
    own = put(ctx, "mine", b"other", OTHER, f"{OTHER}-production")
    tries = {"list": do(ctx, "operations/list", OTHER, fs=f"store:{BUCKET}", remote="")[0], "read": got(ctx, "plain.txt", OTHER)[0], "write": put(ctx, "plain.txt", b"theirs", OTHER)[0],
             "delete": do(ctx, "operations/deletefile", OTHER, fs=f"store:{BUCKET}", remote="plain.txt")[0], "make": do(ctx, "operations/mkdir", OTHER, fs="store:one-more", remote="")[0]}
    was = release(ctx, OTHER)
    write(ctx, image, "v2", **{OTHER: {"bind": {"bucket": APP}}})
    check("apart", own[0] == 200 and not any(c == 200 for k, c in tries.items() if k != "make") and "one-more" not in objectstore.owners(pctl, services.load(ctx, NAME)) and got(ctx, "plain.txt")[1] == SENT["plain.txt"]
          and release(ctx, OTHER) == was and list(there(ctx, OTHER, f"{OTHER}-production")) == ["mine"], own=str(own), tries=tries, moved=release(ctx, OTHER) != was)
    write(ctx, image, "v1", **{OTHER: {}})


def edge(ctx, url: str, method: str = "GET", body: bytes | None = None, **more: str) -> tuple[int, bytes, dict]:
    """A link as a browser opens it, at this server's front door."""
    u = urllib.parse.urlsplit(url)
    r = urllib.request.Request(ctx.p["proxy_url"].rstrip("/") + u.path + (f"?{u.query}" if u.query else ""), data=body, method=method,
                               headers={"Host": u.hostname, **{k.replace("_", "-"): v for k, v in more.items()}})
    try:
        with urllib.request.urlopen(r, timeout=60) as a:
            return a.status, a.read(), dict(a.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def key_of(ctx) -> dict:
    env = dict(x.split("=", 1) for x in json.loads(sh("docker", "inspect", "-f", "{{json .Config.Env}}", ci.container(ctx, APP, "web"))) if "=" in x)
    return {"access_key_id": env["RCLONE_CONFIG_STORE_ACCESS_KEY_ID"], "secret_access_key": env["RCLONE_CONFIG_STORE_SECRET_ACCESS_KEY"]}


def public(ctx) -> None:
    host = f"{NAME}.{ctx.p['domain']}"
    rc, out = ctl("service", "configure", NAME, "--public-host", host)
    key, at = key_of(ctx), f"https://{host}/{BUCKET}"
    link = lambda k, how="GET": s3sign.link(how, f"{at}/{s3sign.written(k.encode())}", key, region="us-east-1")
    opened = {k: edge(ctx, link(k))[:2] == (200, SENT[k]) for k in ("plain.txt", "a b/ü+%&?=.txt", "پوشه/فایل.pdf", "large.bin")}
    sent = edge(ctx, link("from a browser", "PUT"), "PUT", b"through the front door")[0]
    rules = (b'<CORSConfiguration><CORSRule><AllowedOrigin>https://shop.example.com</AllowedOrigin><AllowedMethod>PUT</AllowedMethod><AllowedHeader>*</AllowedHeader></CORSRule></CORSConfiguration>')
    import base64
    summed = {"Content-MD5": base64.b64encode(hashlib.md5(rules, usedforsecurity=False).digest()).decode()}
    set_ = edge(ctx, f"{at}?cors=", "PUT", rules, **{k.replace("-", "_"): v for k, v in s3sign.headers("PUT", f"{at}?cors=", key, rules, region="us-east-1", extra=summed).items() if k.lower() != "host"})[0]
    asked = edge(ctx, link("x", "PUT"), "OPTIONS", Origin="https://shop.example.com", Access_Control_Request_Method="PUT")
    no = {"unsigned": edge(ctx, f"{at}/plain.txt")[0], "list": edge(ctx, f"{at}?list-type=2")[0], "turned": edge(ctx, link("plain.txt").replace("plain.txt", "large.bin"))[0],
          "health": edge(ctx, f"https://{host}{objectstore.HEALTH}")[0], "all": edge(ctx, f"https://{host}/")[0]}
    check("public", rc == 0 and all(opened.values()) and sent == 200 and got(ctx, "from a browser")[1] == b"through the front door" and set_ == 200
          and {k.lower(): v for k, v in asked[2].items()}.get("access-control-allow-origin") == "https://shop.example.com" and no == {"unsigned": 403, "list": 403, "turned": 403, "health": 404, "all": 403},
          rc=rc, out=out[-300:], opened=opened, sent=sent, cors=[set_, asked[0], asked[2]], no=no)


def kept(ctx) -> None:
    w = Writer(ctx, "while")
    w.until(10)
    (rc, out), n = ctl("service", "backup", NAME), len(w.sure)
    w.until(n + 5)
    w.ends()
    drill = told("service", "drill", NAME)
    item = ((services.last_backup_manifest(ctx, NAME) or {}).get("items") or [{}])[0]
    check("proved", rc == 0 and not w.refused and drill.get("ok") is True and {"files", "app-login"} <= set(drill.get("proved") or []) and item.get("new", 0) > 0 and item.get("objects", 0) >= len(SENT),
          rc=rc, out=out[-300:], refused=w.refused[:3], item={k: v for k, v in item.items() if k != "holds"}, drill=json.dumps(drill)[-1200:])
    rc, out = ctl("service", "backup", NAME)
    was, host = there(ctx), f"{NAME}.{ctx.p['domain']}"
    svc = services.load(ctx, NAME)
    sh("docker", "rm", "-f", ENGINE)
    sh("docker", "volume", "rm", svc["volume"])
    for net in (svc["network"], objectstore.public_network(svc)):
        for c in json.loads(sh("docker", "network", "inspect", net))[0].get("Containers", {}).values():
            sh("docker", "network", "disconnect", "-f", net, c["Name"], ok=False)
        sh("docker", "network", "rm", net, ok=False)
    rc2, out2 = ctl("service", "restore", NAME)
    ci.a_pass()
    ctl("watchdog")                                          # which gives the apps the network back that was taken away above: every half minute, where its timer is not held
    now, link = there(ctx), s3sign.link("GET", f"https://{host}/{BUCKET}/plain.txt", key_of(ctx), region="us-east-1")
    ends = time.monotonic() + 60
    while (seen := edge(ctx, link)[:2]) != (200, SENT["plain.txt"]) and time.monotonic() < ends:
        time.sleep(2)
    check("lost", rc == rc2 == 0 and now == was and all(got(ctx, k)[1] == v for k, v in SENT.items()) and put(ctx, "after", b"after")[0] == 200 and seen[0] == 200, rc=[rc, rc2], out=out2[-600:],
          differ=sorted(k for k in set(was) | set(now) if was.get(k) != now.get(k))[:5], seen=str(seen)[:200])
    ctl("service", "backup", NAME)
    was = there(ctx)
    put(ctx, "plain.txt", b"changed")
    do(ctx, "operations/deletefile", fs=f"store:{BUCKET}", remote="large.bin")
    do(ctx, "operations/purge", fs=f"store:{BUCKET}", remote="many")
    bad = there(ctx)
    rc, out = ctl("service", "restore", NAME, "--replace", "--confirm", NAME)
    now = there(ctx)
    check("replaced", rc == 0 and now == was != bad and got(ctx, "large.bin")[1] == LARGE, rc=rc, out=out[-600:], differ=sorted(k for k in set(was) | set(now) if was.get(k) != now.get(k))[:5])


def runs_as() -> int:
    """The number of the engine's process. Docker says 0 between an end and the next start, and `kill 0` ends whoever asks."""
    end = time.time() + 60
    while not (pid := int(sh("docker", "inspect", "-f", "{{.State.Pid}}", ENGINE))) and time.time() < end:
        time.sleep(0.2)
    return pid or sys.exit(f"{ENGINE} did not start again within a minute")


def odd_moments(ctx) -> None:
    w = Writer(ctx, "killed")
    w.until(10)
    killed = set()
    for _ in range(3):
        n = len(w.sure)
        killed.add(pid := runs_as())
        os.kill(pid, 9)
        w.until(n + 5)
    w.ends()
    now = there(ctx)
    half = [k for k in now if k.startswith("killed/") and hashlib.md5(got(ctx, k)[1], usedforsecurity=False).hexdigest() != now[k][1]]
    lost = [k for k, md5 in w.sure.items() if now.get(k, (0, ""))[1] != md5]
    check("killed", len(killed) == 3 and len(w.sure) >= 25 and not lost and not half, killed=len(killed), sure=len(w.sure), refused=len(w.refused), lost=lost[:3], half=half[:3])
    sh("docker", "stop", ENGINE)
    shutil.rmtree(ctx.run / "svc" / NAME)
    rc, out = ctl("secrets-restore")
    sh("docker", "start", ENGINE)
    objectstore.ready(pctl, ENGINE)
    modes = {f.name: (oct(f.stat().st_mode & 0o777), f.stat().st_uid - ctx.host_uid(0)) for f in (ctx.run / "svc" / NAME / "gateway").iterdir()}
    check("booted", rc == 0 and there(ctx) == now and modes == {"admin": ("0o400", 10081), "users.json": ("0o400", 10081)}, rc=rc, out=out[-300:], modes=modes)


def without_keys(ctx) -> None:
    """R15-87: Docker started before the keys were there (a start of the server under a release that knows no such service). It makes an empty directory in
    their place, the gateway ends at once, each time, and `belongs to uid 100000: refusing` was the answer to every start until the next boot."""
    now, d = there(ctx), ctx.run / "svc" / NAME
    sh("docker", "stop", ENGINE)
    shutil.rmtree(d)
    sh("docker", "start", ENGINE, ok=False)
    until, state = time.time() + 60, ""
    while state != "restarting" and time.time() < until:
        time.sleep(1)
        state = sh("docker", "inspect", "-f", "{{.State.Status}}", ENGINE)
    whose = d.stat().st_uid
    said = svcrevive.revive(pctl, ctx, {})
    objectstore.ready(pctl, ENGINE)
    check("fed", state == "restarting" and whose == ctx.host_uid(0) and said == [f"service {NAME}: started again ({ENGINE} had no keys)"] and there(ctx) == now
          and d.stat().st_uid == 0, state=state, whose=whose, said=said)


def preview(ctx) -> None:
    def bind(env: str, table: dict) -> dict:
        out, bad = services.parse_bindings({"FILES": {"service": NAME, "kind": "s3", **table}}, APP, env, True)
        if bad:
            raise RuntimeError(str(bad))
        return services.ensure_binding(pctl, ctx, out["FILES"])
    with pctl.locked(ctx, f"service-{NAME}"):
        bind("pr-7", {})
        svc = services.load(ctx, NAME)
        pw = services._open(pctl, ctx, services.secret_dir(ctx) / NAME / "roles" / f"{APP}_pr_7.age").strip()
    own, at = {"access_key_id": f"{APP}_pr_7", "secret_access_key": pw}, f"http://{svc['ip']}:9000"

    def direct(url: str, how: str = "GET", body: bytes | None = None) -> int:
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(urllib.request.Request(s3sign.link(how, url, own, region="us-east-1"), data=body, method=how), timeout=30) as a:
                return a.status
        except urllib.error.HTTPError as e:
            return e.code
    mine, theirs = direct(f"{at}/{APP}-pr-7/x", "PUT", b"1"), direct(f"{at}/{BUCKET}/plain.txt")
    ctl("service", "backup", NAME)
    item = services.last_backup_manifest(ctx, NAME)["items"][0]
    with pctl.locked(ctx, f"service-{NAME}"):
        gone = services.drop_env_databases(pctl, ctx, APP, "pr-7")
    after = direct(f"{at}/{APP}-pr-7/x")
    check("preview", mine == 200 and theirs == 403 and sorted(item["buckets"]) == [BUCKET, f"{OTHER}-production"] and gone and after in (403, 404) and f"{APP}-pr-7" not in objectstore.owners(pctl, svc)
          and not Path(objectstore.mount(pctl, svc["volume"]), "buckets", f"{APP}-pr-7").exists() and got(ctx, "plain.txt")[1] == SENT["plain.txt"], mine=mine, theirs=theirs, gone=gone, after=after,
          buckets=sorted(item["buckets"]))


def releases(ctx, image: str) -> None:
    now, v1 = there(ctx), release(ctx)
    write(ctx, image, "v2", **{APP: {"rest": f'[rehearsal]\npaths = ["/{urllib.parse.quote(f"[store:{BUCKET}]/plain.txt")}"]\n'}})
    got_ = told("rehearse", APP, "production", v1 or "")
    left = [x for x in sh("docker", "ps", "-a", "--format", "{{.Names}}").split() if "rehears" in x] + [p.name for p in (ctx.run / "svc").iterdir() if p.name != NAME]
    check("rehearsed", got_.get("verdict") == "safe" and there(ctx) == now and not left, got=json.dumps(got_)[-1200:], left=left)


def taken_away(ctx) -> None:
    now, differ = there(ctx), []
    with tempfile.TemporaryDirectory(dir="/var/lib") as t:
        rc, out = ctl("export", "--to", f"{t}/out")
        os.mkdir(f"{t}/open")
        try:
            sh("tar", "--xattrs", "--warning=no-unknown-keyword", "-xpf", f"{t}/out/volumes/{services.load(ctx, NAME)['volume']}.tar", "-C", f"{t}/open")
            for k in now:
                f = Path(t, "open", "buckets", BUCKET, k)
                if hashlib.md5(f.read_bytes(), usedforsecurity=False).hexdigest() != (now[k][1] or hashlib.md5(LARGE, usedforsecurity=False).hexdigest()):
                    differ.append(k)
            whole = json.loads(Path(t, "out", "manifest.json").read_text())
        except (OSError, RuntimeError, ValueError) as e:
            out, whole = out + f"; {type(e).__name__}: {e}", {}
    check("exported", rc == 0 and not differ and whole.get("failed") == [], rc=rc, out=out[-600:], differ=differ[:5], failed=whole.get("failed"))


def the_end(ctx) -> None:
    now = there(ctx)
    rc, out = ctl("service", "resize", NAME, "--memory", "192m")
    limit = sh("docker", "inspect", "-f", "{{.HostConfig.Memory}}", ENGINE)
    check("resized", rc == 0 and there(ctx) == now and limit == str(192 << 20), rc=rc, out=out[-300:], limit=limit)
    away(ctx, apps_only=True)
    ctl("service", "backup", NAME)
    unkept()
    rc, out = ctl("service", "delete", NAME, "--confirm", NAME, "--purge")
    left = [x for x in sh("docker", "ps", "-a", "--format", "{{.Names}}").split() + sh("docker", "volume", "ls", "-q").split() + sh("docker", "network", "ls", "--format", "{{.Name}}").split() if NAME in x]
    check("purged", rc == 0 and not left and services.load(ctx, NAME) is None and not (ctx.run / "svc" / NAME).exists(), rc=rc, out=out[-300:], left=left)


BACKUPS, KEY, HERE = Path("/etc/paas/backup.env"), Path("/etc/paas/keys/s3-e2e.pass"), Path("/var/lib/paas-s3-e2e")


def backups(on: bool) -> None:
    """A repository of this test's own, on a server that has no backups yet."""
    if on and not BACKUPS.exists():
        HERE.mkdir(mode=0o700)
        for path, text in ((KEY, secrets.token_hex(24) + "\n"), (BACKUPS, f"RESTIC_REPOSITORY={HERE}/repo\nRESTIC_PASSWORD_FILE={KEY}\n")):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            path.write_text(text)
    elif not on and KEY.exists():
        BACKUPS.unlink()
        KEY.unlink()
        shutil.rmtree(HERE)


def unkept() -> None:
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"name={ENGINE}-data-before-").split():
        sh("docker", "volume", "rm", v)


def away(ctx, apps_only: bool = False) -> None:
    ci.away(ctx, APP, OTHER)
    if not apps_only and services.load(ctx, NAME):
        ctl("service", "backup", NAME)
        unkept()
        rc, out = ctl("service", "delete", NAME, "--confirm", NAME, "--purge")
        if rc:
            print(f"{NAME} stays: {out[-300:]}", file=sys.stderr)


def main() -> int:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("--stay", action="store_true", help="leave what was made")
    args = a.parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    try:
        if services.load(ctx, NAME):                     # an earlier run that was to stay
            away(ctx)
        backups(True)
        image = ci.own_copy(REPO, RCLONE)
        first_steps(ctx, image)
        public(ctx)
        kept(ctx)
        odd_moments(ctx)
        without_keys(ctx)
        preview(ctx)
        releases(ctx, image)
        taken_away(ctx)
        the_end(ctx)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        if not args.stay:
            with contextlib.suppress(Exception):
                away(ctx)
            backups(False)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"S3: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
