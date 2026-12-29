#!/usr/bin/env python3
"""An image from a CI job to root, and an image intake that was taken over on the way (R14-88, R14-89).

    sudo python3 tests/realistic/ci_upload_e2e.py

What is real: templates/github/ship.py as a program of its own over HTTPS, the intake as its own user, the image
registry, Docker's pull, root's judgement and, where systemd runs, root's writing with the restrictions of
paas-autodeploy.service. What stands in for GitHub is a token service with a key of this test's: it is put where
the intake and root keep the ones they fetched, and it is what root gets when it asks GitHub again. (A server with the
internet asked the real one at the forged key, and the genuine token was unknown afterwards: gate round 8 of 0.26.0.)

  feed            what root publishes for the intake under its unit's umask, the job can read: status, build variables
  upload          ship.py delivers an image, and with it GitHub's signature under which image it is
  registry        the intake's user has no way into the image registry: the image waits in the intake's own directory
  deploy          root takes it, brings it in, and Docker pulls it by its digest
  second_upload   only what is new is sent
  planted         the intake puts a link to a file of root's in a layer's place: root refuses the image, and no byte of
                  that file reaches the registry
  swapped         the intake puts another image into the record: root refuses it
  unsaid          and leaves the statement away: root refuses that too
  forged_key      it signs for GitHub with a key of its own: root refuses it
  still_deploys   what the job delivered is taken afterwards as before

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import pwd
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import autodeploy  # noqa: E402
import intake  # noqa: E402
import outbox  # noqa: E402
import regfence  # noqa: E402
import standalone  # noqa: E402

REG = "paas-registry-e2e"
IMAGE = "mirror.gcr.io/library/registry@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"
APP, REPO, SHA, TREE = "ci-upload-e2e", "example/ci-upload", "a" * 40, "b" * 40
RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def sh(*args, check_=True, timeout=180, **kw) -> subprocess.CompletedProcess:
    p = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout, **kw)
    if check_ and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])}: {(p.stderr or p.stdout).strip()[-400:]}")
    return p


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Signer:
    """A key, and the tokens a job of REPO would get signed with it. OpenSSL makes both: this host has what the platform
    installs and no more (R14-90)."""

    def __init__(self, kid: str, d: Path):
        self.kid, self.key = kid, d / f"{kid}.pem"
        sh("openssl", "genrsa", "-out", str(self.key), "2048")

    def jwks(self) -> str:
        n = bytes.fromhex(sh("openssl", "rsa", "-in", str(self.key), "-noout", "-modulus").stdout.strip().split("=")[1])
        return json.dumps({"at": time.time(), "keys": [{"kty": "RSA", "kid": self.kid, "e": "AQAB", "n": b64(n)}]})

    def token(self, audience: str) -> str:
        now = int(time.time())
        claims = {"iss": intake.ISSUER, "aud": audience, "iat": now, "nbf": now, "exp": now + 300, "repository": REPO,
                  "repository_id": "1", "repository_owner_id": "2", "ref": "refs/heads/main", "ref_type": "branch",
                  "event_name": "push", "workflow_ref": f"{REPO}/.github/workflows/deploy.yml@refs/heads/main",
                  "runner_environment": "github-hosted", "sha": SHA, "run_id": "7", "actor": "dev"}
        head = b64(json.dumps({"alg": "RS256", "kid": self.kid}).encode()) + "." + b64(json.dumps(claims).encode())
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.key)], input=head.encode(), capture_output=True,
                             check=True, timeout=30).stdout
        return f"{head}.{b64(sig)}"


def certificate(d: Path) -> tuple[Path, Path]:
    c, k = d / "cert.pem", d / "key.pem"
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext",
       "subjectAltName=DNS:localhost", "-keyout", str(k), "-out", str(c))
    return c, k


def front(tls: ssl.SSLContext, sock: str) -> int:
    """What the tunnel or the proxy is on a server: HTTPS outside, the intake's socket inside."""
    ls = socket.create_server(("127.0.0.1", 0))

    def pump(a, b) -> None:
        with contextlib.suppress(OSError, ValueError):
            while data := a.recv(65536):
                b.sendall(data)
        for s in (a, b):
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)

    def one(raw) -> None:
        with contextlib.suppress(OSError):
            c = tls.wrap_socket(raw, server_side=True)
            u = socket.socket(socket.AF_UNIX)
            u.connect(sock)
            threading.Thread(target=pump, args=(c, u), daemon=True).start()
            pump(u, c)

    def loop() -> None:
        while True:
            raw, _ = ls.accept()
            threading.Thread(target=one, args=(raw,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return ls.getsockname()[1]


def token_service(tls: ssl.SSLContext, signer: Signer) -> int:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"value": signer.token(parse_qs(urlsplit(self.path).query)["audience"][0])}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.socket = tls.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def image(path: Path, *texts: str) -> str:
    """An OCI archive as buildx writes one, a layer for each text. Returns the manifest's digest."""
    blobs, layers, ids = {}, [], []

    def add(data: bytes, kind: str) -> dict:
        d = hashlib.sha256(data).hexdigest()
        blobs[d] = data
        return {"mediaType": f"application/vnd.oci.image.{kind}", "digest": f"sha256:{d}", "size": len(data)}
    for n, text in enumerate(texts):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tf:
            info = tarfile.TarInfo(f"file{n}")
            info.size = len(text)
            tf.addfile(info, io.BytesIO(text.encode()))
        ids.append("sha256:" + hashlib.sha256(raw.getvalue()).hexdigest())
        layers.append(add(gzip.compress(raw.getvalue(), mtime=0), "layer.v1.tar+gzip"))
    config = add(json.dumps({"os": "linux", "architecture": "amd64", "rootfs": {"type": "layers", "diff_ids": ids},
                             "config": {"Labels": {"paas.tree": TREE, "org.opencontainers.image.revision": SHA,
                                                   "org.opencontainers.image.source": f"https://github.com/{REPO}"}}}).encode(),
                 "config.v1+json")
    m = add(json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": config,
                        "layers": layers}).encode(), "manifest.v1+json")
    with tarfile.open(path, "w") as tf:
        for name, data in {"index.json": json.dumps({"schemaVersion": 2, "manifests": [m]}).encode(),
                           **{f"blobs/sha256/{d}": b for d, b in blobs.items()}}.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return m["digest"]


def publish(feed: Path) -> str:
    """Root writes the feed the way its timer does: umask 077, and no right to set the setgid bit."""
    code = (f"import sys; sys.path.insert(0, {str(ROOT / 'pctl')!r})\nimport intake\nfrom pathlib import Path\n"
            f"intake.write_feed(Path({str(feed)!r}), {{{REPO!r}: {{'app': {APP!r}, 'branch': 'main', 'require_ci': False}}}}, "
            f"AUDIENCE, {{{APP!r}: {{'commit': {SHA!r}, 'state': 'live', 'envs': {{}}, 'order': []}}}}, "
            f"{{{APP!r}: {{'env': {{'NEXT_PUBLIC_A': 'https://a.example.com'}}, 'from': 'production'}}}})\n")
    return code


def systemd() -> bool:
    return sh("systemctl", "is-system-running", check_=False).stdout.strip() in ("running", "degraded", "starting")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ci-upload-", dir="/var/tmp"))
    procs, started, fenced = [], False, False
    try:
        try:
            uid, gid = pwd.getpwnam("paas-intake")[2:4]
        except KeyError:
            uid = gid = 64999
        as_intake = ("setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups")
        tmp.chmod(0o755)
        state, feed, ledger, runs = tmp / "state", tmp / "feed", tmp / "ledger", tmp / "run"
        for d in (state, feed, runs):
            d.mkdir()
        for d in (state, runs):
            os.chown(d, uid, gid)
        os.chown(feed, 0, gid)
        feed.chmod(0o2750)
        ledger.mkdir(mode=0o700)
        github, mine = Signer("github", tmp), Signer("mine", tmp)
        (state / "jwks.json").write_text(github.jwks())
        os.chown(state / "jwks.json", uid, gid)
        (ledger / "github-keys.json").write_text(github.jwks())
        asked: list[int] = []

        def github_answers(timeout: int = 15) -> dict:
            asked.append(timeout)
            return json.loads(github.jwks())
        intake._fetch_jwks = github_answers

        if sh("curl", "-fsS", "-m", "5", "http://127.0.0.1:5000/v2/", check_=False).returncode != 0:
            started = True
            env = [x for e in standalone.REGISTRY_ENV for x in ("-e", e)]
            sh("docker", "run", "-d", "--name", REG, "-p", "127.0.0.1:5000:5000", *env, IMAGE)
            for _ in range(50):
                if sh("curl", "-fsS", "-m", "5", "http://127.0.0.1:5000/v2/", check_=False).returncode == 0:
                    break
                time.sleep(0.2)

        fence = regfence.status()                          # an installed server loads it before Docker, at every boot
        if not fence["current"]:
            fenced = bool(regfence.apply()) and not fence["loaded"]

        cert, key = certificate(tmp)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        sock = runs / "http.sock"
        lib = tmp / "lib"                                  # as bootstrap lays it out: a link to the launcher
        lib.mkdir()
        for f in (ROOT / "pctl").glob("*.py"):
            shutil.copy(f, lib)
        (tmp / "paas-intake").symlink_to(lib / "entry.py")
        procs.append(subprocess.Popen([*as_intake, "python3", "-I", str(tmp / "paas-intake"), "serve", "--idle", "0",
                                       "--unix", str(sock)], stderr=(tmp / "intake.log").open("wb"),
                                      env={"PATH": os.environ["PATH"], "PAAS_INTAKE_STATE": str(state), "PAAS_INTAKE_FEED": str(feed)}))
        for _ in range(50):
            if sock.exists():
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("the intake did not start")
        url = f"https://localhost:{front(tls, str(sock))}"
        code = publish(feed).replace("AUDIENCE", repr(url))
        if systemd():
            how = "under systemd with the unit's restrictions"
            sh("systemd-run", "--wait", "--pipe", "-q", "-p", "UMask=0077", "-p", "RestrictSUIDSGID=yes", "python3", "-I", "-c", code)
        else:
            how = "with the unit's umask"
            sh("python3", "-I", "-c", code, umask=0o077)

        job = {"PATH": os.environ["PATH"], "SSL_CERT_FILE": str(cert), "DEPLOY_URL": url, "GITHUB_SHA": SHA,
               "GITHUB_REPOSITORY": REPO, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "x",
               "ACTIONS_ID_TOKEN_REQUEST_URL": f"https://localhost:{token_service(tls, github)}/token?v=1"}

        def ship(*args: str) -> subprocess.CompletedProcess:
            return sh("python3", "-I", str(ROOT / "templates" / "github" / "ship.py"), *args, check_=False, env=job, timeout=300)

        r = ship("build-env", str(tmp / "build.env"))
        got = (tmp / "build.env").read_text() if (tmp / "build.env").exists() else ""
        w = sh("curl", "-sS", "-m", "20", "--cacert", str(cert), "-H", f"Authorization: Bearer {github.token(url)}",
               f"{url}{intake.PREFIX}/status?sha={SHA}", check_=False)          # what `ship.py watch` asks
        check("feed", r.returncode == 0 and "https://a.example.com" in got and '"live"' in w.stdout, how=how, build_env=got.strip(),
              status=(w.stdout + w.stderr).strip()[-200:])

        run = os.urandom(8).hex()                          # an installed registry may hold an earlier run's images
        shared = "".join(hashlib.sha256(f"{run} {n}".encode()).hexdigest() for n in range(4000))
        first = image(tmp / "one.tar", f"the app, version one of {run}", shared)
        r = ship("push", str(tmp / "one.tar"))
        rec = json.loads((state / "records" / f"{APP}.json").read_text())[0] if r.returncode == 0 else {}
        check("upload", r.returncode == 0 and rec.get("digest") == first and bool(rec.get("proof")),
              said=(r.stdout + r.stderr).strip().splitlines()[-1:])

        ctx = SimpleNamespace(state=tmp / "paas", run=tmp / "paas-run", p={
            "intake_state_dir": str(state), "intake_feed_dir": str(feed), "intake_audience": url, "ledger_dir": str(ledger)})
        cfg = autodeploy.validate(APP, {"repo": f"https://github.com/{REPO}.git", "branch": "main"},
                                  {"route_service": "web", "env": {"production": {}}})

        def root_takes(entry: dict) -> str:
            try:
                return autodeploy.bring_in_intake(ctx, APP, cfg, entry, None, TREE)[0]
            except autodeploy.AutodeployError as e:
                return f"refused: {e}"

        def on_record() -> dict:
            return autodeploy.intake_lookup(ctx, APP, cfg, SHA, TREE)[0] or {}

        def in_registry(digest: str) -> bool:
            return sh("curl", "-fsS", "-m", "10", "-H", "Accept: application/vnd.oci.image.manifest.v1+json",
                      f"http://127.0.0.1:5000/v2/{APP}/manifests/{digest}", check_=False).returncode == 0

        box = outbox.box_of(state, APP, first)
        p = sh(*as_intake, "curl", "-sS", "-m", "10", "http://127.0.0.1:5000/v2/_catalog", check_=False)
        check("registry", p.returncode != 0 and (box / "session.json").exists() and not in_registry(first),
              answer=(p.stdout + p.stderr).strip()[-120:], waits=(box / "session.json").exists())

        ref = root_takes(on_record())
        p = sh("docker", "pull", "-q", ref, check_=False)
        check("deploy", ref.endswith(first) and p.returncode == 0 and in_registry(first) and not box.exists(), image=ref,
              pull=(p.stdout + p.stderr).strip()[-200:], room_again=not box.exists())

        second = image(tmp / "two.tar", f"the app, version two of {run}", shared)
        r = ship("push", str(tmp / "two.tar"))
        rec = on_record()
        check("second_upload", r.returncode == 0 and rec.get("digest") == second and 0 < rec["uploaded"] < rec["size"] // 2,
              sent=rec.get("uploaded"), size=rec.get("size"))

        # from here on the intake is the attacker's: what follows is written by its own user
        def intake_writes(name: str, text: str) -> None:
            sh(*as_intake, "python3", "-I", "-c", "import sys; open(sys.argv[1], 'w').write(sys.argv[2])", str(state / name), text)
        genuine = json.loads((state / "records" / f"{APP}.json").read_text())
        secret = tmp / "root-only"
        blobs = outbox.box_of(state, APP, second) / "blobs"
        config = json.loads((blobs.parent / "session.json").read_text())["config"].split(":")[1]
        layer = next(f for f in blobs.iterdir() if f.name != config)
        secret.write_bytes(layer.read_bytes())               # the very bytes, so that only the link is what is wrong with it
        secret.chmod(0o600)
        sh(*as_intake, "python3", "-I", "-c", "import os, sys; os.rename(sys.argv[1], sys.argv[1] + '.own'); "
           "os.symlink(sys.argv[2], sys.argv[1])", str(layer), str(secret))
        said = root_takes(genuine[0])
        check("planted", said.startswith("refused") and not in_registry(second), said=said[:200])
        sh(*as_intake, "mv", "-T", f"{layer}.own", str(layer))
        intake_writes(f"records/{APP}.json", json.dumps([{**genuine[0], "digest": first}]))
        said = root_takes(on_record())
        check("swapped", said.startswith("refused") and "audience" in said, said=said[:200])
        bare = {k: v for k, v in genuine[0].items() if k != "proof"}
        intake_writes(f"records/{APP}.json", json.dumps([{**bare, "digest": first}]))
        said = root_takes(on_record())
        check("unsaid", said.startswith("refused") and "ship.py" in said, said=said[:200])
        intake_writes("jwks.json", mine.jwks())
        intake_writes(f"records/{APP}.json", json.dumps([{**genuine[0], "digest": first, "token": mine.token(url),
                                                          "proof": mine.token(f"{url}/says/{first}")}]))
        said = root_takes(on_record())
        check("forged_key", said.startswith("refused") and "key" in said and len(asked) == 1, said=said[:200], github_asked=len(asked))
        intake_writes(f"records/{APP}.json", json.dumps(genuine))
        ref = root_takes(on_record())
        check("still_deploys", ref.endswith(second), image=ref)
    except Exception as e:  # noqa: BLE001 - said, with the intake's own log
        log = (tmp / "intake.log").read_text()[-600:] if (tmp / "intake.log").exists() else ""
        check("ran_to_the_end", False, error=f"{type(e).__name__}: {str(e)[:400]}", intake=log)
    finally:
        for p in procs:
            p.terminate()
            p.wait(10)
        for d in {r.get("image") for r in RESULTS if r.get("image")}:
            sh("docker", "rmi", d, check_=False)
        if fenced:
            regfence.remove()
        if started:
            sh("docker", "rm", "-f", "-v", REG, check_=False)
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(failed), "of": len(RESULTS), "failed": failed}), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
