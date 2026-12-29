#!/usr/bin/env python3
"""Image collection (B-GC, pctl image-gc) against the real registry `pctl setup` starts and a real Docker daemon.

    sudo python3 tests/realistic/image_gc_e2e.py [--deploys 100] [--keep]

The registry is the container paas-registry on 127.0.0.1:5000 with the image standalone.REGISTRY_IMAGE pins (the same
`docker run` arguments and settings, without journald logging and the registry fence, which need the installed host), on a volume
of its own. A registry already on that name or port (an installed server's, the PoC's) is stopped and renamed for the
test, then put back and started (manifest.json fences it again). Every collection is limited to the test's own
repository (`--repository`), so an installed server's images are never candidates. Each deploy pushes an image (a
shared base layer and its own 256 KiB layer)
the way root does (outbox.py), stores a release that names it, makes it active through pctl.record and pctl.prune_releases
(keep_releases = 5), and pulls it into Docker's store as a deploy does; every 10 deploys `image-gc --apply` runs.

One line of JSON per check, exit 1 on any failure:
  bounded         the registry and Docker's store stay bounded over the deploys (on 0.23 they grow with every one)
  rollback        the previous release and every rollback target keep their image: it pulls again after its local
                  copy is removed
  unreferenced    the first release's manifest and its own layer are gone from the registry and from Docker's store
  kept_reasons    an image the desired state names, one a stopped container uses, and a ready-made app's stay
  broker_deleted  with every stored release deleted (a broker taken over), the images root's record says ran stay
  upload          an upload that began before a collection, reusing a layer only an unwanted image had, is still
                  brought in and pulls: the collector keeps that manifest while the upload is on its way, and while it
                  is delivered and root has not taken it yet
  upload_recheck  the same with that protection switched off: the upload waits and says which layer went, the job's next
                  run is asked for it, and that image is brought in and pulls
  restart         after a collection, a push reusing a removed layer sends it again; switched off (no restart), the
                  registry still claims the layer and stores a manifest no pull can complete (the hazard the restart
                  closes)
  grace           with the default grace (7 days) a first collection removes nothing; 8 days later it does
  api_delete      the registry's API refuses to delete a manifest or a layer (405) and still cancels an upload (204):
                  only the collection removes, in the storage (R11-27; on 0.23 both deletes answer 202)
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TMP = Path(tempfile.mkdtemp(prefix="paas-image-gc-e2e-"))
os.environ["PAAS_INTAKE_STATE"] = str(TMP / "intake")
os.environ["PAAS_REGISTRY_ROOT_LOCK"] = str(TMP / "registry.lock")
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "realistic"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
sys.modules["pctl"] = pctl
spec_.loader.exec_module(pctl)
import intake  # noqa: E402
import outbox  # noqa: E402
import standalone  # noqa: E402

RESULTS: list[dict] = []
VOLUME = "paas-image-gc-e2e"
APP, ENV = "gce2e", "production"
ASIDE = "-image-gc-e2e-aside"


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def sh(*a, check=True, timeout=300):
    return subprocess.run(a, capture_output=True, text=True, check=check, timeout=timeout)


# ------------------------------------------------------------------------------------------------- images
def tar_gz(name: str, data: bytes) -> tuple[bytes, str]:
    import gzip, io, tarfile
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        ti = tarfile.TarInfo(name)
        ti.size, ti.mtime = len(data), 0
        t.addfile(ti, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0), "sha256:" + hashlib.sha256(raw.getvalue()).hexdigest()


def image(work: Path, label: str, unique: bytes | None = None, labels: dict | None = None):
    """(manifest bytes, media type, {digest: path}, own layer digest)"""
    blobs = {}

    def put(b: bytes) -> str:
        d = "sha256:" + hashlib.sha256(b).hexdigest()
        (work / d[7:]).write_bytes(b)
        blobs[d] = work / d[7:]
        return d
    l0, diff0 = tar_gz("base", b"base" * 4096)
    l1, diff1 = tar_gz("own" if unique is not None else f"own-{label}", unique if unique is not None else os.urandom(256 * 1024))
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Labels": {"t": label, **(labels or {})}},
                      "rootfs": {"type": "layers", "diff_ids": [diff0, diff1]}}).encode()
    m = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
         "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": put(cfg), "size": len(cfg)},
         "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": put(l0), "size": len(l0)},
                    {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": put(l1), "size": len(l1)}]}
    own = m["layers"][1]["digest"]
    return json.dumps(m).encode(), m["mediaType"], blobs, own


def push(reg, repo, tag, body, media, blobs) -> str:
    lock = getattr(intake, "registry_lock", None)               # 0.23 has no push lock
    with (lock(root=True) if lock else contextlib.nullcontext()):
        for d, p in blobs.items():
            if not reg.has(repo, d):
                reg.push_blob(repo, d, p)
        return reg.put_manifest(repo, tag, body, media)


# ------------------------------------------------------------------------------------------------- the server
def set_aside() -> list[str]:
    """Stop and rename whatever holds the registry's name or port; returns the original names."""
    names = set()
    if sh("docker", "inspect", standalone.REGISTRY_NAME, check=False).returncode == 0:
        names.add(standalone.REGISTRY_NAME)
    names |= set(sh("docker", "ps", "--filter", "publish=5000", "--format", "{{.Names}}").stdout.split())
    for n in sorted(names):
        sh("docker", "stop", n)
        sh("docker", "rename", n, n + ASIDE)
    return sorted(names)


def put_back(names: list[str]) -> None:
    for n in names:
        sh("docker", "rename", n + ASIDE, n, check=False)
        sh("docker", "start", n, check=False)


def start_registry() -> None:
    sh("docker", "volume", "rm", "-f", VOLUME, check=False)
    env = [x for e in getattr(standalone, "REGISTRY_ENV", ()) for x in ("-e", e)]     # 0.23: none (deletes on)
    sh("docker", "run", "-d", "--name", standalone.REGISTRY_NAME, "--restart", "unless-stopped", "-p",
       f"{standalone.REGISTRY}:5000", "--label", "paas.platform=true", *env, "-v", f"{VOLUME}:/var/lib/registry",
       standalone.REGISTRY_IMAGE)


def make_ctx(grace: float) -> pctl.Ctx:
    conf = TMP / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{TMP}/state"\nrun_dir = "{TMP}/run"\ngit_dir = "{TMP}/git"\n'
                    f'repo_dir = "{TMP}/git/repo"\nledger_dir = "{TMP}/ledger"\nkeep_releases = 5\n'
                    f'intake_feed_dir = "{TMP}/feed"\n'
                    f'image_gc_grace_days = {grace}\ndomain = "example.test"\n'
                    '[policy]\nallowed_registries = ["127.0.0.1:5000/"]\n')
    intake.write_feed(TMP / "feed", {}, "")
    ctx = pctl.Ctx(conf)
    ctx.event = lambda kind, **kv: None
    return ctx


def desired(ctx, ref: str) -> None:
    repo = ctx.repo
    (repo / "apps" / APP).mkdir(parents=True, exist_ok=True)
    (repo / "apps" / APP / "compose.yaml").write_text(f"services:\n  web:\n    image: {ref}\n")
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "desired"], check=True, env=env)


def deploy(ctx, n: int, ref: str, previous: str | None) -> str:
    """What a deploy leaves that image-gc reads: a stored release, active.json, history, root's record, the pull."""
    spec = {"app": APP, "env": ENV, "release": hashlib.sha256(ref.encode()).hexdigest(), "project": f"{APP}-{ENV}-{n:04d}",
            "compose": {"services": {"web": {"image": ref}}}}
    rdir = ctx.release_dir(APP, ENV, spec["release"])
    rdir.mkdir(parents=True, exist_ok=True)
    pctl.write_atomic(rdir / "compose.json", json.dumps(spec["compose"]))
    pctl.write_atomic(ctx.env_dir(APP, ENV) / "active.json",
                      json.dumps({"release": spec["release"], "previous": previous, "project": spec["project"]}))
    pctl.record(ctx, spec, "active", source="e2e")
    old = time.time() - 7200                                       # prune_releases spares directories under an hour
    for d in (ctx.env_dir(APP, ENV) / "releases").iterdir():
        if d.name != spec["release"]:
            os.utime(d, (old, old))
    pctl.prune_releases(ctx, APP, ENV)
    sh("docker", "pull", "-q", ref)
    return spec["release"]


def manifest_code(reg, repo, digest) -> int:
    return reg._req("HEAD", f"/v2/{repo}/manifests/{digest}",
                    headers={"Accept": "application/vnd.oci.image.manifest.v1+json"})[0]


def local_has(ref: str) -> bool:
    return sh("docker", "image", "inspect", ref, check=False).returncode == 0


def pulls(ref: str) -> bool:
    sh("docker", "image", "rm", ref, check=False)
    return sh("docker", "pull", "-q", ref, check=False).returncode == 0


def api_delete(reg, work: Path) -> None:
    """The registry's API refuses a delete from any client (R11-27); only the collection removes, in the storage.
    On 0.23 the registry answers 202 and the manifest is gone. A repository of its own: the other checks never see it."""
    repo = APP + "-api"
    ba, ma, bla, owna = image(work, "api-delete")
    da = push(reg, repo, "api-delete", ba, ma, bla)
    codes = {"manifest": reg._req("DELETE", f"/v2/{repo}/manifests/{da}")[0],
             "layer": reg._req("DELETE", f"/v2/{repo}/blobs/{owna}")[0]}
    code, hdr, _ = reg._req("POST", f"/v2/{repo}/blobs/uploads/")
    loc = hdr.get("location") or hdr.get("Location") or ""
    codes["upload_cancel"] = reg._req("DELETE", reg._path(loc))[0] if code == 202 and loc else code
    check("api_delete", codes["manifest"] == 405 and codes["layer"] == 405 and codes["upload_cancel"] == 204
          and manifest_code(reg, repo, da) == 200, answers=codes)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--deploys", type=int, default=100)
    ap.add_argument("--keep", action="store_true", help="leave the test's registry running (nothing is put back)")
    a = ap.parse_args()
    try:
        import imagegc
    except ImportError:
        imagegc = None
    aside = set_aside()
    start_registry()
    reg = intake.Registry(standalone.REGISTRY)
    for _ in range(100):
        try:
            if reg._req("GET", "/v2/")[0] == 200:
                break
        except OSError:
            pass
        time.sleep(0.2)
    ctx = make_ctx(0)
    work = TMP / "blobs"
    work.mkdir()
    try:
        return run(a, ctx, reg, work, imagegc)
    finally:
        sh("docker", "rm", "-f", "paas-image-gc-e2e-user", check=False)
        for line in sh("docker", "image", "ls", "-a", "--digests", "--format", "{{.Repository}}@{{.Digest}}").stdout.split():
            if line.startswith(f"{standalone.REGISTRY}/{APP}@"):
                sh("docker", "image", "rm", line, check=False)
        if not a.keep:
            sh("docker", "rm", "-f", standalone.REGISTRY_NAME, check=False)
            sh("docker", "volume", "rm", "-f", VOLUME, check=False)
            put_back(aside)
            shutil.rmtree(TMP, ignore_errors=True)


def collect(imagegc, ctx, **kw):
    return imagegc.collect(pctl, ctx, apply=True, only={APP}, **kw)


def run(a, ctx, reg, work: Path, imagegc) -> int:
    refs, owns, rels, series = [], [], [], []
    previous = None
    for n in range(1, a.deploys + 1):
        body, media, blobs, own = image(work, str(n))
        d = push(reg, APP, f"ci-{n:04d}", body, media, blobs)
        refs.append(f"{standalone.REGISTRY}/{APP}@{d}")
        owns.append(own)
        if n == 3:
            desired(ctx, refs[-1])                                # the desired state names deploy 3's image
        if n == 5:
            sh("docker", "rm", "-f", "paas-image-gc-e2e-user", check=False)
            sh("docker", "create", "--name", "paas-image-gc-e2e-user", refs[-1], "true")
        previous = deploy(ctx, n, refs[-1], previous)
        rels.append(previous)
        for f in blobs.values():
            f.unlink(missing_ok=True)
        if n % 10 == 0:
            if imagegc:
                collect(imagegc, ctx)
            size = int(sh("docker", "exec", standalone.REGISTRY_NAME, "du", "-sk", "/var/lib/registry").stdout.split()[0])
            local = sum(1 for x in sh("docker", "image", "ls", "-a", "--digests", "--format", "{{.Repository}}").stdout.split()
                        if x == f"{standalone.REGISTRY}/{APP}")             # the server's own apps have theirs in it too
            series.append({"deploys": n, "registry_kib": size, "local_images": local})
    # bounded: after the last collection the registry holds the kept releases, the named ones and one interval
    keep_n = 5 + 1 + 3 + 10                     # rollback window (+1 in root's record), named, an interval's pushes
    last = series[-1] if series else {}
    third = series[min(2, len(series) - 1)] if series else {}
    growth = last.get("registry_kib", 0) - third.get("registry_kib", 0)     # after the first collections: flat
    check("bounded", bool(imagegc) and last.get("registry_kib", 1 << 30) < keep_n * 300 and growth < 256
          and last.get("local_images", 999) <= keep_n, series=series, bound_kib=keep_n * 300,
          growth_kib_since=[third.get("deploys"), growth])
    api_delete(reg, work)
    if not imagegc:
        check("collector", False, why="no imagegc module on this tree: nothing removes an image")
        failed = [r["check"] for r in RESULTS if not r["ok"]]
        print(json.dumps({"passed": len(RESULTS) - len(failed), "failed": failed}))
        return 1
    rec = imagegc.load_record(pctl, ctx)
    kept = [r["release"] for r in rec["ran"][f"{APP}/{ENV}"]]
    targets = [refs[rels.index(r)] for r in kept]
    check("rollback", all(manifest_code(reg, APP, t.split("@")[1]) == 200 for t in targets) and all(pulls(t) for t in targets[:3]),
          targets=[t[-12:] for t in targets])
    gone = manifest_code(reg, APP, refs[0].split("@")[1])
    layer = reg._req("HEAD", f"/v2/{APP}/blobs/{owns[0]}")[0]
    check("unreferenced", gone == 404 and layer == 404 and not local_has(refs[0]), manifest=gone, layer=layer,
          local=local_has(refs[0]))
    pl = imagegc.collect(pctl, ctx, only={APP})
    why = {k.split("@")[1][:19]: v for k, v in pl["kept"].items()}
    check("kept_reasons", why.get(refs[2].split("@")[1][:19]) == "desired state"
          and why.get(refs[4].split("@")[1][:19]) == "a container uses it"
          and manifest_code(reg, APP, refs[2].split("@")[1]) == 200 and local_has(refs[4]),
          desired=why.get(refs[2].split("@")[1][:19]), container=why.get(refs[4].split("@")[1][:19]))

    # a broker that deletes every stored release: root's record keeps what ran
    shutil.rmtree(ctx.env_dir(APP, ENV) / "releases")
    collect(imagegc, ctx)
    check("broker_deleted", all(manifest_code(reg, APP, t.split("@")[1]) == 200 for t in targets),
          kept=len(targets))

    clock = [time.time() + 2 * 86400]

    def later() -> float:                                         # each collection a day after the one before
        clock[0] += 86400
        return clock[0]

    def aged(tag: str, unique: bytes) -> str:
        """An unwanted image the collector has seen once, with a newer one after it (so it is not the newest)."""
        b, m, bl, _ = image(work, f"old-{tag}", unique=unique)
        d = push(reg, APP, f"old-{tag}", b, m, bl)
        collect(imagegc, ctx, clock=later)
        fb, fm, fbl, _ = image(work, f"filler-{tag}")
        push(reg, APP, f"filler-{tag}", fb, fm, fbl)
        return d

    # an upload in progress reuses a layer only an unwanted image has
    def begin_upload(tag: str, shared: bytes):
        sha, tree = hashlib.sha1(tag.encode()).hexdigest(), hashlib.sha1(b"tree" + tag.encode()).hexdigest()
        old = aged(tag, shared)
        outbox.stored(TMP / "feed", APP, old, json.loads(reg.get_manifest(APP, old)[0]))
        labels = {"org.opencontainers.image.revision": sha, "org.opencontainers.image.source": "https://github.com/o/web",
                  "paas.tree": tree}
        body, media, blobs, own = image(work, f"new-{tag}", unique=shared, labels=labels)
        claims = {"sha": sha, "repository": "o/web"}
        it = intake.Intake(TMP / "intake", TMP / "feed")
        intake.DISK_RESERVE = 0
        s = it.begin(claims, APP, {"manifest": body.decode()})
        return it, claims, s, body, blobs, own, old

    def lost(digest: str) -> str | None:
        return outbox.lost(TMP / "intake", TMP / "feed", reg, APP, digest)

    def send(it, claims, sid, d, path):
        data = path.read_bytes()
        import io
        it.upload(claims, APP, sid, d, 0, io.BytesIO(data), len(data))

    def finish(it, claims, s, blobs):
        for d in s["missing"]:
            send(it, claims, s["session"], d, blobs[d])
        return it.commit(claims, APP, s["session"], "tok")

    def bring_in(out: dict, tag: str) -> bool:
        outbox.Delivery(TMP / "intake", APP, out["digest"]).store(reg, tag)
        outbox.drop(TMP / "intake", APP, out["digest"])
        return pulls(out["image"])

    it, claims, s, body, blobs, own, old = begin_upload("u1", os.urandom(128 * 1024))
    res = collect(imagegc, ctx, clock=later)
    out = finish(it, claims, s, blobs)
    res1 = collect(imagegc, ctx, clock=later)
    kept = [r["kept"].get(f"{APP}@{old}") for r in (res, res1)]
    gone = lost(out["digest"])
    check("upload", own not in s["missing"] and not gone and bring_in(out, "u1")
          and kept == ["an upload in progress reuses its layers"] * 2, reused=own not in s["missing"], lost=gone, old_image=kept)
    it, claims, s, body, blobs, own, old = begin_upload("u2", os.urandom(128 * 1024))
    real = imagegc.session_blobs
    imagegc.session_blobs = lambda p, ctx, state=None: set()
    try:
        res2 = collect(imagegc, ctx, clock=later)
    finally:
        imagegc.session_blobs = real
    out2 = finish(it, claims, s, blobs)
    gone = lost(out2["digest"]) or ""
    s2 = it.begin(claims, APP, {"manifest": body.decode()})
    finish(it, claims, s2, blobs)
    check("upload_recheck", f"{APP}@{old}" in res2["removed"] and own[:19] in gone and own in s2["missing"]
          and lost(out2["digest"]) is None and bring_in(out2, "u2"),
          old_removed=f"{APP}@{old}" in res2["removed"], waits=gone, asked=own in s2["missing"])

    # the restart: a push reusing a layer the collection removed
    shared = os.urandom(96 * 1024)
    d1 = aged("r1", shared)
    _, _, _, layer = image(work, "probe", unique=shared)
    reg.has(APP, layer)                       # an upload's begin() asks about the layer: the registry caches its answer
    real_run = pctl.run
    pctl.run = lambda cmd, **kw: (subprocess.CompletedProcess(cmd, 0, "", "") if cmd[:2] == ["docker", "restart"]
                                  else real_run(cmd, **kw))
    try:
        res3 = collect(imagegc, ctx, clock=later)
    finally:
        pctl.run = real_run
    b2, m2, bl2, own2 = image(work, "r2", unique=shared)
    claimed = reg.has(APP, own2)
    d2 = push(reg, APP, "r2", b2, m2, bl2)
    broken = not pulls(f"{standalone.REGISTRY}/{APP}@{d2}")
    if hasattr(imagegc, "unlink_manifest"):                          # the broken manifest the hazard stored
        imagegc.unlink_manifest(pctl, standalone.REGISTRY_NAME, APP, d2, ["r2"])
    else:                                                           # before R11-27: the API's delete
        reg._req("DELETE", f"/v2/{APP}/manifests/{d2}")
    sh("docker", "restart", standalone.REGISTRY_NAME)
    imagegc.wait_ready(reg)
    aged("r1b", shared)
    collect(imagegc, ctx, clock=later)                             # with its restart
    b3, m3, bl3, own3 = image(work, "r3", unique=shared)
    resent = not reg.has(APP, own3)
    d3 = push(reg, APP, "r3", b3, m3, bl3)
    check("restart", f"{APP}@{d1}" in res3["removed"] and claimed and broken and resent
          and pulls(f"{standalone.REGISTRY}/{APP}@{d3}"),
          without_restart={"old_removed": f"{APP}@{d1}" in res3["removed"], "layer_claimed": claimed,
                           "manifest_unpullable": broken}, with_restart={"layer_resent": resent})

    # grace: a fresh record, the default 7 days
    shutil.rmtree(ctx.p.get("ledger_dir"), ignore_errors=True)
    ctx2 = make_ctx(7)
    bg, mg, blg, owng = image(work, "g1")
    dg = push(reg, APP, "g-old", bg, mg, blg)
    first = collect(imagegc, ctx2)
    bn, mn, bln, ownn = image(work, "g2")
    push(reg, APP, "g-new", bn, mn, bln)                           # a newer one, so g-old is not the newest
    t8 = time.time() + 8 * 86400
    later = collect(imagegc, ctx2, clock=lambda: t8)
    check("grace", not first["removed"] and f"{APP}@{dg}" in later["removed"], first=len(first["removed"]),
          later=len(later["removed"]))
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"passed": len(RESULTS) - len(failed), "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
