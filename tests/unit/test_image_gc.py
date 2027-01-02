"""B-GC: images no release needs leave the registry and Docker's store (pctl image-gc, imagegc.py).

Up to 0.23 nothing removed an image: every push stayed in the loopback registry and every pull in Docker's store
(tests/realistic/image_gc_e2e.py on c4a9921: 34 MB and 100 images after 100 deploys; fixed: flat at 4.2 MB and 8).
These tests drive the collector against a fake Docker and registry that keep the storage's layout: what is kept and
why, the order of a collection (deletes, the registry's collector, the tidy, the restart), the locks pushes share,
the intake's check at commit, and root's record of what ran.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
import pctl  # noqa: E402
import intake  # noqa: E402
import standalone  # noqa: E402
try:
    import imagegc  # noqa: E402
except ImportError:          # 0.23: no collector
    imagegc = None

BASE = "/var/lib/registry/docker/registry/v2"
PIN = standalone.REGISTRY_IMAGE.split("@", 1)[1]


def dg(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode()).hexdigest()


class FakeRegistry:
    """The registry's storage as `find` sees it, and the few API calls the collector makes."""

    def __init__(self):
        self.manifests: dict[tuple[str, str], dict] = {}      # (repo, digest) -> manifest
        self.blobs: set[str] = set()
        self.layers: dict[str, set[str]] = {}                 # repo -> layer links
        self.empty_dirs: set[str] = set()
        self.tags: dict[tuple[str, str], str] = {}            # (repo, tag) -> digest
        self.deleted, self.calls = [], []
        self.delete_enabled = False                           # standalone.REGISTRY_ENV (R11-27)

    def push(self, repo: str, label: str, layers=None, tag: str | None = None) -> str:
        cfg = dg("cfg" + label)
        layers = layers or [dg("base"), dg("own" + label)]
        m = {"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": cfg},
             "layers": [{"digest": x} for x in layers]}
        d = dg(json.dumps(m) + label)
        self.manifests[(repo, d)] = m
        self.blobs |= {cfg, *layers}
        self.layers.setdefault(repo, set()).update({cfg, *layers})
        if tag:
            self.tags[(repo, tag)] = d
        return d

    def unlink(self, repo: str, digest: str) -> None:
        if (repo, digest) in self.manifests:
            del self.manifests[(repo, digest)]
            self.deleted.append(f"{repo}@{digest}")
            self.empty_dirs.add(f"{BASE}/repositories/{repo}/_manifests/revisions/sha256/{digest[7:]}")

    def _req(self, method, path, body=None, headers=None, length=None, timeout=900):
        self.calls.append((method, path))
        if path == "/v2/":
            return 200, {}, b"{}"
        m = re.match(r"/v2/(.+)/manifests/(.+)", path)
        if m:
            repo, ref = m.groups()
            if method == "DELETE":
                if not self.delete_enabled:
                    return 405, {}, b'{"errors":[{"code":"UNSUPPORTED"}]}'
                if (repo, ref) in self.manifests:
                    self.unlink(repo, ref)
                    return 202, {}, b""
                return 404, {}, b""
            if (repo, ref) in self.tags:
                ref = self.tags[(repo, ref)]
            if (repo, ref) in self.manifests:
                return 200, {"docker-content-digest": ref}, json.dumps(self.manifests[(repo, ref)]).encode()
            return 404, {}, b""
        return 404, {}, b""

    def has(self, repo, digest):
        return digest in self.blobs and digest in self.layers.get(repo, set())

    def sweep(self) -> int:
        need = set()
        for m in self.manifests.values():
            need |= {m["config"]["digest"], *[x["digest"] for x in m["layers"]]}
        gone = self.blobs - need
        self.blobs = need
        for d in gone:
            self.empty_dirs.add(f"{BASE}/blobs/sha256/{d[7:9]}/{d[7:]}")
        return len(gone)


class FakeDocker:
    def __init__(self, reg: FakeRegistry):
        self.reg = reg
        self.registry_ok = True
        self.containers: dict[str, str] = {}                 # container id -> image id
        self.images: dict[str, dict] = {}                     # image id -> {"tags": [], "digests": []}
        self.log: list[list[str]] = []
        self.fail_gc = False
        self.fail_unlink = False
        self.registry_env = [*standalone.REGISTRY_ENV, standalone.REGISTRY_LOG] if hasattr(standalone, "REGISTRY_ENV") else []
        self.names = ("paas-registry", "poc-registry")        # the registry containers that exist (R11-56)

    def pull(self, ref: str, tags=()) -> str:
        iid = dg("img" + ref)
        self.images[iid] = {"tags": list(tags), "digests": [ref]}
        return iid

    def run(self, cmd, check=True, timeout=900, **kw):
        self.log.append(list(cmd))
        ok = lambda out="": subprocess.CompletedProcess(cmd, 0, out, "")  # noqa: E731
        if cmd[:2] == ["docker", "inspect"] and cmd[-1] in ("paas-registry", "poc-registry"):
            if cmd[-1] not in self.names and "--type" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "no such container")
            if not self.registry_ok:
                if "--type" not in cmd:          # as Docker does: the volume of that name answers (R11-29)
                    return ok(json.dumps([{"Name": cmd[-1], "Driver": "local", "Mountpoint": "/v/" + cmd[-1]}]))
                return subprocess.CompletedProcess(cmd, 1, "", "no such container")
            return ok(json.dumps([{"Name": "/" + cmd[-1], "State": {"Running": True},
                                   "Config": {"Labels": {"paas.platform": "true"}, "Env": list(self.registry_env)},
                                   "Mounts": [{"Type": "volume", "Name": cmd[-1], "Destination": "/var/lib/registry"}],
                                   "Image": "sha256:regimg"}]))
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.registry_ok = False
            return ok()
        if cmd[:3] == ["docker", "run", "-d"]:
            self.registry_ok = True
            self.registry_env = [cmd[i + 1] for i, x in enumerate(cmd) if x == "-e"]
            return ok("cid\n")
        if cmd[:2] == ["docker", "image"] and cmd[2] == "inspect" and cmd[4] == "{{json .RepoDigests}}":
            if cmd[5:] == ["sha256:regimg"]:
                return ok(json.dumps([f"registry@{PIN}"]) + "\n")
            return ok("".join(json.dumps(self.images.get(i, {}).get("digests", [])) + "\n" for i in cmd[5:]))
        if cmd[:2] == ["docker", "exec"] and cmd[3] == "find":
            where, expr = cmd[4], cmd[5:]
            out = []
            if "*/_manifests/tags/*/current/link" in expr:
                out = [f"{BASE}/repositories/{r}/_manifests/tags/{t}/current/link:{d}" for (r, t), d in self.reg.tags.items()]
            elif "*/_manifests/revisions/sha256/*/link" in expr:
                out = [f"{BASE}/repositories/{r}/_manifests/revisions/sha256/{d[7:]}/link" for r, d in self.reg.manifests]
            elif "*/data" in expr:
                out = [f"{BASE}/blobs/sha256/{d[7:9]}/{d[7:]}/data" for d in self.reg.blobs]
            elif "*/_layers/sha256/*/link" in expr:
                out = [f"{BASE}/repositories/{r}/_layers/sha256/{d[7:]}/link" for r, ls in self.reg.layers.items() for d in ls]
            elif "-empty" in expr:
                out = sorted(self.reg.empty_dirs)
            return ok("\n".join(out) + "\n")
        if cmd[:2] == ["docker", "exec"] and cmd[3] == "du":
            return ok(f"{len(self.reg.blobs) * 100}\t/var/lib/registry\n")
        if cmd[:2] == ["docker", "exec"] and cmd[3:5] == ["registry", "garbage-collect"]:
            if self.fail_gc:
                return subprocess.CompletedProcess(cmd, 1, "", "boom")
            n = self.reg.sweep()
            return ok("".join("blob eligible for deletion: x\n" for _ in range(n)))
        if cmd[:2] == ["docker", "exec"] and cmd[3:5] == ["rm", "-rf"]:
            for x in cmd[6:]:
                m = re.match(re.escape(BASE) + r"/repositories/(.+)/_manifests/tags/([^/]+)\Z", x)
                assert m, f"rm -rf of {x}"
                self.reg.tags.pop((m.group(1), m.group(2)), None)
            return ok()
        if cmd[:2] == ["docker", "exec"] and cmd[3:5] == ["rm", "-f"]:
            for x in cmd[6:]:
                m = re.match(re.escape(BASE) + r"/repositories/(.+)/_manifests/revisions/sha256/([0-9a-f]{64})/link\Z", x)
                if m:
                    if self.fail_unlink:
                        return subprocess.CompletedProcess(cmd, 1, "", "rm: read-only file system")
                    self.reg.unlink(m.group(1), "sha256:" + m.group(2))
                m = re.match(re.escape(BASE) + r"/repositories/(.+)/_layers/sha256/([0-9a-f]{64})/link", x)
                if m:
                    self.reg.layers[m.group(1)].discard("sha256:" + m.group(2))
            return ok()
        if cmd[:2] == ["docker", "exec"] and cmd[3] == "rmdir":
            self.reg.empty_dirs -= set(cmd[5:])
            return ok()
        if cmd[:2] == ["docker", "restart"]:
            return ok()
        if cmd[:3] == ["docker", "ps", "-aq"]:
            return ok("\n".join(self.containers) + "\n")
        if cmd[:4] == ["docker", "inspect", "--format", "{{.Image}}"]:
            return ok("\n".join(self.containers[c] for c in cmd[4:]) + "\n")
        if cmd[:4] == ["docker", "image", "ls", "-a"]:
            return ok("\n".join(self.images) + "\n")
        if cmd[:3] == ["docker", "image", "inspect"]:
            lines = [f'{json.dumps(i)} {json.dumps(self.images[i]["tags"])} {json.dumps(self.images[i]["digests"])} 1000'
                     for i in cmd[5:] if i in self.images]
            return ok("\n".join(lines) + "\n")
        if cmd[:3] == ["docker", "image", "rm"]:
            for iid, im in list(self.images.items()):
                if set(im["digests"]) <= set(cmd[3:]):
                    del self.images[iid]
            return ok()
        raise AssertionError(f"unexpected command {cmd}")


class Base(unittest.TestCase):
    needs_collector = True

    def setUp(self):
        if imagegc is None and self.needs_collector:
            self.fail("no image collector on this tree: nothing removes an image (B-GC)")
        self.t = Path(tempfile.mkdtemp())
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\ngit_dir = "{self.t}/git"\n'
                        f'repo_dir = "{self.t}/git/repo"\nledger_dir = "{self.t}/ledger"\nkeep_releases = 2\n'
                        'image_gc_grace_days = 0\n[policy]\n')
        self.ctx = pctl.Ctx(conf)
        self.events = []
        self.ctx.event = lambda kind, **kv: self.events.append((kind, kv))
        self.reg = FakeRegistry()
        self.docker = FakeDocker(self.reg)
        self.istate = self.t / "intake"
        (self.istate / "sessions").mkdir(parents=True)
        patches = [mock.patch.object(pctl, "run", self.docker.run), mock.patch.object(intake, "STATE", self.istate),
                   mock.patch.object(intake, "ROOT_LOCK", self.t / "registry.lock", create=True),
                   mock.patch.dict(os.environ, {"PAAS_SANDBOXED": ""})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.now = [1_000_000.0]

    def clock(self):
        return self.now[0]

    def release(self, app, env, rid, refs):
        rdir = self.ctx.release_dir(app, env, rid)
        rdir.mkdir(parents=True)
        (rdir / "compose.json").write_text(json.dumps({"services": {f"s{i}": {"image": r} for i, r in enumerate(refs)}}))

    def run_gc(self, days=1):
        self.now[0] += days * 86400
        return imagegc.collect(pctl, self.ctx, apply=True, reg=self.reg, clock=self.clock)


class Kept(Base):
    def test_references_are_found_in_any_text(self):
        d = dg("x")
        got = imagegc.refs_in(f'"image": "127.0.0.1:5000/web@{d}", 127.0.0.1:5000/catalog/kuma:2.0@{d} '
                              f'ghcr.io/o/web@{d} 127.0.0.1:5000/tagged:v1')
        self.assertEqual(got, {("web", None, d), ("catalog/kuma", "2.0", d), ("tagged", "v1", None)})

    def test_what_a_stored_release_names_stays_and_the_rest_goes(self):
        a, b, c = (self.reg.push("web", x) for x in "abc")
        self.release("web", "production", "1" * 64, [f"127.0.0.1:5000/web@{a}"])
        self.run_gc()                                              # first seen
        self.reg.push("web", "newer")                              # so b and c are not the newest
        r = self.run_gc()
        self.assertEqual(sorted(r["removed"]), sorted([f"web@{b}", f"web@{c}"]))
        self.assertIn(("web", a), self.reg.manifests)
        self.assertTrue(r["kept"][f"web@{a}"].startswith("release web/production"))

    def test_grace_keeps_what_was_first_seen_recently(self):
        self.ctx.p["image_gc_grace_days"] = 7
        old = self.reg.push("web", "old")
        self.run_gc()
        self.reg.push("web", "new")
        self.assertEqual(self.run_gc(days=3)["removed"], [])
        self.assertEqual(self.run_gc(days=5)["removed"], [f"web@{old}"])

    def test_the_first_run_after_an_upgrade_removes_nothing(self):
        self.ctx.p["image_gc_grace_days"] = 7
        for x in "abcdef":
            self.reg.push("web", x)
        self.assertEqual(self.run_gc()["removed"], [])

    def test_the_newest_of_a_repository_stays(self):
        only = self.reg.push("web", "only")
        self.run_gc()
        self.assertEqual(self.run_gc(days=30)["removed"], [])
        self.assertIn(("web", only), self.reg.manifests)

    def test_an_import_that_nobody_committed_goes_after_a_month(self):
        """R14-283: each import that failed, and each that was only tried, left its images in the registry for ever."""
        self.ctx.p["image_gc_grace_days"] = 7
        gone, runs, was = self.reg.push("import/tried/web", "a"), self.reg.push("import/shop/web", "a"), self.reg.push("import/shop/worker", "a")
        self.reg.push("imports/tried/web", "a")
        self.release("shop", "production", "b" * 64, [f"127.0.0.1:5000/import/shop/web@{runs}"])
        self.run_gc()
        self.assertEqual(self.run_gc(days=29)["removed"], [], "somebody may still commit the files of `pctl import compose --out`")
        self.assertEqual(sorted(self.run_gc(days=1)["removed"]), [f"import/shop/worker@{was}", f"import/tried/web@{gone}"])
        self.assertEqual(self.run_gc(days=300)["removed"], [], "one that a release names stays, and so does another repository's newest")

    def test_or_at_once_when_a_person_names_it(self):
        gone, other = self.reg.push("import/tried/web", "a"), self.reg.push("import/tried/db", "a")
        self.reg.push("web", "a")

        def ask(*names, grace=0.0):
            self.now[0] += 60
            return imagegc.collect(pctl, self.ctx, apply=True, reg=self.reg, clock=self.clock, only=set(names), grace_days=grace)["removed"]
        self.assertEqual(ask("import/tried/web", grace=7), [], "the days that every image has")
        self.assertEqual(ask("import/tried/web", "web"), [f"import/tried/web@{gone}"])
        self.assertIn(("import/tried/db", other), self.reg.manifests)

    @asroot.needed("root's own record of the images")
    def test_root_s_record_keeps_what_ran_when_the_releases_are_deleted(self):
        refs = [self.reg.push("web", str(i)) for i in range(6)]
        for i, d in enumerate(refs):
            pctl.record(self.ctx, {"app": "web", "env": "production", "release": f"{i:064x}", "project": "p",
                                   "compose": {"services": {"web": {"image": f"127.0.0.1:5000/web@{d}"}}}}, "active")
        ran = imagegc.load_record(pctl, self.ctx)["ran"]["web/production"]
        self.assertEqual(len(ran), imagegc.ran_kept(self.ctx))           # keep_releases (2) + 1
        self.run_gc()
        self.reg.push("web", "later")
        r = self.run_gc()
        self.assertEqual(sorted(r["removed"]), sorted(f"web@{d}" for d in refs[:3]))
        for d in refs[3:]:
            self.assertIn(("web", d), self.reg.manifests)

    @asroot.needed("root's own record of the images")
    def test_a_destroyed_environment_is_forgotten(self):
        d = self.reg.push("web", "x")
        pctl.record(self.ctx, {"app": "web", "env": "pr-1", "release": "1" * 64, "project": "p",
                               "compose": {"services": {"web": {"image": f"127.0.0.1:5000/web@{d}"}}}}, "active")
        imagegc.forget(pctl, self.ctx, "web", "pr-1")
        self.assertNotIn("web/pr-1", imagegc.load_record(pctl, self.ctx).get("ran", {}))

    def test_desired_state_ready_made_apps_and_containers_keep_theirs(self):
        des, cat, used, other = (self.reg.push(r, x) for r, x in
                                 (("web", "des"), ("catalog/kuma", "cat"), ("web", "used"), ("web", "other")))
        iid = self.docker.pull(f"127.0.0.1:5000/web@{used}")
        self.docker.containers["c1"] = iid
        with mock.patch.object(imagegc, "desired_text", lambda p, ctx: f"image: 127.0.0.1:5000/web@{des}\n"), \
                mock.patch.object(imagegc, "catalog_text", lambda: f"127.0.0.1:5000/catalog/kuma@{cat}"):
            self.run_gc()
            self.reg.push("web", "z")
            self.reg.push("catalog/kuma", "z")
            r = self.run_gc()
        self.assertEqual(r["removed"], [f"web@{other}"])
        self.assertEqual(r["kept"][f"web@{des}"], "desired state")
        self.assertEqual(r["kept"][f"catalog/kuma@{cat}"], "ready-made app")
        self.assertEqual(r["kept"][f"web@{used}"], "a container uses it")

    def test_a_tag_a_release_names_keeps_what_it_points_to(self):
        d = self.reg.push("web", "tagged")
        real = self.reg._req

        def req(method, path, **kw):
            if path == "/v2/web/manifests/v1" and method == "GET":
                return 200, {"docker-content-digest": d}, json.dumps(self.reg.manifests[("web", d)]).encode()
            return real(method, path, **kw)
        self.reg._req = req
        self.release("web", "production", "1" * 64, ["127.0.0.1:5000/web:v1"])
        self.run_gc()
        self.reg.push("web", "later")
        self.assertNotIn(f"web@{d}", self.run_gc()["removed"])

    def test_an_index_keeps_its_children(self):
        child = self.reg.push("web", "child")
        idx = dg("index")
        self.reg.manifests[("web", idx)] = {"mediaType": "application/vnd.oci.image.index.v1+json",
                                            "manifests": [{"digest": child}], "config": {}, "layers": []}
        self.release("web", "production", "1" * 64, [f"127.0.0.1:5000/web@{idx}"])
        self.run_gc()
        self.reg.push("web", "later")
        r = self.run_gc()
        self.assertNotIn(f"web@{child}", r["removed"])
        self.assertIn("(index)", r["kept"][f"web@{child}"])

    def test_an_upload_in_progress_keeps_the_manifest_whose_layers_it_reuses(self):
        shared = dg("shared-layer")
        old = self.reg.push("web", "old", layers=[dg("base"), shared])
        self.run_gc()
        self.reg.push("web", "later")
        s = self.istate / "sessions" / ("a" * 32)
        s.mkdir()
        m = {"config": {"digest": dg("newcfg")}, "layers": [{"digest": dg("base")}, {"digest": shared}]}
        (s / "session.json").write_text(json.dumps({"t": time.time(), "manifest": json.dumps(m),
                                                    "missing": {dg("newcfg"): 10}}))
        r = self.run_gc()
        self.assertNotIn(f"web@{old}", r["removed"])
        self.assertEqual(r["kept"][f"web@{old}"], "an upload in progress reuses its layers")
        self.assertIn(shared, self.reg.blobs)

    def test_a_session_file_is_read_without_following_a_link(self):
        secret = self.t / "root-only.json"
        secret.write_text(json.dumps({"t": time.time(), "manifest": json.dumps({"config": {"digest": dg("c")},
                                                                                "layers": []})}))
        s = self.istate / "sessions" / ("b" * 32)
        s.mkdir()
        (s / "session.json").symlink_to(secret)
        self.assertEqual(imagegc.session_blobs(pctl, self.ctx, self.istate), set())


class Collect(Base):
    def test_order_deletes_then_collector_then_tidy_then_restart(self):
        old = self.reg.push("web", "old", tag="ci-old")
        self.run_gc()
        self.reg.push("web", "new", tag="ci-new")
        self.docker.log.clear()
        r = self.run_gc()
        self.assertEqual(r["removed"], [f"web@{old}"])
        steps = [c for c in self.docker.log if c[:2] in (["docker", "exec"], ["docker", "restart"])
                 and (c[3] in ("registry", "rm", "rmdir") or c[1] == "restart")]
        kinds = [c[3] + (" " + c[4] if c[3] == "rm" else "") if c[1] == "exec" else "restart" for c in steps]
        gc = kinds.index("registry")
        self.assertEqual(set(kinds[:gc]), {"rm -f", "rm -rf"}, "the manifest's links go before the collector")
        self.assertEqual(kinds[-1], "restart")
        self.assertTrue({"rm -f", "rmdir"} & set(kinds[gc + 1:-1]))
        self.assertNotIn(dg("ownold"), self.reg.layers["web"], "the link to a removed layer is left")
        self.assertFalse(self.reg.empty_dirs, "empty directories are left")
        self.assertEqual(self.events[-1][0], "images.collected")

    def test_removal_is_in_the_storage_and_takes_the_tags_that_point_to_it(self):
        """R11-27: the registry's API refuses deletes; root removes the revision link and the tags in the storage."""
        old = self.reg.push("web", "old", tag="ci-old")
        self.reg.tags[("web", "latest")] = old
        self.run_gc()
        new = self.reg.push("web", "new", tag="ci-new")
        r = self.run_gc()
        self.assertEqual(r["removed"], [f"web@{old}"])
        self.assertFalse([c for c in self.reg.calls if c[0] == "DELETE"], "a DELETE through the registry's API")
        self.assertEqual(self.reg.tags, {("web", "ci-new"): new})
        self.assertIn(("web", new), self.reg.manifests)

    def test_a_registry_that_is_not_ours_is_left_alone(self):
        self.docker.registry_ok = False
        self.reg.push("web", "a")
        self.run_gc()
        self.reg.push("web", "b")
        r = self.run_gc()
        self.assertIn("skipped", r["registry"])
        self.assertEqual(self.reg.deleted, [])

    def test_a_removal_that_fails_stops_the_collection_and_is_recorded(self):
        self.reg.push("web", "a")
        self.run_gc()
        self.reg.push("web", "b")
        self.docker.fail_unlink = True
        with self.assertRaises(imagegc.GcError):
            self.run_gc()
        self.assertIn("could not be removed", imagegc.status(pctl, self.ctx)["error"])
        self.assertFalse(any(c[3:5] == ["registry", "garbage-collect"] for c in self.docker.log if len(c) > 4))
        self.assertEqual(self.events[-1][0], "images.collect_failed")

    def test_the_broker_reads_what_root_published_not_roots_record(self):
        """0.24.0 gate round 1 (broker_user_e2e "refused"): the doctor in the broker opened root's image record in the
        ledger directory and was refused; it reads the summary root writes into the state tree."""
        self.reg.push("web", "a")
        self.run_gc()
        self.reg.push("web", "b")
        self.docker.fail_unlink = True
        with self.assertRaises(imagegc.GcError):
            self.run_gc()
        opened = []
        real = imagegc.load_record
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), \
                mock.patch.object(imagegc, "load_record", lambda *a: opened.append(a) or real(*a)):
            got = imagegc.status(pctl, self.ctx)
        self.assertEqual(opened, [], "the broker never opens root's record")
        self.assertIn("could not be removed", got["error"])
        self.assertLessEqual({"ts", "ok", "error"}, set(got))
        self.assertLessEqual(set(got), {"ts", "ok", "error", "settled"})

    def test_a_failed_registry_collector_is_reported(self):
        self.reg.push("web", "a")
        self.run_gc()
        self.reg.push("web", "b")
        self.docker.fail_gc = True
        with self.assertRaises(imagegc.GcError):
            self.run_gc()

    def test_docker_s_store_loses_only_unneeded_images_of_this_registry(self):
        keep = self.reg.push("web", "keep")
        drop = self.reg.push("web", "drop")
        self.release("web", "production", "1" * 64, [f"127.0.0.1:5000/web@{keep}"])
        k = self.docker.pull(f"127.0.0.1:5000/web@{keep}")
        x = self.docker.pull(f"127.0.0.1:5000/web@{drop}")
        other = self.docker.pull("ghcr.io/o/web@" + dg("gh"))
        tagged = self.docker.pull(f"127.0.0.1:5000/web@{dg('t')}", tags=["mine:latest"])
        used = self.docker.pull(f"127.0.0.1:5000/web@{dg('u')}")
        self.docker.containers["c"] = used
        self.run_gc()
        self.run_gc()
        self.assertEqual(set(self.docker.images), {k, other, tagged, used})
        self.assertNotIn(x, self.docker.images)

    def test_an_image_docker_holds_waits_for_the_grace_period_too(self):
        """Pulled a minute ago for a release whose files are not written yet."""
        self.release("web", "production", "1" * 64, [f"127.0.0.1:5000/web@{self.reg.push('web', 'keep')}"])
        self.ctx.p["image_gc_grace_days"] = 3
        self.run_gc()
        new = self.docker.pull("127.0.0.1:5000/web@" + dg("just pulled"))
        self.run_gc(days=2)
        self.assertIn(new, self.docker.images)
        self.run_gc(days=2)
        self.assertIn(new, self.docker.images)
        self.run_gc(days=2)
        self.assertNotIn(new, self.docker.images)

    def test_an_image_a_stopped_container_was_made_from_is_not_even_offered(self):
        used = self.docker.pull("127.0.0.1:5000/web@" + dg("u"))
        self.docker.containers["c"] = used
        self.run_gc()
        inner = self.docker.run                        # what the image is called cannot be read: that a container has it can
        self.enterContext(mock.patch.object(pctl, "run", lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 1, "", "error")
                                            if "{{json .RepoDigests}}" in cmd else inner(cmd, *a, **k)))
        pl = imagegc.plan(pctl, self.ctx, reg=self.reg, clock=lambda: self.clock() + 9 * 86400)
        self.assertEqual(pl["local"]["images"], 1)
        self.assertNotIn(used, [v["id"] for v in pl["local_remove"]])

    # what is wanted cannot be read: nothing goes, and the run says why
    def refuses(self, why: str) -> None:
        for d in ("one", "two"):
            self.reg.push("web", d)
        self.docker.pull("127.0.0.1:5000/web@" + dg("local"))
        before = set(self.reg.manifests), set(self.docker.images)
        for _ in range(3):
            with self.assertRaisesRegex(imagegc.GcError, why):
                self.run_gc()
        self.assertIn(why, imagegc.load_record(pctl, self.ctx)["last"]["error"])
        self.assertEqual((set(self.reg.manifests), set(self.docker.images)), before)

    def test_a_state_repository_that_cannot_be_searched_stops_it(self):
        (self.ctx.repo / ".git").mkdir(parents=True)
        with mock.patch.object(pctl, "git", lambda *a, **k: subprocess.CompletedProcess(a, 128, "", "fatal: bad object HEAD")):
            self.refuses("the desired state cannot be searched")

    def test_a_release_that_cannot_be_read_stops_it(self):
        self.release("web", "production", "1" * 64, ["127.0.0.1:5000/web@" + dg("x")])
        f = self.ctx.release_dir("web", "production", "1" * 64) / "compose.json"
        f.unlink()
        f.symlink_to(self.t / "elsewhere.json")                     # what root refuses to follow
        (self.t / "elsewhere.json").write_text("{}")
        self.refuses("cannot be read")

    def test_a_record_of_what_ran_that_is_damaged_is_not_an_empty_one(self):
        """What ran is kept for a way back. `[]`, or a list of the wrong things, counted as "nothing ran"."""
        for d in ("one", "two"):
            self.reg.push("web", d)
        before = set(self.reg.manifests)
        f = imagegc.record_path(pctl, self.ctx)
        f.parent.mkdir(parents=True, exist_ok=True)
        for torn in ("", "[]", "7", '{"ran": 7}', '{"ran": {"web/production": 7}}', '{"ran": {"web/production": ["x"]}}', '{"seen": []}'):
            with self.subTest(torn=torn):
                f.write_text(torn)
                for _ in range(2):
                    with self.assertRaisesRegex(imagegc.GcError, "root's image record cannot be read"):
                        self.run_gc()
                    self.now[0] += 30 * 86400
                self.assertEqual((set(self.reg.manifests), f.read_text()), (before, torn))
                self.assertIn("cannot be read", imagegc.status(pctl, self.ctx)["error"], "and the doctor says it")

    def test_a_registry_whose_storage_cannot_be_listed_is_not_an_empty_one(self):
        inner = self.docker.run

        def run(cmd, *a, **k):
            if cmd[:2] == ["docker", "exec"] and "find" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "find: Input/output error")
            return inner(cmd, *a, **k)
        with mock.patch.object(pctl, "run", run):
            self.refuses("the registry's storage cannot be listed")

    def test_only_the_repositories_asked_for(self):
        a = self.reg.push("web", "a")
        t = self.reg.push("t43", "a")
        self.run_gc()
        self.reg.push("web", "b")
        self.reg.push("t43", "b")
        self.now[0] += 86400
        r = imagegc.collect(pctl, self.ctx, apply=True, reg=self.reg, clock=self.clock, only={"t43"})
        self.assertEqual(r["removed"], [f"t43@{t}"])
        self.assertEqual(r["kept"][f"web@{a}"], "not one of the repositories asked for")
        with self.assertRaises(imagegc.GcError):
            imagegc.collect(pctl, self.ctx, only={"../x"})

    def test_the_registry_container_platform_toml_names(self):
        self.ctx.p["registry_container"] = "poc-registry"
        self.reg.push("web", "a")
        self.run_gc()
        self.assertTrue(any(c[:2] == ["docker", "inspect"] and c[-1] == "poc-registry" for c in self.docker.log))
        self.ctx.p["registry_container"] = "x; rm -rf /"
        with self.assertRaises(imagegc.GcError):
            self.run_gc()

    def test_plan_changes_nothing(self):
        self.reg.push("web", "a")
        self.run_gc()
        self.reg.push("web", "b")
        self.now[0] += 86400
        before = dict(self.reg.manifests)
        pl = imagegc.collect(pctl, self.ctx, apply=False, reg=self.reg, clock=self.clock)
        self.assertEqual(len(pl["remove"]), 1)
        self.assertEqual(self.reg.manifests, before)

    def test_the_plan_says_why_each_image_stays(self):
        """docs/image-gc.md promises it of `pctl image-gc`; up to 0.26 its words were two counts."""
        a = self.reg.push("web", "a")
        self.release("web", "production", "1" * 64, [f"127.0.0.1:5000/web@{a}"])
        b = self.reg.push("web", "b")
        self.run_gc()
        c = self.reg.push("web", "c")
        self.now[0] += 86400
        said = imagegc.said(imagegc.collect(pctl, self.ctx, apply=False, reg=self.reg, clock=self.clock), "plan").splitlines()
        self.assertTrue(said[0].startswith("image-gc (plan; --apply removes): registry: 3 images, 1 would go"), said[0])
        self.assertTrue([x for x in said if x.startswith(f"  remove web@{b[:19]} (first seen ")], said)
        self.assertIn(f"  keep web@{a[:19]}: release web/production/{'1' * 12}", said)
        self.assertTrue([x for x in said if x.startswith(f"  keep web@{c[:19]}: ")], said)
        self.assertNotIn(b, "\n".join(said), "whole digests belong to --json")
        many = {"registry": {"manifests": 60}, "local": {"images": 1, "remove": 0}, "remove": [], "local_remove": [],
                "kept": {f"web@{dg(str(i))}": "a container uses it" for i in range(60)}}
        self.assertEqual(imagegc.said(many, "plan").splitlines()[-1], "  and 10 more that stay (--json shows all)")

    def test_what_a_collection_did_in_words(self):
        r = {"registry": {"freed_bytes": 3 * 1048576}, "removed": ["web@x"], "local_removed": ["a", "b"], "local": {"freed_bytes": 0}}
        self.assertEqual(imagegc.said(r, "apply", {"removed": ["one"], "freed_bytes": 1048576}),
                         "image-gc: 1 image removed from the registry, 3.0 MiB freed; 2 images removed from Docker's store, 0.0 MiB; "
                         "1 build cache, 1.0 MiB")
        self.assertEqual(imagegc.said({"skipped": "off"}, "apply"), "off")
        self.assertIn("refuses deletes", imagegc.said({"current": True}, "settle"))
        self.assertIn("left as it is (a bind mount)", imagegc.said({"skipped": "a bind mount"}, "settle"))

    def test_off_in_platform_toml(self):
        self.ctx.p["image_gc"] = False
        self.assertIn("skipped", imagegc.collect(pctl, self.ctx, apply=True, reg=self.reg))

    def test_not_in_the_broker(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), self.assertRaises(imagegc.GcError):
            imagegc.collect(pctl, self.ctx, apply=True, reg=self.reg)


class Settle(Base):
    """R11-27: the registry refuses deletes. One `pctl setup` started before 0.24 (registry:3's own configuration:
    deletes on) is created again on its volume, under the deploy lock and the push locks."""

    def setUp(self):
        super().setUp()
        if not hasattr(standalone, "REGISTRY_ENV"):
            self.fail("the registry is started with deletes on: any client the fence lets in removes manifests (R11-27)")

    def runs(self):
        return [c for c in self.docker.log if c[:3] in (["docker", "rm", "-f"], ["docker", "run", "-d"])]

    def test_a_registry_started_before_is_created_again_on_its_volume(self):
        self.docker.registry_env = []
        r = imagegc.settle(pctl, self.ctx, reg=self.reg)
        self.assertEqual(r, {"recreated": True})
        rm, run = self.runs()
        self.assertEqual(rm, ["docker", "rm", "-f", "paas-registry"])
        self.assertEqual(run, standalone.registry_argv())
        self.assertIn("REGISTRY_STORAGE_DELETE_ENABLED=false", run)
        self.assertIn("paas-registry:/var/lib/registry", run)
        self.assertEqual((self.events[-1][0], len(self.events[-1][1]["settings"])), ("registry.settled", 2))

    def test_one_that_writes_each_step_of_each_question_into_the_journal_is_settled_too(self):
        """registry:3 runs with a developer's settings: 40 MB a day on a server where nobody deploys, in the room that the apps' logs share. The first
        server's was started with "info" and lost it when an upgrade made it again (R15-119)."""
        self.docker.registry_env = ["REGISTRY_STORAGE_DELETE_ENABLED=false"]
        self.assertEqual(imagegc.settle(pctl, self.ctx, reg=self.reg), {"recreated": True})
        self.assertIn("REGISTRY_LOG_LEVEL=info", self.runs()[-1])
        info = {"Name": "/company-registry", "Config": {"Labels": {}, "Env": ["REGISTRY_STORAGE_DELETE_ENABLED=false"]}, "Mounts": []}
        self.assertTrue(standalone.registry_current(info), "what somebody's own writes is theirs to say")
        self.assertFalse(standalone.registry_current({**info, "Config": {"Labels": {}, "Env": ["REGISTRY_LOG_LEVEL=info"]}}))

    def test_a_current_registry_is_left_running(self):
        self.assertEqual(imagegc.settle(pctl, self.ctx, reg=self.reg), {"current": True})
        self.assertEqual(self.runs(), [])

    def test_one_the_owner_started_is_left_alone(self):
        self.docker.registry_env = []
        real = self.docker.run

        def run(cmd, **kw):
            r = real(cmd, **kw)
            if cmd[:2] == ["docker", "inspect"] and cmd[-1] == "paas-registry":
                info = json.loads(r.stdout)
                info[0]["Mounts"] = [{"Type": "bind", "Source": "/srv/reg", "Destination": "/var/lib/registry"}]
                r = subprocess.CompletedProcess(cmd, 0, json.dumps(info), "")
            return r
        self.docker.run = run
        with mock.patch.object(pctl, "run", run):
            r = imagegc.settle(pctl, self.ctx, reg=self.reg)
        self.assertIn("skipped", r)
        self.assertIn("REGISTRY_STORAGE_DELETE_ENABLED=false", r["skipped"])
        self.assertEqual(self.runs(), [])

    def test_the_daily_collection_settles_it_first(self):
        self.docker.registry_env = []
        r = self.run_gc()
        self.assertEqual(r["settled"], {"recreated": True})

    def test_pctl_setup_starts_it_with_deletes_off(self):
        self.docker.registry_ok = False
        with mock.patch("regfence.apply"):
            standalone._start_registry(pctl)
        self.assertEqual(self.runs()[-1], standalone.registry_argv())

    def test_pctl_setup_creates_an_older_one_again(self):
        self.docker.registry_env = []
        with mock.patch("regfence.apply"):
            standalone._start_registry(pctl)
        self.assertEqual([c[:3] for c in self.runs()], [["docker", "rm", "-f"], ["docker", "run", "-d"]])


class Locks(Base):
    @asroot.needed("root's pushers run as root")
    def test_a_push_waits_for_the_collector(self):
        order = []
        with intake.registry_lock(exclusive=True, root=True, wait=5):
            t = threading.Thread(target=lambda: (intake.registry_lock(root=True).__enter__(), order.append("push")))
            t.start()
            time.sleep(0.5)
            order.append("collector done")
        t.join(5)
        self.assertEqual(order, ["collector done", "push"])

    @asroot.needed("root's own lock of the registry")
    def test_a_collection_has_the_deploys_and_the_pushes_out_of_the_way(self):
        """All three locks are held while it looks and while it removes: a deploy that pulls, or a push, waits."""
        held = []

        def plan(*a, **k):
            for lock in (lambda: pctl.locked(self.ctx, blocking=False), lambda: intake.registry_lock(root=True, wait=0),
                         lambda: intake.registry_lock(root=False, state=self.istate, wait=0)):
                got = []

                def other(lock=lock, got=got):
                    try:
                        with lock():
                            got.append("free")
                    except (pctl.PctlError, OSError, TimeoutError):
                        got.append("held")
                t = threading.Thread(target=other)
                t.start()
                t.join(10)
                held.append((got or ["held"])[0])
            raise imagegc.GcError("enough")
        with mock.patch.object(imagegc, "plan", plan), self.assertRaisesRegex(imagegc.GcError, "enough"):
            self.run_gc()
        self.assertEqual(held, ["held"] * 3)

    def test_the_collector_gives_up_when_a_push_holds_the_lock(self):
        with intake.registry_lock(root=False, state=self.istate):
            with self.assertRaises(TimeoutError):
                with intake.registry_lock(exclusive=True, root=False, state=self.istate, wait=1):
                    pass

    def test_root_does_not_follow_a_link_at_the_intake_s_lock(self):
        target = self.t / "root-file"
        target.write_text("x")
        (self.istate / intake.LOCK_NAME).symlink_to(target)
        with self.assertRaises(OSError):
            with intake.registry_lock(exclusive=True, root=False, state=self.istate, wait=1):
                pass

    def test_no_intake_no_lock(self):
        with intake.registry_lock(exclusive=True, root=False, state=self.t / "none", wait=1):
            pass

    def test_root_s_pushers_take_the_lock(self):
        for mod, name in (("builder", "import_image"), ("images", "copy"), ("catalog", "fetch")):
            src = (ROOT / "pctl" / f"{mod}.py").read_text()
            body = src[src.index(f"def {name}("):]
            body = body[:body.index("\ndef ", 10)]
            self.assertIn("registry_lock(root=True)", body, f"{mod}.{name} pushes without the registry lock")


class Releases(Base):
    needs_collector = False          # prune_releases is older than the collector: this fails on 0.23 for its own reason

    def test_prune_keeps_what_an_environment_is_on_its_way_to(self):
        edir = self.ctx.env_dir("web", "production")
        for rid in ("1" * 64, "2" * 64, "3" * 64, "4" * 64):
            self.ctx.release_dir("web", "production", rid).mkdir(parents=True)
            os.utime(self.ctx.release_dir("web", "production", rid), (1, 1))
        (edir / "active.json").write_text(json.dumps({"release": "1" * 64}))
        (edir / pctl.JOURNAL).write_text(json.dumps({"release": "2" * 64}))
        (edir / "pending.json").write_text(json.dumps({"release": "3" * 64}))
        pctl.prune_releases(self.ctx, "web", "production")
        left = {p.name for p in (edir / "releases").iterdir()}
        self.assertEqual(left, {"1" * 64, "2" * 64, "3" * 64})


if __name__ == "__main__":
    unittest.main()
