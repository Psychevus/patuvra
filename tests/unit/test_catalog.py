"""Ready-made apps: the reviewed entries, the verified copy into this server's registry, and the launch proposal."""
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROOT_WITHOUT_SYSTEMD = os.geteuid() == 0 and bool(shutil.which("systemd-run")) and not Path("/run/systemd/system").is_dir()
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import catalog  # noqa: E402
import intake  # noqa: E402
import onboarding as ob  # noqa: E402


def blob(data: bytes) -> dict:
    return {"digest": "sha256:" + hashlib.sha256(data).hexdigest(), "size": len(data), "data": data}


def image(arch="amd64"):
    cfg = blob(json.dumps({"os": "linux", "architecture": arch, "config": {"User": "1000:1000"}}).encode())
    layer = blob(os.urandom(3 * 1024 * 1024 + 17))            # crosses the 1 MiB read chunks
    m = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg["digest"], "size": cfg["size"]},
                    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layer["digest"], "size": layer["size"]}]
                    }).encode()
    return m, "sha256:" + hashlib.sha256(m).hexdigest(), {b["digest"]: b["data"] for b in (cfg, layer)}


class Resp(io.BytesIO):
    def __init__(self, data: bytes, ctype: str = ""):
        super().__init__(data)
        self.headers = {"Content-Type": ctype}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class Upstream:
    """GHCR as far as fetch sees it: a token, one manifest by digest, its blobs."""

    def __init__(self, manifest: bytes, blobs: dict):
        self.manifest, self.blobs, self.seen = manifest, dict(blobs), []

    def __call__(self, req, timeout=None):
        url = req if isinstance(req, str) else req.full_url
        self.seen.append((url, None if isinstance(req, str) else req.get_header("Authorization")))
        if "/token?" in url:
            return Resp(json.dumps({"token": "anon"}).encode())
        if "/manifests/" in url:
            return Resp(self.manifest, "application/vnd.oci.image.manifest.v1+json")
        return Resp(self.blobs[url.rsplit("/", 1)[1]])


class Registry:
    def __init__(self):
        self.blobs, self.manifests = {}, {}

    def has(self, repo, digest):
        return (repo, digest) in self.blobs

    def push_blob(self, repo, digest, path):
        data = Path(path).read_bytes()
        assert "sha256:" + hashlib.sha256(data).hexdigest() == digest
        self.blobs[(repo, digest)] = data

    def put_manifest(self, repo, tag, body, media):
        d = "sha256:" + hashlib.sha256(body).hexdigest()
        self.manifests[(repo, tag)] = self.manifests[(repo, d)] = body
        return d

    def get_manifest(self, repo, ref):
        if (repo, ref) not in self.manifests:
            raise intake.Refused(404, "no manifest")
        return self.manifests[(repo, ref)], ""


ENTRY = """
[demo]
title = "Demo"
about = "A test app"
license = "MIT"
homepage = "https://example.org"
image = "ghcr.io/example/demo"
tag = "1.0.0"
digest = "{digest}"
user = "1000:1000"
port = 3000
health_path = "/health"
health = ["CMD", "curl", "-fsS", "http://127.0.0.1:3000/health"]
volumes = {{ data = "/data" }}
tmpfs = ["/tmp:size=64m,uid=1000,gid=1000"]
env = {{ BASE_URL = "https://{{host}}/" }}
memory = "256m"
cpus = 0.5
first_step = "Create the admin account"
"""


class Ctx:
    def __init__(self, d: Path):
        self.state, self.events = d, []

    def event(self, kind, **kw):
        self.events.append((kind, kw))


class TestEntries(unittest.TestCase):
    def test_the_shipped_entries_are_valid_and_pinned(self):
        es = catalog.entries()
        self.assertEqual(sorted(es), ["gitea", "uptime-kuma"])
        for e in es.values():
            self.assertRegex(e["digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertTrue(catalog.local_image(e).startswith(f"127.0.0.1:5000/catalog/{e['id']}@sha256:"))
            self.assertNotEqual(e["user"].split(":")[0], "0")

    def test_a_bad_entry_is_refused_whole(self):
        good = {"title": "t", "about": "a", "license": "MIT", "homepage": "https://x", "image": "ghcr.io/a/b", "tag": "1",
                "digest": "sha256:" + "a" * 64, "user": "1000:1000", "port": 3000, "health_path": "/h",
                "health": ["CMD", "true"], "memory": "256m", "cpus": 0.5, "first_step": "s"}
        catalog.check_entry("ok", good)
        for bad in ({"user": "0:0"}, {"user": "root"}, {"image": "docker.io/library/nginx"}, {"digest": "latest"},
                    {"health": ["CMD-SHELL", "curl $URL"]}, {"env": {"A": "$(id)"}}, {"env": {"A": "x\ny"}},
                    {"volumes": {"data": "relative"}}, {"tmpfs": ["/tmp:exec"]}, {"port": 80}, {"memory": "lots"}):
            with self.assertRaises(catalog.CatalogError, msg=bad):
                catalog.check_entry("app", {**good, **bad})
        with self.assertRaises(catalog.CatalogError):
            catalog.check_entry("Bad_Id", good)


class TestFetch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        os.environ["PAAS_CATALOG_TMP"] = self.tmp.name
        self.manifest, self.digest, self.blobs = image()
        self.file = self.d / "apps.toml"
        self.file.write_text(ENTRY.format(digest=self.digest))
        self.ctx, self.reg = Ctx(self.d), Registry()

    def tearDown(self):
        os.environ.pop("PAAS_CATALOG_TMP", None)
        self.tmp.cleanup()

    def test_fetch_copies_exactly_the_pinned_bytes(self):
        up = Upstream(self.manifest, self.blobs)
        self.assertEqual(catalog.status(self.ctx, self.reg, self.file)["apps"][0]["state"], "not fetched")
        r = catalog.fetch(self.ctx, "demo", self.reg, up, self.file)
        self.assertEqual(r["image"], f"127.0.0.1:5000/catalog/demo@{self.digest}")
        self.assertEqual({d: v for (_, d), v in self.reg.blobs.items()}, self.blobs)
        self.assertEqual(self.reg.manifests[("catalog/demo", "1.0.0")], self.manifest)      # tagged, same bytes
        self.assertIn(("catalog/demo", self.digest), self.reg.manifests)
        st = catalog.status(self.ctx, self.reg, self.file)["apps"][0]
        self.assertEqual((st["state"], st["image"]), ("ready", r["image"]))
        self.assertEqual([k for k, _ in self.ctx.events], ["catalog.fetched"])
        self.assertTrue(all(auth == "Bearer anon" for url, auth in up.seen if "/token?" not in url))
        self.assertEqual(list(self.d.glob("paas-catalog-*")), [])                          # nothing left behind
        n = len(up.seen)
        catalog.fetch(self.ctx, "demo", self.reg, up, self.file)                           # again: no blob downloaded
        self.assertEqual(sum("/blobs/" in u for u, _ in up.seen[n:]), 0)

    def _refused(self, up, text):
        with self.assertRaisesRegex(catalog.CatalogError, text):
            catalog.fetch(self.ctx, "demo", self.reg, up, self.file)
        self.assertEqual(self.reg.manifests, {})
        st = catalog.status(self.ctx, self.reg, self.file)["apps"][0]
        self.assertEqual(st["state"], "failed")
        self.assertRegex(st["error"], text)
        self.assertEqual(self.ctx.events[-1][0], "catalog.fetch_failed")

    def test_a_manifest_other_than_the_pinned_one_is_refused(self):
        other, _, blobs = image()
        self._refused(Upstream(other, blobs), "does not match the pinned digest")

    def test_a_source_that_does_not_answer_is_named(self):
        def gone(*a, **k):
            raise catalog.urllib.error.URLError(OSError(-2, "Name or service not known"))
        self._refused(gone, r"demo: ghcr.io does not answer: .*Name or service not known|^ghcr.io does not answer")

        def no(req, timeout=None):
            raise catalog.urllib.error.HTTPError("https://ghcr.io/x", 404, "Not Found", None, None)
        self._refused(no, r"ghcr.io answered HTTP 404 \(Not Found\)")

    def test_a_changed_layer_is_refused(self):
        tampered = dict(self.blobs)
        layer = max(tampered, key=lambda d: len(tampered[d]))
        tampered[layer] = tampered[layer][:-1] + bytes([tampered[layer][-1] ^ 0xFF])   # always a different byte
        self._refused(Upstream(self.manifest, tampered), "does not match its digest")
        self.assertNotIn(layer, {d for _, d in self.reg.blobs})

    def test_a_longer_layer_is_cut_off(self):
        longer = dict(self.blobs)
        layer = max(longer, key=lambda d: len(longer[d]))
        longer[layer] += b"more"
        self._refused(Upstream(self.manifest, longer), "larger than its manifest says")

    def test_only_linux_amd64(self):
        m, d, blobs = image("arm64")
        self.file.write_text(ENTRY.format(digest=d))
        self._refused(Upstream(m, blobs), "not linux/amd64")

    def test_the_registry_token_never_leaves_the_registry(self):
        h = catalog._Redirect()
        req = catalog.urllib.request.Request("https://ghcr.io/v2/a/b/blobs/sha256:00", headers={"Authorization": "Bearer t"})
        out = h.redirect_request(req, None, 307, "", {}, "https://pkg-containers.githubusercontent.com/x?sig=1")
        self.assertIsNone(out.get_header("Authorization"))
        self.assertEqual(h.redirect_request(req, None, 307, "", {}, "https://ghcr.io/v2/c").get_header("Authorization"), "Bearer t")
        with self.assertRaises(catalog.urllib.error.URLError):
            h.redirect_request(req, None, 302, "", {}, "http://ghcr.io/v2/c")


class TestLaunch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        conf = Path(self.tmp.name) / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\ndomain = "example.net"\n'
                        'memory_budget = "4g"\n[policy]\nallowed_registries = ["127.0.0.1:5000/"]\n')
        self.ctx = pctl.Ctx(conf)
        self.orig = pctl.status, catalog.present
        pctl.status = lambda c: {"host": {"memory_budget": 4 << 30, "committed_app_memory": 0}, "apps": []}

    def tearDown(self):
        pctl.status, catalog.present = self.orig
        self.tmp.cleanup()

    def test_the_analysis_has_the_wizard_shape(self):
        a = catalog.analysis(catalog.entry("gitea"))
        for k in ("framework", "label", "port", "health_path", "sizing", "env", "claims", "dockerfile", "candidates"):
            self.assertIn(k, a)
        self.assertEqual(a["catalog"]["id"], "gitea")
        self.assertTrue(any("private" in (c["detail"] or "") for c in a["claims"]))

    @unittest.skipIf(ROOT_WITHOUT_SYSTEMD, "root without systemd as init (run as a normal user, or on a systemd host)")
    def test_every_entry_passes_the_platform_policy(self):
        catalog.present = lambda e, registry=None: False
        for eid in catalog.entries():
            a = catalog.analysis(catalog.entry(eid))
            pr = ob.propose(pctl, self.ctx, json.loads(json.dumps(a)), {"name": eid, "environments": ["production", "preview"]})
            self.assertTrue(pr["validation"]["ok"], (eid, pr["validation"]))
            compose, paas = pr["files"][f"apps/{eid}/compose.yaml"], pr["files"][f"apps/{eid}/paas.toml"]
            self.assertIn(f"image: 127.0.0.1:5000/catalog/{eid}@sha256:", compose)
            self.assertIn("read_only: true", compose)
            self.assertIn("private = true", paas)
            self.assertIn("[backup]", paas)
            self.assertNotIn("[env.preview]", paas)                                   # no pull requests to preview
            self.assertNotIn("{host}", compose)
            self.assertEqual(pr["risk"]["level"], "high")                             # not fetched yet
            self.assertTrue(any("fetch it first" in r["text"] for r in pr["risk"]["items"]))
            self.assertIn("No CI needed", pr["workflow_hint"])
        self.assertIn('GITEA__server__ROOT_URL: "https://gitea.example.net/"', compose)

    @unittest.skipIf(ROOT_WITHOUT_SYSTEMD, "root without systemd as init (run as a normal user, or on a systemd host)")
    def test_public_when_asked_and_the_stored_analysis_cannot_change_the_image(self):
        catalog.present = lambda e, registry=None: True
        a = catalog.analysis(catalog.entry("uptime-kuma"))
        a["catalog"]["digest"] = "sha256:" + "f" * 64                                # a tampered copy of the analysis
        a["catalog"]["user"] = "0:0"
        pr = ob.propose(pctl, self.ctx, a, {"name": "status", "private": False, "hosts": {"production": ["status.example.net"]}})
        compose, paas = pr["files"]["apps/status/compose.yaml"], pr["files"]["apps/status/paas.toml"]
        self.assertIn(catalog.entry("uptime-kuma")["digest"], compose)
        self.assertNotIn("f" * 64, compose)
        self.assertIn('user: "1000:1000"', compose)
        self.assertNotIn("private = true", paas)
        self.assertEqual(pr["hosts"], {"production": ["status.example.net"]})
        self.assertTrue(any("public as soon as it is live" in r["text"] for r in pr["risk"]["items"]))

    def test_launch_waits_for_the_image(self):
        catalog.present = lambda e, registry=None: False
        orig = ob.propose
        ob.propose = lambda *a, **k: {"path": {"mode": "local-commit"}, "validation": {"ok": True, "errors": []}}
        try:
            with self.assertRaisesRegex(pctl.PctlError, "fetch the image first"):
                ob.apply(pctl, self.ctx, catalog.analysis(catalog.entry("gitea")), {"name": "git"}, {}, "test")
        finally:
            ob.propose = orig


if __name__ == "__main__":
    unittest.main()


class InstalledLayout(unittest.TestCase):
    """An installed release is a directory with the repository's own layout (host/releases.sh). Round 8 of the VM test
    found the catalog looked for ../templates where the installer had put nothing."""

    def test_catalog_is_found_where_the_installer_puts_it(self):
        import subprocess
        with tempfile.TemporaryDirectory() as t:
            r = subprocess.run(["bash", "-c", f'LIB={t}/lib; . {ROOT}/host/releases.sh; stage_release {ROOT}'],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr)
            rel = Path(t) / "lib" / "releases" / r.stdout.strip()
            env = {k: v for k, v in os.environ.items() if k != "PAAS_CATALOG"}
            out = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import catalog; "
                                  "print(catalog.CATALOG); print(len(catalog.entries()))", str(rel / "pctl")],
                                 capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(out.returncode, 0, out.stderr)
            where, n = out.stdout.split()
            self.assertEqual(Path(where), rel / "templates" / "catalog" / "apps.toml")
            self.assertGreaterEqual(int(n), 2)

    def test_modules_read_only_repository_files_an_installed_release_has(self):
        parts = re.search(r"^RELEASE_PARTS=\(([^)]+)\)", (ROOT / "host" / "releases.sh").read_text(), re.M)[1].split()
        for f in (ROOT / "pctl").glob("*.py"):
            for n, line in enumerate(f.read_text().splitlines(), 1):
                if "__file__" in line or "LIB_DIR.parent" in line:
                    for d in re.findall(r'parent[^"]*/ "([a-z]+)"', line):
                        self.assertIn(d, parts, f"{f.name}:{n}: {d}/ is not part of an installed release")


class BridgeFetch(unittest.TestCase):
    """Bridge > Launch > Fetch starts the copy in a background unit. Round 9 of the VM test saw the card fall back to
    "not fetched": Bridge looked before the unit had saved its first record and stopped following it."""

    def setUp(self):                    # never this machine's registry: an installed test host has both images
        self._present, catalog.present = catalog.present, lambda e, registry=None: False

    def tearDown(self):
        catalog.present = self._present

    def api(self, d, run):
        import console
        p = type("P", (), {"PctlError": pctl.PctlError, "Ctx": lambda s: Ctx(d), "run": lambda s, a, **k: run(a)})()
        return console.Api(p, None)

    def test_the_answer_and_the_next_look_both_say_fetching(self):
        with tempfile.TemporaryDirectory() as t:
            d, started = Path(t), []
            api = self.api(d, started.append)
            r = api.catalog_fetch({"id": "uptime-kuma"}, "admin")
            self.assertEqual(r["state"], "fetching")
            self.assertEqual(started[0][:2], ["systemd-run", f"--unit={r['unit']}"])
            rec = catalog.record(Ctx(d), "uptime-kuma")                    # saved before the unit even started
            self.assertEqual((rec["state"], rec["unit"]), ("fetching", r["unit"]))
            look = {a["id"]: a for a in catalog.status(Ctx(d), Registry())["apps"]}
            self.assertEqual(look["uptime-kuma"]["state"], "fetching")
            self.assertEqual(api.catalog_fetch({"id": "uptime-kuma"}, "admin")["state"], "fetching")
            self.assertEqual(len(started), 1)                              # a second click starts nothing new

    def test_a_unit_that_cannot_start_shows_as_failed(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)

            def refuse(a):
                raise pctl.PctlError("systemd-run: access denied")
            with self.assertRaises(pctl.PctlError):
                self.api(d, refuse).catalog_fetch({"id": "gitea"}, "admin")
            look = {a["id"]: a for a in catalog.status(Ctx(d), Registry())["apps"]}
            self.assertEqual(look["gitea"]["state"], "failed")
            self.assertIn("did not start", look["gitea"]["error"])
