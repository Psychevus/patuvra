"""Images from outside that need a signature (pctl/imagetrust.py, imagesign.py, imagecheck.py; W-F-SUPPLY, R15-49).

The registry these tests ask holds what the real cosign wrote into one (tests/vectors/cosign.json), in the form of 3.x and in that of 2.x."""
import base64
import copy
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import autodeploy  # noqa: E402
import composeimport  # noqa: E402
import images  # noqa: E402
import imagecheck  # noqa: E402
import imagesign  # noqa: E402
import imagetrust  # noqa: E402
import machine  # noqa: E402
import pctl  # noqa: E402
from manifest import check_policy  # noqa: E402

VEC = json.loads((ROOT / "tests/vectors/cosign.json").read_text())
HOST = "registry.example"


class Registry:
    """Answers what the real one answered; `down` answers nothing, `referrers` has the API the real one lacked."""

    def __init__(self):
        self.paths, self.asked, self.down, self.referrers = copy.deepcopy(VEC["paths"]), [], "", False

    def __call__(self, req, timeout=0):
        path = req.full_url.split("/v2/", 1)[1]
        self.asked.append(path)
        if self.down and self.down in path:
            raise urllib.error.HTTPError(req.full_url, 503, "no", {}, None)
        repo, _, digest = path.partition("/referrers/")
        if digest and self.referrers:
            path = f"{repo}/manifests/{digest.replace(':', '-')}"
        if path not in self.paths:
            raise urllib.error.HTTPError(req.full_url, 404, "no", {}, None)
        typ, body = self.paths[path]
        r = io.BytesIO(body.encode())
        r.headers = {"Content-Type": typ}
        return r


class Case(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.keys = self.t / "keys"
        self.keys.mkdir()
        for k, text in VEC["keys"].items():
            (self.keys / f"{k}.pub").write_text(text)
        self.reg = Registry()
        self.active, self.specs = {}, {}
        self.ctx = SimpleNamespace(policy={"allowed_registries": ["127.0.0.1:5000/", f"{HOST}/"], "allowed_cap_add": [], "require_healthcheck": False,
                                           "max_memory": "1g", "max_cpus": 2, "app_ports": []},
                                   state=self.t / "paas", p={"domain": "example.com", "allowed_public_ports": []}, active=lambda a, e: self.active.get((a, e)))
        for m in (mock.patch.object(imagetrust, "KEYS", self.keys), mock.patch.object(images, "PAUSE", 0.0), mock.patch.object(images, "_urlopen", self.reg),
                  mock.patch.object(images.Upstream.__init__, "__defaults__", (None, lambda host: True)), mock.patch.object(machine, "ARCH", "amd64")):
            m.start()
            self.addCleanup(m.stop)

    def rules(self, **more):
        self.ctx.policy["image_signatures"] = {k.replace("REG", HOST): v for k, v in more.items()}

    def info(self, repo):
        return images.resolve(f"{HOST}/{repo}:1", public=lambda h: True)

    def fetched(self, repo):
        info = self.info(repo)
        imagetrust.keep(self.ctx, imagesign.look(self.ctx, info), info["digest"])
        return f"127.0.0.1:5000/import/shop/web@{info['digest']}"


class WhatCosignWrote(Case):
    def test_each_of_its_forms_is_a_signature_by_its_own_key_only(self):
        for repo, key, form in (("acme/app", "a", "bundle"), ("acme/old", "b", "simple"), ("acme/ed", "e", "bundle")):
            info = self.info(repo)
            got = imagesign.fetch(images.Upstream(HOST, repo), info["index"])
            self.assertEqual([s["form"] for s in got], [form])
            for k in "abe":
                with self.subTest(repo, key=k):
                    self.assertEqual(imagetrust.signed(imagetrust.load_key(f"{k}.pub"), got[0]), {info["index"]} if k == key else set())

    def test_a_registry_that_lists_what_refers_to_an_image(self):
        self.reg.referrers = True
        self.assertEqual(len(imagesign.fetch(images.Upstream(HOST, "acme/app"), self.info("acme/app")["index"])), 1)
        self.assertFalse([p for p in self.reg.asked if "/manifests/sha256-" in p and not p.endswith(".sig")])

    def test_a_report_about_an_image_is_no_signature_of_it(self):
        """`cosign attest` with the same key: a scan that says "do not use this" is signed too."""
        self.rules(**{"REG/acme/": "a.pub"})
        for repo in ("acme/report", "acme/oldreport"):
            with self.subTest(repo), self.assertRaisesRegex(imagetrust.SignError, "without a signature by a.pub"):
                self.fetched(repo)

    def test_one_changed_byte_anywhere_and_it_is_none(self):
        for repo, k in (("acme/app", "a"), ("acme/old", "b"), ("acme/ed", "e")):
            one = imagesign.fetch(images.Upstream(HOST, repo), self.info(repo)["index"])[0]
            key = imagetrust.load_key(f"{k}.pub")
            for part in ("body", "sig"):
                raw = base64.b64decode(one[part])
                for at in range(0, len(raw), 7):
                    bad = raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:]
                    self.assertEqual(imagetrust.signed(key, {**one, part: base64.b64encode(bad).decode()}), set(), (repo, part, at))
            for odd in ({}, {**one, "form": "other"}, {**one, "body": "?"}, {**one, "sig": None}, {**one, "form": "bundle" if one["form"] == "simple" else "simple"}):
                self.assertEqual(imagetrust.signed(key, odd), set())


class TheRules(Case):
    def test_the_longest_name_decides_and_a_name_ends_where_it_ends(self):
        of = {"ghcr.io/acme/": "a.pub", "ghcr.io/acme/site": "none", "docker.io/library/": "none", "*": "refuse"}
        for origin, what in (("ghcr.io/acme/api", "a.pub"), ("ghcr.io/acme/site", "none"), ("ghcr.io/acme/site-admin", "a.pub"), ("ghcr.io/acme/site/x", "a.pub"),
                             ("ghcr.io/acmeevil/api", "refuse"), ("docker.io/library/redis", "none"), ("docker.io/bitnami/redis", "refuse")):
            self.assertEqual(imagetrust.rule(of, origin), what, origin)
        self.assertEqual(imagetrust.rule({"ghcr.io/acme/": "a.pub"}, "docker.io/library/redis"), "none")
        for name in ("redis", "bitnami/redis", "ghcr.io/acme/api", "docker.io/library/redis", "localhost/x", "r.example:5000/x", "redis:7", "ghcr.io/acme/api:1.2", "r.example:5000/x/y:1",
                     "index.docker.io/redis", "registry-1.docker.io/bitnami/redis:7", "docker.io/redis"):
            r = images.parse_ref(name) if not name.startswith("localhost") else {"host": "localhost", "repo": "x"}
            self.assertEqual(imagetrust.named(name), f"{r['host']}/{r['repo']}")             # as the import reads it

    def test_a_tag_beside_the_digest_takes_no_image_out_of_its_rule(self):
        """R15-90: `postgres:17@sha256:…` is how an image is pinned most times, and the rule for docker.io/library/postgres did not fit it: it ran, signed by nobody."""
        d = "@sha256:" + "0" * 64
        self.ctx.policy["image_signatures"] = {"docker.io/library/postgres": "refuse", "ghcr.io/acme/app": "a.pub"}
        for image in ("postgres", "postgres:17", "docker.io/library/postgres:17", "docker.io/postgres:17", "index.docker.io/library/postgres:17", "ghcr.io/acme/app:1.2", "ghcr.io/acme/app"):
            self.assertIsNotNone(imagetrust.why_not(self.ctx, "shop", image + d), image)
        self.assertIsNone(imagetrust.why_not(self.ctx, "shop", "ghcr.io/acme/app-two:1" + d), "another repository")
        self.ctx.policy["image_signatures"] = {"index.docker.io/library/postgres": "refuse"}
        with self.assertRaisesRegex(imagetrust.SignError, "Docker Hub is docker.io here"):
            imagetrust.rules(self.ctx.policy)

    def test_what_cannot_be_read_lets_nothing_in(self):
        for bad in ("yes", ["*"], {"ghcr.io/acme/": "sign"}, {"ghcr.io/acme/": True}, {"acme": "none"}, {"*": "../../etc/x.pub"}):
            self.ctx.policy["image_signatures"] = bad
            with self.subTest(bad), self.assertRaises(imagetrust.SignError):
                imagetrust.rules(self.ctx.policy)
            self.assertIn("cannot be told", imagetrust.why_not(self.ctx, "shop", "127.0.0.1:5000/import/shop/web@sha256:" + "0" * 64))
        (self.keys / "rsa.pub").write_text("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(b"x" * 91).decode() + "\n-----END PUBLIC KEY-----\n")
        for name, said in (("none.pub", "cannot be read"), ("rsa.pub", "no public key this server can check with")):
            with self.subTest(name), self.assertRaisesRegex(imagetrust.SignError, said):
                imagetrust.load_key(name)

    def test_without_rules_nothing_is_asked_and_the_origin_is_written_down_all_the_same(self):
        image = self.fetched("acme/plain")
        self.assertFalse([p for p in self.reg.asked if "sha256-" in p or "referrers" in p])
        self.assertIsNone(imagetrust.why_not(self.ctx, "shop", image))
        self.rules(**{"REG/acme/plain": "none", "*": "refuse"})             # so that a rule made later can be about it
        self.assertIsNone(imagetrust.why_not(self.ctx, "shop", image))
        self.rules(**{"*": "refuse"})
        self.assertIn(f"came from {HOST}/acme/plain, and [policy.image_signatures] refuses", imagetrust.why_not(self.ctx, "shop", image))


class Admission(Case):
    def deploy(self, image):
        paas = {"route_service": "web", "name": "shop"}
        envc = {**pctl.ENV_DEFAULTS, "secrets_for": [], "hosts": []}
        compose = {"services": {"web": {"image": image, "user": "1000"}}}
        with mock.patch.object(pctl, "RESERVED_UIDS", set()):
            return [v for v in check_policy(pctl, self.ctx, "shop", paas, envc, compose) if "its image" in v or "registry" in v]

    def test_FIX_only_what_the_key_signed_is_let_in(self):
        """0.27.0 has no such rule: every image from an allowed registry runs."""
        image = self.fetched("acme/app")
        self.rules(**{"REG/acme/": "a.pub"})
        self.assertIn("without a signature by a.pub", self.deploy(image)[0])                   # brought in before the rule: not looked for then
        image = self.fetched("acme/app")
        self.assertEqual(self.deploy(image), [])
        asked = len(self.reg.asked)
        self.assertEqual(self.deploy(image), [])
        self.assertEqual(len(self.reg.asked), asked)                                           # a deploy needs no network for it
        self.rules(**{"REG/acme/": "b.pub"})
        self.assertIn("(1 by others, or about another image)", self.deploy(image)[0])          # the key was changed: today's counts
        with self.assertRaisesRegex(imagetrust.SignError, "without a signature by b.pub"):
            self.fetched("acme/app")

    def test_another_images_signature_beside_it_does_not_help(self):
        self.rules(**{"REG/acme/": "a.pub"})
        good, plain = self.fetched("acme/app"), self.info("acme/plain")
        rec = imagetrust.records(self.ctx, good.partition("@")[2])[0]
        other = "sha256:" + "7" * 64
        self.assertIsNone(imagetrust.judge(self.ctx.policy["image_signatures"], rec))
        self.assertIn("about another image", imagetrust.judge(self.ctx.policy["image_signatures"], {**rec, "digest": other}))         # not in the list
        lied = {**rec, "digest": other, "index_text": plain["index_text"].replace(plain["digest"], other)}                              # another list
        self.assertIn("about another image", imagetrust.judge(self.ctx.policy["image_signatures"], lied))

    def test_where_an_image_is_named_from_does_not_change_where_it_came_from(self):
        self.rules(**{"*": "none"})
        digest = self.fetched("acme/plain").partition("@")[2]
        self.rules(**{"REG/acme/": "a.pub"})
        for name in ("127.0.0.1:5000/shop", "127.0.0.1:5000/import/other/web", "127.0.0.1:5000/catalog/gitea", f"{HOST}/free/app"):
            with self.subTest(name):
                self.assertIn(f"came from {HOST}/acme/plain", self.deploy(f"{name}@{digest}")[0])

    def test_what_this_server_made_itself_is_not_asked(self):
        self.rules(**{"*": "refuse"})
        for name in ("127.0.0.1:5000/shop", "127.0.0.1:5000/catalog/gitea"):
            self.assertEqual(self.deploy(f"{name}@sha256:{'1' * 64}"), [])

    def test_one_from_before_the_records_is_refused_with_the_way_out(self):
        image = f"127.0.0.1:5000/import/shop/web@sha256:{'1' * 64}"
        self.rules(**{"REG/acme/": "a.pub"})
        self.assertIn("pctl image-signatures --fetch shop", self.deploy(image)[0])
        self.rules(**{"REG/acme/": "none"})
        self.assertEqual(self.deploy(image), [])

    def test_an_image_named_by_its_registry(self):
        info = self.info("acme/app")
        image = f"{HOST}/acme/app@{info['digest']}"
        self.rules(**{"REG/acme/": "a.pub"})
        self.assertIn("pctl image-signatures --fetch shop asks its registry", self.deploy(image)[0])
        self.rules(**{"*": "refuse"})
        self.assertNotIn("--fetch", self.deploy(image)[0])
        self.rules(**{"REG/acme/": "none", "*": "refuse"})
        self.assertEqual(self.deploy(image), [])

    def test_a_damaged_record_lets_nothing_in(self):
        self.rules(**{"REG/acme/": "a.pub"})
        image = self.fetched("acme/app")
        f = imagetrust._file(self.ctx, image.partition("@")[2])
        for text in ("{", "[]", '{"origins": [{"origin": 1}]}', '{"origins": [{"origin": "x/y"}]}'):
            f.write_text(text)
            with self.subTest(text):
                self.assertIn("cannot be told", self.deploy(image)[0])

    def test_bridge_shows_a_release_without_a_word_on_what_only_root_can_tell(self):
        self.rules(**{"*": "refuse"})
        image = f"{HOST}/acme/app@sha256:{'1' * 64}"
        with mock.patch.dict("os.environ", {"PAAS_SANDBOXED": "1"}):
            self.assertEqual(self.deploy(image), [])
        self.assertTrue(self.deploy(image))


class ComingIn(Case):
    def copy(self, repo, copied):
        def take(info, target, **kw):
            copied.append(target)
            return {"image": f"127.0.0.1:5000/{target}@{info['digest']}", "passwd": {}}
        return composeimport.copy_images(pctl, self.ctx, {"services": {"web": {"image": f"{HOST}/{repo}:1"}}}, "shop", rename={"web": "web"},
                                         resolve=lambda ref: images.resolve(ref, public=lambda h: True), copy=take)

    def test_FIX_a_compose_import_is_refused_before_a_byte_of_it_is_copied(self):
        copied = []
        self.rules(**{"REG/acme/": "a.pub"})
        with self.assertRaisesRegex(composeimport.ImportError_, "web: .*acme/plain.* without a signature by a.pub"):
            self.copy("acme/plain", copied)
        self.assertEqual(copied, [])
        got = self.copy("acme/app", copied)
        self.assertEqual(copied, ["import/shop/web"])
        self.assertIsNone(imagetrust.why_not(self.ctx, "shop", got["web"]["local"]))

    def test_a_registry_that_does_not_answer_is_not_one_without_signatures(self):
        self.rules(**{"REG/acme/": "a.pub"})
        for down in ("referrers", "manifests/sha256-", "blobs/sha256:2a46"):
            self.reg.down = ""
            info = self.info("acme/app")
            self.reg.down = down
            with self.subTest(down), self.assertRaisesRegex(images.ImageError, "HTTP 503"):
                imagesign.look(self.ctx, info)

    def test_a_signature_that_is_not_what_its_digest_says(self):
        self.rules(**{"REG/acme/": "a.pub"})
        k = next(k for k in self.reg.paths if k.startswith("acme/app/blobs/sha256:2a46"))
        self.reg.paths[k][1] += " "
        with self.assertRaisesRegex(images.ImageError, "does not match its digest"):
            self.fetched("acme/app")

    def test_FIX_a_deploy_from_ghcr(self):
        """Docker packs what it pulled anew on some servers: the digest here is not the registry's, and the rule is about the image all the same."""
        digest, here, asked = self.info("acme/app")["index"], "sha256:" + "4" * 64, []

        def docker(args, env=None):
            asked.append(args[0])
            if args[:2] == ["image", "inspect"]:
                return json.dumps([{"Os": "linux", "Architecture": "amd64", "Config": {"Labels": {}}}])
            return f"digest: {here}" if args[0] == "push" else ""
        cfg = {"image": f"{HOST}/acme/app"}
        with mock.patch.object(autodeploy, "ghcr_token", lambda creds, path: "t"), mock.patch.object(autodeploy, "check_labels", lambda *a: "c" * 40), \
                mock.patch("gittrust.tmp_base", lambda ctx: self.t):
            self.rules(**{"REG/acme/": "b.pub"})
            with self.assertRaisesRegex(autodeploy.AutodeployError, "without a signature by b.pub"):
                autodeploy.bring_in(self.ctx, "shop", cfg, digest, "tree", None, docker=docker)
            self.assertEqual(asked, [])
            self.rules(**{"REG/acme/": "a.pub"})
            image, _ = autodeploy.bring_in(self.ctx, "shop", cfg, digest, "tree", None, docker=docker)
        self.assertEqual(image, f"127.0.0.1:5000/shop@{here}")
        self.assertIsNone(imagetrust.why_not(self.ctx, "shop", image))
        self.rules(**{"REG/acme/": "b.pub"})
        self.assertIn("without a signature by b.pub", imagetrust.why_not(self.ctx, "shop", image))


class TheCommand(Case):
    def runs(self, *images_):
        self.active[("shop", "production")] = {"release": "r1"}
        spec = {"compose": {"services": {f"s{i}": {"image": x} for i, x in enumerate(images_)}}}
        self.p = SimpleNamespace(all_active=lambda ctx: list(self.active), stored_spec=lambda *a: spec)

    def test_what_runs_now_and_what_its_next_deploy_would_meet(self):
        image = self.fetched("acme/plain")
        self.runs(image, "127.0.0.1:5000/shop@sha256:" + "2" * 64)
        self.assertEqual(imagecheck.table(self.p, self.ctx)["ok"], True)
        self.assertIn("No rules", imagecheck.words(imagecheck.table(self.p, self.ctx)))
        self.assertEqual(imagecheck.findings(self.p, self.ctx), [])
        self.rules(**{"REG/acme/": "a.pub"})
        d = imagecheck.table(self.p, self.ctx)
        self.assertEqual([bool(r["why_not"]) for r in sorted(d["images"], key=lambda r: "import" in r["image"])], [False, True])
        self.assertIn(f"NO  shop/production  {HOST}/acme/plain", imagecheck.words(d))
        (f,) = imagecheck.findings(self.p, self.ctx)
        self.assertEqual((f["severity"], len(f["observations"])), ("medium", 2))
        self.rules(**{"REG/acme/": "sign"})
        self.assertEqual(imagecheck.findings(self.p, self.ctx)[0]["severity"], "high")

    def test_one_signed_later_and_one_from_before_the_records(self):
        plain, app = self.fetched("acme/plain"), self.info("acme/app")
        self.runs(plain)
        self.rules(**{"REG/acme/": "a.pub"})
        d = imagecheck.again(self.p, self.ctx, "shop")
        self.assertIn("without a signature", d["asked"][0]["why_not"])
        self.reg.paths.update({k.replace("acme/app", "acme/plain"): v for k, v in self.reg.paths.items() if k.startswith("acme/app/")})       # signed since
        self.assertEqual((imagecheck.again(self.p, self.ctx, "shop")["ok"], imagetrust.why_not(self.ctx, "shop", plain)), (True, None))
        imagetrust._file(self.ctx, app["digest"]).unlink()                                      # as one of 0.27
        old = f"127.0.0.1:5000/import/shop/web@{app['digest']}"
        self.runs(old)
        d = imagecheck.again(self.p, self.ctx, "shop")
        self.assertEqual((d["ok"], d["asked"]), (False, []))
        self.assertIn("--from REFERENCE", imagecheck.words(d))
        d = imagecheck.again(self.p, self.ctx, "shop", f"{HOST}/other/app:1")                      # it is not from there
        self.assertIn("HTTP 404", d["asked"][0]["why_not"])
        self.reg.paths[f"acme/plain/manifests/{app['digest']}"] = self.reg.paths["acme/plain/manifests/1"]          # one that answers with something else
        self.assertIn("answered with another image", imagecheck.again(self.p, self.ctx, "shop", f"{HOST}/acme/plain:1")["asked"][0]["why_not"])
        self.assertTrue(imagetrust.why_not(self.ctx, "shop", old))
        self.assertTrue(imagecheck.again(self.p, self.ctx, "shop", f"{HOST}/acme/app:1")["ok"])
        self.assertIsNone(imagetrust.why_not(self.ctx, "shop", old))

    def test_records_go_with_their_images_and_travel_to_the_standby(self):
        digest = self.fetched("acme/plain").partition("@")[2]
        imagetrust.forget(self.ctx, [f"import/a/web@{digest}"], [f"import/shop/web@{digest}"])
        self.assertTrue(imagetrust.records(self.ctx, digest))
        there = SimpleNamespace(policy={}, state=self.t / "standby", p={})
        imagetrust.from_a_copy(there, imagetrust._file(self.ctx, digest).parent)
        self.assertEqual(imagetrust.records(there, digest), imagetrust.records(self.ctx, digest))
        imagetrust.forget(self.ctx, [f"import/shop/web@{digest}"], [])
        self.assertEqual(imagetrust.records(self.ctx, digest), [])


if __name__ == "__main__":
    unittest.main()
