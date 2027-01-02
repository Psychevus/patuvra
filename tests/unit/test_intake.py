"""The image intake: GitHub OIDC token checks, the upload protocol, the client's archive reading, and the
autodeploy side that checks an upload again before deploying it."""
import base64
import contextlib
import hashlib
import http.client
import io
import json
import os
import socket
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "templates" / "github"))
import intake  # noqa: E402
import ship  # noqa: E402
import uploads  # noqa: E402

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
AUD = "https://panel.example.test"
REPO = "Owner/App"
SHA = "a" * 40
TREE = "b" * 40


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwk(key, kid="k1"):
    n = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
            "n": b64(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")), "e": b64(n.e.to_bytes(3, "big"))}


class Keys:
    def __init__(self, *jwks):
        self.k = {j["kid"]: j for j in jwks}

    def get(self, kid):
        return self.k.get(kid)


KEYS = Keys(jwk(KEY))


def claims(**kw):
    now = int(time.time())
    c = {"iss": intake.ISSUER, "aud": AUD, "iat": now, "nbf": now, "exp": now + 300, "repository": REPO,
         "repository_id": "123", "repository_owner_id": "9", "ref": "refs/heads/main", "ref_type": "branch",
         "event_name": "push", "workflow_ref": f"{REPO}/.github/workflows/deploy.yml@refs/heads/main",
         "runner_environment": "github-hosted", "sha": SHA, "run_id": "77", "actor": "dev"}
    c.update(kw)
    return {k: v for k, v in c.items() if v is not None}


def token(key=KEY, kid="k1", alg="RS256", **kw):
    h = b64(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode())
    p = b64(json.dumps(claims(**kw)).encode())
    sig = key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{b64(sig)}"


CFG = {"audience": AUD, "repos": {REPO.lower(): {"app": "app", "branch": "main", "require_ci": False}}}


class TestToken(unittest.TestCase):
    def test_valid(self):
        c = intake.verify_token(token(), KEYS, AUD)
        self.assertEqual(c["sha"], SHA)

    def test_refusals(self):
        bad = {
            "unknown key": token(kid="nope"),
            "other key": token(key=OTHER),
            "alg": token(alg="HS256"),
            "issuer": token(iss="https://evil.example"),
            "audience": token(aud="https://other.example"),
            "expired": token(exp=int(time.time()) - 3600),
            "future": token(iat=int(time.time()) + 3600, nbf=int(time.time()) + 3600),
            "garbage": "a.b",
        }
        for why, t in bad.items():
            with self.subTest(why), self.assertRaises(intake.Refused):
                intake.verify_token(t, KEYS, AUD)

    def test_tampered_claims(self):
        h, p, s = token().split(".")
        forged = json.loads(base64.urlsafe_b64decode(p + "=="))
        forged["repository"] = "Evil/App"
        with self.assertRaises(intake.Refused):
            intake.verify_token(f"{h}.{b64(json.dumps(forged).encode())}.{s}", KEYS, AUD)

    def test_stored_token_rechecked_after_expiry(self):
        t = token(exp=int(time.time()) - 3600, iat=int(time.time()) - 3700, nbf=int(time.time()) - 3700)
        self.assertEqual(intake.verify_token(t, KEYS, AUD, check_time=False)["sha"], SHA)

    def test_jwks_refetch_on_unknown_kid(self):
        calls = []

        def fetch():
            calls.append(1)
            return {"keys": [jwk(KEY, "k2")]}
        j = intake.Jwks(None, fetch=fetch)
        self.assertIsNotNone(j.get("k2"))
        self.assertIsNone(j.get("k3"))                 # refetch is rate limited
        self.assertEqual(len(calls), 1)


class TestAuthorize(unittest.TestCase):
    def test_ok(self):
        app, e = intake.authorize(claims(), CFG)
        self.assertEqual(app, "app")

    def test_refusals(self):
        bad = {
            "repo": claims(repository="Other/App"),
            "branch": claims(ref="refs/heads/dev"),
            "tag": claims(ref_type="tag"),
            "pull request": claims(event_name="pull_request"),
            "pull_request_target": claims(event_name="pull_request_target"),
            "workflow from a branch": claims(workflow_ref=f"{REPO}/.github/workflows/deploy.yml@refs/heads/dev"),
            "workflow from elsewhere": claims(workflow_ref="Evil/x/.github/workflows/d.yml@refs/heads/main"),
            "self-hosted": claims(runner_environment="self-hosted"),
            "no sha": claims(sha="123"),
        }
        for why, c in bad.items():
            with self.subTest(why), self.assertRaises(intake.Refused):
                intake.authorize(c, CFG)

    def test_workflow_and_events_pin(self):
        cfg = {"repos": {REPO.lower(): {**CFG["repos"][REPO.lower()], "workflow": "deploy.yml",
                                         "events": ["workflow_dispatch"]}}}
        intake.authorize(claims(event_name="workflow_dispatch"), cfg)
        bad = {
            "push": claims(),
            "workflow_run": claims(event_name="workflow_run"),
            "another workflow": claims(event_name="workflow_dispatch",
                                       workflow_ref=f"{REPO}/.github/workflows/ci.yml@refs/heads/main"),
            "same name, sub directory": claims(event_name="workflow_dispatch",
                                               workflow_ref=f"{REPO}/.github/workflows/x/deploy.yml@refs/heads/main"),
            "suffix match": claims(event_name="workflow_dispatch",
                                   workflow_ref=f"{REPO}/.github/workflows/my-deploy.yml@refs/heads/main"),
            "other branch": claims(event_name="workflow_dispatch",
                                   workflow_ref=f"{REPO}/.github/workflows/deploy.yml@refs/heads/dev"),
        }
        for why, c in bad.items():
            with self.subTest(why), self.assertRaises(intake.Refused):
                intake.authorize(c, cfg)
        # the repository part of workflow_ref is case-insensitive, as GitHub's names are
        intake.authorize(claims(event_name="workflow_dispatch",
                                workflow_ref=f"{REPO.lower()}/.github/workflows/deploy.yml@refs/heads/main"), cfg)
        # without the pins, any workflow file of the branch and any accepted event still pass
        intake.authorize(claims(workflow_ref=f"{REPO}/.github/workflows/ci.yml@refs/heads/main"), CFG)

    def test_repository_pin(self):
        pins = {REPO.lower(): {"repository_id": "123", "repository_owner_id": "9"}}
        intake.authorize(claims(), CFG, pins)
        with self.assertRaises(intake.Refused):
            intake.authorize(claims(repository_id="999"), CFG, pins)


# ------------------------------------------------------------------------------------------- the image
def blob(data: bytes) -> tuple[str, bytes]:
    return "sha256:" + hashlib.sha256(data).hexdigest(), data


def image(labels=None, arch="amd64", layers=(b"layer-one" * 1000, b"layer-two")):
    labels = {"paas.tree": TREE, "org.opencontainers.image.source": f"https://github.com/{REPO}",
              "org.opencontainers.image.revision": SHA} if labels is None else labels
    cfg = json.dumps({"os": "linux", "architecture": arch, "config": {"Labels": labels}}).encode()
    blobs = dict([blob(cfg), *[blob(x) for x in layers]])
    cd = blob(cfg)[0]
    m = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
         "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
         "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": blob(x)[0], "size": len(x)}
                    for x in layers]}
    text = json.dumps(m)
    return text, blobs


class FakeRegistry:
    def __init__(self):
        self.blobs = {}        # (repo, digest) -> bytes
        self.manifests = {}    # (repo, ref) -> bytes
        self.pushed = []       # digests, in order

    def has(self, repo, d):
        return (repo, d) in self.blobs

    def push_file(self, repo, d, f, size):
        data = f.read()
        if (len(data), "sha256:" + hashlib.sha256(data).hexdigest()) != (size, d):
            raise intake.Refused(502, "the registry refuses it")
        self.blobs[(repo, d)] = data
        self.pushed.append(d)

    def get_blob(self, repo, d):
        if (repo, d) not in self.blobs:
            raise intake.Refused(502, "no blob")
        return self.blobs[(repo, d)]

    def put_manifest(self, repo, tag, body, mt):
        m = json.loads(body)
        for x in [m["config"], *m["layers"]]:
            assert (repo, x["digest"]) in self.blobs, "manifest references a missing blob"
        d = "sha256:" + hashlib.sha256(body).hexdigest()
        self.manifests[(repo, tag)] = self.manifests[(repo, d)] = body
        return d

    def get_manifest(self, repo, ref):
        if (repo, ref) not in self.manifests:
            raise intake.Refused(404, "no manifest")
        return self.manifests[(repo, ref)], "application/vnd.oci.image.manifest.v1+json"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.feed = self.tmp / "feed"
        intake.write_feed(self.feed, CFG["repos"], AUD)
        self.reg = FakeRegistry()
        self.it = intake.Intake(self.tmp / "state", self.feed, KEYS)
        self.free = 100 << 30                              # not this machine's: a small /tmp has less than the reserve
        self.total = 1 << 40
        disk = mock.patch.object(intake.shutil, "disk_usage", lambda _p: SimpleNamespace(free=self.free, total=self.total))
        disk.start()
        self.addCleanup(disk.stop)

    def upload_all(self, text, blobs, tok=None, proof=None):
        c, app, e = self.it.identify(f"Bearer {tok or token()}")
        s = self.it.begin(c, app, {"manifest": text})
        for d in s["missing"]:
            data = blobs[d]
            for off in range(0, len(data), 4000):
                part = data[off:off + 4000]
                self.it.upload(c, app, s["session"], d, off, io.BytesIO(part), len(part))
        return s, self.it.commit(c, app, s["session"], e["token"], proof)


class TestIntake(Base):
    def test_flow_then_dedup(self):
        text, blobs = image()
        s, out = self.upload_all(text, blobs)
        self.assertEqual(len(s["missing"]), 3)
        self.assertEqual(out["tree"], TREE)
        self.assertTrue(out["image"].endswith(out["digest"]))
        rec = uploads.records(self.tmp / "state", "app")[0]
        self.assertEqual((rec["sha"], rec["tree"], rec["digest"]), (SHA, TREE, out["digest"]))
        self.assertTrue((self.tmp / "state" / "trigger").exists())
        self.assertEqual(self.reg.manifests, {})           # it has no way into the registry: root takes it (test_outbox.py)
        # the same layers again: nothing to send but the new config
        text2, blobs2 = image(labels={"paas.tree": TREE, "org.opencontainers.image.source": f"https://github.com/{REPO}",
                                      "org.opencontainers.image.revision": SHA, "x": "y"})
        c, app, _ = self.it.identify(f"Bearer {token()}")
        s2 = self.it.begin(c, app, {"manifest": text2})
        self.assertEqual(len(s2["missing"]), 1)
        self.assertGreater(s2["reused"], 0)

    def test_what_root_says_the_registry_has_is_not_asked_for(self):
        text, blobs = image()
        config, *layers = [blob(b)[0] for b in blobs.values()]
        c, app, _ = self.it.identify(f"Bearer {token()}")
        intake._write(self.feed / "known" / "other.json", {"images": [], "blobs": [config, *layers]})
        self.assertEqual(self.it.begin(c, app, {"manifest": text})["missing"], [config, *layers])   # another app's
        intake._write(self.feed / "known" / "app.json", {"images": [], "blobs": [config, layers[0], 7, "x"]})
        self.assertEqual(self.it.begin(c, app, {"manifest": text})["missing"], [config, layers[1]])   # the config always

    def delivered(self):
        return sorted(p.name for p in (self.tmp / "state" / "delivered").glob("*/*"))

    def test_the_newest_deliveries_are_kept_and_for_a_week(self):
        got, now = [], time.time()
        for n in range(5):
            text, blobs = image(layers=(b"shared" * 99, b"%d" % n))
            s, out = self.upload_all(text, blobs)
            got.append(out["digest"].split(":")[1])
            os.utime(self.tmp / "state" / "delivered" / "app" / got[-1], (now + n - 10, now + n - 10))
            self.assertEqual(len(s["missing"]), 3 if n == 0 else 2)      # the shared layer is there already
        self.assertEqual(self.delivered(), sorted(got[-3:]))
        box = self.tmp / "state" / "delivered" / "app" / got[-1] / "blobs"
        self.assertEqual({p.read_bytes() for p in box.iterdir()}, set(blobs.values()))     # whole without the others
        self.assertEqual(list((self.tmp / "state" / "sessions").iterdir()), [])
        os.utime(box.parent.with_name(got[-2]), (1, 1))
        self.it._sweep()
        self.assertEqual(self.delivered(), sorted([got[-3], got[-1]]))

    def test_the_same_image_can_be_delivered_again(self):
        text, blobs = image()
        first = self.upload_all(text, blobs)[1]
        self.assertEqual(self.upload_all(text, blobs)[1]["digest"], first["digest"])
        self.assertEqual(self.delivered(), [first["digest"].split(":")[1]])
        self.assertEqual(list((self.tmp / "state" / "sessions").iterdir()), [])

    def test_a_session_of_the_version_before_is_begun_anew(self):
        text, blobs = image()
        c, app, _ = self.it.identify(f"Bearer {token()}")
        s = self.it.begin(c, app, {"manifest": text})
        f = self.tmp / "state" / "sessions" / s["session"] / "session.json"
        meta = json.loads(f.read_text())
        f.write_text(json.dumps({**meta, "missing": {}}))           # 0.26 did not ask for a config the registry had
        with self.assertRaises(intake.Refused) as e:
            self.it.commit(c, app, s["session"], "t")
        self.assertEqual((e.exception.code, "run the job again" in str(e.exception)), (404, True))

    def test_an_image_that_would_fill_the_disk_is_not_begun(self):
        text, blobs = image()
        c, app, _e = self.it.identify(f"Bearer {token()}")
        self.free = intake.DISK_RESERVE + sum(map(len, blobs.values())) - 1
        with self.assertRaises(intake.Refused) as cm:
            self.it.begin(c, app, {"manifest": text})
        self.assertEqual((cm.exception.code, "free disk" in str(cm.exception)), (507, True))
        self.free += 1
        self.assertTrue(self.it.begin(c, app, {"manifest": text})["missing"])

    def test_a_small_disk_takes_images_as_long_as_an_eighth_of_it_is_free(self):
        """10 GB had to be free on any disk: a server of 40 GB refused every image from CI from three quarters on (R14-298)."""
        text, blobs = image()
        c, app, _e = self.it.identify(f"Bearer {token()}")
        self.total = 40 << 30
        self.free = (5 << 30) + sum(map(len, blobs.values())) - 1
        with self.assertRaises(intake.Refused) as cm:
            self.it.begin(c, app, {"manifest": text})
        self.assertIn("5 GB have to stay free", str(cm.exception))
        self.free += 1
        self.assertTrue(self.it.begin(c, app, {"manifest": text})["missing"])

    def test_uploads_that_begin_together_do_not_fill_the_disk_together(self):
        """Each of four was measured against the same free room, and four of 8 GB each filled a disk with 18 GB free (R14-298)."""
        text, blobs = image()
        c, app, _e = self.it.identify(f"Bearer {token()}")
        size = sum(map(len, blobs.values()))
        self.free = intake.DISK_RESERVE + 2 * size - 1
        first = self.it.begin(c, app, {"manifest": text})
        with self.assertRaises(intake.Refused) as cm:
            self.it.begin(c, app, {"manifest": text})
        self.assertEqual(cm.exception.code, 507)
        for d in first["missing"]:                                   # what has arrived is not free any more, and is not waited for either
            self.it.upload(c, app, first["session"], d, 0, io.BytesIO(blobs[d]), len(blobs[d]))
        self.free += 1 - size
        self.assertTrue(self.it.begin(c, app, {"manifest": text})["missing"])

    def test_an_upload_whose_job_was_stopped_keeps_no_room(self):
        text, blobs = image()
        c, app, _e = self.it.identify(f"Bearer {token()}")
        self.free = intake.DISK_RESERVE + sum(map(len, blobs.values()))
        self.it.begin(c, app, {"manifest": text})
        for later, taken in ((intake.UPLOAD_QUIET - 60, False), (intake.UPLOAD_QUIET + 60, True)):
            with self.subTest(later=later), mock.patch.object(self.it, "clock", lambda at=time.time() + later: at):
                if taken:
                    self.it.begin(c, app, {"manifest": text})
                else:
                    self.assertRaises(intake.Refused, self.it.begin, c, app, {"manifest": text})

    def test_only_what_is_new_needs_room(self):
        """An image of 2 GB of which one small layer is new was refused for want of room for all of it."""
        text, blobs = image()
        self.upload_all(text, blobs)
        c, app, _e = self.it.identify(f"Bearer {token()}")
        config = json.loads(text)["config"]
        self.free = intake.DISK_RESERVE + config["size"]             # the rest is there: an earlier upload of the app has it
        self.assertEqual(self.it.begin(c, app, {"manifest": text})["missing"], [config["digest"]])

    def test_resume_offsets(self):
        text, blobs = image()
        c, app, _ = self.it.identify(f"Bearer {token()}")
        s = self.it.begin(c, app, {"manifest": text})
        d = s["missing"][1]
        self.it.upload(c, app, s["session"], d, 0, io.BytesIO(blobs[d][:100]), 100)
        with self.assertRaises(intake.Refused) as e:
            self.it.upload(c, app, s["session"], d, 0, io.BytesIO(blobs[d][:100]), 100)
        self.assertEqual((e.exception.code, e.exception.extra["offset"]), (409, 100))
        with self.assertRaises(intake.Refused):          # past the blob's end
            self.it.upload(c, app, s["session"], d, 100, io.BytesIO(b"x" * len(blobs[d])), len(blobs[d]))
        with self.assertRaises(intake.Refused) as e:      # incomplete at commit
            self.it.commit(c, app, s["session"], "t")
        self.assertEqual(e.exception.extra["blob"], s["missing"][0])

    def test_corrupt_blob_is_dropped(self):
        text, blobs = image()
        c, app, _ = self.it.identify(f"Bearer {token()}")
        s = self.it.begin(c, app, {"manifest": text})
        for d in s["missing"]:
            data = bytearray(blobs[d])
            data[0] ^= 1
            self.it.upload(c, app, s["session"], d, 0, io.BytesIO(bytes(data)), len(data))
        with self.assertRaises(intake.Refused) as e:
            self.it.commit(c, app, s["session"], "t")
        self.assertEqual((e.exception.code, e.exception.extra["offset"]), (422, 0))
        self.assertEqual(self.delivered(), [])

    def test_labels_must_match_the_token(self):
        for why, labels in {
            "commit": {"paas.tree": TREE, "org.opencontainers.image.source": f"https://github.com/{REPO}",
                       "org.opencontainers.image.revision": "c" * 40},
            "repository": {"paas.tree": TREE, "org.opencontainers.image.source": "https://github.com/evil/app",
                           "org.opencontainers.image.revision": SHA},
            "tree": {"org.opencontainers.image.source": f"https://github.com/{REPO}",
                     "org.opencontainers.image.revision": SHA},
        }.items():
            with self.subTest(why):
                text, blobs = image(labels=labels)
                with self.assertRaises(intake.Refused):
                    self.upload_all(text, blobs)
        text, blobs = image(arch="arm64")
        with self.assertRaises(intake.Refused):
            self.upload_all(text, blobs)
        self.assertEqual(self.delivered(), [])

    def test_session_bound_to_commit(self):
        text, blobs = image()
        c, app, _ = self.it.identify(f"Bearer {token()}")
        s = self.it.begin(c, app, {"manifest": text})
        c2, _, _ = self.it.identify(f"Bearer {token(sha='d' * 40)}")
        with self.assertRaises(intake.Refused):
            self.it.upload(c2, app, s["session"], s["missing"][0], 0, io.BytesIO(b"x"), 1)

    def test_manifest_shapes(self):
        for bad in ('{"schemaVersion": 1}', "[]", "nope",
                    json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json"}),
                    json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:x", "size": 1}, "layers": []})):
            with self.subTest(bad), self.assertRaises(intake.Refused):
                intake.parse_manifest(bad)

    def test_repository_pinned_on_first_use(self):
        self.it.identify(f"Bearer {token()}")
        with self.assertRaises(intake.Refused):
            self.it.identify(f"Bearer {token(repository_id='555')}")

    def test_ci_mark_and_status(self):
        c, app, e = self.it.identify(f"Bearer {token()}")
        with self.assertRaises(intake.Refused):
            self.it.ci(c, app, {"sha": "d" * 40, "conclusion": "success"}, e["token"])
        with self.assertRaises(intake.Refused):
            self.it.ci(c, app, {"sha": SHA, "conclusion": "maybe"}, e["token"])
        self.it.ci(c, app, {"sha": SHA, "conclusion": "failure", "run_url": "https://github.com/o/r/actions/runs/1"},
                   e["token"])
        self.assertFalse(intake.ci_passed(uploads.ci_marks(self.tmp / "state", "app")[SHA]))
        self.assertFalse(self.it.status(c, app, None)["ci"])
        self.it.ci(c, app, {"sha": SHA, "conclusion": "success"}, e["token"])     # a re-run that passed wins
        self.assertTrue(intake.ci_passed(uploads.ci_marks(self.tmp / "state", "app")[SHA]))
        self.assertTrue(self.it.status(c, app, None)["ci"])
        self.assertEqual(self.it.status(c, app, None)["state"], "queued")
        intake.write_feed(self.feed, CFG["repos"], AUD, {"app": {"commit": SHA, "state": "live", "envs": {}, "order": []}})
        self.assertEqual(self.it.status(c, app, None)["state"], "live")

    def test_a_link_in_the_feed_gives_the_intake_nothing_else_to_read(self):
        """Root opens what it writes for the intake to the intake's group: the file itself, never what a link in its place points at (R15-129)."""
        other = self.tmp / "host.key"
        other.write_text("closed")
        os.chmod(other, 0o600)
        (self.feed / "status" / "app.json").symlink_to(other)
        with self.assertRaises(OSError):
            intake.feed_dirs(self.feed)
        self.assertEqual(other.stat().st_mode & 0o777, 0o600)
        (self.feed / "status" / "app.json").unlink()
        os.chmod(self.feed / "apps.json", 0o600)                       # as an older release left it
        intake.feed_dirs(self.feed)
        self.assertEqual([(self.feed / x).stat().st_mode & 0o777 for x in ("", "status", "apps.json")], [0o750, 0o750, 0o640])

    def test_build_env_only_public_names(self):
        self.assertEqual(intake.public_env({"NEXT_PUBLIC_A": "1", "VITE_B": "2", "SECRET_KEY": "x", "PUBLIC_C": "a\nb",
                                            "lower_x": "y", "NEXT_PUBLIC_D": 3}),
                         {"NEXT_PUBLIC_A": "1", "VITE_B": "2"})
        c, app, _ = self.it.identify(f"Bearer {token()}")
        self.assertEqual(self.it.build_env(c, app), {"env": {}, "from": None})
        intake.write_feed(self.feed, CFG["repos"], AUD, build_envs={"app": {"env": {"NEXT_PUBLIC_A": "1", "DB_PASSWORD": "x"},
                                                                          "from": "app/production"}})
        doc = json.loads((self.feed / "build-env" / "app.json").read_text())
        self.assertEqual(doc["env"], {"NEXT_PUBLIC_A": "1"})              # a secret never reaches the feed
        self.assertEqual(self.it.build_env(c, app), {"env": {"NEXT_PUBLIC_A": "1"}, "from": "app/production"})
        intake.write_feed(self.feed, CFG["repos"], AUD, build_envs={})   # turned off: the file goes
        self.assertFalse((self.feed / "build-env" / "app.json").exists())

    def test_not_configured(self):
        it = intake.Intake(self.tmp / "s2", self.tmp / "empty", KEYS)
        with self.assertRaises(intake.Refused) as e:
            it.identify(f"Bearer {token()}")
        self.assertEqual(e.exception.code, 503)


class TestHttp(Base):
    def setUp(self):
        super().setUp()
        self.sock_path = str(self.tmp / "http.sock")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.sock_path)
        s.listen(8)
        self.srv = intake._InheritedUnixServer(s, intake._handler(self.it, lambda n: None, lambda o: None))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()                  # the listening socket (shutdown() only stops the loop)

    def req(self, method, path, body=b"", tok=None, ctype="application/json"):
        class C(http.client.HTTPConnection):
            def connect(s2):
                s2.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s2.sock.connect(self.sock_path)
        c = C("intake")
        h = {"Content-Type": ctype, "Content-Length": str(len(body))}
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        try:
            c.request(method, intake.PREFIX + path, body=body, headers=h)
            r = c.getresponse()
            return r.status, json.loads(r.read())
        finally:
            c.close()

    def test_a_refused_request_reads_its_small_body_first(self):
        # a client that sends its body after the headers (http.client does) must see the 401, not a broken pipe
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(self.sock_path)
        c.sendall(f"POST {intake.PREFIX}/begin HTTP/1.1\r\nHost: intake\r\nContent-Type: application/json\r\n"
                  "Content-Length: 2\r\n\r\n".encode())
        time.sleep(0.3)
        c.sendall(b"{}")
        out = b""
        while chunk := c.recv(65536):
            out += chunk
        c.close()
        self.assertTrue(out.startswith(b"HTTP/1.0 401") or out.startswith(b"HTTP/1.1 401"), out[:80])

    def raw(self, method, path, body, tok, *, send=None, pause=0.0):
        """One request on a raw socket: the headers, then (after pause) the first `send` bytes of body (all of it by
        default). Returns (status, answer) or the OSError the client met."""
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(self.sock_path)
        try:
            c.sendall(f"{method} {intake.PREFIX}{path} HTTP/1.1\r\nHost: intake\r\nConnection: close\r\n"
                      f"Authorization: Bearer {tok}\r\nContent-Type: application/octet-stream\r\n"
                      f"Content-Length: {len(body)}\r\n\r\n".encode())
            time.sleep(pause)
            c.sendall(body[:send] if send is not None else body)
            if send is not None:
                return None
            out = b""
            while chunk := c.recv(65536):
                out += chunk
        except OSError as e:
            return e
        finally:
            c.close()
        head, _, rest = out.partition(b"\r\n\r\n")
        return int(head.split()[1]), json.loads(rest)

    def test_a_part_at_the_wrong_offset_is_answered_with_where_to_carry_on(self):
        # R11-41: the answer to a part sent at the wrong offset was lost to a broken pipe (the body went unread)
        text, blobs = image()
        code, s = self.req("POST", "/begin", json.dumps({"manifest": text}).encode(), tok=token())
        d = s["missing"][0]
        got = self.raw("PUT", f"/sessions/{s['session']}/blobs/{d}?offset=5", b"zz", token(), pause=0.3)
        self.assertEqual(got[0] if isinstance(got, tuple) else got, 409)
        self.assertEqual(got[1]["offset"], 0)

    def test_an_upload_carries_on_after_a_dropped_connection(self):
        # R11-41: a part cut off half-way leaves part of it on the server; the client sends it again from where it
        # was and must be told where to carry on (409 + offset), not lose the answer to a reset
        big = os.urandom(3 * 1024 * 1024)
        text, blobs = image(layers=(big,))
        code, s = self.req("POST", "/begin", json.dumps({"manifest": text}).encode(), tok=token())
        d = blob(big)[0]
        self.assertIn(d, s["missing"])
        path = f"/sessions/{s['session']}/blobs/{d}"
        self.raw("PUT", f"{path}?offset=0", big, token(), send=1024 * 1024)     # the connection drops
        time.sleep(0.5)                                                         # the server writes what came
        got = self.raw("PUT", f"{path}?offset=0", big, token())                # the client tries the part again
        self.assertIsInstance(got, tuple, f"the client met {got!r} instead of an answer")
        code, r = got
        self.assertEqual(code, 409)
        off = r["offset"]
        self.assertTrue(0 < off <= 1024 * 1024, off)
        self.assertEqual(self.raw("PUT", f"{path}?offset={off}", big[off:], token())[0], 200)
        for other in s["missing"]:
            if other != d:
                self.assertEqual(self.raw("PUT", f"/sessions/{s['session']}/blobs/{other}?offset=0", blobs[other],
                                          token())[0], 200)
        code, out = self.req("POST", f"/sessions/{s['session']}/commit", b"{}", tok=token())
        self.assertEqual((code, out.get("tree")), (200, TREE))

    def test_http_flow(self):
        self.assertEqual(self.req("GET", "/health")[0], 200)
        self.assertEqual(self.req("POST", "/begin", b"{}")[0], 401)
        self.assertEqual(self.req("POST", "/begin", b"{}", tok=token(ref="refs/heads/dev"))[0], 403)
        text, blobs = image()
        code, s = self.req("POST", "/begin", json.dumps({"manifest": text}).encode(), tok=token())
        self.assertEqual(code, 200)
        for d in s["missing"]:
            code, r = self.req("PUT", f"/sessions/{s['session']}/blobs/{d}?offset=0", blobs[d], tok=token(),
                               ctype="application/octet-stream")
            self.assertEqual((code, r["offset"]), (200, len(blobs[d])))
        code, r = self.req("PUT", f"/sessions/{s['session']}/blobs/{s['missing'][0]}?offset=0", b"zz", tok=token())
        self.assertEqual((code, r.get("offset")), (409, len(blobs[s["missing"][0]])))
        code, out = self.req("POST", f"/sessions/{s['session']}/commit", b"{}", tok=token())
        self.assertEqual((code, out["tree"]), (200, TREE))
        self.assertEqual(self.req("GET", f"/status?sha={SHA}", tok=token())[0], 200)
        self.assertEqual(self.req("GET", "/status?sha=zz", tok=token())[0], 400)
        self.assertEqual(self.req("GET", "/nope", tok=token())[0], 404)
        self.assertEqual(self.req("GET", "/build-env", tok=token()), (200, {"env": {}, "from": None}))


class TestClient(unittest.TestCase):
    def test_picks_amd64_and_skips_attestations(self):
        text, blobs = image()
        mdig, mbytes = blob(text.encode())
        att = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json"}).encode()
        adig = blob(att)[0]
        arm = json.dumps({"schemaVersion": 2}).encode()
        idx = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
            {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": blob(arm)[0], "size": len(arm),
             "platform": {"os": "linux", "architecture": "arm64"}},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": adig, "size": len(att),
             "annotations": {"vnd.docker.reference.type": "attestation-manifest"}, "platform": {"os": "unknown", "architecture": "unknown"}},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": mdig, "size": len(mbytes),
             "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        idig = blob(idx)[0]
        top = json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.index.v1+json",
                                                             "digest": idig, "size": len(idx)}]}).encode()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            def add(name, data):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            add("index.json", top)
            for d, data in [(idig, idx), (mdig, mbytes), (adig, att), (blob(arm)[0], arm), *blobs.items()]:
                add(f"blobs/{d.replace(':', '/')}", data)
        buf.seek(0)
        with tarfile.open(fileobj=buf) as tf:
            got, d = ship._image(tf)
        self.assertEqual((got, d), (mbytes, mdig))


class TestClientBuildEnv(unittest.TestCase):
    def test_writes_dotenv_and_refuses_unsafe_values(self):
        out = Path(tempfile.mkdtemp()) / "build.env"
        orig = ship.call
        try:
            ship.call = lambda *a, **k: (200, {"env": {"NEXT_PUBLIC_A": "https://a.test", "VITE_B": "x y"}, "from": "a/p"})
            with contextlib.redirect_stdout(io.StringIO()) as o:
                ship.build_env(str(out))
            self.assertEqual(out.read_text(), "NEXT_PUBLIC_A='https://a.test'\nVITE_B='x y'\n")
            self.assertNotIn("https://a.test", o.getvalue())              # names only in the log
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            ship.call = lambda *a, **k: (200, {"env": {"NEXT_PUBLIC_A": "it's"}})
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
                ship.build_env(str(out))
        finally:
            ship.call = orig


class TestClientGitHubDeployments(unittest.TestCase):
    """A run that stopped at 'waiting for approval' leaves a pending GitHub deployment; later runs settle it."""

    def setUp(self):
        self.orig = (ship.gh, ship.call, ship.SHA, ship.REPO)
        ship.SHA, ship.REPO = "b" * 40, "o/r"
        self.posted = []

    def tearDown(self):
        ship.gh, ship.call, ship.SHA, ship.REPO = self.orig

    def _gh(self, deps, statuses):
        def gh(method, path, body=None):
            if method == "POST":
                self.posted.append((path, body))
                return 201, {"id": 99}
            if "/statuses" in path:
                return 200, statuses[int(path.split("/")[-2])]
            return 200, deps
        return gh

    def test_settles_earlier_open_deployments_from_the_server_record(self):
        deps = [{"id": 1, "sha": "a" * 40, "environment": "production", "description": "push-to-deploy"},
                {"id": 2, "sha": "c" * 40, "environment": "production", "description": "push-to-deploy"},
                {"id": 3, "sha": "d" * 40, "environment": "production", "description": "push-to-deploy"},
                {"id": 4, "sha": "e" * 40, "environment": "production", "description": "someone else's"},
                {"id": 5, "sha": "b" * 40, "environment": "production", "description": "push-to-deploy"}]
        statuses = {1: [{"state": "pending", "log_url": "https://run/1"}], 2: [{"state": "pending"}],
                    3: [{"state": "success"}], 4: [{"state": "pending"}], 5: [{"state": "pending"}]}
        server = {"a" * 40: {"state": "live", "envs": {"production": {"state": "live", "url": "https://x.test"}}},
                  "c" * 40: {"state": "superseded"}}
        ship.gh = self._gh(deps, statuses)
        ship.call = lambda m, p, *a, **k: (200, server[p.split("=")[1]])
        with contextlib.redirect_stdout(io.StringIO()):
            ship.heal()
        got = {p.split("/")[-2]: b for p, b in self.posted}
        self.assertEqual(set(got), {"1", "2"})      # finished ones, others' and this commit's are left alone
        self.assertEqual((got["1"]["state"], got["1"]["environment_url"], got["1"]["log_url"]),
                         ("success", "https://x.test", "https://run/1"))
        self.assertEqual(got["2"]["state"], "inactive")

    def test_leaves_a_deployment_that_still_waits(self):
        deps = [{"id": 1, "sha": "a" * 40, "environment": "production", "description": "push-to-deploy"}]
        ship.gh = self._gh(deps, {1: [{"state": "pending"}]})
        ship.call = lambda *a, **k: (200, {"state": "awaiting-approval",
                                           "envs": {"production": {"state": "awaiting-approval"}}})
        ship.heal()
        self.assertEqual(self.posted, [])

    def test_a_rerun_continues_the_same_deployment(self):
        ship.gh = self._gh([{"id": 7, "sha": "b" * 40, "description": "push-to-deploy"}], {})
        self.assertEqual(ship._deployment("production"), 7)
        self.assertEqual(self.posted, [])
        ship.gh = self._gh([], {})
        self.assertEqual(ship._deployment("production"), 99)
        self.assertEqual(self.posted[0][1]["description"], "push-to-deploy")


# ---------------------------------------------------------------------------------- autodeploy's side
class Ctx:
    def __init__(self, tmp):
        self.p = {"intake_state_dir": str(tmp / "state"), "intake_feed_dir": str(tmp / "feed"), "intake_audience": AUD,
                  "ledger_dir": str(tmp / "ledger")}
        self.state = tmp / "paas"
        self.run = tmp / "run"
        self.actives = {}

    def active(self, app, env):
        return self.actives.get((app, env))


class TestAutodeploySide(Base):
    def setUp(self):
        super().setUp()
        import autodeploy
        self.ad = autodeploy
        self.ctx = Ctx(self.tmp)
        self.cfg = autodeploy.validate("app", {"repo": "gh:Owner/App.git", "branch": "main"},
                                       {"route_service": "web", "env": {"production": {}}})

    def test_config_defaults_to_intake(self):
        self.assertEqual((self.cfg["source"], self.cfg["require_ci"]), ("intake", False))
        with self.assertRaises(self.ad.AutodeployError):
            self.ad.validate("app", {"repo": "gh:Owner/App.git", "require_ci": "yes"},
                             {"route_service": "web", "env": {"production": {}}})

    def look(self, cfg=None, sha=SHA):
        return self.ad.intake_lookup(self.ctx, "app", cfg or self.cfg, sha, TREE, registry=self.reg)

    def bring(self, entry, mark=None, cfg=None, tree=TREE, keys=KEYS):
        return self.ad.bring_in_intake(self.ctx, "app", cfg or self.cfg, entry, mark, tree, registry=self.reg, keys=keys)

    def test_lookup_and_bring_in(self):
        self.assertEqual(self.look()[2], "waiting-for-build")
        text, blobs = image()
        _, out = self.upload_all(text, blobs)
        entry, mark, st, _ = self.look()
        self.assertEqual(entry["digest"], out["digest"])
        ref, named = self.bring(entry)
        self.assertEqual((ref, named), (f"{intake.REGISTRY}/app@{out['digest']}", SHA))
        # same content under a newer commit: found by tree
        self.assertIsNotNone(self.look(sha="e" * 40)[0])
        # a forged record (token for another commit) is refused
        with self.assertRaises(self.ad.AutodeployError):
            self.bring({**entry, "token": token(sha="f" * 40)})
        # the head's tree must be the image's tree
        with self.assertRaises(self.ad.AutodeployError):
            self.bring(entry, tree="c" * 40)
        # CI gate
        ci = {**self.cfg, "require_ci": True}
        self.assertEqual(self.look(ci)[2], "waiting-for-ci")
        c, app, e = self.it.identify(f"Bearer {token()}")
        self.it.ci(c, app, {"sha": SHA, "conclusion": "failure", "run_url": "https://github.com/o/r/actions/runs/7"},
                   e["token"])
        got = self.look(ci)
        self.assertEqual((got[0], got[2]), (None, "ci-failed"))
        self.assertIn("actions/runs/7", got[3])
        self.it.ci(c, app, {"sha": SHA, "conclusion": "success"}, e["token"])
        entry, mark, _, _ = self.look(ci)
        self.assertEqual(mark["sha"], SHA)
        self.bring(entry, mark, ci)

    def test_pinned_workflow_rechecked_by_root(self):
        text, blobs = image()
        self.upload_all(text, blobs)              # a push run of deploy.yml: the intake had no pin yet
        entry = self.look()[0]
        pinned = {**self.cfg, "workflow": "deploy.yml", "events": ["workflow_dispatch"]}
        with self.assertRaises(self.ad.AutodeployError):     # root refuses it once the pin is in the config
            self.bring(entry, cfg=pinned)
        ref, _ = self.bring({**entry, "token": token(event_name="workflow_dispatch")}, cfg=pinned)
        self.assertTrue(ref.startswith(f"{intake.REGISTRY}/app@"))

    def test_workflow_and_events_config(self):
        paas = {"route_service": "web", "env": {"production": {}}}
        base = {"repo": "gh:Owner/App.git"}
        cfg = self.ad.validate("app", {**base, "workflow": "deploy.yml", "events": ["workflow_dispatch"]}, paas)
        self.assertEqual((cfg["workflow"], cfg["events"]), ("deploy.yml", ["workflow_dispatch"]))
        self.assertNotIn("workflow", self.cfg)
        bad = [{"workflow": "../deploy.yml"}, {"workflow": "x/deploy.yml"}, {"workflow": "deploy"},
               {"workflow": "deploy.yml@refs/heads/main"}, {"workflow": 1}, {"events": []},
               {"events": "workflow_dispatch"}, {"events": ["pull_request"]}, {"events": ["push", "push"]},
               {"workflow": "deploy.yml", "image": "ghcr.io/owner/app"}]
        for extra in bad:
            with self.subTest(extra), self.assertRaises(self.ad.AutodeployError):
                self.ad.validate("app", {**base, **extra}, paas)
        self.ad.publish_apps(self.ctx, [("app", cfg)])
        feed = json.loads((self.tmp / "feed" / "apps.json").read_text())
        self.assertEqual(feed["repos"]["owner/app"], {"app": "app", "branch": "main", "require_ci": False,
                                                     "workflow": "deploy.yml", "events": ["workflow_dispatch"]})

    def test_build_env_from_the_running_release(self):
        paas = {"route_service": "web", "env": {"staging": {}, "production": {}}}
        cfg = self.ad.validate("app", {"repo": "gh:Owner/App.git", "build_env": True}, paas)
        self.assertTrue(cfg["build_env"])
        with self.assertRaises(self.ad.AutodeployError):
            self.ad.validate("app", {"repo": "gh:Owner/App.git", "build_env": True, "image": "ghcr.io/o/a"}, paas)
        self.assertEqual(self.ad.build_env_of(self.ctx, "app", cfg), {"env": {}, "from": "app/production"})
        d = self.ctx.run / "secrets" / "app-production-abc"
        d.mkdir(parents=True)
        for k, v in {"NEXT_PUBLIC_URL": "https://x.test\n", "SERVICE_ROLE_KEY": "secret", "VITE_K": "k"}.items():
            (d / k).write_text(v)
        self.ctx.actives[("app", "production")] = {"project": "app-production-abc", "release": "r" * 64}
        self.ctx.actives[("app", "staging")] = {"project": "app-staging-zzz", "release": "s" * 64}
        got = self.ad.build_env_of(self.ctx, "app", cfg)
        self.assertEqual(got["env"], {"NEXT_PUBLIC_URL": "https://x.test", "VITE_K": "k"})   # the last env; no secret
        self.assertEqual(got["from"], "app/production@" + "r" * 12)
        self.ad.publish_apps(self.ctx, [("app", cfg)])
        self.assertEqual(json.loads((self.tmp / "feed" / "build-env" / "app.json").read_text())["env"], got["env"])
        self.ad.publish_apps(self.ctx, [("app", {**cfg, "build_env": False})])
        self.assertFalse((self.tmp / "feed" / "build-env" / "app.json").exists())

    def test_publish_apps(self):
        self.ad.publish_apps(self.ctx, [("app", self.cfg), ("old", {"error": "x"})])
        cfg = json.loads((self.tmp / "feed" / "apps.json").read_text())
        self.assertEqual(cfg, {"audience": AUD, "repos": {"owner/app": {"app": "app", "branch": "main", "require_ci": False}}})


if __name__ == "__main__":
    unittest.main()
