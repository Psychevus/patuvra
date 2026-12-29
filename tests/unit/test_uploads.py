"""The image intake taken over (R14-88): what root still takes from it, and what it does not (pctl/uploads.py).

Every case starts with what such an attacker has: the intake's whole directory to write, its registry access, and the
genuine tokens of the uploads that came by. None of it may put an image into an app that the app's own job did not name."""
import hashlib
import io
import json
import os
import stat
import tarfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import test_intake as t
from test_intake import AUD, KEYS, OTHER, REPO, SHA, TREE, image, intake, jwk, ship, token, uploads

ROOT = Path(__file__).resolve().parents[2]


def says(what, **kw):
    return token(aud=intake.statement(AUD, what), **kw)


class TakenOver(t.TestAutodeploySide):
    test_config_defaults_to_intake = test_lookup_and_bring_in = test_pinned_workflow_rechecked_by_root = None
    test_workflow_and_events_config = test_build_env_from_the_running_release = test_publish_apps = None

    def stored(self, layers=(b"the attacker's",)) -> str:
        """An image in the registry: the intake may push there."""
        text, blobs = image(layers=layers)
        for d, b in blobs.items():
            self.reg.blobs[("app", d)] = b
        return self.reg.put_manifest("app", "x", text.encode(), "m")

    def record(self, **kw) -> dict:
        return {"sha": SHA, "tree": TREE, "digest": self.stored(), "token": token(), **kw}

    def refused(self, entry, *a, **kw) -> str:
        with self.assertRaises(self.ad.AutodeployError) as e:
            self.bring(entry, *a, **kw)
        return str(e.exception)

    def test_a_key_the_intake_wrote_down_signs_nothing(self):
        forged = {"at": 9e12, "keys": [jwk(OTHER, "mine")]}
        (self.tmp / "state" / "jwks.json").write_text(json.dumps(forged))
        rec = self.record(token=token(key=OTHER, kid="mine"))
        with mock.patch.object(intake, "_fetch_jwks", lambda: {"keys": [jwk(t.KEY)]}):
            self.assertIn("a key GitHub does not publish", self.refused(rec, keys=None))
            ref, _ = self.bring(self.record(), keys=None)                    # GitHub's own key: fetched by root itself
        self.assertTrue(ref)
        cache = self.tmp / "ledger" / uploads.KEYS                           # and kept where only root writes
        self.assertIn("k1", cache.read_text())
        self.assertEqual(stat.S_IMODE(cache.parent.stat().st_mode), 0o700)

    def test_an_image_the_job_did_not_name_is_refused(self):
        text, blobs = image()
        _, out = self.upload_all(text, blobs, proof=says(image_digest(text)))
        entry = self.look()[0]
        self.assertEqual(self.bring(entry)[1], SHA)
        other = self.stored()
        self.assertIn("audience", self.refused({**entry, "digest": other}))
        # nor with the statement left away: this app's jobs make them
        plain = {k: v for k, v in entry.items() if k != "proof"}
        self.assertIn("does not say which image it is", self.refused({**plain, "digest": other}))
        self.assertIn("ship.py", self.refused(plain))
        self.assertEqual(self.bring(entry)[1], SHA)                          # what the job named still deploys

    def test_a_statement_counts_for_its_own_commit_and_repository(self):
        rec = self.record()
        d = rec["digest"]
        self.assertTrue(self.bring({**rec, "proof": says(d)}))
        for why, bad in {"another commit": says(d, sha="f" * 40), "another branch": says(d, ref="refs/heads/dev"),
                         "another repository": says(d, repository="Evil/App"), "not signed": says(d, key=OTHER),
                         "a plain token": token(), "no token": "x"}.items():
            with self.subTest(why):
                self.refused({**rec, "proof": bad})

    def test_ci_passed_only_when_the_job_says_so(self):
        cfg = {**self.cfg, "require_ci": True}
        rec = self.record()
        rec["proof"] = says(rec["digest"])
        ok = {"sha": SHA, "token": token(), "proof": says("ci-success")}
        self.assertTrue(self.bring(rec, ok, cfg))
        for why, bad in {"the upload's own token": {"sha": SHA, "token": token()}, "no mark": None,
                         "a failure turned into a pass": {**ok, "proof": says("ci-failure")},
                         "the image's statement": {**ok, "proof": rec["proof"]}}.items():
            with self.subTest(why):
                self.refused(rec, bad, cfg)

    def test_an_older_ship_py_still_deploys_until_the_first_statement(self):
        rec = self.record()
        self.assertTrue(self.bring(rec))
        self.assertFalse((self.tmp / "ledger" / uploads.LEDGER).exists())
        self.assertTrue(self.bring({**rec, "proof": says(rec["digest"])}))
        book = json.loads((self.tmp / "ledger" / uploads.LEDGER).read_text())
        self.assertEqual(book["app"]["repo"], REPO.lower())
        self.refused(rec)
        # another repository was connected to the app: its jobs start anew
        moved = {**self.cfg, "github": "owner/new", "source_url": "https://github.com/owner/new"}
        src = {"paas.tree": TREE, "org.opencontainers.image.source": "https://github.com/owner/new",
               "org.opencontainers.image.revision": SHA}
        text, blobs = image(labels=src)
        for d, b in blobs.items():
            self.reg.blobs[("app", d)] = b
        wf = "owner/new/.github/workflows/deploy.yml@refs/heads/main"
        self.assertTrue(self.bring({**rec, "digest": self.reg.put_manifest("app", "y", text.encode(), "m"),
                                    "token": token(repository="owner/new", workflow_ref=wf)}, cfg=moved))

    def test_a_damaged_ledger_stops_the_deploy_and_says_which_file(self):
        rec = self.record()
        self.bring({**rec, "proof": says(rec["digest"])})
        (self.tmp / "ledger" / uploads.LEDGER).write_text("{")
        self.assertIn(uploads.LEDGER, self.refused(rec))

    def test_the_intake_refuses_a_statement_that_is_not_the_jobs(self):
        text, blobs = image()
        for why, bad in {"another image": says("sha256:" + "0" * 64), "another commit": says(image_digest(text), sha="f" * 40),
                         "not signed": says(image_digest(text), key=OTHER), "not a token": 7}.items():
            with self.subTest(why), self.assertRaises(intake.Refused):
                self.upload_all(text, blobs, proof=bad)
        c, app, e = self.it.identify(f"Bearer {token()}")
        with self.assertRaises(intake.Refused):
            self.it.ci(c, app, {"sha": SHA, "conclusion": "success", "proof": says("ci-failure")}, e["token"])
        self.it.ci(c, app, {"sha": SHA, "conclusion": "success", "proof": says("ci-success")}, e["token"])
        self.assertIn("proof", uploads.ci_marks(self.tmp / "state", "app")[SHA])

    def test_root_reads_the_intakes_records_as_another_users_files(self):
        d = self.tmp / "state" / "records"
        secret = self.tmp / "secret.json"
        secret.write_text(json.dumps([{"sha": SHA, "note": "root's"}]))
        for why, plant in {"a link": lambda f: f.symlink_to(secret), "a pipe": os.mkfifo, "a directory": os.mkdir,
                           "not JSON": lambda f: f.write_text("["), "another shape": lambda f: f.write_text('{"a": [1]}'),
                           "too deep": lambda f: f.write_text("[" * 200_000)}.items():
            f = d / "app.json"
            plant(f)
            got = []
            th = threading.Thread(target=lambda: got.append(uploads.records(self.tmp / "state", "app")), daemon=True)
            th.start()
            th.join(10)
            with self.subTest(why):
                self.assertEqual(got, [[]])
            f.rmdir() if f.is_dir() else f.unlink()
        (d / "app.json").write_text(json.dumps([1, {"sha": SHA}, None]))
        self.assertEqual(uploads.records(self.tmp / "state", "app"), [{"sha": SHA}])
        # what it says about a run ends up in the state commit's message and in Bridge: one line, a link to GitHub
        good = {"sha": SHA, "actor": "dev", "run_url": "https://github.com/o/r/actions/runs/7", "token": "x" * 2000, "size": 7}
        bad = {"sha": SHA, "actor": "dev\nAutodeploy-Commit: " + "f" * 40, "run_url": "javascript:alert(1)"}
        (d / "app.json").write_text(json.dumps([good, bad]))
        self.assertEqual(uploads.records(self.tmp / "state", "app"), [good, {"sha": SHA}])
        (d / "app.ci.json").write_text(json.dumps({SHA: "yes"}))
        self.assertEqual(uploads.ci_marks(self.tmp / "state", "app"), {})


def image_digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


class TheWholeWay(TakenOver):
    """ship.py in a job, the intake over HTTP, root's judgement: one image goes the whole way."""
    for _name in [n for n in dir(TakenOver) if n.startswith("test_")]:
        locals()[_name] = None

    def test_an_image_from_the_job_to_the_registry(self):
        text, blobs = image()
        tar = self.tmp / "image.tar"
        with tarfile.open(tar, "w") as tf:
            files = {"oci-layout": b"{}", "index.json": json.dumps({"schemaVersion": 2, "manifests": [
                {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": image_digest(text), "size": len(text),
                 "platform": {"os": "linux", "architecture": "amd64"}}]}).encode(),
                **{f"blobs/sha256/{d.split(':')[1]}": b for d, b in {image_digest(text): text.encode(), **blobs}.items()}}
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        srv = ThreadingHTTPServer(("127.0.0.1", 0), intake._handler(self.it, lambda n: None, lambda o: None))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        with mock.patch.object(ship, "URL", "https://panel.example.test"), mock.patch.object(ship, "SHA", SHA), \
                mock.patch.object(ship, "API", f"http://127.0.0.1:{srv.server_address[1]}{intake.PREFIX}"), \
                mock.patch.object(ship, "token", lambda what="": says(what) if what else token()), \
                mock.patch.object(ship, "say", lambda m: None):
            ship.push(str(tar))
        entry = self.look()[0]
        self.assertEqual(self.bring(entry), (f"{intake.REGISTRY}/app@{image_digest(text)}", SHA))
        self.assertIn("app", (self.tmp / "ledger" / uploads.LEDGER).read_text())


class Doctor(unittest.TestCase):
    def test_apps_whose_images_nobody_signed_for_are_named(self):
        import tempfile
        import doctor
        with tempfile.TemporaryDirectory() as d:
            ctx = SimpleNamespace(state=Path(d))
            (Path(d) / "autodeploy").mkdir()
            for app, rec in {"old": {"image_said": False}, "new": {"image_said": True}, "before": {"digest": "x"},
                             "broken": [1]}.items():
                (Path(d) / "autodeploy" / f"{app}.json").write_text(json.dumps(rec))
            r = doctor.Run(None, ctx, True)
            doctor._uploads(r, {}, {})
            self.assertEqual(len(r.out), 1)
            self.assertTrue(r.out[0]["observations"][0].startswith("old: "))
            (Path(d) / "autodeploy" / "old.json").write_text(json.dumps({"image_said": True}))
            r = doctor.Run(None, ctx, True)
            doctor._uploads(r, {}, {})
            self.assertEqual(r.out, [])


class Client(unittest.TestCase):
    """ship.py, as it lies in a repository: which tokens it asks GitHub for."""

    def setUp(self):
        self.asked = []
        env = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://github.test/token?v=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "x"}
        for p in (mock.patch.dict(os.environ, env), mock.patch.object(ship, "AUDIENCE", AUD), mock.patch.object(ship, "_tok", {}),
                  mock.patch.object(ship.urllib.request, "urlopen", self.answer)):
            p.start()
            self.addCleanup(p.stop)

    def answer(self, req, timeout=0):
        from urllib.parse import parse_qs, urlsplit
        aud = parse_qs(urlsplit(req.full_url).query)["audience"][0]
        self.asked.append(aud)
        return SimpleNamespace(read=lambda: json.dumps({"value": token(aud=aud)}).encode())

    def test_a_statement_is_a_token_of_its_own(self):
        d = "sha256:" + "1" * 64
        said = ship.token(d)
        self.assertEqual(self.asked, [intake.statement(AUD, d)])
        self.assertEqual(intake.verify_token(said, KEYS, intake.statement(AUD, d))["sha"], SHA)
        with self.assertRaises(intake.Refused):                              # it opens no door by itself
            intake.verify_token(said, KEYS, AUD)
        self.assertNotEqual(ship.token(), said)
        ship.token(d), ship.token()
        self.assertEqual(len(self.asked), 2)                                 # each is kept until it expires

    def test_ci_success_is_stated(self):
        run = {"id": 1, "event": "push", "status": "completed", "conclusion": "success", "html_url": "https://x.test/1"}
        sent = []
        with mock.patch.dict(os.environ, GITHUB_TOKEN="the job's own"), mock.patch.object(ship, "gh", lambda *a, **k: (200, {"workflow_runs": [run]})), \
                mock.patch.object(ship, "call", lambda m, p, body=None, **k: (sent.append((p, body)), (200, {}))[1]):
            ship.wait_ci("ci.yml")
        self.assertEqual(sent[0][0], "/ci")
        intake.verify_token(sent[0][1]["proof"], KEYS, intake.statement(AUD, uploads.CI_PASSED))


class Feed(unittest.TestCase):
    """R14-89: what root publishes for the intake can be read by it, whatever umask root's unit has."""

    def setUp(self):
        import tempfile
        self.feed = Path(tempfile.mkdtemp()) / "feed"
        self.addCleanup(os.umask, os.umask(0o077))

    def modes(self):
        return {str(p.relative_to(self.feed)): oct(p.stat().st_mode & 0o777) for p in sorted(self.feed.rglob("*"))}

    def test_made_under_a_closed_umask_it_is_open_to_the_group(self):
        real = os.chmod

        def no_setgid(p, mode, **kw):                                        # RestrictSUIDSGID=yes
            if mode & 0o6000:
                raise PermissionError(1, "Operation not permitted", str(p))
            real(p, mode, **kw)
        with mock.patch.object(os, "chmod", no_setgid):
            intake.write_feed(self.feed, {}, AUD, {"app": {"state": "live"}}, {"app": {"env": {"NEXT_PUBLIC_A": "1"}, "from": "x"}})
        want = {"apps.json": "0o640", "build-env": "0o750", "build-env/app.json": "0o640", "known": "0o750", "status": "0o750",
                "status/app.json": "0o640"}
        self.assertEqual(self.modes(), want)
        # directories an earlier version left closed are opened by the next run
        for d in ("status", "build-env"):
            real(self.feed / d, 0o700)
        intake.write_feed(self.feed, {}, AUD)
        self.assertEqual(self.modes(), want)

    def test_a_file_the_intake_cannot_read_is_an_error_not_an_empty_answer(self):
        self.assertEqual(intake._published(self.feed / "status" / "app.json"), {})
        self.feed.mkdir()
        (self.feed / "app.json").write_text("{")
        for why, plant in {"torn": lambda: None, "closed": lambda: (self.feed / "app.json").unlink() or (self.feed / "app.json").mkdir()}.items():
            plant()
            with self.subTest(why), self.assertRaises(intake.Refused) as e:
                intake._published(self.feed / "app.json")
            self.assertEqual(e.exception.code, 503)


if __name__ == "__main__":
    unittest.main()
