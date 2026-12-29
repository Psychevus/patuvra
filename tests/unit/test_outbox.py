"""What CI delivered, from the intake's directory into the registry (pctl/outbox.py): root's hands, and what a taken-over
intake can put in front of them. tests/realistic/ci_upload_e2e.py does it with the real registry and real Docker."""
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

import test_intake as t
from test_intake import SHA, blob, image, intake

import outbox



class Box(t.TestAutodeploySide):
    for _name in [n for n in dir(t.TestAutodeploySide) if n.startswith("test_")]:
        locals()[_name] = None

    def setUp(self):
        super().setUp()
        self.st = self.tmp / "state"

    def deliver(self, **kw):
        self.text, self.blobs = image(**kw)
        s, out = self.upload_all(self.text, self.blobs)
        self.sent = s["missing"]
        self.digest = out["digest"]
        return self.look()[0]

    def box(self) -> Path:
        return outbox.box_of(self.st, "app", self.digest)

    def put_in_box(self, **kw) -> str:
        """Another image's files where the delivered one's are: what the intake can do at any moment."""
        text, blobs = image(**kw)
        for d, b in blobs.items():
            (self.box() / "blobs" / d.split(":")[1]).write_bytes(b)
        return text

    def refused(self, entry) -> str:
        with self.assertRaises(self.ad.AutodeployError) as e:
            self.bring(entry)
        return str(e.exception)


class Store(Box):
    def test_root_brings_it_in_and_makes_room(self):
        entry = self.deliver()
        self.assertEqual(self.reg.manifests, {})
        ref, named = self.bring(entry)
        self.assertEqual((ref, named), (f"{intake.REGISTRY}/app@{self.digest}", SHA))
        self.assertEqual(self.reg.get_manifest("app", f"ci-{SHA[:12]}")[0], self.text.encode())
        self.assertFalse(self.box().exists())
        self.assertTrue(self.st.joinpath("delivered", "app").is_dir())
        # the intake is told which layers there are, and asks the next build for its config alone
        self.assertEqual(intake.known("app", self.feed), {blob(b)[0] for b in list(self.blobs.values())[1:]})
        entry = self.deliver(labels={**json.loads(list(self.blobs.values())[0])["config"]["Labels"], "x": "y"})
        self.assertEqual(self.sent, [next(iter(self.blobs))])
        self.reg.pushed.clear()
        self.bring(entry)
        self.assertEqual(self.reg.pushed, self.sent)

    def test_brought_in_twice_is_the_same(self):
        entry = self.deliver()
        first = self.bring(entry)
        self.reg.pushed.clear()
        self.assertEqual(self.bring(entry), first)                      # a retry: from the registry
        self.assertEqual(self.reg.pushed, [])

    def test_nothing_enters_the_registry_before_the_image_is_judged(self):
        entry = self.deliver()
        with self.assertRaises(self.ad.AutodeployError):
            self.bring(entry, tree="c" * 40)
        with self.assertRaises(self.ad.AutodeployError):
            self.bring({**entry, "token": t.token(key=t.OTHER)})
        self.assertEqual((self.reg.manifests, self.reg.blobs), ({}, {}))
        self.assertTrue(self.box().exists())

    def test_a_layer_changed_after_the_intake_checked_it(self):
        entry = self.deliver()
        layer = self.box() / "blobs" / blob(list(self.blobs.values())[1])[0].split(":")[1]
        good = layer.read_bytes()
        layer.write_bytes(b"x" * len(good))
        self.assertIn("the registry refuses it", self.refused(entry))
        layer.write_bytes(good + b"x")
        self.assertIn("bytes long", self.refused(entry))
        self.assertEqual(self.reg.manifests, {})
        layer.write_bytes(good)
        self.assertTrue(self.bring(entry))

    def test_another_image_in_its_place(self):
        entry = self.deliver()
        f = self.box() / "session.json"
        good = f.read_text()
        f.write_text(json.dumps({**json.loads(good), "manifest": self.put_in_box(layers=(b"the attacker's",))}))
        self.assertIn("not on this server any more", self.refused(entry))
        f.write_text(good)
        config = self.box() / "blobs" / json.loads(self.text)["config"]["digest"].split(":")[1]
        config.write_bytes(config.read_bytes() + b" ")                  # still says what root wants to read in it
        self.assertIn("not the one its manifest names", self.refused(entry))
        self.assertEqual((self.reg.manifests, self.reg.blobs), ({}, {}))

    def test_an_image_that_names_another_commit(self):
        entry = self.deliver()
        labels = {**json.loads(list(self.blobs.values())[0])["config"]["Labels"], "org.opencontainers.image.revision": "c" * 40}
        first = self.box()
        text = self.put_in_box(labels=labels)
        self.digest = blob(text.encode())[0]
        (first / "session.json").write_text(json.dumps({"manifest": text}))
        first.rename(self.box())
        self.assertIn("image names commit cccccccccccc", self.refused({**entry, "digest": self.digest}))
        self.assertEqual(self.reg.manifests, {})

    def test_the_registry_says_what_it_stored(self):
        entry = self.deliver()
        with mock.patch.object(self.reg, "put_manifest", return_value="sha256:" + "0" * 64):
            self.assertIn("the registry stored sha256:0000", self.refused(entry))
        self.assertTrue(self.box().exists())

    def test_no_link_of_the_intakes_is_followed(self):
        secret = self.tmp / "secret"
        for what in ("session.json", "config", "layer", "blobs", "box", "app"):
            entry = self.deliver()
            config, layer = [d.split(":")[1] for d in list(self.blobs)[:2]]
            box = self.box()
            at = {"session.json": box / "session.json", "config": box / "blobs" / config, "layer": box / "blobs" / layer,
                  "blobs": box / "blobs", "box": box, "app": box.parent}[what]
            shutil.rmtree(secret, ignore_errors=True) if secret.is_dir() else secret.unlink(missing_ok=True)
            at.rename(secret)                                           # the right bytes, behind a link
            at.symlink_to(secret)
            there = sorted(secret.rglob("*"))
            with self.subTest(what):
                self.refused(entry)
                self.assertEqual(self.reg.manifests, {})
                outbox.drop(self.st, "app", self.digest)
                self.assertTrue(secret.exists())                        # nor removed through
                self.assertEqual(sorted(secret.rglob("*")), there)
            at.unlink(missing_ok=True)
            shutil.rmtree(self.st / "delivered" / "app", ignore_errors=True)
            self.reg.blobs.clear()

    def test_a_pipe_does_not_hold_root(self):
        entry = self.deliver()
        f = self.box() / "session.json"
        f.unlink()
        os.mkfifo(f)
        self.assertIn("not on this server any more", self.refused(entry))

    def test_a_record_that_is_not_one(self):
        entry = self.deliver()
        f = self.box() / "session.json"
        meta = json.loads(f.read_text())
        for why, text in {"empty": "", "a list": "[]", "no manifest": "{}", "a number": '{"manifest": 1}',
                          "another image": json.dumps({"manifest": image(layers=(b"other",))[0]}),
                          "deep": '{"manifest": ' + "[" * 100_000}.items():
            f.write_text(text)
            with self.subTest(why):
                self.assertIn("not on this server any more", self.refused(entry))
        f.write_text(json.dumps({**meta, "missing": 7, "size": "x"}))   # what else it says is not used
        self.assertTrue(self.bring(entry))


class Waits(Box):
    """An upload that cannot be deployed now is waited for: a failed release would stay failed after the job ran again."""

    def test_its_files_went(self):
        self.deliver()
        self.assertEqual(self.look()[2:], ("", ""))
        shutil.rmtree(self.box())
        entry, _, state, why = self.look()
        self.assertEqual((entry, state), (None, "waiting-for-build"))
        self.assertIn("run the job in GitHub Actions again", why)
        self.deliver()                                                  # the same commit, delivered again
        self.assertTrue(self.bring(self.look()[0]))
        shutil.rmtree(self.box(), ignore_errors=True)
        self.assertEqual(self.look()[2], "")                            # in the registry now

    def test_a_layer_it_counted_on_went_from_the_registry(self):
        self.bring(self.deliver())
        shared = blob(list(self.blobs.values())[1])[0]
        self.deliver(layers=(b"layer-one" * 1000, b"a new one"))
        self.assertNotIn(shared, self.sent)
        self.assertEqual(self.look()[2], "")
        del self.reg.blobs[("app", shared)]                             # image-gc, or a registry that was made anew
        _, _, state, why = self.look()
        self.assertEqual((state, shared[:19] in why), ("waiting-for-build", True))
        self.assertNotIn(shared, intake.known("app", self.feed))
        self.deliver(layers=(b"layer-one" * 1000, b"a new one"))
        self.assertIn(shared, self.sent)                                # the job's next run sends it
        self.assertTrue(self.bring(self.look()[0]))

    def test_a_registry_that_does_not_answer(self):
        self.deliver()
        for e in (ConnectionRefusedError(111, "refused"), TimeoutError(), intake.Refused(502, "HTTP 500")):
            with self.subTest(repr(e)), mock.patch.object(self.reg, "get_manifest", side_effect=e):
                self.assertEqual(self.look()[2], "waiting-for-build")
        self.assertEqual(self.look()[2], "")


class Told(Box):
    """The feed's list of the layers an app has: for the intake to skip, never more than the registry holds."""

    def test_the_newest_images_and_what_the_collection_left(self):
        for n in range(outbox.IMAGES_KNOWN + 2):
            self.bring(self.deliver(layers=(b"base", b"%d" % n)))
        images = outbox._known(self.feed, "app")
        self.assertEqual(len(images), outbox.IMAGES_KNOWN)
        self.assertEqual(images[0]["digest"], self.digest)
        self.assertEqual(oct((self.feed / "known" / "app.json").stat().st_mode & 0o777), "0o640")
        self.assertEqual(outbox.refresh(self.feed, self.reg), 0)
        del self.reg.blobs[("app", blob(b"2")[0])]
        self.assertEqual(outbox.refresh(self.feed, self.reg), 1)
        self.assertNotIn(blob(b"2")[0], intake.known("app", self.feed))
        self.assertIn(blob(b"base")[0], intake.known("app", self.feed))
        self.reg.blobs.clear()
        outbox.refresh(self.feed, self.reg)
        self.assertEqual(intake.known("app", self.feed), set())
        self.assertEqual(outbox.refresh(self.feed, self.reg), 0)

    def test_the_same_image_does_not_write_again(self):
        self.bring(self.deliver())
        f = self.feed / "known" / "app.json"
        os.utime(f, (1, 1))
        self.bring(self.look()[0])
        self.assertEqual(f.stat().st_mtime, 1)

    def test_a_torn_list_is_written_anew(self):
        f = self.feed / "known" / "app.json"
        for text in ("{", "[]", '{"images": 3}', '{"images": [1, {"digest": 2}]}'):
            f.write_text(text)
            self.assertEqual(intake.known("app", self.feed), set())
            outbox.stored(self.feed, "app", "sha256:" + "1" * 64, json.loads(image()[0]))
            self.assertEqual(len(intake.known("app", self.feed)), 2, text)

    def test_what_uploads_count_on_is_kept_from_the_collection(self):
        import imagegc
        self.bring(self.deliver())
        base = blob(list(self.blobs.values())[1])[0]
        self.deliver(layers=(b"layer-one" * 1000, b"new"))
        now = t.time.time()
        with mock.patch.object(imagegc.time, "time", lambda: now + 2 * intake.SESSION_TTL):
            self.assertEqual(imagegc.session_blobs(None, None, self.st), {base})  # delivered, not taken yet: CI is slow
        os.utime(self.box(), (1, 1))
        self.it._sweep()
        self.assertEqual(imagegc.session_blobs(None, None, self.st), set())
        c, app, _ = self.it.identify(f"Bearer {t.token()}")
        s = self.it.begin(c, app, {"manifest": self.text})
        self.assertEqual(len(outbox.held(self.st)), 1)
        self.assertEqual(imagegc.session_blobs(None, None, self.st), {base})      # on its way
        with mock.patch.object(imagegc.time, "time", lambda: 9e12):
            self.assertEqual(imagegc.session_blobs(None, None, self.st), set())   # and given up
        self.assertTrue(s["missing"])


if __name__ == "__main__":
    unittest.main()
