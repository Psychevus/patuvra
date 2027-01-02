"""Known faults in the images that run (pctl/imagescan.py; W-F-SUPPLY, R15-50). Docker and the registry are stood in for; what the scanner answers is
the form that Trivy 0.77.0 gave for this template."""
import contextlib
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import builder  # noqa: E402
import dockerguard  # noqa: E402
import images  # noqa: E402
import imagescan as S  # noqa: E402
import pctl  # noqa: E402

T0 = datetime.datetime(2026, 12, 30, 3, 0, tzinfo=datetime.timezone.utc)
BAD = "CVE-2025-68121"


def said(*rows, knows=(("/in/image.tar (alpine 3.23.2)", "os-pkgs", "alpine"),)):
    return "\n".join(json.dumps(x) for x in [["", *k] for k in knows] + list(rows)) + "\n"


CRITICAL = [BAD, "stdlib", "v1.24.6", "1.24.13, 1.25.7", "CRITICAL", "usr/local/bin/gosu"]
HIGH = ["CVE-2026-107494", "libssl3", "3.5.9-r0", "3.5.10-r0", "HIGH", "/in/image.tar (alpine 3.23.2)"]
NO_FIX = ["CVE-2020-1", "libz", "1.3", "", "CRITICAL", "/in/image.tar (alpine 3.23.2)"]


def layer_of(files, extra=()):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as t:
        for name, body in files.items():
            m = tarfile.TarInfo(name)
            m.size, m.mode = len(body), 0o600
            t.addfile(m, io.BytesIO(body))
        for m in extra:
            t.addfile(m)
    return raw.getvalue()


LIST = {"trivy.db": b"faults", "metadata.json": b'{"Version":2,"UpdatedAt":"2026-12-29T18:31:02.1Z"}'}


class Registry:
    def __init__(self, body=None):
        self.body, self.asked, self.down = body or layer_of(LIST), [], set()

    def manifest(self):
        return {"layers": [{"mediaType": S.LAYER, "digest": "sha256:" + hashlib.sha256(self.body).hexdigest(), "size": len(self.body)}]}

    def __call__(self, req, timeout=0):
        host, path = req.full_url.removeprefix("https://").split("/v2/", 1)
        self.asked.append((host, path))
        if host in self.down:
            raise urllib.error.HTTPError(req.full_url, 503, "no", {}, None)
        r = io.BytesIO(json.dumps(self.manifest()).encode() if "/manifests/" in path else self.body)
        r.headers = {}
        return r


class Docker:
    """`docker` as far as a scan asks for it."""

    def __init__(self):
        self.running, self.answers, self.asked, self.seen, self.size, self.two = {}, {}, [], [], 1000, False

    def app(self, cid, image, **labels):
        self.running[cid] = {"Image": image, "Config": {"Image": f"name-of-{image}", "Labels": {k.replace("_", "."): v for k, v in labels.items()}}}

    def __call__(self, cmd, **kw):
        self.asked.append(cmd)
        out, code, err = "", 0, ""
        if cmd[1] == "ps":
            out = "\n".join([*self.running, "gone"])
        elif cmd[1] == "inspect":
            code, out = (0, json.dumps([self.running[cmd[2]]])) if cmd[2] in self.running else (1, "")
        elif cmd[1:3] == ["image", "inspect"]:
            out = str(self.size)
        elif cmd[1] == "save":
            self.two = self.two or Path(cmd[3]).exists()              # docker writes beside it and renames: both would take room
            Path(cmd[3]).write_text(cmd[4])
        elif cmd[1] == "run":
            mounts = [cmd[i + 1].split(":") for i, x in enumerate(cmd) if x == "-v"]
            self.seen.append({to: Path(src) for src, to, _ in mounts})
            for src, _, _ in mounts:                                 # Trivy is nobody: what it is given has to be readable by everybody
                for f in [Path(src), *Path(src).rglob("*")]:
                    if f.stat().st_mode & (0o005 if f.is_dir() else 0o004) != (0o005 if f.is_dir() else 0o004):
                        code, err = 1, f"open {f}: permission denied"
            image = Path(self.seen[-1]["/in/image.tar"]).read_text()
            a = self.answers.get(image, said())
            if isinstance(a, BaseException):
                raise a
            if not code:
                code, out, err = a if isinstance(a, tuple) else (0, a, "")
        return subprocess.CompletedProcess(cmd, code, out, err)

    def said(self, cmd, home):
        r = self(cmd)
        return r.returncode, r.stdout, r.stderr

    def scans(self):
        return [c for c in self.asked if c[1] == "run"]


class Case(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.home, self.docker, self.reg, self.events = self.t / "scan", Docker(), Registry(), []
        self.ctx = SimpleNamespace(state=self.t / "paas", run=self.t / "run", conf_path=self.t / "none", conf_was=None, p={"image_scan": True}, event=lambda n, **k: self.events.append((n, k)))
        self.free = SimpleNamespace(free=200 << 30)
        self.addCleanup(os.umask, os.umask(0o077))                    # what root's pctl has in a unit
        for m in (mock.patch.object(pctl, "run", self.docker), mock.patch.object(S, "_said", self.docker.said), mock.patch.object(S.rootledger, "mirror_dir", lambda ctx: self.t / "ledger"),
                  mock.patch.object(S.rootledger, "make_ledger", lambda ctx: (self.t / "ledger").mkdir(exist_ok=True)), mock.patch.object(images, "PAUSE", 0.0),
                  mock.patch.object(S.shutil, "disk_usage", lambda p: self.free), mock.patch.object(builder, "mem_available_mb", lambda: self.mb)):
            m.start()
            self.addCleanup(m.stop)
        self.mb = 4000
        self.docker.app("c1", "sha256:shop", paas_app="shop", paas_env="production")
        self.docker.app("c2", "sha256:shop", paas_app="shop", paas_env="preview")
        self.docker.app("c3", "sha256:pg", **{"paas_service-name": "main"})
        self.docker.app("c4", "sha256:edge", paas_platform="true")
        self.docker.app("c5", "sha256:other")
        self.docker.answers["sha256:shop"] = said(CRITICAL, HIGH, NO_FIX)

    def scan(self, at=T0, app=None):
        return S.run(pctl, self.ctx, app, self.home, lambda: S.newest(self.reg, lambda host: True), lambda: at)

    def found(self, at=T0):
        return S.findings(pctl, self.ctx, lambda: at)


class Running(Case):
    def test_every_image_of_the_platform_is_looked_at_once_and_says_who_runs_it(self):
        d = self.scan()
        self.assertEqual({i: r["used_by"] for i, r in d["images"].items()},
                         {"sha256:shop": ["shop/preview", "shop/production"], "sha256:pg": ["service main"], "sha256:edge": ["platform"]})
        self.assertEqual(len(self.docker.scans()), 3)
        self.assertEqual((d.get("error"), d["done"], d["list"]["of"]), (None, "2026-12-30T03:00:00Z", "2026-12-29T18:31:02Z"))
        self.assertEqual([r.get("error") for r in d["images"].values()], [None] * 3)
        self.assertEqual(self.events[-1], ("images.scanned", {"images": 3, "failed": 0, "critical": 1}))
        self.assertFalse(self.docker.two)
        self.assertEqual(sorted(f.name for f in self.home.iterdir()), [".lock"])                   # 2 GB are not left lying
        self.assertEqual(json.loads((self.t / "paas" / S.SHOWN).read_text())["images"], d["images"])         # Bridge's copy

    def test_the_scanner_is_given_nothing_to_do_harm_with(self):
        self.scan()
        c = self.docker.scans()[0]
        said_ = " ".join(c[:c.index(S.SCANNER)])
        for want in ("--network none", "--read-only", "--user 65534:65534", "--cap-drop ALL", "--security-opt no-new-privileges", "--memory 512m", "--memory-swap 512m",
                     "--pids-limit 128", "--log-driver none"):
            self.assertIn(want, said_)
        self.assertTrue(all(c[i + 1].endswith(":ro") for i, x in enumerate(c) if x == "-v"))
        self.assertEqual({c[i + 1].split(":")[1] for i, x in enumerate(c) if x == "-v"}, {"/cache", "/in/image.tar"})
        self.assertRegex(S.SCANNER, r"@sha256:[0-9a-f]{64}\Z")
        self.assertNotIn("docker.sock", " ".join(c))
        for want in ("--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-version-check"):
            self.assertIn(want, c)

    def test_an_image_is_looked_at_again_only_with_a_newer_list(self):
        self.scan()
        self.docker.asked.clear()
        self.reg.asked.clear()
        self.scan(T0 + datetime.timedelta(days=1))
        self.assertEqual((self.docker.scans(), [a for a in self.reg.asked if "/blobs/" in a[1]]), ([], []))      # and 160 MB are not fetched for nothing
        self.docker.app("c6", "sha256:new", paas_app="new", paas_env="production")
        self.assertEqual(len(self.scan()["images"]), 4)
        self.assertEqual(len(self.docker.scans()), 1)
        self.reg.body = layer_of({**LIST, "trivy.db": b"more faults"})
        self.scan()
        self.assertEqual(len(self.docker.scans()), 1 + 4)
        with mock.patch.object(S, "SCANNER", "another@sha256:" + "0" * 64):
            self.scan()
        self.assertEqual(len(self.docker.scans()), 1 + 4 + 4)

    def test_an_image_that_no_longer_runs_is_no_longer_reported(self):
        self.scan()
        del self.docker.running["c1"], self.docker.running["c2"]
        self.assertNotIn("sha256:shop", self.scan()["images"])
        self.assertEqual(self.found(), [])

    def test_one_image_that_cannot_be_looked_at_does_not_hide_the_others_and_is_said(self):
        for bad, why in (((137, "", ""), "out of its memory"), ((1, "", "FATAL no such thing"), "FATAL no such thing"), (subprocess.TimeoutExpired("docker", 1), "15 minutes"),
                         ("Trivy is happy\n", "something else"), ('["CVE-1"]\n', "something else"), ("7\n", "something else"), ("[" * 200_000 + "\n", "something else"), (pctl.PctlError("docker save: no space"), "no space")):
            with self.subTest(why):
                self.docker.answers["sha256:pg"] = bad
                d = self.scan()
                self.assertIn(why, d["images"]["sha256:pg"]["error"])
                self.assertEqual(d["images"]["sha256:shop"]["counts"]["CRITICAL"], 2)
                self.assertEqual(self.docker.asked[-1][:3], ["docker", "rm", "-f"])         # the container goes, whatever became of it
                self.assertFalse((self.home / "image.tar").exists())
                self.assertIn("could not be looked at", " ".join(f["title"] for f in self.found()))
                self.assertIn("not looked at: ", S.words(d))
        self.docker.answers["sha256:pg"] = said()
        self.assertIsNone(self.scan()["images"]["sha256:pg"].get("error"))                 # it is tried again, with the same list
        self.assertNotIn("could not be looked at", str(self.found()))
        self.docker.answers["sha256:pg"] = (1, "", "a newer scanner cannot read this one")
        with mock.patch.object(S, "SCANNER", "another@sha256:" + "0" * 64):
            self.assertIn("newer scanner", self.scan()["images"]["sha256:pg"]["error"])
        self.docker.answers["sha256:pg"] = said()                                          # the release went back: its own scanner asks again
        self.assertIsNone(self.scan()["images"]["sha256:pg"].get("error"))

    def test_without_room_nothing_is_begun_and_the_last_result_stays(self):
        self.scan()
        before = json.loads((self.t / "ledger" / S.RECORD).read_text())
        self.reg.asked.clear()
        self.docker.asked.clear()
        for free, mb, why in ((4 << 30, 4000, "free on the disk"), (200 << 30, 700, "MB of memory are free")):
            self.free.free, self.mb = free, mb
            d = self.scan(T0 + datetime.timedelta(days=1))
            self.assertIn(why, d["error"])
            self.assertEqual((d["images"], d["done"]), (before["images"], before["done"]))
            self.assertEqual((self.reg.asked, self.docker.scans()), ([], []))
            self.assertIn("were not looked at", " ".join(f["title"] for f in self.found()))
            self.assertIn(why, S.words(d))
        self.free.free, self.mb = 200 << 30, 4000
        self.assertNotIn("error", self.scan())

    def test_the_largest_image_counts_for_the_room(self):
        self.free.free = 8 << 30
        self.assertNotIn("error", self.scan())
        self.docker.size = 3 << 30
        self.assertIn("free on the disk", self.scan()["error"])

    def test_an_app_alone(self):
        d = self.scan(app="shop")
        self.assertEqual((list(d["images"]), len(self.docker.scans()), d.get("done")), (["sha256:shop"], 1, None))      # not a whole run: the timer still has its own to do
        self.assertTrue(S.due(pctl, self.ctx, lambda: T0))
        self.assertIn(BAD, S.words(d, "shop"))

    def test_two_at_once_are_refused(self):
        self.scan()
        with pctl.flocked(self.home / ".lock"), self.assertRaises(BlockingIOError):
            self.scan()


class Answer(unittest.TestCase):
    def test_a_scanner_that_never_stops_talking_does_not_fill_the_memory(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(S, "OUT_MAX", 1 << 16):
            for where in ("1", "2"):
                code, out, err = S._said(["sh", "-c", f"exec yes >&{where}"], Path(t))
                self.assertNotEqual(code, 0)
                self.assertLessEqual(len(out) + len(err), (1 << 16) + 300)
            self.assertEqual(S._said(["sh", "-c", "echo one; echo two >&2; exit 3"], Path(t)), (3, "one\n", "two"))
            with mock.patch.object(S, "_said", lambda cmd, home: (0, "x" * (1 << 16), "")), self.assertRaisesRegex(S.ScanError, "more than is read"):
                S.look(SimpleNamespace(run=lambda *a, **k: (Path(t) / "image.tar").touch()), "i", Path(t), Path(t))

    def test_one_that_was_killed_a_moment_ago_is_waited_for(self):
        """R15-123, with all that Docker says behind the name: a part of it is kept."""
        said = (f'docker: Error response from daemon: Conflict. The container name "/{S.NAME}" is already in use by container "{"ab" * 32}". You have to remove (or rename) '
                "that container to be able to reuse that name.\n\nRun 'docker run --help' for more information")
        got, real = [["sh", "-c", 'echo "$0" >&2; exit 125', said]] * 2 + [["echo", "{}"]], S._said

        def run(cmd, **_kw):
            (Path(t) / "image.tar").touch()
            return subprocess.CompletedProcess(cmd, int(cmd[1] == "inspect"), "", "")
        with tempfile.TemporaryDirectory() as t, mock.patch.object(S, "_said", lambda cmd, home: real(got.pop(0), home)), mock.patch.object(S.making.time, "sleep"), \
                mock.patch.object(S, "reduce", lambda out: out.strip()):
            self.assertEqual(S.look(SimpleNamespace(run=run), "i", Path(t), Path(t)), "{}")


class TheList(Case):
    def test_the_second_place_is_asked_when_the_first_does_not_answer(self):
        self.reg.down = {"mirror.gcr.io"}
        self.assertNotIn("error", self.scan())
        self.assertIn("ghcr.io", {h for h, _ in self.reg.asked})
        self.reg.down.add("ghcr.io")
        self.assertRegex(self.scan()["error"], "could not be fetched.*mirror.gcr.io.*ghcr.io")

    def test_what_is_not_the_list_of_its_digest_is_not_used(self):
        good = self.reg.manifest()
        self.reg.manifest = lambda: good
        self.reg.body = layer_of({**LIST, "trivy.db": b"none of these is a fault"})
        self.assertIn("error", d := self.scan())
        self.assertEqual((self.docker.scans(), d.get("images")), ([], None))

    def test_only_its_two_files_are_taken_from_the_archive(self):
        link = tarfile.TarInfo("trivy.db")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/shadow"
        (self.t / "a").write_bytes(layer_of({"../../out": b"x", "/etc/out": b"x", "other": b"x", **LIST}, [link]))
        S.unpack(self.t / "a", self.t / "c" / "db")
        self.assertEqual({f.name: (f.read_bytes(), f.is_symlink()) for f in (self.t / "c" / "db").iterdir()}, {n: (b, False) for n, b in LIST.items()})
        self.assertFalse(list(self.t.rglob("out")))
        (self.t / "b").write_bytes(layer_of({"metadata.json": LIST["metadata.json"]}, [link]))
        with self.assertRaisesRegex(S.ScanError, "without trivy.db"):
            S.unpack(self.t / "b", self.t / "d" / "db")

    def test_a_list_larger_than_the_disk_has_room_for_is_not_written(self):
        (self.t / "a").write_bytes(layer_of(LIST))
        self.free.free = 1 << 30
        with self.assertRaisesRegex(S.ScanError, "room"):
            S.unpack(self.t / "a", self.t / "c" / "db")

    def test_java_archives_do_not_end_the_scan(self):
        (self.t / "j").mkdir()
        S._java(self.t / "j" / "java-db")
        with contextlib.closing(sqlite3.connect(self.t / "j" / "java-db" / "trivy-java.db")) as c:
            self.assertEqual(c.execute("select a.group_id, a.artifact_id, i.version from indices i join artifacts a on a.id = i.artifact_id where i.sha1 = ?", (b"x",)).fetchall(), [])
        self.assertEqual(json.loads((self.t / "j" / "java-db" / "metadata.json").read_text())["Version"], 1)


class Meaning(Case):
    def test_what_the_scanner_said_is_counted_and_the_worst_comes_first(self):
        d = S.reduce(said(HIGH, NO_FIX, CRITICAL, CRITICAL, [*HIGH[:4], "STRANGE", HIGH[5]][:1] + ["x", "1", "", "STRANGE", "y"]))
        self.assertEqual(d["counts"], {"CRITICAL": 2, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 1})
        self.assertEqual(d["with_a_fix"]["CRITICAL"], 1)
        self.assertEqual([w["id"] for w in d["worst"]][:3], [BAD, "CVE-2020-1", "CVE-2026-107494"])        # with a fix before without
        self.assertEqual(d["knows"], [{"where": "alpine 3.23.2", "kind": "alpine"}])
        many = S.reduce(said(*[[f"CVE-2026-{n:05}", "p", "1", "2", "LOW", "x"] for n in range(S.WORST + 9)], CRITICAL))
        self.assertEqual((len(many["worst"]), many["worst"][0]["id"], many["counts"]["LOW"]), (S.WORST, BAD, S.WORST + 9))

    def test_an_image_in_which_nothing_is_known_is_not_called_clean(self):
        self.docker.answers["sha256:shop"] = "\n"
        text = S.words(self.scan())
        self.assertIn("nothing in it that the scanner knows: that says nothing about it", text)
        self.assertIn("nothing known", text)                                                # the edge's: its packages were read

    def test_the_doctor_names_critical_ones_with_a_fix(self):
        self.docker.answers["sha256:pg"] = self.docker.answers["sha256:edge"] = said(CRITICAL)
        self.scan()
        f = self.found()
        self.assertEqual([(x["severity"], x.get("subject")) for x in f][:2], [("high", "shop/preview"), ("high", "shop/production")])
        self.assertIn(f"{BAD} in stdlib v1.24.6 (fixed in 1.24.13, 1.25.7)", str(f[1]))
        self.assertNotIn("CVE-2020-1 ", str(f))                                             # nothing can be done about it yet
        self.assertNotIn("CVE-2026-107494", str(f))
        self.assertEqual((len(f), f[2]["severity"]), (3, "medium"))
        self.assertIn("service main", str(f[2]))
        self.ctx.p = {}
        self.assertEqual(self.found(), [])                                                  # it was switched off

    def test_an_accepted_one_is_silent_until_its_end(self):
        self.scan()
        S.accept(pctl, self.ctx, BAD, "the program is never run", 30, "anna", lambda: T0)
        self.assertEqual(self.found(), [])
        self.assertIn("accepted until 2027-01-29: CVE-2025-68121 by anna: the program is never run", S.words(S.load(pctl, self.ctx)))
        self.assertIn(BAD, str(self.found(T0 + datetime.timedelta(days=30, seconds=1))))
        self.scan()
        self.assertEqual(self.found(), [])                                                  # a scan does not forget it
        self.assertEqual(self.events[1][0], "images.fault_accepted")
        for fault, reason, days in ((BAD, " ", 30), (BAD, "x", 0), (BAD, "x", 366), ("all of them", "x", 3), ("", "x", 3)):
            with self.assertRaises(pctl.PctlError):
                S.accept(pctl, self.ctx, fault, reason, days, "anna", lambda: T0)

    def test_what_is_accepted_while_a_scan_runs_is_kept(self):
        self.scan()
        real = S.look

        def look(*a):                                                               # a scan of ten images takes half an hour
            S.accept(pctl, self.ctx, BAD, "the program is never run", 30, "anna", lambda: T0)
            return real(*a)
        self.reg.body = layer_of({**LIST, "trivy.db": b"more faults"})
        with mock.patch.object(S, "look", look):
            self.scan(T0 + datetime.timedelta(days=1))
        self.assertEqual(list(S.load(pctl, self.ctx)["accepted"]), [BAD])
        self.assertEqual(self.found(), [])

    def test_nothing_can_be_accepted_before_a_scan(self):
        with self.assertRaisesRegex(pctl.PctlError, "scan --now"):
            S.accept(pctl, self.ctx, BAD, "x", 3, "anna")

    def test_a_scan_that_has_not_been_for_days_is_said(self):
        self.docker.answers.clear()
        self.scan()
        self.assertEqual(self.found(T0 + datetime.timedelta(days=6)), [])
        self.assertIn("the last time was 2026-12-30", str(self.found(T0 + datetime.timedelta(days=7))))

    def test_a_damaged_record_is_not_an_empty_one(self):
        self.scan()
        (self.t / "ledger" / S.RECORD).write_text("{")
        self.assertIn("cannot be read", S.load(pctl, self.ctx)["error"])
        self.assertIn("cannot be read", str(self.found()))
        self.assertEqual(len(self.scan()["images"]), 3)                                     # and the next run writes a whole one

    def test_the_timer(self):
        at = lambda h: lambda: T0 + datetime.timedelta(hours=h)  # noqa: E731
        self.assertTrue(S.due(pctl, self.ctx, at(0)))
        self.scan()
        self.assertEqual([S.due(pctl, self.ctx, at(h)) for h in (1, 20, 21)], [False, False, True])
        self.ctx.p = {}
        self.assertFalse(S.due(pctl, self.ctx, at(99)))
        unit = (ROOT / "host/systemd/paas-image-gc.service").read_text()
        self.assertRegex(unit, r"(?m)^ExecStart=/usr/local/sbin/pctl image-gc --apply$")
        self.assertRegex(unit, r"(?m)^ExecStart=-/usr/local/sbin/pctl scan --timer$")       # what it finds does not make the clean-up a failed one
        self.assertIs(pctl.DEFAULT_CONF["platform"]["image_scan"], False)


class Guard(unittest.TestCase):
    """The Docker guard lets root's own scan mount what lies in its directory, to read it, and nobody else."""
    CACHE = "/var/lib/paas-scan/cache"

    def policy(self, uid=0, **running):
        p = dockerguard.Policy(["/run/paas/secrets"], lambda kind, name: running or None)
        p.peer_uid = uid
        p.lstat = lambda path: SimpleNamespace(st_mode=0o120777 if path.endswith("link") else 0o040755)
        return p

    def make(self, p, **host):
        return p.check("POST", "/containers/create", {}, {"Image": "x", "HostConfig": host})

    def test_root_may_read_it_and_nobody_may_write_it(self):
        self.make(self.policy(), Binds=[f"{self.CACHE}:/cache:ro"])
        self.make(self.policy(), Mounts=[{"Type": "bind", "Source": self.CACHE, "Target": "/cache", "ReadOnly": True}])
        for uid, src, how in ((0, self.CACHE, ":/c"), (0, self.CACHE, ":/c:rw"), (0, self.CACHE, ":/c:ro,rshared"), (996, self.CACHE, ":/c:ro"), (None, self.CACHE, ":/c:ro"),
                              (0, "/var/lib/paas-scan", ":/c:ro"), (0, "/var/lib/paas-scan/../paas", ":/c:ro"), (0, "/var/lib/paas-scanner/x", ":/c:ro"),
                              (0, "/var/lib/paas-scan/link", ":/c:ro"), (0, "/etc", ":/c:ro")):
            with self.subTest(f"{uid} {src}{how}"), self.assertRaisesRegex(dockerguard.Denied, "may not be mounted"):
                self.make(self.policy(uid), Binds=[src + how])
        for m in ({"ReadOnly": False}, {}):
            with self.assertRaisesRegex(dockerguard.Denied, "may not be mounted"):
                self.make(self.policy(), Mounts=[{"Type": "bind", "Source": self.CACHE, "Target": "/cache", **m}])

    def test_nor_does_anybody_else_reach_into_the_container_that_has_it(self):
        c = {"Id": "a" * 64, "HostConfig": {}, "Mounts": [{"Type": "bind", "Source": self.CACHE, "RW": False}]}
        self.policy(**c).target("paas-scan", "attach")
        with self.assertRaisesRegex(dockerguard.Denied, "outside the policy"):
            self.policy(996, **c).target("paas-scan", "attach")
        c["Mounts"][0]["RW"] = True
        with self.assertRaisesRegex(dockerguard.Denied, "outside the policy"):
            self.policy(**c).target("paas-scan", "attach")


class Release(unittest.TestCase):
    def test_the_scanner_is_in_the_bill_of_materials(self):
        sys.path.insert(0, str(ROOT / "tools/release"))
        import sbom
        found = [c for c in sbom.components(ROOT) if (c.get("hashes") or [{}])[0].get("content") == S.SCANNER.partition("@sha256:")[2]]
        self.assertEqual([c["name"] for c in found], ["docker.io/aquasec/trivy"])
        self.assertEqual({p["value"] for p in found[0]["properties"] if p["name"].endswith("role")}, {"image scanner"})


if __name__ == "__main__":
    unittest.main()
