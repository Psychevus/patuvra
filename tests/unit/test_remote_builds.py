"""Builds on another machine (buildaway.py, buildserve.py): both ends as two processes with a pipe between them, where ssh would be."""
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_builder import COMMIT, PAAS, SERVER, TREE, FakeRegistry, ad, bd, ctx_in, job, oci_archive, pctl  # noqa: E402

import buildaway  # noqa: E402
import buildserve  # noqa: E402
import machine  # noqa: E402

KEY = "ssh-ed25519 " + "A" * 68
WHO = "0123456789ab"

# What stands where ssh does: the other machine, with its own directories and a builder that does what the test says.
OTHER = '''\
#!%(python)s
import sys, os, time, types, json, subprocess
sys.path.insert(0, %(unit)r)
from pathlib import Path
from test_builder import bd, ctx_in, pctl, oci_archive
import buildserve, machine
top = Path(%(top)r)
(top / "argv").write_text(json.dumps(sys.argv))
does = json.loads((top / "does").read_text())
if does.get("dead"):
    sys.stderr.write("ssh: connect to host builder.example port 22: Connection refused\\n")
    raise SystemExit(255)
ctx = ctx_in(top)
ctx.event = lambda *a, **k: open(top / "events", "a").write(json.dumps([a, k]) + "\\n")
def build(ctx, P, job, src, img, log, timeout, step):
    (top / "job").write_text(json.dumps(job))
    (top / "source").write_bytes(src.read_bytes())
    (top / "source.mode").write_text(oct(src.stat().st_mode & 0o777))
    log.write(b"#1 building\\n"); log.flush()
    if does.get("waits"):
        (top / "started").write_text(str(os.getpid()))
        for _ in range(600):
            time.sleep(0.05)
            if (top / "stopped").exists():
                raise bd.BuildError("the build container exited with 137")
    if does.get("dies"):
        os._exit(1)
    step("container", time.time() - 2, "the Dockerfile build")
    if does.get("fails"):
        log.write(b"ERROR: failed to solve: process \\"/bin/sh -c npm ci\\" did not complete successfully: exit code: 1\\n")
        raise bd.BuildError("the build container exited with 1")
    if does.get("late"):
        raise subprocess.TimeoutExpired("docker", 1)
    img.write_bytes(oci_archive(**does.get("image", {}))[0])
    if does.get("cut"):
        buildserve.shutil.copyfileobj = lambda a, b, n: (b.write(a.read(200)), b.flush(), os._exit(1))
    step("build", time.time() - 3, "bringing the image in")
bd._container_build = build
bd.isolation = lambda ctx: "container"
bd.ready = lambda *a: does.get("unready", "")
bd.not_now = lambda *a: does.get("lacks")
if does.get("full"):
    bd.disk_reserve = lambda ctx: 1 << 60
bd.ctr_stop = lambda: (top / "stopped").write_text("x")
bd.tidy_caches = lambda *a, **k: (top / "tidied").write_text("x")
machine.platform = lambda: does.get("platform", "linux/amd64")
raise SystemExit(buildserve.serve(pctl, ctx, %(who)r))
'''


class NoSystemd:
    """subprocess, except that nothing of this machine's systemd is started."""
    def __getattr__(self, name):
        return getattr(subprocess, name)

    def run(self, argv, *a, **k):
        return subprocess.CompletedProcess(argv, 0) if argv[0] == "systemctl" else subprocess.run(argv, *a, **k)


class Two(unittest.TestCase):
    """This server in self.ctx, the build machine below self.other."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top = Path(t.name)
        self.other = self.top / "other"
        self.other.mkdir()
        self.events = []
        self.ctx = ctx_in(self.top / "here")
        self.ctx.p["age_identity"] = str(self.top / "etc/keys/host.agekey")
        self.ctx.event = lambda *a, **k: self.events.append((a, k))
        self.ctx.state.mkdir(parents=True)
        (self.top / "bin").mkdir()
        (self.top / "bin/ssh").write_text(OTHER % {"python": sys.executable, "unit": str(Path(__file__).parent), "top": str(self.other), "who": WHO})
        (self.top / "bin/ssh").chmod(0o755)
        self.does()
        self.conf()
        self.registry = FakeRegistry()
        import intake
        for p in (mock.patch.dict(os.environ, {"PATH": f"{self.top / 'bin'}:{os.environ['PATH']}"}),
                  mock.patch.object(machine, "platform", lambda: "linux/amd64"), mock.patch.object(bd, "source_tar", self.source),
                  mock.patch.object(bd.leftout, "of", lambda *a: []), mock.patch.object(intake, "Registry", lambda *a: self.registry),
                  mock.patch.object(bd, "ctr_stop", lambda: self.fail("a container of this server was touched")),
                  mock.patch.object(bd, "vm_stop", lambda *a, **k: None), mock.patch.object(bd, "subprocess", NoSystemd()), mock.patch.object(bd, "kick_worker", lambda: None)):
            p.start()
            self.addCleanup(p.stop)

    def does(self, **what):
        (self.other / "does").write_text(json.dumps(what))

    def conf(self, **over):
        c = buildaway.conf_path(self.ctx)
        c.parent.mkdir(parents=True, exist_ok=True)
        c.write_text(json.dumps({"host": "builder.example", "port": 2222, "fingerprint": "SHA256:x", **over}))

    def source(self, ctx, app, job, dest):
        with tarfile.open(dest, "w") as tf:
            ti = tarfile.TarInfo("src/Dockerfile")
            ti.size = 12
            tf.addfile(ti, io.BytesIO(b"FROM scratch"))

    def said(self, name):
        return (self.other / name).read_text()

    def build(self, j=None, **cfg):
        return bd.build(pctl, self.ctx, j or job(**cfg), away=bd.elsewhere(self.ctx))


class ABuildThere(Two):
    def test_the_image_of_the_other_machine_is_taken_in_here(self):
        rec = self.build()
        self.assertEqual((rec["state"], rec["on"], rec["isolation"]), ("ok", "builder.example", "container"), rec)
        self.assertEqual(rec["digest"], oci_archive()[1])
        self.assertIn(("shop", rec["digest"]), self.registry.manifests)
        self.assertEqual((rec["steps"]["container"], rec["steps"]["build"]), (2.0, 3.0))
        log = Path(rec["log"]).read_text()
        self.assertIn("on builder.example", log.splitlines()[0])
        self.assertIn("#1 building", log)
        self.assertEqual(bd.records(self.ctx, "shop")[0]["on"], "builder.example")
        self.assertEqual(sorted(x.name for x in bd.Paths(self.ctx).tmp.iterdir()), [])
        self.assertFalse((bd.Paths(self.ctx).root / buildaway.LINK).exists())

    def test_the_link_is_pinned_and_takes_nothing_of_the_account(self):
        self.build()
        argv = json.loads(self.said("argv"))
        k = str(buildaway.key_dir(self.ctx))
        self.assertEqual(argv[-1], "root@builder.example")
        for o in ("StrictHostKeyChecking=yes", f"UserKnownHostsFile={k}/known_hosts", "GlobalKnownHostsFile=/dev/null", "BatchMode=yes", "IdentitiesOnly=yes"):
            self.assertIn(o, argv)
        self.assertEqual((argv[argv.index("-F") + 1], argv[argv.index("-i") + 1], argv[argv.index("-p") + 1]), ("/dev/null", f"{k}/id_ed25519", "2222"))

    def test_the_other_machine_learns_what_it_needs_and_no_more(self):
        self.build(repo="git@github.com:Acme/private.git", envs=["production", "staging"])
        got = json.loads(self.said("job"))
        self.assertEqual(set(got["cfg"]), {"dockerfile", "context", "check_target", "build_env", "source_url"})
        self.assertNotIn("private", self.said("job"))
        self.assertNotIn("staging", self.said("job"))
        self.assertEqual((got["commit"], got["tree"], got["served"], got["minutes"]), (COMMIT, TREE, WHO, 30))

    def test_the_line_that_is_sent_names_no_repository_and_no_environment(self):
        sent = json.dumps(buildaway.wire({**job(repo="git@github.com:Acme/private.git", git={"key": "deploy"}, envs=["staging"]), "subject": "secret plans"}, 30))
        for word in ("private", "deploy", "staging", "secret plans"):
            self.assertNotIn(word, sent)

    def test_this_server_needs_no_memory_for_it(self):
        with mock.patch.object(bd, "mem_available_mb", lambda: 0):
            self.assertEqual(self.build()["state"], "ok")
            self.assertIsNone(bd.not_now(pctl, self.ctx, bd.Paths(self.ctx), buildaway.conf(self.ctx)))

    def test_build_variables_travel_in_the_source_and_nowhere_else(self):
        with mock.patch.object(ad, "build_env_of", lambda *a: {"env": {"NEXT_PUBLIC_KEY": "se cret"}}):
            rec = self.build(build_env=True)
        self.assertEqual(rec["state"], "ok", rec)
        with tarfile.open(self.other / "source") as tf:
            self.assertEqual(tf.extractfile("buildenv").read(), b"NEXT_PUBLIC_KEY='se cret'\n")
            self.assertEqual(tf.getmember("buildenv").mode, 0o600)
        self.assertEqual(self.said("source.mode"), "0o600")
        self.assertNotIn("se cret", self.said("job") + Path(rec["log"]).read_text())
        self.assertIn("build variables: NEXT_PUBLIC_KEY", Path(rec["log"]).read_text())

    def test_nothing_of_it_stays_there_but_its_cache(self):
        self.build()
        P = bd.Paths(ctx_in(self.other))
        self.assertEqual(sorted(x.name for x in P.tmp.iterdir()), [])
        self.assertTrue((self.other / "tidied").exists())
        self.assertEqual(list(bd.served(P)), [json.loads(self.said("job"))["app"]])
        ev = json.loads(self.said("events"))
        self.assertEqual((ev[0][0], ev[1]["who"], ev[1]["state"]), ("build.served", WHO, "ok"))

    def test_an_image_that_is_not_the_one_asked_for_is_not_taken(self):
        for image, word in (({"labels": {"paas.tree": "b" * 40}}, "tree"), ({"corrupt": True}, "digest")):
            with self.subTest(word):
                self.does(image=image)
                self.registry = FakeRegistry()
                rec = self.build()
                self.assertEqual(rec["state"], "failed")
                self.assertIn(word, rec["detail"])


class WhatGoesWrong(Two):
    def test_a_build_that_fails_there_fails_here_with_its_reason(self):
        self.does(fails=True)
        rec = self.build()
        self.assertEqual((rec["state"], rec["phase"]), ("failed", "the Dockerfile build"))
        self.assertIn("npm ci", rec["detail"])

    def test_a_build_that_takes_too_long_there(self):
        self.does(late=True)
        self.assertIn("longer than 30 minutes", self.build()["detail"])

    def test_it_is_not_there_so_the_push_waits(self):
        self.does(dead=True)
        self.queue()
        out = bd.work(pctl, self.ctx)
        self.assertEqual(out["built"], [])
        self.assertIn("Connection refused", out["waiting"])
        self.assertIn("Connection refused", bd.queued(self.ctx, "shop")["note"])
        self.assertIn("builder.example", json.loads((self.ctx.state / bd.HELD).read_text())["why"])
        self.assertEqual(bd.records(self.ctx, "shop"), [])
        self.does()
        self.assertEqual(bd.work(pctl, self.ctx)["built"][0]["state"], "ok")
        self.assertIsNone(bd.queued(self.ctx, "shop"))

    def test_it_has_no_room_or_is_not_ready_so_the_push_waits(self):
        self.queue()
        for does, word in (({"lacks": ["a", "b", "a build needs 6144 MiB of free memory"]}, "6144 MiB"), ({"unready": "KVM is missing"}, "KVM")):
            self.does(**does)
            self.assertIn(word, bd.work(pctl, self.ctx)["waiting"])
        with bd.worker_lock(bd.Paths(ctx_in(self.other)), wait=False):
            self.does()
            self.assertIn("another build runs there", bd.work(pctl, self.ctx)["waiting"])
        self.assertIsNone(bd.queued(self.ctx, "shop").get("started"))

    def test_an_image_that_is_cut_off_on_its_way_is_a_lost_connection(self):
        self.does(cut=True)
        rec = self.build()
        self.assertEqual((rec["state"], rec["tries"]), ("waiting", 1), rec)

    def test_an_image_too_large_for_this_disk_is_not_brought_in(self):
        real = os.fstatvfs
        with mock.patch.object(buildaway.os, "fstatvfs", lambda fd: types.SimpleNamespace(f_bavail=1, f_frsize=4096) if real(fd) else None):
            rec = self.build()
        self.assertEqual(rec["state"], "failed")
        self.assertIn("no room for it", rec["detail"])

    def test_a_source_too_large_for_that_disk_waits_there(self):
        self.does(full=True)
        rec = self.build()
        self.assertEqual((rec["state"], rec["tries"]), ("waiting", 0))
        self.assertIn("no room for a source", rec["detail"])
        self.assertFalse(Path(rec["log"]).exists())

    def test_a_machine_that_is_lost_in_the_middle_is_tried_again_three_times(self):
        self.does(dies=True)
        self.queue()
        for n in (1, 2):
            self.assertIn("lost while it built", bd.work(pctl, self.ctx)["waiting"])
            self.assertEqual(bd.queued(self.ctx, "shop")["tries"], n)
            self.assertEqual(bd.records(self.ctx, "shop"), [])
        out = bd.work(pctl, self.ctx)
        self.assertEqual(out["built"][0]["state"], "failed")
        self.assertIn("3 times", out["built"][0]["detail"])
        self.assertIsNone(bd.queued(self.ctx, "shop"))

    def test_a_newer_push_is_not_undone_by_the_one_that_was_lost(self):
        self.does(dies=True)
        self.queue()
        real = bd.build

        def build(*a, **k):
            self.queue("d" * 40)
            return real(*a, **k)
        with mock.patch.object(bd, "build", build):
            bd.work(pctl, self.ctx)
        self.assertEqual(bd.queued(self.ctx, "shop")["commit"], "d" * 40)

    def test_another_processor_is_refused_not_built(self):
        self.does(platform="linux/arm64")
        rec = self.build()
        self.assertEqual(rec["state"], "failed")
        self.assertIn("linux/arm64", rec["detail"])
        self.assertFalse((self.other / "job").exists())

    def test_who_asks_is_told_which_machine(self):
        cfg = ad.validate("shop", SERVER, PAAS)
        self.assertIn("for a build on builder.example", bd.lookup(self.ctx, "shop", cfg, COMMIT, TREE, registry=self.registry)[2])
        buildaway.conf_path(self.ctx).unlink()
        self.assertIn("for a build on this server", bd.lookup(self.ctx, "shop", cfg, COMMIT, TREE, registry=self.registry)[2])

    def test_a_server_without_kvm_can_launch_from_a_repository_with_it(self):
        import onboarding
        self.assertEqual(onboarding.server_builds(self.ctx)["on"], "builder.example")
        self.assertTrue(onboarding.server_builds(self.ctx)["ok"])

    def test_an_export_says_who_gets_the_source(self):
        import export
        self.assertIn("builder.example", export._builds_line(pctl, self.ctx))
        buildaway.conf_path(self.ctx).unlink()
        self.assertIn("none to another machine", export._builds_line(pctl, self.ctx))

    def test_settings_that_cannot_be_read_do_not_bring_the_builds_back_here(self):
        buildaway.conf_path(self.ctx).write_text("{")
        self.queue()
        with mock.patch.object(bd, "build", lambda *a, **k: self.fail("built")), mock.patch.object(bd, "setup", lambda *a, **k: self.fail("set up")):
            out = bd.work(pctl, self.ctx)
        self.assertIn("pctl build remote", out["waiting"])
        self.assertIn("pctl build remote", bd.human(bd.status(pctl, self.ctx, [])))

    def test_stopped_here_it_ends_there(self):
        self.does(waits=True)
        import threading
        done = []
        t = threading.Thread(target=lambda: done.append(self.build()))
        t.start()
        self.until(lambda: (self.other / "started").exists())
        self.until(lambda: (bd.Paths(self.ctx).root / buildaway.LINK).exists())
        with mock.patch.object(bd, "ctr_stop", lambda: None):
            bd.stop(self.ctx)
        t.join(20)
        self.assertEqual(done[0]["state"], "failed")
        self.assertIn("pctl build stop", done[0]["detail"])

    def test_a_server_that_went_silent_keeps_nobody_waiting(self):
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        os.write(w, b"abc")
        with os.fdopen(r, "rb", buffering=0) as f, mock.patch.object(buildserve, "SILENCE", 0.05):
            self.assertFalse(buildserve._taken(buildserve.Pipe(f.fileno(), None, None), io.BytesIO(), 10))

    def test_the_other_side_stops_when_nobody_waits_any_more(self):
        self.does(waits=True)
        p = self.connected()
        self.until(lambda: (self.other / "started").exists())
        p.stdin.close()
        self.until(lambda: (self.other / "stopped").exists(), 10)
        self.until(lambda: (self.other / "events").exists())
        self.assertEqual(json.loads(self.said("events"))[1]["state"], "given up")
        self.assertEqual(p.stdout.read(), b"")

    def test_a_source_that_ends_early_is_not_built(self):
        p = self.connected(size=100)
        p.stdin.write(b"x" * 10)
        p.stdin.close()
        self.assertEqual(p.wait(20), 1)
        self.assertFalse((self.other / "job").exists())
        self.assertEqual(list(bd.Paths(ctx_in(self.other)).tmp.iterdir()), [])

    def connected(self, size=4):
        p = subprocess.Popen([str(self.top / "bin/ssh")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: [f.close() for f in (p.stdin, p.stdout)])
        self.addCleanup(p.wait)
        p.stdin.write(json.dumps({"v": 1, "do": "build", "platform": "linux/amd64", "size": size, "job": buildaway.wire(job(), 30)}).encode() + b"\n")
        p.stdin.flush()
        self.assertTrue(json.loads(p.stdout.readline())["go"])
        if size == 4:
            p.stdin.write(b"data")
            p.stdin.flush()
        return p

    def until(self, ok, seconds=20):
        end = time.time() + seconds
        while not ok():
            self.assertLess(time.time(), end)
            time.sleep(0.02)

    def queue(self, commit=COMMIT):
        bd.request(self.ctx, "shop", ad.validate("shop", SERVER, PAAS), commit, TREE)


class TheJobThatWasSent(unittest.TestCase):
    """The build machine takes nothing of a job on trust: paths, names and numbers of it end in commands there."""
    def test_what_a_server_sends_is_taken(self):
        got = buildserve.checked(json.loads(json.dumps(buildaway.wire({**job(check_target="test", context="web", build_env=True), "recipe": {"label": "x"}}, 45))), WHO)
        self.assertEqual((got["minutes"], got["recipe"], got["cfg"]["context"], got["cfg"]["check_target"], got["cfg"]["build_env"]), (45, True, "web", "test", True))
        self.assertEqual(buildserve.checked(buildaway.wire({**job(), "app": "shop--pr-12"[:4]}, 30), WHO)["cfg"]["context"], ".")

    def test_what_is_none_is_refused(self):
        good = buildaway.wire(job(), 30)
        bad = [None, [], {}, {**good, "cfg": None}, {**good, "app": "../x"}, {**good, "app": "a--b"}, {**good, "app": 3}, {**good, "commit": "HEAD"}, {**good, "commit": "c" * 41},
               {**good, "tree": None}, {**good, "minutes": 0}, {**good, "minutes": 100000}, {**good, "minutes": True}, {**good, "minutes": "30"}]
        bad += [{**good, "cfg": {**good["cfg"], **over}} for over in ({"dockerfile": "../Dockerfile"}, {"dockerfile": "/etc/passwd"}, {"dockerfile": "x;id"},
                {"context": "a/../../b"}, {"context": None}, {"check_target": "-x"}, {"check_target": ["a"]}, {"source_url": "https://x/\n"}, {"source_url": None}, {"source_url": "x" * 501})]
        for j in bad:
            with self.subTest(job=j), self.assertRaises(ValueError):
                buildserve.checked(j, WHO)

    def test_each_app_of_each_server_has_a_cache_of_its_own(self):
        name = lambda who, app: buildserve.checked({**buildaway.wire(job(), 30), "app": app}, who)["app"]      # noqa: E731
        long = "a" * 40
        got = {name(w, a) for w in ("1" * 12, "2" * 12) for a in ("shop", "shop2", long)}
        self.assertEqual(len(got), 6)
        for n in got:
            self.assertTrue(pctl.NAME_RE.match(n) or bd.QUEUE_RE.match(n), n)
            self.assertNotEqual(n, "shop")


class CachesOfOthers(unittest.TestCase):
    def test_a_cache_of_a_served_app_is_not_one_of_an_app_that_is_gone(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = ctx_in(Path(t))
            P = bd.Paths(ctx)
            bd.leftovers(P)
            buildserve._remember(P, "shop-0123456789ab", WHO)
            old = {**bd.served(P), "old-0123456789ab": {"from": WHO, "t": time.time() - 100 * 86400}}
            bd._write(P.root / bd.SERVED, old)
            buildserve._remember(P, "web-0123456789ab", WHO)
            self.assertEqual(sorted(bd.served(P)), ["shop-0123456789ab", "web-0123456789ab"])
            rows = [{"name": n, "app": n, "bytes": 1, "used": time.time()} for n in ("shop-0123456789ab", "mine", "gone")]
            here = types.SimpleNamespace(**vars(ctx), repo=None)
            with mock.patch.object(bd, "caches", lambda c: {"caches": rows, "unread": []}):
                got = bd.cache_plan(types.SimpleNamespace(list_apps=lambda r: ["mine"], PctlError=pctl.PctlError), here)
            self.assertEqual([c["app"] for c in got["remove"] if c["rule"] == "gone"], ["gone"])


class Pairing(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top = Path(t.name)
        self.ctx = ctx_in(self.top)
        self.ctx.p["age_identity"] = str(self.top / "etc/keys/host.agekey")
        self.events = []
        self.ctx.event = lambda *a, **k: self.events.append((a[0], k))
        self.host = "SHA256:real"
        self.p = types.SimpleNamespace(run=self.run_, write_atomic=pctl.write_atomic, iso=lambda: "now")
        self.auth = self.top / "ssh/authorized_keys"

    def run_(self, argv, input=None, check=True):
        out = ""
        if argv[0] == "ssh-keyscan":
            out = "# builder.example:22 SSH-2.0\nbuilder.example ssh-ed25519 AAAA\n" if self.host else ""
        elif argv[:2] == ["ssh-keygen", "-lf"]:
            out = f"256 {self.host} builder.example (ED25519)\n"
        elif argv[0] == "ssh-keygen":
            key = Path(argv[-1])
            key.write_text("private")
            Path(f"{key}.pub").write_text(KEY + " paas-build-for\n")
        return subprocess.CompletedProcess(argv, 0, out, "")

    def test_first_the_command_for_the_other_machine_then_with_its_fingerprint_the_builds_go_there(self):
        r = buildserve.remote(self.p, self.ctx, "builder.example", 22)
        self.assertIn(f"pctl build accept --key '{KEY} paas-build-for' --from ", r["on_the_other"])
        self.assertIsNone(buildaway.conf(self.ctx))
        with mock.patch.object(buildaway, "hello", lambda c, a: {"version": "0.28.0", "isolation": "vm", "platform": "linux/amd64", "memory_mb": 6144}):
            with self.assertRaisesRegex(bd.BuildError, "another machine"):
                buildserve.remote(self.p, self.ctx, "builder.example", 22, "SHA256:other")
            self.assertIsNone(buildaway.conf(self.ctx))
            r = buildserve.remote(self.p, self.ctx, "builder.example", 22, "SHA256:real")
        self.assertEqual((r["state"], r["isolation"]), ("used", "vm"))
        self.assertEqual(buildaway.conf(self.ctx), {"host": "builder.example", "port": 22, "fingerprint": "SHA256:real"})
        self.assertEqual((buildaway.key_dir(self.ctx) / "known_hosts").read_text(), "builder.example ssh-ed25519 AAAA\n")
        self.assertEqual(buildaway.conf_path(self.ctx).stat().st_mode & 0o777, 0o644)
        self.assertTrue(buildserve.off(self.ctx)["was"])
        self.assertIsNone(buildaway.conf(self.ctx))

    def test_a_machine_that_cannot_build_is_not_switched_over_to(self):
        def no(c, a):
            raise buildaway.Away("this machine cannot build: no KVM")
        with mock.patch.object(buildaway, "hello", no), self.assertRaises(buildaway.Away):
            buildserve.remote(self.p, self.ctx, "builder.example", 22, "SHA256:real")
        self.assertIsNone(buildaway.conf(self.ctx))

    def test_a_host_name_is_no_option_of_ssh(self):
        for host in ("-oProxyCommand=id", "a b", "x;id", ""):
            with self.subTest(host=host), self.assertRaises(bd.BuildError):
                buildserve.remote(self.p, self.ctx, host, 22)
        with self.assertRaises(bd.BuildError):
            buildserve.remote(self.p, self.ctx, "builder.example", 70000)
        self.host = None
        with self.assertRaisesRegex(bd.BuildError, "did not answer"):
            buildserve.remote(self.p, self.ctx, "builder.example", 22)

    def accept(self, key=KEY, src="10.0.0.5", why=""):
        with mock.patch.object(bd, "ready", lambda *a: why), mock.patch.object(bd, "isolation", lambda c: "vm"):
            return buildserve.accept(self.p, self.ctx, key, src, authorized=self.auth, log=lambda s: None)

    def test_the_key_may_start_one_command_from_one_address(self):
        self.auth.parent.mkdir()
        self.auth.write_text("ssh-ed25519 OWNER me\n")
        r = self.accept()
        lines = self.auth.read_text().splitlines()
        self.assertEqual(lines[0], "ssh-ed25519 OWNER me")
        self.assertEqual(lines[1], f'restrict,from="10.0.0.5",command="/usr/local/sbin/pctl build serve {r["who"]}" {KEY} paas-build-for')
        self.assertEqual(r["host_key_fingerprint"], "SHA256:real")
        self.accept(src="10.0.0.6")                                      # again, from another address: the line is replaced
        self.assertEqual(self.auth.read_text().count(KEY), 1)
        self.assertIn('from="10.0.0.6"', self.auth.read_text())
        self.assertEqual(self.auth.stat().st_mode & 0o777, 0o600)
        self.assertEqual(buildserve.refuse(self.p, self.ctx, self.auth), {"removed": 1})
        self.assertEqual(self.auth.read_text(), "ssh-ed25519 OWNER me\n")

    def test_the_command_line_takes_an_address_and_only_an_admin(self):
        import cmd_apps
        said = []
        args = lambda *a: pctl.build_parser().parse_args(["build", *a])      # noqa: E731
        with mock.patch.object(cmd_apps, "pctl", pctl), mock.patch.object(ad, "configs", lambda *a: []), mock.patch.object(buildserve, "remote", lambda m, c, host, port, fp: {
                "host": host, "port": port, "fingerprint": "SHA256:x", "state": "not used yet", "on_the_other": "there", "then": "here"}):
            cmd_apps.cmd_build(self.ctx, args("remote", "192.0.2.7", "--port", "2222"), lambda r, text=None: said.append((r, text)), "admin", "root")
            self.assertEqual((said[0][0]["host"], said[0][0]["port"]), ("192.0.2.7", 2222))
            self.assertIn("On 192.0.2.7", said[0][1])
            for a in (("remote", "192.0.2.7"), ("remote", "--off"), ("remote",), ("accept", "--off"), ("serve", WHO)):
                with self.subTest(a=a), self.assertRaisesRegex(pctl.PctlError, "admin role"):
                    cmd_apps.cmd_build(self.ctx, args(*a), lambda *x: None, "deploy", "someone")

    def test_what_is_no_key_or_no_address_is_not_written(self):
        for key, src in (("ssh-rsa AAAA", "10.0.0.5"), (KEY + '\ncommand="id" ' + KEY, "10.0.0.5"), (KEY, '*"'), (KEY, "a b"), ("", "10.0.0.5")):
            with self.subTest(key=key, src=src), self.assertRaises(bd.BuildError):
                self.accept(key, src)
        with self.assertRaisesRegex(bd.BuildError, "no KVM"):
            self.accept(why="no KVM")
        self.assertFalse(self.auth.exists())


if __name__ == "__main__":
    unittest.main()
