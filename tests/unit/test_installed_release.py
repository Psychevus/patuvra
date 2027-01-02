"""An installed release is a directory of its own (host/releases.sh), changing to another one is one rename, and what is
damaged or failed afterwards is said (pctl/installed.py). The state says which releases may read it (pctl/stateformat.py).
Up to 0.25 the installer wrote its modules one by one over the ones that ran (UPG-01, UPG-06, UPG-18 of the reassessment).
Run: python3 -m unittest discover -s tests/unit -v"""
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
import installed  # noqa: E402
import stateformat  # noqa: E402


class Releases(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.t = Path(self.tmp.name)
        self.lib, self.sbin, self.share = self.t / "lib", self.t / "sbin", self.t / "share"
        self.sbin.mkdir()

    def src(self, version, **files):
        d = self.t / f"src-{version}-{len(list(self.t.iterdir()))}"
        files = {"pctl/pctl.py": f'VERSION = "{version}"\n', "pctl/entry.py": f"print({version!r})\n",
                 "console/app.js": "//\n", "host/bootstrap.sh": "#!/bin/sh\n", "README.md": "not part of it\n", **files}
        for f, text in files.items():
            (d / f).parent.mkdir(parents=True, exist_ok=True)
            (d / f).write_text(text)
        (d / "host/bootstrap.sh").chmod(0o755)
        return d

    def sh(self, script, ok=True, **env):
        r = subprocess.run(["bash", "-c", f'set -euo pipefail\n. "{ROOT}/host/releases.sh"\n{script}'], capture_output=True, text=True,
                           env={**os.environ, "LIB": str(self.lib), "PAAS_SBIN": str(self.sbin), **env}, timeout=60)
        if ok:
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def stage(self, src):
        return self.sh(f'stage_release "{src}"').stdout.strip()

    def test_a_release_is_whole_and_named_by_what_is_in_it(self):
        rid = self.stage(self.src("1.0.0"))
        self.assertRegex(rid, r"^1\.0\.0-[0-9a-f]{12}$")
        d = self.lib / "releases" / rid
        self.assertEqual(sorted(p.name for p in d.iterdir()), ["MANIFEST", "console", "host", "pctl"])   # no README
        self.assertEqual((d / "host/bootstrap.sh").stat().st_mode & 0o777, 0o755)
        self.assertEqual((d / "pctl/pctl.py").stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.stage(self.src("1.0.0")), rid)                     # the same bytes are the same release
        self.assertNotEqual(self.stage(self.src("1.0.0", **{"console/app.js": "x"})), rid)
        self.assertEqual(self.stage(d), rid)                                     # from itself: nothing is copied
        self.assertEqual(self.sh(f'release_whole "{d}" && echo whole').stdout, "whole\n")
        self.assertEqual(installed.damage(d), [])
        self.assertFalse(self.lib.joinpath("current").exists())                 # nothing uses it yet

    def test_a_checkpoint_holds_every_release_without_what_python_makes_of_it(self):
        """R15-111: with three releases beside each other a checkpoint had grown to 22 MB, half of it bytecode, and fifty are kept."""
        rid = self.stage(self.src("1.0.0"))
        fake = self.t / "server"
        (fake / "usr/local").mkdir(parents=True)
        shutil.copytree(self.lib, fake / "usr/local/lib/patuvra", symlinks=True)
        self.assertTrue(list(fake.rglob("*.pyc")))
        line = next(x for x in (ROOT / "host/checkpoint.sh").read_text().splitlines() if "control-plane.tar.gz" in x and x.startswith("tar "))
        subprocess.run(["bash", "-c", line.replace("tar -C /", 'tar -C "$FAKE"', 1)], env={**os.environ, "FAKE": str(fake), "B": str(self.t)}, timeout=60)
        with tarfile.open(self.t / "control-plane.tar.gz") as t:
            names = t.getnames()
        self.assertIn(f"usr/local/lib/patuvra/releases/{rid}/pctl/entry.py", names)
        self.assertIn(f"usr/local/lib/patuvra/releases/{rid}/MANIFEST", names)
        self.assertEqual([n for n in names if "__pycache__" in n], [])

    def test_a_damaged_release_is_found_and_written_again_beside_it(self):
        src = self.src("1.0.0")
        rid = self.stage(src)
        d = self.lib / "releases" / rid
        for harm, says in ((lambda: (d / "console/app.js").write_text("other"), "console/app.js: changed or unreadable"),
                           (lambda: (d / "pctl/more.py").write_text(""), "pctl/more.py: not part of the release"),
                           (lambda: (d / "host/bootstrap.sh").unlink(), "host/bootstrap.sh: gone")):
            harm()
            self.assertIn(says, installed.damage(d))
            self.assertEqual(self.sh(f'release_whole "{d}"', ok=False).returncode, 1)
        again = self.stage(src)
        self.assertRegex(again, rf"^{rid}\.\d+$")                                # never over the one that may be running
        self.assertEqual(installed.damage(self.lib / "releases" / again), [])
        self.assertEqual(self.sh(f'release_whole "{self.lib}/releases/{again}" && echo whole').stdout, "whole\n")

    def test_a_full_disk_leaves_no_release(self):
        (self.t / "bin").mkdir()
        (self.t / "bin" / "sha256sum").write_text("#!/bin/sh\nexit 1\n")
        (self.t / "bin" / "sha256sum").chmod(0o755)
        r = self.sh(f'stage_release "{self.src("1.0.0")}"', ok=False, PATH=f"{self.t}/bin:{os.environ['PATH']}")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(list((self.lib / "releases").iterdir()), [])

    def test_no_link_and_no_device_comes_into_a_release(self):
        src = self.src("1.0.0")
        os.symlink("/etc/passwd", src / "console" / "x")
        r = self.sh(f'stage_release "{src}"', ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("neither a file nor a directory", r.stderr)
        self.assertFalse(self.lib.exists())

    def test_changing_to_another_one_is_one_step_for_every_command(self):
        a, b = self.stage(self.src("1.0.0")), self.stage(self.src("2.0.0"))
        first = self.sh(f"use_release {a}").stdout
        self.assertEqual(first, f"{a} runs, pctl, paas-console-front, paas-routewatch, paas-intake, paas-metrics-export, paas-logrelay, paas-names, paas-ports\n")
        self.assertEqual(self.sh(f"use_release {a}").stdout, "")                 # nothing to change: nothing said
        cmd = [sys.executable, "-I", str(self.sbin / "pctl")]
        seen, stop = set(), threading.Event()

        def run():
            while not stop.is_set():
                r = subprocess.run(cmd, capture_output=True, text=True)
                seen.add(r.stdout.strip() or r.stderr[-200:])
        threads = [threading.Thread(target=run) for _ in range(3)]
        for t in threads:
            t.start()
        self.sh(f"for i in 1 2 3 4 5 6 7 8 9 10; do use_release {b}; use_release {a}; done; use_release {b}")
        stop.set()
        for t in threads:
            t.join()
        self.assertLessEqual(seen, {"1.0.0", "2.0.0"})                           # one or the other, never neither
        self.assertEqual(self.sh("current_release").stdout.strip(), b)
        self.assertEqual(os.readlink(self.sbin / "pctl"), f"{self.lib}/current/pctl/entry.py")

    def test_what_is_no_release_is_not_used(self):
        a = self.stage(self.src("1.0.0"))
        self.sh(f"use_release {a}")
        self.assertNotEqual(self.sh("use_release 9.9.9-000000000000", ok=False).returncode, 0)
        self.assertEqual(self.sh("current_release").stdout.strip(), a)

    def test_the_two_before_stay_and_the_layout_of_025_goes(self):
        ids = []
        for n in range(1, 6):
            ids.append(self.stage(self.src(f"{n}.0.0")))
            self.sh(f"use_release {ids[-1]}")
            os.utime(self.lib / "releases" / ids[-1], (n * 1000, n * 1000))
        (self.lib / "pctl.py").write_text("old")                                 # 0.25: the modules in LIB itself
        (self.lib / "__pycache__").mkdir()
        (self.lib / "maintenance.sh").write_text("old")
        (self.share / "console").mkdir(parents=True)
        (self.share / "docs").mkdir()
        cache = self.t / "run" / "cache"                                         # what each had found (pctl/readmodels.py)
        cache.mkdir(parents=True)
        for name in ("signals", *(f"{k}-{i}" for k in ("drift", "svc_health_db-1") for i in ids)):
            (cache / f"{name}.json").write_text("{}")
        self.sh(f'forget_releases 2 "{self.share}"', PAAS_RUN=str(self.t / "run"))
        self.assertEqual(sorted(p.name for p in cache.iterdir()),
                         sorted(["signals.json", *(f"{k}-{i}.json" for k in ("drift", "svc_health_db-1") for i in ids[2:])]))
        self.assertEqual(sorted(p.name for p in (self.lib / "releases").iterdir()), ids[2:])
        self.assertEqual(sorted(p.name for p in self.lib.iterdir()), ["current", "releases"])
        self.assertEqual([p.name for p in self.share.iterdir()], ["docs"])       # the operators' copy stays

    def test_the_layout_of_025_stays_while_it_is_what_runs(self):
        self.stage(self.src("1.0.0"))
        (self.lib / "pctl.py").write_text("old")
        os.symlink(self.lib / "pctl.py", self.sbin / "pctl")
        self.sh(f'forget_releases 2 "{self.share}"', ok=False)
        self.assertTrue((self.lib / "pctl.py").exists())

    def test_this_repository_is_a_release_whose_commands_start(self):
        rid = self.stage(ROOT)
        self.sh(f"use_release {rid}")
        (self.t / "own.toml").write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\n')     # not this machine's /run/paas
        version = json.loads(subprocess.run([sys.executable, "-I", str(self.sbin / "pctl"), "--json", "version"], capture_output=True, text=True,
                                            timeout=60, env={**os.environ, "PAAS_CONF": str(self.t / "own.toml")}).stdout)["version"]
        self.assertTrue(rid.startswith(version + "-"))
        self.assertEqual(installed.damage(self.lib / "releases" / rid), [])      # running it wrote nothing into it
        self.assertEqual(installed.bytecode_stale(self.lib / "releases" / rid / "pctl"), [])
        # its answers are remembered under its own name, however it was started: through the link, or as a module of its tree
        named = "import sys; sys.path.insert(0, sys.argv[1]); import readmodels, pathlib, types; " \
                "print(readmodels.cache_file(types.SimpleNamespace(run=pathlib.Path('/r')), 'drift'))"
        for d in (self.lib / "current" / "pctl", self.lib / "releases" / rid / "pctl"):
            self.assertEqual(subprocess.run([sys.executable, "-I", "-B", "-c", named, str(d)], capture_output=True, text=True,
                                            timeout=60).stdout.strip(), f"/r/cache/drift-{rid}.json")


class Doctor(unittest.TestCase):
    def found(self, lib="/usr/local/lib/x/releases/1/pctl", failed="", bad=(), stale=(), jobs=(), why=None, kept=None):
        p = types.SimpleNamespace(LIB_DIR=Path(lib), cached=lambda ctx, k, ttl, f: (kept or {}).get(k) or f(),
                                  run=lambda a, **k: types.SimpleNamespace(stdout=failed, returncode=0))
        with mock.patch.object(installed, "damage", lambda root: list(bad)), \
                mock.patch.object(installed, "bytecode_stale", lambda *a, **k: list(stale)), \
                mock.patch.object(stateformat, "refusal", lambda *a: why):
            return {f["subject"] or f["title"]: f for f in installed.findings(p, None, list(jobs))}

    def test_a_quiet_server_says_nothing(self):
        self.assertEqual(self.found(), {})

    def test_a_dead_broker_is_high_and_named(self):
        f = self.found("/r/pctl", "paas-console-broker.service loaded failed failed Bridge\n"
                                  "paas-backup.service loaded failed failed Backup\n"
                                  "paas-release-gate-0260-r1.service loaded failed failed gate\n", jobs=["backup"])
        self.assertEqual(list(f), ["failed-units"])                              # the backup job has its own finding
        self.assertEqual(f["failed-units"]["severity"], "high")
        self.assertIn("paas-console-broker.service", str(f["failed-units"]))
        self.assertNotIn("paas-backup", str(f["failed-units"]))
        self.assertNotIn("gate", str(f["failed-units"]))
        self.assertEqual(self.found("/r/pctl", "paas-base-pull.service loaded failed failed x\n")["failed-units"]["severity"], "medium")

    def test_a_damaged_release_and_a_state_it_cannot_read(self):
        f = self.found(bad=["pctl/pctl.py: changed or unreadable"], why="format 9")
        self.assertEqual((f["installed-release"]["severity"], f["state-format"]["severity"]), ("high", "critical"))
        self.assertNotIn("installed-release", self.found("/home/x/repo/pctl", bad=["a: gone"]))       # a checkout

    def test_what_was_repaired_is_not_said_from_memory(self):
        self.assertEqual(self.found(kept={"installed_damage": ["pctl/pctl.py: changed or unreadable"]}), {})

    def test_the_broker_may_ask_which_units_failed_and_nothing_wider(self):
        import hostctl
        hostctl.check_systemctl(["systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "paas-*"])
        for bad in (["systemctl", "list-units", "--state=failed"], ["systemctl", "list-units", "*"],
                    ["systemctl", "show", "paas-*"], ["systemctl", "stop", "paas-*"], ["systemctl", "list-units", "--state=active", "paas-*"]):
            with self.assertRaises(hostctl.Refused, msg=bad):
                hostctl.check_systemctl(bad)


class StateFormat(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = f"{self.tmp.name}/upgrades/format.json"

    def put(self, text):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        Path(self.path).write_text(text)

    def test_a_server_without_the_record_is_format_one(self):
        self.assertIsNone(stateformat.refusal(self.path))
        self.assertEqual(stateformat.written(self.path), 1)

    def test_it_is_written_once_and_never_lowered(self):
        first = stateformat.record(self.path, "0.26.0")
        self.assertEqual((first["format"], first["min_reader"], first["version"]), (stateformat.FORMAT, stateformat.MIN_READER, "0.26.0"))
        at = os.stat(self.path).st_ino
        stateformat.record(self.path, "0.26.0")
        self.assertEqual(os.stat(self.path).st_ino, at)                          # nothing new: not written again
        self.put('{"format": 7, "min_reader": 6, "version": "9.0.0"}')
        kept = stateformat.record(self.path, "0.26.0")
        self.assertEqual((kept["format"], kept["min_reader"], kept["version"]), (7, 6, "9.0.0"))

    def test_what_a_newer_release_wrote_is_refused_with_its_name(self):
        self.put('{"format": 2, "min_reader": 2, "version": "0.31.0"}')
        why = stateformat.refusal(self.path)
        self.assertIn("written by 0.31.0", why)
        self.put('{"format": 2, "min_reader": 1, "version": "0.31.0"}')          # newer, and still readable
        self.assertIsNone(stateformat.refusal(self.path))

    def test_a_record_that_is_no_record_does_not_stop_the_platform(self):
        for text in ("", "[]", "{", '{"min_reader": "2"}', '{"min_reader": true}'):
            self.put(text)
            self.assertIsNone(stateformat.refusal(self.path), text)
        os.unlink(self.path)
        os.mkfifo(self.path)
        self.assertIsNone(stateformat.refusal(self.path))

    @asroot.needed("only root's pctl refuses a state of a later release")
    def test_root_s_commands_refuse_and_two_still_answer(self):
        import contextlib
        import io
        import pctl
        import cli
        cli.pctl = pctl
        self.put('{"format": 2, "min_reader": 2, "version": "0.31.0"}')
        real = stateformat.refusal
        with mock.patch.object(stateformat, "refusal", lambda *a: real(self.path)), \
                mock.patch.object(pctl, "Ctx", side_effect=RuntimeError("went on")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["reconcile"]), 78)
            self.assertIn("written by 0.31.0", err.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["version"]), 0)
            self.assertIn("0.", out.getvalue())
            with self.assertRaisesRegex(RuntimeError, "went on"):
                cli.main(["doctor"])

    def test_the_installer_s_way_in(self):
        d = f"{self.tmp.name}/upgrades"
        run = lambda *a: subprocess.run([sys.executable, "-I", str(ROOT / "pctl/stateformat.py"), *a], capture_output=True, text=True)  # noqa: E731
        self.assertEqual(run("record", d).returncode, 0)
        rec = json.loads(Path(self.path).read_text())
        self.assertRegex(rec["version"], r"^\d+\.\d+\.\d+")
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(run("check", d).returncode, 0)
        self.put('{"format": 99, "min_reader": 99}')
        self.assertEqual(run("check", d).returncode, 1)
        self.assertEqual(run("nonsense").returncode, 2)


if __name__ == "__main__":
    unittest.main()
