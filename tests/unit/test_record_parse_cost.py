"""What reading a planted record costs root (R11-13, B-EXHAUST).

The console broker writes the state tree, so a broker taken over can leave any file where root reads its records.
Up to 0.23's fix the readers were bounded in bytes (64 MiB) but not in what parsing made of them: a release history
of twenty million empty lines cost root 2.7 GB and 26 s (Ctx.history parses every line), the newest 200 events
1.2 GB (the whole file was split first), a 60 MiB JSON array of empty objects 1.4 GB (read_json). The watchdog,
reconcile, deploys and the doctor read these every minute, and root's timers have no memory limit.

Each case runs in a child with an address-space limit of 1 GiB and a time limit, plants the file, calls the reader
and reports its peak memory and time: on the old code the child runs out of memory or time.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import auditlog  # noqa: E402
import safefs  # noqa: E402

PRELUDE = textwrap.dedent('''
    import json, os, resource, sys, time
    sys.path.insert(0, sys.argv[1])
    from pathlib import Path
    import pctl, safefs
    t = Path(sys.argv[2])
    conf = t / "platform.toml"
    conf.write_text(f'[platform]\\nstate_dir = "{t}/state"\\nrun_dir = "{t}/run"\\nrepo_dir = "{t}/repo"\\n'
                    f'domain = "poc.test"\\nage_identity = "{t}/keys/host.agekey"\\n')
    ctx = pctl.Ctx(conf)
    env = ctx.env_dir("shop", "production")
    env.mkdir(parents=True, exist_ok=True)

    def plant(path, unit=b"{}\\n", size=63 << 20, head=b"", tail=b""):
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            f.write(head)
            chunk = unit * ((1 << 20) // len(unit))
            while f.tell() < size - len(chunk):
                f.write(chunk)
            f.write(tail)

    def measure(fn):
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        t0 = time.process_time()               # its own work: what else the machine does is not in it
        try:
            r, err = fn(), None
        except Exception as e:                 # what the reader raised is part of the answer
            r, err = None, type(e).__name__
        print(json.dumps({"seconds": round(time.process_time() - t0, 2), "error": err,
                          "added_mb": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // 1024,
                          "result": r}))
''')

LIMIT_AS = 1 << 30
SECONDS = 5.0
ADDED_MB = 150


def child(body: str, timeout: int = 60) -> dict:
    tmp = tempfile.mkdtemp()
    try:
        code = PRELUDE + textwrap.dedent(body)
        p = subprocess.run([sys.executable, "-c", code, str(ROOT / "pctl"), tmp], capture_output=True, text=True,
                           timeout=timeout, preexec_fn=lambda: __import__("resource").setrlimit(
                               __import__("resource").RLIMIT_AS, (LIMIT_AS, LIMIT_AS)))
        lines = [ln for ln in p.stdout.splitlines() if ln.startswith("{\"seconds\"")]
        if p.returncode or not lines:
            return {"failed": f"exit {p.returncode}: {(p.stderr or p.stdout)[-600:]}"}
        return json.loads(lines[-1])
    except subprocess.TimeoutExpired:
        return {"failed": f"more than {timeout} s"}
    finally:
        shutil.rmtree(tmp, True)


class PlantedRecords(unittest.TestCase):
    def cheap(self, r: dict) -> dict:
        self.assertNotIn("failed", r, r.get("failed"))
        self.assertLess(r["seconds"], SECONDS, r)
        self.assertLess(r["added_mb"], ADDED_MB, r)
        return r

    def test_a_planted_history_costs_its_newest_records_not_the_file(self):
        r = self.cheap(child('''
            plant(env / "history.jsonl")
            measure(lambda: len(ctx.history("shop", "production")))
        '''))
        self.assertIsNone(r["error"])
        self.assertLessEqual(r["result"], 100_000)

    def test_a_strict_reader_refuses_a_history_root_never_wrote(self):
        r = self.cheap(child('''
            plant(env / "history.jsonl")
            measure(lambda: len(ctx.history("shop", "production", strict=True)))
        '''))
        self.assertEqual(r["error"], "Unreadable")       # never taken for an empty history, never parsed whole

    def test_the_newest_events_cost_what_they_are(self):
        r = self.cheap(child('''
            plant(ctx.state / "events.jsonl", tail=b'{"ts": "2026-12-15T00:00:00Z", "event": "last"}\\n')
            measure(lambda: [e.get("event") for e in pctl.read_events(ctx, 200)][-1:])
        '''))
        self.assertEqual(r["result"], ["last"])

    def test_a_planted_json_array_is_not_parsed(self):
        r = self.cheap(child('''
            plant(env / "active.json", unit=b"{},", head=b"[", tail=b"{}]")
            measure(lambda: pctl.read_json(env / "active.json", "default"))
        '''))
        self.assertEqual(r["result"], "default")

    def test_the_ledger_planted_with_lines_is_unreadable_not_parsed(self):
        r = self.cheap(child('''
            import jobs
            plant(jobs.ledger_path(ctx, "shop", "production"))
            measure(lambda: len(jobs._lines(pctl, jobs.ledger_path(ctx, "shop", "production"))))
        '''))
        self.assertEqual(r["error"], "LedgerUnreadable")   # held for a person, as any unreadable ledger

    def test_rotation_reads_only_what_it_keeps(self):
        r = self.cheap(child('''
            f = env / "jobs" / "nightly.jsonl"
            plant(f)
            def go():
                pctl.rotate_history(f, max_bytes=512_000, keep_lines=500)
                return len(safefs.read_bounded(f).splitlines())
            measure(go)
        '''))
        self.assertLessEqual(r["result"], 500)

    def test_the_audit_export_reads_the_files_end(self):
        r = self.cheap(child('''
            import auditlog
            plant(ctx.state / "events.jsonl")
            plant(ctx.state / "events.jsonl.1")
            measure(lambda: len(auditlog.file_events(ctx.state)))
        '''))
        self.assertLessEqual(r["result"], 200_000)

    def test_a_services_backup_record_is_found_from_the_end(self):
        r = self.cheap(child('''
            import services
            d = services.state_dir(ctx) / "pg"
            plant(d / "backups.jsonl", size=4 << 20, tail=b'{"snapshot": "newest"}\\n')
            measure(lambda: services.last_backup_manifest(ctx, "pg"))
        '''))
        self.assertEqual(r["result"], {"snapshot": "newest"})


# JSON parsed straight from a file without the budget, and why that is not root's: each is (module, what it reads)
REVIEWED = {
    ("console.py", "path.read_text()"): "the GitHub sign-in state in the run tree, read by the broker itself (its own memory limit)",
    ("intake.py", "path.read_text()"): "the image intake's own files, as the unprivileged paas-intake and the feed root writes for it (three reads)",
    ("intel.py", 'safefs.read_text(root / "package.json")'): "a repository under analysis, in the broker's sandbox",
}
DIRECT = re.compile(r"json\.loads?\(\s*((?:safefs\.)?(?:read_text|read_bytes|read_bounded|ropen|open)\([^()]*(?:\([^()]*\))?[^()]*\)"
                    r"|[A-Za-z_][\w.]*\.read_(?:text|bytes)\(\))")


class NoUnbudgetedParse(unittest.TestCase):
    def test_every_json_file_root_parses_goes_through_a_budget(self):
        found = set()
        for f in sorted((ROOT / "pctl").glob("*.py")):
            if f.name == "safefs.py":
                continue
            for m in DIRECT.finditer(f.read_text()):
                found.add((f.name, m.group(1)))
        self.assertEqual(found - set(REVIEWED), set(), "parse these with safefs.load_json or pctl.read_json")
        self.assertEqual(set(REVIEWED) - found, set(), "no longer there: take them out of REVIEWED")

    # json.loads of anything that reads (a file, a socket, a tar member, a pipe) somewhere in its argument, however
    # it is written; each with why its cost is bounded or not root's
    READS = {"read_text", "read_bytes", "read_bounded", "read", "readline", "_read", "ropen", "extractfile", "_open"}
    NESTED = {
        "ask.py": {"e.read(65536)": "a provider's error, cut at 64 KiB, in the broker"},
        "access.py": {"r.read(1000000)": "an HTTPS answer cut at 1 MB"},
        "catalog.py": {"r.read(1 << 20)": "an HTTPS answer cut at 1 MiB"},
        "cmd_platform.py": {"sys.stdin.read(65536) or '{}'": "the operator's own input, 64 KiB"},
        "console.py": {"token_file(run_dir).read_text()": "the broker's own session tokens, read by the broker",
                       "path.read_text()": "the GitHub sign-in state, read by the broker itself",
                       "(ctx.run / 'onboarding' / f'{aid}.json').read_text()": "an onboarding record, read by the broker"},
        "dockerconf.py": {"Path(argv[1]).read_text(encoding='utf-8-sig')": "Docker's own settings, root's file, in the installer",
                          "f.read_text(encoding='utf-8')": "what Docker keeps of a container, in a directory that only root enters, in the installer",
                          "(f.parent / 'hostconfig.json').read_text(encoding='utf-8')": "the same"},
        "doors.py": {"r.read(4096)": "the connector's answer on loopback, cut at 4 KiB",
                     "r.read(65536)": "the same connector's list of its connections, cut at 64 KiB"},
        "images.py": {"r.read(1 << 20)": "a registry's answer cut at 1 MiB"},
        "intake.py": {"r.read(1024 * 1024)": "a registry's answer cut at 1 MiB, as paas-intake",
                      "path.read_text()": "the intake's own files, as paas-intake",
                      "self.rfile.read(length) or b'{}'": "a request to the intake, its length checked first, as paas-intake"},
        "intel.py": {"safefs.read_text(root / 'package.json') or '{}'": "a repository under analysis, in the broker's sandbox"},
        "logrelay.py": {"_ask(self.docker, f'/containers/{cid}/json').read(MOST)": "the engine's answer cut at 32 MiB, in a unit that may have 128",
                        "_ask(self.docker, '/containers/json', filters=json.dumps({'label': [LABEL]})).read(MOST)": "the same"},
        "netintel.py": {"_read('/etc/docker/daemon.json') or '{}'": "Docker's own settings, root's file"},
        "onboarding.py": {"_read(path) or '{}'": "a repository under analysis, at most MAX_BYTES, in the broker's sandbox"},
        "recipes.py": {"tree.read(path) or '{}'": "an app's repository file, at most MAX_READ (512 KiB)"},
        "stateformat.py": {"os.read(fd, 1 << 16)": "root's own record, its owner and its size (64 KiB) checked first"},
        "supabase.py": {"S._open(p, ctx, S.secret_dir(ctx) / svc['name'] / 'keys.age')": "root's own encrypted keys",
                        "S._open(p, ctx, f)": "root's own encrypted keys"},
    }

    def test_every_parse_of_something_read_is_bounded_or_not_roots(self):
        import ast
        found = {}
        for f in sorted((ROOT / "pctl").glob("*.py")):
            if f.name == "safefs.py":
                continue
            src = f.read_text()
            for node in ast.walk(ast.parse(src)):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("loads", "load") \
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "json" and node.args:
                    calls = [n for n in ast.walk(node.args[0]) if isinstance(n, ast.Call)]
                    if any((c.func.attr if isinstance(c.func, ast.Attribute) else getattr(c.func, "id", "")) in self.READS
                           for c in calls):
                        found.setdefault(f.name, set()).add(ast.unparse(node.args[0]))
        unreviewed = {(m, a) for m, args in found.items() for a in args if a not in self.NESTED.get(m, {})}
        self.assertEqual(unreviewed, set(), "parse these with a budget (safefs.load_json, a size check) or say why not")
        gone = {(m, a) for m, args in self.NESTED.items() for a in args if a not in found.get(m, set())}
        self.assertEqual(gone, set(), "no longer there: take them out of NESTED")


class EveryReader(unittest.TestCase):
    """B-EXHAUST's matrix: each of root's readers of broker-written records against a FIFO, a 1 GiB file, JSON nested
    10,000 deep and a link to a device, in a registered tree; each answers within seconds, never hangs or crashes."""
    def setUp(self):
        import pctl
        self.p = pctl
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\nrepo_dir = "{self.t}/repo"\n'
                        f'domain = "poc.test"\nage_identity = "{self.t}/keys/host.agekey"\n')
        self.ctx = pctl.Ctx(conf)
        self.env = self.ctx.env_dir("shop", "production")
        self.env.mkdir(parents=True)

    def plant(self, path: Path, how: str):
        path.parent.mkdir(parents=True, exist_ok=True)
        if how == "fifo":
            os.mkfifo(path)
        elif how == "1 GiB":
            with path.open("wb") as f:
                f.truncate(1 << 30)                       # sparse: no disk
        elif how == "nested":
            path.write_text("[" * 10_000 + "]" * 10_000 + "\n")
        elif how == "device":
            path.symlink_to("/dev/zero")

    def readers(self):
        p, ctx, env = self.p, self.ctx, self.env
        return {
            "read_json": (env / "active.json", lambda f: p.read_json(f, "default")),
            "load_json": (env / "spec.json", lambda f: safefs.load_json(f)),
            "read_lines": (env / "records.jsonl", lambda f: p.read_lines(f)),
            "read_lines strict": (env / "ledger.jsonl", lambda f: p.read_lines(f, strict=True)),
            "tail_lines": (env / "jobs" / "nightly.jsonl", lambda f: p.tail_lines(f)),
            "history": (env / "history.jsonl", lambda f: ctx.history("shop", "production")),
            "events": (ctx.state / "events.jsonl", lambda f: p.read_events(ctx, 200)),
            "audit file events": (ctx.state / "events.jsonl", lambda f: auditlog.file_events(ctx.state)),
        }

    def test_each_reader_each_plant(self):
        import threading
        for how in ("fifo", "1 GiB", "nested", "device"):
            for name, (path, read) in self.readers().items():
                with self.subTest(reader=name, plant=how):
                    if path.is_symlink() or path.exists():
                        path.unlink()
                    self.plant(path, how)
                    box = {}

                    def go():
                        try:
                            box["r"] = read(path)
                        except (OSError, ValueError) as e:      # refused as unreadable or not a JSON to parse
                            box["r"] = type(e).__name__
                        except BaseException as e:              # anything else is a crash of root's timer
                            box["crash"] = repr(e)[:200]
                    th = threading.Thread(target=go, daemon=True)
                    th.start()
                    th.join(5)
                    self.assertFalse(th.is_alive(), f"{name} still reading a {how} after 5 s")
                    self.assertNotIn("crash", box, box.get("crash"))
                    r = box["r"]
                    self.assertTrue(r in ("default", [], None) or isinstance(r, str) or len(r) <= 1, (name, how, str(r)[:80]))


class AuditJournal(unittest.TestCase):
    """Any process may log to the journal as paas-event: a message nested 10,000 deep is skipped, not a crash of
    root's audit export (RecursionError is not a ValueError)."""
    def test_a_deep_journal_message_is_skipped(self):
        class R:
            returncode, stderr = 0, ""
            stdout = "\n".join(json.dumps({"MESSAGE": m, "_UID": "996"}) for m in
                               ("[" * 10_000 + "]" * 10_000, json.dumps({"ts": "t", "event": "kept"})))
        out = auditlog.journal("2026-12-01", runner=lambda *a, **k: R())
        self.assertEqual([r["event"] for r in out], ["kept"])

    def test_loads_refuses_depth_as_a_value_error(self):
        with self.assertRaises(ValueError):
            safefs.loads("[" * 100_000 + "]" * 100_000)
        self.assertEqual(safefs.loads('{"a": [1]}'), {"a": [1]})


class Readers(unittest.TestCase):
    def test_last_lines_from_the_end(self):
        self.assertEqual(safefs.last_lines(b"", 3), [])
        self.assertEqual(safefs.last_lines(b"a\nb\nc\n", 2), [b"b", b"c"])
        self.assertEqual(safefs.last_lines(b"a\nb\nc", 2), [b"b", b"c"])
        self.assertEqual(safefs.last_lines(b"a\n\nc\n", 5), [b"a", b"", b"c"])
        self.assertEqual(safefs.last_lines(b"only", 4), [b"only"])
        self.assertEqual(safefs.last_lines(b"a\nb\n", 0), [])

    def test_a_large_store_passes_its_own_budget(self):
        import pctl
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        f = d / "signals.json"
        f.write_text(json.dumps({"m": list(range(2_500_000))}, separators=(",", ":")))
        self.assertIsNone(pctl.read_json(f))                          # over the default budget
        self.assertEqual(len(pctl.read_json(f, values=8_000_000)["m"]), 2_500_000)
        small = d / "small.json"
        small.write_text(json.dumps({"long": "x" * (3 << 20)}))      # large, few values: read
        self.assertEqual(len(pctl.read_json(small)["long"]), 3 << 20)

    def test_the_signals_store_may_be_larger_than_other_records(self):
        """A day of per-minute histograms per host: over the budget every other record has, and still read."""
        import types

        import intel
        import pctl
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "cache").mkdir()
        (d / "cache" / "signals.json").write_text(json.dumps(
            {"v": 2, "covered_from": 0, "cursor": {"kept": True}, "m": {"shop.x.test": [0] * 2_100_000}}))
        seen = []
        with mock.patch.object(intel, "fold_files", side_effect=lambda store, f, cur, want: seen.append(cur) or cur):
            pctl.signals_store(types.SimpleNamespace(run=d), 60)
        self.assertEqual(seen, [{"kept": True}], "the store was thrown away and built again from the log")


if __name__ == "__main__":
    unittest.main()
