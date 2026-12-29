"""R11-23: root's minutely samples database and the links the broker may leave.

Root's `pctl metrics collect` (paas-metrics.timer, every minute) opened state/metrics.db through sqlite, by name. The
state tree is the broker's to write (its own user's ACL since A-BROKER-UID step 3b, as root in its sandbox before),
and sqlite follows a link at a database's name: it resolves the name, opens what the link names with O_CREAT and makes
its journal beside it. A link the broker left there made root create a database file anywhere, or turn an empty file
anywhere into one, every minute (measured: release/evidence/apex3/r11-23-measured.txt). The R11-22 fix (root makes
the file with O_EXCL, no link followed) only made the file: sqlite's own open came after.

Now the samples live in root's own directory beside the state tree (/var/lib/paas-metrics: 0700, the broker's read
entry), which the broker cannot write; a link or a directory others may write there is refused; the old database's
samples are taken once, without following a link and without its schema; every reader opens the new path read-only.

Run as root on a filesystem with POSIX ACLs, with the group paas-broker; otherwise the functional part is skipped.
"""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from test_installed_layout import ROOT, Installed, NOBODY, as_broker, ba, pctl  # noqa: F401
import samples  # noqa: E402

ST = {"host": {"mem_total": 8 << 30, "mem_available": 4 << 30, "load": (0.1, 0.1, 0.1)}, "apps": []}


def old_db(path: Path, rows, extra: str = "") -> None:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
    con.executemany("INSERT INTO samples VALUES (?,?,?,?)", rows)
    if extra:
        con.executescript(extra)
    con.commit()
    con.close()


def collect(ctx) -> int:
    with mock.patch.object(pctl, "status", return_value=ST):
        return samples.collect(pctl, ctx)


class SamplesHome(Installed):
    def test_a_link_the_broker_leaves_at_the_old_name_is_not_followed(self):
        hidden = self.t / "root-only"
        hidden.mkdir(mode=0o700)
        made, empty = hidden / "made-by-root.db", hidden / "empty"
        empty.write_bytes(b"")
        for target in (made, empty):
            for n in ("metrics.db", "metrics.db-journal"):
                if os.path.lexists(self.state / n):
                    os.unlink(self.state / n)
            self.assertFalse(as_broker(self.g, "ln", "-s", str(target), str(self.state / "metrics.db")),
                             "the broker makes names in the state tree itself")
            os.symlink(target, self.state / "metrics.db")     # one it left while it could (up to 0.25)
            collect(self.ctx)
            self.assertFalse(made.exists(), "root's sqlite made a database where the broker's link pointed")
            self.assertEqual(empty.stat().st_size, 0, "root's sqlite wrote a database into the file the link named")
        self.assertEqual(list(hidden.iterdir()), [empty], "no journal beside what the link named either")
        con = sqlite3.connect(samples.db_path(self.ctx))
        self.assertEqual(con.execute("SELECT count(*) FROM samples").fetchone()[0], 10)
        con.close()

    def test_root_s_directory_is_outside_every_tree_the_broker_writes(self):
        collect(self.ctx)
        d = samples.db_path(self.ctx).parent
        for t in ba.shared_trees(self.ctx):
            self.assertFalse(d == t or t in d.parents, f"{d} is below {t}")
        st = d.stat()
        self.assertEqual((st.st_uid, st.st_mode & 0o022), (0, 0))
        for name in ("metrics.db-journal", "x"):
            self.assertFalse(as_broker(self.g, "ln", "-s", "/etc/hostname", str(d / name)), name)
            self.assertFalse(as_broker(self.g, "touch", str(d / name)), name)

    def test_the_broker_reads_the_samples(self):
        collect(self.ctx)
        db = samples.db_path(self.ctx)
        self.assertEqual(ba.group_perm(db, self.g), 4)
        self.assertEqual([m for m in ba.check(self.ctx, self.g) if str(db.parent) in m["path"]], [])
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import metrics; from pathlib import Path; "
                "s = metrics.series(Path(sys.argv[2]), 'host', '6h'); sys.exit(0 if s['series'].get('mem_used') else 3)")
        ours = self.t / "code"                          # the checkout may lie in somebody's home (CI's /home/runner), which the broker cannot enter
        shutil.copytree(ROOT / "pctl", ours, ignore=shutil.ignore_patterns("__pycache__"))
        os.chmod(ours, 0o755)
        self.assertTrue(as_broker(self.g, sys.executable, "-I", "-c", code, str(ours), str(db)))

    def test_a_link_at_root_s_directory_is_refused(self):
        d = samples.db_path(self.ctx).parent
        elsewhere = self.t / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        os.symlink(elsewhere, d)
        with self.assertRaises(OSError):
            samples.root_db(pctl, self.ctx)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_directory_others_may_write_is_refused(self):
        d = samples.db_path(self.ctx).parent
        d.mkdir(mode=0o700)
        os.chmod(d, 0o777)
        with self.assertRaises(pctl.PctlError):
            samples.root_db(pctl, self.ctx)
        self.assertEqual(list(d.iterdir()), [])


class OldSamples(Installed):
    """0.23 and older: the samples were in the state tree. They are taken once, as data, never as a database root
    keeps: the broker could have written that file."""

    def setUp(self):
        super().setUp()
        self.now = int(time.time())
        self.old = self.state / "metrics.db"

    def rows(self):
        con = sqlite3.connect(samples.db_path(self.ctx))
        try:
            if not con.execute("SELECT 1 FROM sqlite_master WHERE name = 'samples'").fetchone():
                return []                                  # an empty file: an empty database to sqlite
            return con.execute("SELECT ts, scope, key, value FROM samples ORDER BY ts").fetchall()
        finally:
            con.close()

    def test_the_samples_are_taken_once_and_the_old_name_removed(self):
        old_db(self.old, [(self.now - 40 * 86400, "host", "mem_used", 1.0), (self.now - 60, "host", "mem_used", 2.0),
                          (self.now - 120, "shop/prod", "mem", 3.0)])
        samples.root_db(pctl, self.ctx)
        self.assertEqual([r[3] for r in self.rows()], [3.0, 2.0], "the last 35 days")
        self.assertFalse(os.path.lexists(self.old))
        self.assertEqual(sorted(p.name for p in samples.db_path(self.ctx).parent.iterdir()), ["metrics.db"])
        old_db(self.old, [(self.now, "host", "mem_used", 9.0)])
        samples.root_db(pctl, self.ctx)                          # root's database exists: nothing taken again
        self.assertEqual(len(self.rows()), 2)

    def test_only_the_samples_typed_columns_are_taken(self):
        old_db(self.old, [(self.now - 60, "host", "mem_used", 2.0), ("x", "host", "mem_used", 1.0),
                          (self.now - 50, "host", "k" * 65, 1.0), (self.now - 40, "host", "load1", "high")],
               "CREATE TABLE other (v TEXT); INSERT INTO other VALUES ('kept by the broker');"
               "CREATE TRIGGER t AFTER INSERT ON samples BEGIN INSERT INTO other VALUES ('ran'); END;"
               "CREATE VIEW v AS SELECT * FROM other;")
        samples.root_db(pctl, self.ctx)
        self.assertEqual(self.rows(), [(self.now - 60, "host", "mem_used", 2.0)])
        con = sqlite3.connect(samples.db_path(self.ctx))
        names = sorted(r[0] for r in con.execute("SELECT name FROM sqlite_master"))
        con.close()
        self.assertEqual(names, ["s_idx", "samples"])
        collect(self.ctx)
        self.assertEqual(len(self.rows()), 6)

    def test_a_view_named_samples_is_not_run(self):
        old_db(self.old, [])
        con = sqlite3.connect(self.old)
        con.executescript("DROP TABLE samples; CREATE VIEW samples AS WITH RECURSIVE n(i) AS "
                          "(SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT i AS ts, 'host' AS scope, 'k' AS key, "
                          "1.0 AS value FROM n;")
        con.close()
        t0 = time.monotonic()
        samples.root_db(pctl, self.ctx)
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(self.rows(), [])

    def test_sqlite_s_work_on_it_is_bounded(self):
        old_db(self.old, [(self.now - i, "host", "mem_used", float(i)) for i in range(1, 2000)])
        with mock.patch.object(samples, "IMPORT_SECONDS", -1):
            self.assertIsNone(samples.import_legacy(pctl, self.ctx, samples.db_path(self.ctx)))
        self.assertFalse(samples.db_path(self.ctx).exists())
        samples.root_db(pctl, self.ctx)
        self.assertEqual(self.rows(), [], "an empty database, not a half one")

    def test_a_link_a_hard_link_or_a_large_file_is_not_taken(self):
        secret = self.t / "root.db"
        old_db(secret, [(self.now - 60, "host", "root's", 7.0)])
        os.symlink(secret, self.old)
        samples.root_db(pctl, self.ctx)
        self.assertEqual(self.rows(), [])
        self.assertTrue(os.path.islink(self.old), "the broker's name is left as it is")
        for p in (self.old, samples.db_path(self.ctx)):
            os.unlink(p)
        os.link(secret, self.old)
        samples.root_db(pctl, self.ctx)
        self.assertEqual(self.rows(), [])
        self.assertEqual(os.stat(secret).st_nlink, 2)
        for p in (self.old, samples.db_path(self.ctx)):
            os.unlink(p)
        old_db(self.old, [(self.now - 60, "host", "mem_used", 2.0)])
        with mock.patch.object(samples, "LEGACY_MAX", 100):
            samples.root_db(pctl, self.ctx)
        self.assertEqual(self.rows(), [])


class Readers(unittest.TestCase):
    """Every reader of the samples opens root's directory, read-only; nothing names the state tree's file but the
    one-time import and the exclusions kept for trees of 0.23 and older."""

    ALLOWED = {
        ("pctl/samples.py", 'DB = "metrics.db"'),
        ("pctl/standby.py", '"exclude": ["/repo/", "/cache/", "/metrics.db", "/metrics.db-*", "/standby/", "/" + lostdata.STATE]})'),
    }

    def test_no_reader_names_the_state_tree_s_file(self):
        seen = set()
        for f in sorted((ROOT / "pctl").glob("*.py")):
            for line in f.read_text().splitlines():
                if re.search(r"""["']/?metrics\.db""", line):
                    seen.add((str(f.relative_to(ROOT)), line.strip()))
        self.assertEqual(seen, self.ALLOWED)
        src = "".join((ROOT / "pctl" / f).read_text() for f in ("pctl.py", "overview.py", "readmodels.py", "situation.py", "samples.py"))
        self.assertEqual(re.findall(r"sqlite3\.connect\((?!f\"file:)[^)\n]*\)+", src), ["sqlite3.connect(root_db(p, ctx))"],
                         "root's collection is the only writer; every reader opens read-only")

    def test_the_forecast_reads_root_s_directory(self):
        import tempfile
        t = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, t, True)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nbuild_dir = "{t}/build"\n')
        ctx = pctl.Ctx(conf)
        self.assertEqual(samples.db_path(ctx), Path(f"{t}/state-metrics/metrics.db"))
        samples.db_path(ctx).parent.mkdir()
        now = int(time.time())
        old_db(samples.db_path(ctx), [(now - 3600 * i, "host", "disk_used", 1e9 - i) for i in range(30)])
        seen = []
        with mock.patch.object(samples, "robust_forecast", side_effect=lambda pts, *a, **k: seen.append(len(pts)) or {"status": "stable"}):
            pctl.capacity(ctx, {"host": {"memory_budget": 0, "committed_app_memory": 0, "mem_available": 1,
                                         "mem_total": 1}})
        self.assertEqual(seen, [0, 30])

    def test_a_metrics_dir_below_a_broker_tree_is_not_used(self):
        import tempfile
        t = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, t, True)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nbuild_dir = "{t}/build"\n'
                        f'metrics_dir = "{t}/state/m"\n')
        self.assertEqual(pctl.Ctx(conf).metrics_dir, Path(f"{t}/state-metrics"))


if __name__ == "__main__":
    unittest.main()
