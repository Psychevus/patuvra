"""pctl export (pctl/export.py, docs/export.md): what it refuses before writing anything, and what its README says.
The real run against PostgreSQL, a Docker volume and git is tests/realistic/export_e2e.py."""
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import export  # noqa: E402
import standby  # noqa: E402


class Ctx:
    def __init__(self, root: Path):
        self.state = root / "state"
        self.repo = root / "repo"
        self.p = {"age_identity": str(root / "etc" / "keys" / "age.key")}

    def env_dir(self, app, env):
        return self.state / "apps" / app / env


class Refusals(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ctx = Ctx(self.root)
        self.p = types.SimpleNamespace(all_active=lambda ctx: [], run=lambda *a, **k: types.SimpleNamespace(stdout=""))

    def tearDown(self):
        self.tmp.cleanup()

    def refused(self, to):
        with self.assertRaises(export.ExportError) as c:
            export.export(self.p, self.ctx, to)
        return str(c.exception)

    def test_only_a_new_absolute_directory_under_a_real_one(self):
        (self.root / "taken").mkdir()
        self.assertIn("exists", self.refused(str(self.root / "taken")))
        self.assertIn("absolute", self.refused("out"))
        os.symlink("/etc", self.root / "link")
        self.assertIn("link is refused", self.refused(str(self.root / "link" / "out")))
        self.assertFalse((Path("/etc") / "out").exists())

    def test_files_are_created_fresh_and_never_through_a_link(self):
        d = self.root / "d"
        d.mkdir()
        os.symlink("/etc/hostname", d / "x")
        with self.assertRaises(OSError):
            export._create(d / "x")
        with export._create(d / "y") as f:
            f.write(b"1")
        self.assertEqual(oct((d / "y").stat().st_mode & 0o777), "0o600")
        with self.assertRaises(FileExistsError):
            export._create(d / "y")

    def test_environments_are_the_ones_with_an_active_release(self):
        for app, env, active in (("shop", "prod", True), ("shop", "dev", False), (".hidden", "prod", True)):
            e = self.ctx.env_dir(app, env)
            e.mkdir(parents=True)
            if active:
                (e / "active.json").write_text(json.dumps({"release": "r"}))
        self.assertEqual(export.environments(self.ctx), [("shop", "prod")])


class Readme(unittest.TestCase):
    def test_says_where_data_goes_and_that_keys_are_not_inside(self):
        p = types.SimpleNamespace(backup_status=lambda ctx: {"configured": True, "target": {
            "provider": "Backblaze B2", "endpoint": "s3.eu-central-003.backblazeb2.com", "where": "EU (Amsterdam)"}})
        ctx = Ctx(Path("/nonexistent"))
        info = {"product": "Patuvra", "version": "0.22.0", "host": "h", "created": "now", "seconds": 1.0,
                "counts": {"environments": 1, "databases": 2, "datasets": 0, "volumes": 1}, "skipped": ["service s: x"]}
        text = export.readme(p, ctx, info)
        self.assertIn("encrypted (restic) to Backblaze B2 at s3.eu-central-003.backblazeb2.com (EU (Amsterdam))", text)
        self.assertIn("Warm standby: not paired", text)
        self.assertIn("their keys are in the recovery kit, not here", text)
        self.assertIn("Not proof of deletion", text)
        self.assertIn("* service s: x", text)

    def test_what_cannot_be_read_is_not_said_to_be_nowhere(self):
        """"None configured, so no copy leaves this server that way" is a claim about people's data; it was made when the
        settings could not be read."""
        def broken(ctx):
            raise PermissionError(13, "Permission denied", "/etc/paas/backup.env")
        with mock.patch.object(standby, "load_conf", broken):
            said = "\n".join(export.residency(types.SimpleNamespace(backup_status=broken, redact=str), Ctx(Path("/nonexistent"))))
        self.assertIn("* Backups: not known, its settings could not be read ([Errno 13] Permission denied: '/etc/paas/backup.env').", said)
        self.assertIn("* Warm standby: not known", said)
        self.assertNotIn("none configured", said)
        self.assertNotIn("not paired", said)


if __name__ == "__main__":
    unittest.main()
