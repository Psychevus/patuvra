"""pctl export (pctl/export.py, docs/export.md): what it refuses before writing anything, and what its README says.
The real run against PostgreSQL, a Docker volume and git is tests/realistic/export_e2e.py."""
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import backuprun  # noqa: E402
import export  # noqa: E402
import hostrestore  # noqa: E402
import openrepo  # noqa: E402
import recovery  # noqa: E402
import recoverykit  # noqa: E402
import resticcmd  # noqa: E402
import services  # noqa: E402
import standby  # noqa: E402
import standstill  # noqa: E402
import svcrestore  # noqa: E402
import written  # noqa: E402
from test_backuprun import Server, done, pctl  # noqa: E402
from test_openrepo import stand_in_age  # noqa: E402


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
        (self.root / "etc/keys").mkdir(parents=True)
        (self.root / "etc/keys/age.recipient").write_text("age1x")
        self.p = types.SimpleNamespace(all_active=lambda ctx: [], run=lambda *a, **k: types.SimpleNamespace(stdout=""), host_dir_paths=lambda ctx: [])
        paths = mock.patch.object(backuprun, "paths", lambda p, ctx: [str(self.ctx.state)])
        paths.start()
        self.addCleanup(paths.stop)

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
        (self.ctx.state / "apps").mkdir(parents=True)
        self.assertIn("a part of what is exported", self.refused(str(self.ctx.state / "apps/out")), "it would hold itself")
        with mock.patch.object(export, "estimate", lambda *a: 1 << 60):
            self.assertIn("choose a larger disk or --no-volumes", self.refused(str(self.root / "out")))
        self.assertFalse((self.root / "out").exists())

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
                "counts": {"environments": 1, "databases": 2, "datasets": 0, "volumes": 1}, "skipped": ["service s: x"],
                "failed": [{"part": "database main/blog", "error": "damaged"}], "moments": {}}
        text = export.readme(p, ctx, info)
        self.assertIn("encrypted (restic) to Backblaze B2 at s3.eu-central-003.backblazeb2.com (EU (Amsterdam))", text)
        self.assertIn("Warm standby: not paired", text)
        self.assertIn("their keys are in the recovery kit, not here", text)
        self.assertIn("Not proof of deletion", text)
        self.assertIn("* service s: x", text)
        self.assertIn("## Not in it, although it should be\n\n* database main/blog: damaged", text)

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


class Whole(Server):
    """An export of a server with an app, its volume, a database and a store, and what a new server makes of it. What restic would do is done by
    openrepo.py, as it is by `pctl`; Docker and the engines are stand-ins."""
    def setUp(self):
        super().setUp()
        self.vol = self.t / "docker/volumes/paas.shop.production.data/_data"
        self.vol.mkdir(parents=True)
        (self.vol / "photo").write_text("a photo")
        key = Path(self.ctx.p["age_identity"])
        key.parent.mkdir(parents=True)
        key.write_text("AGE-SECRET-KEY-1TEST")
        key.with_suffix(".recipient").write_text("AGE-SECRET-KEY-1TEST\n")         # what the stand-in takes for the pair
        stand_in_age(self, self.t)
        self.patch(services, "_restic", lambda p, ctx, a, env=None, **k: self.run_(["restic", *a], env=env, **k))
        self.patch(services, "_databases_sql", lambda p, svc, dbs: "".join(f"CREATE DATABASE {d};\n" for d in dbs))
        self.patch(services, "_backup_pg_db", self.plain)
        self.patch(services, "_pipe", self.store)
        self.patch(standstill, "_mounts", lambda p: [("c1", [str(self.vol)])])
        # the long waits only: written.now() waits for the end of a tick, without which two writes in one have the same time on a kernel before 6.13
        self.patch(export.time, "sleep", lambda s, real=time.sleep: real(s) if s <= written.TICK / 1e9 else None)

    def run_(self, cmd, env=None, input=None, **kw):
        if cmd[0] == "restic":
            r = subprocess.run(resticcmd.argv(cmd, env), input=input.encode() if isinstance(input, str) else input, capture_output=True, env=env)
            if r.returncode and kw.get("check", True):
                raise pctl.PctlError(r.stderr.decode())
            return done(r.stdout.decode(), r.returncode, r.stderr.decode())
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return done(json.dumps([{"Mountpoint": str(self.vol)}]) if cmd[3] in self.vols else "[]", 0 if cmd[3] in self.vols else 1)
        return super().run_(cmd, input=input, **kw)

    def plain(self, p, ctx, svc, name, db, env):
        if db in self.bad:
            raise services.ServiceError(self.bad[db])
        r = self.run_(["restic", "backup", "--stdin", "--stdin-filename", f"services/{name}/{services._dump_file(db, True)}", "--tag", f"svc:{name}", "--tag", f"db:{db}", "--json"],
                      env=env, input=f"-- all of {db}\n")
        return {"database": db, "bytes": 10, "snapshot": services._snapshot_id(r.stdout), "format": "plain"}

    def store(self, src, dst, dst_env=None, **kw):
        out = subprocess.run(resticcmd.argv(dst, dst_env), input=b"REDIS0011", capture_output=True, check=True, env=dst_env).stdout
        return "d", 9, out

    def export(self, name="out", **kw):
        return export.export(pctl, self.ctx, str(self.t / name), **kw)

    def refused(self, top: Path) -> str:
        with self.assertRaises(export.ExportError) as e:
            export.check(top, Path(self.ctx.p["age_identity"]))
        return str(e.exception)

    def test_everything_is_in_it_in_open_formats_and_the_list_is_of_this_server(self):
        res = self.export()
        self.assertEqual((res["ok"], res["databases"], res["datasets"], res["volumes"], res["paused_s"]), (True, 2, 1, 1, 0))
        top = self.t / "out"
        self.assertEqual({k: (top / "services" / k).read_text() for k in ("main/shop.sql", "main/blog.sql", "main/databases.sql", "cache/dump.rdb")},
                         {"main/shop.sql": "-- all of shop\n", "main/blog.sql": "-- all of blog\n",
                          "main/databases.sql": "CREATE DATABASE shop;\nCREATE DATABASE blog;\n", "cache/dump.rdb": "REDIS0011"})
        with tarfile.open(top / "volumes/paas.shop.production.data.tar") as tar:
            self.assertEqual(tar.extractfile("./photo").read(), b"a photo")
        self.assertEqual({oct(x.lstat().st_mode & 0o7777) for x in [top, *top.rglob("*")]}, {"0o600", "0o700"})
        self.assertEqual(sorted(x.name for x in top.iterdir() if x.name.startswith(".")), [], "nothing half made is left")
        info = export.check(top, Path(self.ctx.p["age_identity"]))
        self.assertEqual(info["moments"]["volumes/paas.shop.production.data.tar"]["paused_s"], 0)
        self.assertIn("all ", export.checked(info | {"path": str(top), "files": len(info["files"])}))

    def test_a_database_may_be_called_anything(self):
        self.patch(services, "databases_of", lambda p, svc: (["roles", "databases", "../x", ".y", "a/b", "نام", "roles (database)"], []))
        res = self.export()
        self.assertTrue(res["ok"], res["failed"])
        top = self.t / "out/services/main"
        self.assertEqual({x.name: x.read_text() for x in top.iterdir() if x.read_text().startswith("-- all of")},
                         {"roles (database).sql": "-- all of roles\n", "databases (database).sql": "-- all of databases\n", "%2E.%2Fx.sql": "-- all of ../x\n",
                          "%2Ey.sql": "-- all of .y\n", "a%2Fb.sql": "-- all of a/b\n", "نام.sql": "-- all of نام\n",
                          "roles%20%28database%29.sql": "-- all of roles (database)\n"})
        self.assertTrue((top / "roles.sql").is_file() and (top / "databases.sql").is_file())
        export.check(self.t / "out", Path(self.ctx.p["age_identity"]))

    def test_the_new_server_looks_for_the_dumps_that_are_in_it(self):
        """Not for the ones of the last backup, which is somewhere else."""
        led = self.ctx.state / "services/main/backups.jsonl"
        led.parent.mkdir(parents=True, exist_ok=True)
        led.write_text(json.dumps({"ts": "2020-01-01T00:00:00Z", "ok": True, "roles_snapshot": "0" * 8, "items": [{"database": "shop", "snapshot": "1" * 8}]}) + "\n")
        self.assertEqual(services.last_backup_manifest(self.ctx, "main")["ts"], "2020-01-01T00:00:00Z")
        self.export()
        pt = recovery.stored(pctl, self.ctx, {**os.environ, "RESTIC_REPOSITORY": f"export:{self.t / 'out'}", "EXPORT_IDENTITY": self.ctx.p["age_identity"]})[0]
        rec = pt["services"]["main"]
        self.assertGreater(rec["backup"], "2026")
        self.assertFalse({"0" * 8, "1" * 8} & set(rec["snapshots"]))

    def test_a_file_that_is_written_while_the_tar_is_made(self):
        """Nothing wrote for a second, and then somebody did: that tar is of two moments."""
        real, dest = openrepo.pack, self.t / "x.tar"

        def pack(*a, **kw):
            got = real(*a, **kw)
            (self.vol / "photo").write_text("a later one")
            return got
        with mock.patch.object(openrepo, "pack", pack):
            self.assertIsNone(export._quiet_tar(pctl, str(self.vol), dest))
        self.assertFalse(dest.exists())
        self.assertEqual(export._quiet_tar(pctl, str(self.vol), dest), [])

    def test_no_key_is_in_it_and_the_platforms_own_settings_only_encrypted(self):
        """backup.env has the keys of the backups' storage in it. An export goes wherever its owner takes it."""
        (self.ctx.state / "backup-env-copy").write_text("AWS_SECRET_ACCESS_KEY=hush-hush")
        self.export()
        for f in (self.t / "out").rglob("*"):
            body = f.read_bytes() if f.is_file() else b""
            self.assertNotIn(b"hush-hush", body, f)
            self.assertNotIn(b"AGE-SECRET", body.removeprefix(b"FOR AGE-SECRET-KEY-1TEST"), f)
        own = [x for x in (self.t / "out/server").iterdir()]
        self.assertEqual({x.suffix for x in own}, {".age"})
        env = {**os.environ, "RESTIC_REPOSITORY": f"export:{self.t / 'out'}", "EXPORT_IDENTITY": self.ctx.p["age_identity"]}
        pt = recovery.stored(pctl, self.ctx, env)[0]
        (self.t / "back").mkdir()
        self.run_(["restic", "restore", f"{pt['files']['snapshot']}:{self.ctx.state}", "--target", str(self.t / "back")], env=env)
        self.assertEqual((self.t / "back/backup-env-copy").read_text(), "AWS_SECRET_ACCESS_KEY=hush-hush")

    def test_what_was_changed_since_is_found_and_so_is_who_wrote_the_list(self):
        self.export()
        top = self.t / "out"
        whole = (top / "services/main/shop.sql").read_bytes()
        (top / "services/main/shop.sql").write_bytes(whole[:-2] + b"?" + whole[-1:])           # as long as it was
        self.assertIn("services/main/shop.sql is not what was written", self.refused(top))
        (top / "services/main/shop.sql").write_bytes(whole)
        export.check(top, Path(self.ctx.p["age_identity"]))
        with open(top / "services/main/shop.sql", "a") as f:
            f.write("DROP TABLE x;")
        self.assertIn("services/main/shop.sql is not what was written", self.refused(top))
        man = json.loads((top / "manifest.json").read_text())
        for x in man["files"]:
            if x["path"] == "services/main/shop.sql":
                x.update(bytes=(top / x["path"]).stat().st_size, sha256=export._sha256(top / x["path"]))
        (top / "manifest.json").write_text(json.dumps(man))
        export.check(top, None)                                    # whole by its own word, and that is worth nothing
        self.assertIn("its list was changed since it was made, or it is an export of another server", self.refused(top))
        (top / "manifest.mac").unlink()
        self.assertIn("who wrote its list cannot be told", self.refused(top))

    def test_a_file_that_went_and_one_that_came(self):
        self.export()
        top = self.t / "out"
        (top / "services/main/blog.sql").unlink()
        (top / "services/main/more.sql").write_text("x")
        said = self.refused(top)
        self.assertIn("services/main/blog.sql is missing", said)
        self.assertIn("services/main/more.sql is not in its list", said)
        (top / "services/main/more.sql").unlink()
        os.symlink("/etc/hostname", top / "services/main/blog.sql")
        self.assertIn("blog.sql is not what was written", self.refused(top))

    def test_a_link_to_the_very_same_file_is_not_the_file(self):
        """What it leads to can be another file a moment later, outside of what was compared."""
        self.export()
        f = self.t / "out/README.md"
        size, away = f.stat().st_size, self.t / "README.md"
        f.rename(away)
        f.symlink_to(".." + "/" * (size - len("../README.md") + 1) + "README.md")          # as long as the file, for a list that knows only sizes
        self.assertEqual((f.lstat().st_size, f.read_bytes()), (size, away.read_bytes()))
        self.assertIn("README.md is not what was written", self.refused(self.t / "out"))

    def test_one_that_was_cut_off_is_no_export(self):
        self.patch(export, "_listed", mock.Mock(side_effect=KeyboardInterrupt))
        with self.assertRaises(KeyboardInterrupt):
            self.export()
        self.assertIn("did not come to its end", self.refused(self.t / "out"))

    def test_a_damaged_database_is_named_and_the_export_is_not_called_whole(self):
        self.bad["blog"] = "could not open file"
        res = self.export()
        self.assertEqual((res["ok"], [x["part"] for x in res["failed"]]), (False, ["database main/blog"]))
        self.assertIn("NOT IN IT: database main/blog: could not open file", export.words(res))
        self.assertIn("## Not in it, although it should be", (self.t / "out/README.md").read_text())

    def test_an_app_that_writes_all_the_time(self):
        """Its files are read while it goes on, when nothing may stand still; the README says that they are not of one moment."""
        real, n = standstill.look, []

        def look(*a, **k):
            n.append((self.vol / "log").write_text(str(len(n))))
            return real(*a, **k)
        self.patch(standstill, "look", look)
        again = standstill.Tree.again
        self.patch(standstill.Tree, "again", lambda t, *a, **k: (again(t, *a, **k), (self.vol / "log").write_text(f"x{len(n)}"), n.append(1))[0])
        res = self.export(pause_s=0)
        self.assertRegex(" ".join(res["skipped"]), r"volumes/paas.shop.production.data.tar: not of one moment: \d of its files were written meanwhile, and nothing was to stand still")
        with tarfile.open(self.t / "out/volumes/paas.shop.production.data.tar") as tar:
            self.assertEqual(sorted(tar.getnames()), [".", "./log", "./photo"])

    def test_without_volumes(self):
        res = self.export(volumes=False)
        self.assertEqual((res["ok"], res["volumes"]), (True, 0))
        self.assertIn("volumes: left out (--no-volumes)", res["skipped"])
        pt = recovery.stored(pctl, self.ctx, {"RESTIC_REPOSITORY": f"export:{self.t / 'out'}"})[0]
        self.assertEqual((pt["status"], [m["part"] for m in pt["missing"]]), ("partial", ["volumes"]), "a server from it lacks them, and its plan says so")

    # ---------------------------------------------------------------------- a new server from it
    def begin(self, repository: str, kit=None):
        ctx = pctl.Ctx(self.ctx.conf_path)
        self.patch(hostrestore, "in_use", lambda p, ctx: [])
        self.patch(pctl, "backup_env", lambda ctx: {"RESTIC_REPOSITORY": ctx.repository})
        return hostrestore.begin(pctl, ctx, kit, None, repository)

    def test_a_new_server_takes_all_of_it(self):
        self.export()
        ctx, pt, env, _ = self.begin(f"export:{self.t / 'out'}")
        self.assertEqual(sorted(pt["dumps_here"]), ["cache", "main"])
        plan = hostrestore.plan(pctl, ctx, pt, env)
        self.assertEqual((plan["status"], plan["volumes"], plan["written_after"]),
                         ("complete", ["paas.shop.production.data"], "what was written after this time is not in the export"))
        ctx.dumps_here = pt["dumps_here"]
        man = svcrestore.pick(pctl, ctx, "main", None)
        self.assertEqual([i["database"] for i in man["items"]], ["shop", "blog"])
        self.assertEqual(self.run_(["restic", "dump", man["items"][0]["snapshot"], "/services/main/shop.sql"], env=env).stdout, "-- all of shop\n")
        back = self.t / "back"
        back.mkdir()
        self.run_(["restic", "restore", f"{pt['files']['snapshot']}:{self.vol}", "--target", str(back)], env=env)
        self.assertEqual((back / "photo").read_text(), "a photo")

    def test_one_that_lacks_something_is_taken_and_the_plan_says_what(self):
        self.bad["blog"] = "could not open file"
        self.export()
        ctx, pt, env, _ = self.begin(f"export:{self.t / 'out'}")
        self.assertEqual(hostrestore.plan(pctl, ctx, pt, env)["missing"], ["database main/blog: could not open file"])

    def test_nothing_of_a_changed_one_is_used(self):
        self.export()
        (self.t / "out/restore/index.jsonl").write_text("")
        with self.assertRaisesRegex(pctl.PctlError, "nothing of .*/out is restored: 1 of .* restore/index.jsonl is not what was written"):
            self.begin(f"export:{self.t / 'out'}")

    def test_the_kit_of_another_server_does_not_open_it(self):
        self.export()
        key = Path(self.ctx.p["age_identity"])
        (self.t / "backup.env").write_text("RESTIC_REPOSITORY=r\nRESTIC_PASSWORD=inline\n")
        key.write_text("AGE-SECRET-KEY-1OTHER")
        (key.parent / "restic.pass").write_text("inline\n")
        data, _ = recoverykit.pack(pctl, self.ctx)
        (self.t / "kit.tgz").write_bytes(data)
        with self.assertRaisesRegex(pctl.PctlError, "an export of another server than this recovery kit is from"):
            self.begin(f"export:{self.t / 'out'}", self.t / "kit.tgz")

    def test_two_containers_that_share_a_volume_are_one_group(self):
        """The other volume of the app is read again when this one moved on: both are of the later moment."""
        other = self.t / "docker/volumes/paas.shop.production.media/_data"
        other.mkdir(parents=True)
        (other / "film").write_text("a film")
        self.patch(standstill, "_mounts", lambda p: [("c1", [str(self.vol), str(other)])])
        took = []
        self.patch(standstill, "take", lambda p, ctx, trees, users, limit: (took.append([s for s, _ in trees]),
                                                                          [shutil.copytree(s, d, dirs_exist_ok=True) for s, d in trees], {"at": "T", "paused_s": 0.4})[2])
        quiet = export._quiet_tar
        self.patch(export, "_quiet_tar", lambda p, real, dest: None if real == str(self.vol) else quiet(p, real, dest))
        (self.t / "x/volumes").mkdir(parents=True)
        said, odd = export._tree_tars(pctl, self.ctx, self.t / "x", [(str(self.vol), "volumes/a.tar"), (str(other), "volumes/b.tar")], 5)
        self.assertEqual((sorted(took[0]), odd), (sorted([str(self.vol), str(other)]), []))
        self.assertEqual(said, {"volumes/a.tar": {"at": "T", "paused_s": 0.4}, "volumes/b.tar": {"at": "T", "paused_s": 0.4}})
        with tarfile.open(self.t / "x/volumes/b.tar") as tar:
            self.assertEqual(tar.extractfile("./film").read(), b"a film")
        self.assertEqual([x.name for x in (self.t / "x").iterdir()], ["volumes"])


if __name__ == "__main__":
    unittest.main()
