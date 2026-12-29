"""Recovery points (pctl/recovery.py), what a repository keeps (retention.py) and the weekly proof.

Up to 0.25 a night's files and databases had no common name, a lost server was put together by hand from snapshots of
different nights, a stopped database and the ledger of the release commands were in none of them (DR-05, DR-15), a
repository on the data's own disk grew for ever (DR-14), and nothing proved a restore unless somebody asked (CMP-2)."""
import datetime as dt
import hashlib
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_backuprun as B  # noqa: E402
from test_backuprun import Server, done, pctl  # noqa: E402

import backuprun  # noqa: E402
import intel  # noqa: E402
import recovery  # noqa: E402
import retention  # noqa: E402
import services  # noqa: E402
import sqlitecopy  # noqa: E402

UTC = dt.timezone.utc
D = "sha256:" + "a" * 64


class Points(Server):
    def setUp(self):
        super().setUp()
        self.written = []

        def run(cmd, _run=self.run_, **kw):
            if cmd[:3] == ["restic", "backup", "--stdin"]:
                self.did.append("point")
                self.written.append(json.loads(kw["input"]))
                self.tags = [cmd[i + 1] for i, x in enumerate(cmd) if x == "--tag"]
                return done('{"message_type":"summary","snapshot_id":"p0"}')
            return _run(cmd, **kw)
        self.patch(pctl, "run", run)
        self.patch(pctl, "all_active", lambda ctx: [("shop", "production")])
        env = self.ctx.env_dir("shop", "production")
        env.mkdir(parents=True)
        (env / "active.json").write_text(json.dumps({"release": "a" * 64, "previous": "b" * 64}))

    def test_a_run_ends_with_the_record_that_names_all_of_it(self):
        r = self.backup()
        self.assertEqual(self.did, ["dump cache", "dump shop", "dump blog", "files", "point"])
        pt = recovery.points(pctl, self.ctx)[0]
        self.assertEqual((pt["id"], pt["status"], pt["missing"]), (r["point"], "complete", []))
        self.assertEqual(pt["files"]["snapshot"], B.SNAP)
        self.assertEqual(pt["releases"], {"shop/production": {"release": "a" * 64, "images": []}})
        man = services.last_backup_manifest(self.ctx, "main")
        self.assertEqual(pt["services"]["main"]["backup"], man["ts"])
        self.assertEqual(set(pt["services"]["main"]["snapshots"]) >= {"s-shop", "s-blog"}, True)
        self.assertEqual(self.written[0]["id"], pt["id"])                  # the same record is in the repository
        self.assertEqual(self.tags, ["recovery-point", pt["id"]])
        self.assertEqual(pt["_snapshot"], "p0")
        self.assertEqual(recovery.snapshots_of(pt) >= {B.SNAP, "p0", "s-shop", "s-blog"}, True)

    def test_a_run_that_was_not_whole_makes_a_point_that_says_so(self):
        self.bad["blog"] = "permission denied"
        self.fails()
        pt = recovery.points(pctl, self.ctx)[0]
        self.assertEqual((pt["status"], [m["part"] for m in pt["missing"]]), ("partial", ["service:main"]))
        self.assertFalse(pt["services"]["main"]["ok"])

    def test_no_point_without_the_files(self):
        self.restic_backup = lambda: done(rc=1, err="Fatal")
        self.fails()
        self.assertEqual((recovery.points(pctl, self.ctx), self.written), ([], []))

    def test_a_stopped_service_is_in_the_point_by_its_volume_and_the_volume_in_the_files(self):
        self.service({"name": "main", "kind": "postgres", "stopped": {"ts": "x"}})
        vol = services._volume("main")
        self.vols[vol] = "false"
        self.assertIn(f"/var/lib/docker/volumes/{vol}/_data", backuprun.paths(pctl, self.ctx))
        self.backup()
        got = recovery.points(pctl, self.ctx)[0]["services"]["main"]
        self.assertEqual((got["stopped"], got["volumes"]), (True, [vol]))

    def test_the_ledger_of_the_release_commands_is_in_the_backups(self):
        import jobs
        jobs.mirror_dir(self.ctx).mkdir(parents=True, exist_ok=True)
        self.assertIn(str(jobs.mirror_dir(self.ctx)), backuprun.paths(pctl, self.ctx))
        self.assertEqual(recovery.foreign_paths(pctl, self.ctx, [str(jobs.mirror_dir(self.ctx)), "/etc/cron.d"]), ["/etc/cron.d"])

    def test_a_deploy_during_the_dumps_dumps_the_apps_database_again(self):
        rel = {"now": "a"}
        self.patch(services, "bound_apps", lambda ctx, name, p=None: ["shop/production"] if name == "main" else [])
        self.patch(type(self.ctx), "active", lambda s, a, e: {"release": rel["now"]})
        old = services._backup_pg_db

        def dump(p, ctx, svc, name, db, env):
            rel["now"] = "b"                                              # goes live while the first dump is written
            return old(p, ctx, svc, name, db, env)
        self.patch(services, "_backup_pg_db", dump)
        r = self.backup()
        self.assertEqual(self.did.count("dump shop"), 2)
        self.assertTrue(r["services"]["main"]["again"])

    def test_the_repositorys_points_are_read_and_nothing_else_is_taken_for_one(self):
        self.backup()
        good = self.written[0]
        blobs = {"s1": json.dumps(good), "s2": '{"id": "rp-x"}', "s3": "no json"}

        def run(cmd, **kw):
            if cmd[1] == "snapshots":
                return done(json.dumps([{"id": k, "time": f"2026-12-2{k[1]}T03:00:00Z"} for k in blobs]))
            return done(blobs[cmd[3]])
        with mock.patch.object(pctl, "run", run):
            got = recovery.stored(pctl, self.ctx, {})
        self.assertEqual([(p["id"], p["_snapshot"]) for p in got], [(good["id"], "s1")])

    def test_a_restored_ledger_learns_the_night_it_came_from(self):
        """Its record is written after its files are stored: without it the restore test calls every file that was being
        written that night damaged (seen on a second machine)."""
        self.backup()
        self.backup()
        old, new = recovery.points(pctl, self.ctx)[::-1]
        recovery._file(self.ctx).write_text(json.dumps(old) + "\n")
        asked = []

        def run(cmd, **kw):
            if cmd[1] == "snapshots":
                return done(json.dumps([{"id": f"s-{x['id']}", "time": x["ts"], "tags": [recovery.TAG, x["id"]]} for x in (old, new)]))
            asked.append(cmd[3])
            return done(json.dumps(new))
        with mock.patch.object(pctl, "run", run):
            self.assertEqual((recovery.adopt(pctl, self.ctx, {}), recovery.adopt(pctl, self.ctx, {})), (1, 0))
        self.assertEqual({x["id"]: x.get("adopted") for x in recovery.points(pctl, self.ctx)}, {old["id"]: None, new["id"]: True})
        self.assertEqual(asked, [f"s-{new['id']}"], "the ones it knows are not read again")
        self.assertEqual(recovery._file(self.ctx).stat().st_mode & 0o777, 0o600)


class Images(Server):
    def registry(self, digests, link=True):
        root = self.t / "registry" / "docker" / "registry" / "v2"
        for d, body in digests.items():
            f = recovery._blob(root, d)
            f.parent.mkdir(parents=True)
            f.write_text(body)
            if link:
                for kind in ("_manifests/revisions", "_layers"):
                    ln = root / "repositories" / "shop" / kind / "sha256" / d.split(":")[1] / "link"
                    ln.parent.mkdir(parents=True)
                    ln.write_text(d)
        return root

    def test_every_file_behind_an_image_and_none_of_another(self):
        cfg, layer, index, other = ("sha256:" + x * 64 for x in "bcde")
        root = self.registry({cfg: "{}", layer: "l", D: json.dumps({"config": {"digest": cfg}, "layers": [{"digest": layer}]}),
                              index: json.dumps({"manifests": [{"digest": D}, {"digest": "sha256:" + "f" * 64}]}), other: "not named"})
        got = {str(x) for x in recovery.image_files(root, "shop", index)}
        self.assertEqual(len(got), 8)
        self.assertFalse([x for x in got if "e" * 64 in x])
        recovery._blob(root, layer).unlink()
        with self.assertRaises(FileNotFoundError):
            recovery.image_files(root, "shop", D)

    def test_the_serving_and_the_previous_releases_images_are_stored_and_a_missing_one_is_named(self):
        root = self.registry({D: "{}"})
        self.patch(recovery, "_registry_root", lambda p, ctx: root)
        self.patch(pctl, "all_active", lambda ctx: [("shop", "production")])
        self.patch(type(self.ctx), "active", lambda s, a, e: {"release": "r1", "previous": "r0"})
        gone = "sha256:" + "9" * 64
        self.patch(pctl, "stored_spec", lambda ctx, a, e, r: {"r": r})
        import imagegc
        self.patch(imagegc, "images_of", lambda spec: [f"127.0.0.1:5000/shop@{D if spec.get('r') == 'r1' else gone}"] if spec else [])
        sent = []

        def run(cmd, **kw):
            sent.append((cmd, kw.get("input")))
            return done('{"message_type":"summary","snapshot_id":"i0"}')
        self.patch(pctl, "run", run)
        got = recovery.store_images(pctl, self.ctx, {})
        self.assertEqual((got["snapshot"], got["images"], got["absent"]), ("i0", [f"shop@{D}"], [f"shop@{gone}"]))
        self.assertIn("paas-images", sent[0][0])
        self.assertIn(str(recovery._blob(root, D)), sent[0][1].splitlines())
        self.ctx.p["backup_images"] = False
        self.assertEqual(recovery.store_images(pctl, self.ctx, {}), {"off": True})


class Proof(Server):
    """The restore test with files in motion (DR-10), the weekly proof (CMP-2), a drill's result (DR-18)."""
    VOL = "/var/lib/docker/volumes/appdata/_data"

    def prepare(self, restored: dict, manifest: dict, point: dict):
        raw = json.dumps(manifest).encode()
        mrel = str(self.ctx.state / "backup" / "manifest.json")
        tag = pctl.MANIFEST_TAG + hashlib.sha256(raw).hexdigest()

        def run(cmd, **kw):
            if cmd[1] == "snapshots":
                return done(json.dumps([{"id": B.SNAP, "short_id": "5555", "time": "2026-12-14T03:00:00Z", "tags": ["paas", tag],
                                         "paths": [str(self.ctx.state), self.VOL]}]))
            if cmd[1] == "restore":
                for rel, data in {mrel: raw, **restored}.items():
                    f = Path(cmd[cmd.index("--target") + 1] + rel)
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_bytes(data)
            return done("/var/lib/docker")
        self.patch(pctl, "run", run)
        self.patch(recovery, "points", lambda p, ctx: [{"id": "rp-1", "files": {"snapshot": B.SNAP, **point}}])

    def test_a_file_written_while_it_was_copied_is_counted_and_is_no_damage(self):
        sha = hashlib.sha256(b"a").hexdigest()
        self.prepare({f"{self.VOL}/log": b"longer now", f"{self.VOL}/doc": b"a"}, {f"{self.VOL}/log": sha, f"{self.VOL}/doc": sha},
                     {"in_motion": [f"{self.VOL}/log"]})
        r = pctl.backup_restore_test(self.ctx)
        self.assertEqual((r["ok"], r["mismatched"], r["in_motion"], r["point"]), (True, 0, 1, "rp-1"))
        self.prepare({f"{self.VOL}/doc": b"b"}, {f"{self.VOL}/doc": sha}, {"in_motion": []})
        self.assertEqual((lambda x: (x["ok"], x["mismatched"]))(pctl.backup_restore_test(self.ctx)), (False, 1))

    def test_a_damaged_copy_of_a_database_file_fails_the_test(self):
        self.prepare({}, {}, {"sqlite": [{"path": f"{self.VOL}/app.db", "copy": "/ledger/sqlite-copies/0/db"}]})
        self.patch(sqlitecopy, "check", lambda f: ["row 3 missing from index i"])
        r = pctl.backup_restore_test(self.ctx)
        self.assertEqual((r["ok"], len(r["sqlite_damaged"])), (False, 1))
        self.assertIn("app.db", r["sqlite_damaged"][0])

    def test_the_weekly_proof_does_what_is_due_and_says_what_it_could_not_do(self):
        self.backup()
        ran = []
        self.patch(recovery, "restore_test", lambda p, ctx: ran.append("files") or {"ok": True})
        self.patch(services, "drill", lambda p, ctx, name, who: ran.append(name) or {"ok": name != "cache"})
        self.patch(services, "drill_room", lambda p, ctx, s: None)
        r = recovery.prove(pctl, self.ctx)
        self.assertEqual((sorted(ran), r["failed"]), (["cache", "files", "main"], ["cache"]))
        s = services.load(self.ctx, "main")
        s["last_drill"] = {"ts": pctl.iso(), "ok": True}
        services.save(pctl, self.ctx, s)
        pctl.backup_note(self.ctx, "restore_test", ok=True)
        ran.clear()
        self.patch(services, "drill_room", lambda p, ctx, s: "needs 1 GiB")
        r = recovery.prove(pctl, self.ctx)
        self.assertEqual((ran, r["skipped"]), ([], {"cache": "needs 1 GiB"}))        # main and the files were just proven
        rec = pctl.backup_record(self.ctx)["proof"]
        self.assertEqual((rec["skipped"], rec["failed"], rec["ok"]), ({"cache": "needs 1 GiB"}, ["cache"], False))   # it failed, and still does
        self.patch(services, "drill_room", lambda p, ctx, s: None)
        self.patch(services, "drill", lambda p, ctx, name, who: {"ok": True})
        self.assertEqual(recovery.prove(pctl, self.ctx)["failed"], [])

    def test_a_proof_that_breaks_does_not_stop_the_others(self):
        self.backup()

        def boom(*a, **k):
            raise pctl.PctlError("no route")
        self.patch(recovery, "restore_test", boom)
        self.patch(services, "drill_room", lambda p, ctx, s: None)
        self.patch(services, "drill", lambda p, ctx, name, who: {"ok": True})
        r = recovery.prove(pctl, self.ctx)
        self.assertEqual((r["proved"], r["failed"]), (["cache", "main"], ["files: no route"]))

    def test_a_drills_result_is_recorded_when_its_own_numbers_agree(self):
        f = self.t / "r.json"
        good = {"ok": True, "check_read_data": "ok", "manifest_checked": 9, "manifest_mismatched": 0, "secrets_failed": 0,
                "services_restored": 1, "services_failed": 0, "planted": {"x": 1}, "seconds": 71}
        f.write_text(json.dumps(good))
        rec = recovery.note_drill(pctl, self.ctx, f)
        self.assertNotIn("planted", rec)
        self.assertEqual(pctl.backup_status(self.ctx)["last_drill"]["services_restored"], 1)
        for bad in ({**good, "services_failed": 1}, {**good, "manifest_checked": 0}, {**good, "check_read_data": "FAILED"},
                    {k: v for k, v in good.items() if k != "ok"}, [1]):
            f.write_text(json.dumps(bad))
            with self.assertRaises(pctl.PctlError):
                recovery.note_drill(pctl, self.ctx, f)

    def test_a_restore_of_the_whole_server_by_hand_is_a_drill_too(self):
        f = self.t / "r.json"
        whole = {"restored": "complete", "ok": True, "point": "rp-20261222T031502Z-1a2b3c4d", "seconds": 1431.2, "services_failed": {},
                 "steps": ["x"], "kept": "/var/lib/x"}
        f.write_text(json.dumps(whole))
        self.assertEqual(recovery.note_drill(pctl, self.ctx, f), {"ok": True, "source": "pctl recovery restore", "services_failed": 0,
                                                                  "snapshot": whole["point"], "seconds": 1431})
        self.assertTrue(pctl.backup_status(self.ctx)["last_drill"]["ok"])
        for bad in ({**whole, "restored": "data", "ok": False}, {**whole, "services_failed": {"main": "x"}}, {**whole, "ok": "yes"}):
            f.write_text(json.dumps(bad))
            self.assertFalse(recovery.note_drill(pctl, self.ctx, f)["ok"])


# ------------------------------------------------------------------------------------------------------- retention
NOW = dt.datetime(2026, 12, 22, 3, 30, tzinfo=UTC)


def night(n: int, status="complete") -> tuple[list[dict], dict]:
    """The snapshots of the night n days ago and their recovery point."""
    t = NOW - dt.timedelta(days=n)
    ts = t.strftime("%Y-%m-%dT%H:%M:%SZ")
    snaps = [{"id": f"files{n}", "time": ts, "tags": ["paas"]}, {"id": f"pg{n}", "time": ts, "tags": ["svc:main"], "paths": ["/services/main/shop.dump"]},
             {"id": f"img{n}", "time": ts, "tags": ["paas-images"]}, {"id": f"pt{n}", "time": ts, "tags": ["recovery-point", "x"]}]
    return snaps, {"id": f"rp{n}", "ts": ts, "status": status, "files": {"snapshot": f"files{n}"}, "images": {"snapshot": f"img{n}"},
                   "services": {"main": {"snapshots": [f"pg{n}"]}}, "_snapshot": f"pt{n}"}


class Retention(unittest.TestCase):
    def after(self, nights, days=8, weeks=5, months=12):
        snaps = [s for n in nights for s in n[0]]
        gone = set(retention.unwanted(snaps, [n[1] for n in nights], NOW, days, weeks, months))
        return {s["id"] for s in snaps} - gone

    def test_four_hundred_nights(self):
        kept = self.after([night(n) for n in range(400)])
        points = sorted(int(x[2:]) for x in kept if x.startswith("pt"))
        self.assertEqual(points[:9], list(range(9)))                          # everything of the last eight days
        self.assertLessEqual(len(points), 9 + 5 + 12)
        self.assertGreaterEqual(len({(NOW - dt.timedelta(days=n)).strftime("%Y-%m") for n in points}), 12)
        for n in points:                                                      # a point stays whole or goes whole
            self.assertLessEqual({f"files{n}", f"pg{n}", f"img{n}", f"pt{n}"}, kept)
        self.assertEqual(len(kept), 4 * len(points))

    def test_run_every_week_it_never_leaves_a_month_without_a_point(self):
        """Applied night after night, not once: what one run keeps the next one must be able to choose from."""
        global NOW
        real, have = NOW, []
        try:
            for day in range(400):
                NOW = real + dt.timedelta(days=day)
                have.append(night(0))
                for s, k in zip(have[-1][0], ("files", "pg", "img", "pt")):
                    s["id"] = f"{k}-{day}"
                have[-1][1].update(id=f"rp-{day}", files={"snapshot": f"files-{day}"}, images={"snapshot": f"img-{day}"},
                                   services={"main": {"snapshots": [f"pg-{day}"]}}, _snapshot=f"pt-{day}")
                if day % 7 == 6:
                    kept = self.after(have)
                    have = [n for n in have if n[0][0]["id"] in kept]
            months = {n[1]["ts"][:7] for n in have}
            self.assertGreaterEqual(len(months), 12)
            self.assertLess(len(have), 9 + 7 + 5 + 13)
        finally:
            NOW = real

    def test_an_incomplete_night_is_not_the_one_a_week_keeps(self):
        nights = [night(n, "partial" if n == 14 else "complete") for n in range(30)]
        kept = self.after(nights)
        self.assertNotIn("pt14", kept)
        self.assertTrue([n for n in range(9, 30) if f"pt{n}" in kept])

    def test_the_newest_of_a_day_on_a_server_with_another_zone(self):
        day = (NOW - dt.timedelta(days=40)).strftime("%Y-%m-%dT")
        pair = [{"id": "first", "time": f"{day}06:00:00.123456789+03:30", "tags": ["paas"]}, {"id": "then", "time": f"{day}03:00:00Z", "tags": ["paas"]}]
        self.assertEqual(retention.unwanted(pair, [], NOW, 8, 5, 12), ["first"], "02:30 UTC and 03:00 UTC")

    def test_snapshots_from_before_recovery_points_and_strangers(self):
        old = [{"id": f"o{n}", "time": (NOW - dt.timedelta(days=n)).isoformat(), "tags": ["paas"]} for n in range(20, 200)]
        mine = {"id": "mine", "time": "2020-01-01T00:00:00Z", "tags": ["laptop"], "paths": ["/home"]}
        gone = retention.unwanted([*old, mine], [], NOW, 8, 5, 12)
        self.assertNotIn("mine", gone)
        self.assertNotIn("o20", gone)                                          # the newest of its kind, whatever its age
        self.assertGreater(len(gone), 160)
        self.assertEqual(retention.unwanted(old, [], NOW, 0, 5, 12), [])       # 0 days: everything stays

    def test_the_only_dump_of_a_database_stays_though_it_is_a_year_old(self):
        old = {"id": "pg-old", "time": "2025-12-01T03:00:00Z", "tags": ["svc:gone"], "paths": ["/services/gone/a.dump"]}
        self.assertEqual(retention.unwanted([old], [], NOW, 8, 5, 12), [])


class AfterRun(Server):
    def setUp(self):
        super().setUp()
        self.cmds, self.err = [], None
        snaps = [s for n in range(40) for s in night(n)[0]]

        def run(cmd, _run=self.run_, **kw):
            if cmd[:2] in (["restic", "forget"], ["restic", "prune"]):
                self.cmds.append(cmd)
                if self.err:
                    raise pctl.PctlError(self.err)
                return done()
            if cmd[:2] == ["restic", "snapshots"]:
                return done(json.dumps(snaps))
            return _run(cmd, **kw)
        self.patch(pctl, "run", run)

    def test_once_a_week_and_only_after_a_whole_run(self):
        self.bad["blog"] = "denied"
        self.fails()
        self.assertEqual(self.cmds, [])
        self.bad.clear()
        r = self.backup()
        self.assertTrue(r["retention"]["ok"])
        self.assertEqual(self.cmds[-1][1], "prune")
        n = len(self.cmds)
        self.assertNotIn("retention", self.backup())
        self.assertEqual(len(self.cmds), n)

    def test_a_repository_that_refuses_deletes_is_no_failed_backup(self):
        self.err = "Fatal: 403 Forbidden"
        r = self.backup()
        self.assertEqual((r["status"], r["retention"]["ok"]), ("ok", False))
        self.assertIn("403", pctl.backup_record(self.ctx)["retention"]["error"])

    def test_monthly_repositories_and_a_repository_in_doubt_are_left_alone(self):
        self.patch(pctl, "backup_env", lambda ctx: {"RESTIC_EPOCH": "monthly", "RESTIC_REPOSITORY": "x/epoch-2026-12"})
        self.backup()
        self.patch(pctl, "backup_env", lambda ctx: {})
        pctl.backup_note(self.ctx, "verify", ok=False)
        self.backup()
        self.assertEqual(self.cmds, [])


class Overview(Server):
    def test_a_kit_that_nobody_opened_is_not_off_this_server(self):
        self.assertTrue(callable(intel.doctor))
        self.patch(pctl, "gitops_status", lambda ctx: {"repo": {"kind": "remote"}})
        self.patch(pctl, "_snapshots", lambda ctx: [])
        self.patch(pctl, "backup_status", lambda ctx: {"target": {"where": "off-server"}, "keys_escrowed": False, "last_complete": {"ts": "x"}})
        self.assertFalse(recovery.overview(pctl, self.ctx)["survives_host_loss"])
        self.patch(pctl, "backup_status", lambda ctx: {"target": {"where": "off-server"}, "keys_escrowed": True, "last_complete": {"ts": "x"}})
        o = recovery.overview(pctl, self.ctx)
        self.assertTrue(o["survives_host_loss"])
        self.assertIn("2 databases", next(x for x in o["levels"] if x["id"] == "data")["what"])


if __name__ == "__main__":
    unittest.main()
