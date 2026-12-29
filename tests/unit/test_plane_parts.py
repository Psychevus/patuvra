"""A Supabase plane whose Vault key, Storage files, functions or certificate are gone while its database is there (R14-61,
pctl/planeparts.py). Docker, restic and the database's answers are stand-ins; the real ones: tests/realistic/supabase_plane_e2e.py."""
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import making  # noqa: E402
import pctl  # noqa: E402
import planeparts  # noqa: E402
import resticcmd  # noqa: E402
import services  # noqa: E402
import supabase  # noqa: E402
import svcrestore  # noqa: E402
import test_service_restore as base  # noqa: E402
from svcrec import full  # noqa: E402

KEY = "ab" * 32


class Plane(base.Base):
    def setUp(self):
        super().setUp()
        self.svc = full({"name": "p", "kind": "supabase", "version": "17", "databases": {}, "volume": "paas-svc-p-data", "container": "paas-svc-p", "memory": "1g",
                         "components": ["auth", "rest", "storage", "gw", "tls"]})
        services.save(pctl, self.ctx, self.svc)
        self.v = supabase.volumes(self.svc)
        self.volumes |= {self.v[k] for k in ("data", "config", "storage", "tls")}
        self.root, self.rows, self.restored, self.given = self.t / "storage", [], [], {}
        self.root.mkdir()
        self.have = {}                                                          # {snapshot: [paths]}
        for obj, name, new in ((supabase, "storage_root", lambda p, svc: self.root), (planeparts, "_listed", lambda sb, c: iter(self.rows)),
                               (resticcmd, "put_tree", self.put_tree), (pctl, "container_running", lambda n: True),
                               (planeparts.time, "sleep", lambda s: self.between())):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.between = lambda: None
        self.sealed = services.secret_dir(self.ctx) / "p" / "pgsodium_root.key.age"
        self.sealed.parent.mkdir(parents=True, exist_ok=True)
        self.sealed.write_text("sealed")
        m = mock.patch.object(services, "_open", lambda p, ctx, f: KEY + "\n" if f.name.startswith("pgsodium") else "pw")
        m.start()
        self.addCleanup(m.stop)

    def run_(self, cmd, **kw):
        if cmd[:3] == ["docker", "volume", "inspect"] and (none := [v for v in cmd[3:] if v.startswith("paas-") and v not in self.volumes]):
            self.ran.append(cmd)
            return base.done(rc=1, err="".join(f"Error response from daemon: get {v}: no such volume\n" for v in none))
        if cmd[:2] == ["restic", "restore"]:
            snap = cmd[2].split(":")[0]
            pats = Path(cmd[cmd.index("--include-file") + 1]).read_text().splitlines()
            self.restored.append((snap, pats, kw["env"].get("RESTIC_REPOSITORY")))
            for rel in self.have.get(snap, []):
                if "/" + rel in pats:
                    self.write(rel)
        if kw.get("input"):
            self.given[cmd[-1]] = kw["input"]
        return super().run_(cmd, **kw)

    def put_tree(self, p, env, snap, src, dst, *options):
        self.assertIsNotNone(making.unfinished(self.ctx, "parts", "p"))         # a kill from here on is known
        for rel in self.have.get(snap, []):
            self.write(rel)

    def write(self, rel):
        f = self.root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x")

    def row(self, name, version="v1"):
        o = {"bucket": "pics", "name": name, "version": version}
        self.rows.append(o)
        return supabase.object_relpath(o)

    def record(self, *snaps):
        """One complete backup for each, oldest first; None: made before the plane had Storage."""
        with open(services.state_dir(self.ctx) / "p" / "backups.jsonl", "a") as f:
            for n, s in enumerate(snaps):
                item = {"snapshot": f"{n}d", "parts": {}, **({"files": {"path": "/v/storage", "snapshot": s}} if s else {})}
                f.write(json.dumps({"ts": f"2026-12-{10 + n}T03:15:00Z", "ok": True, "items": [item]}) + "\n")


class Components(Plane):
    def test_one_whose_network_went_while_it_was_stopped_is_made_anew(self):
        """After `docker network prune` a plane had its database again and none of its parts (as of any stopped service: test_making.Started)."""
        cn = supabase.cname(self.svc, "rest")
        for gone in (False, True):
            with self.subTest(gone=gone):
                self.ran.clear()

                def run_(cmd, _gone=gone, **kw):
                    r = self.run_(cmd, **kw)
                    if cmd == ["docker", "start", cn] and _gone:
                        raise pctl.PctlError("docker start failed: Error response from daemon: network 2424c159 not found")
                    return base.done("false") if cmd[:2] == ["docker", "inspect"] else r
                with mock.patch.object(pctl, "run", run_), mock.patch.object(supabase, "materialize", lambda *a: None):
                    supabase.start_components(services, pctl, self.ctx, {**self.svc, "network": "paas-svc-p", "subnet": "172.30.240.0/24"}, only=["rest"])
                did = [c[1] for c in self.ran if c[1] in ("start", "rm", "run") and cn in c]
                self.assertEqual(did, ["start", "rm", "run"] if gone else ["start"])


class Volumes(Plane):
    def test_a_start_names_what_is_gone_and_makes_nothing_empty(self):
        for part, what in (("storage", "the files of its Storage are gone"), ("config", "the root key of its Vault is gone")):
            with self.subTest(part):
                self.volumes.discard(self.v[part])
                self.ran.clear()
                with mock.patch.object(services, "single_writer_check", lambda p, s: None), \
                        self.assertRaisesRegex(services.ServiceError, what + ".*: pctl service restore p$"):
                    base.REAL_START(pctl, self.ctx, "p", wait=0)
                self.assertFalse([c for c in self.ran if c[1] in ("run", "start", "create") or c[1:3] == ["volume", "create"]])
                self.volumes.add(self.v[part])

    def test_status_names_what_is_gone_and_not_a_start_that_is_refused(self):
        self.volumes -= {self.v["config"], self.v["tls"]}
        for engine in ("exited unhealthy 0 x", "running healthy 0 x"):               # the engine may be up, and a part of the plane away
            with self.subTest(engine), mock.patch.object(pctl, "cgroup_memory", lambda i: 1), mock.patch.object(
                    pctl, "run", lambda cmd, **kw: base.done(engine) if cmd[:2] == ["docker", "inspect"] else self.run_(cmd, **kw)):
                (f,) = services.health(pctl, self.ctx, "p")["findings"]
                self.assertEqual((f["title"], f["action"]), ("p: the root key of its Vault and its certificate are gone", "pctl service restore p"))

    def test_the_files_come_back_and_the_database_stays(self):
        rel = self.row("ada/me.png")
        self.have = {"new": [rel], "old": [rel]}
        self.record("old", "new", None)
        self.volumes.discard(self.v["storage"])
        res = self.svc_restore()
        self.assertEqual((res["ok"], res["brought_back"], res["database"]), (True, ["the files of its Storage"], "as it was"))
        self.assertTrue((self.root / rel).exists())
        self.assertEqual(self.started[0], "p")
        self.assertFalse(self.loaded)
        self.assertFalse([c for c in self.ran if c[:3] == ["docker", "volume", "rm"]])
        made = next(c for c in self.ran if c[:3] == ["docker", "volume", "create"])
        self.assertEqual((made[-1], "paas.backup=true" in made), (self.v["storage"], True))       # the next backup reads it
        self.assertIsNone(making.unfinished(self.ctx, "parts", "p"))

    def test_the_vault_gets_its_own_key_back(self):
        self.volumes.discard(self.v["config"])
        self.assertEqual(self.svc_restore()["brought_back"], ["the root key of its Vault"])         # no backup is asked for: the key is sealed here
        (cmd, key), = self.given.items()
        self.assertEqual(key, KEY)
        self.assertIn(f"cat > {supabase.ENGINE['config']}/pgsodium_root.key", cmd)

    def test_what_nobody_has_is_said_before_an_empty_one_is_made(self):
        self.sealed.unlink()
        self.volumes -= {self.v["config"], self.v["storage"]}
        with self.assertRaisesRegex(services.ServiceError, "no backup has the root key of its Vault and the files of its Storage, so no secret in the Vault can be read again. To go on.*--accept-differences"):
            self.svc_restore()
        self.assertNotIn(self.v["config"], self.volumes)
        sealed = []
        with mock.patch.object(supabase, "seal_root_key", lambda S, p, ctx, svc: sealed.append((svc["name"], bool(self.started)))):
            res = self.svc_restore(accept_differences=True)
        self.assertEqual((res["ok"], res["brought_back"], self.v["storage"] in self.volumes), (True, [], True))
        self.assertEqual(sealed, [("p", True)])                                   # the key the engine has made: the only copy was its volume

    def test_one_killed_half_way_is_not_taken_for_whole(self):
        self.record("new")
        self.volumes.discard(self.v["storage"])

        class Killed(BaseException):
            pass

        def dies(*a, **k):
            raise Killed
        with mock.patch.object(resticcmd, "put_tree", dies), self.assertRaises(Killed):
            self.svc_restore()
        self.assertIn(self.v["storage"], self.volumes)                            # there, and half full
        self.assertEqual(planeparts.gone(supabase, pctl, self.ctx, self.svc), {"storage": self.v["storage"]})
        self.assertTrue(self.svc_restore()["ok"])
        self.assertEqual(planeparts.gone(supabase, pctl, self.ctx, self.svc), {})

    def test_what_came_back_is_on_the_disk_before_it_is_called_whole(self):
        rel, at = self.row("ada/me.png"), []
        self.have = {"new": [rel]}
        self.record("new")
        self.volumes.discard(self.v["storage"])
        with mock.patch.object(making, "settle", lambda p: at.append(((self.root / rel).exists(), making.unfinished(self.ctx, "parts", "p") is not None))):
            self.svc_restore()
        self.assertEqual(at, [(True, True)])                                      # written, and still told as unfinished

    def svc_restore(self, **kw):
        return self.restore("p", **kw)


class Files(Plane):
    def test_only_one_that_is_gone_both_times_is_gone(self):
        here, lost, going = self.row("here"), self.row("lost"), self.row("going")
        self.write(here)
        self.between = lambda: self.rows.pop()                                   # its row went a moment after its file
        self.assertEqual(planeparts.names(planeparts.files_gone(supabase, pctl, self.svc)), ["pics/lost"])
        self.assertNotEqual(lost, going)

    def test_each_file_comes_from_the_newest_backup_that_has_it(self):
        a, b, c = self.row("a [1]*$x.png"), self.row("b"), self.row("c")
        self.have = {"new": [], "mid": [b], "old": [b]}
        self.record("old", "mid", "new")
        services.save(pctl, self.ctx, {**self.svc, "last_backup": {"ts": "t", "ok": True, "files_gone": {"count": 3, "names": ["x"]}}})
        res = self.restore("p")
        self.assertEqual([x[0] for x in self.restored], ["new", "mid", "old"])
        self.assertIn("/" + a.replace("[1]*$x", "\\[1\\]\\*$$x"), self.restored[0][1])
        self.assertNotIn("/" + b, self.restored[2][1])                           # what is back is not asked for again
        self.assertEqual((res["ok"], res["files"], res["still_gone"]), (False, 1, ["pics/a [1]*$x.png", "pics/c"]))
        self.assertIn("delete them where the app does", res["settle"])
        self.assertEqual(services.load(self.ctx, "p")["last_backup"]["files_gone"]["count"], 2)
        self.write(a), self.write(c)
        with self.assertRaisesRegex(services.ServiceError, "never writes over data"):
            self.restore("p")                                                     # nothing is gone: the command is what it was

    def test_a_backup_looks_for_every_file_and_its_record_says_what_is_gone(self):
        """Through the backup itself: the check was written, and the call from there would have ended in a NameError."""
        summary = '{"message_type": "summary", "snapshot_id": "snap"}\n'
        run_ = self.run_
        self.write(self.row("here"))
        for gone in (True, False):
            with self.subTest(gone=gone):
                if gone:
                    self.row("lost")
                else:
                    self.rows.pop()
                sess = types.SimpleNamespace(q=lambda sql: "0000-1", close=lambda: None)
                with mock.patch.object(supabase, "local_session", lambda c: sess), mock.patch.object(supabase, "inventory", lambda s: {}), \
                        mock.patch.object(supabase, "fingerprint", lambda q, st: {"data": {}}), \
                        mock.patch.object(services, "_pipe", lambda *a, **k: ("d" * 64, 5, summary.encode())), \
                        mock.patch.object(pctl, "run", lambda cmd, **kw: base.done(summary) if cmd[:2] == ["restic", "backup"] else run_(cmd, **kw)):
                    res = services._backup(pctl, self.ctx, "p", services.load(self.ctx, "p"), {"RESTIC_REPOSITORY": "x"})
                self.assertTrue(res["ok"] and res["items"][0]["consistent"])      # what was there is kept: no failed backup
                svc = services.load(self.ctx, "p")
                self.assertEqual(svc["last_backup"].get("files_gone"), {"count": 1, "names": ["pics/lost"]} if gone else None)
                self.assertEqual(bool(planeparts.finding(svc)), gone)

    def test_the_doctor_says_what_the_last_backup_missed(self):
        self.assertIsNone(planeparts.finding(self.svc))
        f = planeparts.finding({**self.svc, "last_backup": {"ts": "2026-12-22T03:15:00Z", "files_gone": {"count": 7, "names": list("abcdefg")}}})
        self.assertEqual((f["severity"], f["title"], f["action"]), ("high", "7 file(s) of p's Storage are not on this server", "pctl service restore p"))

    def test_the_functions_code_is_kept_with_the_point_it_belongs_to(self):
        """Its snapshot was not among those a recovery point names, so retention could forget it before the rest."""
        man = {"items": [{"snapshot": "a", "files": {"snapshot": "b"}, "functions": {"snapshot": "c"}, "parts": {"data": {"snapshot": "a"}}}]}
        self.assertEqual(svcrestore.snapshot_ids(man), ["a", "b", "c"])


if __name__ == "__main__":
    unittest.main()
