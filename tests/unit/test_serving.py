"""A record the platform cannot read is not an environment that serves nothing (R14-63).

Measured on 0.25.0 and up to here on 0.26: with a damaged `active.json` the next reconcile removed the serving containers of
an app a person had rolled back, and nothing brought them back; with a damaged `spec.json` the watchdog took the route away,
and every later deploy from Git ended in "release not found". And a container that ended between `docker ps` and `docker
inspect` failed the whole reconcile (R14-64, the release gate's first round)."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import backuprun  # noqa: E402
import doctor  # noqa: E402
import envstate  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import serving  # noqa: E402
from test_release_integrity import CT, a_release  # noqa: E402

A, E = "shop", "production"
TORN = (b"", b'{"release": "', b"[]", b"17", b'{"release": 17}', b'{"release": ""}', b"\xff\xfe", b"[" * 20000)


def release(n: int, **env) -> dict:
    """The n-th release of the app: a whole one, under the id its content gives it."""
    s = a_release(A, E, n=n)
    s["env_config"].update(env)
    rid = pctl.id_of(s)
    return {**s, "release": rid, "project": f"{A}-{E}-{rid[:12]}"}


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\nrepo_dir = "{self.t}/repo"\n'
                        f'ledger_dir = "{self.t}/ledger"\nbackup_env = "{self.t}/backup.env"\ndomain = "x.test"\n')
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PAAS_SANDBOXED", None)
        self.ctx = pctl.Ctx(conf)
        self.events = []
        self.ctx.event = lambda name, /, **kw: self.events.append((name, kw))
        self.old, self.new = release(1), release(2)
        for s in (self.old, self.new):
            d = self.ctx.release_dir(A, E, s["release"])
            d.mkdir(parents=True)
            (d / "spec.json").write_text(json.dumps(s))
            (d / "secrets.env.age").write_bytes(CT)
        self.edir = self.ctx.env_dir(A, E)
        self.active = self.edir / "active.json"
        self.serve(self.old)
        self.history(self.old, self.new, self.old)               # deployed, replaced, rolled back
        self.docker: list[dict] = [self.box(self.old)]
        self.ran: list[list[str]] = []
        self.applied: list[dict] = []
        for name, fake in {"containers": self.containers, "run": self.run_, "log": lambda *a, **k: None, "check_policy": lambda *a, **k: [],
                           "live_routing": lambda ctx: False}.items():
            p = mock.patch.object(pctl, name, fake)
            p.start()
            self.addCleanup(p.stop)

    # ---- what there is
    def serve(self, s: dict) -> None:
        self.active.write_text(json.dumps({"release": s["release"], "project": s["project"], "since": "2026-12-22T01:00:00Z",
                                           "source": "git:1", "previous": None}))

    def history(self, *specs) -> None:
        (self.edir / "history.jsonl").write_text("".join(json.dumps(
            {"ts": f"2026-12-22T0{i}:00:00Z", "release": s["release"], "project": s["project"], "result": "active", "source": f"git:{i}"}) + "\n"
            for i, s in enumerate(specs)))

    def box(self, s: dict, **labels) -> dict:
        return {"Id": s["release"][:12] + "0" * 52, "Name": f"/{s['project']}-web-1", "State": {"Running": True, "Status": "running"},
                "Config": {"Labels": {"paas.managed": "true", "paas.app": A, "paas.env": E, "paas.release": s["release"], **labels}},
                "HostConfig": {}, "NetworkSettings": {"Networks": {}}}

    def containers(self, filters, all_=True, jobs=False):
        want = [f.partition("=")[::2] for f in filters]
        return [c for c in self.docker if all(c["Config"]["Labels"].get(k) == v or not v and k in c["Config"]["Labels"] for k, v in want)]

    def run_(self, cmd, **kw):
        self.ran.append(cmd)
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.docker = [c for c in self.docker if c["Id"] != cmd[3]]
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def boxes(self) -> list[str]:
        return [c["Config"]["Labels"]["paas.release"] for c in self.docker]

    def pass_(self) -> list[str]:
        """What a reconcile does first: interrupted work, then what is left over from no release."""
        with mock.patch.object(pctl, "restore_routes", lambda *a, **k: None):
            return pctl.recover(self.ctx) + pctl.gc(self.ctx)

    def record(self) -> dict:
        return json.loads(self.active.read_text())


class TheRecordOfWhatServes(Base):
    def test_a_damaged_record_is_written_again_and_what_serves_stays(self):
        run = self.ctx.run / "secrets" / self.old["project"]
        for torn in TORN:
            with self.subTest(torn=torn[:20]):
                run.mkdir(parents=True, exist_ok=True)
                self.active.write_bytes(torn)
                self.events.clear()
                self.pass_()
                self.assertEqual(self.boxes(), [self.old["release"]], "the serving container was removed as a leftover")
                self.assertTrue(run.is_dir(), "its secrets were removed")
                got = self.record()
                self.assertEqual((got["release"], got["project"], got["previous"]),
                                 (self.old["release"], self.old["project"], self.new["release"]))
                self.assertEqual((got["since"], got["source"]), ("2026-12-22T02:00:00Z", "git:2"))
                self.assertEqual([k for k, _ in self.events if k.startswith("active.")], ["active.rebuilt"])

    def test_until_then_everybody_reads_what_the_history_says(self):
        self.active.write_bytes(b"")
        self.assertEqual(self.ctx.active(A, E)["release"], self.old["release"])
        self.assertFalse(serving.unknown(pctl, self.ctx, A, E))
        self.assertEqual(self.active.read_bytes(), b"", "a reader writes nothing")

    def test_a_removed_environment_is_not_brought_back(self):
        self.active.unlink()
        self.assertIsNone(self.ctx.active(A, E))
        self.assertFalse(serving.unknown(pctl, self.ctx, A, E))
        self.pass_()
        self.assertEqual(self.boxes(), [], "a leftover of an environment that ended stays for ever")
        self.assertFalse(self.active.exists())

    def test_a_leftover_beside_a_readable_record_still_goes(self):
        self.docker.append(self.box(self.new))
        self.pass_()
        self.assertEqual(self.boxes(), [self.old["release"]])

    def test_what_runs_decides_when_the_history_is_behind(self):
        self.history(self.old)                                       # cut off between the switch and its line
        self.docker = [self.box(self.new)]
        self.active.write_bytes(b"")
        self.pass_()
        self.assertEqual((self.record()["release"], self.boxes()), (self.new["release"], [self.new["release"]]))

    def test_the_edges_last_route_names_it_when_the_history_is_gone(self):
        (self.edir / "history.jsonl").unlink()
        (self.ctx.state / "routes.json").write_text(json.dumps({f"{A}/{E}": {"release": self.new["release"], "hosts": ["shop.x.test"],
                                                                            "upstream": "10.0.0.2:8080"}}))
        self.docker.append(self.box(self.new))
        self.active.write_bytes(b"")
        self.pass_()
        self.assertEqual(self.record()["release"], self.new["release"])

    def test_what_a_rollback_had_left_is_written_again_too(self):                                            # R14-232
        """The names and who may open it, where they are not as the release says: the last route tells."""
        own, live = self.old["env_config"]["hosts"], {"release": self.old["release"], "upstream": "10.0.0.2:8080"}
        for route, left in (({"hosts": own}, {}), ({"hosts": own, "gate": "x" * 32}, {"private": True}),
                            ({"hosts": ["new.x.test"]}, {"without": own, "keeps": ["new.x.test"]}),
                            ({"hosts": [*own, "new.x.test"], "gate": "x" * 32}, {"keeps": ["new.x.test"], "private": True}),
                            ({"hosts": ["new.x.test"], "gate": "x" * 32, "release": self.new["release"]}, {}), ({"hosts": None, "gate": "x"}, {})):
            with self.subTest(route=route):
                (self.ctx.state / "routes.json").write_text(json.dumps({f"{A}/{E}": {**live, **route}}))
                self.active.write_bytes(b"")
                now = self.ctx.active(A, E)                                                                  # before the watchdog's pass ...
                self.pass_()                                                                                 # ... and after it
                for rec in (now, self.record()):
                    self.assertEqual((rec["release"], {k: rec[k] for k in ("without", "keeps", "private") if k in rec}), (self.old["release"], left))
        (self.ctx.state / "routes.json").write_text(json.dumps({f"{A}/{E}": {**live, "hosts": own}}))
        with mock.patch.object(pctl, "stored_spec", lambda *a: {**self.old, "env_config": {**self.old["env_config"], "private": True}}):
            self.active.write_bytes(b"")
            self.assertIs(self.ctx.active(A, E)["private"], False, "one that was opened stays open")

    def test_with_nothing_running_the_record_alone_is_enough(self):
        self.docker = []
        self.active.write_bytes(b"")
        self.pass_()
        self.assertEqual(self.record()["release"], self.old["release"])      # the watchdog starts it again

    def test_nothing_runs_and_nothing_names_a_release(self):
        self.docker = []
        (self.edir / "history.jsonl").unlink()
        self.active.write_bytes(b"")
        self.pass_()
        self.assertFalse(self.active.exists())
        self.assertTrue(self.active.with_name("active.json.damaged").exists())
        self.assertIsNone(self.ctx.active(A, E))
        self.assertFalse(serving.unknown(pctl, self.ctx, A, E), "it can be deployed again")


class NobodyCanSay(Base):
    """Two releases have containers, and neither the history nor the last route names one of them."""

    def setUp(self):
        super().setUp()
        self.docker.append(self.box(self.new))
        (self.edir / "history.jsonl").write_bytes(b"\xff" * 40)
        self.active.write_bytes(b"")

    def test_nothing_of_it_is_removed(self):
        keep = [self.ctx.run / "secrets" / s["project"] for s in (self.old, self.new)]
        for d in keep:
            d.mkdir(parents=True)
        self.docker.append(self.box(release(9)))                     # of a release that is not stored here any more
        self.pass_()
        self.assertEqual(sorted(self.boxes()), sorted(s["release"] for s in (self.old, self.new, release(9))))
        self.assertTrue(all(d.is_dir() for d in keep))
        self.assertEqual(self.active.read_bytes(), b"")
        self.assertIn("active.unknown", [k for k, _ in self.events])

    def test_nothing_is_deployed_to_it(self):
        with self.assertRaisesRegex(pctl.PctlError, "cannot be told"):
            pctl.deploy(self.ctx, release(3), source="git:3")

    def test_status_and_the_doctor_name_it(self):
        got = [envstate.of(pctl, self.ctx, a, e, d, known=False) for a, e, d in envstate.absent(pctl, self.ctx, {})]
        self.assertEqual([(g["app"], g["env"], g["state"]) for g in got], [(A, E, "error")])
        self.assertIn("cannot be told", got[0]["said"])
        r = doctor.Run(pctl, self.ctx, True)
        doctor._damaged(r, {}, {})
        self.assertEqual([(f["severity"], f["title"]) for f in r.out], [("high", f"What {A}/{E} serves cannot be told")])

    def test_docker_that_does_not_answer_decides_nothing(self):
        self.history(self.old)

        def down(*a, **k):
            raise pctl.PctlError("Cannot connect to the Docker daemon")
        with mock.patch.object(pctl, "containers", down):
            self.assertEqual(serving.heal(pctl, self.ctx), [])
        self.assertEqual(self.active.read_bytes(), b"")

    def test_one_of_the_two_removed_settles_it(self):
        self.docker = [self.box(self.new)]
        self.pass_()
        self.assertEqual(self.record()["release"], self.new["release"])


class TheReleasesFiles(Base):
    """The record is whole, and the spec of the release it names is not."""
    ROUTE = {"hosts": ["shop.x.test"], "name": "shop-web-1:8080", "upstream": "10.0.0.2:8080"}

    def setUp(self):
        super().setUp()
        self.spec = self.ctx.release_dir(A, E, self.old["release"]) / "spec.json"
        self.routes = self.ctx.state / "routes.json"
        self.routes.write_text(json.dumps({f"{A}/{E}": {**self.ROUTE, "release": self.old["release"]}}))

    def table(self) -> dict:
        with mock.patch.object(pctl, "with_addresses", lambda ctx, r: r):
            return pctl.routes_from_state(self.ctx)

    def test_the_app_keeps_its_route(self):
        whole = self.table()[f"{A}/{E}"]
        self.assertEqual(whole["hosts"], ["shop.x.test"])
        for torn in TORN[:4] + (json.dumps({**self.old, "render": "edited"}).encode(), None):
            with self.subTest(torn=torn and torn[:20]):
                self.spec.unlink() if torn is None else self.spec.write_bytes(torn)
                self.assertEqual(self.table(), {f"{A}/{E}": {"hosts": ["shop.x.test"], "upstream": "shop-web-1:8080",
                                                              "release": self.old["release"]}})

    def test_a_private_app_stays_private(self):
        self.spec.write_bytes(b"")
        self.routes.write_text(json.dumps({f"{A}/{E}": {**self.ROUTE, "release": self.old["release"], "gate": "x" * 32}}))
        self.assertEqual(self.table()[f"{A}/{E}"]["gate"], pctl.preview_pass(self.ctx, A, E))

    def test_not_a_route_of_another_release_nor_a_damaged_one(self):
        self.spec.write_bytes(b"")
        for r in ({**self.ROUTE, "release": self.new["release"]}, {**self.ROUTE}, {"release": self.old["release"], "upstream": "a:1"},
                  {"release": self.old["release"], "hosts": ["shop.x.test"]}, 7, None):
            with self.subTest(r=r):
                self.routes.write_text(json.dumps({f"{A}/{E}": r}))
                self.assertEqual(self.table(), {})
        self.routes.write_bytes(b"[")
        self.assertEqual(self.table(), {})

    def test_the_route_follows_the_containers_address(self):
        self.spec.write_bytes(b"")
        live = self.ctx.state / "caddy" / "live"
        live.mkdir(parents=True)
        (live / f"{A}.{E}.rel").write_text(self.old["release"])
        (live / f"{A}.{E}.up").write_text("10.0.0.2:8080")
        moved = {f"{A}/{E}": {"upstream": "10.0.0.9:8080"}}
        with mock.patch.multiple(pctl, live_routing=lambda ctx: True, with_addresses=lambda ctx, r: moved if r[f"{A}/{E}"]["upstream"] ==
                                 "shop-web-1:8080" else {}):
            pctl.refresh_live(self.ctx)
        self.assertEqual((live / f"{A}.{E}.up").read_text(), "10.0.0.9:8080")

    def test_git_asks_for_it_so_it_is_written_again(self):
        for torn in (b"", None):
            with self.subTest(torn=torn):
                self.spec.unlink() if torn is None else self.spec.write_bytes(torn)
                self.events.clear()
                self.assertEqual(pctl.deploy(self.ctx, {**self.old, "_secrets_ct": CT, "violations": []}, source="git:3"), "unchanged")
                self.assertEqual(pctl.stored_spec(self.ctx, A, E, self.old["release"])["release"], self.old["release"])
                self.assertEqual([k for k, _ in self.events if k != "release.refused"], ["release.rewritten"])
        self.events.clear()
        pctl.deploy(self.ctx, {**self.old, "_secrets_ct": CT, "violations": []}, source="git:3")
        self.assertEqual(self.events, [], "written once")

    def test_a_deploy_from_git_goes_on_and_a_person_is_asked_where_one_was(self):
        self.spec.write_bytes(b"")
        got = serving.replaced(pctl, self.ctx, self.new, self.old["release"])
        with mock.patch.object(pctl, "capacity_check", lambda *a: {"ok": True, "headroom_pct": 50}):
            plain = pctl.assess_risk(self.ctx, {**self.new, "violations": []}, got)
            hard = pctl.assess_risk(self.ctx, {**self.new, "violations": [], "meta": {**self.new["meta"], "migration": {"kind": "destructive"}}}, got)
        self.assertEqual(sum("cannot be used" in x for x in plain["reasons"]), 1)
        self.assertNotEqual(plain["level"], "high", "it would wait for an approval nobody was asked for before")
        self.assertNotIn("new app/environment", plain["reasons"])
        self.assertFalse(plain.get("approval_required"))
        self.assertTrue(hard["approval_required"], "a migration the older code may not understand, with the older code running")

    def test_a_whole_release_is_compared_as_before(self):
        self.assertEqual(serving.replaced(pctl, self.ctx, self.new, self.old["release"])["compose"], self.old["compose"])

    def test_the_service_it_may_bind_counts_as_bound(self):
        self.assertEqual(services.bound_apps(self.ctx, "pg", pctl), [f"{A}/{E}"])
        self.spec.unlink()
        self.assertTrue(services.bound_apps(self.ctx, "pg", pctl))
        self.assertTrue(services.plane_owners(self.ctx, "pg", pctl))
        self.active.unlink()
        self.assertFalse(services.bound_apps(self.ctx, "pg", pctl))

    def test_the_backup_takes_all_its_volumes(self):
        there = [pctl.vol_name(A, E, "uploads"), pctl.vol_name(A, "staging", "uploads"), "other"]

        def run_(cmd, **k):
            out = "" if "--filter" in cmd else "\n".join(there)
            return subprocess.CompletedProcess(cmd, 0, out, "")
        with mock.patch.object(pctl, "run", run_):
            self.assertEqual(backuprun.volumes(pctl, self.ctx), [], "it asks for none")
            self.spec.write_bytes(b"")
            self.assertEqual(backuprun.volumes(pctl, self.ctx), there[:1])

    def test_the_doctor_and_the_integrity_check_name_it(self):
        self.assertEqual(pctl.release_integrity(self.ctx)["refused"], [])
        self.spec.write_bytes(b"")
        self.assertEqual([x["why"] for x in pctl.release_integrity(self.ctx)["refused"]], [["its spec.json cannot be read"]])
        for gone in (False, True):
            if gone:
                self.spec.unlink()
            r = doctor.Run(pctl, self.ctx, True)
            doctor._release_integrity(r, {}, {})
            self.assertEqual([f["severity"] for f in r.out], ["high"])
            self.assertIn(f"pctl deploy {A} {E}", [a["command"] for a in r.out[0]["actions"]])


class OneThatEnded(unittest.TestCase):
    """R14-64: `docker ps` listed it, and it was gone when it was asked about."""

    def said(self, rc, out, err):
        def run_(cmd, **k):
            if k.get("check", True) and rc:
                raise pctl.PctlError(err)
            return subprocess.CompletedProcess(cmd, rc, out, err)
        return mock.patch.object(pctl, "run", run_)

    def test_the_others_are_still_told(self):
        for err in ("error: no such object: " + "a" * 64, "Error: No such object: aa\nError response from daemon: No such object: bb\n"):
            with self.said(1, '[{"Id": "c"}]', err):
                self.assertEqual(pctl.inspect(["a", "c"]), [{"Id": "c"}])
        with self.said(1, "[]\n", "error: no such object: a"):
            self.assertEqual(pctl.inspect(["a"]), [])

    def test_any_other_error_is_one(self):
        for err in ("Cannot connect to the Docker daemon", "", "error: no such object: a\nError response from daemon: timeout"):
            with self.subTest(err=err), self.said(1, "[]", err), self.assertRaises(pctl.PctlError):
                pctl.inspect(["a"])


class Histories(Base):
    def test_a_line_that_is_no_record_is_left_out(self):
        with (self.edir / "history.jsonl").open("a") as f:
            f.write('[]\n7\n"x"\nnull\n{"result": "failed"}\n{"torn\n')
        self.assertEqual([h["result"] for h in self.ctx.history(A, E)], ["active"] * 3 + ["failed"])
        with contextlib.redirect_stderr(io.StringIO()):
            doctor._port(pctl, self.ctx, f"{A}/{E}")

    def test_the_release_that_serves_is_its_last_active_line(self):
        """TST-02: cut off between active.json and the history, the release that serves was missing from it for ever."""
        self.serve(self.new)
        self.docker = [self.box(self.new)]
        for _ in range(2):
            self.pass_()
            lines = self.ctx.history(A, E)
            self.assertEqual([(h["release"], h["result"]) for h in lines[3:]], [(self.new["release"], "active")], "once")
            self.assertEqual(lines[-1]["reason"], "recorded after an interruption")


if __name__ == "__main__":
    unittest.main()
