"""What a server that takes another one's place has to make up for (pctl/succession.py), and what the one it replaced must not
do any more. Each of these was met by a takeover between two installed servers (release/evidence/review16/standby.txt)."""
import configparser
import json
import os
import shutil
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import brokeraccess  # noqa: E402
import cmd_apps  # noqa: E402
import cmd_platform  # noqa: E402
import doctor  # noqa: E402
import fencing  # noqa: E402
import hostboot  # noqa: E402
import intel  # noqa: E402
import making  # noqa: E402
import newvolumes  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import succession  # noqa: E402
import svcrestore  # noqa: E402
import test_attention  # noqa: E402
import test_boot_recovery as br  # noqa: E402
from test_doctor_apart import Apart  # noqa: E402

FENCE = {"state": "confirmed", "why": "the standby answered that it took over"}


class Takes(br.Base):
    """A server whose platform files, volumes and databases have come from another one."""

    def setUp(self):
        super().setUp()
        self.volumes, self.images = {"paas.shop.production.up"}, set()
        s = br.spec()
        s["compose"]["volumes"] = {"up": {}, "cache": {}}
        s["meta"]["backup_volumes"] = ["up"]
        self.spec = s

        def run(cmd, check=True, **kw):
            self.cmds.append(list(cmd))
            here = {"volume": self.volumes, "image": self.images}.get(cmd[1], set()) if cmd[1:3] in (["volume", "inspect"], ["image", "inspect"]) else None
            bad = here is not None and cmd[-1] not in here or cmd[:2] == ["docker", "pull"]
            return br.subprocess.CompletedProcess(cmd, 1 if bad else 0, "", "denied: token=" + "gh" "p_" + "0123456789abcdef" * 2 + "0123")
        self.made = []
        self.patch(pctl, run=run, stored_spec=lambda c, a, e, r: s, vol_name=lambda a, e, v: f"paas.{a}.{e}.{v}",
                   ensure_volume=lambda name, labels: self.made.append((name, labels)))
        self.patch(newvolumes, made=lambda p, c, name: self.made.append(("note", name)), hand_over=lambda p, c, sp: self.made.append(("owner", sp["app"])))

    def test_a_volume_no_backup_takes_is_made_empty_and_named(self):
        """Without it Compose does not start the app at all: an app of six stayed down after the first takeover."""
        self.assertEqual(succession.missing_volumes(pctl, self.ctx), ["shop/production: cache"])
        self.assertEqual(self.made, [("note", "paas.shop.production.cache"),
                                     ("paas.shop.production.cache", {"paas.app": "shop", "paas.env": "production", "paas.backup": "false"}),
                                     ("owner", "shop")])

    def test_one_that_should_have_come_is_not_covered_up(self):
        self.volumes.clear()
        self.assertEqual(succession.missing_volumes(pctl, self.ctx), ["shop/production: cache"])
        self.assertNotIn("paas.shop.production.up", str(self.made))

    def test_an_image_that_cannot_be_had_is_named_without_the_secret_in_the_answer(self):
        bad = succession.pull(pctl, self.ctx)
        self.assertEqual(len(bad), 1)
        self.assertIn("shop/production: registry.x.test/shop", bad[0])
        self.assertNotIn("ghp_", bad[0])
        self.images.add(self.spec["compose"]["services"]["web"]["image"])
        self.assertEqual(succession.pull(pctl, self.ctx), [])

    def test_an_image_of_the_lost_servers_own_registry_is_named_with_what_makes_it_again(self):
        """This server's registry was asked for it, and what it answered ("not found") was all that a person was told."""
        web = self.spec["compose"]["services"]["web"]
        here, ghcr, uploads = {"build": "server"}, {"image": "ghcr.io/acme/shop"}, {"branch": "main"}
        for img, auto, how in (("127.0.0.1:5000/shop", here, "pctl autodeploy run shop --retry builds it again"),
                               ("127.0.0.1:5000/shop", ghcr, "pctl autodeploy run shop --retry copies it again"),
                               ("127.0.0.1:5000/shop", uploads, "run its workflow once more, which uploads it"),
                               ("127.0.0.1:5000/import/shop/web", None, "import shop again, under this name"),
                               ("127.0.0.1:5000/import/shop/db", here, "import shop again, under this name"),
                               ("127.0.0.1:5000/shop", None, "push it to this server's registry again"),
                               ("127.0.0.1:5000/tools", here, "push it to this server's registry again")):
            with self.subTest(img, auto=auto):
                web["image"] = f"{img}@sha256:{'a' * 64}"
                self.patch(pctl, load_paas=lambda repo, app: {"autodeploy": auto} if auto else {})
                self.assertEqual(succession.pull(pctl, self.ctx), [
                    f"shop/production: {img} (it was in the old server's own registry and is not in these backups: {how})"])

        def none(repo, app):
            raise pctl.PctlError("unknown app 'shop'")
        self.patch(pctl, load_paas=none)
        self.assertIn("(it was in the old server's own registry", succession.pull(pctl, self.ctx)[0])

    def test_the_automation_goes_on_and_the_doors_stay_a_persons(self):
        there = {"units": ["paas-backup.timer", "paas-autodeploy.path", "paas-standby-ship.timer", "paas-tunnel.service", "paas-wg.socket",
                           "sshd.service", "paas-x.timer --now evil", 5]}
        doors = succession.switch_on(pctl, there)
        self.assertEqual([c[-1] for c in self.cmds if c[:2] == ["systemctl", "enable"]], ["paas-backup.timer", "paas-autodeploy.path"])
        self.assertEqual(doors, [succession.DOORS["paas-tunnel.service"]])

    def test_a_volumes_labels_are_its_own_or_its_names(self):
        self.assertEqual(succession.labels_of("v", {"files": {"volumes": {"v": {"a": "b"}}}}), {"a": "b"})
        self.assertEqual(succession.labels_of("paas.shop.production.up", {}), {"paas.app": "shop", "paas.env": "production", "paas.backup": "true"})
        self.assertEqual(succession.labels_of("other", {}), {"paas.platform": "true", "paas.backup": "true"})

    def test_the_files_are_this_servers_users_and_the_old_number_opens_nothing(self):
        """The broker's number over there was some other user's here: its ACL entries would have opened the state to them."""
        got, there = [], {"ids": {"paas-broker": 991, "group:paas-broker": 991}, "remap_base": None}
        with mock.patch.object(succession, "ids", lambda: {"paas-broker": 988, "group:paas-broker": 987}), \
                mock.patch.object(succession, "remap", lambda c: None), \
                mock.patch.object(succession, "renumber", lambda *a: got.append(a)), mock.patch.object(brokeraccess, "gid", lambda: 987), \
                mock.patch.object(brokeraccess, "forget", lambda c, old: got.append(("forget", old))), \
                mock.patch.object(brokeraccess, "apply", lambda c: got.append("apply")):
            succession.own_trees(self.ctx, there, ["/x"])
        self.assertEqual(got, [("/x", {991: 988}, {991: 987}, None), ("forget", 991), "apply"])


class TheOneItReplaced(br.Base):
    """It is fenced: another server writes what it wrote. A night's backup of its older data would be the newest point in the one
    bucket both use, and its jobs would send every message a second time."""

    def setUp(self):
        super().setUp()
        self.patch(pctl, fenced_now=lambda ctx, renew=None: FENCE)
        self.patch(cmd_apps, pctl=pctl)
        self.patch(cmd_platform, pctl=pctl)
        self.said = []

    def do(self, fn, **args):
        a = types.SimpleNamespace(**{"words": [], "if_configured": False, "verify": False, **args})
        return fn(self.ctx, a, lambda o, h=None: self.said.append(o), "admin", "root")

    def test_its_timers_do_nothing_and_do_not_fail(self):
        import jobs
        no = mock.Mock(side_effect=AssertionError("it ran"))
        with mock.patch.object(jobs, "tick", no), mock.patch.object(pctl, "vault_action", no), mock.patch.object(pctl, "locked", no):
            for fn, action in ((cmd_apps.cmd_jobs, "tick"), (cmd_platform.cmd_vault, "push"), (cmd_platform.cmd_backup, "run")):
                with self.subTest(action):
                    self.assertFalse(self.do(fn, action=action))
                    self.assertIn("is fenced", self.said[-1]["skipped"])

    def test_a_person_who_starts_something_is_told_why_not(self):
        with self.assertRaisesRegex(pctl.Fenced, "runs no jobs"):
            self.do(cmd_apps.cmd_jobs, action="run", words=["shop", "production", "nightly"])
        with mock.patch.object(services, "load", lambda c, n: {"name": n, "kind": "postgres"}), \
                self.assertRaisesRegex(services.ServiceError, "main: this server is fenced"):
            services.start(pctl, self.ctx, "main")

    def test_its_tunnel_is_closed(self):
        """Both servers connect with one token, and the provider shares the visitors out between them."""
        answers = iter(("active", ""))
        self.patch(pctl, run=lambda cmd, **kw: self.cmds.append(cmd) or br.subprocess.CompletedProcess(cmd, 0, next(answers), ""))
        self.assertTrue(fencing._close_tunnel(pctl))
        self.assertEqual(self.cmds[-1], ["systemctl", "stop", fencing.TUNNEL])
        answers = iter(("inactive",))
        self.patch(pctl, run=lambda cmd, **kw: self.cmds.append(cmd) or br.subprocess.CompletedProcess(cmd, 0, next(answers), ""))
        self.assertFalse(fencing._close_tunnel(pctl))

    def test_after_a_start_its_proxy_runs_and_nothing_else(self):
        """Docker starts the proxy whatever the platform says; without its directory on the empty /run it failed every minute."""
        did = []
        self.patch(pctl, edge_up=lambda c, server: did.append("edge"), fence_registry=lambda c: did.append("registry"),
                   recover=lambda c: did.append("recover"), all_active=lambda c: did.append("apps") or [])
        got = pctl.boot(self.ctx)
        self.assertEqual((did, got["started"], got["fenced"]), (["registry", "edge"], [], FENCE))
        self.assertEqual(self.compose_ups(), [])


class BeforeDocker(br.Base):
    def test_the_proxys_directory_is_there_before_docker_starts_it(self):
        out = []
        self.patch(cmd_apps, pctl=pctl)
        self.patch(pctl, secrets_restore=lambda c: out.append("secrets") or {})
        self.ctx.host_uid = lambda n: os.getuid()
        cmd_apps.cmd_secrets_restore(self.ctx, None, lambda o: None, "admin", "root")
        d = self.ctx.run / "caddy-admin"
        self.assertEqual((out, d.stat().st_mode & 0o7777), (["secrets"], 0o700))
        shutil.rmtree(d)
        self.patch(hostboot, admin_dir=mock.Mock(side_effect=OSError("read-only")))        # the apps' secrets are written all the same
        cmd_apps.cmd_secrets_restore(self.ctx, None, lambda o: None, "admin", "root")
        self.assertEqual(out, ["secrets", "secrets"])


class ItsDoctor(Apart):
    def test_one_finding_says_it_and_not_one_for_each_app(self):
        import standbycare
        asked, looked, ask = [], [], doctor.Run.ask
        with mock.patch.object(standbycare, "fence", lambda p, c: FENCE), \
                mock.patch.object(intel, "doctor", lambda st, *a, **k: asked.append((st["apps"], a[1], a[7], a[8])) or []), \
                mock.patch.object(doctor.Run, "ask", lambda r, what, *a, **k: looked.append(what) or ask(r, what, *a, **k)):
            found = self.visit()
        self.assertIn("the standby", looked)
        self.assertFalse({"the services", "the backups' parts", "the scheduled jobs", "the apps that cannot be started", "the view from outside"} & set(looked))
        self.assertEqual(asked, [([], {"issues": []}, {"mode": "standby"}, {})])
        self.assertEqual([f["title"] for f in found if "apps" in f["title"]], ["This server is fenced: its apps and databases are stopped"])

    def test_a_waiting_standby_is_not_told_off_for_what_comes_with_the_takeover(self):
        import standbycare
        asked = []
        note = {"severity": "high", "title": "The primary is silent", "observations": [], "hypotheses": [], "actions": []}
        with mock.patch.object(standbycare, "role", lambda p, c: {"waiting": True, "fence": None, "findings": [note]}), \
                mock.patch.object(intel, "doctor", lambda st, *a, **k: asked.append((len(st["apps"]), a[7], a[8])) or []):
            found = self.visit()
        self.assertEqual(asked, [(1, {"mode": "standby"}, {})])
        self.assertIn("The primary is silent", [f["title"] for f in found])


class CutOffServices(test_attention.Base):
    """Bridge's broker may not enter root's ledger. It took the refusal for a note it cannot read, and Bridge said of every
    database on every server that its creation and a restore had not ended."""

    def setUp(self):
        super().setUp()
        x = mock.patch.object(services, "all_services", lambda c: [{"name": "main", "kind": "postgres"}])
        x.start()
        self.addCleanup(x.stop)

    def test_a_note_one_may_not_read_is_not_a_note(self):
        import safefs
        with mock.patch.object(safefs, "load_json", side_effect=PermissionError(13, "Permission denied")):
            self.assertIsNone(making.unfinished(self.ctx, "create", "main"))
            self.assertIsNone(svcrestore.unfinished(self.ctx, "main"))
            self.assertEqual(self.titled("did not end"), [])
        with mock.patch.object(safefs, "load_json", side_effect=ValueError("damaged")):
            self.assertIsNotNone(making.unfinished(self.ctx, "create", "main"))
            self.assertIsNotNone(svcrestore.unfinished(self.ctx, "main"))

    def test_what_root_finds_bridge_says_too(self):
        import attention
        with mock.patch.object(svcrestore, "cut_off", lambda c, n: "half"), mock.patch.object(making, "unfinished", lambda c, w, n: {}), \
                mock.patch.object(attention, "UPGRADES", str(self.tmp / "none")):
            self.assertEqual({f["title"] for f in self.titled("did not end")}, {"postgres/main: a restore did not end", "postgres/main: its creation did not end"})
            attention.tell_bridge(pctl, self.ctx)
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            self.assertEqual(len(self.titled("did not end")), 2)


class Units(unittest.TestCase):
    def test_every_timer_can_write_what_a_fence_writes(self):
        """A primary whose standby had taken over could not fence itself: the record was below /etc, which is read-only for each
        unit that finds it out, so it went on serving beside the new one. At the shell, where it had been tried, it could."""
        ctx = types.SimpleNamespace(state=Path("/var/lib/paas"), p={"age_identity": "/etc/paas/keys/host.age"})
        where = fencing.fenced_path(ctx)
        for unit in ("paas-watchdog", "paas-standby-ship", "paas-standby-warm", "paas-boot", "paas-jobs", "paas-backup", "paas-reconcile"):
            with self.subTest(unit):
                c = configparser.RawConfigParser(strict=False)
                c.optionxform = str
                c.read(ROOT / "host" / "systemd" / f"{unit}.service")
                self.assertIn(c["Service"]["ProtectSystem"], ("full", "true"))
                self.assertFalse(str(where).startswith(("/etc/", "/usr/", "/boot/")), where)
                self.assertNotIn("ReadOnlyPaths", c["Service"])


if __name__ == "__main__":
    unittest.main()
