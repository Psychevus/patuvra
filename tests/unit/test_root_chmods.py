"""Root changes modes and owners below the broker's trees on descriptors, never through a link (R11-11).

Up to 0.23 root did `d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o700)` (and os.chown) by name in the trees
the console broker writes. mkdir accepts a link to a directory as "exists", and chmod and chown follow it: a broker
taken over that left state/autodeploy -> /usr had root's autodeploy timer chmod /usr 0700 within a minute (every
command of every other user fails: the console front, the ingress, the intake); state/www -> /root made the next boot
give /root to the proxy's uid; run/svc -> /root, a service start make it 0711. Each test plants such a link and calls
the root code that made the change; the link's target must keep its mode and owner, and the call must refuse.

They run against older trees too (release/evidence/apex3/root_chmods-*.txt): only names those trees have are used.
"""
import contextlib
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
import hostboot  # noqa: E402
import pctl  # noqa: E402
import safefs  # noqa: E402


class Planted(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-r1111-"))
        self.state, self.run_dir, self.etc = self.tmp / "state", self.tmp / "run", self.tmp / "etc"
        for d in (self.state, self.run_dir, self.etc / "keys", self.etc / "services"):
            d.mkdir(parents=True)
        self.victim = self.tmp / "victim"                  # stands for /usr, /etc, /root
        self.victim.mkdir()
        os.chmod(self.victim, 0o755)
        (self.victim / "bin").write_text("#!/bin/sh\n")
        self.before = os.lstat(self.victim)
        # as Ctx registers them outside the broker; /etc/paas/services is left out, as up to 0.23 Ctx left it out
        # (test_ctx_registers_the_broker_writable_etc_directories checks it is registered now)
        trees = {self.state, self.run_dir}
        pctl._UNTRUSTED_TREES.update(trees)
        self.addCleanup(pctl._UNTRUSTED_TREES.difference_update, trees)
        self.ctx = SimpleNamespace(state=self.state, run=self.run_dir, actor="test", event=lambda *a, **k: None,
                                   host_uid=lambda u: u, etc_dir=self.etc,
                                   p={"age_identity": str(self.etc / "keys" / "host.agekey"), "edge_project": "edge",
                                      "edge_compose": "/dev/null", "edge_network": "paas-edge"})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def plant(self, at: Path) -> None:
        at.parent.mkdir(parents=True, exist_ok=True)
        if at.is_dir() and not at.is_symlink():
            shutil.rmtree(at)                        # made by an earlier call: the broker replaces it with the link
        os.symlink(self.victim, at)

    def assertUntouched(self, call):
        refused = None
        try:
            r = call()
            if hasattr(r, "close"):
                r.close()
        except Exception as e:                       # noqa: BLE001 - any refusal will do; a chmod is what must not happen
            refused = e
        st = os.lstat(self.victim)
        changed = []
        if stat.S_IMODE(st.st_mode) != stat.S_IMODE(self.before.st_mode):
            changed.append(f"mode {stat.S_IMODE(self.before.st_mode):o} -> {stat.S_IMODE(st.st_mode):o}")
        if (st.st_uid, st.st_gid) != (self.before.st_uid, self.before.st_gid):
            changed.append(f"owner {self.before.st_uid}:{self.before.st_gid} -> {st.st_uid}:{st.st_gid}")
        extra = sorted(set(os.listdir(self.victim)) - {"bin"})
        if extra:
            changed.append(f"root wrote {extra} into it")
        self.assertFalse(changed, "root changed the link's target: " + "; ".join(changed))
        self.assertIsNotNone(refused, "the link was neither followed nor refused (the call did nothing?)")
        return refused

    # ------------------------------------------------------------------------------------------- the sites
    def test_the_autodeploy_timer_every_minute(self):
        import autodeploy
        self.plant(self.state / "autodeploy")
        self.assertUntouched(lambda: autodeploy._dir(self.ctx))

    def test_the_vault_state(self):
        import vault
        self.plant(self.state / "vault")
        self.assertUntouched(lambda: vault.state_path(self.ctx))

    def test_the_passkey_store(self):
        import webauthn
        self.plant(self.run_dir / "console")
        self.assertUntouched(lambda: webauthn._locked(self.run_dir))

    def test_the_web_sign_in_store(self):
        import weblogin
        self.plant(self.run_dir / "console")
        self.assertUntouched(lambda: weblogin._locked(self.run_dir))

    def test_a_service_password(self):
        import services
        (self.etc / "keys" / "host.recipient").write_text("age1qqq\n")
        self.plant(self.etc / "services" / "db1")
        with mock.patch.object(pctl, "run", return_value=SimpleNamespace(stdout="-----BEGIN AGE-----\n")):
            self.assertUntouched(lambda: services._seal(pctl, self.ctx, self.etc / "services" / "db1" / "admin.age", "pw"))

    def test_a_temporary_import_login(self):
        import supabase
        self.plant(self.state / "import")
        self.assertUntouched(lambda: supabase.import_login(None, self.ctx, "mx", "aws-1-eu-central-1.pooler.supabase.com",
                                                           "abcdefghij0123456789", out_dir=self.state / "import"))

    def test_the_import_login_is_not_below_the_run_tree(self):
        import supabase
        self.assertFalse(Path("/run/paas") in supabase.IMPORT_LOGIN_DIR.parents
                         or supabase.IMPORT_LOGIN_DIR == Path("/run/paas"),
                         f"{supabase.IMPORT_LOGIN_DIR} is in the run tree the broker writes")

    @asroot.needed("changes owners")
    def test_the_proxy_directories_at_each_boot(self):
        for name in ("www", "caddy/live", "caddy-admin"):
            at = (self.run_dir if name == "caddy-admin" else self.state) / name
            with self.subTest(name), self._edge() as call:
                self.plant(at)
                try:
                    self.assertUntouched(call)
                finally:
                    os.unlink(at)
                    os.chown(self.victim, self.before.st_uid, self.before.st_gid)
                    os.chmod(self.victim, stat.S_IMODE(self.before.st_mode))

    @contextlib.contextmanager
    def _edge(self):
        (self.state / "caddy").mkdir(exist_ok=True)
        (self.state / "caddy" / "caddy.json").write_text("{}")   # rendering routes is not under test
        edge = self.tmp / "edge"
        with mock.patch.object(hostboot, "EDGE_SOCKET", edge / "sock" / "http.sock"), \
                mock.patch.object(pctl, "EDGE_ACCESS_LOG", edge / "log" / "access.log"), \
                mock.patch.object(pctl, "run", return_value=SimpleNamespace(returncode=0, stdout="")), \
                mock.patch.object(pctl, "ensure_network", return_value=None), \
                mock.patch.object(pctl, "all_active", return_value=[]), \
                mock.patch.object(pctl, "publish_planes", return_value=None), \
                mock.patch.object(pctl.time, "sleep", return_value=None):
            yield lambda: pctl.edge_up(self.ctx)


class OutOfAnImage(unittest.TestCase):
    """The tunnel connector and the front door run a program that `docker cp` took out of a pinned image. It brings a link out as a link, and root gave
    0755 and root's name to whatever that pointed at on the host (R15-129)."""
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-image-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(os.umask, os.umask(0o077))          # as pctl runs: a mode that mkdir is given is cut by it
        self.victim = self.tmp / "host.key"                # stands for a key of the host's
        self.victim.write_text("closed\n")
        os.chmod(self.victim, 0o600)
        self.home = self.tmp / "lib" / "paas"
        self.link = True
        (self.tmp / "compose.yaml").write_text(f"services:\n  caddy:\n    image: docker.io/library/caddy:2@sha256:{'a' * 64}\n")
        self.ctx = SimpleNamespace(p={"edge_compose": str(self.tmp / "compose.yaml")}, event=lambda *a, **k: None)
        self.p = SimpleNamespace(run=self.run_cmd, read_json=lambda f, d: d, write_atomic=lambda f, s, mode=0o600: f.write_text(s), iso=lambda: "now", PctlError=pctl.PctlError)

    def run_cmd(self, cmd, **k):
        if cmd[:2] == ["docker", "cp"]:
            if self.link:
                os.symlink(self.victim, cmd[3])
            else:
                Path(cmd[3]).write_text("program")
        return SimpleNamespace(returncode=0, stdout="1.0\n")

    def take(self, which: str) -> Path:
        import ingress
        at = self.home / which
        with mock.patch.object(hostboot, "TUNNEL_BIN", at), mock.patch.object(ingress, "BIN", at):
            (hostboot.tunnel_binary if which == "cloudflared" else hostboot.ingress_binary)(self.p, self.ctx)
        return at

    def test_a_link_in_the_image_changes_nothing_of_the_host(self):
        for which in ("cloudflared", "caddy"):
            with self.subTest(which), self.assertRaises(safefs.LinkRefused):
                self.take(which)
            self.assertEqual(stat.S_IMODE(self.victim.stat().st_mode), 0o600)
            self.assertFalse((self.home / which).exists())
            shutil.rmtree(self.home)

    @asroot.needed("changes owners")
    def test_the_program_is_there_for_the_account_that_runs_it(self):
        self.link = False
        for which in ("cloudflared", "caddy"):
            at = self.take(which)
            self.assertEqual([stat.S_IMODE(x.stat().st_mode) for x in (at.parent, at)], [0o755, 0o755], which)
            self.assertEqual((at.stat().st_uid, at.read_text()), (0, "program"))


class TheTool(unittest.TestCase):
    """safefs.ensure_dir and set_file themselves (0.23 code only)."""

    def setUp(self):
        if not hasattr(safefs, "ensure_dir"):
            self.skipTest("this tree has no safefs.ensure_dir")
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-r1111t-"))
        self.tree = self.tmp / "tree"
        self.tree.mkdir()
        self.victim = self.tmp / "victim"
        self.victim.mkdir()
        os.chmod(self.victim, 0o755)                       # whatever umask an earlier test left
        safefs.UNTRUSTED.add(self.tree)
        self.addCleanup(safefs.UNTRUSTED.discard, self.tree)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def mode(self, p):
        return stat.S_IMODE(os.lstat(p).st_mode)

    def test_a_link_above_is_refused_too(self):
        os.symlink(self.victim, self.tree / "a")
        with self.assertRaises(safefs.LinkRefused):
            safefs.ensure_dir(self.tree / "a" / "b", 0o700)
        self.assertEqual(self.mode(self.victim), 0o755)
        self.assertFalse((self.victim / "b").exists(), "made a directory through the link")

    def test_it_makes_and_sets_what_is_missing(self):
        safefs.ensure_dir(self.tree / "x" / "y", 0o711)
        self.assertEqual(self.mode(self.tree / "x" / "y"), 0o711)
        safefs.ensure_dir(self.tree / "x" / "y", 0o700)
        self.assertEqual(self.mode(self.tree / "x" / "y"), 0o700)

    @asroot.needed("changes owners")
    def test_someone_elses_directory_is_refused_where_root_expects_its_own(self):
        d = self.tree / "secrets"
        d.mkdir()
        os.chown(d, 65534, 65534)
        with self.assertRaises(safefs.LinkRefused):
            safefs.ensure_dir(d, 0o711, expect_uid=0)
        self.assertEqual(os.lstat(d).st_uid, 65534)

    def test_outside_the_trees_the_last_component_is_not_followed(self):
        os.symlink(self.victim, self.tmp / "elsewhere")
        with self.assertRaises(safefs.LinkRefused):
            safefs.ensure_dir(self.tmp / "elsewhere", 0o700)
        self.assertEqual(self.mode(self.victim), 0o755)

    def test_a_file_through_a_link_or_with_two_names_is_refused(self):
        target = self.tmp / "passwd"
        target.write_text("root:x:0:0\n")
        os.chmod(target, 0o644)
        os.symlink(target, self.tree / "token")
        with self.assertRaises(safefs.LinkRefused):
            safefs.set_file(self.tree / "token", 0o400)
        os.unlink(self.tree / "token")
        os.link(target, self.tree / "token")
        with self.assertRaises(safefs.LinkRefused):
            safefs.set_file(self.tree / "token", 0o400)
        self.assertEqual(self.mode(target), 0o644)

    def test_a_path_outside_every_tree_given_to_prepare_dir_is_a_mistake(self):
        with self.assertRaises(ValueError):
            safefs.prepare_dir(self.tmp / "x", {self.tree}, 0o700)

    def test_ctx_registers_the_broker_writable_etc_directories(self):
        etc = self.tmp / "etc"
        conf = self.tmp / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp / "s"}"\nrun_dir = "{self.tmp / "r"}"\n'
                        f'build_dir = "{self.tmp / "b"}"\nage_identity = "{etc / "keys" / "host.agekey"}"\n')
        before = set(pctl._UNTRUSTED_TREES)
        try:
            with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": ""}), mock.patch("brokeraccess.ensure_root"):
                pctl.Ctx(conf)
            for d in ("integrations", "services", "keys/tunnel", "keys/deploy"):
                self.assertIn(etc / d, pctl._UNTRUSTED_TREES, d)
            self.assertNotIn(etc / "keys", pctl._UNTRUSTED_TREES, "root's own")
        finally:
            pctl._UNTRUSTED_TREES.intersection_update(before)


if __name__ == "__main__":
    unittest.main()
