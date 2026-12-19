"""R11-56 (found on the live server, 2026-12-18): the loopback registry's container was known by one name,
paas-registry, the one `pctl setup` starts. poc/seed.sh starts it as poc-registry, and a server installed by that path
has no registry_container in its platform.toml (written before the setting existed; upgrades never rewrite it). On
such a server 0.24's upgrade settled nothing (the registry kept accepting deletes, R11-27), image-gc collected nothing,
nothing said so, and the standby never received the registry's volume."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pctl  # noqa: E402
import standalone  # noqa: E402
import imagegc  # noqa: E402
import test_image_gc as tig  # noqa: E402


def found(names, labelled=True):
    def run(cmd, check=True, timeout=None, **kw):
        if cmd[:4] == ["docker", "inspect", "--type", "container"] and cmd[-1] in names:
            return subprocess.CompletedProcess(cmd, 0, json.dumps([{"Name": "/" + cmd[-1], "Config": {
                "Labels": {"paas.platform": "true"} if labelled else {}}}]), "")
        return subprocess.CompletedProcess(cmd, 1, "", "Error: No such container")
    return mock.Mock(run=run)


class Name(unittest.TestCase):
    def test_the_poc_path_registry_is_found_by_its_name(self):
        if not hasattr(standalone, "registry_name"):
            self.fail("the registry is known by one name only: a PoC-path server's poc-registry is never settled (R11-56)")
        self.assertEqual(standalone.registry_name(found({"poc-registry"})), "poc-registry")

    def test_paas_registry_first_and_the_default(self):
        if not hasattr(standalone, "registry_name"):
            self.fail("R11-56")
        self.assertEqual(standalone.registry_name(found({"paas-registry", "poc-registry"})), "paas-registry")
        self.assertEqual(standalone.registry_name(found(set())), "paas-registry")

    def test_a_container_without_the_platform_label_is_not_taken(self):
        if not hasattr(standalone, "registry_name"):
            self.fail("R11-56")
        self.assertEqual(standalone.registry_name(found({"poc-registry"}, labelled=False)), "paas-registry")

    def test_platform_toml_wins_and_is_checked(self):
        if not hasattr(standalone, "registry_name"):
            self.fail("R11-56")
        self.assertEqual(standalone.registry_name(found({"poc-registry"}), {"registry_container": "mine"}), "mine")
        with self.assertRaises(standalone.SetupError):
            standalone.registry_name(found(set()), {"registry_container": "x; rm -rf /"})

    def test_only_names_pctl_starts_are_created_again(self):
        if not hasattr(standalone, "REGISTRY_NAMES"):
            self.fail("R11-56")
        argv = standalone.registry_argv("poc-registry")
        self.assertIn("poc-registry:/var/lib/registry", argv)
        self.assertEqual(argv[argv.index("--name") + 1], "poc-registry")
        with self.assertRaises(standalone.SetupError):
            standalone.registry_argv("someone-elses")
        info = {"Name": "/poc-registry", "Config": {"Labels": {"paas.platform": "true"}},
                "Mounts": [{"Type": "volume", "Name": "poc-registry", "Destination": "/var/lib/registry"}]}
        self.assertTrue(standalone.registry_recreatable(info))
        self.assertFalse(standalone.registry_recreatable({**info, "Mounts": [
            {"Type": "volume", "Name": "paas-registry", "Destination": "/var/lib/registry"}]}))   # another one's data


class PocPathServer(tig.Base):
    """The live server's layout: poc-registry, started by an older seed (deletes on), no registry_container."""

    def setUp(self):
        super().setUp()
        self.docker.names = ("poc-registry",)
        self.docker.registry_env = ["REGISTRY_LOG_LEVEL=info"]

    def runs(self):
        return [c for c in self.docker.log if c[:3] in (["docker", "rm", "-f"], ["docker", "run", "-d"])]

    def test_the_upgrade_settles_it_on_its_own_volume(self):
        r = imagegc.settle(pctl, self.ctx, reg=self.reg)
        self.assertEqual(r, {"recreated": True}, "0.24: skipped, no registry container (paas-registry)")
        rm, run = self.runs()
        self.assertEqual(rm, ["docker", "rm", "-f", "poc-registry"])
        self.assertIn("poc-registry:/var/lib/registry", run)
        self.assertIn("REGISTRY_STORAGE_DELETE_ENABLED=false", run)

    def test_the_daily_collection_collects_it(self):
        self.reg.push("web", "a")
        self.run_gc()
        self.reg.push("web", "b")
        r = self.run_gc()
        self.assertEqual(len(r["removed"]), 1)
        self.assertTrue(any(c[:2] == ["docker", "exec"] and c[2] == "poc-registry" for c in self.docker.log))

    def test_a_registry_left_as_it_was_is_published_for_the_doctor(self):
        real = self.docker.run

        def run(cmd, **kw):                   # one the owner started on a bind mount: never recreated
            r = real(cmd, **kw)
            if cmd[:2] == ["docker", "inspect"] and cmd[-1] == "poc-registry" and r.returncode == 0:
                info = json.loads(r.stdout)
                if isinstance(info[0].get("Config"), dict):
                    info[0]["Mounts"] = [{"Type": "bind", "Source": "/srv/reg", "Destination": "/var/lib/registry"}]
                r = subprocess.CompletedProcess(cmd, 0, json.dumps(info), "")
            return r
        with mock.patch.object(pctl, "run", run):
            r = imagegc.settle(pctl, self.ctx, reg=self.reg)
        self.assertIn("skipped", r)
        self.assertIn("skipped", imagegc.status(pctl, self.ctx)["settled"])
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            self.assertIn("skipped", imagegc.status(pctl, self.ctx)["settled"])      # what Bridge's doctor reads

    def test_a_server_without_a_registry_is_not_a_finding(self):
        self.docker.names = ()
        r = imagegc.settle(pctl, self.ctx, reg=self.reg)
        self.assertNotIn("skipped", r)
        self.assertIn("absent", r)


if __name__ == "__main__":
    unittest.main()
