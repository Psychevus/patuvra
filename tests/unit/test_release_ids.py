"""What a release is: the same desired state gives the same release id in every version of pctl. A new declaration that
found its way into the identity of apps that do not use it would deploy every app of every server once, right after an
upgrade. The ids below were computed by 0.25.0 (bfa2f7f) from the same files."""
import copy
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402

IMAGE = "127.0.0.1:5000/shop@sha256:" + "1" * 64
COMPOSE = {"networks": {"default": {"ipam": {}}}, "volumes": {"data": {}},
           "services": {"web": {"image": IMAGE, "user": "1000:1000", "networks": {"default": None}, "environment": {"A": "1"},
                                "healthcheck": {"test": ["CMD", "true"]},
                                "volumes": [{"type": "volume", "source": "data", "target": "/data"}]},
                        "worker": {"image": IMAGE, "user": "1000:1000", "networks": {"default": None}, "command": ["work"]}}}
PLAIN = """name = "shop"
route_service = "web"
port = 8080
health_path = "/healthz"
[env.production]
hosts = ["shop.example.com"]
[env.preview]
memory = "128m"
"""
FULL = """name = "shop"
route_service = "web"
port = 8080
health_path = "/healthz"
watch_path = "/"
[defaults]
memory = "256m"
cpus = 0.5
[env.production]
hosts = ["shop.example.com"]
strategy = "recreate"
[env.preview]
memory = "128m"
[backup]
volumes = ["data"]
[migration]
kind = "expand"
note = "adds orders.ref"
[jobs.report]
service = "worker"
command = ["python", "report.py"]
schedule = "0 3 * * *"
[release]
command = ["python", "migrate.py"]
service = "web"
timeout = "10m"
"""
PREVIEW = 'images = { web = "127.0.0.1:5000/shop@sha256:' + "2" * 64 + '" }\n'
IDS = {"plain": {"production": "c6b53a261a15c0a43b14b48d0e2fadcfb6a9ee20999ac656b0620ff213b1e3ac",
                 "pr-7": "26c012715044e54caff2ca3d0e02914d8246cfa3abc84271a7a08d03eefc2f4d"},
       "full": {"production": "412848219388181ae5d7fc75160be44daf541240098306c01f8f58278cc70aea",
                "pr-7": "c43eb94dae1f16a9d1ee9863d0e502301ac5dfb9b4706446c894b4cc561b4f1d"}}


class SameIds(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        conf = self.d / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.d}/state"\nrun_dir = "{self.d}/run"\nmemory_budget = "4g"\ndomain = "example.com"\n'
                        '[policy]\nallowed_registries = ["127.0.0.1:5000/"]\nmax_memory = "2g"\n')
        self.ctx = pctl.Ctx(conf)

    def ids(self, paas: str) -> dict[str, str]:
        repo = self.d / "repo"
        shutil.rmtree(repo, True)
        (repo / "apps" / "shop" / "previews").mkdir(parents=True)
        (repo / "apps" / "shop" / "paas.toml").write_text(paas)
        (repo / "apps" / "shop" / "compose.yaml").write_text("services: {}\n")
        (repo / "apps" / "shop" / "previews" / "pr-7.toml").write_text(PREVIEW)
        with mock.patch.object(pctl, "normalize_compose", side_effect=lambda d: copy.deepcopy(COMPOSE)):
            specs = {env: pctl.build_spec(self.ctx, "shop", env, repo=repo) for env in ("production", "pr-7")}
        self.assertEqual({env: s["violations"] for env, s in specs.items()}, {"production": [], "pr-7": []})
        return {env: s["release"] for env, s in specs.items()}

    def test_an_app_that_declares_nothing(self):
        self.assertEqual(self.ids(PLAIN), IDS["plain"])

    def test_an_app_that_declares_everything_0_25_knew(self):
        self.assertEqual(self.ids(FULL), IDS["full"])

    def test_what_0_26_added_is_a_new_release_only_where_it_is_written(self):
        new = self.ids(FULL + '[data]\nwrites = 2\nreads = "1..2"\n')
        self.assertNotEqual(new["production"], IDS["full"]["production"])


if __name__ == "__main__":
    unittest.main()
