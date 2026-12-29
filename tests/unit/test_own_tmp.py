"""What /tmp is in an app's container (composefile.places, composed; R14-253). The platform gives each service 64 MB of memory there. One whose own
file says something about /tmp keeps that: Compose refuses two mounts in one place, so with both it could not be deployed at all."""
import json
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import composefile  # noqa: E402
import diagnose  # noqa: E402
import pctl  # noqa: E402
import storedrelease  # noqa: E402

IMAGE = "127.0.0.1:5000/shop@sha256:" + "a" * 64
VOLUME = {"type": "volume", "source": "data", "target": "/tmp"}
# what the app's file says, and what is mounted at /tmp then: a tmpfs with these options, or its volume
CASES = [({}, "size=64m"), ({"tmpfs": ["/run"]}, "size=64m"), ({"tmpfs": ["/tmp"]}, "size=64m"), ({"tmpfs": "/tmp"}, "size=64m"), ({"tmpfs": ["/tmp/"]}, "size=64m"),
         ({"tmpfs": ["/run:size=8m", "/tmp:uid=1000,mode=0700"]}, "uid=1000,mode=0700,size=64m"), ({"tmpfs": ["/tmp:size=256m,uid=1000"]}, "size=256m,uid=1000"),
         ({"tmpfs": ["/tmp:mode=1777,size=16m"]}, "mode=1777,size=16m"), ({"tmpfs": ["/tmp/cache", "/tmpx"]}, "size=64m"),
         ({"volumes": [VOLUME]}, "volume"), ({"volumes": [{**VOLUME, "target": "/tmp/deep"}]}, "size=64m")]


def compose_cli():
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0
    except OSError:
        return False


class OwnTmp(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.ctx = types.SimpleNamespace(p={"exec_dir": str(self.d / "exec")}, run=self.d / "run", state=self.d / "state")

    def staged(self, says: dict) -> Path:
        """The two files that Compose reads for a release whose service says this."""
        spec = {"app": "shop", "env": "production", "release": "0123456789abcdef" * 4, "project": "shop-production-0123456789ab",
                "compose": {"services": {"web": {"image": IMAGE, "networks": {"default": None}, **says}}, "volumes": {"data": None}},
                "env_config": {"hosts": [], "memory": "256m", "cpus": 0.5, "pids": 200, "read_only": True, "secrets_for": ["web"]},
                "meta": {"route_service": "web", "port": 8080, "health_path": "/healthz"}}
        return storedrelease.stage_release(pctl, self.ctx, spec)

    def test_what_is_there(self):
        for says, want in CASES:
            with self.subTest(says=says):
                there = {}
                for name in ("compose.json", "override.json"):
                    s = json.loads((self.staged(says) / name).read_text())["services"]["web"]
                    for at, _, options in (t.partition(":") for t in s.get("tmpfs") or []):
                        self.assertNotIn(at.rstrip("/"), there, "two mounts in one place")
                        there[at.rstrip("/")] = options
                    for v in s.get("volumes") or []:
                        self.assertNotIn(v["target"], there, "two mounts in one place")
                        there[v["target"]] = "volume"
                self.assertEqual(there["/tmp"], want)

    @unittest.skipUnless(compose_cli(), "needs the docker compose CLI")
    def test_compose_takes_it(self):
        for says, want in CASES:
            d = self.staged(says)
            r = subprocess.run(["docker", "compose", "-p", "shop", "-f", d / "compose.json", "-f", d / "override.json", "config", "--format", "json"],
                               capture_output=True, text=True, timeout=60)
            with self.subTest(says=says):
                self.assertEqual((r.returncode, r.stderr[-300:]), (0, ""))
                web = json.loads(r.stdout)["services"]["web"]
                self.assertEqual([t.partition(":")[2] for t in web.get("tmpfs") or [] if t.partition(":")[0].rstrip("/") == "/tmp"]
                                 + ["volume" for v in web.get("volumes") or [] if v["target"] == "/tmp"], [want])

    def test_the_file_itself_stays_what_it_is(self):
        """What a release is goes by the app's own words: the id of one that serves must not change with an upgrade of the platform."""
        compose = {"services": {"web": {"image": IMAGE, "tmpfs": ["/tmp"]}}, "volumes": {"data": None}}
        before = json.dumps(compose)
        self.assertEqual(composefile.composed(compose)["services"]["web"]["tmpfs"], ["/tmp:size=64m"])
        self.assertEqual(json.dumps(compose), before)

    def test_a_folder_in_memory_is_the_services_own(self):
        """R14-284: `tmpfs: /var/cache/app`, as the guide says for a folder that is written at run time, had the owner of the image's folder: root."""
        def there(user, *entries):
            return composefile.composed({"services": {"web": {"image": IMAGE, "user": user, "tmpfs": [*entries]}}})["services"]["web"]["tmpfs"]
        self.assertEqual(there("1000:1001", "/var/cache/app", "/run:size=8m,mode=700"), ["/var/cache/app:uid=1000,gid=1001", "/run:size=8m,mode=700,uid=1000,gid=1001"])
        self.assertEqual(there("1000", "/run"), ["/run:uid=1000,gid=1000"])
        self.assertEqual(there("1000:1000", "/run:uid=5,gid=5", "/x:size=1m,uid=5"), ["/run:uid=5,gid=5", "/x:size=1m,uid=5"], "the file says whose it is")
        self.assertEqual(there("1000:1000", "/tmp", "/dev/shm:size=1m"), ["/tmp:size=64m", "/dev/shm:size=1m"], "everybody's")
        self.assertEqual(composefile.composed({"services": {"web": {"tmpfs": "/run"}}})["services"]["web"]["tmpfs"], ["/run"])
        once = composefile.composed({"services": {"web": {"image": IMAGE, "user": "1000:1000", "tmpfs": ["/run", "/tmp"]}}})
        self.assertEqual(composefile.composed(once), once)

    def test_a_directory_of_the_server_where_the_app_has_a_volume(self):
        """`pctl validate` and the push say it, not a deploy that fails."""
        media, repo = self.d / "media", self.d / "repo" / "apps" / "shop"
        for d in (media, repo):
            d.mkdir(parents=True)
        conf = self.d / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.d}/state"\nrun_dir = "{self.d}/run"\nmemory_budget = "4g"\ndomain = "example.com"\n[policy]\n'
                        f'allowed_registries = ["127.0.0.1:5000/"]\nmax_memory = "2g"\n[host_dirs.media]\npath = "{media}"\ngrants = ["shop/production:rw"]\n')
        (repo / "paas.toml").write_text('name = "shop"\nroute_service = "web"\nport = 8080\nhealth_path = "/healthz"\n[env.production]\nhosts = ["shop.example.com"]\n'
                                        'host_dirs = { media = "/data/media" }\n')
        for at, want in (("/data", []), ("/data/media", ["host_dirs: compose.yaml mounts something at /data/media already"])):
            compose = {"volumes": {"data": {}}, "services": {"web": {"image": IMAGE, "user": "1000:1000", "networks": {"default": None}, "healthcheck": {"test": ["CMD", "true"]},
                                                                     "volumes": [{"type": "volume", "source": "data", "target": at}]}}}
            with self.subTest(at), mock.patch.object(pctl, "normalize_compose", return_value=compose):
                self.assertEqual(pctl.build_spec(pctl.Ctx(conf), "shop", "production", repo=self.d / "repo")["violations"], want)

    def test_what_compose_refuses_is_said_in_its_words(self):
        said = "services.web.volumes[1]: target /srv/media already mounted as services.web.volumes[0]: invalid compose project"
        got = diagnose.of_record({"result": "failed", "release": "a" * 64, "stage": "health", "error": said}, "shop", "production")
        self.assertEqual((got["class"], got["confidence"]), ("compose_refused", "high"))
        self.assertIn(said, got["evidence"])
        self.assertIn("apps/shop/compose.yaml", got["actions"][0])


if __name__ == "__main__":
    unittest.main()
