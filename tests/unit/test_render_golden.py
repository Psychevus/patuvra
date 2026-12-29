"""What the renderer writes for a release is what its containers become, and a change of it reaches every app: at the next
boot without a word, or, with RENDER_VERSION raised, at the first reconcile after the upgrade, which the upgrade's plan
then says (UPG-18 of the reassessment of 0.25.0). This test holds the whole output for two fixed releases, so that
no change of it goes in unseen.

When it fails: either undo the change of the output, or raise RENDER_VERSION in pctl/pctl.py (every environment is
deployed again after the upgrade; say so in the CHANGELOG) and write the new output down with
    PAAS_RENDER_GOLDEN=write python3 -m unittest test_render_golden
Two kinds of change need no new RENDER_VERSION: one that only touches releases using something new, and one that may come
to each environment with its next release or the next boot, which starts every container anyway, and needs no deploy of its
own (0.27: tcp_notsent_lowat). Write the output down, and say it in the CHANGELOG and why in the commit."""
import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402

GOLDEN = Path(__file__).parent / "render_golden.json"


def spec(**kw):
    envc = {"hosts": ["app.example.com"], "memory": "256m", "cpus": 0.5, "pids": 200, "read_only": True, "secrets_for": ["web"]}
    return {"app": "shop", "env": "production", "release": "0123456789abcdef" * 4, "project": "shop-production-0123456789ab",
            "compose": {"services": {"web": {"image": "127.0.0.1:5000/shop@sha256:" + "a" * 64, "networks": None}},
                        "volumes": {"data": None}, **kw.pop("compose", {})},
            "env_config": {**envc, **kw.pop("envc", {})},
            "meta": {"route_service": "web", "port": 8080, "health_path": "/healthz", **kw.pop("meta", {})}, **kw}


def plain():
    return spec()


def everything():
    return spec(compose={"services": {"web": {"image": "x@sha256:" + "a" * 64, "stop_grace_period": "30s", "init": False, "user": "10001:10001",
                                              "volumes": [{"type": "volume", "source": "data", "target": "/data", "volume": {}}],
                                              "networks": {"default": None, "back": {"aliases": ["w"]}}},
                                      "worker": {"image": "x@sha256:" + "b" * 64}},
                         "volumes": {"data": {}, "cache": None}, "networks": {"back": {}}},
                envc={"egress": "none", "replicas": 2, "compat": "vercel", "variables": {"APP_ENV": "x"}},
                meta={"host_dirs": [{"type": "bind", "source": "/srv/files", "target": "/files", "read_only": True}],
                      "bindings": {"DATABASE_URL": {"service": "maindb", "kind": "postgres", "database": "shop", "role": "shop"}}},
                _secret_keys=["API_TOKEN"])


class Golden(unittest.TestCase):
    maxDiff = None

    def test_the_output_is_the_one_written_down_for_this_render_version(self):
        ctx = SimpleNamespace(p={}, run=Path("/run/paas"), state=Path("/var/lib/paas"))
        now = {"render": pctl.RENDER_VERSION, "plain": pctl.render_override(ctx, plain()),
               "everything": pctl.render_override(ctx, everything())}
        now = json.loads(json.dumps(now, sort_keys=True))
        if os.environ.get("PAAS_RENDER_GOLDEN") == "write":
            GOLDEN.write_text(json.dumps(now, indent=1, sort_keys=True) + "\n")
        self.assertEqual(now, json.loads(GOLDEN.read_text()), __doc__)


if __name__ == "__main__":
    unittest.main()
