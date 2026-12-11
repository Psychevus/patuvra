"""The systemd units in host/systemd: a long-running part of the platform outlives a stop of Docker.
Run: python3 -m unittest discover -s tests/unit -v"""
import configparser
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def unit(path: Path) -> configparser.ConfigParser:
    c = configparser.ConfigParser(strict=False, interpolation=None, comment_prefixes=("#", ";"))
    c.optionxform = str
    c.read_string(path.read_text())
    return c


class Units(unittest.TestCase):
    def test_daemons_do_not_die_with_docker(self):
        # Requires= or BindsTo= on docker.service stops a unit when docker is stopped, and nothing starts it again
        # when docker comes back; a daemon that talks to Docker reconnects by itself instead (paas-routes did not:
        # found by the release gate's dockerd-stop-20s, then app-restart left a stale route)
        daemons = []
        for f in sorted((ROOT / "host" / "systemd").glob("paas-*.service")):
            c = unit(f)
            if c.get("Service", "Type", fallback="simple") == "oneshot":
                continue                              # started by a timer or at boot: pulling docker in is right
            if (f.parent / f.name.replace(".service", ".socket")).exists():
                continue                              # socket-activated: the next connection starts it again
            daemons.append(f.name)
            for key in ("Requires", "BindsTo", "PartOf"):
                self.assertNotIn("docker.service", c.get("Unit", key, fallback=""), f"{f.name}: {key}=docker.service")
        self.assertIn("paas-routes.service", daemons)


if __name__ == "__main__":
    unittest.main()
