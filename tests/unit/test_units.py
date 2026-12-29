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

    def test_stopping_a_unit_that_serves_is_not_a_failure(self):
        # pctl turns SIGTERM into exit status 143 (cli.py), which systemd takes for a failure: after an install or an
        # upgrade, which stop these, the doctor said "a unit of the platform failed and stayed so" until its next use (R14-100)
        self.assertIn("sys.exit(143)", (ROOT / "pctl" / "cli.py").read_text())
        serve = [f.name for f in sorted((ROOT / "host" / "systemd").glob("paas-*.service"))
                 for c in [unit(f)] if c.get("Service", "Type", fallback="simple") == "simple"
                 and c.get("Service", "ExecStart").split()[0].endswith("/pctl")]
        self.assertEqual(serve, ["paas-console-broker.service", "paas-docker-guard.service", "paas-hostctl.service"])
        for name in serve:
            self.assertEqual(unit(ROOT / "host" / "systemd" / name).get("Service", "SuccessExitStatus", fallback=""), "143", name)


if __name__ == "__main__":
    unittest.main()
