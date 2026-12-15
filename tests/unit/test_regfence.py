"""The registry fence (R3-3, B-REGISTRY; pctl/regfence.py): the image registry answers root and the intake only.
The real-kernel half is tests/realistic/registry_fence_e2e.py.
Run: python3 -m unittest discover -s tests/unit -v"""
from __future__ import annotations

import configparser
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import regfence  # noqa: E402
import roles  # noqa: E402

# `nft -j list table inet paas_registry` from nftables 1.0.9 with uids 0 and 64999 on docker0 (handles left out)
LISTING = json.loads('{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "paas_registry"}}, {"chain": {"family": "inet", "table": "paas_registry", "name": "output", "type": "filter", "hook": "output", "prio": -5, "policy": "accept"}}, {"chain": {"family": "inet", "table": "paas_registry", "name": "forward", "type": "filter", "hook": "forward", "prio": -5, "policy": "accept"}}, {"rule": {"family": "inet", "table": "paas_registry", "chain": "output", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}}, {"match": {"op": "==", "left": {"ct": {"key": "ip daddr", "dir": "original"}}, "right": {"prefix": {"addr": "127.0.0.0", "len": 8}}}}, {"match": {"op": "==", "left": {"ct": {"key": "proto-dst", "dir": "original"}}, "right": 5000}}, {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"match": {"op": "!=", "left": {"meta": {"key": "skuid"}}, "right": {"set": [0, 64999]}}}, {"reject": {"type": "tcp reset"}}, {"counter": {"packets": 3, "bytes": 180}}]}}, {"rule": {"family": "inet", "table": "paas_registry", "chain": "output", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}}, {"match": {"op": "==", "left": {"ct": {"key": "ip6 daddr", "dir": "original"}}, "right": "::1"}}, {"match": {"op": "==", "left": {"ct": {"key": "proto-dst", "dir": "original"}}, "right": 5000}}, {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"match": {"op": "!=", "left": {"meta": {"key": "skuid"}}, "right": {"set": [0, 64999]}}}, {"reject": {"type": "tcp reset"}}, {"counter": {"packets": 3, "bytes": 180}}]}}, {"rule": {"family": "inet", "table": "paas_registry", "chain": "output", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "docker0"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 5000}}, {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"match": {"op": "!=", "left": {"meta": {"key": "skuid"}}, "right": {"set": [0, 64999]}}}, {"reject": {"type": "tcp reset"}}, {"counter": {"packets": 3, "bytes": 180}}]}}, {"rule": {"family": "inet", "table": "paas_registry", "chain": "forward", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "docker0"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 5000}}, {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"drop": null}, {"counter": {"packets": 3, "bytes": 180}}]}}]}')


def done(stdout="", rc=0, stderr=""):
    return subprocess.CompletedProcess([], rc, stdout, stderr)


class Rules(unittest.TestCase):
    def test_every_rule_names_the_users_and_the_bridge(self):
        r = regfence.rules([64999, 0, 0], "docker0")
        self.assertEqual(r.count("meta skuid != { 0, 64999 }"), 3)
        self.assertIn("ct original ip daddr 127.0.0.0/8 ct original proto-dst 5000", r)
        self.assertIn("ct original ip6 daddr ::1 ct original proto-dst 5000", r)
        self.assertEqual(r.count('oifname "docker0" tcp dport 5000'), 2)
        self.assertEqual(r.count("reject with tcp reset"), 3)
        self.assertEqual(r.count(" drop"), 1)
        self.assertTrue(r.startswith("table inet paas_registry\ndelete table inet paas_registry\n"))

    def test_bad_uid_lists_are_refused(self):
        for bad in ([], [-1], ["0"], [0, 1.5]):
            with self.assertRaises(regfence.FenceError):
                regfence.rules(bad, "docker0")

    def test_the_loaded_table_reads_back_as_expected(self):
        self.assertEqual(regfence.shape(LISTING), regfence.expected_shape([0, 64999], "docker0"))
        self.assertNotEqual(regfence.shape(LISTING), regfence.expected_shape([0, 64998], "docker0"))
        self.assertNotEqual(regfence.shape(LISTING), regfence.expected_shape([0, 64999], "br0"))
        self.assertNotEqual(regfence.shape(LISTING), regfence.expected_shape([0], "docker0"))


class Status(unittest.TestCase):
    def test_current(self):
        with mock.patch.object(regfence, "_nft", return_value=done(json.dumps(LISTING))):
            st = regfence.status([0, 64999], "docker0")
        self.assertTrue(st["loaded"] and st["current"], st)

    def test_loaded_for_other_users(self):
        with mock.patch.object(regfence, "_nft", return_value=done(json.dumps(LISTING))):
            st = regfence.status([0, 1234], "docker0")
        self.assertTrue(st["loaded"])
        self.assertFalse(st["current"])
        self.assertIn("apply", st["why"])

    def test_a_rule_taken_out_is_not_current(self):
        cut = json.loads(json.dumps(LISTING))
        rules = [i for i, x in enumerate(cut["nftables"]) if "rule" in x]
        del cut["nftables"][rules[0]]
        with mock.patch.object(regfence, "_nft", return_value=done(json.dumps(cut))):
            self.assertFalse(regfence.status([0, 64999], "docker0")["current"])

    def test_not_loaded(self):
        with mock.patch.object(regfence, "_nft", return_value=done("", 1, "Error: No such file or directory")):
            st = regfence.status([0], "docker0")
        self.assertEqual((st["loaded"], st["current"]), (False, False))
        self.assertEqual(st["why"], "the registry fence is not loaded")

    def test_unreadable_answer(self):
        with mock.patch.object(regfence, "_nft", return_value=done("{not json")):
            st = regfence.status([0], "docker0")
        self.assertFalse(st["current"])

    def test_apply_raises_when_nft_refuses(self):
        with mock.patch.object(regfence, "_nft", return_value=done("", 1, "Error: Operation not supported")):
            with self.assertRaises(regfence.FenceError):
                regfence.apply([0], "docker0")


class Host(unittest.TestCase):
    def test_bridge_name(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "daemon.json"
            self.assertEqual(regfence.bridge_name(p), "docker0")              # no file
            p.write_text('{"bridge": "br-paas"}')
            self.assertEqual(regfence.bridge_name(p), "br-paas")
            for bad in ('{"bridge": "none"}', '{"bridge": "x\\"; drop"}', '{"bridge": "averyveryverylongname"}',
                        "[1]", "{"):
                p.write_text(bad)
                self.assertEqual(regfence.bridge_name(p), "docker0", bad)

    def test_allowed_uids(self):
        with mock.patch.object(regfence.pwd, "getpwnam", side_effect=KeyError):
            self.assertEqual(regfence.allowed_uids(), [0])
        with mock.patch.object(regfence.pwd, "getpwnam", return_value=mock.Mock(pw_uid=997)):
            self.assertEqual(regfence.allowed_uids(), [0, 997])

    def test_finding(self):
        with mock.patch.object(regfence, "status", return_value={"current": False, "why": "not loaded"}):
            f = regfence.finding(registry_present=True)
            self.assertEqual((f["severity"], f["kind"]), ("high", "registry_open"))
            self.assertIsNone(regfence.finding(registry_present=False))
        with mock.patch.object(regfence, "status", return_value={"current": True}):
            self.assertIsNone(regfence.finding(registry_present=True))


class Wiring(unittest.TestCase):
    def test_boot_fences_before_anything_starts(self):
        src = (ROOT / "pctl" / "pctl.py").read_text()
        body = src[src.index("def boot(ctx: Ctx) -> dict:"):]
        self.assertLess(body.index("fence_registry(ctx)"), body.index("edge_up(ctx)"))

    def test_setup_fences_before_the_registry_starts(self):
        src = (ROOT / "pctl" / "standalone.py").read_text()
        body = src[src.index("def _start_registry"):]
        self.assertLess(body.index("regfence.apply()"), body.index('"docker", "run"'))

    def test_roles(self):
        args = mock.Mock(cmd="registry-fence", action="status")
        self.assertEqual(roles.required_role(args), "read")
        for action in ("apply", "remove"):
            args.action = action
            self.assertEqual(roles.required_role(args), "admin")

    def test_the_unit_runs_before_docker_and_never_opens_on_stop(self):
        c = configparser.ConfigParser(strict=False, interpolation=None)
        c.optionxform = str
        c.read_string((ROOT / "host" / "systemd" / "paas-registry-fence.service").read_text())
        self.assertIn("docker.service", c["Unit"]["Before"].split())
        self.assertIn("docker.service", c["Install"]["WantedBy"].split())
        self.assertNotIn("Requires", c["Unit"])
        self.assertNotIn("ExecStop", c["Service"])
        self.assertEqual(c["Service"]["ExecStart"], "/usr/local/sbin/pctl registry-fence apply")
        self.assertIn("paas-registry-fence.service", (ROOT / "host" / "bootstrap.sh").read_text())


if __name__ == "__main__":
    unittest.main()
