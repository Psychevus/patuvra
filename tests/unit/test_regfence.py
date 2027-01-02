"""The registry fence (R3-3, B-REGISTRY; pctl/regfence.py): the image registry answers root only.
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

    def test_the_door_the_intake_had_is_not_the_rule_any_more(self):
        self.assertEqual(regfence.ALLOWED, (0,))
        with mock.patch.object(regfence, "_nft", return_value=done(json.dumps(LISTING))):      # 0.26's: one uid more
            self.assertFalse(regfence.status()["current"])        # said, and the next boot or setup loads the new ones

    def test_finding(self):
        with mock.patch.object(regfence, "status", return_value={"current": False, "why": "not loaded"}):
            f = regfence.finding(registry_present=True)
            self.assertEqual((f["severity"], f["kind"]), ("high", "registry_open"))
            self.assertIn("Fix: pctl registry-fence apply", f["detail"])      # up to 0.26: `systemctl enable --now` of a unit that counts as active already
            self.assertIsNone(regfence.finding(registry_present=False))
        with mock.patch.object(regfence, "status", return_value={"current": True}):
            self.assertIsNone(regfence.finding(registry_present=True))


class Wiring(unittest.TestCase):
    def test_boot_fences_before_anything_starts(self):
        """The registry answers root only: at a start of the server its fence stands before the proxy, and before any app, comes up."""
        import hostboot
        did = []

        class Stop(BaseException):
            pass

        def proxy(*a):
            did.append("proxy")
            raise Stop
        p = mock.Mock(fence_registry=lambda ctx: did.append("fence"), edge_up=proxy, fenced_now=lambda ctx, renew: None, PctlError=RuntimeError)
        with mock.patch.multiple(hostboot, desired=mock.Mock(), svcfence=mock.Mock(keep=lambda *a, **k: did.append("apps' fence")), egress=mock.Mock(keep=lambda *a, **k: did.append("where apps may go")), overload=mock.Mock()), self.assertRaises(Stop):
            hostboot.boot(p, mock.Mock())
        self.assertEqual(did, ["fence", "apps' fence", "where apps may go", "proxy"])
        self.assertEqual([c for c in p.mock_calls if "start" in str(c)], [])

    def test_setup_fences_before_the_registry_starts(self):
        import standalone
        did = []

        def run(argv, **kw):
            did.append(argv[1])
            return done(rc=1)                                       # no registry container yet
        p = mock.Mock(run=run, PctlError=RuntimeError)
        with mock.patch.object(regfence, "apply", side_effect=lambda: did.append("fence")):
            standalone._start_registry(p)
        self.assertEqual(did, ["fence", "inspect", "run"])
        did.clear()
        with mock.patch.object(regfence, "apply", side_effect=regfence.FenceError("nft said no")):
            with self.assertRaisesRegex(RuntimeError, "stays off: nft said no"):
                standalone._start_registry(p)
        self.assertEqual(did, [], "no registry without its fence")

    def test_the_command_loads_the_other_fences_as_well_and_does_not_wait_for_a_docker_that_waits_for_it(self):
        import cmd_platform
        import egress
        import svcfence
        for state, docker in (("active", True), ("inactive", False), ("activating", False)):
            said, asked = [], []
            with mock.patch.object(regfence, "apply", return_value={"uids": [0], "bridge": "docker0"}), \
                    mock.patch.object(cmd_platform, "pctl", mock.Mock(run=lambda cmd, check=True: done(state + "\n") if cmd[-1] == "docker.service" else self.fail(cmd))), \
                    mock.patch.object(svcfence, "keep", lambda p, ctx, docker, again: asked.append((docker, again)) or docker), \
                    mock.patch.object(egress, "keep", lambda p, ctx, docker, again: asked.append(("egress", docker, again)) or docker):
                rc = cmd_platform.cmd_registry_fence(mock.Mock(), mock.Mock(action="apply"), lambda res, text: said.append(text), "admin", "cli")
            self.assertEqual((rc, asked), (0, [(docker, True), ("egress", docker, True)]))
            self.assertRegex(said[0], "the one between the apps of a data service: " + ("loaded$" if docker else r"NOT loaded \(pctl audit\); the places that some apps may go to: NOT loaded \(pctl audit\)$"))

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
