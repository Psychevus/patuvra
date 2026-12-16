"""The audit trail's journal copy (pctl/auditlog.py, docs/audit.md): what is sent to journald, how the export reads the
journal's trusted fields, and how it finds events that only the broker-writable file, or only the journal, has."""
import json
import os
import socket
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import auditlog  # noqa: E402

EV = {"ts": "2026-12-15T01:00:00Z", "event": "deploy.succeeded", "app": "shop", "env": "prod", "actor": "root"}
FORGED = {"ts": "2026-12-15T01:05:00Z", "event": "deploy.succeeded", "app": "shop", "env": "prod", "actor": "alice"}


def journal_line(rec, unit, uid="0", pid="123"):
    return json.dumps({"MESSAGE": json.dumps(rec, sort_keys=True, separators=(",", ":")), "SYSLOG_IDENTIFIER": "paas-event",
                       "_SYSTEMD_UNIT": unit, "_UID": uid, "_PID": pid, "_COMM": "python3", "_BOOT_ID": "b1"})


class Send(unittest.TestCase):
    def test_native_protocol_reaches_a_datagram_socket(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "socket")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            srv.bind(path)
            try:
                self.assertTrue(auditlog.send(EV, path))
                data = srv.recv(65536).decode()
            finally:
                srv.close()
        fields = dict(line.split("=", 1) for line in data.strip().split("\n"))
        self.assertEqual(fields["SYSLOG_IDENTIFIER"], "paas-event")
        self.assertEqual(fields["PAAS_EVENT"], "deploy.succeeded")
        self.assertEqual(json.loads(fields["MESSAGE"]), EV)

    def test_nothing_that_could_inject_a_field_or_overflow(self):
        self.assertIsNone(auditlog.encode({"event": "x\n_SYSTEMD_UNIT=forged"}))
        self.assertNotIn("\n_SYSTEMD", auditlog.encode({"event": "x", "note": "a\n_SYSTEMD_UNIT=forged"}).decode()
                         .split("MESSAGE=", 1)[1].split("\nPRIORITY")[0])          # JSON escapes the newline
        self.assertIsNone(auditlog.encode({"event": "x", "blob": "a" * 60000}))
        self.assertFalse(auditlog.send(EV, "/nonexistent/socket"))


class Export(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        self.ctx = types.SimpleNamespace(state=self.state)
        removed = {"ts": "2026-12-15T01:02:00Z", "event": "rollback.started", "app": "shop", "env": "prod"}
        (self.state / "events.jsonl").write_text("\n".join(json.dumps(e) for e in (EV, FORGED)) + "\n")
        self.out = "\n".join([journal_line(EV, "paas-reconcile.service"),
                              journal_line(removed, "paas-console-broker.service"), "not json"])
        self.calls = []

    def tearDown(self):
        self.tmp.cleanup()

    def runner(self, argv, **kw):
        self.calls.append(argv)
        return types.SimpleNamespace(returncode=0, stdout=self.out, stderr="")

    def test_sources_and_both_kinds_of_gap(self):
        r = auditlog.export(self.ctx, "2026-12-15T00:00:00Z", None, None, self.runner)
        self.assertIn("SYSLOG_IDENTIFIER=paas-event", self.calls[0])
        self.assertEqual([e["source"]["systemd_unit"] for e in r["events"]],
                         ["paas-reconcile.service", "paas-console-broker.service"])
        s = r["summary"]
        self.assertEqual((s["journal"], s["file"]), (2, 2))
        self.assertEqual(s["only_in_file"], [FORGED])              # added to the file, never sent: forged or lost
        self.assertEqual([e["event"] for e in s["only_in_journal"]], ["rollback.started"])   # removed from the file
        self.assertEqual(s["by_source"], {"paas-reconcile.service": 1, "paas-console-broker.service": 1})

    def test_the_window_bounds_the_file_too(self):
        s = auditlog.export(self.ctx, "2026-12-15T01:04:00Z", None, None, self.runner)["summary"]
        self.assertEqual(s["file"], 1)

    def test_written_to_a_new_file_only(self):
        out = self.state / "audit.jsonl"
        r = auditlog.export(self.ctx, "2026-12-15T00:00:00Z", None, str(out), self.runner)
        self.assertEqual(r["events"], 2)
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o600")
        self.assertIn('"summary"', out.read_text().splitlines()[-1])
        with self.assertRaises(FileExistsError):
            auditlog.export(self.ctx, "2026-12-15T00:00:00Z", None, str(out), self.runner)

    def test_a_failing_journalctl_is_an_error_not_an_empty_trail(self):
        bad = lambda argv, **kw: types.SimpleNamespace(returncode=1, stdout="", stderr="No journal files")  # noqa: E731
        with self.assertRaises(RuntimeError):
            auditlog.export(self.ctx, "2026-12-15T00:00:00Z", None, None, bad)


class Systemd252Times(unittest.TestCase):
    """r3 of the 0.23.0 gate: Debian 12's journalctl (systemd 252) refused "--since 2026-12-16T03:28:06Z" ("Failed to
    parse timestamp"), so every export there failed. journalctl is now given "@seconds", which every systemd reads;
    relative forms are resolved by systemd-analyze; the journal and the file are cut by the same ISO window."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        self.ctx = types.SimpleNamespace(state=self.state)
        early = {"ts": "2026-12-16T03:28:03Z", "event": "deploy.started", "app": "shop", "env": "prod"}
        inside = {"ts": "2026-12-16T03:28:08Z", "event": "deploy.succeeded", "app": "shop", "env": "prod"}
        (self.state / "events.jsonl").write_text("\n".join(json.dumps(e) for e in (early, inside)) + "\n")
        self.out = "\n".join(journal_line(e, "paas-reconcile.service") for e in (early, inside))
        self.calls = []

    def tearDown(self):
        self.tmp.cleanup()

    def systemd252(self, argv, **kw):
        """journalctl 252 reads "@N", "YYYY-MM-DD HH:MM:SS" and relative words, not ISO "T...Z"."""
        self.calls.append(argv)
        if argv[0] == "systemd-analyze":
            if argv[2] == "30 days ago":
                return types.SimpleNamespace(returncode=0, stderr="", stdout=(
                    "  Original form: 30 days ago\nNormalized form: Mon 2026-11-16 03:28:06 UTC\n"
                    "   UNIX seconds: @1794799686.250000\n       From now: 4 weeks 2 days ago\n"))
            return types.SimpleNamespace(returncode=1, stdout="", stderr=f"Failed to parse \"{argv[2]}\": Invalid argument")
        for flag in ("--since", "--until"):
            if flag in argv:
                v = argv[argv.index(flag) + 1]
                if "T" in v or v.endswith("Z"):
                    return types.SimpleNamespace(returncode=1, stdout="", stderr=f"Failed to parse timestamp: {v}")
        return types.SimpleNamespace(returncode=0, stdout=self.out, stderr="")

    def journalctl(self):
        return [a for a in self.calls if a[0] == "journalctl"][-1]

    def test_an_iso_time_reaches_journalctl_as_unix_seconds(self):
        r = auditlog.export(self.ctx, "2026-12-16T03:28:06Z", "2026-12-16T03:30:00Z", None, self.systemd252)
        argv = self.journalctl()
        self.assertEqual(argv[argv.index("--since") + 1], "@1797391681")          # 03:28:06 less the slack
        self.assertEqual(argv[argv.index("--until") + 1], "@1797391805")
        s = r["summary"]
        self.assertEqual((s["since"], s["until"]), ("2026-12-16T03:28:06Z", "2026-12-16T03:30:00Z"))

    def test_the_journal_side_is_cut_by_the_same_window_as_the_file(self):
        s = auditlog.export(self.ctx, "2026-12-16T03:28:06Z", None, None, self.systemd252)["summary"]
        self.assertEqual((s["journal"], s["file"], s["only_in_file_count"], s["only_in_journal_count"]), (1, 1, 0, 0))

    def test_a_date_alone_is_midnight_utc_and_a_relative_time_is_resolved(self):
        s = auditlog.export(self.ctx, "2026-12-16", None, None, self.systemd252)["summary"]
        self.assertEqual(s["since"], "2026-12-16T00:00:00Z")
        s = auditlog.export(self.ctx, "30 days ago", None, None, self.systemd252)["summary"]
        self.assertEqual(s["since"], "2026-11-16T03:28:06Z")
        self.assertEqual(s["journal"], 2)
        self.assertTrue(self.journalctl()[self.journalctl().index("--since") + 1].startswith("@"))

    def test_a_time_nobody_can_read_is_an_error(self):
        with self.assertRaises(ValueError):
            auditlog.export(self.ctx, "next blue moon", None, None, self.systemd252)


if __name__ == "__main__":
    unittest.main()
