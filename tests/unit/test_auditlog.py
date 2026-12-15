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


if __name__ == "__main__":
    unittest.main()
