"""Signed exports of the audit trail (W-K-ORG, docs/audit.md): made and checked with the real ssh-keygen, changed in every way that matters, and joined."""
import calendar
import contextlib
import functools
import io
import json
import re
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from test_auditlog import journal_line
from test_edge_reliability import pctl

import auditsign
import cmd_apps
import orgs

T0 = 1796000000.0                                                   # 2026-11-30T00:53:20Z


def iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


@unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH's ssh-keygen is not installed")
class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        for d in ("etc/keys", "state", "out"):
            (self.t / d).mkdir(parents=True)
        self.now, self.told, self.events = T0 + 10_000, [], []
        self.ctx = types.SimpleNamespace(state=self.t / "state", run=self.t / "run", conf_path=self.t / "none", conf_was=None, p={"instance_name": "Box"}, event=lambda kind, **kw: self.told.append((kind, kw)))
        self.db = {"users": {}, "invites": {}}
        orgs.make(self.db, "acme", "Acme")
        orgs.set_apps(self.db, "acme", ["shop"])
        for m in (mock.patch.object(pctl, "now", lambda: self.now), mock.patch.object(pctl, "CONF_PATH", self.t / "etc/platform.toml"), mock.patch("users.load", lambda legacy=None: self.db)):
            self.enterContext(m)

    def happened(self, *at: float, app="shop", **kw):
        for t in at:
            self.events.append({"ts": iso(t), "event": "deploy.succeeded", "app": app, **kw})

    def journalctl(self, argv, **kw):
        self.assertEqual(argv[0], "journalctl", "every time was given as a time")
        a, b = (float(argv[argv.index(k) + 1][1:]) for k in ("--since", "--until"))
        rows = [journal_line(e, "paas-reconcile.service") for e in self.events if a <= calendar.timegm(time.strptime(e["ts"], "%Y-%m-%dT%H:%M:%SZ")) <= b]
        return types.SimpleNamespace(returncode=0, stdout="\n".join(rows), stderr="")

    def export(self, name: str, since=T0, until=None, org=None) -> dict:
        return auditsign.export(pctl, self.ctx, iso(since) if isinstance(since, float) else since, until and iso(until), str(self.t / "out" / name), org, "root", self.journalctl)

    def check(self, *names, line=None) -> dict:
        return auditsign.verify([str(self.t / "out" / n) for n in names], line or auditsign.public(pctl))

    def three(self):
        for i in range(3):
            self.happened(self.now - 500, self.now - 20)
            self.export(f"{i + 1}.jsonl", since="last" if i else T0)
            self.now += 3600


class Making(Base):
    def test_a_file_and_its_signature_that_openssh_alone_accepts(self):
        self.happened(T0 + 5, T0 + 50)
        r = self.export("a.jsonl")
        f = self.t / "out/a.jsonl"
        lines = [json.loads(x) for x in f.read_text().splitlines()]
        self.assertEqual([x.get("event") for x in lines], ["deploy.succeeded", "deploy.succeeded", None])
        self.assertEqual(lines[0]["source"]["systemd_unit"], "paas-reconcile.service")
        made = lines[-1]["export"]
        self.assertEqual((made["number"], made["scope"], made["previous"], made["instance"], made["by"], made["until"]), (1, "server", None, "box", "root", iso(self.now - 10)))
        self.assertEqual({oct(x.stat().st_mode & 0o777) for x in (f, Path(r["signature"]))}, {"0o600"})
        (self.t / "signers").write_text(f"patuvra-audit {auditsign.public(pctl)}\n")                # what docs/audit.md tells an auditor to type
        good = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(self.t / "signers"), "-I", "patuvra-audit", "-n", "patuvra-audit", "-s", str(f) + ".sig"], input=f.read_bytes(), capture_output=True)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn(b'Good "patuvra-audit" signature', good.stdout)
        self.assertEqual(self.told, [("audit.exported", {"number": 1, "scope": "server", "since": iso(T0), "until": made["until"], "events": 2, "sha256": r["sha256"], "by": "root"})])
        key = self.t / "etc/keys/audit-signing"
        self.assertEqual(oct(key.stat().st_mode & 0o777), "0o600")
        was = key.read_bytes()
        with self.assertRaisesRegex(auditsign.AuditError, "nothing to export yet"):
            self.export("b.jsonl", since="last")
        self.now += 60
        self.export("b.jsonl", since="last")
        self.assertEqual(key.read_bytes(), was, "one key for all of them")

    def test_the_next_one_goes_on_where_the_last_ended(self):
        with self.assertRaisesRegex(auditsign.AuditError, "give --since a time"):
            self.export("a.jsonl", since="last")
        self.happened(T0 + 5, T0 + 100, T0 + 101, T0 + 102)
        a = self.export("a.jsonl", until=T0 + 100)
        b = self.export("b.jsonl", since="last", until=T0 + 102)
        self.assertEqual((a["events"], b["events"], b["since"]), (2, 2, iso(T0 + 101)), "no second twice and none left out")
        self.assertEqual(b["previous"], {"number": 1, "sha256": a["sha256"], "until": iso(T0 + 100)})

    def test_an_organization_has_its_own_row_of_exports(self):
        self.happened(T0 + 5)
        self.happened(T0 + 6, app="bank")
        self.events += [{"ts": iso(T0 + 7), "event": "org.person", "org": "acme"}, {"ts": iso(T0 + 8), "event": "org.person", "org": "zeta"}, {"ts": iso(T0 + 9), "event": "backup.succeeded"}]
        self.assertEqual((self.export("all.jsonl")["events"], self.export("acme.jsonl", org="acme")["events"]), (5, 2))
        self.now += 60
        r = self.export("acme2.jsonl", since="last", org="acme")
        self.assertEqual((r["number"], r["scope"]), (2, "organization acme"))
        text = (self.t / "out/acme.jsonl").read_text()
        for other in ("bank", "zeta", "backup.succeeded"):
            self.assertNotIn(other, text)
        self.assertTrue(self.check("all.jsonl", "acme.jsonl", "acme2.jsonl")["ok"])
        import users
        with self.assertRaises(users.UserError):
            self.export("x.jsonl", org="nobody")

    def test_two_that_begin_at_once_do_not_get_one_number(self):
        self.happened(T0 + 10)
        self.export("1.jsonl", until=T0 + 100)
        real, second = auditsign.auditlog.gathered, []

        def gathered(*a):                                             # a timer's, while a person's reads the journal
            try:
                with pctl.locked(self.ctx, "audit-export", blocking=False):
                    second.append("goes on beside it")
            except BlockingIOError:
                second.append("waits")
            return real(*a)
        with mock.patch.object(auditsign.auditlog, "gathered", gathered):
            self.export("2.jsonl", since="last")
        self.assertEqual(second, ["waits"])

    def test_only_a_time_that_is_over(self):
        for since, until in ((T0, self.now), (T0, self.now + 9999), (T0 + 50, T0 + 40)):
            with self.assertRaises(auditsign.AuditError):
                self.export("a.jsonl", since=since, until=until)
        self.assertEqual(list((self.t / "out").iterdir()), [])

    def test_what_is_there_is_not_written_over_and_half_of_one_is_not_left(self):
        (self.t / "out/a.jsonl").write_text("mine")
        with self.assertRaises(FileExistsError):
            self.export("a.jsonl")
        self.assertEqual((self.t / "out/a.jsonl").read_text(), "mine")
        (self.t / "out/b.jsonl.sig").write_text("mine too")
        with self.assertRaises(FileExistsError):
            self.export("b.jsonl")
        self.assertEqual(sorted(x.name for x in (self.t / "out").iterdir()), ["a.jsonl", "b.jsonl.sig"])
        with mock.patch.object(auditsign, "_signed", side_effect=auditsign.AuditError("no")), self.assertRaises(auditsign.AuditError):
            self.export("c.jsonl")
        self.assertFalse((self.t / "out/c.jsonl").exists())
        self.assertEqual(self.export("d.jsonl")["number"], 1, "a number is used when there is an export")


class Checking(Base):
    def test_all_of_them_together(self):
        self.three()
        r = self.check("3.jsonl", "1.jsonl", "2.jsonl")
        self.assertEqual((r["ok"], r["gaps"], r["notes"]), (True, [], []))
        self.assertEqual([x["events"] for x in r["files"]], [2, 2, 2])
        self.assertRegex(auditsign.human(r), r"good  .*3\.jsonl  server, number 3: 2 events from ")

    def test_one_letter_changed(self):
        self.three()
        f = self.t / "out/2.jsonl"
        raw = f.read_bytes()
        for i in (0, len(raw) // 2, len(raw) - 2):
            f.write_bytes(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:])
            r = self.check("1.jsonl", "2.jsonl", "3.jsonl")
            self.assertEqual([x["ok"] for x in r["files"]], [True, False, True])
            self.assertFalse(r["ok"])
            self.assertIn("server: number 2 is missing", r["gaps"])
        f.write_bytes(raw + b"\n")
        self.assertFalse(self.check("2.jsonl")["ok"])

    def test_one_that_is_missing(self):
        self.three()
        r = self.check("1.jsonl", "3.jsonl")
        self.assertEqual((r["ok"], r["gaps"]), (False, ["server: number 2 is missing"]))
        r = self.check("2.jsonl", "3.jsonl")
        self.assertEqual((r["ok"], r["notes"]), (True, ["server: these begin with number 2"]), "only whoever has the first can say that")

    def test_signed_by_somebody_else(self):
        self.three()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.t / "other")], check=True)
        other = " ".join((self.t / "other.pub").read_text().split()[:2])
        self.assertFalse(self.check("1.jsonl", line=other)["ok"])
        f = self.t / "out/1.jsonl"
        (self.t / "out/1.jsonl.sig").unlink()
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.t / "other"), "-n", "patuvra-audit", str(f)], check=True, capture_output=True)
        self.assertFalse(self.check("1.jsonl")["ok"])
        (self.t / "out/1.jsonl.sig").unlink()
        self.assertIn("cannot be read: No such file", self.check("1.jsonl")["files"][0]["why"])

    def test_the_servers_key_on_something_else(self):
        """A signature of this key for another purpose, or of a text that is no export, proves nothing about the trail."""
        self.three()
        f = self.t / "out/x.jsonl"
        whole = (self.t / "out/1.jsonl").read_text()
        for text, ns, said in ((whole.partition("\n")[2], "patuvra-audit", "events and has"), ('{"export": 1}\n', "patuvra-audit", "no export"), ("[]\n", "patuvra-audit", "no export"), ("", "patuvra-audit", "no export"), (whole, "git", "not of this file")):
            f.write_text(text)
            with contextlib.suppress(FileNotFoundError):
                (self.t / "out/x.jsonl.sig").unlink()
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.t / "etc/keys/audit-signing"), "-n", ns, str(f)], check=True, capture_output=True)
            self.assertIn(said, self.check("x.jsonl")["files"][0]["why"], text[:20])

    def test_a_server_that_was_put_back_makes_another_number_two(self):
        self.three()
        rec = self.ctx.state / auditsign.RECORD
        rec.write_text("".join(rec.read_text().splitlines(keepends=True)[:1]))        # as after a restore of the state
        self.export("2b.jsonl", since="last")
        r = self.check("1.jsonl", "2.jsonl", "2b.jsonl")
        self.assertIn("server: there are two different exports with number 2", r["gaps"])
        r = self.check("2b.jsonl", "3.jsonl")
        self.assertIn("server: number 3 follows another file than this number 2", r["gaps"])

    def test_a_time_that_none_of_them_covers(self):
        self.export("1.jsonl", until=T0 + 100)
        self.export("2.jsonl", since=T0 + 102, until=T0 + 200)
        self.assertEqual(self.check("1.jsonl", "2.jsonl")["gaps"], [f"server: nothing covers the time from {iso(T0 + 100)} to {iso(T0 + 102)}"])


class Words(Base):
    def go(self, *argv):
        import cli
        out = []
        with mock.patch.object(cli, "pctl", pctl):
            args = cli.build_parser().parse_args(["events", *argv])
        with mock.patch.object(cmd_apps, "pctl", pctl, create=True), mock.patch.object(auditsign, "export", functools.partial(auditsign.export, runner=self.journalctl)), contextlib.redirect_stdout(io.StringIO()):
            rc = cmd_apps.cmd_events(self.ctx, args, lambda d, h=None: out.append((d, h(d) if callable(h) else h)), "admin", "root")
        return rc or 0, *(out[0] if out else (None, None))

    def test_the_command(self):
        out = str(self.t / "out/a.jsonl")
        self.happened(T0 + 5)
        with self.assertRaisesRegex(pctl.PctlError, "signed nothing yet"):
            self.go("key")
        _, d, words = self.go("export", "--sign", "--since", iso(T0), "--out", out)
        self.assertRegex(words, r"number 1 of the server, 1 events from .*\n.*pctl events key \(SHA256:")
        _, k, words = self.go("key")
        self.assertRegex(words, r"^ssh-ed25519 [A-Za-z0-9+/=]+ patuvra-audit$")
        (self.t / "k.pub").write_text(words + "\n")
        self.assertEqual(self.go("verify", out)[0], 0)
        self.assertEqual(self.go("verify", out, "--key", str(self.t / "k.pub"))[0], 0)
        Path(out).write_text("{}\n")
        rc, d, words = self.go("verify", out)
        self.assertEqual((rc, re.findall(r"^BAD", words)), (1, ["BAD"]))
        for argv, said in ((("verify",), "events verify FILE"), (("export", "--sign", "--since", "last"), "--out FILE"), (("list", "--sign"), "a signed export"), (("export", "--org", "acme", "--since", "2026-12-01"), "for a signed export"),
                           (("verify", out, "--key", out), "holds no public key")):
            with self.assertRaisesRegex(pctl.PctlError, said, msg=argv):
                self.go(*argv)


if __name__ == "__main__":
    unittest.main()
