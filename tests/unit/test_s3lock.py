"""Deletion protection on S3 with Object Lock (pctl/s3lock.py): protected is only what an attacker with the backups' own
key could not destroy, for as long as a snapshot needs. The real server is tests/realistic/objectlock_e2e.py."""
import datetime as dt
import http.server
import json
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import backuplevels  # noqa: E402
import backupstate  # noqa: E402
import integrations as ig  # noqa: E402
import pctl  # noqa: E402
import s3lock  # noqa: E402

NOW = dt.datetime(2026, 12, 23, 3, 0, tzinfo=dt.timezone.utc)
KEY = "epoch-2026-12/lockprobe"


class Server:
    """A bucket as S3 answers for it. refusal: what the delete of a locked version is answered with."""

    def __init__(self, mode="COMPLIANCE", days=45.0, versions=True, refusal=(403, "AccessDenied"), may_bypass=False, config="kept",
                 readable=True, rule=(403, "AccessDenied"), **answers):
        self.mode, self.days, self.versions, self.refusal = mode, days, versions, refusal
        self.may_bypass, self.config, self.readable, self.answers = may_bypass, config, readable, answers
        self.objects, self.asked, self.rule = {}, [], rule

    def ask(self, method, key, query="", body=b"", extra=None):
        self.asked.append((method, key, query, bool(extra)))
        if method in self.answers:
            return self.answers[method]
        err = lambda code, name: (code, {}, f"<Error><Code>{name}</Code></Error>")           # noqa: E731
        if method == "PUT" and query == "object-lock=":
            assert b"<" not in body, "nothing that could be taken for a configuration"
            return err(*self.rule)
        if method == "PUT":
            self.objects["v1"] = key
            return 200, {"x-amz-version-id": "v1"} if self.versions else {}, ""
        if method == "GET" and key.endswith("/config"):
            return {"absent": err(404, "NoSuchKey"), "before the rule": err(404, "NoSuchObjectLockConfiguration"),
                    "kept": (200, {}, self.retention(20)), "over": (200, {}, self.retention(-1))}[self.config]
        if method == "GET":
            return (200, {}, self.retention(self.days)) if self.mode and self.readable else err(403 if self.mode else 404, "x")
        if method == "HEAD":
            return (200, {"x-amz-version-id": "v1"} if self.versions else {}, "") if self.objects else (404, {}, "")
        locked = self.mode and not (extra and self.may_bypass and self.mode == "GOVERNANCE")
        if locked and (query or not self.versions):
            return err(*self.refusal)
        self.objects.clear()
        return 204, {}, ""

    def retention(self, days):
        until = (NOW + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return f"<Retention><Mode>{self.mode}</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"


def verify(**kw):
    s = Server(**kw)
    return s3lock.verify(s, KEY, NOW), s


class Proof(unittest.TestCase):
    def test_compliance_mode_is_proven_and_nobody_can_lift_it(self):
        r, s = verify()
        self.assertEqual((r["state"], r["immutable"], r["mode"], r["kept_days"]), ("granted", True, "COMPLIANCE", 45.0))
        self.assertIn(("DELETE", KEY, "versionId=v1", False), s.asked)           # the version, not the object
        self.assertIn(("DELETE", KEY, "versionId=v1", True), s.asked)            # and with the bypass

    def test_minio_calls_the_refusal_an_invalid_request(self):
        self.assertEqual(verify(refusal=(400, "InvalidRequest"))[0]["state"], "granted")

    def test_governance_mode_holds_only_for_a_key_that_may_not_bypass_it(self):
        r, _ = verify(mode="GOVERNANCE")
        self.assertEqual((r["state"], r["immutable"]), ("granted", False))
        self.assertIn("an administrator of the account can lift it", r["detail"])
        r, _ = verify(mode="GOVERNANCE", may_bypass=True)
        self.assertEqual(r["state"], "missing")
        self.assertIn("s3:BypassGovernanceRetention", r["detail"])

    def test_a_retention_shorter_than_a_month_protects_no_backup(self):
        """A snapshot of the 31st needs what was uploaded on the 1st: with 30 days that can be deleted already."""
        for days, state in ((7, "missing"), (30, "missing"), (31, "granted")):
            with self.subTest(days=days):
                self.assertEqual(verify(days=days)[0]["state"], state)

    def test_a_bucket_with_versions_and_no_rule(self):
        r, _ = verify(mode="")
        self.assertEqual(r["state"], "missing")
        self.assertIn("sets no retention", r["detail"])

    def test_a_month_begun_before_the_rule_is_not_protected(self):
        for config in ("before the rule", "over"):
            with self.subTest(config):
                r, _ = verify(config=config)
                self.assertEqual(r["state"], "missing")
                self.assertIn("next month's repository is protected", r["detail"])
        self.assertEqual(verify(config="absent")[0]["state"], "granted")          # no backup in it yet

    def test_a_key_that_may_change_the_buckets_rule_protects_no_next_month(self):
        """Up to 0.27 such a key had the highest level, "nobody can shorten": what is there is kept, and the next month's repository would have no
        retention at all (R15-38). AWS and MinIO say what is wrong with the text only to a key that may."""
        for code, name in ((400, "MalformedXML"), (400, "InvalidArgument"), (200, "")):
            with self.subTest(name):
                r, _ = verify(rule=(code, name))
                self.assertEqual((r["state"], r.get("immutable")), ("missing", None))
                self.assertIn("s3:PutBucketObjectLockConfiguration", r["detail"])
        for code, name in ((501, "NotImplemented"), (400, "ExpiredToken"), (404, "NoSuchKey"), (503, "SlowDown")):
            with self.subTest(name):
                r, _ = verify(rule=(code, name))
                self.assertEqual((r["state"], r["immutable"]), ("granted", False), "not known is not proven")
                self.assertIn("was not answered", r["detail"])

    def test_a_bucket_without_versions_is_judged_like_r2(self):
        self.assertEqual(verify(versions=False)[0]["state"], "granted")
        r, _ = verify(versions=False, mode="")
        self.assertEqual(r["state"], "missing")
        self.assertIn("keeps no versions", r["detail"])

    def test_no_answer_is_no_proof(self):
        """A key that may not write is refused the delete as well; a server that is down refuses everything."""
        denied, down = (403, {}, "<Error><Code>AccessDenied</Code></Error>"), (503, {}, "<Error><Code>SlowDown</Code></Error>")
        for kw, said in (({"PUT": denied, "HEAD": (404, {}, "")}, "could not be written (403 AccessDenied)"),
                         ({"PUT": denied, "HEAD": (200, {"x-amz-version-id": "v0"}, "")}, "could not be written (403 AccessDenied)"),
                         ({"PUT": down}, "could not be written (503 SlowDown)"), ({"DELETE": down}, "no clear answer (503 SlowDown)"),
                         ({"DELETE": (400, {}, ""), "HEAD": (404, {}, "")}, "no clear answer (400)"),
                         ({"readable": False}, "s3:GetObjectRetention")):
            with self.subTest(said=said):
                r, _ = verify(**kw)
                self.assertEqual(r["state"], "unknown")
                self.assertIn(said, r["detail"])


class Where(unittest.TestCase):
    def test_what_restic_calls_a_repository_on_s3(self):
        for repo, want in {
            "s3:https://s3.eu-central-1.amazonaws.com/b/epoch-2026-12": ("https://s3.eu-central-1.amazonaws.com", "b", "epoch-2026-12"),
            "s3:s3.example.com/b/a/c/epoch-2026-12/": ("https://s3.example.com", "b", "a/c/epoch-2026-12"),
            "s3:http://127.0.0.1:9000/b": ("http://127.0.0.1:9000", "b", ""),
            "s3:https://user:pass@s3.example.com/b": None, "s3:s3.example.com": None, "/srv/backups": None, "b2:b:/x": None}.items():
            with self.subTest(repo):
                self.assertEqual(s3lock.location(repo), want and dict(zip(("base", "bucket", "path"), want)))

    def test_the_region(self):
        for host, vals, want in (("s3.eu-central-1.amazonaws.com", {}, "eu-central-1"), ("s3.amazonaws.com", {}, "us-east-1"),
                                 ("s3.dualstack.us-gov-west-1.amazonaws.com", {}, "us-gov-west-1"), ("s3.example.com", {}, "us-east-1"),
                                 ("s3.eu-central-1.amazonaws.com", {"AWS_DEFAULT_REGION": "eu-west-1"}, "eu-west-1")):
            with self.subTest(host):
                self.assertEqual(s3lock.region(vals, f"https://{host}"), want)


class Requests(unittest.TestCase):
    """What goes over the wire, to a server on loopback."""

    def setUp(self):
        self.seen = seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def answer(self):
                n = int(self.headers.get("Content-Length") or 0)
                seen.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, self.rfile.read(n)))
                wrong = "/eu-west-9/" not in self.headers["Authorization"]
                body = b"<Error><Code>AuthorizationHeaderMalformed</Code><Region>eu-west-9</Region></Error>" if wrong else b""
                self.send_response(400 if wrong else 200)
                self.send_header("X-Amz-Version-Id", "v7")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_PUT = do_DELETE = answer

            def log_message(self, *a):
                pass
        self.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=self.s.serve_forever, daemon=True)
        t.start()
        self.addCleanup(t.join, 10)
        self.addCleanup(self.s.server_close)
        self.addCleanup(self.s.shutdown)
        self.base = f"http://127.0.0.1:{self.s.server_port}"

    def test_a_put_carries_its_checksum_and_finds_the_region(self):
        b = s3lock.Bucket({"AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "s"}, {"base": self.base, "bucket": "b"})
        code, headers, _ = b.ask("PUT", KEY, body=b"x")
        self.assertEqual((code, headers["x-amz-version-id"], b.region, len(self.seen)), (200, "v7", "eu-west-9", 2))
        _, path, sent, body = self.seen[1]
        self.assertEqual((path, sent["content-md5"], body), (f"/b/{KEY}", "ndTkYSaMgDT1yFZOFVxnpg==", b"x"))
        b.ask("PUT", KEY, body=b"x")
        self.assertEqual(len(self.seen), 3)                         # the region is known from now on

    def test_the_bypass_and_a_session_token_are_signed(self):
        b = s3lock.Bucket({"AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "s", "AWS_SESSION_TOKEN": "tok", "AWS_REGION": "eu-west-9"},
                          {"base": self.base, "bucket": "b"})
        b.ask("DELETE", KEY, "versionId=v7", extra=s3lock.BYPASS)
        sent = self.seen[0][2]
        self.assertEqual((sent["x-amz-bypass-governance-retention"], sent["x-amz-security-token"]), ("true", "tok"))
        self.assertIn("SignedHeaders=host;x-amz-bypass-governance-retention;x-amz-content-sha256;x-amz-date;x-amz-security-token",
                      sent["authorization"])


class Record(unittest.TestCase):
    """From root's check to what the doctor, readiness and Bridge claim."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        env = self.t / "backup.env"
        env.write_text("RESTIC_REPOSITORY_BASE=s3:https://s3.example.com/b/server1\nRESTIC_EPOCH=monthly\nAWS_ACCESS_KEY_ID=a\n"
                       "AWS_SECRET_ACCESS_KEY=s\n")
        self.env = env
        self.ctx = types.SimpleNamespace(p={"backup_env": str(env)}, state=self.t / "state", run=self.t / "run", events=[])
        self.ctx.event = lambda kind, **kv: self.ctx.events.append((kind, kv))
        for name in ("backup_ledger_data", "_backup_ledger_write"):
            m = mock.patch.object(backupstate, name, (lambda *a, **k: {}) if name == "backup_ledger_data" else
                                  lambda p, ctx, d: setattr(self, "ledger", d))
            m.start()
            self.addCleanup(m.stop)
        self.epoch = backupstate.backup_epoch()

    def check(self, **server):
        s = Server(**server)
        s.retention = lambda days: ("<Retention><Mode>%s</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>" % (
            s.mode, (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")))
        with mock.patch.object(s3lock, "Bucket", lambda vals, where: s):
            return pctl.backup_lock_check(self.ctx), s

    def test_compliance_mode_reaches_the_highest_level(self):
        rec, s = self.check()
        self.assertEqual((rec["state"], rec["prefix"], rec["immutable"]), ("granted", "server1", True))
        self.assertEqual(s.asked[0][1], f"server1/{self.epoch}/lockprobe")
        self.assertEqual(self.ledger["lock"], rec)
        target = backupstate.backup_target(f"s3:https://s3.example.com/b/server1/{self.epoch}", True)
        status = {"target": target, "lock": rec, "last_run": {"ok": True, "ts": pctl.iso()}}
        prot = ig.backup_protection(target, json.loads(json.dumps(rec)), unlockable=True)       # R2's token says nothing here
        self.assertTrue(prot["protected"])
        self.assertEqual(backuplevels.assess(status, prot, None)["level"], "independent-immutable")

    def test_governance_mode_stops_one_level_below(self):
        rec, _ = self.check(mode="GOVERNANCE")
        target = backupstate.backup_target(f"s3:https://s3.example.com/b/server1/{self.epoch}", True)
        a = backuplevels.assess({"target": target, "last_run": {"ok": True, "ts": pctl.iso()}}, ig.backup_protection(target, rec), None)
        self.assertEqual((a["level"], a["levels"][3]["met"]), ("retention-verified", None))

    def test_a_proof_holds_for_its_own_place_only(self):
        rec, _ = self.check()
        for other in (f"s3:https://s3.example.com/b/server2/{self.epoch}", f"s3:https://s3.example.com/c/server1/{self.epoch}",
                      f"s3:https://s3.example.org/b/server1/{self.epoch}", "s3:https://s3.example.com/b/server1/epoch-2020-01"):
            with self.subTest(other):
                self.assertFalse(ig.backup_protection(backupstate.backup_target(other, True), rec)["protected"])

    def test_one_repository_for_ever_is_not_checked(self):
        self.env.write_text("RESTIC_REPOSITORY=s3:https://s3.example.com/b/r\nAWS_ACCESS_KEY_ID=a\nAWS_SECRET_ACCESS_KEY=s\n")
        self.assertIsNone(pctl.backup_lock_check(self.ctx))
        self.env.write_text("RESTIC_REPOSITORY_BASE=sftp:u@h.example.com:/b\nRESTIC_EPOCH=monthly\n")
        self.assertIsNone(pctl.backup_lock_check(self.ctx))

    def test_a_server_that_cannot_be_reached_is_unknown(self):
        with mock.patch.object(ig, "http", side_effect=ig.ProbeError(0, "cannot reach s3.example.com")):
            rec = pctl.backup_lock_check(self.ctx)
        self.assertEqual(rec["state"], "unknown")
        self.assertIn("cannot reach", rec["detail"])


if __name__ == "__main__":
    unittest.main()
