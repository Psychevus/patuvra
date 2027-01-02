"""tools/provider/backup_lock.py, the check an owner runs against the provider of their backups: on a small S3 server made here, whose lock can be
switched off part by part. The same on a real one: tests/realistic/objectlock_e2e.py."""
from __future__ import annotations

import contextlib
import datetime as dt
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("backup_lock", ROOT / "tools" / "provider" / "backup_lock.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

RULE = ("<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode>"
        "<Days>45</Days></DefaultRetention></Rule></ObjectLockConfiguration>")


class S3:
    """Buckets with versions and Object Lock, as far as the tool asks. `weak`: what this server lets anybody do."""

    def __init__(self, *weak: str, versions: bool = True):
        self.weak, self.keeps, self.rule, self.n = set(weak), versions, RULE, 0
        self.log: list[tuple[str, str, dict, dict]] = []
        self.rows: list[dict] = []                  # {key, id, body, marker, at}, oldest first
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def one(self):
                u = urllib.parse.urlsplit(self.path)
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
                key = urllib.parse.unquote(u.path).split("/", 2)[2]
                outer.log.append((self.command, key, q, dict(self.headers)))
                code, head, text = outer.answer(self.command, key, q, body, bool(self.headers.get("x-amz-bypass-governance-retention")))
                self.send_response(code)
                for k, v in head.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(text)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(text)
            do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = one

            def log_message(self, *a):
                pass
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def close(self):
        self.http.shutdown()
        self.http.server_close()

    def answer(self, method, key, q, body, bypass):
        err = lambda code, name: (code, {}, f"<Error><Code>{name}</Code></Error>".encode())            # noqa: E731
        if not key:
            return self.bucket(method, q, body, err)
        rows = [r for r in self.rows if r["key"] == key]
        one = next((r for r in rows if r["id"] == q.get("versionId")), None) if "versionId" in q else rows[-1] if rows and not rows[-1]["marker"] else None
        if "retention" in q and "no rule" in self.weak:
            return err(404, "NoSuchObjectLockConfiguration") if method == "GET" else (200, {}, b"")
        if "retention" in q:
            if method == "PUT":
                return (200, {}, b"") if "shorten" in self.weak else err(403, "AccessDenied")
            until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return (200, {}, f"<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>".encode()) if one else err(404, "NoSuchKey")
        if method == "PUT":
            if rows and not self.keeps and "overwrite" not in self.weak:
                return err(409, "ObjectLockedByBucketPolicy")
            self.add(key, body)
            return 200, self.head(self.rows[-1]), b""
        if method == "DELETE" and "versionId" not in q and self.keeps:
            self.add(key, b"", marker=True)
            return 204, {}, b""
        if method == "DELETE":
            may = "delete" in self.weak or bypass and "bypass" in self.weak
            if one and not may:
                return err(403, "AccessDenied") if self.keeps else err(409, "ObjectLockedByBucketPolicy")
            self.rows = [r for r in self.rows if r is not one]
            return 204, {}, b""
        return (200, self.head(one), one["body"]) if one else err(404, "NoSuchKey")

    def head(self, row):
        return {"x-amz-version-id": row["id"]} if self.keeps else {}

    def add(self, key, body, marker=False):
        if not self.keeps:
            self.rows = [r for r in self.rows if r["key"] != key]
        self.n += 1
        self.rows.append({"key": key, "id": f"v{self.n}", "body": body, "marker": marker, "at": dt.datetime.now(dt.timezone.utc)})

    def bucket(self, method, q, body, err):
        at = lambda r: r["at"].strftime("%Y-%m-%dT%H:%M:%S.%fZ")                                         # noqa: E731
        if method == "GET" and "object-lock" in q:
            return (200, {}, self.rule.encode()) if "hidden rule" not in self.weak else err(403, "AccessDenied")
        if method == "PUT" and "object-lock" in q:
            if "rule" not in self.weak:
                return err(403, "AccessDenied")
            if b"<" not in body:
                return err(400, "MalformedXML")
            self.rule = body.decode()
            return 200, {}, b""
        if method == "PUT" and "versioning" in q:
            return (200, {}, b"") if "suspend" in self.weak else err(409, "InvalidBucketState")
        if method == "POST" and "delete" in q:
            out = ""
            for k, v in re.findall(r"<Key>([^<]*)</Key><VersionId>([^<]*)</VersionId>", body.decode()):
                if "many" in self.weak:
                    self.rows = [r for r in self.rows if (r["key"], r["id"]) != (k, v)]
                out += f"<Deleted><Key>{k}</Key></Deleted>" if "many" in self.weak else "<Error><Code>AccessDenied</Code></Error>"
            return 200, {}, f"<DeleteResult>{out}</DeleteResult>".encode()
        if "versions" in q:
            if "no list" in self.weak:
                return err(403, "AccessDenied")
            return 200, {}, "".join(f"<{'DeleteMarker' if r['marker'] else 'Version'}><Key>{r['key']}</Key><VersionId>{r['id']}</VersionId><LastModified>{at(r)}</LastModified>"
                                    f"</{'DeleteMarker' if r['marker'] else 'Version'}>" for r in self.rows if r["key"].startswith(q.get("prefix", ""))).encode()
        newest = {r["key"]: r for r in self.rows}
        return 200, {}, "".join(f"<Contents><Key>{k}</Key><LastModified>{at(r)}</LastModified></Contents>" for k, r in newest.items()
                                if not r["marker"] and k.startswith(q.get("prefix", ""))).encode()


class Check(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t)
        for m in (mock.patch.object(tool.time, "sleep"), mock.patch.object(tool.shutil, "which", return_value="/usr/bin/restic"),
                  mock.patch.object(tool, "own_buckets", lambda: {("https://s3.example.com", "backups")}), mock.patch.object(tool, "restic", self.restic),
                  mock.patch.object(tool, "server_time", lambda b, p: dt.datetime.now(dt.timezone.utc))):
            m.start()
            self.addCleanup(m.stop)

    def restic(self, env, repo, *args):
        """What restic does to a bucket: a few objects, and a check that reads them."""
        done = lambda rc: subprocess.CompletedProcess(args, rc, "", "")                                # noqa: E731
        if repo.startswith("s3:"):
            _, prefix = repo[3:].split("//", 1)[1].split("/", 2)[1:]
            for name in {"init": ["config", "keys/1"], "backup": ["data/aa", f"snapshots/{len(self.s.rows)}", "locks/1"]}[args[0]]:
                self.s.add(f"{prefix}/{name}", (Path(env["HOME"]) / "data" / "orders.csv").read_bytes() if name == "data/aa" else name.encode())
            return done(0)
        repo = Path(repo)
        if not (repo / "config").is_file() or (repo / "config").read_bytes() != b"config":
            return done(1)
        if args[0] == "restore":
            f = Path(args[-1]) / env["HOME"][1:] / "data" / "orders.csv"
            f.parent.mkdir(parents=True)
            shutil.copy(repo / "data" / "aa", f)
        return done(0)

    def go(self, *weak, versions=True, more=(), env="", before=(), code=None):
        self.s = S3(*weak, versions=versions)
        self.addCleanup(self.s.close)
        for key in before:
            self.s.add(key, b"x")
        f = self.t / "test.env"
        f.write_text(env or f"# a copy\nRESTIC_REPOSITORY_BASE=s3:{self.s.url}/test\nAWS_ACCESS_KEY_ID=low\nAWS_SECRET_ACCESS_KEY='not-shown-anywhere'\n")
        f.chmod(0o600)
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            rc = tool.main(["--env", str(f), "--out", str(self.t / "out.json"), *more])
        raw = (self.t / "out.json").read_text()
        self.assertNotIn("not-shown-anywhere", raw + said.getvalue())
        self.r = json.loads(raw)
        self.assertEqual(self.r["ok"], rc == 0)
        if code is not None:
            self.assertEqual(rc, code, said.getvalue())
        return rc, [s["step"] for s in self.r["steps"] if s["ok"] is False]

    def test_a_provider_that_refuses_everything(self):
        self.assertEqual(self.go(), (0, []), self.r)
        self.assertEqual((self.r["versions"], self.r["mode"], self.r["platform_says"]["state"]), (True, "COMPLIANCE", "granted"))
        self.assertTrue(self.r["host"].startswith("127.0.0.1"))
        self.assertIn("closing the account", self.r["not_shown"])
        tried = [(m, k and "key", sorted(q)) for m, k, q, _ in self.s.log]
        for what in (("PUT", "", ["versioning"]), ("PUT", "", ["object-lock"]), ("POST", "", ["delete"]), ("PUT", "key", ["retention", "versionId"]), ("DELETE", "key", ["versionId"])):
            self.assertIn(what, tried)

    def test_each_weakness_is_named(self):
        for weak, step in (("delete", "delete every version"), ("bypass", "the same with the bypass of governance mode"), ("many", "delete many versions with one request"),
                           ("shorten", "shorten every retention to two minutes (compliance)"), ("suspend", "stop keeping versions in the bucket"), ("rule", "take the bucket's own rule away")):
            with self.subTest(weak):
                rc, bad = self.go(weak)
                self.assertEqual(rc, 1)
                self.assertIn(step, bad)
                if weak in ("delete", "bypass", "many"):
                    self.assertIn("every version is still there", bad)
                    self.assertIn("the backup as it was before all this comes back, every byte", bad)
                else:
                    self.assertNotIn("every version is still there", bad)

    def test_a_refusal_for_want_of_a_right_says_nothing_of_the_bucket(self):
        """Seen on MinIO: a key with exactly the documented rights may not delete a version, so every delete was refused in a bucket that keeps nothing."""
        rc, bad = self.go("no rule")
        self.assertEqual((rc, bad[0]), (1, "the bucket's rule keeps every version for 31 days or more"))
        self.assertNotIn("delete every version", bad)
        self.assertEqual({q["versionId"] for m, k, q, _ in self.s.log if m == "PUT" and "retention" in q}, set(), "a retention where there was none would hide it")

    def test_the_rule_it_took_away_is_put_back(self):
        self.go("rule")
        self.assertEqual(self.s.rule, RULE)
        self.go("rule", "hidden rule")
        self.assertEqual(self.s.rule, RULE, "what it could not read it does not touch")
        self.assertIsNone(next(s for s in self.r["steps"] if s["step"] == "take the bucket's own rule away")["ok"])

    def test_without_versions_a_write_and_a_delete_must_fail(self):
        """R2's bucket locks."""
        self.assertEqual(self.go(versions=False), (0, []), self.r)
        rc, bad = self.go("overwrite", versions=False)
        self.assertEqual((rc, bad[0]), (1, "write over every object"))
        self.assertIn("delete every object", self.go("delete", versions=False)[1])

    def test_never_where_something_else_lies(self):
        """It deletes what it can."""
        for kw, why in (({"before": ["epoch-2026-12/config"]}, "the bucket is in use"),
                        ({"env": "RESTIC_REPOSITORY_BASE=s3:https://s3.example.com/backups/x\nAWS_ACCESS_KEY_ID=a\nAWS_SECRET_ACCESS_KEY=b\n"}, "this server's own backups"),
                        ({"env": "RESTIC_REPOSITORY_BASE=/var/backups\n"}, "has to be s3:")):
            with self.subTest(why):
                self.go(**kw, code=2)
                self.assertIn(why, self.r["could_not"])
                self.assertFalse([m for m, *_ in self.s.log if m not in ("GET", "HEAD")])
        self.assertEqual(self.go(before=[f"{tool.PREFIX}20260101T000000-abc/config"])[0], 0, "its own from before")

    def test_a_key_that_may_not_list_versions_needs_a_reader(self):
        """The backups' own key should not (backup-restore.md): then nothing is said of the provider."""
        self.go("no list", code=2)
        self.assertIn("could not be listed (403 AccessDenied)", self.r["could_not"])
        low = self.t / "reader.env"
        low.write_text("AWS_ACCESS_KEY_ID=reader\nAWS_SECRET_ACCESS_KEY=r\n")
        low.chmod(0o600)
        self.go(more=["--reader", str(low), "--admin", str(low)], code=0)
        who = lambda h: re.search(r"Credential=(\w+)/", h["Authorization"])[1]                       # noqa: E731
        self.assertEqual({who(h) for m, k, q, h in self.s.log if "versions" in q}, {"reader"})
        self.assertIn("the administrator's key deletes every version, with the bypass", [s["step"] for s in self.r["steps"]])

    def test_a_key_that_others_may_read(self):
        f = self.t / "open.env"
        f.write_text("A=b\n")
        f.chmod(0o644)
        with self.assertRaisesRegex(tool.Cannot, "chmod 600"):
            tool.settings(str(f))

    def test_a_server_that_fails_is_no_refusal(self):
        real = S3.answer
        with mock.patch.object(S3, "answer", lambda s, m, k, q, b, by: (503, {}, b"<Error><Code>SlowDown</Code></Error>") if m == "DELETE" and "versionId" in q and "lockprobe" not in k
                               else real(s, m, k, q, b, by)):
            self.go(code=2)
        self.assertIn("failed to answer (503 SlowDown)", self.r["could_not"])


if __name__ == "__main__":
    unittest.main()
