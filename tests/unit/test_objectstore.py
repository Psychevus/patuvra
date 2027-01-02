"""Buckets for files as a managed service (pctl/objectstore.py): what an app declares and gets, whose a bucket is, what a backup says of the files and
when a restored copy is the same. Against the real engine: tests/realistic/s3_e2e.py."""
import contextlib
import json
import os
import random
import shutil
import sys
import tempfile
import time
import unittest
import urllib.parse
from array import array
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import objectstore as o  # noqa: E402
import pctl  # noqa: E402
import routing  # noqa: E402
import services  # noqa: E402
import written  # noqa: E402

SVC = {"name": "files", "kind": "s3", "container": "paas-svc-files", "memory": "128m", "image": "gw@sha256:1", "volume": "paas-svc-files-data", "ip": "172.30.5.10",
       "network": "paas-svc-files", "databases": {}}


def bindings(table: dict, app: str = "shop", env: str = "production", preview: bool = False):
    return services.parse_bindings({"FILES": {"service": "files", "kind": "s3", **table}}, app, env, preview)


class Declared(unittest.TestCase):
    def test_a_bucket_is_named_like_a_database(self):
        out, bad = bindings({})
        self.assertEqual((bad, out["FILES"]["database"], out["FILES"]["role"]), ([], "shop_production", "shop_production"))
        self.assertEqual(o.bucket(out["FILES"]["database"]), "shop-production")
        out, bad = bindings({"bucket": "shop-media"})
        self.assertEqual((bad, o.bucket(out["FILES"]["database"])), ([], "shop-media-production"))

    def test_a_name_that_is_none(self):
        for name in ("Media", "9media", "a_b", "../x", "", "a" * 60, ".sgwtmp"):
            with self.subTest(name):
                self.assertIn("bucket is a name of", " ".join(bindings({"bucket": name})[1]))
        self.assertIn("bucket is a name of", " ".join(bindings({"bucket": "a", "database": "b"})[1]))
        bad = services.parse_bindings({"DB": {"service": "main", "kind": "postgres", "bucket": "a"}}, "shop", "production", False)[1]
        self.assertIn("bucket", " ".join(bad), "only a store has them")

    def test_a_preview_has_one_of_its_own_that_starts_empty(self):
        out, bad = bindings({}, env="pr-12", preview=True)
        self.assertEqual((bad, o.bucket(out["FILES"]["database"])), ([], "shop-pr-12"))
        self.assertIn("starts empty", " ".join(bindings({"seed": "production"}, env="pr-12", preview=True)[1]))

    def test_the_names_it_is_delivered_under(self):
        out, bad = bindings({"inject": "env", "outputs": {"endpoint": "AWS_ENDPOINT_URL_S3", "access_key": "AWS_ACCESS_KEY_ID", "secret_key": "AWS_SECRET_ACCESS_KEY", "region": False}})
        self.assertEqual(bad, [])
        got = services.delivered("FILES", out["FILES"], "s3", "172.30.5.10", "word", "")
        self.assertEqual(got, {"AWS_ENDPOINT_URL_S3": "http://172.30.5.10:9000", "AWS_ACCESS_KEY_ID": "shop_production", "AWS_SECRET_ACCESS_KEY": "word", "FILES_BUCKET": "shop-production"})
        plain = services.delivered("FILES", bindings({})[0]["FILES"], "s3", "172.30.5.10", "word", "")
        self.assertEqual(sorted(plain), ["FILES_ACCESS_KEY", "FILES_BUCKET", "FILES_ENDPOINT", "FILES_REGION", "FILES_SECRET_KEY"])
        self.assertEqual(services.delivered("FILES", bindings({})[0]["FILES"], "s3", "172.30.5.10", "word", "https://f.example.com")["FILES_PUBLIC_ENDPOINT"], "https://f.example.com")
        with self.assertRaisesRegex(services.ServiceError, "no public name yet"):
            services.delivered("FILES", bindings({"outputs": {"public_endpoint": True}})[0]["FILES"], "s3", "172.30.5.10", "word", "")

    def test_outputs_that_make_no_sense(self):
        for raw, why in (([], "must be a table"), ({"host": True}, "unknown output 'host'"), ({"bucket": 3}, "output bucket must be"), ({"bucket": "a-b"}, "output bucket must be"),
                         ({"bucket": "X", "region": "X"}, "share a name"), (dict.fromkeys(o.ALWAYS, False), "nothing to deliver")):
            with self.subTest(raw=raw):
                self.assertIn(why, " ".join(o.parse_outputs("FILES", raw)[1]))

    def test_settings_that_a_kind_has_not_are_refused_and_not_left_out_in_silence(self):
        self.assertEqual(services._not_of("s3", None, {"public": {"host": "f.example.com", "paths": []}, "egress_allow": []}), [])
        self.assertEqual(services._not_of("supabase", ["rest"], {"public": {"host": "f", "paths": ["auth"]}, "egress_allow": ["x:1"]}), [])
        self.assertEqual(services._not_of("postgres", None, {"public": {"host": "f.example.com", "paths": []}}), ["--public-host"])
        self.assertEqual(services._not_of("s3", ["storage"], {"public": {"host": "f", "paths": ["auth"]}, "egress_allow": ["x:1"]}), ["components (Auth, Storage, functions)", "--egress-allow", "--public-paths"])


class FakeS:
    ServiceError = services.ServiceError
    CATALOG = services.CATALOG

    def __init__(self, top: Path, **roles):
        self.top, d = top, top / "files" / "roles"
        d.mkdir(parents=True, exist_ok=True)
        (top / "files" / "admin.age").write_text("root\n")
        for k, v in roles.items():
            (d / f"{k}.age").write_text(v)

    def secret_dir(self, ctx):
        return self.top

    def _open(self, p, ctx, f):
        return Path(f).read_text()


class Dirs(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.ctx = SimpleNamespace(run=self.t / "run", host_uid=lambda u: 100_000 + u)


class Keys(Dirs):
    def test_they_are_the_gateways_alone(self):
        made, wrote = [], {}
        p = SimpleNamespace(ensure_dir=lambda d, mode, **kw: made.append((str(d.relative_to(self.t)), oct(mode), kw.get("uid"), kw.get("gid"))),
                            write_atomic=lambda f, text, mode, uid: wrote.__setitem__(f.name, (text, oct(mode), uid)))
        o.materialize(FakeS(self.t / "keys", shop_production="one", blog_production="two"), p, self.ctx, SVC)
        self.assertEqual(made, [("run/svc", "0o711", None, None), ("run/svc/files", "0o711", None, None), ("run/svc/files/gateway", "0o750", 0, 110_081)])
        self.assertEqual(wrote["admin"], ("root", "0o400", 110_081))
        text, mode, uid = wrote["users.json"]
        self.assertEqual((mode, uid), ("0o400", 110_081))
        got = json.loads(text)["accessAccounts"]
        self.assertEqual({k: (v["access"], v["secret"], v["role"]) for k, v in got.items()}, {"shop_production": ("shop_production", "one", "user"), "blog_production": ("blog_production", "two", "user")})

    def test_what_docker_made_in_their_place_goes(self):
        """Docker started before they were there: it makes what the mount names, for the root of its containers, and `belongs to uid 100000: refusing` was the
        answer to every start after that, until the server started again (R15-87)."""
        asked = []
        p = SimpleNamespace(ensure_dir=lambda x, mode, **kw: asked.append("made"), write_atomic=lambda *a, **kw: None)
        self.assertFalse(o.fed(self.ctx, SVC))
        with mock.patch.object(o.safefs, "not_dockers", side_effect=lambda x, uid: asked.append((x.name, uid))):
            o.materialize(FakeS(self.t / "keys", shop_production="one"), p, self.ctx, SVC)
        self.assertEqual(asked, [("gateway", 100_000), ("files", 100_000), ("svc", 100_000), "made", "made", "made"], "from the inside out: only what is empty goes")
        d = o.keys_dir(self.ctx, SVC); d.mkdir(parents=True); (d / "users.json").write_text("{}")
        self.assertTrue(o.fed(self.ctx, SVC))

    def test_the_engines_line(self):
        a = o.run_args(self.ctx, SVC, ["docker", "run"], 128)
        self.assertEqual(a[a.index("--admin-port") + 1], "127.0.0.1:9001", "its administration is for this container alone")
        self.assertIn("--fsync", a)
        self.assertNotIn("--readonly", a)
        self.assertTrue(o.HEALTH.startswith("/."), "no bucket can be called that")
        self.assertIn("GOMEMLIMIT=96MiB", a)
        b = o.isolated(self.ctx, SVC, ["docker", "run"], "copy", 128)
        self.assertLess(b.index("--readonly"), b.index("posix"), "what is proved is not changed")
        self.assertIn("copy:/data", b)
        self.assertIn(f"{self.t}/run/svc/files/gateway:{o.KEYS}:ro", b)


class Store:
    """A gateway's administration: the buckets and whose they are."""

    def __init__(self, **buckets):
        self.has, self.said = {k.replace("_", "-"): v for k, v in buckets.items()}, []

    def __call__(self, p, svc, *words):
        self.said.append(words)
        if words[0] == "create-bucket":
            self.has[words[2]] = words[4]
        return "Bucket       Owner\n-------  ----\n" + "".join(f"{b}   {w}\n" for b, w in self.has.items()) + "\n"


class Whose(Dirs):
    def bind(self, store, role, database):
        with mock.patch.object(o, "admin", store), mock.patch.object(o, "materialize", lambda *a: store.said.append(("keys",))):
            return o.bind(SimpleNamespace(ServiceError=services.ServiceError), pctl, self.ctx, SVC, {"role": role, "database": database, "service": "files"})

    def test_a_new_one_and_one_that_is_there(self):
        s = Store()
        self.assertTrue(self.bind(s, "shop_production", "shop_production"))
        self.assertEqual(s.said, [("list-buckets",), ("keys",), ("create-bucket", "--bucket", "shop-production", "--owner", "shop_production")], "its key is there before the bucket")
        self.assertFalse(self.bind(s, "shop_production", "shop_production"))
        self.assertEqual(sum(x[0] == "create-bucket" for x in s.said), 1)

    def test_somebody_elses(self):
        s = Store(shop_production="shop_production")
        with self.assertRaisesRegex(services.ServiceError, "belongs to shop_production, not to blog_production"):
            self.bind(s, "blog_production", "shop_production")
        self.assertEqual(s.said, [("list-buckets",)])

    def test_the_end_of_a_preview_takes_what_it_made_and_never_an_environments(self):
        s, ran = Store(shop_pr_7="shop_pr_7", media_pr_7="shop_pr_7", shop_production="shop_production", other_pr_7="other_pr_7", kept="shop_pr_7"), []
        with mock.patch.object(o, "admin", s):
            gone = o.drop_env(SimpleNamespace(run=lambda a, **kw: ran.append(a[4:])), SVC, "shop_pr_7", ["shop_pr_7", "shop_production", "made_pr_7"])
        self.assertEqual(gone, ["made-pr-7", "media-pr-7", "shop-pr-7"])
        self.assertEqual(ran[0], ["-rf", "/data/buckets/made-pr-7", "/data/versions/made-pr-7"])


def attributes(d: str) -> bool:
    with contextlib.suppress(OSError):
        os.setxattr(d, "user.x", b"1")
        return True
    return False


class Tree(Dirs):
    def setUp(self):
        super().setUp()
        if not attributes(str(self.t)):
            self.skipTest("the file system of the temporary directory keeps no user attributes")
        self.top = self.t / "data"
        for name, who in (("shop-production", "shop_production"), ("blog-production", "blog_production"), ("shop-pr-7", "shop_pr_7")):
            (self.top / "buckets" / name).mkdir(parents=True)
            os.setxattr(self.top / "buckets" / name, "user.acl", json.dumps({"Owner": who}).encode())
        (self.top / "versions").mkdir()

    def put(self, path: str, data: bytes, at: float | None = None, **attrs) -> Path:
        f = self.top / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        for k, v in {"etag": '"' + "0" * 32 + '"', "content-type": "text/plain", **attrs}.items():
            os.setxattr(f, f"user.{k.replace('_', '-')}", v.encode())
        if at is not None:
            os.utime(f, (at, at))
        return f

    def read(self, since=None):
        return o.Reading(str(self.top), since)


class Readings(Tree):
    def test_what_is_there(self):
        self.put("buckets/shop-production/a", b"123")
        self.put("buckets/shop-production/d/b", b"45")
        self.put("buckets/blog-production/c", b"6")
        self.put("buckets/shop-pr-7/x", b"not looked at")
        self.put("buckets/shop-production/.sgwtmp/multipart/h/u/1", b"half")
        self.put("versions/shop-production/aa/bb/cc/h/v1", b"old")
        self.put("versions/shop-production/aa/bb/cc/h/v2", b"")
        (self.top / "buckets/shop-production/link").symlink_to("/etc/passwd")
        folder = self.top / "buckets/shop-production/photos"
        folder.mkdir()
        os.setxattr(folder, "user.etag", b"x")
        self.put("buckets/shop-production/gone", b"", delete_marker="true")
        r = self.read()
        self.assertEqual(r.buckets, {"shop-production": {"owner": "shop_production", "objects": 3, "bytes": 5}, "blog-production": {"owner": "blog_production", "objects": 1, "bytes": 1}})
        self.assertEqual((r.objects, r.versions, r.bytes, len(r.marks)), (4, 2, 9, 2 + 4 + 2 + 1), "with the bytes of older versions: they take room as well")

    def test_every_word_about_an_object_counts(self):
        f = self.put("buckets/shop-production/a", b"123")
        seen = {tuple(self.read().marks)}
        for change in (lambda: os.setxattr(f, "user.content-type", b"text/html"), lambda: os.setxattr(f, "user.X-Amz-Tagging", b"k=v"), lambda: os.removexattr(f, "user.etag"),
                       lambda: f.write_bytes(b"1234"), lambda: os.rename(f, f.with_name("b")), lambda: os.setxattr(self.top / "buckets/shop-production", "user.policy", b"{}"),
                       lambda: os.setxattr(self.top / "buckets/shop-production", "user.acl", b'{"Owner": "evil"}')):
            change()
            seen.add(tuple(self.read().marks))
        self.assertEqual(len(seen), 8)
        before = self.read().marks
        os.setxattr(self.top, "user.y", b"2")
        os.chmod(self.top / "buckets", 0o711)
        self.assertEqual(self.read().marks, before)

    def test_names_that_run_into_each_other_are_different_objects(self):
        self.assertNotEqual(o._mark("a", "bc"), o._mark("ab", "c"))
        self.assertNotEqual(o._mark("a", b"k", b"v"), o._mark("a", b"kv", b""))

    def test_what_came_later_is_only_counted(self):
        self.put("buckets/shop-production/a", b"1", at=1000)
        self.put("buckets/shop-production/b", b"1", at=3000)
        r = self.read(since=2000)
        self.assertEqual((r.objects, r.new), (1, 1))

    def test_a_sample_of_each_bucket_and_nothing_too_large(self):
        for i in range(40):
            self.put(f"buckets/shop-production/{i}", b"1")
        self.put("buckets/blog-production/large", b"")
        os.truncate(self.top / "buckets/blog-production/large", o.SAMPLE_BYTES + 1)
        r = self.read()
        self.assertEqual((len(r.sample["shop-production"]), "blog-production" in r.sample), (o.SAMPLE, False))
        self.assertEqual({k for _, k, _, _ in r.sample["shop-production"]}, {k for _, k, _, _ in self.read().sample["shop-production"]}, "the same ones each time")

    def test_an_object_that_goes_while_it_is_read(self):
        self.put("buckets/shop-production/a", b"1")
        self.put("buckets/shop-production/b", b"1")
        real = os.stat

        def goes(path, *a, **kw):
            if path == "a":
                (self.top / "buckets/shop-production/a").unlink(missing_ok=True)
            return real(path, *a, **kw)
        with mock.patch.object(o.os, "stat", goes):
            self.assertEqual(self.read().objects, 1)


def reading(marks) -> SimpleNamespace:
    return SimpleNamespace(marks=array("Q", sorted(marks)))


class Compared(unittest.TestCase):
    def test_nothing_moved(self):
        want = o.certain(reading([1, 2, 3]), reading([1, 2, 3]))
        self.assertEqual(o.compare(want, reading([1, 2, 3])), {"proof": "content", "content_identical": True, "missing": 0, "in_motion": 0})
        self.assertEqual((o.compare(want, reading([1, 2]))["content_identical"], o.compare(want, reading([1, 2]))["missing"]), (False, 1))
        self.assertFalse(o.compare(want, reading([1, 2, 3, 4]))["content_identical"], "one that nobody wrote")
        self.assertFalse(o.compare(want, reading([1, 2, 4]))["content_identical"], "another in its place")

    def test_what_moved_may_be_there_or_not_and_all_else_has_to_be(self):
        rnd = random.Random(7)
        for _ in range(300):
            before = set(rnd.sample(range(60), rnd.randrange(40)))
            after = {x for x in before if rnd.random() > 0.2} | set(rnd.sample(range(60, 90), rnd.randrange(9)))
            want, both = o.certain(reading(before), reading(after)), before & after
            moved = before ^ after
            copy = both | {x for x in moved if rnd.random() > 0.5}
            self.assertTrue(o.compare(want, reading(copy))["content_identical"])
            self.assertEqual((want["things"], len(want["moving"])), (len(both), len(moved)))
            if both:
                less = o.compare(want, reading(copy - {rnd.choice(sorted(both))}))
                self.assertEqual((less["content_identical"], less["missing"]), (False, 1))
            self.assertFalse(o.compare(want, reading(copy | {99}))["content_identical"])

    def test_too_much_moved(self):
        with mock.patch.object(o, "MOVING", 3):
            want = o.certain(reading(range(10)), reading(range(5, 15)))
        self.assertEqual(want, {"things": 5, "digest": None, "moving": 10})
        self.assertEqual([o.compare(want, reading(range(n)))["content_identical"] for n in (4, 5, 15, 16)], [False, True, True, False])
        self.assertEqual(o.compare(want, reading(range(5)))["proof"], "counts", "and it says so")


class Stored(Dirs):
    def said(self, code: int, *lines: dict):
        return o._stored(pctl, SimpleNamespace(returncode=code, stdout="\n".join(json.dumps(x) for x in lines) + "\nno json\n", stderr=""))

    def test_the_snapshot(self):
        self.assertEqual(self.said(0, {"message_type": "status"}, {"message_type": "summary", "snapshot_id": "ab"}), "ab")

    def test_a_file_that_was_deleted_meanwhile_is_no_loss_and_any_other_is(self):
        gone, there = {"message_type": "error", "item": str(self.t / "gone")}, {"message_type": "error", "item": str(self.t / "there")}
        (self.t / "there").write_text("x")
        end = {"message_type": "summary", "snapshot_id": "ab"}
        self.assertEqual(self.said(3, gone, end), "ab")
        for code, lines in ((3, (gone, there, end)), (0, (there, end)), (3, (end,)), (1, (end,)), (0, ())):
            with self.subTest(code=code, lines=lines), self.assertRaises(pctl.PctlError):
                self.said(code, *lines)


class Backup(Tree):
    """The record of a backup, and what is asked of a copy; restic and the engine are stood in for."""

    def dump(self, during=lambda: None):
        ran = []

        def run(a, **kw):
            ran.append(a)
            if a[0] == "restic":
                during()
                return SimpleNamespace(returncode=0, stdout=json.dumps({"message_type": "summary", "snapshot_id": "ab" * 32}), stderr="")
            return SimpleNamespace(returncode=0, stdout=json.dumps([{"Mountpoint": str(self.top)}]), stderr="")
        p = SimpleNamespace(run=run, iso=lambda: "2026-12-31T00:00:00Z", PctlError=pctl.PctlError)
        return o.dump(SimpleNamespace(ServiceError=services.ServiceError), p, "files", SVC, {}), ran

    def test_what_it_holds_and_leaves_out(self):
        self.put("buckets/shop-production/a", b"123", at=1000)
        self.put("buckets/shop-production/late", b"1", at=1000)
        (self.top / "buckets" / o.LOCKS).mkdir()
        it, ran = self.dump(lambda: ((self.top / "buckets/shop-production/late").unlink(), self.put("buckets/shop-production/new", b"4")))
        self.assertEqual((it["objects"], it["bytes"], it["new"], it["format"], it["holds"]["things"], len(it["holds"]["moving"])), (2, 4, 1, "s3", 3, 1))
        restic = next(a for a in ran if a[0] == "restic")
        left = {restic[i + 1][len(str(self.top)):] for i, x in enumerate(restic) if x == "--exclude"}
        self.assertEqual(left, {"/buckets/.vgwlocks", "/buckets/shop-pr-7", "/buckets/shop-production/.sgwtmp", "/buckets/blog-production/.sgwtmp"})
        self.assertEqual(restic[-1], str(self.top))
        self.assertTrue(o.compare(it["holds"], self.read(it["since"]))["content_identical"], "without the one that went: it was in motion")
        (self.top / "buckets/shop-production/a").write_bytes(b"12")
        self.assertFalse(o.compare(it["holds"], self.read(it["since"]))["content_identical"])

    def test_what_is_written_at_once_after_the_start_is_new_and_what_was_there_just_before_is_not(self):
        """With the times an older kernel gives: of its timer's last tick, up to 10 ms behind the clock. Gate round 2 of 0.28.0 met it once."""
        def put(name):
            self.put(f"buckets/shop-production/{name}", b"4")
            at = time.clock_gettime_ns(written.OF_FILES)
            os.utime(self.top / f"buckets/shop-production/{name}", ns=(at, at))
        for n in range(40):
            put("before")
            it, _ = self.dump(lambda: put("new"))
            self.assertEqual((it["objects"], it.get("new"), it["holds"]["moving"]), (1, 1, []), n)
            (self.top / "buckets/shop-production/new").unlink()

    def served(self, answers):
        got = {}

        def run(a, **kw):
            got["asked"] = [x.split(" ", 1) for x in kw["input"].splitlines()]
            return SimpleNamespace(returncode=0, stdout="\n".join(answers) + "\n", stderr="")
        s = FakeS(self.t / "keys", shop_production="one")
        return o.served(s, SimpleNamespace(run=run), self.ctx, SVC, "copy", self.read()), got["asked"]

    def test_an_engine_is_asked_with_each_owners_key(self):
        self.put("buckets/shop-production/a b", b"123", etag='"' + "a" * 32 + '"')
        self.put("buckets/blog-production/large", b"1234", etag='"' + "b" * 32 + '-3"')
        seen, asked = self.served(["1", "4", "1", "a" * 32])
        self.assertEqual((seen["wrong"], seen["asked"], seen["app"]), ([], 2, {"role": "shop_production", "login": True, "read_every_table": True}))
        who = [urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)["X-Amz-Credential"][0].split("/")[0] for _, u in asked]
        self.assertEqual([h for h, _ in asked], ["list", "size", "list", "md5"], "an upload in parts has no MD5 of the whole")
        self.assertEqual(who, ["paas-admin", "paas-admin", "shop_production", "shop_production"], "an environment that is gone has no key any more")
        self.assertIn("/shop-production/a%20b?", asked[3][1])

    def test_what_it_answers_wrongly(self):
        self.put("buckets/shop-production/a", b"123", etag='"' + "a" * 32 + '"')
        self.assertEqual(self.served(["0", "1", "c" * 32])[0]["wrong"], ["shop-production/a"])
        seen = self.served(["0", "", "a" * 32])[0]
        self.assertEqual((seen["wrong"], seen["app"]["login"]), (["shop-production: does not open with the key of shop_production"], False))
        self.assertEqual(len(self.served([])[0]["wrong"]), 3, "an engine that says nothing proved nothing")


class Around(Dirs):
    def test_the_proof_names_the_files(self):
        one = {"database": "objects", "format": "s3", "proof": "content", "ok": True, "app": {"login": True, "read_every_table": True}}
        self.assertEqual(services.proof_levels({"ok": True, "checks": [one]})[:3], ["restored", "bytes", "files"])
        self.assertIn("counts", services.proof_levels({"ok": True, "checks": [{**one, "proof": "counts"}]}))

    def test_the_front_door_serves_all_of_it_but_what_the_gateway_says_of_itself(self):
        d = self.t / "services" / "files"
        d.mkdir(parents=True)
        ctx = SimpleNamespace(state=self.t, p={"domain": "example.com"})
        for svc, want in (({**SVC, "public": {"host": "files.example.com", "subnet": "172.30.9.0/24"}}, 1), (SVC, 0), ({**SVC, "public": {"host": "files.evil.org", "subnet": "172.30.9.0/24"}}, 0)):
            (d / "service.json").write_text(json.dumps(svc))
            with mock.patch.object(services, "allowed_domains", lambda c: ["example.com"]), mock.patch("svcrecord.peek", lambda c, n: svc):
                got = routing.plane_routes(ctx)
            self.assertEqual(len(got), want)
            if want:
                self.assertEqual((got[0]["upstream"], got[0]["allow"], got[0]["deny"], got[0]["network"], got[0]["stopped"]), ("172.30.9.10:9000", ["/"], ["/.health"], "paas-svc-files-pub", False))

    def test_another_memory_starts_it_again_with_what_it_is_told_of_it(self):
        import svcupdate
        saved, told = [], []
        p = SimpleNamespace(parse_size=pctl.parse_size, committed_memory=lambda c: 1 << 30, fmt_bytes=str)
        ctx = SimpleNamespace(p={"memory_budget": "2g"}, event=lambda *a, **kw: told.append(kw))
        with mock.patch.object(services, "load", lambda c, n: dict(SVC)), mock.patch.object(services, "save", lambda p, c, s: saved.append(s["memory"])), \
                mock.patch.object(svcupdate, "swap", lambda S, p, c, s: saved.append(("swap", s["memory"])) or 1.5):
            got = services.resize(p, ctx, "files", "256m")
            with self.assertRaisesRegex(services.ServiceError, "at least 64m"):
                services.resize(p, ctx, "files", "32m")
        self.assertEqual((got["restarted"], got["before"], saved[0]), (True, "128m", ("swap", "256m")))


if __name__ == "__main__":
    unittest.main()
