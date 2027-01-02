"""MariaDB as a managed service (pctl/mariadb.py): who may have a database, what a dump says of its parts and when a restored copy is the same, a copy
for another environment. Against the real engine: tests/realistic/mariadb_e2e.py."""
import hashlib
import json
import re
import time
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import datastate  # noqa: E402
import mariadb as m  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402

SVC = {"name": "main", "kind": "mariadb", "container": "paas-svc-main", "memory": "256m", "image": "db@sha256:1", "volume": "paas-svc-main-data", "databases": {}}
SHOP = {"service": "main", "database": "shop_production", "role": "shop_production"}

DUMP = """/*M!999999\\- enable the sandbox mode */
-- MariaDB dump 10.19-12.3.4-MariaDB, for debian-linux-gnu (x86_64)
--
-- Host: localhost    Database: shop_production
-- ------------------------------------------------------
-- Server version\t12.3.4-MariaDB-ubu2404-log

/*!40101 SET NAMES utf8mb4 */;

--
-- Current Database: `shop_production`
--

CREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop_production` /*!40100 DEFAULT CHARACTER SET utf8mb4 */;

USE `shop_production`;

--
-- Table structure for table `not``es`
--

CREATE TABLE `not``es` (
  `id` int(11) NOT NULL,
  `word` varchar(80) DEFAULT NULL
) ENGINE=InnoDB;

--
-- Dumping data for table `not``es`
--

LOCK TABLES `not``es` WRITE;
INSERT INTO `not``es` VALUES
(1,'one'),
(2,'-- Table structure for table `other`');
UNLOCK TABLES;
/*!50003 CREATE*/ /*!50017 DEFINER=`shop_production`@`%`*/ /*!50003 TRIGGER trim_it BEFORE INSERT ON `not``es` FOR EACH ROW SET NEW.word = TRIM(NEW.word) */;;

--
-- Table structure for table `empty`
--

CREATE TABLE `empty` (`a` int(11));

--
-- Dumping data for table `empty`
--

--
-- Dumping events for database 'shop_production'
--

--
-- Dumping routines for database 'shop_production'
--
CREATE DEFINER=`root`@`localhost` PROCEDURE `say`()
BEGIN
SELECT 'CREATE DEFINER=`root`@`localhost` PROCEDURE';
END ;;

--
-- Final view structure for view `dear`
--

/*!50013 DEFINER=`shop_production`@`%` SQL SECURITY DEFINER */
/*!50001 VIEW `dear` AS select `id` from `not``es` */;
"""


def lines(text: str) -> list[bytes]:
    return text.encode().splitlines(keepends=True)


def reading(text: str) -> m.Reading:
    r = m.Reading()
    r.sent = b"".join(r.through(lines(text)))
    return r


class Words(unittest.TestCase):
    def test_a_password_is_only_named_as_the_server_keeps_it(self):
        self.assertEqual(m.native("password"), "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19")               # from MariaDB's own manual

    def test_names_and_values_in_a_statement(self):
        self.assertEqual((m.lit("it's \\ x"), m.ident("a`b"), m.pattern("shop_pro%d\\")), ("'it''s \\\\ x'", "`a``b`", "shop\\_pro\\%d\\\\"))
        for bad in ("", "Shop", "1shop", "shop-x", "shop;", "a" * 64, "shop\n"):
            self.assertRaises(ValueError, m.checked, bad)

    def test_the_sizes_fit_the_memory_the_service_has(self):
        for mb in (128, 256, 512, 1024, 2048, 8192, 65536):
            s = m.settings(mb)
            fixed = sum(int(s[k][:-1]) for k in ("innodb-buffer-pool-size", "key-buffer-size", "aria-pagecache-buffer-size", "innodb-log-buffer-size"))
            self.assertLess(fixed, mb * 0.7, mb)
            self.assertGreaterEqual(int(s["max-connections"]), 2 * m.connections(mb) - 1)
            self.assertTrue(20 <= int(s["max-connections"]) <= 400)
        args = m.server_args(256, log_bin="/wal/x")
        self.assertEqual((args[0], "--log-bin=/wal/x" in args), ("--no-defaults", True))

    def test_what_the_image_declares_and_nobody_uses_is_nothing(self):
        """R15-88: Docker made a volume for /var/lib/mysql with every new container of the engine, and none of them ever went."""
        for a in (m.run_args({"image": "i", "volume": "v", "name": "n"}, ["docker", "run"], 999, 256, [], {}),
                  m.isolated({"image": "i", "volume": "v", "name": "n"}, ["docker", "run"], "copy", 999, 256)):
            self.assertIn("/var/lib/mysql:ro,size=4k,mode=0", [y for x, y in zip(a, a[1:], strict=False) if x == "--tmpfs"])

    def test_the_file_of_a_database_stays_in_its_folder(self):
        for db, name in (("shop_production", "shop_production.sql"), ("users", "users (database).sql"), ("../x", "%2E.%2Fx.sql"), ("a b", "a%20b.sql"), (".x", "%2Ex.sql")):
            self.assertEqual(m._file(db), name)

    def test_the_address(self):
        self.assertEqual(services.connection_url("mariadb", "172.30.0.10", "shop_production", "pw", "shop_production"), "mysql://shop_production:pw@172.30.0.10:3306/shop_production")


class Dump(unittest.TestCase):
    def test_the_parts_of_a_dump(self):
        r = reading(DUMP)
        self.assertEqual(r.sent, DUMP.encode(), "what goes into the repository is what the program wrote")
        self.assertEqual((r.rows, r.program), ({"not`es": 2, "empty": 0}, "10.19-12.3.4-MariaDB"))
        self.assertEqual(sorted(r.digests()), ["data empty", "data not`es", "database", "events", "head", "routines", "table empty", "table not`es", "view dear"])
        elsewhere = reading(DUMP.replace("Host: localhost", "Host: other").replace("version\t12.3.4", "version\t12.3.5"))
        self.assertEqual(elsewhere.digests(), r.digests(), "where and by which build is no part of the data")

    def test_a_large_dump_goes_through_in_pieces_and_whole(self):
        row = b"(" + b"x" * 1000 + b"),\n"
        got = list(m._pieces(iter([row] * 3000)))
        self.assertEqual((b"".join(got), len(got)), (row * 3000, 3))

    def item(self, text: str = DUMP) -> dict:
        r = reading(text)
        return {"database": "shop_production", "tables": dict(r.rows), "fingerprint": {"parts": r.digests()}, "fingerprint_def": {"program": r.program}}

    def test_a_restored_copy_is_the_same_or_says_where_not(self):
        it = self.item()
        for text, want in ((DUMP, {"content_identical": True, "schema_identical": True}),
                           (DUMP.replace("(1,'one')", "(1,'0ne')"), {"content_identical": False, "different_tables": ["not`es"], "schema_identical": True}),
                           (DUMP.replace("(1,'one'),\n", ""), {"content_identical": False, "different_tables": ["not`es"], "rows_restored": 1}),
                           (DUMP.replace("varchar(80)", "varchar(8)"), {"content_identical": True, "schema_identical": False, "different_schema_sections": ["table not`es"]}),
                           (DUMP.replace("TRIM(NEW.word)", "NEW.word"), {"content_identical": False}),
                           (DUMP.replace("`empty`", "`other`"), {"content_identical": False, "missing_tables": ["empty"], "unexpected_tables": ["other"], "schema_identical": False}),
                           (DUMP[:DUMP.index("-- Final view")], {"content_identical": True, "schema_identical": False, "different_schema_sections": ["view dear"]})):
            got = m.compare(it, reading(text))
            self.assertEqual({k: got.get(k) for k in want}, want)

    def test_another_version_of_the_program(self):
        """It may write the same definition in other words. Then the rows are counted, and the definition is called what it is: not compared."""
        it, newer = self.item(), DUMP.replace("dump 10.19-12.3.4", "dump 10.20-13.0.1")
        self.assertEqual(m.compare(it, reading(newer))["schema_identical"], True)
        got = m.compare(it, reading(newer.replace("int(11)", "int").replace("(1,'one')", "( 1,'one')")))
        self.assertEqual((got["content_identical"], got["schema_identical"], got["not_comparable_sections"]), (True, False, ["rows", "table empty", "table not`es"]))
        self.assertNotIn("different_schema_sections", got)
        got = m.compare(it, reading(newer.replace("(1,'one'),\n", "")))
        self.assertEqual((got["content_identical"], got["different_tables"]), (False, ["not`es"]), "a row too few is one in every version")

    def test_a_copy_runs_with_the_rights_of_the_one_who_has_it(self):
        got = b"".join(m.as_own(lines(DUMP), "shop_staging", "shop", "shop_staging")).decode()
        self.assertEqual(got.count("DEFINER=`shop_staging`@`%`"), 3)
        self.assertIn("SELECT 'CREATE DEFINER=`root`@`localhost` PROCEDURE';", got, "what a body says stays")
        row = [b"(1,'/*!50013 DEFINER=`a`@`%` SQL SECURITY'),\n"]
        self.assertEqual(list(m.as_own(row, "x", "a", "b")), row)

    def test_a_copy_s_view_reads_the_copy(self):
        """R15-102: what MariaDB 12.3 writes of a view with a selection within it. The copy's login may not read the other's, and the engine refused the view."""
        def own(text):
            return b"".join(m.as_own([b"/*!50001 VIEW `v` AS select " + text + b" */;\n"], "s", "shop", "shop_s"))[28:-5]
        for was, now in ((b"`y`.`x` AS `x` from (select `t`.`a` AS `x` from `shop`.`t`) `y`", b"`y`.`x` AS `x` from (select `t`.`a` AS `x` from `shop_s`.`t`) `y`"),
                         (b"1 from (select 1 from (`shop`.`t` left join `shop`.`u` on(1))) `y`", b"1 from (select 1 from (`shop_s`.`t` left join `shop_s`.`u` on(1))) `y`"),
                         (b"`shop`.`f`(1) AS `x`", b"`shop_s`.`f`(1) AS `x`")):
            self.assertEqual(own(was), now)
        for same in (b"`shop`.`a` AS `a`,sum(`shop`.`b`) from `t` `shop`", b"'from `shop`.`t`' AS `x`", b"'it''s \\' from `shop`.`t`' AS `x`", b"1 AS `from ``shop``.`", b"1 from `other`.`shop`",
                     b"1 from (select 1 from `shopper`.`t`) `y`"):
            self.assertEqual(own(same), same)


class Engine:
    """The answers a real one gives to what is asked, by what the question says."""
    PctlError = pctl.PctlError

    def __init__(self, *answers) -> None:
        self.answers, self.said, self.cmds, self.logged = list(answers), [], [], []

    def run(self, cmd, input=None, check=True, timeout=60, env=None, binary=False):
        self.cmds.append(cmd)
        if input is not None:
            self.said.append(input)
        for part, out in self.answers:
            if part in str(input or "") or part in cmd:
                if isinstance(out, Exception):
                    raise out
                if isinstance(out, tuple):
                    return SimpleNamespace(returncode=out[0], stdout=out[1], stderr=out[2])
                return SimpleNamespace(returncode=0, stdout=out, stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def log(self, *a, **kw):
        self.logged.append((a, kw))

    def redact(self, text):
        return text

    def iso(self):
        return "2026-12-31T00:00:00Z"

    parse_size = staticmethod(pctl.parse_size)


THERE = ("SELECT 1 FROM information_schema.SCHEMATA", "1\n")


class Belongs(unittest.TestCase):
    """The broker may write the service's record: who has a database is asked of the server alone."""

    def bind(self, *answers, **more) -> tuple[bool, Engine]:
        p = Engine(*answers)
        return m.bind(services, p, SVC, {**SHOP, **more}, "s3cret"), p

    def test_a_new_one(self):
        fresh, p = self.bind()
        self.assertTrue(fresh)
        made = "\n".join(p.said)
        self.assertLess(made.index("GRANT ALL PRIVILEGES ON `shop\\_production`.* TO 'shop_production'@'%'"), made.index("CREATE DATABASE `shop_production`"),
                        "a run that is cut off between them leaves a promise, and no database that nobody has")
        self.assertNotIn("s3cret", made + json.dumps(p.cmds))
        self.assertIn(m.native("s3cret"), made)
        self.assertIn("MAX_USER_CONNECTIONS 32", made)

    def test_one_that_is_there(self):
        fresh, p = self.bind(("UNION ALL", "d\t\no\tshop_production\n"), THERE)
        self.assertEqual((fresh, "CREATE DATABASE" in "".join(p.said)), (False, False))

    def test_somebody_elses(self):
        for said, whose in (("d\t\no\tother_production\n", "other_production"), ("d\t\n", "no app \\(somebody made it by hand\\)"), ("o\tother_production\n", "other_production")):
            with self.assertRaisesRegex(services.ServiceError, f"belongs to {whose}, not to shop_production"):
                self.bind(("UNION ALL", said), THERE)

    def test_a_name_that_only_looks_like_it(self):
        """`_` in a right is any letter: shop_production's would have opened shopxproduction."""
        p = Engine(("UNION ALL", "d\t\n"))
        m.owners(p, SVC, "shop_production")
        self.assertIn("Db IN ('shop\\\\_production', 'shop_production')", p.said[0])

    def test_a_copy_only_of_ones_own(self):
        with self.assertRaisesRegex(services.ServiceError, "seed: other_production in main belongs to other_production, another app"):
            self.bind(("'other_production'", "d\t\no\tother_production\n"), seed="other_production")
        with mock.patch.object(m, "seed", return_value={"bytes": 1}) as seed:
            fresh, _ = self.bind(("'shop\\\\_staging'", ""), ("'shop\\\\_production'", "d\t\no\tshop_production\n"), seed="shop_production", database="shop_staging", role="shop_staging")
        self.assertEqual((fresh, seed.call_args.args[3:6], seed.call_args.kwargs), (True, ("shop_production", "shop_staging", "shop_staging"), {"into": "paas-svc-main"}))


class Copies(unittest.TestCase):
    text = "-- MariaDB dump 10.19-12.3.4-MariaDB\n/*!40101 SET NAMES utf8mb4 */;\n"

    def seed(self, p, fail=None, **kw):
        self.piped = []

        def pipe(src, dst, dst_env=None, timeout=0, through=None, **_):
            self.piped.append((src, dst, dst_env))
            if fail:
                raise services.ServiceError(fail)
            self.tables = b"".join(through(lines(self.text)))
            return "", 7, ""
        with mock.patch.object(services, "_pipe", pipe):
            return m.seed(services, p, SVC, "shop_production", "shop_staging", "shop_staging", "s3cret", **kw)

    def test_what_is_being_filled_says_so_until_it_is_whole(self):
        p = Engine(("SCHEMA_NAME = 'shop_production'", "1\n"))
        self.assertEqual(self.seed(p)["bytes"], 7)
        ddl = [s for s in p.said if "DATABASE" in s and "SELECT" not in s]
        self.assertEqual(ddl, ["DROP DATABASE IF EXISTS `shop_staging`; CREATE DATABASE `shop_staging` COMMENT 'paas: being filled';", "ALTER DATABASE `shop_staging` COMMENT '';"])
        src, dst, env = self.piped[0]
        self.assertEqual(("--skip-events" in src, "--user=shop_staging" in dst, env["MYSQL_PWD"], "s3cret" in str(dst)), (True, True, "s3cret", False), "loaded by the login that will have it")
        p = Engine(("SCHEMA_NAME, SCHEMA_COMMENT", "information_schema\t\nshop_production\t\nshop_staging\tpaas: being filled\n"))
        self.assertEqual(m.databases(p, SVC), ["shop_production"])

    def test_one_that_fails_leaves_nothing(self):
        p = Engine(("SCHEMA_NAME = 'shop_production'", "1\n"))
        with self.assertRaisesRegex(services.ServiceError, "copying shop_production into shop_staging failed: no room"):
            self.seed(p, "no room")
        self.assertEqual(p.said[-1], "DROP DATABASE IF EXISTS `shop_staging`;")

    def test_a_view_of_what_the_new_login_may_not_read_is_left_out_by_name(self):
        """An administrator's view over two apps ended every preview of the one that has it (R15-103)."""
        head = self.text
        self.text = head + "-- Table structure for table `t`\nCREATE TABLE `t` (a int);\n-- Final view structure for view `both`\n/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n" \
            "/*!50001 VIEW `both` AS select 1 from `blog_production`.`t` */;\n-- Final view structure for view `a``b`\n/*!50001 VIEW `a``b` AS select 1 */;\n"
        there, src = ("SELECT TABLE_NAME FROM information_schema.TABLES", "a`b\nt\n"), ("SCHEMA_NAME = 'shop_production'", "1\n")
        denied = b"--------------\nERROR 1142 (42000) at line 9: ANY command denied to user 'shop_staging'@'%' for table `blog_production`.`t`\n"
        for err, code, want in ((b"", 0, None), (denied, 1, ["both"]), (denied + b"ERROR 1146 (42S02) at line 12: Table 'shop_staging.both' doesn't exist\n", 0, ["both"])):
            p = Engine(src, there, ("--force", (code, b"", err)))
            self.assertEqual(self.seed(p).get("without"), want)
            self.assertEqual(self.tables.decode(), self.text[:self.text.index("-- Final view")])
            cmd = next(c for c in p.cmds if "--force" in c)
            self.assertEqual(("--user=shop_staging" in cmd, "--database=shop_staging" in cmd), (True, True), "its own login makes them")
            made = next(s for s in p.said if isinstance(s, bytes)).decode()
            self.assertEqual((made.startswith(head), "CREATE TABLE" in made, "DEFINER=`shop_staging`@`%`" in made), (True, False, True))
        for err, code in ((b"ERROR 2013 (HY000) at line 3: Lost connection to server\n", 1), (b"", 137)):
            p = Engine(src, there, ("--force", (code, b"", err)))
            with self.assertRaisesRegex(services.ServiceError, "copying shop_production into shop_staging failed: its views could not be made"):
                self.seed(p)
            self.assertEqual(p.said[-1], "DROP DATABASE IF EXISTS `shop_staging`;", "nothing half stays")

    def test_what_it_refuses(self):
        with self.assertRaisesRegex(services.ServiceError, "there is no database shop_production"):
            self.seed(Engine())
        with self.assertRaisesRegex(services.ServiceError, "shop_staging is there already"):
            self.seed(Engine(THERE))
        with self.assertRaisesRegex(services.ServiceError, "into itself"):
            m.seed(services, Engine(THERE), SVC, "a", "a", "r", "p")

    def test_the_end_of_a_preview(self):
        p = Engine(("SELECT Db FROM mysql.db", "shop\\\\_pr\\\\_7\nshop\\\\_left\\\\_7\nother\\\\_production\n"), ("FROM mysql.user", "1\n"))
        gone = m.drop_env(p, SVC, "shop_pr_7", ["shop_pr_7"], lambda d: d.endswith("_7"))
        self.assertEqual(gone, ["shop_pr_7", "shop_left_7"], "what a cut-off deploy left too, and nothing `may` refuses")
        text = "\n".join(p.said)
        self.assertLess(text.index("ACCOUNT LOCK; KILL USER"), text.index("DROP DATABASE"), "or it writes on, and comes back")
        self.assertTrue(text.endswith("DROP USER IF EXISTS 'shop_pr_7'@'%';"))
        self.assertNotIn("other_production`", text)


class Logins(unittest.TestCase):
    def test_what_is_backed_up_of_them(self):
        p = Engine(("SELECT User, Host", "PUBLIC\t\tN\nmariadb.sys\tlocalhost\tN\npaas-backup\t127.0.0.1\tN\nreaders\t\tY\nroot\tlocalhost\tN\nshop_production\t%\tN\n"),
                   ("SHOW GRANTS FOR PUBLIC", pctl.PctlError("no such grant")), ("SHOW GRANTS FOR `readers`", "GRANT SELECT ON `x`.* TO `readers`\n"),
                   ("SHOW GRANTS FOR 'shop_production'@'%'", "GRANT `readers` TO `shop_production`@`%`\nGRANT USAGE ON *.* TO `shop_production`@`%`\n"),
                   ("SHOW CREATE USER", "CREATE USER `shop_production`@`%` IDENTIFIED BY PASSWORD '*AB'\n"))
        got = m.users(p, "c")
        self.assertEqual(sorted(got), ["readers", "shop_production@%"])
        text = m.users_sql(got).splitlines()
        self.assertEqual([x.split(" ")[0:4] for x in text[:2]], [["CREATE", "OR", "REPLACE", "ROLE"], ["CREATE", "OR", "REPLACE", "USER"]], "before anything is given to them")
        turned = {k: list(reversed(v)) for k, v in got.items()}
        self.assertEqual(m.marks(turned), m.marks(got), "in what order the server lists rights is no difference")
        self.assertNotEqual(m.marks({**got, "readers": ["x"]}), m.marks(got))

    def test_the_bound_app_in_the_restored_copy(self):
        svc = {**SVC, "databases": {"shop_production": {"role": "shop_production", "checks": ["SELECT COUNT(*) > 0 FROM notes"]}}}
        S = SimpleNamespace(secret_dir=lambda ctx: Path("/k"), _open=lambda p, ctx, f: "s3cret", _with=services._with)

        def access(*answers):
            with mock.patch.object(Path, "exists", lambda self: True):
                p = Engine(*answers)
                return m.access(S, p, None, svc, "tmp", "shop_production"), p
        ok = (("TABLE_SCHEMA = DATABASE()", "notes\ndear\n"), ("RIGHT JOIN", "read\nread\n"), ("START TRANSACTION READ ONLY", "1\n"))
        got, p = access(*ok)
        self.assertEqual((got["ok"], got["readable_tables"], got["checks"][0]["ok"]), (True, 2, True))
        self.assertNotIn("s3cret", json.dumps(p.cmds))
        self.assertFalse(access(ok[0], ("RIGHT JOIN", (0, "read\n", "ERROR 1356")), ok[2])[0]["ok"], "one of two could be read")
        self.assertFalse(access(ok[0], ok[1], ("START TRANSACTION READ ONLY", "0\n"))[0]["ok"])
        got, p = access(("TABLE_SCHEMA = DATABASE()", (1, "", "ERROR 1049 unknown database")))
        self.assertEqual((got["ok"], got["login"]), (False, False))

    def test_a_password_that_changed_since_the_backup(self):
        svc, tries = {**SVC, "databases": {"shop_production": {"role": "shop_production"}}}, []
        S = SimpleNamespace(secret_dir=lambda ctx: Path("/k"), _open=lambda p, ctx, f: "s3cret", _with=services._with)
        p = Engine()
        real = p.run

        def run(cmd, input=None, **kw):
            if "DATABASE()" in (input or ""):
                tries.append(1)
                return SimpleNamespace(returncode=int(len(tries) == 1), stdout="notes\n", stderr="ERROR 1045 (28000): Access denied for user")
            return SimpleNamespace(returncode=0, stdout="read\n", stderr="") if "RIGHT JOIN" in (input or "") else real(cmd, input=input, **kw)
        p.run = run
        with mock.patch.object(Path, "exists", lambda self: True):
            got = m.access(S, p, None, svc, "tmp", "shop_production")
        self.assertEqual((got["ok"], got["credentials_resynced"], "note" in got), (True, True, True))
        self.assertIn(m.native("s3cret"), p.said[0])


class Backup(unittest.TestCase):
    def dump(self, fails: list[str]):
        tries = []

        def pipe(src, dst, dst_env=None, through=None, **_):
            tries.append(src)
            if fails:
                raise services.ServiceError(fails.pop(0))
            sent = b"".join(through(lines(DUMP)))
            return hashlib.sha256(sent).hexdigest(), len(sent), json.dumps({"message_type": "summary", "snapshot_id": "ab" * 32})
        with mock.patch.object(services, "_pipe", pipe):
            return m._dump_db(services, Engine(("DATA_TYPE = 'float'", "notes.price\n")), SVC, "main", "shop_production", {}), tries

    def test_what_its_record_says(self):
        it, tries = self.dump([])
        self.assertEqual((it["tables"], it["format"], it["rounded"], it["fingerprint_def"], it["sha256"]),
                         ({"not`es": 2, "empty": 0}, "mariadb", ["notes.price"], {"program": "10.19-12.3.4-MariaDB"}, hashlib.sha256(DUMP.encode()).hexdigest()))
        self.assertTrue({"--single-transaction", "--routines", "--events", "--dump-history", "--hex-blob"} <= set(tries[0]))

    def test_a_table_that_a_migration_changes_meanwhile(self):
        changed = "mariadb-dump: Error 1412: Table definition has changed, please retry transaction"
        self.assertEqual(len(self.dump([changed])[1]), 2)
        for fails in ([changed, changed], ["Got error: 2013: Lost connection"]):
            self.assertRaises(services.ServiceError, self.dump, fails)


PLAIN, VIEWS = DUMP[:DUMP.index("-- Final view")], DUMP[DUMP.index("-- Final view"):]


class PutBack(unittest.TestCase):
    """A backup is put back by logins of one database each: making a view calls what its app wrote (R15-103)."""

    def item(self, text: str, db: str) -> dict:
        r = m.Reading()
        size = sum(len(x) for x in r.through(lines(text)))
        return {"database": db, "snapshot": "ab" * 32, "sha256": hashlib.sha256(text.encode()).hexdigest(), "bytes": size, "tables": r.rows, "format": "mariadb",
                "fingerprint": {"parts": r.digests()}, "fingerprint_def": {"program": r.program}}

    def load(self, texts: dict, items: list[dict], *answers):
        """What the engine was given, by whom: ('fill' or 'views' or 'read', the database, the login, the text)."""
        did, p, by = [], Engine(*answers), {}
        real = m.momentary

        def momentary(p, c, db, *rights):
            made = real(p, c, db, *rights)
            r = made.__enter__()
            by[r.name] = (db, rights or (m.READS,))
            return SimpleNamespace(__enter__=lambda: r, __exit__=made.__exit__)

        class One:
            def __init__(self, *a):
                self.a = a

            def __enter__(self):
                self.cm = momentary(*self.a)
                return self.cm.__enter__()

            def __exit__(self, *a):
                return self.cm.__exit__(*a)

        def pipe(src, dst, src_env=None, dst_env=None, through=None, **_):
            db = src[-1].rsplit("/", 1)[1].split(".")[0]
            user = next(x for x in dst if x.startswith("--user=")).split("=")[1]
            sent = b"".join(through(lines(texts[db])))
            did.append(("fill", db, user, sent.decode()))
            if texts[db].endswith("BROKEN"):
                raise services.ServiceError("stream failed")
            return "of what went through", len(sent), b""

        def stdout(p, cmd, env):
            did.append(("read", cmd[-1], next(x for x in cmd if x.startswith("--user=")).split("=")[1], ""))
            return lines(texts[cmd[-1]])

        def run(cmd, input=None, binary=False, **kw):
            if binary:
                did.append(("views", cmd[-1].split("=")[1], next(x for x in cmd if x.startswith("--user=")).split("=")[1], input.decode()))
                self.assertEqual(kw["env"]["MYSQL_PWD"] in str(cmd), False)
            return Engine.run(p, cmd, input=input, **{k: v for k, v in kw.items() if k in ("check", "timeout", "env")})
        p.run = run
        S = SimpleNamespace(_restic=lambda *a, **kw: SimpleNamespace(stdout="CREATE USER x;"), _pipe=pipe, ServiceError=services.ServiceError)
        with mock.patch.object(m, "momentary", One), mock.patch.object(m, "_stdout", stdout), mock.patch.object(m, "access", return_value=None):
            checks = m.load(S, p, None, SVC, {"items": items}, "tag", {})
        return checks, did, by, p

    def test_the_tables_of_all_come_before_the_views_of_any(self):
        texts = {"notes": PLAIN, "shop_production": DUMP}
        checks, did, by, p = self.load(texts, [self.item(texts[db], db) for db in ("shop_production", "notes")])
        self.assertEqual([(c["database"], c["ok"], c["proof"]) for c in checks], [("shop_production", True, "content"), ("notes", True, "content")], checks)
        self.assertEqual([d[:2] for d in did], [("fill", "shop_production"), ("fill", "notes"), ("views", "shop_production"), ("read", "shop_production"), ("read", "notes")],
                         "a view may be of another database")
        self.assertEqual([by[d[2]] for d in did], [("shop_production", m.FILLS), ("notes", m.FILLS), ("shop_production", m.SHOWS), ("shop_production", (m.READS,)), ("notes", (m.READS,))])
        self.assertEqual((did[0][3], did[1][3]), (PLAIN, PLAIN), "every line goes to one of them")
        self.assertEqual(did[2][3], DUMP[:DUMP.index("-- Current Database")] + VIEWS, "after the settings that the dump ends with undoing")
        self.assertEqual([s for s in p.said if "VIEW `dear`" in str(s)], [did[2][3].encode()], "and root makes none")

    def test_what_is_not_what_was_backed_up(self):
        texts = {"notes": PLAIN, "shop_production": DUMP}
        items = [self.item(texts[db], db) for db in ("shop_production", "notes")]
        items[0]["sha256"] = "0" * 64
        checks, did, _, _ = self.load(texts, items)
        self.assertEqual(checks[0], {"database": "shop_production", "check": "dump integrity", "ok": False})
        self.assertEqual((checks[1]["ok"], [d[:2] for d in did][2:]), (True, [("read", "notes")]), "nothing more is done with it, and the other one is put back")
        items[0]["unrecorded"] = True
        checks, did, _, _ = self.load(texts, items)
        self.assertEqual((checks[0]["proof"], checks[0]["ok"], checks[0]["rows_restored"]), ("read", True, 2))

    def test_one_that_cannot_be_put_back_hides_no_other(self):
        texts = {"notes": PLAIN, "shop_production": DUMP + "BROKEN"}
        checks, did, _, _ = self.load(texts, [self.item(texts[db], db) for db in ("shop_production", "notes")])
        self.assertEqual([(c["database"], c["ok"], c.get("error")) for c in checks], [("shop_production", False, "ServiceError: stream failed"), ("notes", True, None)])

    def test_who_makes_the_views_can_write_nowhere(self):
        p = Engine()
        with m.momentary(p, "c", "shop_production", *m.SHOWS) as r:
            grants = [ln for ln in p.said[-1].split("\n") if ln.startswith("GRANT ")]
        self.assertEqual(grants, [f"GRANT SELECT, SHOW VIEW, CREATE VIEW, DROP ON `shop\\_production`.* TO '{r.name}'@localhost;",
                                  f"GRANT SET USER, SELECT, SHOW VIEW, EXECUTE ON *.* TO '{r.name}'@localhost;"])
        with m.momentary(p, "c", "shop_production", *m.FILLS) as r:
            grants = [ln for ln in p.said[-1].split("\n") if ln.startswith("GRANT ")]
        self.assertEqual(grants, [f"GRANT ALL PRIVILEGES ON `shop\\_production`.* TO '{r.name}'@localhost;", f"GRANT SET USER ON *.* TO '{r.name}'@localhost;"],
                         "who writes reads no other app's")


class Momentary(unittest.TestCase):
    """The login that looks into an app's database instead of root (R15-99)."""

    def test_it_may_read_that_database_and_is_gone_afterwards(self):
        p = Engine(("mysql.user", ""), ("HEX(b.Db)", b"shop\\_production".hex() + "\n" + b"shop_two".hex() + "\n"))
        with m.momentary(p, "c", "shop_production") as r:
            made = p.said[-1]
            self.assertRegex(r.name, "^paas-read-[0-9a-f]{20}$")
            self.assertEqual(made.split("\n"), ["SET SESSION sql_log_bin = 0;",
                                                f"CREATE USER '{r.name}'@localhost IDENTIFIED VIA mysql_native_password USING '{m.native(r.env['MYSQL_PWD'])}';",
                                                f"GRANT {m.READS} ON `shop\\_production`.* TO '{r.name}'@localhost;",
                                                f"GRANT SELECT, SHOW VIEW, EXECUTE ON `shop_two`.* TO '{r.name}'@localhost;"])
            self.assertNotIn(r.env["MYSQL_PWD"], made)
            r.rows("SELECT 1;")
            self.assertIn(f"--user={r.name}", p.cmds[-1])
            self.assertNotIn(r.env["MYSQL_PWD"], " ".join([*p.cmds[-1], *r.whole("shop_production")]), "never on a command line")
            self.assertIn(f"--user={r.name}", r.whole("shop_production"))
        self.assertEqual(p.said[-1], f"SET SESSION sql_log_bin = 0; KILL USER '{r.name}'@localhost; DROP USER '{r.name}'@localhost;")
        for right in ("INSERT", "UPDATE", "DELETE", "FILE", "SUPER", "ALL", "CREATE", "ALTER", "GRANT"):
            self.assertNotRegex(m.READS.replace("SHOW CREATE ROUTINE", ""), rf"\b{right}\b")

    def test_one_that_a_killed_run_left_goes_with_the_next(self):
        old, new = (f"paas-read-{int(time.time()) - s:08x}{'0' * 12}" for s in (m.pgrights.LEFT_S + 100, 3600))
        p = Engine(("mysql.user", f"{old}\n{new}\n"))
        with self.assertRaises(ZeroDivisionError), m.momentary(p, "c", "shop"):
            1 / 0
        dropped = [s for s in p.said if "DROP USER" in s]
        self.assertEqual((len(dropped), old in dropped[0], new in " ".join(dropped)), (2, True, False))

    def test_no_backup_holds_one(self):
        p = Engine(("FROM mysql.user", "paas-read-6b361ac947f0b3288d79\tlocalhost\tN\nshop\t%\tN\n"), ("SHOW GRANTS", "GRANT USAGE ON *.* TO `shop`@`%`\n"),
                   ("SHOW CREATE USER", "CREATE USER `shop`@`%`\n"))
        self.assertEqual(list(m.users(p, "c")), ["shop@%"])

    def test_root_asks_an_app_s_database_for_names_alone(self):
        """Every column, size and definition of a view is asked for by calling it. What root does ask was measured against views that call a function
        (tests/realistic/mariadb_e2e.py); these words have no place in it."""
        src = Path(m.__file__).read_text()
        for name in ("shape", "FLOATS", "whole"):
            self.assertNotRegex(src, rf"rows\(p, container, {name}")
        self.assertNotRegex(m.HEALTH, "DATA_LENGTH|INDEX_LENGTH|COLUMN_|VIEW_DEFINITION")
        self.assertNotIn("--user=root", [a for a in m.Reader(Engine(), "c", "x", "y").whole("shop")])


class Says(unittest.TestCase):
    def test_an_engine_that_does_not_start_says_why(self):
        p = Engine(("SELECT 1", (1, "", "")), ("inspect", "false\n"), ("logs", (0, "", "x [Note] a\n2026 [ERROR] InnoDB: no room\n2026 [ERROR] Aborting\n")))
        with self.assertRaisesRegex(pctl.PctlError, r"the engine did not start: 2026 \[ERROR\] InnoDB: no room \| 2026 \[ERROR\] Aborting"):
            m.ready(p, "c")

    def test_its_figures(self):
        def health(asked, missed, *more):
            return m.measure_health(Engine(("-k", "4\t/data/db/shop@005fproduction\n96\t/data/db/mysql\n120\t/data/db\n"), ("USING filename", "shop_production\tshop@005fproduction\nmysql\tmysql\n"), ("GLOBAL_STATUS", "\n".join(["s\tthreads_connected\t60", "s\tmax_connections\t64", "s\tidle_in_tx\t3", "s\tlongest_s\t400",
                                    f"s\tinnodb_buffer_pool_read_requests\t{asked}", f"s\tinnodb_buffer_pool_reads\t{missed}", *more]) + "\n")), SVC)
        self.assertIsNone(health(10, 40)["cache_hit"], "just started: what it read for itself is more than it was asked for")
        h = health(200000, 20000, "e\tshop.old\tMyISAM")
        self.assertEqual((h["cache_hit"], h["databases"]), (0.9, [{"name": "shop_production", "bytes": 4096}]), "what its directory takes: asking for the sizes calls the views")
        self.assertEqual([f["title"] for f in m.findings(h)], ["Connections almost exhausted", "Transactions left open", "Working set larger than memory", "Long-running query",
                                                               "Tables outside of transactions"])
        quiet = {**h, "connections": {"used": 1, "max": 64, "idle_in_tx": 0}, "cache_hit": 0.99, "oldest_query_s": 3, "not_transactional": []}
        self.assertEqual(m.findings(quiet), [])

    def test_the_shape_a_release_meets(self):
        out = "columns\tnotes\tid\tint(11)\tNO\t-\t\t-\t-\ncolumns\tnotes\tword\tvarchar(80)\tYES\tNULL\t\tutf8mb4\t-\ndatabase\tutf8mb4\tutf8mb4_uca1400_ai_ci\n"
        def shape(out, db="shop_production"):
            return m.shape(m.Reader(Engine(("SELECT 'columns'", out)), "c", "paas-read-x", "pw"), db)
        sections, items = shape(out)
        self.assertEqual((sections["columns"][0], sections["views"][0], sorted(items["columns"])), (2, 0, ["notes.id", "notes.word"]))
        turned = shape("\n".join(reversed(out.splitlines())) + "\n")
        self.assertEqual(turned, (sections, items), "in what order they come is no change")
        self.assertNotEqual(shape(out.replace("80", "90"), "x")[0]["columns"], sections["columns"])

    def test_a_rollback_compares_it(self):
        def state(columns: str, ledger: str = "") -> dict:
            p = Engine(("SELECT 'columns'", columns), ("TABLE_NAME IN", "migrations\n" if ledger else ""), ("migrations", ledger))
            with mock.patch.object(services, "load", lambda ctx, name: {**SVC}):
                return datastate.measure(p, None, {"meta": {"bindings": {"DATABASE_URL": SHOP}}})
        a, b = state("columns\tnotes\tid\tint\tNO\t-\t\t-\t-\n"), state("columns\tnotes\tid\tint\tNO\t-\t\t-\t-\ncolumns\tnotes\textra\tint\tYES\t-\t\t-\t-\n")
        self.assertEqual((datastate.compare(a, a)["state"], datastate.compare(a, b)["state"]), ("same", "changed"))
        self.assertRegex(" ".join(datastate.compare(a, b)["changes"]), "tables and columns")
        self.assertTrue(re.fullmatch(r"[0-9a-f]{16}", a["DATABASE_URL"]["schema"]))


if __name__ == "__main__":
    unittest.main()
