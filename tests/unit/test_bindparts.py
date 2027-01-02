"""`outputs` of a binding to a database or a cache (pctl/bindparts.py): the parts an app asks for under the names it knows."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import bindparts as b  # noqa: E402
import services  # noqa: E402


def bindings(**kv) -> tuple[dict, list[str]]:
    return services.parse_bindings({"DATABASE_URL": {"service": "main", **kv}}, "shop", "production", False)


class Outputs(unittest.TestCase):
    def test_what_is_asked_for_and_what_stays(self):
        for raw, want in (({}, {"url": "DATABASE_URL"}), ({"host": "DB_HOST", "password": True}, {"url": "DATABASE_URL", "host": "DB_HOST", "password": "DATABASE_URL_PASSWORD"}),
                          ({"url": False, "database": "WORDPRESS_DB_NAME"}, {"database": "WORDPRESS_DB_NAME"}), ({"url": "MYSQL_URL"}, {"url": "MYSQL_URL"}), ({"url": True}, {"url": "DATABASE_URL"}),
                          ({"host": False}, {"url": "DATABASE_URL"})):
            self.assertEqual(b.parse("DATABASE_URL", raw), (want, []), raw)

    def test_what_is_refused(self):
        for raw, said in (("all", "must be a table"), ({"port": 3306}, "output port must be true, false or"), ({"host": "db host"}, "output host must be"), ({"socket": "X"}, "unknown output 'socket'"),
                          ({"host": "DATABASE_URL"}, "two outputs share a name"), ({"url": False}, "leaves nothing to deliver"), ({"host": "x"}, "environment variable name")):
            self.assertIn(said, "; ".join(b.parse("DATABASE_URL", raw)[1]), raw)

    def test_whose_outputs_they_are(self):
        """A binding may leave out what kind its service is: only a part that these have, and a data plane has not, says so."""
        for binding, ours in (({"outputs": {"host": True}}, True), ({"outputs": {"url": "X"}}, False), ({"outputs": {"secret_key": "K"}}, False), ({}, False), ({"kind": "mariadb"}, False),
                              ({"kind": "postgres", "outputs": {"url": "X"}}, True), ({"kind": "supabase", "outputs": {"host": True}}, False), ({"outputs": "x"}, False)):
            self.assertEqual(b.asked(binding), ours, binding)

    def test_what_is_delivered(self):
        got = b.deliver({"url": "DATABASE_URL", "port": "P", "user": "U", "password": "W", "database": "D", "host": "H"}, "mysql://u:p@10.0.0.2:3306/d", "10.0.0.2", 3306, "u", "p", "d")
        self.assertEqual(got, {"DATABASE_URL": "mysql://u:p@10.0.0.2:3306/d", "P": "3306", "U": "u", "W": "p", "D": "d", "H": "10.0.0.2"})

    def test_a_binding_without_them_has_the_release_it_had(self):
        """What is new in a spec changes the id of every release that has it."""
        for kv in ({}, {"kind": "postgres"}, {"kind": "valkey"}, {"kind": "mariadb"}):
            got, bad = bindings(**kv)
            self.assertEqual((bad, "outputs" in got["DATABASE_URL"]), ([], False), kv)
        got, bad = bindings(kind="mariadb", outputs={"host": "DB_HOST"})
        self.assertEqual((bad, got["DATABASE_URL"]["outputs"]), ([], {"url": "DATABASE_URL", "host": "DB_HOST"}))
        self.assertTrue(bindings(kind="mariadb", outputs={"host": 1})[1])


if __name__ == "__main__":
    unittest.main()
