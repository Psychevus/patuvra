"""tools/publish/hygiene.py: what must never reach the public repository is found, and today's tree has none."""
import ast
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "publish"))
import hygiene  # noqa: E402


def kinds(data: bytes, deny=()) -> set[str]:
    return {k for k, _ in hygiene.scan_blob(data, [w.encode() for w in deny])}


class Hygiene(unittest.TestCase):
    def test_finds_what_must_not_be_published(self):
        key = b"-----BEGIN OPENSSH " + b"PRIVATE KEY-----\nabc\n"
        self.assertIn("private key", kinds(key))
        self.assertIn("age identity", kinds(b"AGE-SECRET-KEY-1" + b"Q" * 58))
        self.assertIn("GitHub token", kinds(b"token = ghp_" + b"a1" * 18))
        # built at run time: this file is scanned too (test_the_working_tree_is_clean)
        self.assertIn("public IPv4", kinds(b"ssh root@" + b".".join([b"5", b"6", b"7", b"8"])))
        self.assertIn("e-mail", kinds(b"maintainer: someone" + b"@" + b"mail.example-isp.de"))
        self.assertIn("personal path", kinds(b"D:" + b"\\" + b"Users" + b"\\" + b"someone"))
        self.assertIn("personal path", kinds(b"/home/" + b"someone/.ssh"))
        self.assertIn("denied word", kinds(b"host = shop.mycompany.de", deny=["mycompany"]))

    def test_expected_values_are_not_findings(self):
        quiet = (b"127.0.0.1 10.0.0.1 192.168.1.1 172.30.0.1 192.0.2.10 1.1.1.1 9.9.9.9 104.16.0.0/13 224.0.0.0/3 "
                 b"you@example.com x@shop.test y@db.internal ci@poc.test 1+name@users.noreply.github.com "
                 b"https://user@github.com/Acme/shop.git AKIAIOSFODNN7EXAMPLE postgres:17.6.1.136 v1.2.3.4 "
                 b'"version": "17.6.1.136" /home/user/patuvra /home/paas-envprobe/.ssh')     # paas-*: the platform's own test users
        self.assertEqual(hygiene.scan_blob(quiet, []), [])
        self.assertEqual(hygiene.scan_blob(b"\0binary " + b".".join([b"5", b"6", b"7", b"8"]), []), [])

    def test_the_working_tree_is_clean(self):
        ls = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True)
        if ls.returncode:                                   # an installed host gets the tree without .git
            self.skipTest("not a git checkout")
        files = ls.stdout.split(b"\0")
        found = []
        for f in filter(None, files):
            p = ROOT / f.decode()
            if p.is_file():
                found += [(f.decode(), k, v) for k, v in hygiene.scan_blob(p.read_bytes(), [])]
        self.assertEqual(found, [], "fix these before committing, or explain them in tools/publish/hygiene.py")


class TheTestsOwnSettings(unittest.TestCase):
    def test_a_variable_a_test_sets_is_one_that_is_read(self):
        """Until 0.26 thirteen tests set another name than PAAS_CONF, which nothing reads: on a server with the platform
        on it, the programs they started worked on that server's own state."""
        def texts(*dirs):
            for d in dirs:
                for p in sorted((ROOT / d).rglob("*")):
                    if p.is_file() and "__pycache__" not in p.parts and p.suffix in (".py", ".sh", ".yml", ".service", ""):
                        yield p, p.read_bytes().decode("utf-8", "replace")
        product = "\n".join(t for _p, t in texts("pctl", "console", "host", "poc", "tools", "builder"))
        read = re.compile(r"""environ(?:\.get\(|\[)["'](PAAS_[A-Z0-9_]+)["'](?!\]\s*=[^=])|\$\{?(PAAS_[A-Z0-9_]+)""")
        tests = dict(texts("tests"))
        read_by_tests = {a or b for t in tests.values() for a, b in read.findall(t)}
        nobody = {}
        for p, t in tests.items():
            for name in set(re.findall(r"PAAS_[A-Z0-9_]*[A-Z0-9]", t)) - read_by_tests:
                if name not in product and not name.startswith("PAAS_INTEGRATION_BASE_"):   # and the provider's name
                    nobody.setdefault(name, []).append(str(p.relative_to(ROOT)))
        self.assertEqual(nobody, {})

    def test_every_test_is_one_that_runs(self):
        """Two tests of the uninstaller stood behind the `return` of a function, one of them since 0.26: nobody had ever run them, and every run
        of the suite was green. And of two with one name in one class the second hides the first."""
        lost = []

        def look(node, inside: str) -> None:
            if isinstance(node, ast.ClassDef):
                names = [x.name for x in node.body if isinstance(x, ast.FunctionDef) and not x.decorator_list]
                lost.extend(f"{f.name}: {node.name}.{n} twice" for n in sorted(set(names)) if names.count(n) > 1)
            for x in ast.iter_child_nodes(node):
                if isinstance(x, ast.FunctionDef) and inside and x.name.startswith("test"):
                    lost.append(f"{f.name}:{x.lineno}: {x.name} inside of {inside}")
                look(x, x.name if isinstance(x, ast.FunctionDef) else inside)
        for f in sorted((ROOT / "tests" / "unit").glob("*.py")):
            look(ast.parse(f.read_text()), "")
        self.assertEqual(lost, [])


if __name__ == "__main__":
    unittest.main()
