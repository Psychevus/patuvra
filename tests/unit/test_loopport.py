"""A test's port on loopback is kept for the program it is for (loopport.py, R15-151)."""
import ast
import errno
import socket
import unittest
from pathlib import Path

import loopport

HERE = Path(__file__).resolve().parent


def let_go(source: str) -> list[int]:
    """The lines that ask the system for a port, read its number, and go on with the number when the socket is closed."""
    found = []
    if "getsockname()[1]" not in source:
        return found
    for f in [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef) and "getsockname()[1]" in (ast.get_source_segment(source, n) or "")]:
        asked = {ast.unparse(c.func.value) for c in ast.walk(f) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "bind"
                 and c.args and isinstance(c.args[0], ast.Tuple) and ast.unparse(c.args[0].elts[-1]) == "0"}
        ends: dict[str, int] = {}
        for n in ast.walk(f):
            if isinstance(n, ast.With):
                for i in n.items:
                    if i.optional_vars is not None and ("socket.socket(" in ast.unparse(i) or "0))" in ast.unparse(i.context_expr)):
                        ends[ast.unparse(i.optional_vars)] = n.end_lineno
            elif isinstance(n, ast.Assign) and "create_server((" in ast.unparse(n.value) and ", 0)" in ast.unparse(n.value):
                asked.add(ast.unparse(n.targets[0]))
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "close":
                ends.setdefault(ast.unparse(n.func.value), n.end_lineno)
        asked |= {k for k in ends if f"create_server(('127.0.0.1', 0)) as {k}" in ast.unparse(f)}
        for n in ast.walk(f):
            if isinstance(n, (ast.Assign, ast.Return)) and n.value is not None:
                values = [ast.unparse(v) for v in (n.value.elts if isinstance(n.value, ast.Tuple) else [n.value])]
                for s in asked & ends.keys():
                    if f"{s}.getsockname()[1]" not in values or n.lineno > ends[s]:
                        continue
                    names = {ast.unparse(t) for t in getattr(n, "targets", [])}
                    later = {ast.unparse(x) for x in ast.walk(f) if isinstance(x, (ast.Name, ast.Attribute)) and x.lineno > ends[s]}
                    if isinstance(n, ast.Return) or names & later or any(x.startswith("self.") for x in names):
                        found.append(n.lineno)
    return sorted(set(found))


class Kept(unittest.TestCase):
    def test_nobody_else_gets_it_and_the_program_does(self):
        port = loopport.kept(self.addCleanup)
        with socket.socket() as s:
            self.assertEqual(s.connect_ex(("127.0.0.1", port)), errno.ECONNREFUSED)       # nobody is there yet
        with socket.socket() as s, self.assertRaises(OSError) as e:
            s.bind(("127.0.0.1", port))
        self.assertEqual(e.exception.errno, errno.EADDRINUSE)
        for _ in range(2):                                                                # started, and started again
            with socket.create_server(("127.0.0.1", port)) as server, socket.create_connection(("127.0.0.1", port), 5) as c:
                server.accept()[0].close()
                self.assertEqual(c.recv(1), b"")

    def test_no_test_lets_its_port_go(self):
        """One that has no other way says why in the line: `# loopport: ...`."""
        for how in ("def f():\n with socket.socket() as s:\n  s.bind(('127.0.0.1', 0))\n  port = s.getsockname()[1]\n start(port)",
                    "def f():\n with socket.socket() as s:\n  s.bind(('127.0.0.1', 0))\n  return s.getsockname()[1]",
                    "def f():\n with socket.create_server(('127.0.0.1', 0)) as s:\n  self.port = s.getsockname()[1]",
                    "def f():\n s = socket.socket()\n s.bind(('127.0.0.1', 0))\n port = s.getsockname()[1]\n s.close()\n start(port)"):
            self.assertEqual(len(let_go(how)), 1, how)
        for how in ("def f():\n with socket.socket() as s:\n  s.bind(('127.0.0.1', 0))\n  port = s.getsockname()[1]\n  start(port)",
                    "def f():\n s = socket.socket()\n s.bind(('127.0.0.1', 0))\n return s.getsockname()[1]"):
            self.assertEqual(let_go(how), [], how)
        said = []
        for f in sorted(HERE.glob("test_*.py")):
            text = f.read_text()
            lines = text.splitlines()
            said += [f"{f.name}:{n}" for n in let_go(text) if "# loopport: " not in lines[n - 1]]
        self.assertEqual(said, [], "use loopport.kept")


if __name__ == "__main__":
    unittest.main()
