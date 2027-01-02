"""Who the tests are (T-02 of the review of 0.27.0). Up to 0.27 the suite passed as root only, and 58 of its tests failed for an ordinary user without a word
about why: most of them ask what a command says, and got "needs role read" instead. Such a class says so with @asroot.asks, and is asked as root whoever
runs it. A test that needs root for what it does (another account, a mount, the firewall) says that with @asroot.needed("what for"):
release/expected-skips.json names them for `--env user`, and CI runs the suite both ways."""
import ast
import functools
import os
import sys
import unittest
from pathlib import Path
from unittest import mock


def needed(what):
    return unittest.skipUnless(os.geteuid() == 0, f"needs root: {what}")


def need(test, what):
    """The same from inside a test, or from the setUp of a class of which some do without."""
    if os.geteuid() != 0:
        test.skipTest(f"needs root: {what}")


def asks(cls):
    """A class whose tests give commands the way root does. What they do besides is done as who they are."""
    before = cls.setUp

    @functools.wraps(before)
    def set_up(self):
        here = sys.modules[cls.__module__]
        for p in {id(p): p for p in (getattr(here, "pctl", None), getattr(here, "dm", None), sys.modules.get("pctl")) if hasattr(p, "caller")}.values():
            m = mock.patch.object(p, "caller", lambda: ("admin", "root"))         # some tests load a pctl of their own
            m.start(); self.addCleanup(m.stop)
        before(self)
    cls.setUp = set_up
    return cls


def named() -> dict[str, list[str]]:
    """{reason: the tests and classes that say it}, read from the source: what release/expected-skips.json lists for an ordinary user."""
    out: dict[str, list[str]] = {}
    seen: dict[str, dict[str, str]] = {}        # {module: the classes of it that are root's}: another module may be made of them

    def why(node):
        calls = [d for d in node.decorator_list] + [n for n in ast.walk(node) if isinstance(node, ast.FunctionDef) and isinstance(n, ast.Call)]
        return next((ast.literal_eval(c.args[-1]) for c in calls if isinstance(c, ast.Call) and ast.unparse(c.func) in ("asroot.needed", "asroot.need")), None)
    for f in sorted(Path(__file__).parent.glob("test_*.py")):
        body = ast.parse(f.read_text()).body
        whole = {a.asname or a.name: seen[n.module][a.name] for n in body if isinstance(n, ast.ImportFrom) and n.module in seen
                 for a in n.names if a.name in seen[n.module]}      # a class that is root's makes those that are made of it root's too
        seen[f.stem] = whole
        for c in [n for n in body if isinstance(n, ast.ClassDef)]:
            if said := next((whole[b.id] for b in c.bases if isinstance(b, ast.Name) and b.id in whole), None):
                whole[c.name] = said
                out.setdefault(said, []).append(f"{f.stem}.{c.name}")
                continue
            for node, name in [(c, ""), *((m, "" if m.name == "setUp" else f".{m.name}") for m in c.body if isinstance(m, ast.FunctionDef))]:
                if said := why(node):
                    out.setdefault(f"needs root: {said}", []).append(f"{f.stem}.{c.name}{name}")
                    if not name:
                        whole[c.name] = f"needs root: {said}"
                        break
    return out
