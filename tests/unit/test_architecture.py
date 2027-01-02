"""Architecture checks for the modular monolith (§13 of the review after 0.24.0; docs/architecture.md).

pctl.py grew from 0.23 to 0.24 although consolidating it was a goal (A-MODULES). These checks keep the direction of
dependencies and the extraction honest:

- no module imports pctl, console or cli when it is loaded: a module that needs the platform takes it as `p` (the
  pctl module handed over by the caller), so pctl.py stays the root and nothing imports it back half-loaded;
- the modules' load-time imports form no cycle;
- pctl.py does not grow past its ceiling, which is lowered with every responsibility moved out of it;
- what was moved out is not defined in pctl.py again (no transitional duplicate);
- the knot (modules that reach each other in a circle, also through imports inside functions) does not grow, and the
  modules that rules and formats live in import nothing of the platform (LEAD-8 of the reassessment of 0.25.0).
"""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PCTL = ROOT / "pctl"
CEILING = 2069          # pctl.py's lines (0.25: 7,404; 0.26: 6,783); lower it with each extraction
LONGEST = 160           # lines of the longest function (0.26: 342; a deploy was 292, a takeover 255); lower it, never raise it
KNOT = 6                # modules in the largest circle of imports (0.25: 24; 0.26: 12); lower it, never raise it
# a rule, a format or a parser: works on what it is given, so it is read and tested alone. One of these that needs the
# platform is two modules: the rule stays here, and what it needs to know is gathered by its caller (decide.py, holds.py)
LEAVES = {"access", "appscope", "backuplevels", "buildcache", "burnrule", "canarystate", "clihelp", "decide", "diagnose", "egressrule", "gittrust", "issues", "jobstate", "logwords", "notify", "otlp", "ownimage", "pgrights", "portrule", "product", "qr", "redaction", "repocode",
          "resticcmd", "roles", "s3sign", "safefs", "sqlitecopy", "sshprobe", "stateformat", "tlsprobe", "ufwrules", "watch", "words", "written",
          "yamlsub"}
MOVED = {"samples.py": {"metrics_path", "metrics_ro", "metrics_db", "metrics_import", "metrics_collect",
                        "robust_forecast", "linear_forecast", "throttle_window", "throttle_findings", "METRICS_DB"},
         "attention.py": {"evidence_kept_findings"},
         "backuprun.py": {"backup_paths", "safe_digest", "file_manifest"}}
# what was pctl.py's own up to 0.26, a module for each question
SPLIT = ("appsecrets", "backupstate", "confirmed", "exposure", "healing", "hostboot", "hostfacts", "manifest", "overview", "publicname",
         "readmodels", "releasespec", "routing", "signers", "starter", "storedrelease", "transitions")


def load_time_imports(f: Path) -> set[str]:
    out = set()
    for n in ast.parse(f.read_text()).body:
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            out.add(n.module.split(".")[0])
        elif isinstance(n, ast.Try):                 # `try: import x` at module level is still load time
            for x in ast.walk(n):
                if isinstance(x, ast.Import):
                    out |= {a.name.split(".")[0] for a in x.names}
    return out


class Direction(unittest.TestCase):
    def test_nothing_imports_the_root_back_when_it_loads(self):
        bad = {f.name: sorted(load_time_imports(f) & {"pctl", "console", "cli"}) for f in PCTL.glob("*.py")
               if f.name not in ("entry.py",)}
        self.assertEqual({k: v for k, v in bad.items() if v}, {})

    def test_load_time_imports_have_no_cycle(self):
        local = {f.stem for f in PCTL.glob("*.py")}
        graph = {f.stem: load_time_imports(f) & local for f in PCTL.glob("*.py")}
        seen, stack = set(), []

        def visit(m):
            if m in stack:
                self.fail("import cycle at load time: " + " -> ".join(stack[stack.index(m):] + [m]))
            if m in seen:
                return
            stack.append(m)
            for d in sorted(graph.get(m, ())):
                visit(d)
            stack.pop()
            seen.add(m)
        for m in sorted(graph):
            visit(m)

    def test_samples_is_a_leaf(self):
        local = {f.stem for f in PCTL.glob("*.py")}
        self.assertEqual(load_time_imports(PCTL / "samples.py") & local, {"safefs", "issues"})


def every_import(f: Path) -> set[str]:
    """A module's local imports wherever they stand: one inside a function is still an edge a reader has to follow."""
    out = set()
    for n in ast.walk(ast.parse(f.read_text())):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            out.add(n.module.split(".")[0])
    return {m for m in out if (PCTL / f"{m}.py").exists()} - {f.stem}


def circles(graph: dict[str, set[str]]) -> list[set[str]]:
    """The strongly connected parts of more than one module, the largest first."""
    def reach(start):
        seen, todo = set(), [start]
        while todo:
            for m in graph[todo.pop()] - seen:
                seen.add(m)
                todo.append(m)
        return seen
    far = {m: reach(m) for m in graph}
    out = {frozenset(x for x in far[m] if m in far[x]) for m in graph if m in far[m]}
    return sorted((set(c) for c in out), key=len, reverse=True)


class Knot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = {f.stem: every_import(f) for f in PCTL.glob("*.py")}

    def test_circles_are_found(self):
        self.assertEqual(circles({"a": {"b"}, "b": {"c"}, "c": {"a"}, "d": {"a"}, "e": {"f"}, "f": {"e"}}), [{"a", "b", "c"}, {"e", "f"}])

    def test_the_largest_circle_does_not_grow(self):
        self.assertLessEqual(len(circles(self.graph)[0]), KNOT, "a new import closes a circle: hand the value over instead, or move "
                             "what both need into a leaf (docs/architecture.md): " + ", ".join(sorted(circles(self.graph)[0])))

    def test_rules_and_formats_import_nothing_of_the_platform(self):
        self.assertEqual({m: sorted(self.graph[m]) for m in LEAVES if self.graph[m]}, {})

    def test_a_rule_takes_facts_not_the_platform(self):
        """`p` is the whole of pctl: a function that takes it can do anything."""
        for m in ("decide", "burnrule", "egressrule", "portrule", "otlp", "issues", "words", "backuplevels", "diagnose"):
            for n in ast.walk(ast.parse((PCTL / f"{m}.py").read_text())):
                if isinstance(n, ast.FunctionDef):
                    self.assertFalse({a.arg for a in n.args.args} & {"p", "pctl", "ctx"}, f"{m}.{n.name}")


class Size(unittest.TestCase):
    def test_pctl_py_does_not_grow(self):
        n = len((PCTL / "pctl.py").read_text().splitlines())
        self.assertLessEqual(n, CEILING, "pctl.py grew: move the new responsibility into its own module "
                                         "(docs/architecture.md), or lower nothing and say why in review")

    def test_no_function_is_longer_than_it_may_be(self):
        """Nobody can judge a change to a function whose beginning they no longer remember at its end."""
        long = [(n.end_lineno - n.lineno + 1, f"{f.name}:{n.name}") for f in PCTL.glob("*.py") for n in ast.walk(ast.parse(f.read_text()))
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self.assertEqual([x for x in long if x[0] > LONGEST], [], "cut it into steps with names (rollout.py is the pattern)")

    def test_nothing_is_imported_that_is_not_used(self):
        """What is left of an import when its code has moved on. A name that is there for others to ask for says so: `# noqa: F401`."""
        left = []
        for f in sorted(PCTL.glob("*.py")):
            text = f.read_text()
            lines, tree = text.splitlines(), ast.parse(text)
            scopes = [tree, *(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))]
            for scope in scopes:
                inner = {id(x) for n in ast.walk(scope) if n is not scope and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                         for x in ast.walk(n)}
                used = {n.id for n in ast.walk(scope) if isinstance(n, ast.Name)}
                for n in ast.walk(scope):
                    if not isinstance(n, (ast.Import, ast.ImportFrom)) or id(n) in inner or getattr(n, "module", "") == "__future__":
                        continue
                    for a in n.names:
                        name = (a.asname or a.name).split(".")[0]
                        if name not in used and "F401" not in lines[n.lineno - 1]:
                            left.append(f"{f.name}:{n.lineno}: {name}")
        self.assertEqual(left, [])

    def test_what_was_moved_is_not_defined_twice(self):
        tree = ast.parse((PCTL / "pctl.py").read_text())
        top = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        top |= {t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
        for mod, names in MOVED.items():
            self.assertEqual(top & names, set(), f"defined again in pctl.py after the move to {mod}")

    def test_what_pctl_py_still_names_for_others_is_handed_over_whole(self):
        """The platform as other modules see it (`p`) keeps its names; the work behind a name is in one place."""
        there = {f.stem: {n.name for n in ast.parse(f.read_text()).body if isinstance(n, ast.FunctionDef)} for f in PCTL.glob("*.py")}
        given = 0
        for n in ast.parse((PCTL / "pctl.py").read_text()).body:
            if not isinstance(n, ast.FunctionDef) or len(n.body) != 2 or not isinstance(n.body[0], ast.Import):
                continue
            mod, last = n.body[0].names[0].name, n.body[1]
            call = getattr(last, "value", None)
            if mod in SPLIT and isinstance(call, ast.Call) and ast.unparse(call.func) == f"{mod}.{n.name}":
                given += 1
                there[mod].discard(n.name)
        self.assertGreater(given, 100)
        own = {n.name for n in ast.parse((PCTL / "pctl.py").read_text()).body if isinstance(n, ast.FunctionDef)}
        for mod in SPLIT:
            self.assertEqual(own & there[mod], set(), f"pctl.py does again what {mod}.py does")


if __name__ == "__main__":
    sys.exit(unittest.main())
