"""Architecture checks for the modular monolith (§13 of the review after 0.24.0; docs/architecture.md).

pctl.py grew from 0.23 to 0.24 although consolidating it was a goal (A-MODULES). These checks keep the direction of
dependencies and the extraction honest:

- no module imports pctl, console or cli when it is loaded: a module that needs the platform takes it as `p` (the
  pctl module handed over by the caller), so pctl.py stays the root and nothing imports it back half-loaded;
- the modules' load-time imports form no cycle;
- pctl.py does not grow past its ceiling, which is lowered with every responsibility moved out of it;
- what was moved out is not defined in pctl.py again (no transitional duplicate).
"""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PCTL = ROOT / "pctl"
CEILING = 7404          # pctl.py's lines after samples.py and attention.py took their parts (0.25); lower it with each extraction
MOVED = {"samples.py": {"metrics_path", "metrics_ro", "metrics_db", "metrics_import", "metrics_collect",
                        "robust_forecast", "linear_forecast", "throttle_window", "throttle_findings", "METRICS_DB"},
         "attention.py": {"evidence_kept_findings"}}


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
        self.assertEqual(load_time_imports(PCTL / "samples.py") & local, {"safefs"})


class Size(unittest.TestCase):
    def test_pctl_py_does_not_grow(self):
        n = len((PCTL / "pctl.py").read_text().splitlines())
        self.assertLessEqual(n, CEILING, "pctl.py grew: move the new responsibility into its own module "
                                         "(docs/architecture.md), or lower nothing and say why in review")

    def test_what_was_moved_is_not_defined_twice(self):
        tree = ast.parse((PCTL / "pctl.py").read_text())
        top = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        top |= {t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
        for mod, names in MOVED.items():
            self.assertEqual(top & names, set(), f"defined again in pctl.py after the move to {mod}")


if __name__ == "__main__":
    sys.exit(unittest.main())
