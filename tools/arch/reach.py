#!/usr/bin/env python3
"""How much of the platform's code a Bridge request can run inside the broker: a static call graph (A-CONSOLIDATE).

    python3 tools/arch/reach.py [--tree DIR] [--route PATH ...] [--json]

From each POST route of the broker (console.Broker's POST table), the functions of pctl/*.py it can call are followed
transitively, and their lines are added up once each. Calls are resolved by name: a module's own functions, names
imported from another module, ``pctl.X`` / ``p.X`` / ``self.p.X`` / ``_SELF.X`` (the pctl module, however it is
passed), ``MODULE.X`` for imported modules (aliases included), ``self.X`` within a class and ``ctx.X`` (pctl.Ctx),
and a module a method hands back (``def _ig(self): import integrations; return integrations``, also as the first part
of a tuple) when it is called as ``self._ig().X(...)`` or kept in a local name first (``ig = self._ig()``). Up to 0.23's
A-BROKER-UID step 2 that last pattern was missed: Bridge's integration and Ask Bridge routes were counted as reaching
none of integrations.py's or ask.py's functions.

It is an approximation in both directions, and says so in its answer: every branch counts (a call behind a condition
the broker never meets is counted), and calls it cannot name (callbacks passed as arguments, getattr) are missed. It
is a measure to compare two trees with, run the same way on both, not a proof of what can or cannot run.
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

PCTL_NAMES = {"pctl", "p", "_SELF", "me"}           # names the pctl module goes by inside functions


def _guard(stmt) -> bool:
    """``if in_broker(): ... return/raise``: the broker's own path through a function shared with root."""
    if not isinstance(stmt, ast.If) or not isinstance(stmt.test, ast.Call) or stmt.test.args:
        return False
    f = stmt.test.func
    name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
    return name == "in_broker" and bool(stmt.body) and isinstance(stmt.body[-1], (ast.Return, ast.Raise))


def broker_statements(node) -> list:
    """The statements of a function the broker can run: all of them, or, where the function has a top-level
    ``if in_broker():`` that returns or raises, those before it and the guard's own body (what follows it is
    root's path). A function without such a guard is taken whole, every branch, as everywhere else here."""
    out = []
    for stmt in node.body:
        if _guard(stmt):
            out.extend(stmt.body)
            return out
        out.append(stmt)
    return out


class Index:
    """broker_view: follow only what the broker can run of a function with an ``if in_broker():`` guard
    (broker_statements). Off by default, so the line counts stay comparable with earlier measurements."""

    def __init__(self, tree: Path, broker_view: bool = False):
        self.broker_view = broker_view
        self.sources: dict[str, list[str]] = {}
        self.funcs: dict[str, ast.AST] = {}           # "module.name" / "module.Class.name" -> node
        self.lines: dict[str, int] = {}
        self.imports: dict[str, dict[str, str]] = {}  # module -> local name -> "module" or "module.name"
        self.mods = set()
        self.accessors: dict[str, list[str | None]] = {}  # "module.Class.method" -> the module(s) it returns
        for f in sorted((tree / "pctl").glob("*.py")):
            mod = f.stem
            self.mods.add(mod)
            text = f.read_text()
            self.sources[mod] = text.splitlines()
            t = ast.parse(text, filename=str(f))
            self.imports[mod] = self._imports(t)
            for node in t.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._add(f"{mod}.{node.name}", node)
                elif isinstance(node, ast.ClassDef):
                    for sub in node.body:
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            self._add(f"{mod}.{node.name}.{sub.name}", sub)
                            got = self._returns_module(sub)
                            if got:
                                self.accessors[f"{mod}.{node.name}.{sub.name}"] = got

    def _add(self, key, node):
        self.funcs[key] = node
        self.lines[key] = node.end_lineno - node.lineno + 1

    @staticmethod
    def _returns_module(fn) -> list[str | None]:
        """The modules a method imports and returns (``return M`` or ``return M, other``), position by position."""
        local = {a.asname or a.name for n in ast.walk(fn) if isinstance(n, ast.Import) for a in n.names}
        for n in ast.walk(fn):
            if isinstance(n, ast.Return) and n.value is not None:
                vals = n.value.elts if isinstance(n.value, ast.Tuple) else [n.value]
                got = [v.id if isinstance(v, ast.Name) and v.id in local else None for v in vals]
                if any(got):
                    return got if isinstance(n.value, ast.Tuple) else got[:1]
        return []

    def _accessor(self, mod: str, cls: str | None, call) -> list[str | None]:
        """What ``self.METHOD()`` hands back, when METHOD returns modules."""
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and cls \
                and isinstance(call.func.value, ast.Name) and call.func.value.id == "self":
            return self.accessors.get(f"{mod}.{cls}.{call.func.attr}", [])
        return []

    def _locals(self, mod: str, cls: str | None, stmts) -> dict[str, str]:
        """Local names bound to a module a method handed back (``ig = self._ig()``, ``ask, conv = self._ask()``)."""
        out = {}
        for st in stmts:
            for n in ast.walk(st):
                if isinstance(n, ast.Assign) and len(n.targets) == 1:
                    got, t = self._accessor(mod, cls, n.value), n.targets[0]
                    if not got:
                        continue
                    if isinstance(t, ast.Tuple) != (len(got) > 1):
                        continue                          # a tuple kept whole: not a module
                    names = t.elts if isinstance(t, ast.Tuple) else [t]
                    for tgt, m in zip(names, got):
                        if isinstance(tgt, ast.Name) and m:
                            out[tgt.id] = m
        return out

    def _imports(self, t) -> dict[str, str]:
        out = {}
        for node in ast.walk(t):
            if isinstance(node, ast.Import):
                for a in node.names:
                    out[a.asname or a.name] = a.name
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for a in node.names:
                    out[a.asname or a.name] = f"{node.module}.{a.name}"
        return out

    def resolve(self, mod: str, cls: str | None, call: ast.Call, local: dict[str, str] | None = None) -> list[str]:
        f, imp = call.func, self.imports.get(mod, {})
        if isinstance(f, ast.Name):
            n = f.id
            if f"{mod}.{n}" in self.funcs:
                return [f"{mod}.{n}"]
            tgt = imp.get(n)
            if tgt and tgt in self.funcs:
                return [tgt]
            if tgt and f"{tgt}.__init__" in self.funcs:
                return [f"{tgt}.__init__"]
            return []
        if not isinstance(f, ast.Attribute):
            return []
        name, base = f.attr, f.value
        handed = self._accessor(mod, cls, base)
        if handed and handed[0] and f"{handed[0]}.{name}" in self.funcs:
            return [f"{handed[0]}.{name}"]
        if isinstance(base, ast.Name) and local and base.id in local:
            return [k for k in (f"{local[base.id]}.{name}",) if k in self.funcs]
        if isinstance(base, ast.Name):
            b = base.id
            if b in PCTL_NAMES:
                return [k for k in (f"pctl.{name}", f"pctl.Ctx.{name}") if k in self.funcs][:1]
            if b == "self" and cls and f"{mod}.{cls}.{name}" in self.funcs:
                return [f"{mod}.{cls}.{name}"]
            if b == "ctx" and f"pctl.Ctx.{name}" in self.funcs:
                return [f"pctl.Ctx.{name}"]
            m = imp.get(b, b)
            if m in self.mods and f"{m}.{name}" in self.funcs:
                return [f"{m}.{name}"]
        if isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name) and base.value.id == "self" \
                and base.attr in ("p", "pctl"):
            return [k for k in (f"pctl.{name}", f"pctl.Ctx.{name}") if k in self.funcs][:1]
        return []

    def calls(self, key: str) -> set[str]:
        mod, *rest = key.split(".")
        cls = rest[0] if len(rest) == 2 else None
        stmts = self.statements(key)
        local = self._locals(mod, cls, stmts)
        out = set()
        for stmt in stmts:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call):
                    out.update(self.resolve(mod, cls, sub, local))
        return out - {key}

    def statements(self, key: str) -> list:
        node = self.funcs[key]
        return broker_statements(node) if self.broker_view else list(node.body)

    def source(self, key: str) -> str:
        """The text of what calls() follows: the function's statements (in broker_view, the broker's path only)."""
        lines = self.sources[key.split(".")[0]]
        return "\n".join("\n".join(lines[st.lineno - 1:st.end_lineno]) for st in self.statements(key))

    def reach(self, start: list[str]) -> set[str]:
        seen, todo = set(), [s for s in start if s in self.funcs]
        while todo:
            k = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            todo.extend(self.calls(k) - seen)
        return seen


def routes(tree: Path) -> dict[str, str]:
    """The broker's POST table: path -> "console.Api.method" (None entries are answered by the broker itself)."""
    t = ast.parse((tree / "pctl" / "console.py").read_text())
    for node in ast.walk(t):
        if isinstance(node, ast.Assign) and any(isinstance(x, ast.Attribute) and x.attr == "POST" for x in node.targets) \
                and isinstance(node.value, ast.Dict):
            out = {}
            for k, v in zip(node.value.keys, node.value.values):
                if isinstance(k, ast.Constant) and isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name) \
                        and v.value.id == "api":
                    out[k.value] = f"console.Api.{v.attr}"
            return out
    return {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--route", action="append", help="only these routes (default: every POST route)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    tree = Path(a.tree)
    ix = Index(tree)
    table = routes(tree)
    want = a.route or sorted(table)
    rows, union = [], set()
    for r in want:
        fn = table.get(r)
        got = ix.reach([fn]) if fn else set()
        union |= got
        rows.append({"route": r, "handler": fn, "functions": len(got), "lines": sum(ix.lines[k] for k in got),
                     "reaches_deploy": "pctl.deploy" in got, "reaches_teardown": "pctl.teardown" in got})
    res = {"tree": str(tree), "method": "static call graph by name over pctl/*.py; every branch counted, unnamed "
                                        "calls missed (an approximation for comparing trees)",
           "routes": rows, "together": {"functions": len(union), "lines": sum(ix.lines[k] for k in union)},
           "total": {"functions": len(ix.funcs), "lines": sum(ix.lines.values())}}
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        for x in rows:
            print(f"{x['route']:<34} {x['functions']:>5} functions {x['lines']:>6} lines"
                  f"{'  deploy' if x['reaches_deploy'] else ''}{'  teardown' if x['reaches_teardown'] else ''}")
        print(f"{'together':<34} {res['together']['functions']:>5} functions {res['together']['lines']:>6} lines "
              f"(of {res['total']['functions']} functions, {res['total']['lines']} lines in pctl/)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
