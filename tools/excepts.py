#!/usr/bin/env python3
"""Broad exception handlers in pctl/: an inventory, and a ratchet on the silent ones (§14 of the 0.24 review).

A handler is broad when it catches Exception or BaseException (or everything). It is silent when nothing in it
says what happened: `contextlib.suppress(Exception)`, or an `except` whose body is only `pass`. Silent handlers are
legitimate for display and best-effort cleanup that the operation does not depend on; docs/error-handling.md
classifies the ones in correctness-critical paths. The ratchet: no module may gain a silent broad handler without
the baseline (release/broad-handlers.json) being changed in the same commit, where a reviewer sees it.

    tools/excepts.py list        every broad handler: module, function, line, kind, what its body does
    tools/excepts.py check       exit 1 when a module has more silent broad handlers than the baseline
    tools/excepts.py baseline    write the current counts as the baseline
"""
from __future__ import annotations

import ast
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "pctl"
BASELINE = ROOT / "release" / "broad-handlers.json"
BROAD = {"Exception", "BaseException"}


def _names(t) -> set[str]:
    if t is None:
        return {"*"}
    if isinstance(t, ast.Tuple):
        return set().union(*[_names(e) for e in t.elts])
    if isinstance(t, ast.Name):
        return {t.id}
    if isinstance(t, ast.Attribute):
        return {t.attr}
    return set()


def _effect(body: list) -> str:
    if all(isinstance(s, ast.Pass) for s in body):
        return "silent"
    kinds = set()
    for n in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(n, ast.Raise):
            kinds.add("raises")
        elif isinstance(n, ast.Return):
            kinds.add("returns")
        elif isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in ("log", "event", "print", "append", "warning", "error"):
                kinds.add("reports")
        elif isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            kinds.add("records")
    return ",".join(sorted(kinds)) or "other"


def inventory(src: Path = SRC) -> list[dict]:
    out = []
    for f in sorted(src.glob("*.py")):
        tree = ast.parse(f.read_text(), filename=str(f))

        def visit(node, fn):
            for ch in ast.iter_child_nodes(node):
                name = fn
                if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    name = f"{fn}.{ch.name}" if fn else ch.name
                if isinstance(ch, ast.ExceptHandler) and _names(ch.type) & (BROAD | {"*"}):
                    eff = _effect(ch.body)
                    out.append({"module": f.name, "function": name or "<module>", "line": ch.lineno, "kind": "except",
                                "effect": eff, "silent": eff == "silent"})
                if isinstance(ch, (ast.With, ast.AsyncWith)):
                    for it in ch.items:
                        c = it.context_expr
                        if (isinstance(c, ast.Call) and getattr(c.func, "attr", getattr(c.func, "id", "")) == "suppress"
                                and any(_names(a) & BROAD for a in c.args)):
                            out.append({"module": f.name, "function": name or "<module>", "line": ch.lineno,
                                        "kind": "suppress", "effect": "silent", "silent": True})
                visit(ch, name)
        visit(tree, "")
    return out


def counts(inv: list[dict]) -> dict[str, int]:
    return dict(sorted(Counter(h["module"] for h in inv if h["silent"]).items()))


def check() -> list[str]:
    base = json.loads(BASELINE.read_text())["silent"]
    now = counts(inventory())
    return [f"{m}: {n} silent broad handlers, the baseline allows {base.get(m, 0)}" for m, n in now.items()
            if n > base.get(m, 0)]


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "check"
    if cmd == "list":
        for h in inventory():
            print(f"{h['module']}:{h['line']}\t{h['function']}\t{h['kind']}\t{h['effect']}")
        return 0
    if cmd == "baseline":
        inv = inventory()
        BASELINE.write_text(json.dumps({"about": "silent broad exception handlers per module (tools/excepts.py); "
                                                 "raise a count only with a reason in docs/error-handling.md",
                                        "total": len(inv), "silent": counts(inv)}, indent=1, sort_keys=True) + "\n")
        return 0
    if cmd == "check":
        problems = check()
        for p in problems:
            print(p)
        if not problems:
            inv = inventory()
            print(f"broad handlers: {len(inv)}, silent: {sum(h['silent'] for h in inv)}; none above the baseline")
        return 1 if problems else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
