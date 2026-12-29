"""Every call from one of the platform's modules to a function of another fits what that function takes.

Python finds a wrong argument when the line runs. The MCP tool `deploy_plan` passed one that `cmd_plan_data` had lost
(R14-84): the line ran in the acceptance suite, whose check looked at another answer. This reads the calls instead, all of
them; the acceptance suite (T20) looks at the answer of that tool too."""
import ast
import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

import mcptools  # noqa: E402
import netintel  # noqa: E402
import pctl  # noqa: E402
from test_holds import Server  # noqa: E402

HANDED = {"p": "pctl", "_SELF": "pctl", "pctl": "pctl", "svcmod": "services"}      # modules that are handed over, by the name they get


def misfits(trees: dict[str, ast.Module]) -> list[str]:
    takes = {(m, n.name): n.args for m, t in trees.items() for n in t.body if isinstance(n, ast.FunctionDef)}
    out = []
    for m, t in trees.items():
        loaded = [n for n in t.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        for part in t.body:                         # a name that a function gives a module is that function's
            module, name = dict(HANDED), {n: (m, n) for (mm, n) in takes if mm == m}
            for n in [*loaded, *ast.walk(part)]:
                if isinstance(n, ast.Import):
                    module |= {a.asname or a.name: a.name for a in n.names if a.name in trees}
                elif isinstance(n, ast.ImportFrom) and n.module in trees:
                    name |= {a.asname or a.name: (n.module, a.name) for a in n.names}
            out += [f"{m}.py:{n.lineno}: {w}" for n in ast.walk(part) if isinstance(n, ast.Call) for w in wrong(n, module, name, takes)]
    return out


def wrong(n: ast.Call, module: dict, name: dict, takes: dict) -> list[str]:
    f = n.func
    called = name.get(f.id) if isinstance(f, ast.Name) else \
        (module[f.value.id], f.attr) if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in module else None
    a = takes.get(called)
    if a is None:
        return []
    places, words = [x.arg for x in a.posonlyargs + a.args], {k.arg for k in n.keywords}
    spread = None in words or any(isinstance(x, ast.Starred) for x in n.args)
    said = [] if a.kwarg else sorted(words - {None} - set(places) - {x.arg for x in a.kwonlyargs})
    if not a.vararg and not spread and len(n.args) > len(places):
        said.append(f"{len(n.args)} arguments")
    if not spread:
        needed = places[:len(places) - len(a.defaults)][len(n.args):] + [x.arg for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]
        said += [f"no {x}" for x in needed if x not in words]
    return [f"{'.'.join(called)}: {x}" for x in said]


INNER = (ast.FunctionDef, ast.Lambda, ast.ClassDef, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def own(fn: ast.FunctionDef):
    """The nodes that run in the function itself, each with the place from which a name it gives is there."""
    todo = [(n, None) for n in fn.body]
    while todo:
        n, there = todo.pop()
        yield n, there or (n.lineno, n.col_offset) if hasattr(n, "lineno") else None
        if isinstance(n, INNER):
            continue
        for part, below in ast.iter_fields(n):
            for c in below if isinstance(below, list) else [below]:
                if isinstance(c, ast.AST):
                    after = n if part in ("targets", "target") and not isinstance(n, ast.For) else n.iter if part == "target" else \
                        n.context_expr if part == "optional_vars" else None
                    todo.append((c, (after.end_lineno, after.end_col_offset) if after else there))


def early(trees: dict[str, ast.Module]) -> list[str]:
    """Names of the module that a function also gives a value, and reads before: `tools = tools(p)` ends in
    UnboundLocalError every time it runs (`pctl mcp` in 0.27, before it was out)."""
    out = []
    for m, t in trees.items():
        top = {n.name for n in t.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))} | \
            {(a.asname or a.name).split(".")[0] for n in t.body if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names} | \
            {x.id for n in t.body if isinstance(n, (ast.Assign, ast.AnnAssign)) for x in ast.walk(n) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}
        for fn in ast.walk(t):
            if not isinstance(fn, ast.FunctionDef):
                continue
            nodes = list(own(fn))
            given = {x.arg for x in ast.walk(fn.args) if isinstance(x, ast.arg)} | \
                {x for n, _ in nodes if isinstance(n, (ast.Global, ast.Nonlocal)) for x in n.names}
            first: dict[str, tuple] = {}
            for n, there in nodes:
                names = [n.id] if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) else [n.name] if isinstance(n, (ast.FunctionDef, ast.ClassDef)) else \
                    [(a.asname or a.name).split(".")[0] for a in n.names] if isinstance(n, (ast.Import, ast.ImportFrom)) else []
                for x in names:
                    first[x] = min(first.get(x, there), there)
            out += [f"{m}.py:{n.lineno}: {n.id}" for n, _ in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
                    and n.id in top and n.id not in given and n.id in first and (n.lineno, n.col_offset) < first[n.id]]
    return out


class Calls(unittest.TestCase):
    def test_each_fits(self):
        trees = {f.stem: ast.parse(f.read_text()) for f in (ROOT / "pctl").glob("*.py")}
        self.assertGreater(len(trees), 90)
        self.assertEqual(misfits(trees), [])

    def test_what_does_not_fit_is_found(self):
        b = "def f(a, b, c=1, *, d, e=2): ...\ndef g(*a, **k): ...\n"
        for call, said in (("b.f(1, 2, d=3)", []), ("b.f(1, 2, 3, d=3, e=4)", []), ("b.g(1, x=2)", []), ("b.f(*x, d=1)", []), ("b.f(**x)", []),
                           ("b.f(1, 2, d=3, sync=0)", ["sync"]), ("b.f(1, d=3)", ["no b"]), ("b.f(1, 2)", ["no d"]), ("b.f(1, 2, 3, 4, d=5)", ["4 arguments"]),
                           ("h(1, 2)", ["no d"])):
            with self.subTest(call):
                got = misfits({"a": ast.parse(f"import b\nfrom b import f as h\n{call}\n"), "b": ast.parse(b)})
                self.assertEqual(got, [f"a.py:3: b.f: {s}" for s in said])

    def test_no_name_is_read_before_the_function_gives_it(self):
        trees = {f.stem: ast.parse(f.read_text()) for d in ("pctl", "host") for f in (ROOT / d).glob("*.py")}
        self.assertEqual(early(trees), [])

    def test_a_name_read_too_early_is_found(self):
        for body, said in (("f = f(1)", ["f"]), ("for f in f(1): pass", ["f"]), ("with f(1) as f: pass", ["f"]), ("print(f); import f", ["f"]),
                           ("g = f(1)", []), ("f = 1; f(2)", []), ("g = [f for f in (1, 2)]; f(3)", []), ("global f; f = f(1)", []),
                           ("for f in (1, 2): f(1)", []), ("with g() as f: f(1)", [])):
            with self.subTest(body):
                self.assertEqual(early({"a": ast.parse(f"def f(x): ...\ndef g():\n    {body}\n")}), [f"a.py:3: {x}" for x in said])


class DeployPlan(Server):
    def test_the_mcp_tool_says_what_the_command_says(self):
        tool = mcptools.tools(pctl, self.ctx, "read")["deploy_plan"][2]
        for args, envs in (({}, {"staging", "production"}), ({"app": "shop"}, {"staging", "production"}),
                           ({"app": "shop", "env": "production"}, {"production"})):
            with self.subTest(args), mock.patch.object(pctl, "iso", lambda *a: "2026-12-25T00:00:00Z"):       # asked twice, in two seconds of the clock
                got = tool(args)
                self.assertEqual({i["env"] for i in got["items"]}, envs)
                self.assertEqual(json.dumps(got), json.dumps(pctl.cmd_plan_data(self.ctx, args.get("app"), args.get("env"))))
        with mock.patch.object(pctl, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
            for args in ({"app": "other"}, {"app": "shop", "env": "prodution"}, {"app": "../shop"}):       # no empty plan for a misspelt name
                with self.subTest(args), self.assertRaises(pctl.PctlError):
                    tool(args)

    def test_one_wrong_request_does_not_end_the_connection(self):
        """Parameters that were a word, not an object, ended `pctl mcp` with a traceback: the assistant had lost its server."""
        call = lambda n, params: json.dumps({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": params})
        lines = ["[" * 200_000, "7", "[]", call(1, "x"), call(2, {"name": ["doctor"]}), call(3, {"name": "doctor", "arguments": "x"}),
                 call(4, {"name": "app_logs", "arguments": {}}), json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping"})]
        with mock.patch.object(sys, "stdin", io.StringIO("\n".join(lines) + "\n")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(mcptools.serve(pctl, self.ctx, "read"), 0)
        got = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual([(a["id"], a.get("error", {}).get("code")) for a in got],
                         [(None, -32700), (None, -32600), (None, -32600), (1, -32602), (2, -32602), (3, -32602), (4, None), (5, None)])
        self.assertEqual(got[6]["result"], {"content": [{"type": "text", "text": "the argument 'app' is missing"}], "isError": True})

    def test_every_tool_answers_a_client(self):
        """`pctl mcp`, spoken to as a client on this server does: one line for each question."""
        self.ctx.p = {**pctl.DEFAULT_CONF["platform"], **self.ctx.p}
        tools = list(mcptools.tools(pctl, self.ctx, "read"))
        given = {"app": "shop", "env": "production", "confirm": "shop/production"}
        ask = [{"id": 1, "method": "initialize"}, {"method": "notifications/initialized"}, {"id": 2, "method": "tools/list"},
               {"id": 3, "method": "tools/call", "params": {"name": "nothing"}},
               *({"id": n, "method": "tools/call", "params": {"name": n, "arguments": given}} for n in tools)]
        lines = "".join(json.dumps({"jsonrpc": "2.0", **q}) + "\n" for q in ask) + "no json\n"
        with mock.patch.object(pctl, "audit", return_value={"findings": []}), \
                mock.patch.object(netintel, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                mock.patch.object(sys, "stdin", io.StringIO(lines)), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(mcptools.serve(pctl, self.ctx, "read"), 0)
        said = {a["id"]: a for a in map(json.loads, out.getvalue().splitlines())}
        self.assertEqual(set(said), {q["id"] for q in ask if "id" in q} | {None})
        self.assertEqual(said[1]["result"]["serverInfo"]["version"], pctl.VERSION)
        self.assertEqual([t["name"] for t in said[2]["result"]["tools"]], tools)
        self.assertEqual((said[3]["error"]["code"], said[None]["error"]["code"]), (-32602, -32700))
        for name in tools:
            with self.subTest(name):
                answer = said[name]["result"]
                if name == "rollback":
                    self.assertIn("needs the deploy role", answer["content"][0]["text"])
                else:
                    self.assertFalse(answer["isError"], answer["content"][0]["text"][:300])


if __name__ == "__main__":
    unittest.main()
