"""The boundaries between pctl.py (the platform), cli.py (the command line) and roles.py (who may run what).
Run: python3 -m unittest discover -s tests/unit -v"""
import ast
import importlib.util
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))


def load_copy(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "pctl" / "pctl.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def imports(rel):
    t = ast.parse((ROOT / rel).read_text())
    out = set()
    for n in ast.walk(t):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module:
            out.add(n.module.split(".")[0])
    return out


class Boundaries(unittest.TestCase):
    def test_roles_is_a_leaf(self):
        self.assertLessEqual(imports("pctl/roles.py"), {"__future__", "contextlib", "grp", "os", "pwd"})

    def test_the_command_line_reaches_the_platform_only_through_the_bound_module(self):
        mods = imports("pctl/cli.py")
        self.assertNotIn("pctl", mods)                      # never a second copy of pctl.py by import
        self.assertNotIn("subprocess", mods)                # commands are run by pctl.py (pctl.run), not here

    def test_names_that_lived_in_pctl_still_answer_there(self):
        import pctl
        for name in ("main", "build_parser", "_human", "_human_situation", "mcp_remote_human", "build_command",
                     "users_command", "repo_command", "HELP", "EXAMPLES", "ROLES", "GROUP_ROLE", "CMD_ROLE",
                     "ACTION_ROLE", "MCP_ROLE", "required_role", "caller"):
            self.assertTrue(hasattr(pctl, name), name)
        self.assertIn("rollback", pctl.HELP)
        with self.assertRaises(AttributeError):
            pctl.NO_SUCH_NAME  # noqa: B018

    def test_main_runs_on_the_copy_it_was_called_on(self):
        # tests load pctl.py more than once under one name; a patch on one copy must reach that copy's main()
        a, b = load_copy("pctl_copy_a"), load_copy("pctl_copy_b")
        a.VERSION, b.VERSION = "9.9.9-a", "9.9.9-b"
        for mod, want in ((a, "9.9.9-a"), (b, "9.9.9-b"), (a, "9.9.9-a")):
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(mod.main(["--json", "version"]), 0)
            self.assertEqual(json.loads(out.getvalue())["version"], want)

    def test_a_refusal_carries_its_way_out_when_no_one_watches_a_terminal(self):
        # a held rollback names --schema-changed-ok only in its hint: scripts, CI and agents read stderr as JSON
        import contextlib
        mod = load_copy("pctl_copy_hint")
        def held(*a, **k):
            raise mod.RollbackHeld("shop/production: the database changed since r1 ran", {"state": "changed"},
                                   hint="pctl rollback shop production --schema-changed-ok")
        mod.caller = lambda: ("admin", "test")
        mod.locked = lambda ctx: contextlib.nullcontext()
        mod.recover = lambda ctx: []
        mod.rollback = held
        err = io.StringIO()
        with contextlib.redirect_stderr(err), redirect_stdout(io.StringIO()):
            self.assertEqual(mod.main(["rollback", "shop", "production"]), 1)
        rec = json.loads(err.getvalue().strip().splitlines()[-1])
        self.assertEqual((rec["level"], rec["hint"]), ("error", "pctl rollback shop production --schema-changed-ok"))


class Report(unittest.TestCase):
    """pctl report: pasted into public issues, so it must say what kind of server this is and never which one."""
    KEYS = {"schema", "version", "installed", "os", "kernel", "arch", "virtualization", "cpus", "memory_mb", "disk_gb",
            "kvm", "nested_kvm", "docker", "build_isolation", "edge", "apps", "services", "timers", "doctor", "readiness"}

    def test_only_these_fields_and_no_names(self):
        import socket
        import pctl
        r = pctl.environment_report(pctl.Ctx())
        self.assertEqual(set(r), self.KEYS, "a new field must be checked for what it reveals (docs/beta.md)")
        text = json.dumps(r)
        host = socket.gethostname()
        if len(host) > 4:
            self.assertNotIn(host, text)
        self.assertNotIn("/etc/paas", text)
        self.assertTrue(all(isinstance(v, int) for v in r["doctor"].values()))

    def test_the_consent_text_lists_every_field(self):
        """docs/beta.md says, field by field, what a tester agrees to publish (X-BETA-PREP): no field it leaves out."""
        import re
        from pathlib import Path
        doc = (Path(__file__).resolve().parents[2] / "docs" / "beta.md").read_text()
        table = doc[doc.index("### What the report holds"):doc.index("### What you agree to by posting")]
        named = set(re.findall(r"`([a-z_]+)`", "\n".join(l.split("|")[1] for l in table.splitlines() if l.startswith("| `"))))
        self.assertEqual(named, self.KEYS)


if __name__ == "__main__":
    unittest.main()
