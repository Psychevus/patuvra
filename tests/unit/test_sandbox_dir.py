"""Where root parses an untrusted Compose file, nothing of the console broker's reaches (R11-10).

pctl.sandboxed copies an app's compose.yaml into a fresh directory and runs `docker compose config` there as nobody;
root's deploys use what it prints. Up to 0.22 root made that directory below /run/paas-sandbox, which the broker's unit
lets it write (ReadWritePaths): a broker taken over could swap the file between root's copy and the parser's read (the
deploy of a Compose file nobody signed, for an app that has its secrets), or leave links in it that root wrote through
(shutil.copyfile opens its destination following a link) and chmodded through (os.chmod by name, 0644).
Run as root: the test makes the directory where pctl would.
"""
import importlib.util
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
sys.modules["pctl"] = pctl
spec.loader.exec_module(pctl)
import manifest  # noqa: E402

UNIT = ROOT / "host" / "systemd" / "paas-console-broker.service"


def broker_writable() -> list[Path]:
    """What the broker's unit lets it write: ReadWritePaths, the targets of BindPaths, its RuntimeDirectory."""
    out = []
    for line in UNIT.read_text().splitlines():
        key, _, val = line.partition("=")
        if key == "ReadWritePaths":
            out += [Path(v.lstrip("-+")) for v in val.split()]
        elif key == "BindPaths":
            out += [Path(v.lstrip("-+").split(":")[-1]) for v in val.split()]
        elif key == "RuntimeDirectory":
            out += [Path("/run") / v for v in val.split()]
    return out


class Stop(Exception):
    pass


def fake_run(cmd, **kw):
    return type("R", (), {"stdout": "{}", "returncode": 0})()


@unittest.skipUnless(os.geteuid() == 0, "root parses below /run; as another user pctl uses a private temporary dir")
class RootsParseDirectory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src = Path(self.tmp.name) / "app"
        self.src.mkdir()
        (self.src / "compose.yaml").write_text("services:\n  web:\n    image: nginx\n")
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        for k in ("PAAS_SANDBOX_DIR", "PAAS_SANDBOXED"):
            os.environ.pop(k, None)

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_root_does_not_parse_where_the_broker_writes(self):
        seen = []
        real = tempfile.mkdtemp

        def record(*a, **kw):
            seen.append(Path(kw.get("dir") or (a[2] if len(a) > 2 else "")))
            raise Stop()
        with mock.patch("tempfile.mkdtemp", record), mock.patch.object(pctl, "run", fake_run):
            with self.assertRaises(Stop):
                pctl.sandboxed(["docker", "compose", "config"], self.src)
        self.assertTrue(seen, "root made no parse directory")
        base = seen[0]
        for w in broker_writable():
            self.assertFalse(base == w or w in base.parents,
                             f"root parses in {base}, which the broker's unit lets it write ({w})")
        self.assertIsNotNone(real)

    def test_a_link_in_the_parse_directory_is_neither_written_nor_chmodded_through(self):
        """What a broker could leave there up to 0.22: links where root copies the file and in what it chmods."""
        victim = Path(self.tmp.name) / "victim"
        victim.write_text("root's own file\n")
        os.chmod(victim, 0o600)
        other = Path(self.tmp.name) / "other"
        other.write_text("x")
        os.chmod(other, 0o600)
        real = tempfile.mkdtemp

        def planted(*a, **kw):
            d = real(*a, **kw)
            os.symlink(victim, Path(d) / "compose.yaml")
            os.symlink(other, Path(d) / "other")
            return d
        os.environ["PAAS_SANDBOX_DIR"] = str(Path(self.tmp.name) / "sbx")
        with mock.patch("tempfile.mkdtemp", planted), mock.patch.object(pctl, "run", fake_run):
            try:
                pctl.sandboxed(["docker", "compose", "config"], self.src)
            except (pctl.PctlError, OSError):
                pass                                   # refusing is right; following is not
        bad = []
        if victim.read_text() != "root's own file\n":
            bad.append("root wrote the Compose file through the link")
        if stat.S_IMODE(victim.stat().st_mode) != 0o600 or stat.S_IMODE(other.stat().st_mode) != 0o600:
            bad.append(f"root chmodded the links' targets ({stat.S_IMODE(victim.stat().st_mode):o}, "
                       f"{stat.S_IMODE(other.stat().st_mode):o})")
        self.assertFalse(bad, "; ".join(bad))

    def test_roots_directory_is_a_real_directory_of_roots(self):
        link = Path(self.tmp.name) / "parse"
        target = Path(self.tmp.name) / "elsewhere"
        target.mkdir(mode=0o700)
        os.symlink(target, link)
        with mock.patch.object(manifest, "SANDBOX_ROOT", link), mock.patch.object(pctl, "run", fake_run):
            with self.assertRaises(pctl.PctlError):
                pctl.sandboxed(["docker", "compose", "config"], self.src)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700, "the link's target was chmodded")
        self.assertEqual(list(target.iterdir()), [])
        os.unlink(link)
        link.mkdir()
        os.chown(link, 65534, 65534)
        with mock.patch.object(manifest, "SANDBOX_ROOT", link), mock.patch.object(pctl, "run", fake_run):
            with self.assertRaises(pctl.PctlError):
                pctl.sandboxed(["docker", "compose", "config"], self.src)

    def test_the_parse_still_sees_the_file_and_leaves_nothing(self):
        got = []

        def look(cmd, cwd=None, **kw):
            got.append((Path(cwd) / "compose.yaml").read_text())
            got.append(stat.S_IMODE(os.stat(cwd).st_mode))
            got.append(stat.S_IMODE((Path(cwd) / "compose.yaml").stat().st_mode))
            got.append(Path(cwd))
            return fake_run(cmd)
        os.environ["PAAS_SANDBOX_DIR"] = str(Path(self.tmp.name) / "sbx")
        with mock.patch.object(pctl, "run", look):
            self.assertEqual(pctl.sandboxed(["docker", "compose", "config"], self.src), "{}")
        self.assertEqual(got[:3], [(self.src / "compose.yaml").read_text(), 0o755, 0o644])
        self.assertFalse(got[3].exists(), "the parse directory is removed afterwards")


# Every temporary directory pctl makes in a place it names (mkdtemp / TemporaryDirectory with dir=), pinned to how that
# place is computed (the expression and the function's assignments to its names), with the reason it is not one the
# broker writes. A changed computation fails until someone has looked at it again. The default (no dir) is the caller's
# own /tmp: private in every unit.
GT = "__import__('gittrust').tmp_base(ctx)"
TMP_REVIEWED = {
    ("manifest.py", "_sandbox_work"): ("base; base = Path(os.environ['PAAS_SANDBOX_DIR']); base = SANDBOX_BROKER; "
                                   "base = SANDBOX_ROOT",
                                   "root's own /run/paas-parse (a real directory of root's, checked on its descriptor), "
                                   "the broker's own unit directory in the broker, or PAAS_SANDBOX_DIR (tests)"),
    ("appsettings.py", "commit_and_reconcile"): (GT, "gittrust.tmp_base: the run tree only inside the broker, else /tmp"),
    ("newrelease.py", "judge"): ("gittrust.tmp_base(ctx)", "gittrust.tmp_base: the run tree only inside the broker, else /tmp"),
    ("autodeploy.py", "bring_in"): (f"str(base) if base else None; base = {GT}", "gittrust.tmp_base"),
    ("autodeploy.py", "commit_state"): (f"str(base) if base else None; base = {GT}", "gittrust.tmp_base"),
    ("autodeploy.py", "commit_files"): (f"str(base) if base else None; base = {GT}", "gittrust.tmp_base"),
    ("standalone.py", "_record_move"): (f"str(base) if base else None; base = {GT}", "gittrust.tmp_base"),
    ("standalone.py", "_make_repo"): (f"str(base) if base else None; base = {GT}", "gittrust.tmp_base"),
    ("onboarding.py", "_clone"): ("str(workdir) if workdir else None", "the caller's: only the broker clones, in its /tmp"),
    ("catalog.py", "fetch"): ("os.environ.get('PAAS_CATALOG_TMP', '/var/tmp')", "/var/tmp: sticky, a random 0700 name"),
    ("images.py", "copy"): ("tmpdir or os.environ.get('PAAS_CATALOG_TMP', '/var/tmp')",
                            "/var/tmp (sticky, a random 0700 name) or the caller's"),
    ("builder.py", "_fresh"): ("P.root", "the build tree, read-only to the broker since R11-3 (traverse only in its ACLs)"),
    ("supabase.py", "drill"): ("os.environ.get('PAAS_DRILL_TMP', '/var/tmp')", "/var/tmp: sticky, a random 0700 name"),
}


def tmp_calls() -> dict[tuple[str, str], str]:
    import ast

    def where(fn, expr) -> str:
        names = {n.id for n in ast.walk(expr) if isinstance(n, ast.Name)}
        parts = [ast.unparse(expr)]
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                    and n.targets[0].id in names:
                parts.append(f"{n.targets[0].id} = {ast.unparse(n.value)}")
        return "; ".join(parts)
    out: dict[tuple[str, str], str] = {}
    for f in sorted((ROOT / "pctl").glob("*.py")):
        for fn in ast.walk(ast.parse(f.read_text())):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for n in ast.walk(fn):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                        and n.func.attr in ("mkdtemp", "TemporaryDirectory"):
                    d = [k.value for k in n.keywords if k.arg == "dir"] or n.args[2:3]
                    if d:
                        out[(f.name, fn.name)] = where(fn, d[0])
    return out


class RootsTemporaryDirectories(unittest.TestCase):
    def test_every_named_place_has_been_reviewed(self):
        got = tmp_calls()
        bad = [f"{k[0]} {k[1]}: {v}" for k, v in sorted(got.items()) if TMP_REVIEWED.get(k, (None,))[0] != v]
        self.assertFalse(bad, "a temporary directory in a place pctl names, not reviewed as computed: is it one the "
                              "broker writes (the state or run tree, its unit's paths)?\n  " + "\n  ".join(bad))

    def test_none_is_stale(self):
        got = tmp_calls()
        self.assertEqual(sorted(k for k in TMP_REVIEWED if k not in got), [])


class TheBrokersDirectory(unittest.TestCase):
    def test_the_broker_unit_has_its_own_and_hostctl_runs_parsers_only_there(self):
        u = UNIT.read_text()
        self.assertTrue("RuntimeDirectory=paas-sandbox" in u, "the broker's unit has no parse directory of its own")
        self.assertFalse(re.search(r"(ReadWritePaths|BindPaths)=.*paas-parse", u), "the broker reaches root's")
        hc = (ROOT / "pctl" / "hostctl.py").read_text()
        self.assertTrue(re.search(r'startswith\(\("/run/paas-sandbox/"', hc))


if __name__ == "__main__":
    unittest.main()
