"""The commands units start directly: every one is a link to pctl/entry.py, starts with the standard library alone,
and runs its module from cached bytecode.

host/releases.sh links five names into /usr/local/sbin: pctl (the CLI and every timer), the unprivileged console
front, the route watcher, the image intake and the metrics export. Their units run them with `python3 -I`, which
leaves the script's own directory off sys.path (Python 3.11 and later). pctl adds its directory itself; the others
do not, so a sibling module imported at their top makes the unit fail at start. 0.22.0's freeze did that to the
console front (`import safefs` for R9-5): Bridge did not answer on 127.0.0.1:7070 on any installation, and only
the release gate's upgrade test noticed (R9-8).

Up to 0.22.0 the links pointed at the modules themselves. Python never caches the bytecode of the file it runs, so
every start compiled the module from source: about 22 MB more at the peak of every `pctl` command and timer run,
and 26 MB more held by the console front and broker while Bridge is open (docs/footprint.md, P-MEM-1). The
modules are run here the way their units run them, from a link in an empty directory."""
from __future__ import annotations

import ast
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}


def entry():
    spec = importlib.util.spec_from_file_location("entry_under_test", ROOT / "pctl" / "entry.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def bootstrap_links() -> list[str]:
    text = (ROOT / "host" / "releases.sh").read_text()
    m = re.search(r"^COMMANDS=\(([^)]+)\)", text, re.M)
    assert m, "the list of the commands is no longer in host/releases.sh"
    assert 'point "$LIB/current/pctl/entry.py" "$SBIN/$c"' in text, "the links no longer point at entry.py"
    return m.group(1).split()


def top_level_imports(path: Path) -> set[str]:
    names = set()
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


def lib_copy(d: str) -> Path:
    """The installed library as host/bootstrap.sh leaves it: the modules and their checked-hash bytecode."""
    lib = Path(d) / "lib"
    lib.mkdir()
    for f in (ROOT / "pctl").glob("*.py"):
        shutil.copy2(f, lib / f.name)
    subprocess.run([sys.executable, "-I", "-m", "compileall", "-q", "-l", "--invalidation-mode", "checked-hash", str(lib)],
                   check=True, capture_output=True, timeout=300)
    return lib


class Links(unittest.TestCase):
    def test_every_link_is_a_command_of_the_launcher(self):
        cmds = entry().COMMANDS
        self.assertEqual(sorted(bootstrap_links()), sorted(cmds))
        for link, mod in cmds.items():
            self.assertTrue((ROOT / "pctl" / f"{mod}.py").is_file(), f"{link} -> {mod}: no such module")

    def test_top_level_imports_are_the_standard_library(self):
        needs = entry().NEEDS
        mods = ["entry", *sorted({n for ns in needs.values() for n in ns})] + [m for m in entry().COMMANDS.values() if m != "pctl"]
        for mod in mods:
            with self.subTest(mod=mod):
                extra = top_level_imports(ROOT / "pctl" / f"{mod}.py") - set(sys.stdlib_module_names) - {"__future__", *needs.get(mod, ())}
                self.assertEqual(extra, set(), f"{mod}.py imports {sorted(extra)} at its top: under python3 -I its "
                                 "directory is not on sys.path; import them where root's side needs them")

    def test_nothing_the_platform_runs_needs_a_package_nobody_installs(self):
        """R14-90: the intake imported pyca/cryptography where it checks a token. No installer brings it; where the server's
        image did not either, every upload was answered with 500, and the gate's guests had been given it for the tests."""
        own = {f.stem for f in (ROOT / "pctl").glob("*.py")} | set(sys.stdlib_module_names) | {"__future__"}
        foreign = {}
        for f in sorted((ROOT / "pctl").glob("*.py")):
            for n in ast.walk(ast.parse(f.read_text())):
                names = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                    [n.module] if isinstance(n, ast.ImportFrom) and n.module and not n.level else []
                for name in names:
                    if name.split(".")[0] not in own:
                        foreign.setdefault(f.name, []).append(f"{name} (line {n.lineno})")
        self.assertEqual(foreign, {})

    def test_the_launcher_leaves_sys_path_alone(self):
        tree = ast.parse((ROOT / "pctl" / "entry.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "path" and isinstance(node.value, ast.Name) \
                    and node.value.id == "sys":
                self.fail("entry.py touches sys.path: the unprivileged commands would see the library's modules")


@unittest.skipIf(sys.version_info < (3, 11), "python3 -I leaves the script's directory on sys.path before 3.11")
class Runs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.lib = lib_copy(cls.tmp.name)
        cls.bin = Path(cls.tmp.name) / "sbin"
        cls.bin.mkdir()
        for link in bootstrap_links():
            os.symlink(cls.lib / "entry.py", cls.bin / link)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_link(self, link: str, *args: str, verbose: bool = False):
        argv = [sys.executable, "-I"] + (["-v"] if verbose else []) + [str(self.bin / link), *args]
        return subprocess.run(argv, cwd=self.tmp.name, capture_output=True, text=True, timeout=120, env=ENV)

    def test_each_runs_under_python_isolated_from_a_link(self):
        for link in bootstrap_links():
            with self.subTest(link=link):
                r = self.run_link(link, "--help")
                self.assertEqual(r.returncode, 0, f"{link}: {r.stderr.strip().splitlines()[-1:]}")
                self.assertIn("usage:", r.stdout)

    def test_each_module_comes_from_its_cached_bytecode(self):
        """The regression test of P-MEM-1: on 0.22.0 the link is the module, which Python compiles every time."""
        tag = sys.implementation.cache_tag
        for link, mod in entry().COMMANDS.items():
            with self.subTest(link=link):
                r = self.run_link(link, "--help", verbose=True)
                self.assertEqual(r.returncode, 0, r.stderr[-400:])
                self.assertTrue(f"code object from '{self.lib}/__pycache__/{mod}.{tag}.pyc'" in r.stderr,
                                f"{link}: {mod}.py was compiled from source at start")

    def test_a_changed_module_is_never_run_from_stale_bytecode(self):
        """checked-hash: the bytecode is compared with its source, whatever the file times say."""
        src = self.lib / "routewatch.py"
        pyc = self.lib / "__pycache__" / f"routewatch.{sys.implementation.cache_tag}.pyc"
        before, st, cached = src.read_text(), src.stat(), pyc.read_bytes()
        try:
            src.write_text(before.replace('prog="paas-routewatch"', 'prog="paas-routewatch-changed"'))
            os.utime(src, ns=(st.st_atime_ns, st.st_mtime_ns))        # same time and a different size or not: hash
            r = self.run_link("paas-routewatch", "--help")
            self.assertIn("paas-routewatch-changed", r.stdout)
        finally:
            src.write_text(before)
            os.utime(src, ns=(st.st_atime_ns, st.st_mtime_ns))
            pyc.write_bytes(cached)          # the run above cached the changed module's bytecode

    def test_an_unknown_name_is_refused(self):
        os.symlink(self.lib / "entry.py", self.bin / "paas-other")
        try:
            r = self.run_link("paas-other")
            self.assertEqual(r.returncode, 2)
            self.assertIn("not a command", r.stderr)
        finally:
            (self.bin / "paas-other").unlink()

    def test_programs_are_asked_in_english_and_found(self):
        """On a server that speaks German `ufw status` says "Status: Aktiv", and the audit reads "Status: active" (R14-322)."""
        with tempfile.TemporaryDirectory() as d:
            lib, link = Path(d) / "lib", Path(d) / "pctl"
            lib.mkdir()
            shutil.copy(ROOT / "pctl" / "entry.py", lib)
            (lib / "pctl.py").write_text("import subprocess\n\n\ndef main(argv):\n"
                                         "    return subprocess.run(['sh', '-c', 'echo \"$LC_ALL\" \"${LANGUAGE-none}\" \"$PATH\"']).returncode\n")
            link.symlink_to(lib / "entry.py")
            # and as `su` leaves root on Debian: ufw, nft and sshd are in no directory of PATH (R14-323)
            for path, want in (("/usr/local/bin:/usr/bin:/bin:/usr/games", "/usr/local/bin:/usr/bin:/bin:/usr/games:/usr/local/sbin:/usr/sbin:/sbin"),
                               (":/x:.:/usr/sbin", "/x:/usr/sbin:/usr/local/sbin:/usr/local/bin:/usr/bin:/sbin:/bin")):      # nothing from wherever one stands
                r = subprocess.run([sys.executable, "-I", str(link)], capture_output=True, text=True, timeout=60,
                                   env={"PATH": path, "LANG": "de_DE.UTF-8", "LC_ALL": "de_DE.UTF-8", "LANGUAGE": "de_DE:de"})
                self.assertEqual(r.stdout, f"C.UTF-8 none {want}\n", r.stderr)

    def test_this_server_s_docker_is_the_one_that_counts(self):
        """In a shell that names another Docker (a rootless one's DOCKER_HOST, a context) `pctl deploy` started the release there, said "deployed", and
        the site stayed on the one before (R14-329)."""
        with tempfile.TemporaryDirectory() as d:
            lib, link = Path(d) / "lib", Path(d) / "pctl"
            lib.mkdir()
            shutil.copy(ROOT / "pctl" / "entry.py", lib)
            (lib / "pctl.py").write_text("import os\n\n\ndef main(argv):\n"
                                         "    print({k: v for k, v in os.environ.items() if k.startswith(('DOCKER', 'COMPOSE'))})\n")
            link.symlink_to(lib / "entry.py")
            for env, want in (({}, {}), ({"DOCKER_HOST": "unix:///run/user/1000/docker.sock", "DOCKER_TLS_VERIFY": "1", "DOCKER_CONTEXT": "hosting",
                                          "COMPOSE_FILE": "/root/compose.yaml", "COMPOSE_PROJECT_NAME": "x"}, {}),
                              ({"DOCKER_CONFIG": "/etc/paas/docker"}, {"DOCKER_CONFIG": "/etc/paas/docker"}),
                              ({"DOCKER_HOST": "unix:///run/docker.sock"}, {"DOCKER_HOST": "unix:///run/docker.sock"})):     # Bridge's broker
                with self.subTest(env):
                    r = subprocess.run([sys.executable, "-I", str(link)], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", **env})
                    self.assertEqual(r.stdout, f"{ {**want, 'DOCKER_CONTEXT': 'default'} }\n", r.stderr)

    def test_what_it_starts_does_not_speak_to_the_unit_it_runs_in(self):
        """Each of systemd's own programs tells NOTIFY_SOCKET how it ended, and a unit that listens to pctl alone wrote a warning for each (R14-338)."""
        with tempfile.TemporaryDirectory() as d:
            lib = Path(d)
            shutil.copy(ROOT / "pctl" / "entry.py", lib / "pctl")
            (lib / "pctl.py").write_text("import os\n\n\ndef main(argv):\n    print({k: v for k, v in os.environ.items() if 'NOTIFY' in k})\n")
            for env, want in (({}, {}), ({"NOTIFY_SOCKET": "/run/systemd/notify"}, {"PAAS_NOTIFY_SOCKET": "/run/systemd/notify"})):
                r = subprocess.run([sys.executable, "-I", str(lib / "pctl")], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", **env})
                self.assertEqual(r.stdout, f"{want}\n", r.stderr)

    def test_the_unprivileged_commands_see_the_standard_library_alone(self):
        code = ("import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('e', {str(self.lib / 'entry.py')!r})\n"
                "e = importlib.util.module_from_spec(spec); spec.loader.exec_module(e)\n"
                f"for m in ('console', 'routewatch', 'intake', 'openmetrics'): e.load(m, {str(self.lib)!r})\n"
                f"print({str(self.lib)!r} in sys.path, importlib.util.find_spec('safefs') is None)\n")
        r = subprocess.run([sys.executable, "-I", "-c", code], cwd=self.tmp.name, capture_output=True, text=True,
                           timeout=60, env=ENV)
        self.assertEqual(r.stdout.split(), ["False", "True"], r.stderr[-400:])

    def test_pctl_is_one_module(self):
        """`import pctl` inside a run is the module the launcher started, never a second copy with its own globals
        (up to 0.22.0, services._pipe loaded pctl.py again beside the running __main__)."""
        code = ("import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('e', {str(self.lib / 'entry.py')!r})\n"
                "e = importlib.util.module_from_spec(spec); spec.loader.exec_module(e)\n"
                f"m = e.load('pctl', {str(self.lib)!r})\n"
                "import pctl, services\n"
                "print(pctl is m, sum(1 for v in list(sys.modules.values()) if getattr(v, 'LIB_DIR', None) is not None))\n")
        r = subprocess.run([sys.executable, "-I", "-c", code], cwd=self.tmp.name, capture_output=True, text=True,
                           timeout=60, env=ENV)
        self.assertEqual(r.stdout.split(), ["True", "1"], r.stderr[-400:])

    def test_a_pass_that_finds_nothing_loads_nothing_it_does_not_use(self):
        """An opener for https reads every certificate authority of the system: 28 ms of CPU, in the pass that looks for something new every minute;
        `intel` alone brought forty modules into every reconcile pass, for two numbers (R15-110)."""
        code = ("import sys, urllib.request\n"
                f"sys.path.insert(0, {str(self.lib)!r})\n"
                "urllib.request.build_opener = None\n"
                "import pctl, autodeploy, manifest, objectives, backupstate, objectstore, farends\n"
                "print([m for m in ('images', 'imagesign', 'intel', 'openrepo', 'livecopy', 'concurrent.futures') if m in sys.modules])\n"
                "import images, catalog, oidc\n"
                "print('no opener was made')\n")
        r = subprocess.run([sys.executable, "-I", "-c", code], cwd=self.tmp.name, capture_output=True, text=True,
                           timeout=60, env=ENV)
        self.assertEqual(r.stdout.splitlines(), ["[]", "no opener was made"], r.stderr[-400:])

    def test_a_checkout_run_of_pctl_py_registers_itself(self):
        code = ("import runpy, sys\n"
                f"sys.argv = ['pctl', '--help']\n"
                f"try: runpy.run_path({str(self.lib / 'pctl.py')!r}, run_name='__main__')\n"
                "except SystemExit: pass\n"
                "print(sys.modules['pctl'].__file__.endswith('pctl.py'))\n")
        r = subprocess.run([sys.executable, "-I", "-c", code], cwd=self.tmp.name, capture_output=True, text=True,
                           timeout=60, env=ENV)
        self.assertEqual(r.stdout.split()[-1:], ["True"], r.stderr[-400:])


class Doctor(unittest.TestCase):
    """`pctl doctor` says when the installed modules have no current bytecode (the installer's compileall failed,
    or a file was changed by hand): every start then pays the compile again."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "pctl"))
        self.addCleanup(sys.path.remove, str(ROOT / "pctl"))
        import installed
        self.installed = installed
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lib = Path(self.tmp.name)
        for name in ("a.py", "b.py", "c.py"):
            (self.lib / name).write_text(f"X = {name!r}\n")

    def compile(self, *names, mode="checked-hash"):
        for n in names:
            subprocess.run([sys.executable, "-I", "-m", "compileall", "-q", "--invalidation-mode", mode,
                            str(self.lib / n)], check=True, capture_output=True)

    def test_missing_and_changed_modules_are_named(self):
        self.compile("a.py", "b.py")
        self.assertEqual(self.installed.bytecode_stale(self.lib), ["c.py"])
        (self.lib / "b.py").write_text("X = 'changed'\n")
        self.assertEqual(self.installed.bytecode_stale(self.lib), ["b.py", "c.py"])

    def test_a_root_run_s_timestamp_bytecode_counts(self):
        self.compile("a.py", "b.py", "c.py", mode="timestamp")
        self.assertEqual(self.installed.bytecode_stale(self.lib), [])
        st = (self.lib / "a.py").stat()
        os.utime(self.lib / "a.py", (st.st_atime, st.st_mtime + 5))
        self.assertEqual(self.installed.bytecode_stale(self.lib), ["a.py"])

    def test_a_checkout_is_not_checked(self):
        self.assertEqual(self.installed.bytecode_stale(self.lib, installed=False), [])


if __name__ == "__main__":
    unittest.main()
