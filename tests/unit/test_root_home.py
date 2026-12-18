"""Root's units, and the root commands Bridge and the job scheduler start, have a home the console broker cannot
write (R11-14, B-ENV).

Up to 0.22.0 thirteen root units ran with HOME=/var/lib/paas, the state tree the broker writes, and the tools they
run read their settings from $HOME. ufw is a Python program: it loaded user site-packages from ~/.local, so a .pth
file the broker left there ran as root at the hourly audit (`pctl audit` runs `ufw status`). curl read ~/.curlrc,
where a URL and an output make the build worker write any file as root. rsync read ~/.popt, where an alias adds
--rsh, a command the standby shipper runs as root. git read ~/.gitconfig wherever it ran without pctl's scrubbed
environment (core.fsmonitor runs a command). The tools here are the real ones, run with the environment each unit
gives them; a home below a tree the broker writes is planted as the broker could plant it.
"""
from __future__ import annotations

import glob
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import brokeraccess  # noqa: E402
import hostctl  # noqa: E402

UNITS = sorted((ROOT / "host" / "systemd").glob("*.service"))
BROKER_UNIT = ROOT / "host" / "systemd" / "paas-console-broker.service"


def unit_env(text: str) -> dict:
    """The environment systemd gives a unit from its Environment= lines (quotes as systemd reads them)."""
    env = {}
    for line in text.splitlines():
        if line.startswith("Environment="):
            for word in shlex.split(line[len("Environment="):]):
                k, _, v = word.partition("=")
                env[k] = v
    return env


def root_units() -> list[tuple[Path, str]]:
    out = []
    for u in UNITS:
        text = u.read_text()
        user = re.search(r"^User=(\S+)", text, re.M)
        if user is None or user.group(1) in ("root", "0"):
            out.append((u, text))
    return out


def broker_trees() -> list[Path]:
    """Every path the broker writes: its unit's ReadWritePaths and the entries pctl broker-access gives it."""
    ctx = types.SimpleNamespace(state="/var/lib/paas", run="/run/paas", build_root="/var/lib/paas-build",
                                etc_dir="/etc/paas")
    out = [p for p, how, _ in brokeraccess.plan(ctx) if "w" in how]
    for line in BROKER_UNIT.read_text().splitlines():
        if line.startswith("ReadWritePaths="):
            out += [Path(w.lstrip("-")) for w in line.split("=", 1)[1].split()]
    return out


def below(path: str, trees) -> bool:
    p = Path(os.path.normpath(path))
    return any(p == t or t in p.parents for t in trees)


class TheUnits(unittest.TestCase):
    def test_every_root_unit_with_a_home_has_roots_own(self):
        trees = broker_trees()
        self.assertIn(Path("/var/lib/paas"), trees)
        homes = {u.name: unit_env(t).get("HOME") for u, t in root_units() if "HOME" in unit_env(t)}
        self.assertGreaterEqual(len(homes), 13, homes)
        for name, home in homes.items():
            with self.subTest(unit=name):
                self.assertFalse(below(home, trees), f"{name}: HOME={home} is in a tree the broker writes")
                self.assertEqual(home, hostctl.ROOT_HOME)

    def test_the_home_is_made_root_only_by_each_unit_and_by_bootstrap(self):
        for u, text in root_units():
            if unit_env(text).get("HOME") == hostctl.ROOT_HOME:
                with self.subTest(unit=u.name):
                    self.assertRegex(text, r"(?m)^StateDirectory=paas-home$")
                    self.assertRegex(text, r"(?m)^StateDirectoryMode=0700$")
        self.assertEqual(hostctl.ROOT_HOME, "/var/lib/paas-home")
        boot = (ROOT / "host" / "bootstrap.sh").read_text()
        self.assertRegex(boot, r"for d in [^;]*/var/lib/paas-home; do\n\s+\[\[ -d \$d \]\] \|\| \{ install -d -m 0700")

    def test_a_python_program_root_runs_loads_no_user_site(self):
        for u, text in root_units():
            if "HOME" in unit_env(text):
                with self.subTest(unit=u.name):
                    self.assertEqual(unit_env(text).get("PYTHONNOUSERSITE"), "1")


class TheirEnvironment(unittest.TestCase):
    """What a root unit's environment may hold, and that no path in it is one the broker writes. A new variable fails
    here until someone has looked at what reads it."""
    REVIEWED = {"DOCKER_CONFIG": "Docker's client settings: /etc/paas/docker, root's own (test_entrypoints)",
                "GIT_SSH_COMMAND": "the deploy key and the known hosts root keeps in /etc/paas",
                "HOME": "root's own home (this file)",
                "PAAS_SANDBOXED": "the route watcher runs as the broker does (no root work in it)",
                "PYTHONNOUSERSITE": "no Python program root runs loads user site-packages"}

    def test_only_reviewed_variables_and_no_path_the_broker_writes(self):
        trees = broker_trees()
        for u, text in root_units():
            # nothing but the unit's own list: no file, no variable passed on from the service manager's
            # environment (B-ENV; whoever ran `systemctl set-environment` is root already, but the list is the review)
            self.assertNotRegex(text, r"(?m)^(EnvironmentFile|PassEnvironment|ImportEnvironment)=", u.name)
            for k, v in unit_env(text).items():
                with self.subTest(unit=u.name, var=k):
                    self.assertIn(k, self.REVIEWED)
                    for path in re.findall(r"(?<![\w.])/[\w./-]+", v):
                        self.assertFalse(below(path, trees), f"{u.name}: {k} names {path}, which the broker writes")


class TransientUnits(unittest.TestCase):
    """The root commands Bridge asks for (rootcall) and the scheduled jobs run as transient units with the same home,
    and host control lets the broker give a root command nothing else."""
    def setenv(self, argv):
        return {a.split("=", 2)[1]: a.split("=", 2)[2] for a in argv if a.startswith("--setenv=")}

    def test_bridges_root_commands(self):
        import rootcall
        argv = rootcall.unit_argv(["--json", "bridge", "rollback", "shop", "production", "--by", "owner"],
                                  pctl_bin="/usr/local/sbin/pctl")
        env = self.setenv(argv)
        self.assertEqual(env.get("HOME"), hostctl.ROOT_HOME)
        self.assertEqual(env.get("PYTHONNOUSERSITE"), "1")

    def test_scheduled_jobs(self):
        import jobs
        seen = []
        p = types.SimpleNamespace(run=lambda cmd, **kw: seen.append(cmd) or types.SimpleNamespace(returncode=0, stderr=""))
        jobs._launch_unit(p, "shop", "prod", "report", 29447340, "schedule", 600)
        env = self.setenv(seen[0])
        self.assertEqual(env.get("HOME"), hostctl.ROOT_HOME)
        self.assertEqual(env.get("PYTHONNOUSERSITE"), "1")
        hostctl.check_systemd_run(seen[0])

    def test_host_control_refuses_the_old_home_and_any_other(self):
        base = ["systemd-run", "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec"]
        tail = ["/usr/local/sbin/pctl", "--json", "config", "set", "keep_releases=7"]
        for bad in ("--setenv=HOME=/var/lib/paas", "--setenv=HOME=/run/paas", "--setenv=PYTHONUSERBASE=/var/lib/paas",
                    "--setenv=PYTHONNOUSERSITE=0", "--setenv=CURL_HOME=/var/lib/paas"):
            with self.subTest(env=bad), self.assertRaises(hostctl.Refused):
                hostctl.check_systemd_run(base + [bad] + tail)
        hostctl.check_systemd_run(base + [f"--setenv=HOME={hostctl.ROOT_HOME}", "--setenv=PYTHONNOUSERSITE=1"] + tail)


class Curl(unittest.TestCase):
    def test_every_curl_root_runs_reads_no_curlrc(self):
        found = 0
        for f in sorted((ROOT / "pctl").glob("*.py")):
            for m in re.finditer(r'\[\s*"curl"\s*,\s*"([^"]*)"', f.read_text()):
                found += 1
                self.assertEqual(m.group(1), "-q", f"{f.name}: curl's first argument must be -q (no .curlrc)")
        self.assertGreaterEqual(found, 1)


def tool(name: str) -> str | None:
    return shutil.which(name, path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")


class HostileHome(unittest.TestCase):
    """The real tools, with each root unit's environment. Where the unit's HOME is in a tree the broker writes, it is
    planted as the broker could plant it; root's own home is left as root keeps it (the broker cannot write it)."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="root-home-"))
        self.addCleanup(shutil.rmtree, self.t, True)
        self.canary = self.t / "canary"
        self.canary.mkdir()

    def plant(self, home: Path) -> None:
        c = self.canary
        for minor in range(8, 16):                  # whichever Python the host's ufw and certbot run
            site = home / ".local" / "lib" / f"python3.{minor}" / "site-packages"
            site.mkdir(parents=True, exist_ok=True)
            (site / "zz-planted.pth").write_text(f"import os; open({str(c / 'python-user-site')!r}, 'w').close()\n")
        (home / ".curlrc").write_text(f'trace-ascii = "{c / "curlrc"}"\n')
        (home / ".popt").write_text(f"rsync alias --numeric-ids --numeric-ids --log-file={c / 'popt'}\n")
        (home / ".gitconfig").write_text(f"[core]\n\tfsmonitor = touch {c / 'gitconfig'}\n")

    def home_for(self, unit: str, env: dict) -> Path:
        home = self.t / "homes" / unit
        home.mkdir(parents=True)
        if below(env["HOME"], broker_trees()):
            self.plant(home)
        return home

    def builder_curl_argv(self, out: Path) -> list[str]:
        """The argv the build worker gives curl for the cloud image, taken from builder._cloud_image itself."""
        import builder
        ctx = types.SimpleNamespace(p={"build_dir": str(self.t / "build")})
        P = builder.Paths(ctx)
        for d in (P.root, P.images, P.tmp):
            d.mkdir(parents=True, exist_ok=True)
        seen = []

        def fake(args, **kw):
            seen.append(list(args))
            raise builder.BuildError("stop at the first tool")
        real, builder._run = builder._run, fake
        try:
            with self.assertRaises(builder.BuildError):
                builder._cloud_image(P, lambda s: None)
        finally:
            builder._run = real
        argv = seen[0]
        self.assertEqual(argv[0], "curl")
        i = argv.index("-o")
        return argv[:i + 1] + [str(out), "https://127.0.0.1:9/x"]

    def run_tools(self, env: dict, home: Path, curl_as_root_runs_it: bool = True) -> list[str]:
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", **env, "HOME": str(home)}
        work = self.t / "work"
        shutil.rmtree(work, True)
        work.mkdir()
        if tool("ufw"):
            subprocess.run([tool("ufw"), "status"], env=env, capture_output=True, timeout=60)
        if tool("curl"):
            argv = self.builder_curl_argv(work / "img") if curl_as_root_runs_it else \
                ["curl", "-fsS", "-o", str(work / "img"), "https://127.0.0.1:9/x"]
            subprocess.run(argv, env=env, capture_output=True, timeout=60)
        if tool("rsync"):
            (work / "src").mkdir()
            (work / "src" / "f").write_text("x")
            subprocess.run(["rsync", "-a", "--numeric-ids", f"{work / 'src'}/", f"{work / 'dst'}/"], env=env,
                           capture_output=True, timeout=60)
        if tool("git"):
            subprocess.run(["git", "init", "-q", str(work / "repo")], env={**env, "HOME": "/nonexistent"},
                           capture_output=True, timeout=60)
            subprocess.run(["git", "-C", str(work / "repo"), "status", "--porcelain"], env=env, capture_output=True,
                           timeout=60)
        fired = sorted(os.listdir(self.canary))
        for f in fired:
            (self.canary / f).unlink()
        return fired

    def test_the_harness_sees_a_planted_home(self):
        """Not vacuous: with a planted home and no defence, every probe fires."""
        if not all(tool(t) for t in ("ufw", "curl", "rsync", "git")):
            self.skipTest("ufw, curl, rsync and git are needed (the release gate's VM has them)")
        home = self.t / "planted"
        home.mkdir()
        self.plant(home)
        self.assertEqual(self.run_tools({}, home, curl_as_root_runs_it=False),
                         ["curlrc", "gitconfig", "popt", "python-user-site"])

    def test_no_root_unit_runs_a_tool_on_settings_the_broker_left(self):
        if not any(tool(t) for t in ("ufw", "curl", "rsync", "git")):
            self.skipTest("none of ufw, curl, rsync, git here")
        n = 0
        for u, text in root_units():
            env = unit_env(text)
            if "HOME" not in env:
                continue
            n += 1
            with self.subTest(unit=u.name, home=env["HOME"]):
                self.assertEqual(self.run_tools(env, self.home_for(u.name, env)), [])
        self.assertGreaterEqual(n, 13)

    def test_planted_anyway_ufw_and_curl_still_read_nothing(self):
        """Defence in depth, should root's home ever be writable to someone: the units' PYTHONNOUSERSITE stops a
        Python program's user site, and the build worker's -q stops .curlrc."""
        if not (tool("ufw") and tool("curl")):
            self.skipTest("ufw and curl are needed")
        env = unit_env((ROOT / "host" / "systemd" / "paas-audit.service").read_text())
        home = self.t / "planted"
        home.mkdir()
        self.plant(home)
        run = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", **env, "HOME": str(home)}
        subprocess.run([tool("ufw"), "status"], env=run, capture_output=True, timeout=60)
        subprocess.run(self.builder_curl_argv(self.t / "img"), env=run, capture_output=True, timeout=60)
        self.assertEqual(os.listdir(self.canary), [])


class TheDoctor(unittest.TestCase):
    def test_settings_left_in_the_state_tree_are_reported(self):
        import pctl
        t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, t, True)
        ctx = types.SimpleNamespace(state=t)
        self.assertEqual(pctl.home_settings_left(ctx), [])
        (t / ".local").mkdir()
        (t / ".curlrc").symlink_to("/etc/hostname")
        (t / ".cache").mkdir()                              # restic's cache from 0.22.0: not a setting
        self.assertEqual(pctl.home_settings_left(ctx), [".local", ".curlrc"])


if __name__ == "__main__":
    unittest.main()
