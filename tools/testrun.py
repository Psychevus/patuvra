#!/usr/bin/env python3
"""The unit suite as `python3 -m unittest discover -s tests/unit` runs it, with a record of what each test was: skipped,
or run without running anything of the platform. tools/unittest_clean.py starts it and judges the record.

    python3 tools/testrun.py RECORD.json [--only FILE] [--part K/N] [extra unittest arguments]

--part 2/3 runs the second, fifth, eighth... test of what would have run, so that three processes run each test once.

A test "ran nothing" when no function of this repository outside tests/unit and no program was called from its setUp to
its end, nor by its class before it: it reads the repository's text or compares constants. Such a test
can be a useful lint, but it is no evidence that anything works, and it breaks when a sentence is reworded (TST-10 of
the reassessment of 0.25.0). Needs Python 3.12 (sys.monitoring); on 3.11 the record says null.

It also records what a test did to the server it runs on: a file of the installed platform or of the system written,
moved or removed, a unit started or stopped, a container touched. The suite runs as root on installed servers too, and one test's
stand-in server had no directory of its own for its settings: it removed the real pairing of a primary with its
standby, and the copy stood still without a word (R14-200). Seen is what this process does, not what a script it starts does."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OURS, UNIT, SELF = str(ROOT) + os.sep, str(ROOT / "tests" / "unit") + os.sep, str(Path(__file__).resolve())
ran = False          # something of the platform, or a program, ran since this was last set to False

SERVER = ("/etc/", "/srv/", "/usr/", "/run/", "/boot/", "/lib/", "/var/lib/", "/var/log/", "/opt/", "/proc/sys/")
# event: which of its arguments are paths it changes, each with the argument that says which directory it is relative to
# (dir_fd). What a link names is not changed by it.
CHANGES = {"os.remove": ((0, 1),), "os.rmdir": ((0, 1),), "os.mkdir": ((0, 2),), "os.chmod": ((0, 2),), "os.chown": ((0, 3),), "os.utime": ((0, 3),),
           "os.rename": ((0, 2), (1, 3)), "os.link": ((1, 3),), "os.symlink": ((1, 2),), "shutil.rmtree": ((0, 1),), "os.truncate": ((0, None),),
           "os.setxattr": ((0, None),), "os.removexattr": ((0, None),)}
ASKS = {"systemctl": {"start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "kill", "daemon-reload", "reset-failed", "try-restart",
                      "reload-or-restart", "set-property"},
        "docker": {"run", "create", "start", "stop", "restart", "rm", "kill", "exec", "pull", "push", "build", "tag", "rmi", "load", "update", "pause",
                   "unpause", "rename", "connect", "disconnect", "prune"},
        # the firewall and the network: up to 0.27 six tests put the registry's fence into the server's own, and an ordinary user's run is what showed it (T-02)
        "nft": {"-f", "add", "create", "insert", "replace", "delete", "destroy", "flush", "rename"}, "ufw": {"enable", "disable", "allow", "deny", "limit", "reject", "delete", "reset", "reload", "default", "route"},
        "iptables": {"-A", "-I", "-D", "-R", "-F", "-N", "-X", "-P", "-Z"}, "ip": {"add", "del", "delete", "set", "replace", "flush", "change"}, "sysctl": {"-w", "-p", "--system"}}
# Not counted. /run/paas-parse: root's parser works only there (it checks that the directory is root's own), each time in a new
# folder that goes again. /run/sshd: an sshd of the test's own does not start without it.
FREE = ("/run/paas-parse", "/run/sshd")
touched: list[str] = []      # what was done to the server itself since this was last emptied


def _servers(path, folder: int | None = None) -> str | None:
    """The path as text when it is the server's own: not this repository's, nor in the directory for temporary files.
    `folder` is the descriptor of the directory it is relative to, if there is one."""
    if not isinstance(path, (str, bytes, os.PathLike)):
        return None                              # a file descriptor: it was opened by name before
    f = os.fsdecode(path)
    if folder is not None and folder >= 0 and not os.path.isabs(f):
        try:
            f = os.path.join(os.readlink(f"/proc/self/fd/{folder}"), f)
        except OSError:
            return None                          # no such descriptor: the call fails too
    f = os.path.abspath(f)
    return f if f.startswith(SERVER) and not (f + os.sep).startswith((OURS, tempfile.gettempdir() + os.sep, *FREE)) else None


def changed(event: str, args: tuple) -> str | None:
    """What an audit event says was done, or tried, to the server; None for everything else."""
    if event == "open":
        if not (args[2] or 0) & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
            return None
        return f"wrote {f}" if (f := _servers(args[0])) else None
    if event in CHANGES:
        f = next((x for i, d in CHANGES[event] if (x := _servers(args[i], args[d] if d and len(args) > d else None))), None)
        return f"{event} {f}" if f else None
    if event == "subprocess.Popen" and isinstance(args[1], (list, tuple)) and args[1]:
        argv = [os.fsdecode(a) for a in args[1]]
        name = os.path.basename(argv[0])
        if not ASKS.get(name, set()) & set(argv[1:4]):
            return None
        real = shutil.which(argv[0], path=(args[3] or os.environ).get("PATH"))
        return " ".join(argv)[:160] if real and _servers(real) else None       # a stand-in on the PATH is the test's own
    return None


def _started(code, offset):
    global ran
    f = os.path.normpath(code.co_filename)       # a test may have put tests/unit/../../pctl on the path
    if not ran and f.startswith(OURS) and not f.startswith(UNIT) and f != SELF and code.co_name != "<module>":
        ran = True
    return sys.monitoring.DISABLE


def _audit(event, args):
    global ran
    if (did := changed(event, args)) and did not in touched:
        touched.append(did)
    if event in ("subprocess.Popen", "os.posix_spawn", "os.fork", "os.system"):
        argv = args[1] if event == "subprocess.Popen" and len(args) > 1 else ()
        if not (isinstance(argv, (list, tuple)) and "ls-files" in argv):      # git ls-files only says which text to read
            ran = True


def watch() -> bool:
    sys.addaudithook(_audit)
    if not hasattr(sys, "monitoring"):
        return False
    m = sys.monitoring
    m.use_tool_id(4, "testrun")          # free by the documentation: 0 debugger, 1 coverage, 2 profiler, 5 optimizer
    m.register_callback(4, m.events.PY_START, _started)
    m.set_events(4, m.events.PY_START)
    return True


class Result(unittest.TextTestResult):
    out: Path
    watching = False

    def startTestRun(self):
        global ran
        super().startTestRun()
        ran = False                              # what a module does while it is read is nobody's test: with one module in a process it counted for its first class
        self.nothing: list[str] = []
        self.did: list[str] = []
        self.touched: list[list[str]] = []
        self.last, self.of_class = None, False

    def startTest(self, test):
        global ran
        if type(test) is not self.last:          # what the class did before its first test counts for all of them
            self.last, self.of_class = type(test), ran
        ran = False
        if self.watching:
            sys.monitoring.restart_events()
        super().startTest(test)

    def stopTest(self, test):
        global ran
        super().stopTest(test)
        if self.watching:
            (self.did if ran or self.of_class else self.nothing).append(test.id())
        ran = False
        self.touched += [[test.id(), what] for what in touched]
        touched.clear()

    def stopTestRun(self):
        super().stopTestRun()
        skipped = [[t.id(), why] for t, why in self.skipped]
        gone = {t for t, _ in skipped}
        self.out.write_text(json.dumps({"ran": self.testsRun, "skipped": skipped,
                                        "nothing": [t for t in self.nothing if t not in gone] if self.watching else None,
                                        "did": self.did, "touched": self.touched + [["after the last test", what] for what in touched]}))


class Runner(unittest.TextTestRunner):
    resultclass = Result


class Part(unittest.TestLoader):
    """Every n-th test, beginning with the k-th."""

    def __init__(self, k: int, n: int):
        super().__init__()
        self.k, self.n = k, n

    def loadTestsFromNames(self, names, module=None):
        def flat(s):
            return [t for x in s for t in flat(x)] if isinstance(s, unittest.TestSuite) else [s]
        return self.suiteClass(flat(super().loadTestsFromNames(names, module))[self.k - 1::self.n])


def main(argv: list[str]) -> None:
    Result.out, args = Path(argv[1]), argv[2:]
    where = ["discover", "-s", "tests/unit"]
    if args[:1] == ["--only"]:
        sys.path.insert(0, str(ROOT / "tests" / "unit"))
        where, args = json.loads(Path(args[1]).read_text()), args[2:]
    loader = unittest.defaultTestLoader
    if args[:1] == ["--part"]:
        loader, args = Part(*map(int, args[1].split("/"))), args[2:]
    Result.watching = watch()
    unittest.main(module=None, argv=["python3 -m unittest", *where, *args], testRunner=Runner, testLoader=loader)


if __name__ == "__main__":
    main(sys.argv)
