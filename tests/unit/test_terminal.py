"""A command whose terminal goes away (pctl/terminal.py, pctl/turns.py).

Found on an installed server: a connection that broke two seconds into `pctl service restore NAME --replace` left the database down
until somebody came back. The kernel hangs up on everything in the terminal's foreground, and pctl had nothing against it. Here
the terminal is a real one, and the process on it a real one."""
import contextlib
import errno
import io
import os
import pty
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import terminal  # noqa: E402
import turns  # noqa: E402

COMMAND = """
import fcntl, signal, subprocess, sys, termios
from pathlib import Path
signal.signal(signal.SIGHUP, signal.SIG_DFL)              # tests that run under nohup inherit that it is ignored
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
sys.path.insert(0, sys.argv[1])
import terminal, turns
at = Path(sys.argv[2])
def work():
    (at / "begun").touch()
    r = subprocess.run(["sh", "-c", 'sleep 0.7; echo to nobody; echo ended > "$0"', str(at / "child")])
    terminal.say("nobody reads this")
    terminal.say("nor this", sys.stdout)
    (at / "done").write_text(str(r.returncode))
if sys.argv[3] == "changes":
    with turns.hold(at / "x.lock", 0o600, True, print):
        work()
else:
    work()
"""


class HangUp(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.at = Path(t.name)

    def lose_it(self, what: str) -> int:
        """`what` begins on a terminal of its own, which is gone a moment later. How it ended."""
        ours, its = pty.openpty()
        try:
            with subprocess.Popen([sys.executable, "-I", "-c", COMMAND, str(ROOT / "pctl"), str(self.at), what],
                                  stdin=its, stdout=its, stderr=its, start_new_session=True) as p:
                os.close(its)
                end = time.monotonic() + 30
                while not (self.at / "begun").exists() and p.poll() is None and time.monotonic() < end:
                    time.sleep(0.02)
                os.close(ours)
                return p.wait(timeout=30)
        except BaseException:
            for fd in (ours, its):
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise

    def test_what_holds_a_lock_goes_on_to_its_end_and_so_does_what_it_started(self):
        self.assertEqual(self.lose_it("changes"), 0)
        self.assertEqual(((self.at / "done").read_text(), (self.at / "child").read_text()), ("0", "ended\n"))

    def test_what_only_reads_ends_with_its_terminal(self):
        self.assertEqual(self.lose_it("reads"), -signal.SIGHUP)
        self.assertFalse((self.at / "done").exists())

    def test_afterwards_it_is_as_it_was(self):
        was = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, was)
        for before in (signal.SIG_DFL, signal.SIG_IGN, lambda *a: None):
            signal.signal(signal.SIGHUP, before)
            with turns.hold(self.at / "a.lock", 0o600, True, print), turns.hold(self.at / "b.lock", 0o600, True, print):
                self.assertEqual(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
            self.assertEqual(signal.getsignal(signal.SIGHUP), before)

    def test_a_thread_can_hold_a_lock_too(self):
        got = []

        def work():
            with turns.hold(self.at / "a.lock", 0o600, True, print):
                got.append(signal.getsignal(signal.SIGHUP))
        t = threading.Thread(target=work)
        t.start()
        t.join()
        self.assertEqual(got, [signal.getsignal(signal.SIGHUP)])


class Broken(io.StringIO):
    def __init__(self, how: int):
        super().__init__()
        self.how = how

    def write(self, s):
        raise OSError(self.how, os.strerror(self.how))


class NobodyReads(unittest.TestCase):
    def closed(self):
        r, w = os.pipe()
        os.close(r)
        f = open(w, "w", encoding="utf-8")
        self.addCleanup(f.close)
        return f

    def test_a_closed_pipe_ends_nothing_and_a_child_can_write_there_again(self):
        f = self.closed()
        for text in ("one", "two"):
            terminal.say(text, f)
        self.assertEqual(subprocess.run(["sh", "-c", "echo x"], stdout=f).returncode, 0)

    def test_what_could_not_be_stored_is_an_error_and_a_line_of_the_log_is_not(self):
        with self.assertRaises(OSError) as e:
            terminal.say("the result", Broken(errno.ENOSPC))
        self.assertEqual(e.exception.errno, errno.ENOSPC)
        code = "import sys; sys.path.insert(0, sys.argv[1]); import terminal; terminal.say('a line'); print('went on')"
        with open("/dev/full", "w", encoding="utf-8") as f:
            r = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT / "pctl")], stdout=subprocess.PIPE, stderr=f, text=True)
        self.assertEqual(r.stdout, "went on\n")

    def test_a_reader_that_has_enough_is_no_error_of_the_command(self):
        with tempfile.TemporaryDirectory() as t:                 # the defaults make /run/paas on the machine that runs this
            Path(t, "platform.toml").write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\n')
            r = subprocess.run([sys.executable, "-I", str(ROOT / "pctl" / "pctl.py"), "--json", "version"], stdout=self.closed(), stderr=subprocess.PIPE,
                               text=True, env={**os.environ, "PAAS_CONF": f"{t}/platform.toml"})
        self.assertEqual((r.returncode, r.stderr), (0, ""))

    def test_a_stream_without_a_file_is_left_alone(self):
        for how in (errno.EPIPE, errno.EIO):
            terminal.say("x", Broken(how))


if __name__ == "__main__":
    unittest.main()
