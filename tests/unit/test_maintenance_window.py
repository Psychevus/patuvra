"""The weekly Docker upgrade waits for what runs, keeps the rest out, and leaves no timer off (host/maintenance.sh).

The script itself, with systemd, Docker, apt and pctl as small programs that write down what they were asked. Up to 0.25 it
asked `systemctl is-active` whether a reconcile still ran. systemd answers no for a job that is running ("activating"), so
Docker was replaced under a deploy, a dump or a scheduled job; and killed half way, it left every timer of the platform off."""
import fcntl
import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SYSTEMCTL = r'''#!/usr/bin/env bash
echo "systemctl $*" >> "$STUB/calls"
unit=${!#}
case "$1 $3" in
  "list-units "*) sed 's/$/ loaded active waiting/' "$STUB/timers" ;;
  "show Triggers") echo "${unit%.*}.service" ;;
  "show ActiveState") [[ -e $STUB/running-$unit ]] && echo activating || echo inactive ;;
esac
case $1 in
  is-active) for u in "$@"; do [[ -e $STUB/running-$u ]] && { echo activating; exit 3; }; done; exit 3 ;;
  stop) shift; for u in "$@"; do sed -i "/^$u\$/d" "$STUB/timers"; done ;;
  start) shift; printf '%s\n' "$@" >> "$STUB/timers" ;;
esac
exit 0
'''
DOCKER = r'''#!/usr/bin/env bash
case "$1 $*" in
  version*) cat "$STUB/version" ;;
  ps*health=unhealthy*) ;;
  ps*paas.managed=true*) cat "$STUB/apps" ;;
  ps*paas.platform=true*) cat "$STUB/platform" ;;
esac
'''
APT = r'''#!/usr/bin/env bash
case "$*" in
  update*) echo "apt $*" >> "$STUB/calls"; [[ ! -s $STUB/update-says ]] || { cat "$STUB/update-says" >&2; sed -i 1,1d "$STUB/tries" 2>/dev/null; [[ -s $STUB/tries ]] || : > "$STUB/update-says"; exit 100; } ;;
  -s*) [[ ! -s $STUB/apt-refuses ]] || { cat "$STUB/apt-refuses" >&2; exit 100; }
    [[ $(cat "$STUB/version") == 29.2 ]] || echo "Inst docker-ce [29.1] (29.2 Docker:stable [amd64])" ;;
  install*)
    echo "apt install; timers: $(xargs < "$STUB/timers"); lock: $(flock -n "$PAAS_RUN/pctl.lock" true && echo free || echo held)" >> "$STUB/calls"
    [[ ! -e $STUB/slow-apt ]] || exec /bin/sleep 30
    echo 29.2 > "$STUB/version"; [[ ! -e $STUB/loses ]] || sed -i "/$(cat "$STUB/loses")/d" "$STUB/apps" ;;
esac
'''
REPO = "https://download.docker.com/linux/ubuntu"
TIMERS = ["paas-autodeploy.path", "paas-backup.timer", "paas-maintenance.timer", "paas-reconcile.timer", "paas-watchdog.timer"]
HELD = [t for t in TIMERS if "maintenance" not in t]


class Window(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.stub = Path(t.name)
        for d in ("bin", "state", "run"):
            (self.stub / d).mkdir()
        for name, text in (("systemctl", SYSTEMCTL), ("docker", DOCKER), ("apt-get", APT), ("curl", '#!/bin/sh\nprintf "200 0.01\\n"\n'),
                           ("dpkg-query", '#!/bin/sh\ncat "$STUB/packages"\n'), ("apt-cache", '#!/bin/sh\ncat "$STUB/sources"\n'), ("apt", "#!/bin/sh\n"),
                           ("pctl", '#!/bin/sh\necho "pctl $*" >> "$STUB/calls"\n'), ("sleep", "#!/bin/sh\nexec /bin/sleep 0.02\n")):
            (self.stub / "bin" / name).write_text(text)
            (self.stub / "bin" / name).chmod(0o755)
        self.put("version", "29.1\n")
        self.put("packages", "containerd.io installed\ndocker-ce installed\ndocker.io not-installed\n")
        self.put("sources", f"docker-ce:\n  Installed: 29.1\n *** 29.1 500\n        500 {REPO} noble/stable amd64 Packages\n        100 /var/lib/dpkg/status\n")
        self.put("timers", "".join(t + "\n" for t in TIMERS))
        self.put("apps", "shop-production-1-web-1 \n")
        self.put("platform", "paas-edge-caddy-1 \npaas-svc-main \n")
        (self.stub / "run" / "pctl.lock").touch()
        self.env = {**os.environ, "PATH": f"{self.stub}/bin:{os.environ['PATH']}", "STUB": str(self.stub), "PAAS_STATE": str(self.stub / "state"),
                    "PAAS_RUN": str(self.stub / "run"), "PAAS_HELD": str(self.stub / "held"), "PAAS_MAINTENANCE_DRAIN": "20"}

    def put(self, name, text=""):
        (self.stub / name).write_text(text)

    def window(self, *a, **env):
        return subprocess.run(["bash", str(ROOT / "host" / "maintenance.sh"), *(a or ("docker",))], env={**self.env, **env}, capture_output=True, text=True, timeout=60)

    def calls(self, word=""):
        f = self.stub / "calls"
        return [line for line in (f.read_text().splitlines() if f.exists() else []) if word in line]

    def timers(self):
        return sorted((self.stub / "timers").read_text().split())

    def said(self):
        return json.loads((self.stub / "state" / "maintenance.json").read_text())["docker"]


class Answers(Window):
    """Whether there is a newer Docker is a question to apt, and "it did not say" was written down as "up to date" up to 0.26 (R14-313)."""
    def asks(self, detail: str, *a) -> None:
        before = self.calls("apt install")
        r = self.window("docker", "--if-pending")
        self.assertEqual((r.returncode, self.calls("apt install")), (1, before), r.stdout + r.stderr)
        self.assertEqual((self.said()["ok"], self.said()["detail"]), (False, "not looked for: " + detail))
        self.assertIn("apt cannot say whether there is a newer one: " + detail, r.stderr)
        self.assertEqual(self.timers(), TIMERS)                                    # nothing was held for it
        r = self.window("status")
        self.assertEqual((r.returncode, r.stdout.splitlines()[0]), (0, "docker packages pending: not known: " + detail))

    def test_sources_that_apt_refuses_to_read(self):
        two = "E: Conflicting values set for option Signed-By regarding source https://download.docker.com/linux/ubuntu/ noble: a.gpg != b.asc"
        self.put("apt-refuses", two + "\nE: The list of sources could not be read.\n")
        self.asks(two)

    def test_a_repository_that_does_not_answer(self):
        gone = f"E: Failed to fetch {REPO}/dists/noble/InRelease  403  Forbidden [IP: 203.0.113.7 443]"
        self.put("update-says", gone + "\nE: Some index files failed to download. They have been ignored, or old ones used instead.\n")
        self.put("tries", "\n" * 99)
        self.asks(gone)
        self.assertEqual(len(self.calls("apt update -qq -o APT::Update::Error-Mode=any")), 4)      # three times for the window, once for a person

    def test_one_that_answers_the_second_time(self):
        self.put("update-says", f"E: Failed to fetch {REPO}/dists/noble/InRelease  Could not connect\n")
        self.put("tries", "\n")
        self.assertEqual(self.window("docker", "--if-pending").returncode, 0)
        self.assertTrue(self.said()["ok"])
        self.assertEqual((len(self.calls("apt update")), len(self.calls("apt install"))), (2, 1))

    def test_a_source_that_has_nothing_to_do_with_docker(self):
        self.put("update-says", "E: Failed to fetch https://ppa.example/ubuntu/dists/noble/InRelease  404  Not Found\nE: Some index files failed to download.\n")
        self.put("tries", "\n" * 99)
        self.assertEqual(self.window("docker", "--if-pending").returncode, 0)
        self.assertEqual(len(self.calls("apt install")), 1)
        self.put("version", "29.2\n")
        self.assertIn("docker: up to date (29.2)", self.window("docker", "--if-pending").stdout)
        self.assertEqual((self.said()["ok"], self.said()["detail"]), (True, "up to date"))
        self.assertIn("docker packages pending: none\n", self.window("status").stdout)

    def test_a_docker_that_no_source_has(self):
        """As an upgrade of the system leaves it: every foreign repository switched off."""
        self.put("sources", "docker-ce:\n  Installed: 29.1\n *** 29.1 100\n        100 /var/lib/dpkg/status\n")
        self.asks("none of apt's sources has containerd.io")

    def test_a_docker_that_came_without_a_package(self):
        self.put("packages", "docker-ce not-installed\n")
        self.asks("Docker was not installed from a package")

    def test_only_the_packages_that_are_here_are_asked_for(self):
        """One name that apt does not know, and it answers nothing for all of them: with Ubuntu's own Docker nothing was ever newer."""
        self.put("packages", "containerd installed\ndocker-ce not-installed\ndocker.io installed\n")
        self.put("sources", "docker.io:\n        500 http://archive.ubuntu.com/ubuntu noble-updates/universe amd64 Packages\n")
        (self.stub / "bin" / "apt-get").write_text(APT.replace("#!/usr/bin/env bash\n", '#!/usr/bin/env bash\necho "asked $*" >> "$STUB/calls"\n', 1))
        self.assertEqual(self.window("docker", "--if-pending").returncode, 0)
        self.assertEqual({c.split("--only-upgrade ")[1].split("-o ")[-1].removeprefix("Dpkg::Options::=--force-confold ") for c in self.calls("asked") if "--only-upgrade" in c},
                         {"containerd docker.io"})


class Upgrade(Window):
    def test_with_the_timers_held_and_the_lock_taken(self):
        r = self.window()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls("apt install"), ["apt install; timers: paas-maintenance.timer; lock: held"])
        self.assertEqual(self.timers(), TIMERS)
        self.assertFalse((self.stub / "held").exists())
        self.assertTrue(self.said()["ok"], self.said())
        self.assertIn("docker 29.1 -> 29.2; containers 3 -> 3; unhealthy 0", self.said()["detail"])

    def test_it_waits_for_a_run_that_systemd_calls_activating(self):
        self.put("running-paas-backup.service")

        def ends():
            with (self.stub / "calls").open("a") as f:
                f.write("the backup ended\n")
            (self.stub / "running-paas-backup.service").unlink()
        done = threading.Timer(1.0, ends)
        done.start()
        self.addCleanup(done.cancel)
        self.assertEqual(self.window(PAAS_MAINTENANCE_DRAIN="600").returncode, 0)
        order = [c.split(";")[0] for c in self.calls() if c.startswith(("the backup", "apt install"))]
        self.assertEqual(order, ["the backup ended", "apt install"])

    def test_it_waits_for_a_deploy_somebody_typed(self):
        with (self.stub / "run" / "pctl.lock").open() as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            r = self.window()
            self.assertEqual((r.returncode, self.calls("apt install")), (1, []))
            self.assertIn("not started: a pctl command that changes something still ran", self.said()["detail"])
            self.assertFalse(self.said()["ok"])
        self.assertEqual(self.timers(), TIMERS)
        self.assertEqual(self.window().returncode, 0)

    def test_what_does_not_end_in_time_puts_the_window_off(self):
        self.put("running-paas-jobs.service")
        self.put("timers", "".join(t + "\n" for t in [*TIMERS, "paas-jobs.timer"]))
        self.assertEqual((self.window().returncode, self.calls("apt install")), (1, []))
        self.assertIn("paas-jobs.service still ran", self.said()["detail"])
        self.assertIn("paas-jobs.timer", self.timers())

    def test_status_is_an_answer_before_the_first_window_too(self):
        """It ended with 1 until a window had been recorded: `maintenance.sh status && ...` of the runbook stopped there."""
        self.put("version", "29.2\n")
        r = self.window("status")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("docker packages pending: none", r.stdout)
        self.window("docker", "--if-pending")
        r = self.window("status")
        self.assertEqual(r.returncode, 0)
        self.assertIn('"docker"', r.stdout)

    def test_a_server_without_an_app_is_no_failure(self):
        """No line counted as one container: every window on such a server ended as failed."""
        self.put("apps")
        self.put("platform")
        self.assertEqual(self.window().returncode, 0, self.said())
        self.assertIn("containers 0 -> 0;", self.said()["detail"])

    def test_a_container_that_does_not_come_back_is_named(self):
        self.put("loses", "shop-production")
        self.assertEqual(self.window().returncode, 1)
        self.assertIn("containers 3 -> 2 (not back: shop-production-1-web-1)", self.said()["detail"])

    def test_a_scheduled_job_that_ended_meanwhile_is_not_missed(self):
        self.put("apps", "shop-production-1-web-1 \nshop-job-1 nightly\n")
        self.put("loses", "shop-job")
        self.assertEqual(self.window().returncode, 0, self.said())


class CutOff(Window):
    def start(self):
        self.put("slow-apt")
        p = subprocess.Popen(["bash", str(ROOT / "host" / "maintenance.sh"), "docker"], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        self.addCleanup(p.wait)
        self.addCleanup(lambda: p.poll() is None and os.killpg(p.pid, signal.SIGKILL))
        for _ in range(400):
            if self.calls("apt install"):
                return p
            time.sleep(0.02)
        self.fail("apt was never asked")

    def test_told_to_stop_it_starts_the_timers(self):
        p = self.start()
        os.killpg(p.pid, signal.SIGTERM)
        self.assertEqual(p.wait(timeout=20), 143)
        self.assertEqual(self.timers(), TIMERS)

    def test_killed_the_unit_or_the_next_window_starts_them(self):
        for again in (("resume",), ("docker",)):
            p = self.start()
            os.killpg(p.pid, signal.SIGKILL)
            p.wait(timeout=20)
            self.assertEqual(self.timers(), ["paas-maintenance.timer"])
            (self.stub / "slow-apt").unlink()
            if again == ("docker",):                           # somebody started one of them by hand
                self.put("timers", "paas-maintenance.timer\npaas-backup.timer\n")
            (self.stub / "calls").unlink()
            self.assertEqual(self.window(*again).returncode, 0)
            self.assertEqual(self.timers(), TIMERS, again)
            self.put("version", "29.1\n")
        unit = (ROOT / "host" / "systemd" / "paas-maintenance.service").read_text()
        self.assertRegex(unit, r"(?m)^ExecStopPost=\S+/host/maintenance\.sh resume$")


class Asked(unittest.TestCase):
    def test_nobody_asks_is_active_of_a_unit_that_runs_once(self):
        """It says no while the unit runs: `systemctl show -p ActiveState` says "activating"."""
        once = {f.name.removesuffix(".service") for f in (ROOT / "host" / "systemd").glob("*.service") if "Type=oneshot" in f.read_text()} - {"paas-boot"}
        self.assertIn("paas-reconcile", once)
        bad = []
        for d in ("host", "poc", "pctl", "tests", "tools"):
            for f in (ROOT / d).rglob("*"):
                if f.suffix in (".sh", ".py") and f != Path(__file__).resolve():
                    bad += [f"{f.relative_to(ROOT)}: {m[0][:120]}" for m in re.finditer(r"is-active[^\n;|&)]*", f.read_text())
                            if once & set(re.findall(r"(paas-[a-z-]+)(?:\.service)?(?![\w.-])", m[0]))]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
