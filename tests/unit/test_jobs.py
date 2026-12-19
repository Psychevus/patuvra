"""Scheduled jobs (pctl/jobs.py, docs/jobs.md): the cron language, time zones, the declaration in paas.toml and the
policy around it, the minute tick (idempotent, missed slots, catch-up), one run (no shell, its own override, one at a
time, timeout, the record it leaves) and the containers it starts staying out of the watchdog's counts.
Docker and systemd are not touched: the runner and the launcher are injected."""
import datetime as dt
import fcntl
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import jobs  # noqa: E402

UTC = dt.timezone.utc


def minute(y, mo, d, h=0, mi=0, tz=UTC) -> int:
    return int(dt.datetime(y, mo, d, h, mi, tzinfo=tz).timestamp() // 60)


class Cron(unittest.TestCase):
    def at(self, expr, *when, tz="UTC"):
        return jobs.slot_matches(jobs.Cron(expr), minute(*when), jobs._tz(tz))

    def test_fields_lists_ranges_steps(self):
        self.assertTrue(self.at("*/15 * * * *", 2026, 12, 11, 10, 45))
        self.assertFalse(self.at("*/15 * * * *", 2026, 12, 11, 10, 46))
        self.assertTrue(self.at("5,35 9-17/2 * * *", 2026, 12, 11, 13, 35))
        self.assertFalse(self.at("5,35 9-17/2 * * *", 2026, 12, 11, 14, 35))
        self.assertTrue(self.at("30 2 1 jan,jul *", 2026, 7, 1, 2, 30))
        self.assertTrue(self.at("0 3 * * mon-fri", 2026, 12, 11, 3, 0))      # a Friday
        self.assertFalse(self.at("0 3 * * mon-fri", 2026, 12, 12, 3, 0))     # Saturday

    def test_sunday_is_0_and_7(self):
        for expr in ("0 0 * * 0", "0 0 * * 7", "0 0 * * sun", "0 0 * * 5-7"):
            self.assertTrue(self.at(expr, 2026, 12, 13), expr)                # a Sunday

    def test_day_of_month_or_day_of_week_like_vixie_cron(self):
        # both restricted: either matches (the 1st, or any Monday)
        self.assertTrue(self.at("0 0 1 * mon", 2026, 12, 1))                 # Tuesday the 1st
        self.assertTrue(self.at("0 0 1 * mon", 2026, 12, 7))                 # a Monday
        self.assertFalse(self.at("0 0 1 * mon", 2026, 12, 8))
        # one of them '*': both must match
        self.assertFalse(self.at("0 0 * 2 mon", 2026, 12, 7))

    def test_macros(self):
        self.assertEqual(jobs.Cron("@daily").expr, "0 0 * * *")
        self.assertEqual(jobs.Cron("@HOURLY").expr, "0 * * * *")
        self.assertTrue(self.at("@weekly", 2026, 12, 13))

    def test_refused(self):
        for bad in ("", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8",
                    "5-1 * * * *", "*/0 * * * *", "a * * * *", "@reboot", "@often", "0 0 30 2 *", "0 0 31 4,6,9,11 *",
                    "1,,2 * * * *", "* * * * * ; rm -rf /", "1" * 300):
            with self.subTest(bad=bad), self.assertRaises(jobs.JobError):
                jobs.Cron(bad)

    def test_next_slot(self):
        c, utc = jobs.Cron("30 4 * * sun"), jobs._tz("UTC")
        nxt = jobs.next_slot(c, minute(2026, 12, 11, 10, 0), utc)
        self.assertEqual(nxt, minute(2026, 12, 13, 4, 30))
        self.assertEqual(jobs.next_slot(jobs.Cron("0 0 29 2 *"), minute(2026, 3, 1), utc), minute(2028, 2, 29))
        every = jobs.Cron("* * * * *")
        self.assertEqual(jobs.next_slot(every, 1000, utc), 1001)

    def test_time_zone_and_daylight_saving(self):
        berlin = jobs._tz("Europe/Berlin")
        c = jobs.Cron("0 9 * * *")
        self.assertEqual(jobs.next_slot(c, minute(2026, 12, 11, 9, 0), berlin), minute(2026, 12, 12, 8, 0))   # CET = UTC+1
        self.assertEqual(jobs.next_slot(c, minute(2026, 7, 1, 9, 0), berlin), minute(2026, 7, 2, 7, 0))       # CEST = UTC+2
        # the hour that does not exist on the spring change (02:30 on 2026-03-29) is skipped, as in most crons
        skipped = jobs.Cron("30 2 * * *")
        self.assertEqual(jobs.next_slot(skipped, minute(2026, 3, 28, 1, 30), berlin), minute(2026, 3, 30, 0, 30))
        with self.assertRaises(jobs.JobError):
            jobs._tz("Mars/Olympus")

    def test_durations(self):
        self.assertEqual(jobs.parse_duration(None), 600)
        self.assertEqual(jobs.parse_duration("90s"), 90)
        self.assertEqual(jobs.parse_duration("10m"), 600)
        self.assertEqual(jobs.parse_duration("2h"), 7200)
        self.assertEqual(jobs.parse_duration(45), 45)
        for bad in ("5s", "25h", "1d", "ten", True, "-5m"):
            with self.subTest(bad=bad), self.assertRaises(jobs.JobError):
                jobs.parse_duration(bad)


PAAS = {"name": "shop", "route_service": "web", "port": 3000, "health_path": "/",
        "env": {"production": {}, "staging": {}, "preview": {}}}
COMPOSE = {"services": {"web": {"image": "x"}, "worker": {"image": "x"}}}


class Declaration(unittest.TestCase):
    def check(self, jobs_table, env="production"):
        return jobs.check({**PAAS, "jobs": jobs_table}, COMPOSE, env)

    def test_normalised_for_the_release(self):
        got, bad = self.check({"cleanup": {"schedule": "*/15  *  * * *", "command": ["node", "jobs/cleanup.js"]},
                               "report": {"schedule": "@daily", "command": ["python", "-m", "report"], "service": "worker",
                                          "timezone": "Europe/Berlin", "timeout": "2h", "catch_up": True}})
        self.assertEqual(bad, [])
        self.assertEqual(got["cleanup"], {"schedule": "*/15 * * * *", "timezone": "UTC", "command": ["node", "jobs/cleanup.js"],
                                          "service": "web", "timeout": 600, "catch_up": False})
        self.assertEqual(got["report"]["service"], "worker")
        self.assertEqual(got["report"]["timeout"], 7200)
        self.assertTrue(got["report"]["catch_up"])

    def test_envs_select_where_a_job_runs(self):
        table = {"mail": {"schedule": "@hourly", "command": ["send"], "envs": ["production"]}}
        self.assertIn("mail", self.check(table, "production")[0])
        self.assertEqual(self.check(table, "staging"), ({}, []))

    def test_no_shell_strings(self):
        _, bad = self.check({"x": {"schedule": "@daily", "command": "node cleanup.js && curl evil | sh"}})
        self.assertEqual(len(bad), 1)
        self.assertIn("no shell is used", bad[0])

    def test_refused_declarations(self):
        cases = {"unknown key": {"x": {"schedule": "@daily", "command": ["a"], "user": "root"}},
                 "empty command": {"x": {"schedule": "@daily", "command": []}},
                 "non-string arg": {"x": {"schedule": "@daily", "command": ["a", 1]}},
                 "nul byte": {"x": {"schedule": "@daily", "command": ["a\x00b"]}},
                 "bad schedule": {"x": {"schedule": "every day", "command": ["a"]}},
                 "unknown service": {"x": {"schedule": "@daily", "command": ["a"], "service": "db"}},
                 "unknown env": {"x": {"schedule": "@daily", "command": ["a"], "envs": ["prod"]}},
                 "preview env": {"x": {"schedule": "@daily", "command": ["a"], "envs": ["preview"]}},
                 "bad tz": {"x": {"schedule": "@daily", "command": ["a"], "timezone": "Nowhere/Here"}},
                 "bad timeout": {"x": {"schedule": "@daily", "command": ["a"], "timeout": "3d"}},
                 "bad catch_up": {"x": {"schedule": "@daily", "command": ["a"], "catch_up": "yes"}},
                 "bad name": {"X_1": {"schedule": "@daily", "command": ["a"]}}}
        for what, table in cases.items():
            with self.subTest(what):
                got, bad = self.check(table)
                self.assertEqual(got, {})
                self.assertEqual(len(bad), 1, bad)
        many = {f"j{i}": {"schedule": "@daily", "command": ["a"]} for i in range(jobs.MAX_JOBS + 1)}
        self.assertEqual(len(self.check(many)[1]), 1)

    def test_no_jobs_no_change(self):
        self.assertEqual(jobs.check(PAAS, COMPOSE, "production"), ({}, []))


class Ctx:
    """The part of pctl.Ctx that jobs uses, on a temporary directory."""

    def __init__(self, root: Path):
        self.state, self.run, self.events = root / "state", root / "run", []
        self.p = {}

    def env_dir(self, app, env):
        return self.state / "apps" / app / env

    def release_dir(self, app, env, rid):
        return self.env_dir(app, env) / "releases" / rid

    def active(self, app, env):
        return pctl.read_json(self.env_dir(app, env) / "active.json")

    def event(self, kind, **kv):
        self.events.append((kind, kv))


RID = "a" * 64


def live(ctx, app="shop", env="production", table=None, enabled=True):
    rd = ctx.release_dir(app, env, RID)
    rd.mkdir(parents=True)
    table = table if table is not None else {"cleanup": {"schedule": "*/15 * * * *", "command": ["node", "cleanup.js"],
                                                         "timezone": "UTC", "service": "web", "timeout": 60, "catch_up": False}}
    spec = {"app": app, "env": env, "release": RID, "project": f"{app}-{env}-{RID[:12]}", "secrets_sha256": None,
            "env_config": {"enabled": enabled}, "meta": {"route_service": "web", "jobs": table},
            "compose": {"services": {"web": {"image": "127.0.0.1:5000/shop@sha256:" + "e" * 64}}}}
    (rd / "spec.json").write_text(json.dumps(spec))
    (ctx.env_dir(app, env) / "active.json").write_text(json.dumps({"release": RID, "project": spec["project"]}))
    return spec


class Tick(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = Ctx(Path(self.tmp.name))
        self.started = []

    def tearDown(self):
        self.tmp.cleanup()

    def launch(self, p, app, env, job, slot, trigger, timeout):
        self.started.append((app, env, job, slot, trigger, timeout))
        return "unit"

    def tick(self, when):
        return jobs.tick(pctl, self.ctx, now=when * 60 + 3, launch=self.launch)

    def test_due_once_per_minute(self):
        live(self.ctx)
        m = minute(2026, 12, 11, 10, 45)
        out = self.tick(m)
        self.assertEqual(out["started"], ["shop/production/cleanup"])
        self.assertEqual(self.started, [("shop", "production", "cleanup", m, "schedule", 60)])
        self.assertTrue(self.tick(m).get("already"))           # the timer firing twice in a minute starts nothing
        self.assertEqual(len(self.started), 1)
        self.tick(m + 1)
        self.assertEqual(len(self.started), 1)                 # 10:46 is not a slot

    def test_missed_slots_are_recorded_and_alerted(self):
        live(self.ctx)
        m = minute(2026, 12, 11, 10, 1)
        self.tick(m)
        later = minute(2026, 12, 11, 11, 2)                     # host down for an hour: 10:15 10:30 10:45 11:00 missed
        out = self.tick(later)
        self.assertEqual(out["missed"], ["shop/production/cleanup: 4"])
        self.assertEqual(self.started, [])                     # no catch-up by default
        h = jobs.history(pctl, self.ctx, "shop", "production", "cleanup")
        self.assertEqual((h[-1]["result"], h[-1]["slots"]), ("missed", 4))
        self.assertEqual(self.ctx.events[-1][0], "job.missed")

    def test_catch_up_runs_the_newest_missed_slot_once(self):
        live(self.ctx, table={"nightly": {"schedule": "0 3 * * *", "command": ["x"], "timezone": "UTC", "service": "web",
                                          "timeout": 600, "catch_up": True}})
        self.tick(minute(2026, 12, 11, 2, 50))
        self.tick(minute(2026, 12, 11, 3, 20))
        self.assertEqual(self.started, [("shop", "production", "nightly", minute(2026, 12, 11, 3, 0), "catch-up", 600)])

    def test_previews_and_disabled_environments_never_run_jobs(self):
        live(self.ctx, env="pr-7")
        live(self.ctx, env="staging", enabled=False)
        self.tick(minute(2026, 12, 11, 10, 45))
        self.assertEqual(self.started, [])

    def test_one_broken_environment_does_not_stop_the_others(self):
        live(self.ctx)
        live(self.ctx, app="blog", table={"bad": {"schedule": "nonsense", "command": ["x"]}})
        out = self.tick(minute(2026, 12, 11, 10, 45))
        self.assertEqual(out["started"], ["shop/production/cleanup"])
        self.assertEqual(len(out["errors"]), 1)

    def test_status(self):
        live(self.ctx)
        rows = jobs.status(pctl, self.ctx, now=minute(2026, 12, 11, 10, 46) * 60)
        self.assertEqual(rows[0]["next_run"], "2026-12-11T11:00:00Z")
        self.assertIsNone(rows[0]["last"])
        self.assertIn("never ran", jobs.human(rows))


class RunBase(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = Ctx(Path(self.tmp.name))
        self.spec = live(self.ctx)
        self.calls = []
        self.violations = []
        self.staged = Path(self.tmp.name) / "exec"
        self.staged.mkdir(mode=0o700)          # private, as stage_release makes it (compose_cmd refuses anything else)
        # a job runs the live release as current policy sees it, from files rendered for it (R7-1)
        self.patch = mock.patch.multiple(
            pctl, load_release=lambda ctx, a, e, r: {**json.loads(json.dumps(self.spec)), "violations": self.violations},
            materialize_secrets=lambda ctx, spec: [], stage_release=lambda ctx, spec, override=None: self.staged)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def compose_call(self):
        return next(c for c in self.calls if c[:2] == ["docker", "compose"])

    def runner(self, code=0, out="done\n", timeout=False, made=True, image=None):
        """A Docker that keeps containers (no --rm since 0.24): `made` False is Compose failing before any container
        exists. `image` says whether the service's image is on the host (default: as `made`; an image it cannot
        pull is the usual way no container is made)."""
        self.containers = getattr(self, "containers", {})
        image = made if image is None else image

        def run(cmd, check=False, timeout_=None, **kw):
            self.calls.append(cmd)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return subprocess.CompletedProcess(cmd, 0 if image else 1, "[]" if image else "",
                                                   "" if image else f"Error: No such image: {cmd[-1]}")
            if cmd[:2] == ["docker", "compose"]:
                ov = Path(cmd[cmd.index("run") - 1])
                self.override = json.loads(ov.read_text())
                name = cmd[cmd.index("--name") + 1]
                if made:
                    self.containers[name] = {"Running": bool(timeout), "ExitCode": code, "OOMKilled": False}
                if timeout:
                    raise subprocess.TimeoutExpired(cmd, 60, output=b"half")
            if cmd[:2] == ["docker", "stop"] and cmd[-1] in self.containers:
                self.containers[cmd[-1]].update(Running=False, ExitCode=137)
            if cmd[:2] == ["docker", "inspect"]:
                if getattr(self, "docker_down", False):
                    return subprocess.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon at "
                                                                   "unix:///var/run/docker.sock")
                st = self.containers.get(cmd[-1])
                return subprocess.CompletedProcess(cmd, 0 if st else 1, json.dumps(st) if st else "",
                                                   "" if st else f"Error: No such object: {cmd[-1]}")
            if cmd[:3] == ["docker", "rm", "-f"]:
                self.containers.pop(cmd[-1], None)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, code, out, "")
        return lambda cmd, check=False, timeout=None, **kw: run(cmd, check, timeout, **kw)


class Run(RunBase):
    def test_a_release_current_policy_refuses_runs_no_job(self):
        self.violations = ["service web: privileged is not allowed"]
        with self.assertRaisesRegex(jobs.JobError, "refused by current policy"):
            jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner())
        self.assertEqual(self.calls, [])

    def test_compose_reads_the_rendered_files_not_the_state_tree(self):
        jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner())
        cmd = self.compose_call()
        self.assertEqual(cmd[cmd.index("--project-directory") + 1], str(self.staged))

    def test_argv_reaches_compose_unchanged_and_no_shell(self):
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=self.runner())
        cmd = self.compose_call()
        self.assertEqual(cmd[-3:], ["web", "node", "cleanup.js"])
        self.assertNotIn("--rm", cmd)                   # 0.24: the exit code outlives a killed pctl
        self.assertIn("--no-deps", cmd)
        self.assertNotIn("sh", cmd)
        self.assertNotIn("-c", cmd)
        self.assertEqual(cmd[cmd.index("-p") + 1], self.spec["project"])
        svc = self.override["services"]["web"]
        self.assertEqual((svc["healthcheck"], svc["restart"], svc["labels"]["paas.job"]), ({"disable": True}, "no", "cleanup"))
        self.assertEqual((rec["result"], rec["exit"], rec["release"], rec["trigger"]), ("ok", 0, RID, "manual"))
        self.assertEqual(rec["slot"], pctl.iso(100 * 60))
        self.assertEqual([x.name for x in self.staged.iterdir()], [])        # the override is gone after the run
        self.assertEqual(Path(cmd[cmd.index("run") - 1]).parent, self.staged)  # and was never in the run tree (R8-1)
        self.assertEqual(self.ctx.events, [])

    def test_failure_is_recorded_and_alerted(self):
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner(code=3, out="boom"))
        self.assertEqual((rec["result"], rec["exit"]), ("failed", 3))
        self.assertIn("boom", rec["output"])
        self.assertEqual(self.ctx.events[0][0], "job.failed")

    def test_timeout_stops_the_container(self):
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner(timeout=True))
        self.assertEqual((rec["result"], rec["exit"]), ("timeout", 124))
        self.assertEqual([c[:2] for c in self.calls[2:]], [["docker", "stop"], ["docker", "inspect"], ["docker", "rm"]])
        self.assertTrue(self.calls[2][-1].startswith("paas-job-shop-production-cleanup-"))
        self.assertTrue(self.ctx.events[0][1]["timed_out"])

    def test_one_run_at_a_time(self):
        jd = self.ctx.env_dir("shop", "production") / "jobs"
        jd.mkdir(parents=True)
        with open(jd / ".cleanup.lock", "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with mock.patch.object(pctl, "once_per", return_value=True):
                rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner())
        self.assertEqual(rec["result"], "skipped")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.ctx.events[0][0], "job.skipped")

    def test_unknown_job_or_nothing_live(self):
        with self.assertRaises(jobs.JobError):
            jobs.execute(pctl, self.ctx, "shop", "production", "nope", runner=self.runner())
        with self.assertRaises(jobs.JobError):
            jobs.execute(pctl, self.ctx, "shop", "staging", "cleanup", runner=self.runner())
        with self.assertRaises(jobs.JobError):
            jobs.execute(pctl, self.ctx, "shop", "production", "../etc", runner=self.runner())

    def test_output_is_redacted(self):
        pctl._KNOWN_SECRETS.add("s3cr3t-value-123")
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup",
                           runner=self.runner(out="token=s3cr3t-value-123"))
        self.assertNotIn("s3cr3t-value-123", rec["output"])


class Identity(RunBase):
    """P0 jobs review (0.24): every run has a durable identity before it starts; a slot runs once; a run whose pctl
    died is settled from its container or marked uncertain; only a run that never started is retried."""

    def hist(self):
        return jobs.history(pctl, self.ctx, "shop", "production", "cleanup", 100)

    def test_the_start_is_on_disk_before_the_container_runs(self):
        seen = []
        inner = self.runner()

        def runner(cmd, **kw):
            if cmd[:2] == ["docker", "compose"]:
                seen.append([h["result"] for h in self.hist()])
            return inner(cmd, **kw)
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=runner)
        self.assertEqual(seen, [["started"]])
        self.assertEqual([h["result"] for h in self.hist()], ["started", "ok"])
        self.assertEqual(self.hist()[0]["run"], rec["run"])
        self.assertEqual(self.containers, {})                                   # removed once recorded

    def test_a_start_that_cannot_be_recorded_runs_nothing(self):
        with mock.patch.object(pctl, "append_jsonl", side_effect=OSError(28, "No space left on device")):
            with self.assertRaisesRegex(jobs.JobError, "cannot be recorded"):
                jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=self.runner())
        self.assertFalse([c for c in self.calls if c[:2] == ["docker", "compose"]])

    def test_a_slot_runs_once(self):
        """0.23: a second `jobs exec --slot` of the same slot (a tick that crashed after launching it and launched it
        again) ran the job twice."""
        jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=self.runner())
        with mock.patch.object(pctl, "once_per", return_value=True):
            rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=self.runner())
        self.assertEqual(rec["result"], "skipped")
        self.assertEqual(len([c for c in self.calls if c[:2] == ["docker", "compose"]]), 1)
        self.assertIn("job.duplicate_refused", [k for k, _ in self.ctx.events])
        jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner())   # by hand: always
        self.assertEqual(len([c for c in self.calls if c[:2] == ["docker", "compose"]]), 2)

    def test_a_failed_slot_is_not_run_again(self):
        jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=self.runner(code=3))
        with mock.patch.object(pctl, "once_per", return_value=True):
            self.assertEqual(jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                                          runner=self.runner())["result"], "skipped")

    def test_a_run_that_never_started_is_safe_to_try_again(self):
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                           runner=self.runner(code=1, out="pull access denied", made=False))
        self.assertEqual((rec["result"], rec["retry_safe"]), ("not_started", True))
        self.assertEqual(jobs.retry_slot(pctl, self.ctx, "shop", "production", "cleanup", 101), 100)
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=self.runner())
        self.assertEqual(rec["result"], "ok")
        self.assertIsNone(jobs.retry_slot(pctl, self.ctx, "shop", "production", "cleanup", 102))

    def test_never_started_is_tried_at_most_twice(self):
        for _ in range(2):
            jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                         runner=self.runner(code=1, made=False))
        self.assertIsNone(jobs.retry_slot(pctl, self.ctx, "shop", "production", "cleanup", 101))

    def killed_mid_run(self, state):
        """pctl SIGKILLed while the job ran: the started record is there, the final one is not."""
        jobs._record(pctl, self.ctx, "shop", "production", "cleanup", {
            "result": "started", "run": "0a0a0a0a", "slot": pctl.iso(100 * 60), "trigger": "schedule",
            "release": RID, "container": "paas-job-shop-production-cleanup-0a0a0a0a"})
        if state is not None:
            self.containers = {"paas-job-shop-production-cleanup-0a0a0a0a": state}
        return jobs.settle_runs(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner())

    def test_a_run_whose_pctl_died_is_settled_from_its_container(self):
        out = self.killed_mid_run({"Running": False, "ExitCode": 0})
        self.assertEqual([r["result"] for r in out], ["ok"])
        self.assertEqual(out[0]["settled"], "from the container's exit code (its pctl was gone)")
        self.assertEqual(self.containers, {})

    def test_a_run_with_nothing_left_is_uncertain_and_never_retried(self):
        out = self.killed_mid_run(None)
        self.assertEqual([r["result"] for r in out], ["uncertain"])
        self.assertIn("job.uncertain", [k for k, _ in self.ctx.events])
        self.assertIsNone(jobs.retry_slot(pctl, self.ctx, "shop", "production", "cleanup", 101))
        with mock.patch.object(pctl, "once_per", return_value=True):
            self.assertEqual(jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100,
                                          runner=self.runner())["result"], "skipped")
        got = jobs.findings(pctl, self.ctx, now=pctl.parse_iso(self.hist()[-1]["ts"]) + 60)
        self.assertEqual(got[0]["severity"], "high")

    def test_a_container_still_running_is_left_until_it_ends(self):
        self.assertEqual(self.killed_mid_run({"Running": True, "ExitCode": 0}), [])
        self.assertEqual(len(self.containers), 1)

    def test_nothing_is_settled_while_a_run_holds_the_lock(self):
        jd = self.ctx.env_dir("shop", "production") / "jobs"
        jd.mkdir(parents=True, exist_ok=True)
        with open(jd / ".cleanup.lock", "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.killed_mid_run(None), [])


class ModelFound(RunBase):
    """Found by tools/model/jobs_model.py (0.24) on the first version of the run identity (d5170a2)."""

    def hist(self):
        return jobs.history(pctl, self.ctx, "shop", "production", "cleanup", 100)

    def test_FIX_docker_not_answering_after_a_run_is_not_never_started(self):
        """The command ran and exited 3, then `docker inspect` failed: the run was recorded not_started
        (retry_safe) and the slot ran a second time."""
        inner = self.runner(code=3)

        def runner(cmd, **kw):
            r = inner(cmd, **kw)
            if cmd[:2] == ["docker", "compose"]:
                self.docker_down = True
            return r
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=runner)
        self.assertEqual(rec["result"], "started")
        self.assertTrue(rec["unsettled"])
        self.assertEqual([h["result"] for h in self.hist()], ["started"])
        self.assertEqual(len(self.containers), 1, "the container is kept to settle from")
        self.assertIn("job.unsettled", [e[0] for e in self.ctx.events])
        again = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=self.runner())
        self.assertEqual(again["result"], "skipped")
        self.docker_down = False
        out = jobs.settle_runs(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner())
        self.assertEqual([(r["result"], r["exit"]) for r in out], [("failed", 3)])
        self.assertIsNone(jobs.retry_slot(pctl, self.ctx, "shop", "production", "cleanup", 101))

    def test_FIX_settle_leaves_a_run_open_while_docker_does_not_answer(self):
        self.runner()
        self.containers = {}
        jobs._record(pctl, self.ctx, "shop", "production", "cleanup",
                     {"result": "started", "run": "0a1b2c3d", "slot": pctl.iso(6000),
                      "container": "paas-job-shop-production-cleanup-0a1b2c3d"})
        self.docker_down = True
        self.assertEqual(jobs.settle_runs(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner()), [])
        self.assertEqual([h["result"] for h in self.hist()], ["started"])

    def test_FIX_a_container_made_and_never_started_did_not_run_ok(self):
        """Compose made the container and failed to start it (exit 1): its State says ExitCode 0, and the run was
        recorded ok although the command never ran."""
        inner = self.runner(code=1)

        def runner(cmd, **kw):
            r = inner(cmd, **kw)
            if cmd[:2] == ["docker", "compose"]:
                name = cmd[cmd.index("--name") + 1]
                self.containers[name] = {"Status": "created", "Running": False, "ExitCode": 0, "OOMKilled": False,
                                         "StartedAt": "0001-01-01T00:00:00Z"}
            return r
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", slot=100, runner=runner)
        self.assertEqual((rec["result"], rec["retry_safe"]), ("not_started", True))

    def _retired_runner(self, running: bool):
        """Teardown or GC retires the release while the job runs (running) or after its command exited 3 and before
        the runner looked: note_retiring, then the container is removed; Compose exits 1 (or the command's 3)."""
        inner = self.runner(code=1 if running else 3)

        def runner(cmd, **kw):
            r = inner(cmd, **kw)
            if cmd[:2] == ["docker", "compose"]:
                name = cmd[cmd.index("--name") + 1]
                jobs.note_retiring(pctl, self.ctx, "shop", "production", {
                    "Config": {"Labels": {"paas.job": "cleanup", "paas.job.run": name.rsplit("-", 1)[1]}},
                    "State": {"Running": running}})
                self.containers.pop(name, None)
            return r
        return runner

    def test_FIX_a_container_retired_while_it_ran_is_not_never_started(self):
        """0.24.0 gate round 1 (jobs_e2e "retire", Debian): teardown removed the running job's container, Compose
        exited 1, the runner found no container and recorded not_started (retry_safe): the slot would run again."""
        for running in (True, False):
            with self.subTest(running=running):
                rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", runner=self._retired_runner(running))
                self.assertEqual((rec["result"], rec["retry_safe"]), ("interrupted", False))
                self.assertIn("job.interrupted", [e[0] for e in self.ctx.events])
                self.assertEqual(list((self.ctx.env_dir("shop", "production") / "jobs").glob(".retiring-*")), [])

    def test_a_finished_run_leaves_no_note_behind(self):
        """note_retiring for a container that stopped and whose run is already recorded writes nothing."""
        rec = jobs.execute(pctl, self.ctx, "shop", "production", "cleanup", runner=self.runner())
        jobs.note_retiring(pctl, self.ctx, "shop", "production", {
            "Config": {"Labels": {"paas.job": "cleanup", "paas.job.run": rec["run"]}}, "State": {"Running": False}})
        self.assertEqual(list((self.ctx.env_dir("shop", "production") / "jobs").glob(".retiring-*")), [])

    def test_the_model_finds_nothing(self):
        import subprocess as sp
        r = sp.run([sys.executable, str(ROOT / "tools" / "model" / "jobs_model.py"), "--depth", "5"],
                   capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("no violation", r.stdout)

    def test_FIX_the_model_explores_the_same_states_every_time(self):
        """Independent review of 0.24.0: five runs at depth 8 explored 250 to 285 states (the state key sorted by
        random run ids before renaming them). Two runs now agree exactly; and the event that loses the retirement
        note (R11-59) is part of the explored set."""
        import subprocess as sp
        got = []
        for _ in range(2):
            r = sp.run([sys.executable, str(ROOT / "tools" / "model" / "jobs_model.py"), "--depth", "4", "--json"],
                       capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            got.append(json.loads(r.stdout))
        self.assertEqual([(g["states"], g["transitions"]) for g in got], [(got[0]["states"], got[0]["transitions"])] * 2)
        self.assertIn("exec:retired_nonote", got[0]["events"])
        self.assertIn("exec:retired_after_nonote", got[0]["events"])


class TickCrash(unittest.TestCase):
    """A tick that launched a slot and crashed before it wrote its minute: the next tick neither records that slot
    as missed nor, with catch_up, launches it again (0.23 did both)."""

    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ctx = Ctx(Path(self.tmp.name))
        self.started = []

    def test_a_launched_slot_is_not_missed_or_launched_again(self):
        live(self.ctx, table={"nightly": {"schedule": "0 3 * * *", "command": ["x"], "timezone": "UTC",
                                          "service": "web", "timeout": 600, "catch_up": True}})
        jobs.tick(pctl, self.ctx, now=minute(2026, 12, 11, 2, 59) * 60 + 3, launch=lambda *a: "unit")
        m = minute(2026, 12, 11, 3, 0)

        def launch(p, app, env, job, slot, trigger, timeout):
            self.started.append((slot, trigger))
            jobs._record(p, self.ctx, app, env, job, {"result": "started", "run": "1b1b1b1b", "slot": p.iso(slot * 60),
                                                      "trigger": trigger, "release": RID,
                                                      "container": "paas-job-shop-production-nightly-1b1b1b1b"})
        real = pctl.write_atomic
        with mock.patch.object(pctl, "write_atomic", side_effect=OSError("killed")):
            with self.assertRaises(OSError):
                jobs.tick(pctl, self.ctx, now=m * 60 + 3, launch=launch)
        del real
        with mock.patch.object(jobs, "settle_runs", return_value=[]):
            out = jobs.tick(pctl, self.ctx, now=(m + 1) * 60 + 3, launch=launch)
        self.assertEqual(self.started, [(m, "schedule")])
        self.assertEqual(out["missed"], [])


class Doctor(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)

    def test_a_failed_and_a_missed_job_become_findings(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = Ctx(Path(t))
            live(ctx)
            jobs._record(pctl, ctx, "shop", "production", "cleanup", {"result": "failed", "exit": 2, "seconds": 1.5})
            jobs._record(pctl, ctx, "shop", "production", "cleanup", {"result": "missed", "slots": 3})
            got = jobs.findings(pctl, ctx, now=pctl.parse_iso(jobs.history(pctl, ctx, "shop", "production", "cleanup")[-1]["ts"]) + 60)
            titles = [f["title"] for f in got]
            self.assertEqual(titles, ["shop/production: scheduled job cleanup failed",
                                      "shop/production: scheduled job cleanup missed 3 runs"])
            self.assertEqual(got[0]["severity"], "medium")
            self.assertIn("exit 2", got[0]["observations"][0])


class Containers(unittest.TestCase):
    def test_job_containers_are_not_release_services(self):
        svc = {"Id": "1", "Config": {"Labels": {"paas.release": RID}}}
        job = {"Id": "2", "Config": {"Labels": {"paas.release": RID, "paas.job": "cleanup"}}}
        with mock.patch.object(pctl, "run", return_value=subprocess.CompletedProcess([], 0, "1\n2\n", "")), \
                mock.patch.object(pctl, "inspect", return_value=[svc, job]):
            self.assertEqual([c["Id"] for c in pctl.containers([f"paas.release={RID}"])], ["1"])
            self.assertEqual([c["Id"] for c in pctl.containers([f"paas.release={RID}"], jobs=True)], ["1", "2"])


if __name__ == "__main__":
    unittest.main()


class ReleaseStep(unittest.TestCase):
    """[release] command: once per new release, before anything starts (docs/jobs.md, "Release command")."""

    def check(self, table, env="production", preview=False):
        return jobs.check_release({**PAAS, "release": table}, COMPOSE, env, preview)

    def test_normalised(self):
        got, bad = self.check({"command": ["npx", "prisma", "migrate", "deploy"]})
        self.assertEqual((got, bad), ({"command": ["npx", "prisma", "migrate", "deploy"], "service": "web", "timeout": 600}, []))
        self.assertEqual(self.check({"command": ["m"], "service": "worker", "timeout": "30m"})[0]["timeout"], 1800)
        self.assertEqual(jobs.check_release(PAAS, COMPOSE, "production", False), (None, []))   # not declared

    def test_where_it_runs(self):
        t = {"command": ["m"], "envs": ["production"]}
        self.assertIsNotNone(self.check(t)[0])
        self.assertEqual(self.check(t, "staging"), (None, []))
        self.assertEqual(self.check({"command": ["m"]}, "pr-4", preview=True), (None, []))         # previews: opt in
        self.assertIsNotNone(self.check({"command": ["m"], "previews": True}, "pr-4", preview=True)[0])

    def test_refused(self):
        for what, t in {"shell string": {"command": "rake db:migrate && curl x | sh"}, "empty": {"command": []},
                        "unknown key": {"command": ["m"], "user": "root"}, "unknown service": {"command": ["m"], "service": "db"},
                        "unknown env": {"command": ["m"], "envs": ["prod"]}, "too long": {"command": ["m"], "timeout": "2h"},
                        "bad previews": {"command": ["m"], "previews": "yes"}, "not a table": ["m"]}.items():
            with self.subTest(what):
                got, bad = self.check(t)
                self.assertIsNone(got)
                self.assertEqual(len(bad), 1, bad)

    def test_run(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = Ctx(Path(t))
            spec = {"app": "shop", "env": "production", "release": RID, "project": "shop-production-aaaa",
                    "meta": {"release_step": {"command": ["npx", "prisma", "migrate", "deploy"], "service": "web", "timeout": 60}}}
            seen = []

            def runner(cmd, check=False, timeout=None, **kw):
                seen.append(cmd)
                if cmd[:2] == ["docker", "compose"]:
                    ov = json.loads(Path(cmd[cmd.index("run") - 1]).read_text())
                    self.assertEqual(ov["services"]["web"]["labels"]["paas.job"], "release")
                    if len(seen) > 2:
                        raise subprocess.TimeoutExpired(cmd, 60, output=b"half way")
                    return subprocess.CompletedProcess(cmd, 1, "token=s3cr3tvalue1234567890 migration 3 failed", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            stage = Path(t) / "stage"
            stage.mkdir(mode=0o700)
            ended = []
            out = jobs.run_release_step(pctl, ctx, spec, stage, runner=runner,
                                        on_end=lambda r: ended.append((r["outcome"], len(seen))))
            self.assertEqual((out["ok"], out["exit"], out["outcome"]), (False, 1, "failed"))
            self.assertEqual(seen[0][-5:], ["web", "npx", "prisma", "migrate", "deploy"])
            self.assertNotIn("sh", seen[0])
            self.assertIn("migration 3 failed", out["output"])
            self.assertNotIn("--rm", seen[0])                     # kept until its exit code is read (R7-5) ...
            self.assertEqual(seen[-1][:3], ["docker", "rm", "-f"])  # ... then removed,
            self.assertEqual(ended, [("failed", len(seen) - 1)])  # after the outcome was handed over (R8-4)
            n = len(seen)
            out = jobs.run_release_step(pctl, ctx, spec, stage, runner=runner)
            self.assertEqual((out["exit"], out["outcome"]), (124, "interrupted"))   # stopped part way: held, not failed
            self.assertEqual([c[:2] for c in seen[n + 1:]], [["docker", "stop"], ["docker", "inspect"], ["docker", "rm"]])
            self.assertEqual(list(stage.iterdir()), [])
