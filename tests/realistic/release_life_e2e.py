#!/usr/bin/env python3
"""The commands a person types around a release, on an installed server (R14-117, R14-119).

    sudo python3 tests/realistic/release_life_e2e.py

An app of its own with one environment and the image of an app that runs here. The reconcile job is paused meanwhile, so that
only these commands deploy; it, the risk gate and the state repository are put back at the end.

  reads_git     right after a push `pctl plan` names the commit it does not show, and `pctl deploy` deploys that commit
  canary        started, named by the plan, taken back with a reason that `pctl explain` gives
  promoted      the same release again, promoted by hand
  approval      above the risk gate it waits; the short id that `pctl status` prints approves it
  goes_on       a deploy that is killed inside its release command: the command goes on by itself, and the next deploy waits for it and is live
  cut_off       Ctrl-C in the middle of the command: held, and explain says what to do
  rerun         the command runs again, and the release is live
  done          cut off once more, and called complete: the release is live without another run
  job           a scheduled job, run by hand, with its output and its history
  agent         a rollback that an AI client asked for happens once a person confirms it, and once only
  switched_off  `enabled = false`: neither the plan nor a deploy by hand starts it
  unreadable    a file that cannot be read is in the plan as an error, and what serves goes on

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

APP, ENV, CHECKS = "lifeapp", "production", 12
TAKEN = ("image", "user", "healthcheck")               # and where it writes, if it says so: nginx does not start without its cache
CONF = Path("/etc/paas/platform.toml")
check, ctl = ci.check, ci.ctl
HEAD = 'name = "{app}"\nroute_service = "web"\nport = {port}\nhealth_path = "{path}"\n\n[defaults]\nmemory = "96m"\ncpus = 0.5\n\n'


def a_service(ctx) -> dict:
    """The service of a running app whose image this test uses as well."""
    for app, env in pctl.all_active(ctx):
        spec = pctl.stored_spec(ctx, app, env, ctx.active(app, env)["release"]) or {}
        svc = (spec.get("compose") or {}).get("services", {}).get((spec.get("meta") or {}).get("route_service")) or {}
        if svc.get("healthcheck") and svc.get("user") and not spec["meta"].get("bindings"):
            return {**{k: svc[k] for k in (*TAKEN, "tmpfs") if k in svc}, "environment": svc.get("environment") or {},
                    "port": spec["meta"]["port"], "path": spec["meta"]["health_path"]}
    raise RuntimeError("no app runs here whose image could be used")


class Life:
    def __init__(self, ctx):
        self.ctx, self.like, self.n = ctx, a_service(ctx), 0
        self.run = pctl.iso()                      # a release command that finished for a release is not run again, also not by the next run of this test

    def push(self, env: str = "", rest: str = "", toml: str | None = None, hosts: int = 1) -> str:
        """Another release of the app, committed; the commit's first twelve characters."""
        self.n += 1

        def write(repo: Path) -> None:
            d = repo / "apps" / APP
            d.mkdir(parents=True, exist_ok=True)
            web = {k: self.like[k] for k in (*TAKEN, "tmpfs") if k in self.like}
            (d / "compose.yaml").write_text(json.dumps({"services": {"web": {**web, "environment": {**self.like["environment"], "LIFE": str(self.n), "RUN": self.run}}}}))
            names = json.dumps([f"{APP}{i or ''}.{self.ctx.p['domain']}" for i in range(hosts)])
            (d / "paas.toml").write_text(toml or HEAD.format(app=APP, port=self.like["port"], path=self.like["path"])
                                         + f'[env.{ENV}]\nhosts = {names}\n{env}\n{rest}\n[migration]\nkind = "none"\n')
        ci.commit(self.ctx, f"{APP}: release {self.n}", write)
        return pctl.git(self.ctx, "ls-remote", self.ctx.p["repo_url"], f"refs/heads/{self.ctx.p['repo_branch']}").stdout[:12]

    def plan(self) -> dict:
        got = json.loads(subprocess.run(["pctl", "--json", "plan", APP], capture_output=True, text=True, timeout=120).stdout)
        return {**(got["items"] or [{}])[0], "said": got.get("note")}

    def deploy(self) -> tuple[int, str]:
        return ctl("deploy", APP, ENV)

    def serves(self) -> str:
        return (self.ctx.active(APP, ENV) or {}).get("release") or ""

    def runs(self) -> str:
        """LIFE of the container that serves: which push it is of."""
        ids = subprocess.run(["docker", "ps", "-q", "--filter", f"label=paas.app={APP}", "--filter", f"label=paas.release={self.serves()}"],
                             capture_output=True, text=True, timeout=30).stdout.split()
        r = subprocess.run(["docker", "exec", ids[0], "printenv", "LIFE"], capture_output=True, text=True, timeout=30) if ids else None
        return r.stdout.strip() if r else ""

    def deploy_ended(self, by: int) -> bool:
        """A deploy that gets this signal, with all that it started, while its release command runs."""
        p = subprocess.Popen(["pctl", "deploy", APP, ENV], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        end = time.time() + 60
        while time.time() < end and p.poll() is None:
            names = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=30).stdout
            if f"paas-release-{APP}-" in names:
                os.killpg(p.pid, by)
                p.wait(60)
                return True
            time.sleep(0.2)
        return False


def first(a: Life) -> None:
    a.push()
    rc0, said0 = a.deploy()
    before = a.serves()
    head = a.push()
    plan = a.plan()
    rc, said = a.deploy()
    after = a.plan()
    check("reads_git", rc0 == rc == 0 and head in str(plan["said"]) and plan["action"] == "none" and a.serves() != before and a.runs() == str(a.n)
          and after["said"] is None and after["action"] == "none", first=said0[-600:], plan=plan, said=said[-600:], after=after)


def canary(a: Life) -> None:
    before = a.serves()
    a.push('strategy = "canary"\ncanary_steps = [50]\ncanary_step_seconds = 900')
    rc, said = a.deploy()
    plan = a.plan()
    back = ctl("canary", "abort", APP, ENV, "--reason", "a rehearsal of going back")
    why = ctl("explain", APP, ENV)[1]
    check("canary", rc == 0 and '"canary"' in said and plan.get("note") == "its canary is running" and back[0] == 0 and a.serves() == before
          and "Its canary was taken back" in why and "a rehearsal of going back" in why, said=said[-600:], plan=plan, back=back, why=why[-900:])
    again = a.deploy()
    forward = ctl("canary", "promote", APP, ENV)
    status = ctl("status")[1]
    check("promoted", again[0] == forward[0] == 0 and a.runs() == str(a.n) and "failed at canary" not in status, again=again, forward=forward, status=status[-900:])


def approval(a: Life) -> None:
    before, was = a.serves(), re.search(r"^auto_apply_max_risk\s*=\s*(\d+)", CONF.read_text(), re.M)
    ctl("config", "set", "auto_apply_max_risk=1")
    a.push(hosts=2)
    asked, plan = a.deploy(), a.plan()
    line = next((x for x in ctl("status")[1].splitlines() if x.startswith(f"{APP}/")), "")
    short = (re.search(r"awaiting approval: ([0-9a-f]{12})\]", line) or ["", ""])[1]
    held = a.serves() == before
    said = ctl("approve", APP, ENV, short) if short else (1, "status names no release that waits")
    rc = a.deploy()[0]
    ctl("config", "set", f"auto_apply_max_risk={was[1] if was else 4}")
    check("approval", held and "awaiting-approval" in asked[1] and plan.get("note") == "waits for approval" and said[0] == rc == 0 and a.serves().startswith(short or "-"),
          asked=asked, plan=plan, line=line, said=said)


def release_command(a: Life) -> None:
    a.push(rest='[release]\ncommand = ["sleep", "6"]\ntimeout = 60\n', hosts=2)
    killed, rc = a.deploy_ended(signal.SIGKILL), a.deploy()
    ledger = ctl("release-step", "status", APP, ENV)[1]
    check("goes_on", killed and rc[0] == 0 and a.runs() == str(a.n) and re.search(rf"{a.serves()[:12]}\s+done", ledger) is not None, killed=killed, deploy=rc, ledger=ledger)
    before = a.serves()
    a.push(rest='[release]\ncommand = ["sleep", "7"]\ntimeout = 60\n', hosts=2)
    stopped = a.deploy_ended(signal.SIGINT)
    held, why = a.deploy(), ctl("explain", APP, ENV)[1]
    check("cut_off", stopped and held[0] == 1 and "held because of its release command" in held[1] and re.search("release command was (cut off|stopped part way)", why)
          and f"pctl release-step rerun {APP} {ENV}" in why and a.serves() == before, stopped=stopped, held=held, why=why[-1200:])
    said, rc = ctl("release-step", "rerun", APP, ENV), a.deploy()
    ledger = ctl("release-step", "status", APP, ENV)[1]
    check("rerun", said[0] == rc[0] == 0 and a.runs() == str(a.n) and re.search(rf"{a.serves()[:12]}\s+done", ledger) is not None, said=said, deploy=rc, ledger=ledger)
    a.push(rest='[release]\ncommand = ["sleep", "8"]\ntimeout = 60\n\n[jobs.tidy]\nschedule = "17 3 * * *"\ncommand = ["printenv", "LIFE"]\n', hosts=2)
    stopped, held = a.deploy_ended(signal.SIGINT), a.deploy()
    said, began = ctl("release-step", "done", APP, ENV), time.time()
    rc = a.deploy()
    ledger = ctl("release-step", "status", APP, ENV)[1]
    check("done", stopped and held[0] == 1 and said[0] == rc[0] == 0 and a.runs() == str(a.n)
          and re.search(rf"{a.serves()[:12]}\s+resolved-done", ledger) is not None, stopped=stopped, held=held, said=said, deploy=rc, seconds=time.time() - began, ledger=ledger)


def job(a: Life) -> None:
    ran = ctl("jobs", "run", APP, ENV, "tidy")
    past = json.loads(subprocess.run(["pctl", "--json", "jobs", "history", APP, ENV, "tidy"], capture_output=True, text=True, timeout=60).stdout or "[]")
    check("job", ran[0] == 0 and str(a.n) in ran[1].split() and [x["result"] for x in past][-1:] == ["ok"], ran=ran, past=past)


def agent(a: Life) -> None:
    now, was = a.serves(), a.ctx.active(APP, ENV)["previous"]
    calls = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
             {"jsonrpc": "2.0", "method": "notifications/initialized"},
             {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rollback", "arguments": {"app": APP, "env": ENV, "confirm": f"{APP}/{ENV}"}}}]
    r = subprocess.run(["pctl", "mcp"], input="".join(json.dumps(c) + "\n" for c in calls), capture_output=True, text=True, timeout=120,
                       env={**os.environ, "PAAS_MCP_ALLOW_MUTATIONS": "1"})
    asked = json.loads(json.loads(r.stdout.splitlines()[-1])["result"]["content"][0]["text"])
    waits, listed = a.serves() == now, ctl("actions")[1]
    yes, again = ctl("confirm", asked["id"]), ctl("confirm", asked["id"])
    check("agent", asked["status"] == "awaiting-human-confirmation" and waits and asked["id"] in listed and yes[0] == 0 and a.serves() == was and again[0] == 1,
          asked=asked, listed=listed, yes=yes, again=again)
    ctl("resume", APP, ENV)
    a.deploy()


def ends(a: Life) -> None:
    before = a.serves()
    a.push("enabled = false")
    rc, plan = a.deploy(), a.plan()
    check("switched_off", rc[0] == 1 and "is switched off in Git" in rc[1] and plan["action"] == "none" and a.serves() == before, deploy=rc, plan=plan)
    a.push(toml=f'name = "{APP}"\nname = "{APP}"\n')
    rc, plan = a.deploy(), a.plan()
    check("unreadable", rc[0] == 1 and "not valid TOML" in rc[1] and plan.get("action") == "error" and "not valid TOML" in plan["error"] and bool(a.runs())
          and a.serves() == before, deploy=rc, plan=plan)


def away(ctx) -> None:
    ci.commit(ctx, "the test's app goes", lambda repo: shutil.rmtree(repo / "apps" / APP, ignore_errors=True))
    ctl("destroy", APP, ENV, "--purge-volumes", "--yes")


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx, conf = pctl.Ctx(), CONF.read_text()
    if (pctl.read_json(ctx.state / "automation.json", {}) or {}).get("paused", {}).get("reconcile"):
        print("the reconcile job is paused here: this test pauses and resumes it itself", file=sys.stderr)
        return 2
    ctl("automation", "pause", "reconcile", "--reason", "release_life_e2e.py")
    try:
        a = Life(ctx)
        for part in (first, canary, approval, release_command, job, agent, ends):
            part(a)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        if CONF.read_text() != conf:
            CONF.write_text(conf)
        away(ctx)
        ctl("automation", "resume", "reconcile")
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"the commands around a release: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
