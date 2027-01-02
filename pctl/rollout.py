"""One deploy, from the question whether it may to the record of what became of it (pctl.deploy).

The order of the effects is the whole of it, and each step below begins where the one before it left the server:

    admitted     nothing is changed yet; the release may be refused, wait for a person or for its images, or be the one that serves
    prepare      its secrets, files, network, volumes and images; what fails here is tried again later
    release_step its release command (a migration), once, on the new image; what fails here ends the deploy
    start        its containers, beside the old ones (or instead of them: strategy "recreate"), until they are healthy
    switch       the edge sends the requests to it, and a request through the edge proves it
    commit       active.json names it: from here on it is the one that serves; the old one drains and ends
    failed       anything after the start went wrong: the edge is put back, it is removed, the old one serves

The journal says how far a deploy came, so that recovery (pctl.recover) can end one that was cut off anywhere. The
deploy model (tools/model/deploy_model.py) stops it at every effect of every order it can reach."""
from __future__ import annotations

import contextlib
import json
import os
import time

import canary
import comeup
import copycount
import egress
import failures
import fetching
import hostclaims
import ports
import reach
import routing
import scaling
import unittime


def deploy(p, ctx, spec: dict, *, source: str, approve: bool = False, reason: str = "deploy", ahead=None) -> str:
    one = Rollout(p, ctx, spec, source, approve, reason, ahead)
    return one.admitted() or one.carry_out()


class Rollout:
    def __init__(self, p, ctx, spec: dict, source: str, approve: bool, reason: str, ahead=None) -> None:
        self.p, self.ctx, self.spec, self.source, self.approve, self.reason = p, ctx, spec, source, approve, reason
        self.app, self.env, self.rid, self.project = spec["app"], spec["env"], spec["release"], spec["project"]
        self.edir = ctx.env_dir(self.app, self.env)
        self.ahead = ahead                      # who fetches its images before it begins, without the platform's lock (fetching.py)
        self.active: dict | None = None         # what serves now
        self.risk: dict = {}
        self.t0, self.began = 0.0, 0.0          # when all of it began, and when its containers were started (monotonic)
        self.xdir = None                        # what compose reads: never the state tree's copy
        self.secret_keys: list = []
        self.data_before: dict | None = None    # the databases before the release command
        self.recreate = False                   # the old release was stopped before this one started
        self.without: list = []                 # names it asks for and leaves with others (hostclaims.settled)
        self.keeps: list = []                   # names it does not ask for and answers on all the same (the same)
        self.private: bool | None = None        # a rollback: who may open it stays as it is, whatever this release says (as_it_was)
        self.stage, self.err = "", ""           # where it failed, and what was said
        self.edge_back: str | None = None       # what went wrong putting the edge back after a failed switch

    def event(self, kind: str, **kv) -> None:
        self.ctx.event(kind, app=self.app, env=self.env, release=self.rid, **kv)

    def journal(self, phase: str) -> None:
        self.p.journal(self.ctx, self.app, self.env, release=self.rid, project=self.project, previous=self.serving, phase=phase,
                       **self.left())

    def removed(self) -> None:
        """Nothing of it is left: its containers and networks, and the journal that spoke of it."""
        self.p.teardown(self.ctx, self.app, self.env, self.rid, self.project)
        self.p.journal_clear(self.ctx, self.app, self.env)

    def left(self) -> dict:
        """What this rollback leaves as it is, for the records."""
        return {} if self.private is None else {"private": self.private}

    @property
    def goes_back(self) -> bool:
        return self.reason.startswith("rollback:")

    @property
    def serving(self) -> str | None:
        return self.active["release"] if self.active else None

    @property
    def what(self) -> str:
        return f"{self.app}/{self.env}: release {self.rid[:12]}"

    # ---- may it

    def admitted(self) -> str | None:
        """None: it may go ahead. Else what became of it: it serves already, is a running canary, waits for a person."""
        import serving
        import standbyrole
        p, ctx, spec, app, env, rid = self.p, self.ctx, self.spec, self.app, self.env, self.rid
        fence = p.fenced_now(ctx)
        if fence:
            raise p.Fenced(f"{app}/{env}: this server is fenced ({fence.get('why')}): it deploys nothing",
                           hint="pctl standby status; pctl standby unfence --confirm UNFENCE once the standby is known "
                                "not to have taken over")
        if why := standbyrole.not_here(p, ctx, "apps"):
            raise p.PctlError(f"{app}/{env}: {why}")
        import lostdata
        import services
        if away := services.docker_away(p, ctx):
            raise p.PctlError(f"{app}/{env}: {lostdata.said(away)}. Nothing is deployed until it is there again", hint="pctl doctor")
        self.active = ctx.active(app, env)
        if self.serving == rid:
            serving.mend(p, ctx, spec)
            if not self.goes_back:
                hostclaims.as_git_says(p, ctx, spec, self.active)
            return "unchanged"
        if not self.active and serving.unknown(p, ctx, app, env):
            raise p.PctlError(f"{app}/{env}: what serves now cannot be told (active.json is damaged)", hint="pctl doctor")
        running = canary.load(p, ctx, app, env)
        if running and running["release"] == rid:
            return "canary"                  # the watchdog judges it; nothing to do until it is promoted or retreats
        # A newer release while a canary runs replaces it only once the newer one is admitted (policy, approval) and
        # the canary may retreat under the same rule as any retreat (independent review of 0.24.0): 0.24 aborted
        # the canary first thing, so a held canary on a changed schema was removed, and the older code given every
        # request, for a release that then only waited for approval.
        active_spec = serving.replaced(p, ctx, spec, self.active["release"]) if self.active else None
        self.hosts_of_others()
        if first := self.first(active_spec):
            return first
        risk = self.risk = p.assess_risk(ctx, spec, active_spec)
        if risk["level"] == "blocked":
            if p.once_per(ctx, app, env, f"blocked:{rid}"):
                self.event("deploy.failed", stage="policy", reasons=risk["reasons"])
                p.record(ctx, spec, "blocked", reasons=risk["reasons"])
            raise p.Blocked(f"{app}/{env}: blocked: " + "; ".join(risk["reasons"]), hint=f"pctl validate {app}")
        if (risk["score"] > int(ctx.policy["auto_apply_max_risk"]) or risk.get("approval_required")) and not self.approved():
            p.write_atomic(self.edir / "pending.json", json.dumps({"release": rid, "risk": risk, "ts": p.iso()}))
            if p.once_per(ctx, app, env, f"pending:{rid}"):
                self.event("deploy.awaiting_approval", risk=risk)
            return "awaiting-approval"
        return p.supersede_canary(ctx, app, env, rid, running) if running else None

    def approved(self) -> bool:
        """Asked again each time: a rehearsal takes minutes, and a person may have approved it by its end."""
        return self.approve or (self.edir / "approvals" / self.rid).exists()

    def first(self, active_spec: dict | None) -> str | None:
        """What takes long and needs no lock comes before the deploy begins, if somebody waits for it: its images, then a rehearsal."""
        import rehearse
        if self.fetched_first():
            return fetching.FETCHING
        p, ctx, spec = self.p, self.ctx, self.spec
        if not rehearse.due(p, ctx, spec, active_spec, self.approved()):
            return None
        if self.ahead is None:
            rehearse.before(p, ctx, spec, active_spec)
        elif self.ahead.rehearses(f"{self.app}/{self.env}", f"{self.rid} back to {active_spec['release']}",
                                  lambda: rehearse.before(p, ctx, spec, active_spec, within=rehearse.WITHIN)):
            p.step(ctx, "rehearse", "on a copy of its data, before the deploy begins")
            return fetching.REHEARSING
        return None

    def fetched_first(self) -> bool:
        """Its images are on their way. Not those of a release that is refused, or that waits for a person already."""
        if self.ahead is None or self.spec["violations"]:
            return False
        pending = self.edir / "pending.json"
        if pending.exists() and (self.p.read_json(pending, {}) or {}).get("release") == self.rid and not self.approved():
            return False
        if not self.ahead.wants(f"{self.app}/{self.env}", self.spec):
            return False
        self.p.step(self.ctx, "fetch", "its images, before the deploy begins")
        return True

    def hosts_of_others(self) -> None:
        """One owner for each public name: what Git moved here is this environment's, what it moved away since stays there. And
        a rollback opens the environment to nobody new, nor closes it."""
        self.without, self.keeps, refused = hostclaims.settled(self.p, self.ctx, f"{self.app}/{self.env}", self.spec["env_config"].get("hosts"))
        if not self.goes_back:                 # one that comes back leaves its port with whoever has it now, as it leaves its names (ports.keep)
            refused = [*refused, *ports.refusals(self.p, self.ctx, self.app, self.env, self.spec["env_config"])]
        self.spec["violations"] = [*(self.spec.get("violations") or []), *refused]
        self.private = hostclaims.as_it_was(self.p, self.ctx, self.spec) if self.goes_back else None

    # ---- the transaction

    def carry_out(self) -> str:
        p, ctx, app, env = self.p, self.ctx, self.app, self.env
        self.t0 = p.now()
        unittime.allow()                      # a pass that brings many apps has this long for each
        p.step(ctx, "policy", f"risk {self.risk['level']} ({self.risk['score']})")
        self.left_at_work()
        self.journal("starting")
        self.prepare()
        if self.spec["meta"].get("bindings"):
            import datastate
            self.data_before = datastate.measure(p, ctx, self.spec)
        if self.spec["meta"].get("release_step"):     # migrations and the like: once, on the new image, before anything starts
            self.release_step()
        healthy = self.start()
        p.fault("after-start")
        healthy = healthy and self.answers()
        if healthy and self.canary_first():      # a share of the traffic first; the watchdog promotes or retreats (canary.py)
            p.journal_clear(ctx, app, env)
            p.step(ctx, "canary", f"{canary.settings(self.spec['env_config'])['canary_steps'][0]}% of traffic to {self.rid[:12]}")
            try:
                return canary.start(p, ctx, self.spec, self.active, source=self.source, reason=self.reason,
                                    risk=self.risk["level"], t0=self.t0, secrets_n=len(self.secret_keys))
            except Exception as e:           # the edge could not reach it: same as a failed switch
                healthy, self.stage, self.err = False, "proxy-verify", str(e)
        elif healthy:
            healthy = self.switch()
        if not healthy:
            raise self.failed()
        p.fault("after-switch")
        self.commit()
        return "deployed"

    def prepare(self) -> None:
        p, ctx, spec, app, env, rid = self.p, self.ctx, self.spec, self.app, self.env, self.rid
        self.stage = "prepare"
        try:
            import fwrules
            if lost := fwrules.coming_back(p, ctx):          # else it is taken for a release that fails (R14-251)
                raise p.PctlError(f"Docker's own rules are gone from this server's firewall ({', '.join(lost)}): nothing is deployed until the watchdog "
                                  "has brought them back")
            import lostdata
            import services
            for v in lostdata.refuse(p, ctx, spec):
                p.step(ctx, "volume", f"{v} was gone from this server, and no backup takes it: a new, empty one")
                self.event("volume.lost", volume=v)
            if spec["meta"].get("bindings"):
                p.step(ctx, "bind", ", ".join(f"{k}->{b['service']}/{b['database']}" for k, b in spec["meta"]["bindings"].items()))
                for b in spec["meta"]["bindings"].values():
                    services.ensure_binding(p, ctx, b)
            scaling.make_room(p, ctx, copycount.with_copies(ctx, spec), self.active and p.stored_spec(ctx, app, env, self.active["release"]))
            self.secret_keys = p.materialize_secrets(ctx, spec)
            p.step(ctx, "secrets", f"{len(self.secret_keys)} on tmpfs")
            override = p.render_override(ctx, spec)
            p.persist_release(ctx, spec, override)
            self.xdir = p.stage_release(ctx, spec, override)
            egress.network(p, ctx, spec)
            import seeding
            for vname in spec["compose"].get("volumes", {}) or {}:
                seeded = seeding.volume(p, ctx, spec, vname)
                if seeded:
                    p.step(ctx, "seed", f"volume {vname} from {seeded['from']}: {p.fmt_bytes(seeded['bytes'])}")
                    self.event("env.seeded", **seeded)
            # pull only what is missing locally: rollbacks and restarts keep working while GHCR is down
            self.stage = "pull"
            missing = fetching.lacking(p, spec)
            p.step(ctx, "pull", f"{len(missing)} image(s)" if missing else "images already on host")
            if missing:
                if why := self.ahead and self.ahead.why(missing):           # asked for a moment ago
                    raise p.PctlError(why)
                p.run(p.compose_cmd(self.project, self.xdir, "pull", "--quiet"), timeout=300)
            self.stage = "prepare"
            import hostdirs
            import newvolumes
            for vname, user, _ in newvolumes.hand_over(p, ctx, spec):
                p.step(ctx, "volume", f"{vname} belongs to user {user} of this app now")
            for x in hostdirs.closed(ctx, spec):
                p.step(ctx, "host directory", f"{hostdirs.words(x)}: {hostdirs.remedy(x)}")
            import epochs
            epochs.starts(p, ctx, spec)                  # from here on it may write to the app's data (design 2)
        except Exception as e:
            self.removed()
            nxt = p.note_retry(ctx, app, env, rid)  # infrastructure problem: retry later, do not mark failed
            msg = p.tail_text(p.redact(str(e)), 300)
            if p.once_per(ctx, app, env, f"{self.stage}:{rid}", 1800):
                self.event("deploy.failed", stage=self.stage, error=msg, retry_at=p.iso(nxt))
                p.record(ctx, spec, "failed", stage=self.stage, error=msg, retryable=True)
            raise p.DeployFailed(f"{self.what} failed at {self.stage} (will retry): {msg}", hint=f"pctl explain {app} {env}") from None

    def start(self) -> bool:
        """Its containers, until they are healthy."""
        p, ctx, spec = self.p, self.ctx, self.spec
        self.recreate = spec["env_config"]["strategy"] == "recreate" and self.active is not None
        if self.recreate:
            p.stop_release(ctx, self.app, self.env, self.active["release"])
        wt, self.began = int(spec["env_config"]["wait_timeout"]), time.monotonic()
        with contextlib.suppress(Exception):   # the new container may take a stale address: drop stale ones first
            p.refresh_live(ctx)
        p.step(ctx, "start", f"{self.project}, waiting for health (<= {wt}s)")
        up = comeup.up(p, self.project, self.xdir, wt, "--remove-orphans", say=lambda words: p.step(ctx, "start", words))
        self.stage, self.err = "health", up.stderr or ""
        return up.returncode == 0

    @property
    def names(self) -> list[str]:
        """The public names on which it will serve."""
        return [*(h for h in self.spec["env_config"]["hosts"] if h not in self.without), *self.keeps]

    def answers(self) -> bool:
        """It is asked where the proxy will ask it, while the visitors are still with the release before it."""
        try:
            bad = (routing.ready(self.p, self.ctx, self.spec, self.names[0], self.began) if self.names else "") or ports.ready(self.p, self.ctx, self.spec)
        except self.p.PctlError as e:           # Docker does not answer
            self.stage, self.err = "proxy", str(e)
            return False
        if bad:
            self.stage, self.err = "proxy-verify", f"proxy verification failed ({bad})"
        return not bad

    def canary_first(self) -> bool:
        return (self.active is not None and not self.recreate and not self.goes_back      # back at once
                and canary.settings(self.spec["env_config"]) is not None
                and canary.name_to_split(self.p, self.ctx, self.spec) is not None)

    def switch(self) -> bool:
        """The edge sends the requests to it, and one request through the edge is answered by it."""
        p, ctx, spec, key = self.p, self.ctx, self.spec, f"{self.app}/{self.env}"
        self.journal("switching")
        p.fault("after-switching")             # before its routes (acceptance T27: recovered with the proxy down)
        hosts = self.names
        route = {"hosts": hosts, "keeps": self.keeps, "upstream": p.upstream_for(spec), "release": self.rid, **p.route_gate(ctx, spec, self.private)}
        try:
            p.apply_routes(ctx, p.routes_from_state(ctx, {key: route if hosts else None}))
            if hosts and (bad := routing.proven(p, ctx, spec, lambda: p.probe(ctx, hosts[0], spec["meta"]["health_path"], gate=route.get("gate")))):
                self.stage = "proxy-verify"
                raise p.PctlError(f"proxy verification failed ({bad})")
        except Exception as e:
            self.err = str(e)
            self.stage = "proxy-verify" if self.stage == "proxy-verify" else "proxy"
            self.edge_back = p.restore_routes(ctx, self.app, self.env, "deploy failed")     # back to what active.json says
            return False
        return True

    def commit(self) -> None:
        """active.json is the single source of truth and is written *before* the old release is retired."""
        p, ctx, spec, app, env, rid = self.p, self.ctx, self.spec, self.app, self.env, self.rid
        hostclaims.goes_live(p, ctx, spec, self.source, self.serving, self.without, self.keeps, self.private)
        ports.keep(p, ctx)
        failures.clear(ctx, app, env, rid)
        self.journal("committed")
        scaling.settled(p, ctx, spec)
        p.step(ctx, "switch", "proxy serves the new release" + (f", also on {', '.join(self.keeps)}, as before" if self.keeps else "")
               + ("" if self.private is None else ", private as before" if self.private else ", open to everybody as before"))
        p.fault("after-commit")
        if self.active and not self.recreate:
            time.sleep(float(spec["env_config"]["drain_seconds"]))
            p.stop_release(ctx, app, env, self.active["release"])
        p.journal_clear(ctx, app, env)
        for f in ("pending.json", "retry.json"):
            with contextlib.suppress(FileNotFoundError):
                (self.edir / f).unlink()
        secs = round(p.now() - self.t0, 2)
        data_after = None
        if spec["meta"].get("bindings"):
            import datastate
            data_after = datastate.measure(p, ctx, spec)
        contradicted = (spec.get("_data_notes") or {}).get("contradicted")
        p.record(ctx, spec, "active", source=self.source, reason=self.reason, seconds=secs, risk=self.risk["level"],
                 **({"data": data_after} if data_after else {}),
                 **({"migration": spec["meta"]["migration"]} if spec["meta"].get("migration") else {}),
                 **({"contradicted": contradicted} if contradicted else {}))
        self.event("deploy.succeeded", seconds=secs, reason=self.reason, risk=self.risk["level"], secrets=len(self.secret_keys),
                   **({"without": self.without} if self.without else {}), **({"keeps": self.keeps} if self.keeps else {}), **self.left())
        p.prune_releases(ctx, app, env)

    # ---- its release command

    def left_at_work(self) -> None:
        """A release command whose pctl was killed goes on by itself: it ends before anything else happens here."""
        import jobs
        try:
            jobs.let_end(self.p, self.ctx, self.app, self.env, lambda words: self.p.step(self.ctx, "release", words))
        except jobs.JobError as e:
            raise self.p.PctlError(f"{self.what}: {e}", hint="pctl doctor") from e

    def release_step(self) -> None:
        import jobs
        import services
        p, ctx, spec, app, env, rid = self.p, self.ctx, self.spec, self.app, self.env, self.rid
        jobs.databases_made(p, ctx, app, env, rid, services.databases_since(ctx, spec["meta"].get("bindings") or {}))
        decision, why = jobs.step_decision(p, ctx, app, env, rid, ctx.history(app, env))
        if decision == "hold":            # cut off half way: a person decides (docs/jobs.md, "Release command")
            self.removed()
            if p.once_per(ctx, app, env, f"release-held:{rid}", 3600):
                self.event("deploy.release_step_interrupted", detail=why, serving=self.serving)
            raise p.DeployFailed(f"{self.what} held because of its release command: {why}",
                                 hint=f"check the database, then: pctl release-step rerun {app} {env} (run it again) or "
                                      f"pctl release-step done {app} {env} (it completed)")
        if decision == "skip":
            p.step(ctx, "release", f"skipped: {why}")
        elif decision == "run":
            p.step(ctx, "release", " ".join(spec["meta"]["release_step"]["command"])[:120])
            try:
                out = jobs.tracked_step(p, ctx, spec, self.xdir, self.source)
            except jobs.JobError as e:          # its start could not be witnessed: nothing ran; or Docker does not say how it ended
                raise p.PctlError(f"{self.what}: {e}", hint="pctl doctor") from e
            if out.get("outcome") == "interrupted":
                raise self.step_interrupted(out)
            if not out["ok"]:
                raise self.step_failed(out)
            p.step(ctx, "release", f"done in {out['seconds']} s")
            self.declared_and_done()

    def step_interrupted(self, out: dict) -> Exception:
        """Stopped part way: never "failed" (that would run it again), a person decides."""
        p, app, env = self.p, self.app, self.env
        self.removed()
        self.event("deploy.release_step_interrupted",
                   detail=f"exit {out['exit']}" + (", out of memory" if out.get("oom") else "") +
                          (", over its time limit" if out.get("timed_out") else ""), serving=self.serving)
        p.record(self.ctx, self.spec, "failed", stage="release", logs=out["output"][-2000:], retryable=False,
                 error=f"release command stopped part way (exit {out['exit']}); held for a person",
                 release_step={k: out[k] for k in ("exit", "seconds")})
        return p.DeployFailed(f"{self.what} held: its release command was stopped part way "
                              f"(exit {out['exit']}) and may have done part of its work; nothing was started",
                              hint=f"check the database, then: pctl release-step rerun {app} {env} or "
                                   f"pctl release-step done {app} {env}")

    def step_failed(self, out: dict) -> Exception:
        import epochs
        p, ctx, spec = self.p, self.ctx, self.spec
        self.removed()
        changed, unmeasured = self.schema_changed()
        failures.mark(p, ctx, self.app, self.env, self.rid, "release", final="its release command failed")
        err = f"release command exited {out['exit']}: {p.tail_text(out['output'], 300)}"
        self.event("deploy.failed", stage="release", error=err, restored=None)
        p.record(ctx, spec, "failed", stage="release", logs=out["output"][-2000:], error=err, retryable=False,
                 release_step={k: out[k] for k in ("exit", "seconds")}, **({"schema_changed": changed[:10]} if changed else {}),
                 **({"schema_unknown": unmeasured} if unmeasured else {}))     # a failed exit is no proof that nothing changed (section 5)
        left_on = epochs.failed(p, ctx, spec, self.active)
        return p.DeployFailed(f"{self.what} failed at its release command (exit {out['exit']}); "
                              "nothing was started and the previous release keeps serving" + (f"; {left_on}" if left_on else ""),
                              hint=f"pctl explain {self.app} {self.env}")

    def schema_changed(self) -> tuple[list | None, list | None]:
        """(what this release changed in its databases, or what could not be told), and it is said."""
        import datastate
        if not self.data_before:
            return None, None
        cmp = datastate.compare(self.data_before, datastate.measure(self.p, self.ctx, self.spec))
        if cmp["state"] == "changed":
            self.event("deploy.schema_changed", changes=cmp["changes"][:10], serving=self.serving)
            return cmp["changes"], None
        return None, cmp["changes"][:5] if cmp["state"] == "unknown" else None

    def declared_and_done(self) -> None:
        """A declaration the platform can contradict (0.25, section 5 of the review's directive): exit 0 proves neither
        that the migration did what it said nor that it did nothing."""
        import datastate
        declared = datastate.declared(self.spec)
        if not self.data_before or declared not in ("none", "expand"):
            return
        cmp = datastate.compare(self.data_before, datastate.measure(self.p, self.ctx, self.spec))
        if cmp["state"] == "changed" and (declared == "none" or not cmp.get("expand_ok")):
            contradicted = {"declared": declared, "changes": cmp["changes"][:10],
                            **({"not_expand": cmp["not_expand"]} if cmp.get("not_expand") else {})}
            self.spec.setdefault("_data_notes", {})["contradicted"] = contradicted
            self.event("deploy.migration_contradicted", **contradicted)
            self.p.step(self.ctx, "release", f"declared {declared!r}, but: " + "; ".join((cmp.get("not_expand") or cmp["changes"])[:3]))

    # ---- it did not come up, or the edge did not reach it

    def failed(self) -> Exception:
        """The old release serves again, what is left of this one is removed, and it is written down why."""
        import diagnose
        import epochs
        p, ctx, spec, app, env, rid = self.p, self.ctx, self.spec, self.app, self.env, self.rid
        stage, err, edge_back = self.stage, self.err, self.edge_back
        web = {} if stage == "health" else {"service": spec["meta"]["route_service"]}           # else the error names the containers it is about
        about = err if not web else f"service \"{web['service']}\""
        logs = p.redact(p.run(p.compose_cmd(self.project, self.xdir, "logs", "--no-color", "--tail", "200"), check=False).stdout)
        if stage == "health" and (before := comeup.last_words(p, self.project, err)):
            logs += "\n" + p.redact(before)
        asked = self.asked_last() if stage == "health" else ""
        room = {"disk_free": self.disk_free()} if diagnose.no_room(logs) else {}
        if not edge_back:        # else the edge still sends requests to it: it stays until recovery has moved them
            comeup.let_finish(p, self.project, spec["meta"]["route_service"], say=lambda words: p.step(ctx, "stop", words))
            p.teardown(ctx, app, env, rid, self.project)
        restored = self.old_one_back() if self.recreate and self.active and not edge_back else None
        if not edge_back:
            p.journal_clear(ctx, app, env)
        changed, _unmeasured = self.schema_changed()
        if stage in failures.STAGES:     # its own fault or a dependency's: a few more tries where they cost nothing
            mark = failures.mark(p, ctx, app, env, rid, stage, failures.why_final(
                spec, changed=bool(changed), active=self.active is not None, recreate=self.recreate), err)
        else:
            mark = {"tries": 1, "next": p.note_retry(ctx, app, env, rid)}
        then = failures.said(p, mark, app, env, rid if self.source.startswith("rollback:") else None)
        left_on = epochs.failed(p, ctx, spec, self.active)
        shared = self.active is not None and not self.recreate and failures.writes_volume(spec)
        self.event("deploy.failed", stage=stage, error=p.tail_text(p.redact(err), 400), restored=restored,
                   then=then, own=diagnose.own_words(logs, about)[:400], **({"health": asked[:300]} if asked else {}),
                   **({"wrote": "volumes"} if shared else {}))
        p.record(ctx, spec, "failed", stage=stage, logs=diagnose.kept(logs, about), error=p.tail_text(p.redact(err), 400), **web,
                 retryable=not mark.get("final"), **room, **({"health": asked} if asked else {}), **({"shared_volume": True} if shared else {}),
                 **({"schema_changed": changed[:10]} if changed else {}), **({"edge_not_restored": edge_back} if edge_back else {}))
        serving = (("previous release keeps serving" if self.active else "nothing serves here yet") if not edge_back else
                   f"the edge could not be put back to the previous release ({edge_back}); the reconcile timer tries again")
        return p.DeployFailed(f"{self.what} failed at {stage}; {serving}"
                              + (f", on a database this release changed ({'; '.join(changed[:3])})" if changed else "")
                              + (f"; {left_on}" if left_on else ", and this release could write to its volumes while it ran beside it" if shared else "")
                              + f"; {then}",
                              hint=f"pctl explain {app} {env}" + (" (docs/rollback.md: a failed release that migrated)" if changed else ""))

    def disk_free(self) -> int:
        """Bytes that are free where Docker keeps the apps' files; none when it has no room for one more file."""
        root = self.p.run(["docker", "info", "-f", "{{.DockerRootDir}}"], check=False).stdout.strip()
        at = os.statvfs(root if os.path.isdir(root) else "/")
        return at.f_bavail * at.f_frsize if not at.f_files or at.f_favail > 1000 else 0

    def asked_last(self) -> str:
        """What its health checks said when they were asked last, and where the web listens if not at its port: once its containers are gone nobody can
        ask again."""
        p, said, meta = self.p, [], self.spec["meta"]
        try:
            for c in p.containers([f"paas.app={self.app}", f"paas.env={self.env}", f"paas.release={self.rid}"]):
                if last := comeup.last_answer(c):
                    code, line = last
                    name = (c["Config"].get("Labels") or {}).get("com.docker.compose.service", "?")
                    there = reach.elsewhere(c, meta["port"]) if name == meta["route_service"] else ""
                    said.append(f"{name}: exit {code}" + (f", {line[:240]}" if line else "")
                                + (f"; its program listens at {there}, not at port {meta['port']}" if there else ""))
        except (p.PctlError, KeyError, TypeError, ValueError):
            return ""
        return p.redact("; ".join(dict.fromkeys(said)))[:600]

    def old_one_back(self) -> str:
        """Strategy "recreate": the old release was stopped; it is started again. Its id, or FAILED and why."""
        p, ctx, old = self.p, self.ctx, self.active["release"]
        try:
            spec = p.load_release(ctx, self.app, self.env, old)
            if spec["violations"]:
                raise p.PctlError("; ".join(spec["violations"]))
            p.materialize_secrets(ctx, spec)
            up = comeup.up(p, spec["project"], p.stage_release(ctx, spec), 600)
            return old if up.returncode == 0 else f"FAILED:{old[:12]}"
        except Exception as e:
            return f"FAILED:{e}"[:80]
