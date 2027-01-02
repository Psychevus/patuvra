"""A public name that one commit gives to another app (R14-224; docs/domains.md: "change both files in one commit").

Up to 0.26 the order of the apps' own names decided what visitors got. The one that got the name came first: its deploy was
refused ("already owned by"), which every channel was told, then the other one let go of the name, and it answered 404 until
the next pass a minute later. The other way round it answered 404 until the new owner was up. Two apps that swapped their
names were refused for good. And a release from before such a commit could not be gone back to, by a person or by the
watchdog, because one of its names was another app's by now (R14-226). Here the real reconcile, decision and routes run over
whole commits, with a deploy that keeps the same records, and after each step the question is who answers on each name.
Run: python3 -m unittest discover -s tests/unit -v"""
import contextlib
import hashlib
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import hostclaims  # noqa: E402
import holds  # noqa: E402
import intel  # noqa: E402
import pctl  # noqa: E402
import rollout  # noqa: E402

A, B, C, D = (f"{n}.example.net" for n in "abcd")


class Server(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        d = Path(t.name)
        (d / "p.toml").write_text(f'[platform]\nstate_dir = "{d}/state"\nrun_dir = "{d}/run"\nrepo_dir = "{d}/repo"\ndomain = "example.net"\n'
                                  f'repo_url = "{d}/repo"\n[policy]\nallowed_registries = ["127.0.0.1:5000/"]\n')
        self.ctx = pctl.Ctx(d / "p.toml")
        (self.ctx.repo / ".git").mkdir(parents=True)
        self.events, self.answers, self.order = [], [], []
        self.ctx.event = lambda kind, **kv: self.events.append((kind, kv))
        self.clock, self.bad, self.slow, self.specs = 1_800_000_000.0, set(), set(), {}
        for name, new in {"sync_repo": lambda ctx: "0" * 40, "build_spec": self.build_spec, "deploy": self.deploy, "now": lambda: self.clock,
                          "recover": lambda ctx: [], "gc": lambda ctx: [], "with_addresses": lambda ctx, routes: routes,
                          "live_routing": lambda ctx: False, "stored_spec": lambda ctx, app, env, rid: self.specs.get(rid), "log": lambda *a, **k: None}.items():
            p = mock.patch.object(pctl, name, new)
            p.start()
            self.addCleanup(p.stop)

    def git(self, extra: str = "", **apps) -> None:
        """What the state repository asks for from now on: app="one name another", None for an app that is not in it."""
        for app, hosts in apps.items():
            d = self.ctx.repo / "apps" / app
            d.mkdir(parents=True, exist_ok=True)
            f = d / "paas.toml"
            if hosts is None:
                f.unlink()
                d.rmdir()
            else:
                f.write_text(f'name = "{app}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n[env.production]\nhosts = {json.dumps(hosts.split())}\n{extra}')

    def build_spec(self, ctx, app, env, **_):
        paas = pctl.load_paas(ctx.repo, app)
        rid = hashlib.sha256(json.dumps([app, env, paas["env"]], sort_keys=True).encode()).hexdigest()
        s = self.specs[rid] = {"app": app, "env": env, "release": rid, "project": f"{app}-{rid[:12]}", "violations": [], "compose": {"services": {"web": {}}},
                               "env_config": pctl.env_config(ctx, paas, env), "meta": {"route_service": "web", "port": 8080, "health_path": "/"}}
        return s

    def deploy(self, ctx, spec, source="", reason="deploy", **_):
        """The real question whose the names are, and the real records; it takes ten seconds."""
        app, env, rid = spec["app"], spec["env"], spec["release"]
        one = rollout.Rollout(pctl, ctx, spec, source, False, reason)
        if (act := ctx.active(app, env)) and act["release"] == rid:
            if not one.goes_back:
                hostclaims.as_git_says(pctl, ctx, spec, act)
            return "unchanged"
        self.order.append(app)
        one.hosts_of_others()
        if spec["violations"]:
            self.events.append(("deploy.failed", {"app": app, "reasons": spec["violations"]}))
            raise pctl.Blocked(f"{app}/{env}: blocked: {spec['violations'][0]}")
        if app in self.slow:
            return "fetching"
        if app in self.bad:
            raise pctl.DeployFailed(f"{app}/{env}: unhealthy")
        self.clock += 10
        hosts = [*(h for h in spec["env_config"]["hosts"] if h not in one.without), *one.keeps]
        self.look(pctl.routes_from_state(ctx, {f"{app}/{env}": {"hosts": hosts, "keeps": one.keeps, "upstream": "u", "release": rid,
                                                                **pctl.route_gate(ctx, spec, one.private)} if hosts else None}))
        one.edir.mkdir(parents=True, exist_ok=True)
        hostclaims.goes_live(pctl, ctx, spec, source, None, one.without, one.keeps, one.private)
        self.look()
        return "deployed"

    def back(self, app: str, rid: str) -> str:
        """A rollback, by a person or by the watchdog."""
        self.answers.clear(), self.events.clear()
        self.clock += 60
        return self.deploy(self.ctx, {**self.specs[rid], "violations": []}, reason="rollback:manual")

    def serving(self, app: str) -> str:
        return self.ctx.active(app, "production")["release"]

    def record(self, app: str) -> list:
        """The names that it answers on for another one, as active.json has them."""
        return self.ctx.active(app, "production").get("keeps", [])

    def look(self, routes: dict | None = None) -> dict:
        """Who answers on each name, now; no name has two owners."""
        now = {}
        for key, r in (pctl.routes_from_state(self.ctx) if routes is None else routes).items():
            for h in r["hosts"]:
                self.assertNotIn(h, now, "two owners")
                now[h] = key.split("/")[0]
        self.answers.append(now)
        return now

    def reconcile(self, **git) -> dict:
        self.git(**git)
        self.answers.clear(), self.events.clear(), self.order.clear()
        self.clock += 60
        return pctl.reconcile(self.ctx)

    def seen(self, host: str) -> list:
        """Who answered on it, in turn; None: nobody."""
        out = []
        for a in self.answers:
            if out[-1:] != [a.get(host)]:
                out.append(a.get(host))
        return out


class OneCommit(Server):
    def test_whoever_comes_first_by_its_own_name_nobody_gets_a_404_or_a_false_alarm(self):
        for giver, taker in (("aaa", "zzz"), ("zzz", "aaa")):
            with self.subTest(giver=giver):
                self.reconcile(**{giver: f"{A} {B}", taker: C})
                self.assertEqual(self.look(), {A: giver, B: giver, C: taker})
                r = self.reconcile(**{giver: B, taker: f"{C} {A}"})
                self.assertEqual((self.order, r["failed"], r["standing"], r["waiting"], self.events), ([taker, giver], [], [], [], []))
                self.assertEqual((self.seen(A), self.seen(B), self.seen(C)), ([taker], [giver], [taker]))

    def test_the_old_owner_keeps_the_name_while_the_new_one_does_not_get_up(self):
        self.reconcile(old=f"{A} {B}", new=C)
        self.bad.add("new")
        r = self.reconcile(old=B, new=A)
        self.assertEqual(self.look(), {A: "old", B: "old", C: "new"})
        self.assertEqual((r["failed"], r["waiting"][0].split(" (")[1]), (["new/production: new/production: unhealthy"], f"keeps {A} until new/production answers on it)"))
        dec = json.loads((self.ctx.state / "last_reconcile.json").read_text())["decisions"]["old/production"]
        self.assertEqual((dec["action"], dec["kind"], dec["next"]), ("wait", "handover", "pctl explain new production"))
        said = [f for f in intel._waiting({"old/production": dec}, set())]
        self.assertEqual((said[0]["severity"], said[0]["subject"], said[0]["actions"][-1]["command"]), ("low", "old/production", "pctl deploy old production"))
        self.bad.clear()
        self.reconcile()
        self.assertEqual((self.look(), self.seen(A)), ({A: "new", B: "old"}, ["new"]))

    def test_nor_while_its_images_are_on_their_way(self):
        self.reconcile(old=f"{A} {B}", new=C)
        self.slow.add("new")
        self.reconcile(old=B, new=A)
        self.assertEqual(self.look()[A], "old")
        self.slow.clear()
        self.reconcile()
        self.assertEqual(self.seen(A), ["new"])

    def test_a_name_that_nobody_gets_goes_at_once(self):
        self.reconcile(old=f"{A} {B}", new=C)
        r = self.reconcile(old=B)
        self.assertEqual((self.look(), r["waiting"]), ({B: "old", C: "new"}, []))

    def test_two_that_swap_their_names(self):
        self.reconcile(one=A, two=B)
        r = self.reconcile(one=B, two=A)
        self.assertEqual((self.look(), r["failed"], self.events), ({A: "two", B: "one"}, [], []))
        self.assertEqual((self.seen(B), self.seen(A)), (["one"], ["one", "two"]))       # the first of the two answers on both until the other is live
        self.assertEqual([self.record(x) for x in ("one", "two")], [[], []])

    def test_nobody_is_without_an_answer_while_the_second_of_the_two_waits_or_does_not_come_up(self):
        """R14-229: it may wait for a person's yes, take a canary's hours, or fail."""
        self.reconcile(one=A, two=B)
        self.slow.add("two")
        self.reconcile(one=B, two=A)
        self.assertEqual((self.look(), self.record("one")), ({A: "one", B: "one"}, [A]))
        self.reconcile(one=f"{B} {C}")                                              # one goes on meanwhile
        self.assertEqual((self.look(), self.record("one"), self.seen(A)), ({A: "one", B: "one", C: "one"}, [A], ["one"]))
        r = self.reconcile(one=C)                                                   # and waits for nobody when it lets go of another name
        self.assertEqual((self.look(), self.record("one"), self.seen(A), r["deployed"]), ({A: "one", B: "two", C: "one"}, [A], ["one"], ["one/production"]))
        self.slow.clear(), self.bad.add("two")
        self.reconcile()
        self.assertEqual(self.look()[A], "one")
        self.bad.clear()
        self.reconcile()
        self.assertEqual((self.look(), self.seen(A), self.record("one")), ({A: "two", C: "one"}, ["two"], []))
        (self.ctx.env_dir("two", "production") / "active.json").unlink()            # and years later the second one is destroyed
        self.assertEqual(self.look(), {C: "one"})

    def half_way(self) -> None:
        self.reconcile(one=A, two=B)
        self.bad.add("two")
        self.reconcile(one=B, two=A)
        self.assertEqual((self.look(), self.record("one")), ({A: "one", B: "one"}, [A]))
        self.bad.clear()

    def test_a_swap_that_is_taken_back_half_way(self):
        self.half_way()
        r = self.reconcile(one=A, two=B)
        self.assertEqual((self.look(), r["failed"], r["waiting"], self.record("one")), ({A: "one", B: "two"}, [], [], []))
        self.assertEqual((self.seen(A), self.seen(B)), (["one"], ["two"]))

    def test_a_name_that_nobody_is_to_get_any_more_is_not_kept(self):
        self.half_way()
        self.bad.add("two")
        self.git(two=C)
        self.assertEqual(self.look(), {B: "one"})
        (self.ctx.repo / ".git").rmdir()                                            # a checkout that cannot be read takes no name from anybody
        for f in self.ctx.repo.glob("apps/*/paas.toml"):
            f.unlink()
        self.assertEqual(self.look(), {A: "one", B: "one"})

    def test_a_third_gets_the_name_that_was_kept_for_the_second(self):
        self.half_way()
        self.reconcile(two=C, three=A)
        self.assertEqual((self.look(), self.seen(A), self.record("one")), ({A: "three", B: "one", C: "two"}, ["three"], []))

    def test_who_kept_it_and_is_not_in_git_any_more_does_not_stand_in_the_way(self):
        self.half_way()
        self.reconcile(one=None)
        self.assertEqual((self.look(), self.events), ({A: "two", B: "one"}, []))

    def test_a_deploy_by_hand_does_not_wait_and_keeps_the_name_as_well(self):
        self.reconcile(old=f"{A} {B}", new=C)
        self.git(old=B, new=A)
        self.deploy(self.ctx, self.build_spec(self.ctx, "old", "production"))
        self.assertEqual((self.look(), self.record("old")), ({A: "old", B: "old", C: "new"}, [A]))
        self.git(old="", new=A)                                                     # one that has no public name any more has no door
        self.deploy(self.ctx, self.build_spec(self.ctx, "old", "production"))
        self.assertEqual((self.look(), self.record("old")), ({C: "new"}, []))

    def test_what_served_before_cannot_be_read(self):
        """Its names are known from its route."""
        self.reconcile(old=f"{A} {B}", new=C)
        self.git(old=B, new=A)
        spec, was = self.build_spec(self.ctx, "old", "production"), self.serving("old")
        with mock.patch.object(pctl, "stored_spec", lambda ctx, app, env, rid: None if rid == was else self.specs.get(rid)), \
                mock.patch("serving.route", lambda p, ctx, app, env, rid: {"hosts": [A, B], "upstream": "u", "release": rid}):
            self.deploy(self.ctx, spec)
            self.assertEqual((self.look(), self.record("old")), ({A: "old", B: "old", C: "new"}, [A]))

    def test_a_ring_waits_for_who_is_outside_of_it(self):
        self.reconcile(one=f"{A} {D}", two=B, three=C, zed="z.example.net")
        self.bad.add("zed")
        self.reconcile(one=B, two=C, three=A, zed=f"z.example.net {D}")
        self.assertEqual(self.look(), {A: "one", B: "two", C: "three", D: "one", "z.example.net": "zed"})
        self.bad.clear()
        self.reconcile()
        self.assertEqual(self.look(), {A: "three", B: "one", C: "two", D: "zed", "z.example.net": "zed"})
        self.assertNotIn(None, self.seen(D))

    def test_a_chain_goes_through_in_one_pass(self):
        self.reconcile(a1=A, b2=B, c3=C, d4="")
        r = self.reconcile(a1="", b2=A, c3=B, d4=C)
        self.assertEqual((self.look(), sorted(r["deployed"]), r["waiting"]), ({A: "b2", B: "c3", C: "d4"}, [f"{x}/production" for x in ("a1", "b2", "c3", "d4")], []))
        self.assertEqual([self.seen(h) for h in (A, B, C)], [["a1", "b2"], ["b2", "c3"], ["d4"]])

    def test_any_commit_ends_as_git_says_and_no_name_is_without_an_answer_on_the_way(self):
        rng, names, apps = random.Random(224), [f"n{i}.example.net" for i in range(6)], ["ada", "bob", "cat", "dan", "eve"]
        for _ in range(40):
            some = rng.sample(apps, rng.randint(2, 5))
            owners = {h: rng.choice(some) for h in names}
            before, was = {a: " ".join(h for h in names if owners[h] == a) for a in apps}, dict(owners)
            for h in rng.sample(names, rng.randint(1, 4)):
                owners[h] = rng.choice(some)
            after = {a: " ".join(h for h in names if owners[h] == a) for a in apps}
            with self.subTest(before=before, after=after):
                for _ in range(3):
                    self.reconcile(**before)
                self.assertEqual(self.look(), was)
                for late in (self.bad, self.slow):                                  # some do not come up, or wait for something, at first
                    late |= set(rng.sample(apps, rng.randint(0, 2)))
                    self.reconcile(**after)
                    self.assertFalse([h for h in names if None in self.seen(h)])
                    late.clear()
                self.reconcile(**after)
                seen = [self.seen(h) for h in names]
                r = self.reconcile(**after)
                self.assertEqual((self.look(), r["failed"], self.events, r["waiting"]), (owners, [], [], []))
                self.assertFalse([x for x in seen if None in x])
                self.assertEqual([self.record(a) for a in apps if self.ctx.active(a, "production")], [[] for a in apps if self.ctx.active(a, "production")])


    def test_whatever_happens_a_name_that_was_answered_is_answered(self):
        """Commits, deploys that fail or wait, and releases that go back, in any order (R14-229, R14-230)."""
        rng, names, apps = random.Random(230), [f"n{i}.example.net" for i in range(5)], ["ada", "bob", "cat", "dan"]
        for n in range(30):
            for f in self.ctx.state.glob("apps/*/*/active.json"):
                f.unlink()
            owners, been = {h: rng.choice(apps) for h in names}, {a: set() for a in apps}
            hosts = lambda: {a: " ".join(h for h in names if owners[h] == a) for a in apps}                 # noqa: E731, B023
            for _ in range(3):
                self.reconcile(**hosts())
            self.assertEqual(self.look(), owners)
            for step in range(12):
                had = set(self.look())
                for a in apps:
                    been[a] |= {act["release"]} if (act := self.ctx.active(a, "production")) else set()
                what, a = rng.choice(["commit", "commit", "back", "back", "later"]), rng.choice(apps)
                self.bad, self.slow = (set(rng.sample(apps, rng.choice([0, 0, 1, 2]))) for _ in range(2))
                if what == "back":
                    self.bad, self.slow, self.answers = set(), set(), []
                    if to := sorted(r for r in been[a] - {self.serving(a)} if self.specs[r]["env_config"]["hosts"]):
                        with contextlib.suppress(pctl.Blocked):
                            self.back(a, rng.choice(to))
                else:
                    for h in rng.sample(names, rng.randint(1, 3)) if what == "commit" else ():
                        owners[h] = rng.choice([*apps, *apps, None])
                    self.reconcile(**hosts())
                with self.subTest(n=n, step=step, what=what, app=a):
                    self.assertFalse([h for h in had if owners[h] and None in self.seen(h)])
            self.bad, self.slow = set(), set()
            for _ in range(3):
                r = self.reconcile(**hosts())
            self.assertEqual((self.look(), r["waiting"], self.events), ({h: a for h, a in owners.items() if a}, [], []))


class WhoMayTakeIt(Server):
    def setUp(self):
        super().setUp()
        self.reconcile(old=f"{A} {B}", new=C)

    def refused(self, app: str = "new") -> list:
        return [kv["reasons"][0] for k, kv in self.events if k == "deploy.failed" and kv["app"] == app]

    def test_not_a_name_that_git_leaves_with_the_other(self):
        self.reconcile(new=f"{C} {A}")
        self.assertEqual((self.refused(), self.look()[A]), ([f"host(s) ['{A}'] already owned by old/production"], "old"))

    def test_not_from_an_app_whose_file_cannot_be_read(self):
        (self.ctx.repo / "apps/old/paas.toml").write_text("name = [")
        self.reconcile(new=f"{C} {A}")
        self.assertEqual((len(self.refused()), self.look()[A]), (1, "old"))

    def test_not_one_that_a_third_asks_for_as_well(self):
        self.reconcile(old=B, new=f"{C} {A}", third=A)
        self.assertEqual((self.refused(), self.refused("third"), self.look()[A]),
                         ([f"host(s) ['{A}'] already owned by old/production; Git gives it to third/production as well"],
                          [f"host(s) ['{A}'] already owned by old/production; Git gives it to new/production as well"], "old"))
        self.reconcile(old=B, new=f"{C} {A}", third=D)                              # the mistake is corrected
        self.assertEqual((self.look(), self.seen(A), self.events), ({A: "new", B: "old", C: "new", D: "third"}, ["new"], []))

    def test_an_app_does_not_wait_for_another_to_take_a_name_that_it_keeps(self):
        """Git gives the name to both by mistake: the one that has it goes on being deployed."""
        for other, more in (("new", C), ("third", D)):                              # before it in the alphabet, and behind it
            with self.subTest(other=other):
                self.reconcile(old=f"{A} {B}", new=C, third=D)
                r = self.reconcile(**{"old": A, other: f"{more} {A}"})
                self.assertEqual((r["deployed"], r["waiting"], len(self.refused(other)), self.look()[A]), (["old/production"], [], 1, "old"))

    def test_what_runs_and_git_does_not_ask_for_any_more_keeps_its_names_until_somebody_destroys_it(self):
        """An app whose directory was renamed: its data stays with the old one, and so do its visitors."""
        said = f"host(s) ['{A}', '{B}'] already owned by old/production, which runs and which Git does not ask for now"
        self.git(old=f"{A} {B}", extra="enabled = false\n")
        self.reconcile(new=f"{C} {A} {B}")
        self.assertEqual((self.refused(), self.look()), ([said], {A: "old", B: "old", C: "new"}))
        self.reconcile(old=None, renamed=f"{A} {B}", new=C)
        self.assertEqual((self.refused("renamed"), self.look()), ([said], {A: "old", B: "old", C: "new"}))
        self.assertEqual(hostclaims.refusals(pctl, self.ctx, "renamed", "production", [A]),                  # and `pctl validate` says it too
                         [f"host '{A}' already belongs to old/production, which runs and which Git does not ask for now: a name has one owner"])
        self.assertEqual(hostclaims.refusals(pctl, self.ctx, "old", "production", [A]), [f"host '{A}' already belongs to renamed/production: a name has one owner"])
        self.assertEqual(hostclaims.refusals(pctl, self.ctx, "renamed", "production", [A], repo=self.ctx.repo, alone=True), [], "another repository's review")
        (self.ctx.env_dir("old", "production") / "active.json").unlink()                                  # destroyed
        self.reconcile()
        self.assertEqual((self.refused("renamed"), self.look()), ([], {A: "renamed", B: "renamed", C: "new"}))


class ThereAndBack(Server):
    """old has A and B, new has C; then A goes to new."""

    def setUp(self):
        super().setUp()
        self.reconcile(old=f"{A} {B}", new=C)
        self.before = {app: self.serving(app) for app in ("old", "new")}
        self.reconcile(old=B, new=f"{C} {A}")
        self.assertEqual(self.look(), {A: "new", B: "old", C: "new"})

    def test_a_release_from_before_answers_on_what_is_still_its_own(self):
        self.assertEqual(self.back("old", self.before["old"]), "deployed")
        self.assertEqual((self.look(), self.seen(A), self.seen(B), self.events), ({A: "new", B: "old", C: "new"}, ["new"], ["old"], []))
        self.assertEqual(self.ctx.active("old", "production")["without"], [A])
        (self.ctx.repo / "apps/new/paas.toml").write_text("name = [")            # nor when Git cannot say whose it is
        self.assertEqual(self.look()[A], "new")

    def test_the_look_from_outside_asks_each_name_where_its_owner_answers(self):
        """Both releases ask for the name: the path of the one that has left it would be a 404 of the other's."""
        import hostfacts
        self.back("old", self.before["old"])
        for app in ("old", "new"):
            self.specs[self.serving(app)]["meta"]["watch_path"] = f"/{app}"
        self.assertEqual(hostfacts.watch_paths(pctl, self.ctx), {A: "/new", B: "/old", C: "/new"})

    def test_git_gives_it_back_to_a_release_that_left_it(self):
        self.back("old", self.before["old"])
        r = self.reconcile(old=f"{A} {B}", new=C)                               # the commit is taken back: nothing to deploy for old
        self.assertEqual((self.look(), self.order, r["waiting"], self.seen(A)), ({A: "old", B: "old", C: "new"}, ["new"], [], ["old"]))

    def test_a_release_with_no_name_of_its_own_left_answers_on_what_git_gives_the_app_now(self):
        self.reconcile(old=D, new=f"{C} {A} {B}")
        self.assertEqual((self.back("old", self.before["old"]), self.look(), self.seen(D)), ("deployed", {A: "new", B: "new", C: "new", D: "old"}, ["old"]))
        self.assertEqual({k: self.ctx.active("old", "production")[k] for k in ("without", "keeps")}, {"without": [A, B], "keeps": [D]})

    def test_and_is_refused_when_that_is_nothing(self):
        self.reconcile(old="", new=f"{C} {A} {B}")
        with self.assertRaisesRegex(pctl.Blocked, "already owned by new/production"):
            self.back("old", self.before["old"])
        self.assertEqual(self.look(), {A: "new", B: "new", C: "new"})

    def test_a_release_from_before_leaves_a_name_with_whoever_has_it_whatever_git_says(self):
        """Refused would mean: an app that crashes stays down because others have not settled between them whose the name is."""
        now = self.serving("old")

        def goes_back(what: str) -> None:
            with self.subTest(what):
                self.assertEqual((self.back("old", self.before["old"]), self.look()[A], self.look()[B], self.events), ("deployed", "new", "old", []))
                self.back("old", now)
        self.git(new=C)
        goes_back("Git gives it to nobody, and its owner still runs with it")
        self.git(new=C, third=A)
        goes_back("Git gives it to a third, which is not up yet")
        (self.ctx.repo / "apps/old/paas.toml").write_text("name = [")
        goes_back("what Git gives to the app itself cannot be read")

    def test_the_new_owner_goes_back_and_answers_on_the_name_all_the_same(self):
        """R14-230: up to 0.26 it was 404 then, also when the watchdog had gone back by itself a minute after the commit."""
        self.back("new", self.before["new"])
        self.assertEqual((self.look(), self.seen(A), self.record("new")), ({A: "new", B: "old", C: "new"}, ["new"], [A]))
        self.reconcile(new=C)                                                       # Git takes it from the app: it does not keep it
        self.assertEqual((self.look(), self.record("new")), ({B: "old", C: "new"}, [A]))
        self.reconcile(new=f"{C} {D}")
        self.assertEqual((self.look(), self.record("new")), ({B: "old", C: "new", D: "new"}, []))

    def test_nor_does_it_lose_it_while_its_file_cannot_be_read(self):
        (self.ctx.repo / "apps/new/paas.toml").write_text("name = [")
        self.back("new", self.before["new"])
        self.assertEqual((self.look(), self.record("new")), ({A: "new", B: "old", C: "new"}, [A]))

    def test_both_go_back_and_each_has_what_it_had(self):
        self.back("new", self.before["new"])
        self.back("old", self.before["old"])
        self.assertEqual((self.look(), self.seen(A), self.ctx.active("old", "production").get("without")), ({A: "old", B: "old", C: "new"}, ["old"], None))
        self.reconcile()                                                            # and forward again
        self.assertEqual((self.look(), self.seen(A)), ({A: "new", B: "old", C: "new"}, ["new"]))
        self.back("new", self.before["new"])
        self.back("old", self.before["old"])
        (self.ctx.env_dir("old", "production") / "active.json").unlink()
        self.assertEqual(self.look(), {A: "new", C: "new"}, "it is still the one that Git gives the name to")

    def test_the_new_owner_goes_back_while_the_old_one_still_runs_the_release_that_had_the_name(self):
        self.reconcile(old=f"{A} {B}", new=C)
        self.bad.add("old")
        self.reconcile(old=B, new=f"{C} {A}")
        self.assertEqual(self.look()[A], "new")
        self.back("new", self.before["new"])
        self.assertEqual((self.look(), self.seen(A)), ({A: "old", B: "old", C: "new"}, ["old"]))
        self.bad.clear()
        self.reconcile()
        self.assertEqual((self.look(), self.seen(A)), ({A: "new", B: "old", C: "new"}, ["new"]))

    def test_one_that_closes_its_door_waits_for_who_gets_the_name_it_kept(self):
        self.reconcile(new=C)
        self.reconcile(new=f"{C} {A}")
        self.back("new", self.before["new"])
        self.assertEqual(self.record("new"), [A])
        self.bad.add("zed")
        r = self.reconcile(new="", old=f"{B} {C}", zed=A)
        self.assertEqual((self.look()[A], self.seen(A), len(r["waiting"])), ("new", ["new"], 1))
        self.bad.clear()
        self.reconcile()
        self.assertEqual((self.look(), self.seen(A)), ({A: "zed", B: "old", C: "old"}, ["zed"]))

    def test_one_without_a_public_name_stays_closed(self):
        self.reconcile(new="")
        closed = self.serving("new")
        self.reconcile(new=f"{C} {A}")
        self.back("new", closed)
        self.assertEqual((self.look(), self.record("new")), ({B: "old"}, []))

    def test_a_commit_that_is_taken_back_before_the_old_owner_was_deployed(self):
        """Its release is the one Git asks for again: nothing is deployed for it, and the other one waited for it for ever."""
        self.reconcile(old=f"{A} {B}", new=C)
        self.bad.add("old")
        self.reconcile(old=B, new=f"{C} {A}")
        self.assertEqual((self.look()[A], self.serving("old")), ("new", self.before["old"]))
        r = self.reconcile(old=f"{A} {B}", new=C)
        self.assertEqual((self.look(), r["failed"], r["waiting"], self.order), ({A: "old", B: "old", C: "new"}, [], [], ["new"]))
        self.assertEqual(self.seen(A), ["old"])


class WhoHasIt(Server):
    """Two live releases that ask for one name while Git gives it to neither."""
    ROUTES = {"new/p": {"hosts": [A, C], "upstream": "n"}, "old/p": {"hosts": [A, B], "upstream": "o"}, "x/p": {"hosts": [A], "upstream": "x"}}

    def each(self, routes: dict, **live) -> dict:
        return hostclaims.one_each(pctl, self.ctx, routes, {f"{k}/p": v for k, v in live.items()})

    def test_the_one_that_went_live_last_and_a_route_without_a_name_is_none(self):
        at = {"new": {"since": "2026-12-24T10:00:02Z"}, "old": {"since": "2026-12-24T10:00:01Z"}, "x": None}
        self.assertEqual(self.each(self.ROUTES, **at), {"new/p": {"hosts": [A, C], "upstream": "n"}, "old/p": {"hosts": [B], "upstream": "o"}})
        self.assertEqual(self.ROUTES["old/p"]["hosts"], [A, B], "the release's own list stays as it is")
        self.assertEqual(self.each(self.ROUTES, **{**at, "x": {"since": "~"}})["x/p"]["hosts"], [A])

    def test_one_that_left_it_to_another_has_it_only_if_nobody_else_asks(self):
        at = {"new": {"since": "2026-12-24T10:00:01Z"}, "old": {"since": "2026-12-24T10:00:02Z", "without": [A]}}
        self.assertEqual({k: r["hosts"] for k, r in self.each({k: self.ROUTES[k] for k in ("new/p", "old/p")}, **at).items()}, {"new/p": [A, C], "old/p": [B]})
        self.assertEqual(self.each({"old/p": self.ROUTES["old/p"]}, **at)["old/p"]["hosts"], [A, B])

    def test_who_keeps_it_for_another_has_it_until_somebody_asks(self):
        routes, (one, two) = {k: self.ROUTES[k] for k in ("new/p", "old/p")}, ("2026-12-24T10:00:01Z", "2026-12-24T10:00:02Z")
        for new, old, whose in (({"since": two, "keeps": [A]}, {"since": one}, "old/p"), ({"since": two, "keeps": [A]}, {"since": one, "without": [A]}, "old/p"),
                                ({"since": two, "keeps": [A]}, {"since": one, "keeps": [A]}, "new/p")):
            with self.subTest(new=new, old=old):
                self.assertEqual([k for k, r in self.each(routes, new=new, old=old).items() if A in r["hosts"]], [whose])

    def test_without_a_name_twice_nothing_is_touched(self):
        routes = {"new/p": {"hosts": [A]}, "old/p": {"hosts": [B]}}
        self.assertIs(self.each(routes), routes)

    def test_a_checkout_that_cannot_be_read_stops_no_route(self):
        with mock.patch.object(pctl, "list_apps", side_effect=pctl.PctlError("half a checkout")):
            self.assertEqual(self.each(self.ROUTES, new={"since": "~"})["new/p"]["hosts"], [A, C])


class TheClock(Server):
    def test_a_clock_that_was_put_back_gives_no_name_back(self):
        self.reconcile(old=f"{A} {B}", new=C)
        self.clock -= 86400
        self.bad.add("old")                                          # it goes on with the release from before
        self.reconcile(old=B, new=f"{C} {A}")
        self.assertEqual(self.look()[A], "new")
        self.clock -= 86400
        self.reconcile(new=f"{C} {A} {D}")                            # its next release as well
        self.assertEqual((self.look()[A], self.look()[D]), ("new", "new"))
        self.assertGreater(self.ctx.active("new", "production")["since"], self.ctx.active("old", "production")["since"])


class OneApp(Server):
    def test_from_one_environment_of_an_app_to_another(self):
        def app(production: str, staging: str) -> None:
            self.git(shop=production)
            f = self.ctx.repo / "apps/shop/paas.toml"
            f.write_text(f.read_text() + f"[env.staging]\nhosts = {json.dumps(staging.split())}\n")
        app(A, f"{B} {C}")
        self.reconcile()
        app(f"{A} {B}", C)
        r = self.reconcile()
        self.assertEqual((sorted(r["deployed"]), r["failed"], r["waiting"]), (["shop/production", "shop/staging"], [], []))
        self.assertEqual({k: v["hosts"] for k, v in pctl.routes_from_state(self.ctx).items()}, {"shop/production": [A, B], "shop/staging": [C]})
        self.assertEqual(self.seen(B), ["shop"])


class APreview(Server):
    def test_has_the_one_name_that_is_made_for_it(self):
        """Git does not list it, and what Git does not list keeps its names: after a move to another domain it would answer on both."""
        for n, host in enumerate(("pr-7--shop.old.example.net", "pr-7--shop.example.net")):
            rid = str(n) * 64
            self.specs[rid] = {"app": "shop", "env": "pr-7", "release": rid, "project": rid[:12], "violations": [], "env_config": {"hosts": [host]}, "meta": {}}
            with mock.patch.object(pctl, "upstream_for", lambda spec: "u"), mock.patch.object(pctl, "route_gate", lambda ctx, spec, private=None: {}):
                self.assertEqual(self.deploy(self.ctx, self.specs[rid]), "deployed")
                self.assertEqual(self.look(), {host: "shop"})


class TheDoor(Server):
    """Who may open it goes the way of the names (R14-232): it is the environment's, and Git says it. Up to 0.26 a rollback to a release
    from before the owner had closed the app opened it to everybody, and one to a release from before the opening closed it."""
    SHUT = "private = true\n"

    def setUp(self):
        super().setUp()
        self.reconcile(shop=A, other=C)
        self.open = self.serving("shop")

    def shut(self) -> bool:
        return "gate" in pctl.routes_from_state(self.ctx)["shop/production"]

    def record_of(self, key: str):
        return self.ctx.active("shop", "production").get(key, "nothing")

    def test_a_rollback_leaves_it_as_it_is_and_the_next_commit_decides(self):
        self.reconcile(extra=self.SHUT, shop=A)
        closed = self.serving("shop")
        self.assertEqual((self.shut(), self.record_of("private")), (True, "nothing"))
        self.back("shop", self.open)
        self.assertEqual((self.serving("shop"), self.shut(), self.record_of("private")), (self.open, True, True))
        self.reconcile(extra=self.SHUT, shop=f"{A} {B}")
        self.assertEqual((self.shut(), self.record_of("private")), (True, "nothing"))
        self.reconcile(shop=f"{A} {B}")
        self.assertFalse(self.shut())
        self.back("shop", closed)
        self.assertEqual((self.serving("shop"), self.shut(), self.record_of("private")), (closed, False, False))

    def test_the_commit_is_taken_back_and_git_asks_for_what_serves_already(self):
        self.reconcile(extra=self.SHUT, shop=A)
        closed = self.serving("shop")
        self.back("shop", self.open)
        self.reconcile(shop=A)
        self.assertEqual((self.serving("shop"), self.order, self.shut(), self.record_of("private")), (self.open, [], False, "nothing"))
        self.assertEqual(self.events, [("env.public", {"app": "shop", "env": "production", "release": self.open})])
        self.reconcile()
        self.assertEqual(self.events, [], "said once")
        self.reconcile(extra=self.SHUT, shop=A)                                      # and the other way round
        self.reconcile(shop=A)
        self.back("shop", closed)
        self.assertFalse(self.shut())
        self.reconcile(extra=self.SHUT, shop=A)
        self.assertEqual((self.serving("shop"), self.order, self.shut()), (closed, [], True))
        self.assertEqual([k for k, _ in self.events], ["env.private"])

    def test_going_back_says_what_stays_what_changes_and_what_would_refuse_it(self):
        def said(rid: str) -> tuple:
            now, old = (pctl.public_release(self.specs[r]) for r in (self.serving("shop"), rid))
            d = hostclaims.going_back(pctl, self.ctx, self.specs[rid], intel.release_diff(now, old))
            of = [c["area"] for c in d["changes"]]
            self.assertEqual(d["summary"], {area: of.count(area) for area in of})
            return [(c["area"], c["field"], c["before"], c["after"]) for c in d["changes"]], d["stays"], d["refused"]
        self.assertEqual(said(self.open), ([], [], []))
        self.reconcile(extra=self.SHUT, shop=A)
        self.assertEqual(said(self.open), ([], ["it stays private"], []))
        closed = self.serving("shop")
        self.reconcile(extra="memory = \"64m\"\n", shop=f"{A} {B}")
        self.assertEqual(said(closed), ([("resources", "memory", "64m", self.specs[closed]["env_config"]["memory"])],
                                        [f"it goes on answering on {A}, {B}", "it stays open to everybody"], []))
        self.assertEqual(said(self.open)[1], [f"it goes on answering on {A}, {B}"])
        self.reconcile(shop=B, other=f"{C} {A}")
        self.assertEqual(said(self.open), ([], [f"it goes on answering on {B}"], []))
        self.reconcile(shop="")                                                      # no public name left, and its own is another's by now
        changes, stays, refused = said(self.open)
        self.assertEqual((changes, stays), ([], []))
        self.assertRegex(refused[0], "already owned by other/production")
        self.reconcile(shop=D, other=C)
        self.assertEqual(said(self.open), ([("routing", "hosts", [D], [A, D])], [], []))
        self.specs[self.open]["violations"] = ["no longer allowed"]
        self.assertEqual(said(self.open)[2], ["no longer allowed"])


class Asked(Server):
    def test_a_deploy_that_drops_no_name_costs_no_look_at_the_other_apps(self):
        self.reconcile(old=f"{A} {B}", new=C)
        self.git(old=f"{A} {B} {D}")
        with mock.patch.object(hostclaims, "asked", side_effect=AssertionError("asked")):
            spec = self.build_spec(self.ctx, "old", "production")
            self.assertEqual(holds.decision(pctl, self.ctx, "old", "production", spec)["kind"], "deploy")
