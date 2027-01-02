"""The broker's code does not reach the deploy engine (A-CONSOLIDATE; tools/arch/reach.py).

Bridge's changes to what runs are made by root units (pctl/rootcall.py). This keeps it that way: from any function of
the modules that run in the broker, the static call graph reaches none of the functions that start, stop or switch an
app's containers or write the release-command ledger, and none of those that run a backup, create, back up or drill a
stateful service or push the vault, and none of those that propose or commit a change to the desired state (an
app's settings, a clone, an import, a launch: A-CONSOLIDATE step 3). PAAS_REACH_TREE runs the same check on another
tree (on 0.22.0 it fails: release/evidence/review10/reach-0.22.0.txt; the data part also fails on 9ecf3c4:
reach-data-9ecf3c4.txt; the state part on 0.22.0 and 693ece9: release/evidence/apex3/reach-state-*.txt).

The size of what the broker's routes reach together has a ceiling (BUDGET). One route is outside it by design: the
analysis of a repository for a launch (/api/onboarding/analyze) reads an untrusted repository, which root must not
parse; it stays with the least privileged process, and moves with the broker to its own user (A-BROKER-UID).
"""
import importlib.util
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TREE = Path(os.environ.get("PAAS_REACH_TREE") or ROOT)
spec = importlib.util.spec_from_file_location("reach", ROOT / "tools" / "arch" / "reach.py")
reach = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reach)

# what runs in the broker's process: the console's own modules and what they hand requests to
BROKER_MODULES = ("console", "teamapi", "mcpremote", "ask", "users", "weblogin", "wgaccess", "access", "appscope",
                  "oidc", "webauthn", "apiv1", "apikeys")
ENGINE = ("pctl.deploy", "pctl.rollback", "pctl.teardown", "pctl.stage_release", "pctl.confirm_action",
          "transitions.deploy", "transitions.rollback", "transitions.teardown", "storedrelease.stage_release", "confirmed.confirm_action",
          "rollout.deploy", "canary.advance", "canary.abort", "jobs.step_mark", "jobs.run_release_step", "jobs.settle_before_removal",
          "jobs.resolve_step")
DATA = ("pctl.backup_run", "backupstate.backup_run", "services.create", "services.backup", "services.drill", "vault.push")
STATE = ("appsettings.propose", "appsettings.apply", "appsettings.commit_and_reconcile", "envclone.propose",
         "envclone.apply", "composeimport.propose", "composeimport.apply", "onboarding.propose", "onboarding.apply",
         "autodeploy.commit_state", "autodeploy.commit_files", "standalone.apply", "appfiles.propose", "appfiles.apply", "appfiles.remove")
UNTRUSTED_INPUT = ("/api/onboarding/analyze",)      # parses a repository: stays out of root (see above)
BUDGET = 3086                                       # lines every other POST route reaches together (0.22.0: 10,083)
# 3,000 up to R11-31 (2,929 on 9b3ab6d): its fix adds 142, brokeraccess.share and the ACL helpers it uses, reached
# through pctl.write_atomic, which runs them only as root (in the broker, share_with_broker returns at the uid check)
# 3,100 up to 0.25 (3,060): 0.26 adds 67 (and 69: which spans of a point-in-time archive are whole, read for the Data page), holds.resume with what it reads (an approval ends the hold of a release a person
# rolled back from; hold.json lies in the state the broker writes already) and the age of a dump in services.health

# 3,200 before: 23 more to refuse a half-written work tree before a file of it is read (desired.need_whole, TST-05) and to
# take the short form of a release id in an approval (OPX-23)
# 2,720 before: the lock in a module of its own, with who waits for it and for whom (turns.py, R14-83); the broker takes it
# for the vault and the domain, and never gives way
# 2,767 before: what left pctl.py is reached through the function of two lines that names it there (three lines for each of the
# 11 names the broker asks for, and not one function more)
# 2,734 before: questions to Docker go over its socket, not through the docker command (engineapi.py); the broker's socket is
# the Docker guard's, and what comes back is what the command read there
# 2,816 before: a deploy key gets the permissions ssh accepts before Bridge reads a repository with it (gitrepo.ssh_may_read;
# Bridge asks the repository itself, as its own user)
# 2,855 before: Bridge's own answer to "is the tunnel connected" and what others added to it, which stays (doors.tunnel,
# domains._merge); read-only questions to systemd and to the connector on this server
# 2,941 before: every event goes through unsent.tell, which keeps what does not arrive (as root), or leaves a file of its own for root (in the broker)
# 2,936 before: an environment's directory refuses a name that is a path (Ctx.env_dir); disconnecting what is not connected says so
# 2,995 before: whoever takes a lock goes by platform.toml as it is then (turns.fresh, R14-214): the broker takes two of them
# 3,012 before: whoever holds a lock goes on without its terminal (terminal.may_go), and a line of the log that nobody can read any more
# ends no work (terminal.say, R14-219)
# 3,034 before: what is remembered of a service is forgotten under this release's own name (readmodels.cache_file, R14-227)
# 0.26's own: a lock that root left closed to the broker is opened again (safefs.dir_lock), and joining stores only the step of
# the code that joined (users.accept_password); a value for somebody is made again when it looks like a key (redaction.clean)
# 3,039 before: the address of a repository on a server with nothing but git and SSH is taken as it is written (gitrepo._ssh_url, R14-305)
# 3,052 before: a value is taken for a key only when it is one from its beginning to its end (redaction._is_one, R14-310)
# 3,056 before: a command that may take longer than its unit asks systemd for the time (unittime.allow, R14-338); nobody listens to the broker
# 3,059 before: who reads the work tree of the state repository waits for a checkout that is at work (desired.hold, desired.reading, R14-365)

class Reach(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ix = reach.Index(TREE)
        cls.starts = [k for k in cls.ix.funcs if k.split(".")[0] in BROKER_MODULES]
        cls.got = cls.ix.reach(cls.starts)

    def test_the_engine_exists_where_it_is_looked_for(self):
        for k in ENGINE + DATA + STATE:     # a rename would make the next test pass for the wrong reason
            self.assertIn(k, self.ix.funcs, k)
        self.assertGreater(len(self.starts), 100)

    def test_no_broker_function_reaches_the_engine(self):
        self.assertEqual([k for k in ENGINE if k in self.got], [])

    def test_no_broker_function_reaches_backups_services_or_the_vault_push(self):
        self.assertEqual([k for k in DATA if k in self.got], [])

    def test_no_broker_function_proposes_or_commits_the_desired_state(self):
        self.assertEqual([k for k in STATE if k in self.got], [])

    def test_the_routes_together_stay_within_the_budget(self):
        table = reach.routes(TREE)
        for r in UNTRUSTED_INPUT:
            self.assertIn(r, table)
        got = set()
        for r, fn in table.items():
            if r not in UNTRUSTED_INPUT:
                got |= self.ix.reach([fn])
        self.assertLessEqual(sum(self.ix.lines[k] for k in got), BUDGET)

    def test_a_module_a_method_hands_back_is_followed(self):
        """console.Api._ig() returns the integrations module: up to A-BROKER-UID step 2 the graph stopped there, and
        Bridge's integration routes were measured at 7 to 84 lines (release/evidence/apex3/reach-accessors.txt)."""
        table = reach.routes(TREE)
        got = self.ix.reach([table["/api/integrations/connect"]])
        self.assertIn("integrations.save_secret", got)
        self.assertIn("integrations._encrypt", got)

    def test_the_eight_routes_that_used_to_commit_stay_small(self):
        table = reach.routes(TREE)
        for route in ("/api/app/settings/propose", "/api/app/settings/apply", "/api/env/clone/propose",
                      "/api/env/clone/apply", "/api/import/propose", "/api/import/apply", "/api/onboarding/propose",
                      "/api/onboarding/apply"):
            got = self.ix.reach([table[route]])
            self.assertLess(sum(self.ix.lines[k] for k in got), 400, route)

    def test_the_routes_that_used_to_run_them_stay_small(self):
        table = reach.routes(TREE)          # the vault keeps a read in the broker (status)
        for route in ("/api/backup", "/api/services/create", "/api/services/backup", "/api/services/drill"):
            got = self.ix.reach([table[route]])
            self.assertLess(sum(self.ix.lines[k] for k in got), 400, route)

    def test_the_three_routes_that_used_to_deploy_stay_small(self):
        table = reach.routes(TREE)
        for route in ("/api/rollback", "/api/canary", "/api/actions/confirm"):
            got = self.ix.reach([table[route]])
            self.assertLess(sum(self.ix.lines[k] for k in got), 400, route)


if __name__ == "__main__":
    unittest.main()
