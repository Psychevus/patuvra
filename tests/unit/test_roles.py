"""Who may run what: one table (pctl.required_role), closed by default.

Every command and action of the real parser is resolved here. What a read or deploy role may do is written out in
full, so a new action, or a change to an existing one, shows up as a failing test that someone has to decide on.
"""
import argparse
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402

READ = {"upgrade-list", "image-signatures", "scan", "scale", "objectives", "api-doc", "api-key list", "access devices", "access status", "actions", "ask", "audit", "autodeploy status", "automation status", "broker-access check", "release-integrity check", "image-gc",
        "build cache", "build log", "build recipe", "build status", "canary history", "canary status", "capacity", "catalog list", "config show", "console", "context",
        "crypto", "data", "org list", "usage", "events verify", "events key", "diff", "docker-guard status", "docker-guard check", "registry-fence status", "service check", "doctor", "domain status", "drift", "events list", "explain", "guide", "ingress",
        "egress", "ports", "servers list", "integrations list", "jobs history", "jobs list", "logs", "mcp", "metrics export", "net", "notify", "telemetry", "plan", "readiness", "recovery list", "recovery show", "releases", "release-step status", "repo check", "report", "setup",
        "signals", "situation", "standby status", "status", "users list", "users sso", "validate", "vault status", "watch"}
DEPLOY = {"servers deploy", "servers approve", "servers rollback", "servers restart", "approve", "autodeploy run", "canary abort", "canary promote", "build reset-cache", "build run", "build stop", "build work", "confirm", "deploy", "jobs resolve", "jobs run", "resume",
          "reconcile", "rehearse", "release-step done", "release-step rerun", "restart", "rollback", "routes refresh"}
NONE = {"init", "version", "convert"}


def namespaces():
    ap = pctl.build_parser()
    sub = next(a for a in ap._actions if isinstance(a, argparse._SubParsersAction))
    for name, sp in sorted(sub.choices.items()):
        base = {a.dest: a.default for a in sp._actions if a.dest != "help"}
        action = next((a for a in sp._actions if a.dest == "action" and a.choices), None)
        for act in (list(action.choices) if action else [None]):
            ns = argparse.Namespace(cmd=name, json=False, **{**base, **({"action": act} if act else {})})
            yield (f"{name} {act}" if act else name), ns


class Roles(unittest.TestCase):
    def test_the_whole_table(self):
        got = {"read": set(), "deploy": set(), "none": set(), "admin": set()}
        for label, ns in namespaces():
            got[pctl.required_role(ns)].add(label)
        self.assertEqual(got["read"], READ)
        self.assertEqual(got["deploy"], DEPLOY)
        self.assertEqual(got["none"], NONE)
        self.assertTrue({"destroy", "backup run", "secrets encrypt", "users invite", "access add", "vault push",
                         "repo connect", "servers add", "servers remove", "servers accept", "servers refuse", "servers serve", "build setup", "build remote", "build accept", "build serve"} <= got["admin"])

    def ns(self, argv):
        return pctl.build_parser().parse_args(argv)

    def test_flags_that_change_something_need_admin(self):
        for argv in (["ingress", "--apply"], ["ingress", "--off"], ["notify", "--set", "https://ntfy.sh/x"],
                     ["notify", "--off"], ["notify", "--test"], ["telemetry", "--set", "https://x.example"], ["telemetry", "--test"], ["telemetry", "--requests", "all"], ["telemetry", "--headers", "-"], ["telemetry", "--events", "off"], ["setup", "--apply"], ["setup", "--move-signer"],
                     ["console", "--list"], ["console", "--revoke", "all"], ["console", "--role", "admin"],
                     ["ask", "engine", "off"], ["users", "sso", "set"], ["users", "sso", "off"],
                     ["build", "recipe", "shop", "--eject", "/tmp/x"], ["build", "cache", "--apply"], ["mcp", "remote", "on"], ["mcp", "key", "ci"],
                     ["mcp", "remote", "something-new"], ["image-gc", "--apply"],
                     ["data", "shop", "production", "--set", "1"]):
            self.assertEqual(pctl.required_role(self.ns(argv)), "admin", argv)
        for argv, role in ((["console", "--role", "deploy"], "deploy"), (["mcp", "revoke", "all"], "deploy"),
                           (["mcp", "remote"], "read"), (["mcp", "remote", "status"], "read"), (["users", "sso"], "read"),
                           (["ingress", "--check"], "read"), (["ask", "what", "failed"], "read")):
            self.assertEqual(pctl.required_role(self.ns(argv)), role, argv)

    def test_a_role_below_the_need_is_refused_before_anything_runs(self):
        saved = pctl.caller
        pctl.caller = lambda: ("read", "tester")
        try:
            self.assertEqual(pctl.main(["users", "invite", "kim@example.com"]), 77)
            self.assertEqual(pctl.main(["mcp", "remote", "on"]), 77)
            self.assertEqual(pctl.main(["build", "run", "shop"]), 77)
        finally:
            pctl.caller = saved


if __name__ == "__main__":
    unittest.main()
