"""Who may run what: the roles, how a caller's groups map to one, and the one table that decides, before anything
runs, which role a command line needs (docs/access.md, docs/threat-model.md). Standard library only; pctl.py
re-exports every name here.

pctl runs as root. Non-root operators (humans or AI agents) reach it only through sudo; sudo sets SUDO_UID (not
forgeable by the caller under env_reset/!setenv) and pctl maps the caller's groups to a role. File permissions
(state 0700, keys 0400) back this up."""
from __future__ import annotations

import contextlib
import grp
import os
import pwd

ROLES = {"none": 0, "read": 1, "deploy": 2, "admin": 3}


# full-sudo groups can become root anyway, so they are admins (not a weakening)
GROUP_ROLE = (("paas-admin", "admin"), ("sudo", "admin"), ("admin", "admin"), ("wheel", "admin"),
              ("paas-deploy", "deploy"), ("paas-ops", "read"))


CMD_ROLE = {"version": "none", "init": "none", "convert": "none", "status": "read", "releases": "read", "logs": "read", "plan": "read",
            "drift": "read", "capacity": "read", "doctor": "read", "explain": "read", "signals": "read",
            "diff": "read", "events": "read", "validate": "read", "audit": "read", "mcp": "read",
            "deploy": "deploy", "rollback": "deploy", "approve": "deploy", "resume": "deploy", "restart": "deploy", "reconcile": "deploy",
            "console": "read", "destroy": "admin", "edge": "admin", "boot": "admin", "backup": "admin",
            "secrets": "admin", "secrets-restore": "admin", "watchdog": "admin", "metrics": "admin",
            "dashboard": "admin", "serve": "admin", "broker": "admin", "routes": "deploy", "watch": "read", "net": "read", "host": "admin", "service": "admin", "actions": "read", "confirm": "deploy",
            "automation": "read", "recovery-kit": "admin", "export": "admin", "integrations": "read", "readiness": "read", "domain": "read", "context": "read", "situation": "read",
            "access": "read", "vault": "read", "crypto": "read", "autodeploy": "read", "build": "read", "setup": "read",
            "ingress": "read", "guide": "read", "notify": "read", "telemetry": "read", "usage": "read", "ask": "read", "catalog": "read", "config": "read", "import": "admin",
            "repo": "read", "users": "read", "report": "read", "jobs": "read", "bridge": "admin", "image-gc": "read", "data": "read",
            "rehearse": "deploy", "upgrade-list": "read", "image-signatures": "read", "scan": "read", "scale": "read", "egress": "read", "ports": "read", "objectives": "read", "api-doc": "read",
            "servers": "read"}


# A command whose actions need different roles lists them here; an action that is not listed needs admin, so a new
# action is closed until someone decides otherwise (tests/unit/test_roles.py keeps the whole table in view).
ACTION_ROLE = {"access": {"status": "read", "devices": "read"}, "broker-access": {"check": "read"}, "release-integrity": {"check": "read"}, "vault": {"status": "read"}, "events": {"list": "read", "verify": "read", "key": "read"},
               "domain": {"status": "read"}, "integrations": {"list": "read"}, "automation": {"status": "read"},
               "autodeploy": {"status": "read", "run": "deploy"},
               "build": {"status": "read", "log": "read", "recipe": "read", "run": "deploy", "work": "deploy",
                         "stop": "deploy", "reset-cache": "deploy", "cache": "read"},             # cache --apply: admin
               "catalog": {"list": "read"}, "config": {"show": "read"}, "repo": {"check": "read"},
               "api-key": {"list": "read"},                                                                 # add, revoke: admin
               "users": {"list": "read", "sso": "read"}, "org": {"list": "read"}, "routes": {"refresh": "deploy"},
               "jobs": {"list": "read", "history": "read", "run": "deploy", "resolve": "deploy"},   # tick, exec, copied: admin
               "docker-guard": {"status": "read", "check": "read"},                                          # serve: admin
               "registry-fence": {"status": "read"},                                         # apply, remove: admin
               "canary": {"status": "read", "history": "read", "promote": "deploy", "abort": "deploy"},
               "release-step": {"status": "read", "rerun": "deploy", "done": "deploy"},
               "metrics": {"export": "read"},
               "recovery": {"list": "read", "show": "read"},                                 # prove, files, images, restore: admin
               "standby": {"status": "read"},
               "servers": {"list": "read", "deploy": "deploy", "approve": "deploy", "rollback": "deploy", "restart": "deploy"},      # add, remove, accept, refuse, serve: admin
               "service": {"check": "read"}}                                               # the rest: admin                                               # collect: admin


MCP_ROLE = {"remote": "read", "status": "read", "grants": "read", "revoke": "deploy"}     # on, off, key: admin


def required_role(args) -> str:
    """The role a command line needs, decided before anything runs. The commands check again where they act
    (defence in depth), but this is the one place that says who may run what."""
    c = args.cmd
    need = CMD_ROLE.get(c, "admin")
    if c in ACTION_ROLE:
        need = ACTION_ROLE[c].get(getattr(args, "action", None), "admin")
    flags = {"users": args.cmd == "users" and args.action == "sso" and (args.target or "status") != "status",
             "build": c == "build" and (args.action == "recipe" and bool(args.eject)
                                        or args.action == "cache" and bool(args.apply)),
             "ingress": c == "ingress" and bool(args.apply or args.off),
             "ports": c == "ports" and bool(args.apply),
             "notify": c == "notify" and bool(args.set or args.off or args.test),
             "telemetry": c == "telemetry" and bool(args.set or args.off or args.test or args.requests or args.events or args.traceparent or args.headers),
             "usage": c == "usage" and bool(args.on or args.off or args.url or args.new_secret or args.test or args.resend),
             "setup": c == "setup" and bool(args.apply or args.move_signer),
             "data": c == "data" and args.set_epoch is not None,
             "console": c == "console" and bool(args.list or args.revoke),
             "ask": c == "ask" and bool(args.words) and args.words[0] == "engine",
             "upgrade-list": c == "upgrade-list" and bool(args.done),
             "image-signatures": c == "image-signatures" and bool(args.fetch),
             "scan": c == "scan" and bool(args.now or args.timer or args.accept),
             "image-gc": c == "image-gc" and bool(args.apply or args.grace_days is not None or args.settle)}
    if flags.get(c):
        need = "admin"
    if c == "console" and ROLES[args.role] > ROLES[need]:
        need = args.role                                    # a session of a role needs that role
    if c == "mcp" and args.words:
        w = args.words
        need = MCP_ROLE.get(w[1] if w[0] == "remote" and len(w) > 1 else w[0], "admin")
    return need


# A system user of the platform's own runs one command and nothing else: the console broker's user (A-BROKER-UID step
# 3b) runs the broker, whose requests carry their roles in the sessions it checks. Any other command it starts gets
# role none, as for every other user that is not root.
OWN_USERS = {"paas-broker": frozenset({"broker"})}


def own_user_may(cmd: str) -> bool:
    """The caller is not root but one of the platform's own users, and cmd is the one it runs."""
    if os.geteuid() == 0:
        return False
    try:
        name = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return False
    return cmd in OWN_USERS.get(name, frozenset())


def caller() -> tuple[str, str]:
    """(role, name) of whoever invoked pctl."""
    if os.geteuid() != 0:
        return "none", pwd.getpwuid(os.getuid()).pw_name
    sudo_uid = os.environ.get("SUDO_UID")
    if not sudo_uid or sudo_uid == "0":
        return "admin", "root"
    pw = pwd.getpwuid(int(sudo_uid))
    names = set()
    for gid in os.getgrouplist(pw.pw_name, pw.pw_gid):
        with contextlib.suppress(KeyError):
            names.add(grp.getgrgid(gid).gr_name)
    for group, role in GROUP_ROLE:
        if group in names:
            return role, pw.pw_name
    return "none", pw.pw_name

