"""The command line: its arguments and help, and the dispatch from a parsed command to the platform's functions in
pctl.py. Nothing here keeps state or touches the system by itself: every action goes through the pctl module, so
that pctl.py stays the one place that does things (and tests can replace its functions). Who may run a command is
decided in roles.py before main() dispatches it. pctl.py keeps main(), build_parser() and the other names that
used to live there."""
from __future__ import annotations

import argparse
import contextlib
import errno
import json
import os
import re
import signal
import sys
from pathlib import Path

from product import PRODUCT, instance as instance_identity
import dockerask  # noqa: E402
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
import terminal  # noqa: E402

pctl = None   # the pctl module (whichever name it was loaded under), set by bind() before anything here runs


def bind(module) -> None:
    global pctl
    pctl = module


HELP = {
    "version": "show versions",
    "status": "health, releases and memory of every app environment",
    "plan": "dry run: what reconcile would change, with risk scores (no side effects)",
    "deploy": "deploy what Git says for one app environment (health-gated blue/green)",
    "rollback": "switch back to a previously healthy release (works offline)",
    "resume": "deploy what Git asks for again after a rollback by a person held it back (docs/rollback.md)",
    "restart": "start the release that serves once more, in new containers (what it reads or does only at its start, such as the address of its database or a migration, comes up to date)",
    "approve": "approve a release that is waiting because of its risk score",
    "reconcile": "converge every app environment to the latest signed commit",
    "releases": "release history of one app environment",
    "diff": "compare two releases (default: previous -> live)",
    "logs": "recent logs of one service (secrets redacted)",
    "events": "unified audit trail of deploys, rollbacks, failures, backups; export --since T [--until T] [--out FILE]: from the journal, with who sent each event, compared with the events file (admin); with --sign a file that proves who made it; verify FILE ... | key",
    "doctor": "diagnose the platform: observations, likely causes, next steps",
    "situation": "what changed, why, what is affected, what could fail next, what to do, can I recover",
    "explain": "explain the last failed deploy of an app environment and how to recover",
    "signals": "golden signals (traffic, 5xx rate, latency) per release from proxy logs",
    "drift": "differences between Git desired state and what is running",
    "audit": "security audit: exposure, privileges, unmanaged containers, plaintext secrets",
    "capacity": "memory budget, commitments and growth forecast",
    "objectives": "apps that promise their visitors something (slo_error_rate, slo_p95_ms): how much of what is allowed is used up, and what is broken since when",
    "egress": "apps that may go to some places only (egress = [...] in paas.toml): which ones, and what was refused in the last week",
    "ports": "TCP ports of this server that apps have (MQTT, Git over SSH, a game): who may connect, who was turned away; --apply opens them in the firewall (admin)",
    "scale": "apps whose number of copies follows their load (replicas_max): how many run, what was measured, what was changed last",
    "validate": "check an app manifest against the platform policy",
    "init": f"detect a project's framework and generate {PRODUCT['name']} manifests (no root needed)",
    "servers": "several servers in one Bridge (docs/servers.md): list [NAME] | add NAME HOST | remove NAME | deploy, approve, rollback, restart SERVER APP ENV; on the other server: accept NAME | refuse [NAME]",
    "standby": "a warm standby server: pair, ship and hand-over (on this server), accept, warm, status and promote (on the standby), unpair (on either)",
    "env": "clone an app environment: the same settings under new host names, private by default; --secrets copy and --data copy its secrets and its databases and volumes (once, when the clone's first release creates them)",
    "convert": "read another platform's deploy file (fly.toml, render.yaml, app.json + Procfile, Kamal, Railway, netlify.toml) and show what it becomes here (no root needed; Launch uses it too)",
    "console": f"open the {PRODUCT['console']} console (prints a one-time link)",
    "serve": "run the console API server in one process (tests and development)",
    "broker": "run the root half of the console (paas-console-broker.socket; the HTTP front is unprivileged)",
    "routes": "refresh: re-address the releases being served after container restarts (paas-routes.service)",
    "watch": "outside-in check of public hostnames (DNS, HTTPS, certificate, provider failures)",
    "host": "what this machine really does: measured storage, flush latency, CPU, a safe memory budget (--measure)",
    "net": "network per address family: addresses, gateways, firewall parity, what is reachable (--probe: egress tests)",
    "service": "stateful services: list | show | create KIND NAME | backup | drill | restore | start | stop | delete | resize NAME | check",
    "destroy": "remove an app environment (keeps volumes unless --purge-volumes)",
    "watchdog": "policy-driven self-healing pass (timer)",
    "boot": "restore edge and active releases after a host start",
    "edge": "start/reload the edge proxy",
    "backup": "encrypted backups: status | run | verify | restore-test | recovery | note-drill | facts (root's record for Bridge)",
    "recovery": "if this server were lost now: show | recovery points: list [--stored], show ID | prove (what is due) | files NAME --to DIR: "
                "an app's files as they were (--put-back, --new: a volume that is gone) | images: those that are gone from the registry | "
                "restore: this server from a recovery kit and the backups; shows the plan, --yes does it (admin)",
    "metrics": "collect a metrics sample (timer) | export (print the Prometheus/OpenMetrics snapshot)",
    "domain": "platform domain: status | plan | apply | verify  [--domain D] [--email owner@...] (plan/apply/verify: admin)",
    "access": "private access to Bridge: status | enable --host bridge.D | add DEVICE [--pubkey K] [--role R] | psk DEVICE | remove DEVICE | web setup|status|off"
              " | devices | dns | tls | disable  (WireGuard; SSH always works; changes: admin)",
    "vault": "experimental encrypted off-site copy in a private Telegram channel: status | connect | recipient add KEY | push | check"
             " | proof LINE | challenge [verify CODE] | package | cleanup",
    "crypto": "cryptographic posture per channel, measured on this host: post-quantum hybrid, symmetric, classical (docs/crypto.md)",
    "context": "one typed document for agents and new sessions: state, gaps, findings, trust, recovery, agent contract",
    "readiness": "production readiness from verified facts, with the next action for each gap",
    "guide": "getting started: what is set up on this server and the one next step (changes nothing)",
    "report": "this server's kind, versions and health counts for a bug or beta report, without names or addresses",
    "canary": "evidence-gated canaries (strategy = \"canary\"): status [APP] | promote APP ENV | abort APP ENV [--reason] | history APP [ENV]: how each ended, and what every step was judged on",
    "data": "the epoch of an environment's data ([data] in paas.toml), and who wrote it; --set N after a restore (admin)",
    "rehearse": "try the way back on a copy: the next release (or RELEASE) runs on it, then the one that serves; does that still answer "
                "as before? --list shows earlier ones (deploy)",
    "release-step": "a release command that was cut off half way: status | rerun (run it again) | done (it completed)",
    "docker-guard": "the policy proxy in front of the Docker socket: status (refusals) | check (existing containers it would refuse) | serve",
    "registry-fence": "the image registry answers root only: status | apply (admin, also at boot) | remove (admin)",
    "api-key": "keys for programs that use the versioned API (docs/api-v1.md): list | add NAME --role read|deploy|admin [--app A ...] [--days 90] | revoke ID|all (admin)",
    "api-doc": "the versioned API as an OpenAPI 3.1 document",
    "bridge": "Bridge's changes to what runs and to the data (rollback, canary, confirmed requests, backups, services, vault push), started by its broker as root units",
    "hostctl": "the broker's only way to systemd: serve (paas-hostctl.socket; checks every systemctl/systemd-run)",
    "jobs": "scheduled jobs of live releases ([jobs.NAME] in paas.toml): list [APP] | history APP ENV JOB [-n N] | run APP ENV JOB"
            " (deploy) | resolve APP ENV JOB RUN (deploy: that run is over, though Docker does not say so) | copied (admin: this server was put back"
            " from a snapshot of its provider) | tick (the timer, admin)",
    "telemetry": "events, deploys and requests to an OpenTelemetry collector: how it stands; --set URL, --headers FILE, --requests all|errors|0.1|none, --test, --off (admin to change or test)",
    "notify": "where failures and approvals are sent (notify_url); --set URL, --second URL, --off, --test, --alive URL (admin to change or test)",
    "ask": "Ask Bridge: status, engine cloud|off (admin), or ask a question (connect a provider in Integrations first)",
    "config": "server settings Bridge may change (memory budget, limits, risk gate, builds): show | set KEY=VALUE ... (set: admin)",
    "users": "people who sign in on the web sign-in address: list | invite EMAIL [--role R] [--days N] | role WHO ROLE | apps WHO [APP=read|deploy ...] | disable|enable|remove WHO | reset WHO | set WHO [--email E] [--name N] | revoke-invite ID | sso [status|set|off] (all but list: admin)",
    "org": "organizations: some of the apps and the people who work on them (docs/organizations.md): list [ID] | make ID [NAME] [--customer ID] | change ID [NAME] [--customer ID] | apps ID APP ... |"
           " person ID WHO read|deploy|manager [APP=none|read|deploy ...] | invite ID EMAIL [ROLE] [APP=ROLE ...] | leave ID WHO | remove ID (all but list: admin)",
    "usage": "what each app used, by the hour, for whoever sends a bill (docs/usage.md): this month, --month 2026-12, --since/--until, --by hour|day|month, --csv; --on, --off, --url URL, --test, --resend SINCE,"
             " --new-secret (admin to change, test or send)",
    "repo": "where an app's code comes from: connect APP URL [--fingerprint FP] | key APP [--rotate] | check APP | trust HOST [--port N] [--fingerprint FP] | forget-key APP (all but check: admin)",
    "catalog": "ready-made apps: list | fetch ID (verified copy into this server's registry) | launch ID --name N [--host H] [--public] (admin)",
    "import": "an app from a Docker Compose file: compose FILE [--name N] (review; --yes imports, --out DIR writes the files) | status N | finish N (admin)",
    "ingress": "direct HTTPS without a tunnel: TLS on ports 80/443 of this server; shows the plan, --apply switches it on, --off off, --check verifies certificates (admin)",
    "setup": "standalone setup on this server: state repository, signing key and image registry; shows the plan, --apply does it (admin)",
    "integrations": "integration center: list | check P | connect P (JSON on stdin) | disconnect P | verify-lock | rekey (admin)",
    "broker-access": "what the console broker's own user may reach of root's files (ACLs): check | apply (admin; bootstrap runs it)",
    "image-gc": "images no release needs: what would go and why the rest stays | --apply removes them (admin; paas-image-gc.timer runs it daily) | --settle (admin)",
    "scan": "known faults in the images that run here, from the last look at them | APP: all that was found in its image | --now: look now | --accept ID --reason TEXT [--days N] (admin)",
    "image-signatures": "which images from outside need whose signature, and what that says of those that run | --fetch APP [--from REFERENCE]: ask their registries again (admin)",
    "release-integrity": "stored releases root would refuse (changed after root wrote them): check | seal-legacy [--again] (admin; bootstrap runs it)",
    "upgrade-list": "what an upgrade asks of this server and its apps, and what of it is done | --done POINT [--where APP/ENV]: where only you can see it (admin) | --back-to X.Y.Z: what an older release does not know of what is used here",
    "recovery-kit": "encrypt the keys a restore needs (not in any backup) for the owner's offline storage | --confirm CODE: you opened it",
    "export": "every app's configuration, databases, volumes and images in open formats, enough for a new server too: --to NEW_DIR [--no-volumes] [--pause S] | --check DIR (admin)",
    "automation": "background jobs: status | pause JOB --reason TEXT | resume JOB (pause/resume: admin)",
    "autodeploy": "push-to-deploy from GitHub: status | run [APP] [--dry-run] [--retry]  (run: deploy role; the timer runs it every minute)",
    "build": "builds on this server (build = \"server\"): status | log APP [SHA] | run APP [--ref BRANCH] [--dockerfile PATH] | recipe APP [--ref BRANCH] [--eject DIR] | setup [--refresh] (admin) | stop | reset-cache APP | "
             "remote [HOST [--fingerprint F]] | remote --off: on another machine | accept --key K --from ADDRESS | accept --off: for another server (admin)",
    "dashboard": "render the static status page",
    "secrets": "an app's secrets: list APP ENV (names only) | set APP ENV KEY ... (a new value, typed or from a pipe) | unset APP ENV KEY ... | "
               "encrypt: a dotenv file for the state repository (admin)",
    "secrets-restore": "re-materialise secrets on tmpfs (docker.service pre-start)",
    "actions": "actions requested by AI agents that wait for a human",
    "confirm": "execute an action requested by an agent (human confirmation)",
    "mcp": "Model Context Protocol: on stdio, or remote over HTTPS with sign-in through Bridge (docs/mcp.md)",
}


EXAMPLES = """examples:
  pctl status                       what is running and is it healthy?
  pctl plan                         what would the next reconcile do?
  pctl deploy shop production       deploy what Git says, with progress
  pctl rollback shop production     back to the previous healthy release
  pctl explain shop production      why did the last deploy fail?
  pctl doctor                       everything that needs attention
  pctl init ./shop --name shop      generate manifests for a repository
  pctl console --role deploy        open the web console
add --json to any command for machine-readable output."""


def _record_peak() -> None:
    """The unit's memory peak for the footprint evidence; never the reason a run fails."""
    with contextlib.suppress(Exception):
        pctl.record_unit_peak(pctl.Ctx())


def either_order(argv: list[str]) -> list[str]:
    """`release-step APP ENV rerun` as well as `release-step rerun APP ENV`: hints of releases up to 0.25 printed the first,
    which their own parser refused, to a person in the middle of an incident. And `help [COMMAND]`, which the
    documentation has named since 0.9. And --json behind the command, where the help says it can be added."""
    if argv and "--json" in argv[1:(argv.index("--") if "--" in argv else None)]:
        i = argv.index("--json", 1)
        argv = ["--json", *argv[:i], *argv[i + 1:]]
    if argv[:1] == ["help"]:
        return [*argv[1:], "--help"]
    kinds = ("status", "rerun", "done")
    if "release-step" in argv:
        i = argv.index("release-step") + 1
        w = argv[i:i + 3]
        if len(w) == 3 and w[2] in kinds and w[0] not in kinds:
            return [*argv[:i], w[2], w[0], w[1], *argv[i + 3:]]
    return argv


def words_first(ap: argparse.ArgumentParser, argv: list[str]) -> list[str]:
    """`secrets set --out DIR shop production KEY` as well as with the option at the end: up to Python 3.12.6 argparse gives a
    list of words that may be empty nothing at the first option, and calls the words behind it unrecognized."""
    subs = next(a.choices for a in ap._actions if isinstance(a, argparse._SubParsersAction))
    i = next((n for n, w in enumerate(argv) if w in subs), len(argv))
    known, words, options, left = subs[argv[i]]._option_string_actions if i < len(argv) else {}, [], [], iter(argv[i + 1:])
    for w in left:
        if not w.startswith("-") or w == "-":
            words.append(w)
            continue
        option = known.get(w.partition("=")[0])
        if option is None or option.nargs not in (None, 0):              # `--`, a list, an abbreviation, a mistake: as it was typed
            return argv
        options += [w] if option.nargs == 0 or "=" in w else [w, *(v for v in [next(left, None)] if v is not None)]
    return [*argv[:i + 1], *words, *options]


def _state(cmd, target) -> None:
    """What runs, and what is asked of it."""
    cmd("version"); cmd("status"); cmd("drift"); cmd("audit"); cmd("capacity"); cmd("doctor"); cmd("watchdog"); cmd("boot")
    cmd("situation")
    cmd("dashboard"); cmd("secrets-restore")
    p = cmd("mcp"); p.add_argument("words", nargs="*", help="nothing: serve MCP on stdio | remote [status|on|off] | "
                                                           "grants | revoke ID|all | key NAME")
    p.add_argument("--host", help="remote on: the host name the MCP endpoint answers on (e.g. mcp.example.org)")
    p.add_argument("--bridge", help="remote on: the Bridge address people sign in on (https://bridge.example.org)")
    p.add_argument("--no-route", action="store_true", help="remote on/off: leave the tunnel and DNS alone (route the host yourself)")
    p.add_argument("--role", choices=["read", "deploy"], help="remote on: the most an agent may get; key: its role")
    p.add_argument("--days", type=int, default=90, help="key: how long the connection key works (1-365, default 90)")
    p = cmd("validate"); p.add_argument("app"); p.add_argument("--repo", help="state repo checkout (admin only)")
    p = cmd("plan"); p.add_argument("app", nargs="?"); p.add_argument("env", nargs="?")


def _releases(cmd, target) -> None:
    """One environment's releases: deploy, undo, look at them."""
    p = target(cmd("deploy")); p.add_argument("--approve", action="store_true", help="skip the risk gate (audited)")
    p.add_argument("--dry-run", action="store_true", help="show the plan for this app environment and exit")
    target(cmd("approve"), release=True)
    target(cmd("resume")); target(cmd("restart"))
    p = target(cmd("rollback")); p.add_argument("--to", metavar="RELEASE", help="specific previously active release id")
    p.add_argument("--dry-run", action="store_true", help="show what would change and exit")
    p.add_argument("--schema-changed-ok", action="store_true",
                   help="go back although a database changed since that release ran (docs/rollback.md)")
    p = cmd("reconcile"); p.add_argument("--retry-failed", action="store_true", help="also retry releases that failed before")
    target(cmd("releases")); target(cmd("explain"))
    p = target(cmd("diff")); p.add_argument("frm", nargs="?", metavar="FROM"); p.add_argument("to", nargs="?", metavar="TO")
    p = target(cmd("logs")); p.add_argument("--service", help="default: the one visitors reach"); p.add_argument("-n", type=int, default=100)
    p.add_argument("--release", default=None, help="the end of the log a failed release left (12 characters are enough)")
    p.add_argument("--grep", metavar="TEXT", help="only lines with this text, looked for back in time (large and small letters alike)")
    p.add_argument("--since", help="not older than: 30m, 2h, 7d, or a time like 2026-12-30T14:00"); p.add_argument("--until", help="not newer than, written the same way")
    p = target(cmd("signals")); p.add_argument("--minutes", type=int, default=60)
    p = cmd("events"); p.add_argument("action", nargs="?", default="list", choices=["list", "export", "verify", "key"]); p.add_argument("files", nargs="*", help="verify: signed exports, each with its .sig beside it")
    p.add_argument("-n", type=int, default=50); p.add_argument("--since", help="export: from (journalctl time); with --sign also `last`: where the last one ended")
    p.add_argument("--sign", action="store_true", help="export: also OUT.sig, a signature of this server, and a number that follows the last one"); p.add_argument("--org", metavar="ID", help="export --sign: only what is about this organization's apps and people")
    p.add_argument("--key", metavar="FILE", help="verify: the server's public key (pctl events key); without it this server's own")
    p.add_argument("--until", help="export: until"); p.add_argument("--out", help="export: a new file (0600)")
    p.add_argument("--run", help="list: only the events of one run (a Bridge action's root unit, one pctl command)")
    cmd("actions")
    p = cmd("confirm"); p.add_argument("id", help="action id printed by an agent's request")
    p = target(cmd("destroy")); p.add_argument("--purge-volumes", action="store_true"); p.add_argument("--yes", action="store_true")
    p = cmd("edge"); p.add_argument("action", choices=["up", "reload", "tunnel-binary", "ingress-binary"])
    cmd("guide")
    cmd("report")


def _steps(cmd, target) -> None:
    """What a release goes through, and what the platform runs for itself."""
    p = cmd("canary"); p.add_argument("action", nargs="?", default="status", choices=["status", "promote", "abort", "history"])
    p.add_argument("words", nargs="*", metavar="APP [ENV]")
    p.add_argument("--reason", default="", help="abort: why (kept in the history)")
    p.add_argument("--schema-changed-ok", action="store_true",
                   help="abort: retreat although the database changed since the previous release ran")
    p = cmd("data"); p.add_argument("app"); p.add_argument("env"); p.add_argument("--set", type=int, metavar="N", dest="set_epoch")
    p = target(cmd("rehearse")); p.add_argument("release", nargs="?", help="a stored release (default: what Git asks for)")
    p.add_argument("--list", action="store_true", help="the verdicts that are kept")
    p = cmd("release-step"); p.add_argument("action", nargs="?", default="status", choices=["status", "rerun", "done"])
    p.add_argument("app"); p.add_argument("env")
    p.add_argument("--release", default=None, help="the release (default: the one whose command was cut off)")
    p.add_argument("--after-restore", action="store_true", help="rerun: a command that finished, because its database was put back by "
                   "hand to a state from before it (pctl's own restores mark it themselves)")
    p = cmd("docker-guard"); p.add_argument("action", nargs="?", default="status", choices=["status", "check", "serve"])
    p.add_argument("--idle", type=int, default=0, help=argparse.SUPPRESS)
    p = cmd("registry-fence"); p.add_argument("action", nargs="?", default="status", choices=["status", "apply", "remove"])
    p = cmd("hostctl"); p.add_argument("action", choices=["serve"]); p.add_argument("--idle", type=int, default=600)
    import rootcall
    p = cmd("bridge"); p.add_argument("action", choices=list(rootcall.SHAPES))
    p.add_argument("words", nargs="*"); p.add_argument("--by", required=True); p.add_argument("--to")
    p.add_argument("--schema-changed-ok", action="store_true"); p.add_argument("--memory")


def _bring_in(cmd, target) -> None:
    """Scheduled jobs, repositories, ready-made apps, imports."""
    p = cmd("jobs"); p.add_argument("action", nargs="?", default="list", choices=["list", "history", "run", "resolve", "copied", "tick", "exec"])
    p.add_argument("words", nargs="*", metavar="APP [ENV JOB [RUN]]")
    p.add_argument("-n", type=int, default=20, help="history: how many entries")
    p.add_argument("--slot", type=int, help=argparse.SUPPRESS)
    p.add_argument("--trigger", default="manual", help=argparse.SUPPRESS)
    p = cmd("repo"); p.add_argument("action", choices=["connect", "key", "check", "trust", "forget-key"])
    p.add_argument("target", help="the app (connect, key, check, forget-key) or the host (trust)")
    p.add_argument("url", nargs="?", help="connect: the repository's address (https, or git@host:owner/repo.git)")
    p.add_argument("--fingerprint", help="the SHA256 fingerprint of the host's key, as its admin publishes it")
    p.add_argument("--port", type=int, help="trust: the host's SSH port (default 22)")
    p.add_argument("--rotate", action="store_true", help="key: make a new key (the old one stops working)")
    p = cmd("catalog"); p.add_argument("action", nargs="?", default="list", choices=["list", "fetch", "launch"])
    p.add_argument("id", nargs="?", help="the ready-made app (pctl catalog lists them)")
    p.add_argument("--name", help="with launch: the app's name (default: the catalog id)")
    p.add_argument("--host", help="with launch: its host name (default: <name>.<domain>)")
    p.add_argument("--public", action="store_true", help="with launch: public at once instead of private until you publish it")
    p = cmd("import"); p.add_argument("action", choices=["compose", "status", "finish"])
    p.add_argument("target", help="compose: the Compose file (- for stdin); status, finish: the app name")
    p.add_argument("--name", help="the app's name")
    p.add_argument("--host", action="append", default=[], help="its host name (repeat for more; default <name>.<domain>)")
    p.add_argument("--route", help="the service that serves the web (default: the one that publishes a web port)")
    p.add_argument("--port", type=int, help="its port (default: the port it publishes)")
    p.add_argument("--health", help="the path the platform checks after a deploy (default /)")
    p.add_argument("--memory", help="memory for each service (default: the file's largest limit, else 512m)")
    p.add_argument("--env-file", action="append", default=[], metavar="FILE", help="its .env file, with the values of its variables (repeat for the files its env_file names)")
    p.add_argument("--set", action="append", default=[], metavar="VAR=VALUE", help="a value for a ${VAR} of the file (goes before --env-file)")
    p.add_argument("--secret", action="append", default=[], metavar="VAR", help="treat this ${VAR} as a secret")
    p.add_argument("--plain", action="append", default=[], metavar="VAR", help="treat this ${VAR} as plain configuration")
    p.add_argument("--public", action="store_true", help="public at once instead of private until you publish it")
    p.add_argument("--yes", action="store_true", help="import now (copy the images, commit, deploy)")
    p.add_argument("--out", help="copy the images and write the app's files into this directory (to commit yourself)")


def _server_settings(cmd, target) -> None:
    """The server's settings, notifications, HTTPS."""
    p = cmd("config")
    p.add_argument("action", nargs="?", choices=["show", "set"], default="show")
    p.add_argument("pairs", nargs="*", metavar="KEY=VALUE", help="with set: the settings to change")
    p = cmd("notify"); g = p.add_mutually_exclusive_group()
    g.add_argument("--set", metavar="URL", help="send notifications to this address (https; ntfy, Slack, Mattermost, Discord or JSON)")
    g.add_argument("--second", metavar="URL", help="a second address, for what the first one does not take; 'off' ends it")
    g.add_argument("--off", action="store_true", help="stop sending notifications, to both addresses")
    g.add_argument("--alive", metavar="URL", help="call this address every five minutes, so that a service elsewhere can tell you when the whole server is down; 'off' ends it")
    g.add_argument("--test", action="store_true", help="send a test notification to each address now and report what it answered")
    p.add_argument("--format", choices=["json", "ntfy", "slack", "discord", "auto"], help="with --set or --second: what the address expects (default: auto)")
    p = cmd("telemetry"); g = p.add_mutually_exclusive_group()
    g.add_argument("--set", metavar="URL", help="send to this OTLP/HTTP address (without /v1/traces), from now on")
    g.add_argument("--off", action="store_true", help="stop sending; the address and its key are forgotten")
    g.add_argument("--test", action="store_true", help="send one record and one span now and report what the address answered")
    p.add_argument("--headers", metavar="FILE", help="a file with lines like `Authorization: Bearer …` (- reads them from the input); kept where only root reads it")
    p.add_argument("--requests", metavar="WHICH", help="all (as at first), errors, none, or a share like 0.1, with every error")
    p.add_argument("--events", choices=["on", "off"], help="events and deploys (on at first)")
    p.add_argument("--traceparent", choices=["on", "off"], help="give each request a trace that the app's own spans can join (on at first)")
    p = cmd("ask"); p.add_argument("words", nargs="*", help="status | engine cloud|off | a question in quotes")
    p = cmd("ingress"); g = p.add_mutually_exclusive_group()
    g.add_argument("--apply", action="store_true", help="switch direct HTTPS on: open 80/443 and start the TLS ingress (admin)")
    g.add_argument("--off", action="store_true", help="switch it off: stop the ingress and close both ports (admin)")
    g.add_argument("--check", action="store_true", help="order and verify the certificate of every routed name")
    p.add_argument("--console", action=argparse.BooleanOptionalAction, default=None,
                   help="with --apply: publish Bridge at the web sign-in host (needs pctl access web setup); --no-console stops it")
    p.add_argument("--intake", action=argparse.BooleanOptionalAction, default=None,
                   help="with --apply: let CI deliver images over direct HTTPS (/_paas/ of the intake address); --no-intake stops it")
    p.add_argument("--intake-host", metavar="NAME", help="with --apply --intake: the public name CI delivers to (becomes intake_audience)")
    p.add_argument("--email", help="contact address for the certificate authority (optional, with --apply)")
    p.add_argument("--ca", help='ACME directory URL, or "internal" for the proxy\'s own CA (with --apply; default Let\'s Encrypt)')


def _backups(cmd, target) -> None:
    """Backups, recovery, the kit."""
    p = cmd("backup"); p.add_argument("action", choices=["status", "run", "verify", "restore-test", "lock-rules", "recovery",
                                                         "facts", "verify-lock", "note-drill"])
    p.add_argument("--months", type=int, default=24); p.add_argument("--lock-days", type=int, default=45)
    p.add_argument("--verify", action="store_true",
                   help="run: then check a tenth of the repository's data, also after an incomplete run (the nightly unit)")
    p.add_argument("--if-configured", action="store_true",
                   help="run, verify: do nothing (exit 0) while backup_env does not exist (the nightly unit)")
    p.add_argument("--all-data", action="store_true", help="verify: read every byte of the repository, not a tenth (hours for a large one)")
    p.add_argument("--result", type=Path, metavar="FILE", help="note-drill: the JSON a restore on another machine ended with "
                   "(poc/backup-drill.sh, or pctl --json recovery restore --yes)")
    p = cmd("recovery"); p.add_argument("action", choices=["list", "show", "prove", "files", "images", "restore"])
    p.add_argument("point", nargs="?", help="a recovery point's id or time, or the beginning of one (restore: the newest complete one; show: without one, what "
                   "would come back if this server were lost now). files: APP/ENV/VOLUME, a volume's name or a granted directory; without one, what there is")
    p.add_argument("--to", metavar="DIR", help="files: a new directory (absolute path). Nothing an app has now is touched")
    p.add_argument("--from", dest="from_", metavar="POINT", help="files, images: as of this recovery point (its id or time, or the beginning of one; "
                   "default: the newest that has them)")
    p.add_argument("--put-back", action="store_true", help="files: an app's volume that is gone from this server, in its place again")
    p.add_argument("--new", action="store_true", help="files: a new, empty volume in the place of one that is gone, when nobody needs what was in it")
    p.add_argument("--stored", action="store_true", help="list: what the repository holds, not what this server wrote down")
    p.add_argument("--all", action="store_true", help="prove: everything, not only what was last proven a week ago")
    p.add_argument("--kit", type=Path, metavar="KIT.TGZ", help="restore: the decrypted recovery kit (age -d kit.age > kit.tgz)")
    p.add_argument("--repository", metavar="REPO", help="restore: a copy of the repository at another place (restic's notation, "
                   "e.g. a directory), or an export: export:/DIR")
    p.add_argument("--accept-differences", action="store_true", help="restore: keep databases that are not what their backup "
                   "recorded about itself (the differences are named)")
    p.add_argument("--no-start", action="store_true", help="restore: put everything back and start no app (then: pctl boot)")
    p.add_argument("--yes", action="store_true", help="restore: do it (without it: what would be done)")
    p = cmd("export"); way = p.add_mutually_exclusive_group(required=True)
    way.add_argument("--to", metavar="DIR", help="a new directory (absolute path)")
    way.add_argument("--check", metavar="DIR", help="an export made before: is every file as it was written, and did this server write it")
    p.add_argument("--no-volumes", action="store_true", help="leave the volumes and the directories apps were given out")
    p.add_argument("--pause", type=float, metavar="SECONDS", default=10, help="how long the containers of an app may stand still while the files they just "
                   "wrote are read, so that all of its files are of one moment (default 10; --no-pause: never)")
    p.add_argument("--no-pause", dest="pause", action="store_const", const=0, help=argparse.SUPPRESS)
    p = cmd("upgrade-list"); p.add_argument("--from", dest="from_", metavar="X.Y.Z", help="coming from that release (default: what the last upgrade recorded)")
    p.add_argument("--look", action="store_true", help="write nothing down: what the installer shows before it asks")
    p.add_argument("--done", metavar="POINT", help="you did it, or looked at it: a row that this server cannot see for itself (admin)")
    p.add_argument("--back-to", metavar="X.Y.Z", help="what that older release does not know of what this server uses: look before you go back to it")
    p.add_argument("--where", metavar="APP/ENV", help="with --done: only that row")
    p = cmd("recovery-kit"); p.add_argument("--to", help="ssh-ed25519/age public key, or a .pub file")
    p.add_argument("--passphrase", action="store_true", help="ask for a passphrase on this terminal instead")
    p.add_argument("--out", type=Path); p.add_argument("--drill", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--confirm", metavar="CODE", help="the code in RECOVERY.md of the kit you opened: from now on the kit counts")


def _server(cmd, target) -> None:
    """Measures, setup, private access."""
    p = cmd("metrics"); p.add_argument("action", choices=["collect", "export"])
    cmd("readiness"); cmd("context"); cmd("crypto")
    p = cmd("setup"); p.add_argument("--apply", action="store_true", help="carry out the plan (admin)")
    p.add_argument("--domain", metavar="NAME", help="end a trial (install.sh --trial): your own domain for the platform and every app's name; "
                   "shows what changes and whether its DNS leads here, --apply does it")
    p.add_argument("--yes", action="store_true", help="with --domain --apply: also when a name does not lead to this server yet")
    p.add_argument("--move-signer", action="store_true",
                   help="only the signing step: move signing to this server's standard key and stop trusting an older key on the host (admin)")
    p = cmd("access"); p.add_argument("action", choices=["status", "enable", "disable", "add", "remove", "psk", "devices", "dns", "tls",
                                                          "acme-auth", "acme-cleanup", "acme-deploy", "web"])
    p.add_argument("name", nargs="?", help="device name (add, remove); web: status | host | setup | off | on | unlock")
    p.add_argument("--pubkey", help="the device's own WireGuard public key")
    p.add_argument("--role", choices=["read", "deploy", "admin"], help="device role (default deploy); web: session role (default admin)")
    p.add_argument("--host", help="bridge host name; web: the sign-in host")
    p.add_argument("--net"); p.add_argument("--port", type=int); p.add_argument("--endpoint-v4"); p.add_argument("--endpoint-v6")


def _people(cmd, target) -> None:
    """Who may sign in, the vault, the domain."""
    p = cmd("api-key"); p.add_argument("action", nargs="?", default="list", choices=["list", "add", "revoke"])
    p.add_argument("name", nargs="?", help="add: what uses it; revoke: the key's id, or all")
    p.add_argument("--role", choices=["read", "deploy", "admin"], default="read"); p.add_argument("--app", action="append", default=[], metavar="APP", help="only these apps (read and deploy keys)")
    p.add_argument("--days", type=int, default=90, help="how long it counts, 1 to 366 (default 90)")
    cmd("api-doc")
    p = cmd("org"); p.add_argument("action", nargs="?", default="list", choices=["list", "make", "change", "apps", "person", "invite", "leave", "remove"])
    p.add_argument("words", nargs="*", help="the organization's id, then what the action needs"); p.add_argument("--customer", help="make, change: what your billing calls it")
    p.add_argument("--days", type=int, help="invite: how long the link works (default 3, at most 14)"); p.add_argument("--name", help="invite: the person's name")
    p = cmd("usage"); g = p.add_mutually_exclusive_group()
    g.add_argument("--on", action="store_true", help="count from now on"); g.add_argument("--off", action="store_true", help="count and send no more; what was counted stays")
    g.add_argument("--url", metavar="URL", help="count, and send each finished hour there as signed CloudEvents (none: keep them here only)")
    g.add_argument("--new-secret", action="store_true", help="another secret; for a day both sign"); g.add_argument("--test", action="store_true", help="send an empty event now")
    g.add_argument("--resend", metavar="SINCE", help="the hours from then on once more, with the ids they had")
    p.add_argument("--month", help="2026-12 (default: this month)"); p.add_argument("--since", help="2026-12-01 or 2026-12-01T14:00, in UTC"); p.add_argument("--until", help="up to there, not with it")
    p.add_argument("--by", choices=["hour", "day", "month"], default="month"); p.add_argument("--org", metavar="ID"); p.add_argument("--app"); p.add_argument("--env"); p.add_argument("--csv", action="store_true")
    p = cmd("users"); p.add_argument("action", nargs="?", default="list",
                                     choices=["list", "invite", "role", "disable", "enable", "remove", "reset", "set",
                                              "revoke-invite", "sso", "apps"])
    p.add_argument("target", nargs="?", help="an email address or account id (sso: status, set or off)")
    p.add_argument("value", nargs="?", help="role: read, deploy or admin")
    p.add_argument("pairs", nargs="*", default=[], help="apps: APP=read|deploy ... (none: lift the limit)")
    p.add_argument("--role", choices=["read", "deploy", "admin"], help="invite: the role (default read)")
    p.add_argument("--days", type=int, help="invite, reset: how long the link works (default 3, at most 14)")
    p.add_argument("--name", help="invite, set: the person's name"); p.add_argument("--email", help="set: the account's email")
    p.add_argument("--issuer", help="sso set: the provider's issuer URL"); p.add_argument("--client-id")
    p.add_argument("--secret-file", help="sso set: read the client secret from this file (default: ask in the terminal)")
    p.add_argument("--no-secret", action="store_true", help="sso set: a public client (PKCE only)")
    p.add_argument("--label", help="sso set: the button's name (default from the provider)")
    p.add_argument("--domain", action="append", default=[], help="sso set: the organisation's email domain (repeat)")
    p.add_argument("--join-role", choices=["read", "deploy", "admin"],
                   help="sso set: people with a verified address at --domain join with this role without an invitation")
    p.add_argument("--allow-unverified-email", action="store_true",
                   help="sso set: trust addresses the provider does not mark verified (only for your own directory)")
    p = cmd("vault"); p.add_argument("action", choices=["status", "connect", "recipient", "push", "check", "proof", "challenge",
                                                         "package", "cleanup"])
    p.add_argument("arg", nargs="*", help="recipient: add KEY|- | remove LABEL; proof: the PVPROOF1 line; challenge: [verify CODE]")
    p.add_argument("--file", help="recipient add: read the public key from this file"); p.add_argument("--out", help="challenge/package: output directory")
    p.add_argument("--delete", help="cleanup: GEN, delete a superseded generation (your decision; never automatic)")
    p.add_argument("--chat", help="channel id (connect; found automatically when omitted)"); p.add_argument("--label")
    p.add_argument("--all", action="store_true", help="check: download every volume"); p.add_argument("--if-configured", action="store_true")
    p.add_argument("--done", help="cleanup: GEN or all, after deleting the listed messages in Telegram")
    p = cmd("domain"); p.add_argument("action", choices=["status", "plan", "apply", "verify"])
    p.add_argument("name", nargs="?", metavar="DOMAIN"); p.add_argument("--domain"); p.add_argument("--email", action="append", default=[])


def _upkeep(cmd, target) -> None:
    """Upkeep: images, integrity, integrations, timers."""
    p = cmd("broker-access"); p.add_argument("action", nargs="?", choices=["check", "apply"], default="check")
    p = cmd("image-gc"); p.add_argument("--apply", action="store_true", help="remove what the plan lists (admin)")
    p.add_argument("--repository", action="append", metavar="NAME", help="only this repository of the registry (repeatable)")
    p.add_argument("--grace-days", type=float, metavar="N", help="instead of image_gc_grace_days, this once")
    p.add_argument("--settle", action="store_true",
                   help="only make the registry refuse deletes: one started before 0.24 is created again on its volume (admin; bootstrap)")
    p = cmd("scale"); p.add_argument("app", nargs="?", metavar="APP")
    p = cmd("egress"); p.add_argument("app", nargs="?", metavar="APP"); p.add_argument("env", nargs="?", metavar="ENV")
    p = cmd("ports"); p.add_argument("app", nargs="?", metavar="APP"); p.add_argument("env", nargs="?", metavar="ENV")
    p.add_argument("--apply", action="store_true", help="open in this server's firewall what app_ports names, and shut what it names no more (admin)")
    p = cmd("objectives"); p.add_argument("app", nargs="?", metavar="APP")
    p = cmd("scan"); p.add_argument("app", nargs="?", metavar="APP", help="only this app's images, with everything that was found")
    p.add_argument("--now", action="store_true", help="look at them now (admin; a list of 160 MB is fetched, and 3 GB of disk are taken for a few minutes)")
    p.add_argument("--timer", action="store_true", help="only when image_scan is on and the last look was not today (paas-image-gc.timer)")
    p.add_argument("--accept", metavar="ID", help="you looked at this one, and it is no danger here: the doctor is silent about it for a while (admin)")
    p.add_argument("--reason", default="", metavar="TEXT", help="with --accept: why, for whoever looks next")
    p.add_argument("--days", type=int, default=90, metavar="N", help="with --accept: for how long (default 90, at most 365)")
    p = cmd("image-signatures"); p.add_argument("--fetch", metavar="APP", help="ask the registries of this app's images for their signatures again (admin)")
    p.add_argument("--from", dest="from_", metavar="REFERENCE", help="with --fetch: where the image came from (ghcr.io/acme/app:1.2), when it was imported before 0.28")
    p = cmd("release-integrity"); p.add_argument("action", nargs="?", choices=["check", "seal-legacy"], default="check")
    p.add_argument("--again", action="store_true", help="seal-legacy: record what is there now, after looking at what check lists")
    p = cmd("integrations"); p.add_argument("action", nargs="?", choices=["list", "check", "connect", "disconnect", "verify-lock", "rekey"], default="list")
    p.add_argument("provider", nargs="?")
    p = cmd("automation"); p.add_argument("action", nargs="?", choices=["status", "pause", "resume"], default="status")
    p.add_argument("job", nargs="?", choices=list(pctl.AUTOMATION_JOBS)); p.add_argument("--reason", default="")


def _builds(cmd, target) -> None:
    """From a push to an image, secrets, a new repository."""
    p = cmd("autodeploy"); p.add_argument("action", nargs="?", choices=["status", "run"], default="status")
    p.add_argument("app", nargs="?"); p.add_argument("--dry-run", action="store_true", help="check GitHub and GHCR, change nothing")
    p.add_argument("--retry", action="store_true", help="deploy the branch head again although its last attempt failed")
    p = cmd("build"); p.add_argument("action", nargs="?", choices=["status", "log", "run", "recipe", "setup", "work", "stop",
                                                                 "reset-cache", "cache", "remote", "accept", "serve"],
                                     default="status")
    p.add_argument("app", nargs="?", help="the app; remote: the machine that builds")
    p.add_argument("sha", nargs="?", help="log: which build (default: the latest)")
    p.add_argument("--port", type=int, default=22, help="remote: its SSH port")
    p.add_argument("--fingerprint", help="remote: its SSH host key as `pctl build accept` printed it there; the builds go there from then on")
    p.add_argument("--off", action="store_true", help="remote: build here again; accept: build for no other server any more")
    p.add_argument("--key", help="accept: the key that `pctl build remote` printed on the other server")
    p.add_argument("--from", dest="from_addr", help="accept: the address that server comes from")
    p.add_argument("--ref", help="run: the branch to build (default: the app's deploy branch); it is not deployed")
    p.add_argument("--refresh", action="store_true", help="setup: prepare the base again (security updates)")
    p.add_argument("--dockerfile", help="run: try a server build of an app still built by CI, with this Dockerfile")
    p.add_argument("--apply", action="store_true", help="cache: remove now what the limits name (admin)")
    p.add_argument("--eject", metavar="DIR", help="recipe: write the generated Dockerfile and its files into DIR, to "
                                                   "commit them to the repository (admin)")
    p = cmd("secrets"); p.add_argument("action", choices=["list", "set", "unset", "encrypt"])
    p.add_argument("words", nargs="*", help="list: APP ENV; set, unset: APP ENV KEY ... (set asks for each value without showing it, "
                   "or takes one from a pipe; without a KEY it takes KEY=VALUE lines from a pipe); encrypt: KEY ..., the same way")
    p.add_argument("--out", help="set, unset: write the encrypted file into this directory instead of committing it; encrypt: the file to write")
    p.add_argument("--recipients", help="encrypt: a file of age recipients (default: keys/recipients.txt of the state repository, and this server's key)")
    p.add_argument("--scope", help="encrypt: <app>/<env> the file is bound to")
    p = cmd("init"); p.add_argument("path", type=Path); p.add_argument("--name", required=True); p.add_argument("--write", action="store_true")


def _elsewhere(cmd, target) -> None:
    """A second server, another environment, another platform's files."""
    p = cmd("standby"); p.add_argument("action", nargs="?", default="status",
                                        choices=["status", "pair", "accept", "ship", "warm", "promote", "hand-over", "lease",
                                                 "fence-command", "unfence", "unpair"])
    p.add_argument("host", nargs="?", help="pair: the standby's host name or address; lease: SECONDS or off")
    p.add_argument("--run", nargs="+", metavar="ARG", help="fence-command: the command (absolute path, then its arguments) "
                   "that stops the old primary (a provider API call); `--run off` removes it")
    p.add_argument("--check", nargs="+", metavar="ARG", help="fence-command: a second command that confirms the fence held")
    p.add_argument("--port", type=int, default=22, help="pair: the standby's SSH port")
    p.add_argument("--primary-key", help="accept: the public key `pctl standby pair` printed on the primary")
    p.add_argument("--from", dest="from_addr", help="accept: the primary's address (only it may write here)")
    p.add_argument("--force", action="store_true", help="ship: everything now; promote: even though the primary was heard "
                   "from recently (only when you know it is down for good); hand-over: stop jobs that run instead of waiting for them; "
                   "unpair: although the primary is silent")
    p.add_argument("--reason", default="", metavar="WHY", help="promote --force: how you know that the old primary is off; it stands in the "
                   "promotion's record and in the doctor")
    p.add_argument("--plan", action="store_true", help="promote, hand-over: show the steps and blockers, change nothing")
    p.add_argument("--when-handed-over", action="store_true", help="promote: wait until the other server hands over (up to two hours), and take over at once")
    p.add_argument("--undo", action="store_true", help="hand-over: this server takes it back and serves again, unless the standby took over")
    p.add_argument("--standby-is-gone", action="store_true", help="unfence, hand-over --undo: the standby does not answer and never will, and it "
                   "was not promoted (unfence: turns the lease off; --confirm STANDBY-IS-GONE)")
    p.add_argument("--confirm", help="promote: type PROMOTE; hand-over: type HAND-OVER, with --undo TAKE-BACK; unfence: type UNFENCE; unpair: type UNPAIR")
    p.add_argument("--rebuild", metavar="NAME", help="warm: throw this database's copy away and build it from the newest base backup")
    p = cmd("servers"); p.add_argument("action", nargs="?", default="list",
                                       choices=["list", "add", "remove", "accept", "refuse", "deploy", "approve", "rollback", "restart", "serve"])
    p.add_argument("words", nargs="*", help="add: NAME HOST; remove, accept, refuse, list: NAME; deploy, approve, rollback, restart: SERVER APP ENV (approve: and the release, "
                                            "when it is another than the one that was shown)")
    p.add_argument("--port", type=int, default=22, help="add: its SSH port")
    p.add_argument("--fingerprint", help="add: its SSH host key as `pctl servers accept` printed it there; from then on it is in this server's Bridge")
    p.add_argument("--key", help="accept: the key that `pctl servers add` printed on the other server"); p.add_argument("--from", dest="from_addr", help="accept: the address that server comes from")
    p.add_argument("--role", choices=["read", "deploy"], help="accept: what that server may do here: look, or also deploy, approve, go back and restart")
    p.add_argument("--to", metavar="RELEASE", help="rollback: to this release, not the one before"); p.add_argument("--schema-changed-ok", action="store_true", help="rollback: as in pctl rollback")
    p = cmd("env"); p.add_argument("action", choices=["clone"]); p.add_argument("app")
    p.add_argument("source", metavar="FROM", help="the environment to copy")
    p.add_argument("target", metavar="TO", help="the new environment's name (letters and digits)")
    p.add_argument("--host", action="append", dest="hosts", metavar="HOST",
                   help="a host name of the clone (repeat; default <app>-<to>.<platform domain>)")
    p.add_argument("--public", action="store_true", help="reachable by anyone (default: private, opened from the console)")
    p.add_argument("--secrets", choices=["none", "copy"], default="none",
                   help="copy: FROM's secrets resealed for the new environment (decrypted here, scope changed, encrypted again)")
    p.add_argument("--drop-secret", action="append", metavar="KEY", help="with --secrets copy: leave this key out "
                   "(live payment or mail keys); repeat for more")
    p.add_argument("--data", action="store_true", help="start the clone's databases and volumes as copies of FROM's")
    p.add_argument("--apply", action="store_true", help="commit it (standalone servers) and deploy")
    p.add_argument("--out", metavar="DIR", help="write its files (the encrypted secrets too) into DIR, for a state repository this server does not sign")
    p = cmd("convert"); p.add_argument("path", type=Path, help="the repository folder")
    p.add_argument("--from", dest="source", choices=["fly", "render", "heroku", "kamal", "railway", "netlify"],
                   help="which deploy file to read when there are several (default: the first found)")


def _panel(cmd, target) -> None:
    """Bridge, and what looks at the host."""
    p = cmd("console"); p.add_argument("--role", choices=["read", "deploy", "admin"], default="read"); p.add_argument("--port", type=int, default=7070)
    p.add_argument("--local-port", type=int, help="port of the SSH tunnel on your computer (default: same as --port)")
    p.add_argument("--list", action="store_true", help="list live console sessions"); p.add_argument("--revoke", metavar="ID|all")
    p = cmd("serve"); p.add_argument("--port", type=int, default=7070); p.add_argument("--idle", type=int, default=600)
    p = cmd("broker"); p.add_argument("--idle", type=int, default=600)
    p = cmd("watch"); p.add_argument("--now", action="store_true", help="check now instead of using the last result")
    p = cmd("host"); p.add_argument("--measure", action="store_true", help="run the ~12 s self-test now (storage, CPU, steal)")
    p = cmd("net"); p.add_argument("--probe", action="store_true", help="also test gateway, DNS, HTTPS and full-size packets per family")
    p = cmd("routes"); p.add_argument("action", choices=["refresh"])


def _services(cmd, target) -> None:
    """Managed data services."""
    p = cmd("service"); p.add_argument("action", choices=["list", "show", "create", "backup", "drill", "start", "stop", "delete", "import", "import-login", "catch-up", "reset", "migrate", "jobs", "configure", "functions", "resize", "pitr", "check", "restore", "update"])
    p.add_argument("args", nargs="*", help="create: KIND NAME; others: NAME")
    p.add_argument("--from", dest="from_", metavar="BACKUP", help="restore: the time (2026-12-21, 2026-12-21T03:15) or a snapshot's id "
                   "of the backup to put back (default: the last complete one)")
    p.add_argument("--kept", action="store_true", help="restore: what a service held before a --replace restore, or a service deleted "
                   "without --purge, on the volume it kept (with --confirm NAME)")
    p.add_argument("--accept-differences", action="store_true", help="restore: keep what was restored although it is not what the "
                   "backup recorded about itself (the differences are named)")
    p.add_argument("--no-auth", action="store_true", help="create supabase: without the Auth component (Data API only)")
    p.add_argument("--storage", action="store_true", help="create supabase: with Supabase Storage (files on a backed-up volume)")
    p.add_argument("--functions", action="store_true", help="create supabase: with Edge Functions (prebuilt eszip bundles; "
                   "pctl service functions NAME --manifest F --dir BUNDLES deploys them)")
    p.add_argument("--manifest", help="functions: JSON manifest {name: {entrypoint, verify_jwt, env: {VAR: {vault: secret}}}}")
    p.add_argument("--egress-allow", action="append", default=None, metavar="HOST:PORT",
                   help="create/configure supabase: the only outbound destinations (pg_net callbacks), e.g. example.com:443; "
                        "adds the egress component")
    p.add_argument("--public-host", help="create/configure supabase or s3: its public name (e.g. api.example.com, files.example.com). Of a plane the front door "
                   "serves only --public-paths, and bound apps resolve the name inside the host; of an s3 store it serves signed requests and links")
    p.add_argument("--public-paths", help="comma-separated path sets for the public host (default: auth,storage-public,storage-signed)")
    p.add_argument("--site-url", help="configure supabase: where Auth's e-mail links land (the app's https URL; default https://localhost)")
    p.add_argument("--redirect-urls", help="configure supabase: comma-separated other URLs a redirect_to may name (https; * and **)")
    p.add_argument("--smtp", metavar="HOST:PORT", help="configure supabase: Auth's mail relay (port 465 or 587), reached through "
                   "the egress component; without it Auth sends no e-mail (invitations, password resets)")
    p.add_argument("--smtp-user", help="configure supabase: the relay's login name")
    p.add_argument("--smtp-from", help="configure supabase: the From address of Auth's e-mails (a domain the relay may send for)")
    p.add_argument("--smtp-sender-name", help="configure supabase: the From display name")
    p.add_argument("--smtp-password-file", help="configure supabase: file holding the relay's password; '-' asks for it "
                   "without echo (or reads one line from a pipe). Sealed with age, never shown or logged")
    p.add_argument("--smtp-off", action="store_true", help="configure supabase: remove the relay and its sealed password")
    p.add_argument("--discard-journal", action="store_true", help="pitr resume: retire a replace journal that cannot be "
                   "settled, after a person checked the databases (what was seen is kept as history)")
    p.add_argument("--source-key-file", help="import: file holding the source project's secret (service role) key, for Storage "
                   "files; '-' reads one line from stdin")
    p.add_argument("--source-url-file", help="import, catch-up: file holding the hosted project's postgresql:// URL (Session pooler); '-' reads one line from stdin")
    p.add_argument("--sequence-gap", type=int, default=None, help="import: how far the copy's sequences are advanced after the "
                   "import (default 1000000; 0: not at all), so ids it hands out never meet ids the source hands out before the switch")
    p.add_argument("--apply", action="store_true", help="catch-up: copy the source's inserts and updates (default: report only)")
    p.add_argument("--apply-deletes", action="store_true", help="catch-up: with --apply, also delete rows the source deleted "
                   "(only rows the plane has not changed)")
    p.add_argument("--exclude", action="append", default=[], metavar="SCHEMA.TABLE", help="catch-up: leave this table out of --apply")
    p.add_argument("--source-host", help="import-login: the hosted project's Session pooler host (aws-N-<region>.pooler.supabase.com)")
    p.add_argument("--source-ref", help="import-login: the hosted project's 20-character reference")
    p.add_argument("--hours", type=int, default=6, help="import-login: how long the read-only login stays valid (1-24, default 6)")
    p.add_argument("--dry-run", action="store_true", help="import: inventory and checks only; nothing is copied. migrate: list pending files")
    p.add_argument("--dir", help="migrate: directory of the app's *.sql files (applied in name order, not recursive)")
    p.add_argument("--baseline", action="store_true", help="migrate: record pending files as applied without running them "
                   "(a database imported with them already applied)")
    p.add_argument("--accept", action="append", default=[], choices=["vault", "storage"], help="import: proceed despite this known limitation")
    p.add_argument("--source-network", default="bridge", help="import: Docker network the dump client joins (default: bridge, "
                   "for a hosted project; a named network for a self-hosted source on this machine)")
    p.add_argument("--resume", action="store_true", help="jobs: let pg_cron launch this plane's jobs (the cutover step)")
    p.add_argument("--hold", action="store_true", help="jobs: stop pg_cron from launching any job on this plane")
    p.add_argument("--memory", help="memory budget, e.g. 256m (default per engine); resize: the new one, applied without a restart")
    p.add_argument("--cpus", type=float, default=1.0)
    p.add_argument("--confirm", help="delete, reset, update: the service name, typed (update without it: what would be done); pitr --replace/drop: the database name; "
                   "restore --replace/--kept and stop (under its apps, or without a backup): the service name")
    p.add_argument("--to", metavar="TIME", help="pitr restore, and restore out of the archive instead of a backup: the moment to "
                   "recover, ISO with its zone (2026-12-11T20:15:00Z), or `latest` for the last write that can be read, including what a "
                   "damaged engine had not archived yet. service restore: --from and --to exclude each other")
    p.add_argument("--database", help="pitr restore: copy this database back (beside the live one, or --replace it)")
    p.add_argument("--replace", action="store_true", help="pitr restore: the recovered database takes the live one's "
                   "name; the live one is kept as <db>_before_<time>. service restore: put the backup (or --from / --to) in the place of "
                   "what the service holds now, damaged or not; what is there is kept in a volume of its own (--kept puts it back), needs --confirm NAME")
    p.add_argument("--schema-changed-ok", action="store_true", help="pitr restore --replace: the running release "
                   "ran on another schema than the one recovered, and you checked that its code reads it")
    p.add_argument("--keep", action="store_true", help="pitr restore: leave the recovery engine and its volume for a look")
    p.add_argument("--keep-days", type=int, default=None, help="pitr on: days of base backups and WAL to keep (default 7)")
    p.add_argument("--purge", action="store_true", help="delete: also remove the data volume (needs a backup < 24 h)")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        """A command that does not exist is answered with the nearest one, not with a list of eighty."""
        if m := re.match(r"argument command: invalid choice: '(.*?)' \(choose", message, re.S):
            import clihelp
            self.exit(2, f"pctl: {clihelp.unknown(m[1], HELP)}\n")
        super().error(message)


def about(argv: list[str], ap: argparse.ArgumentParser) -> int | None:
    """The exit code when only help was asked for (clihelp.py): the front page, a subject, the whole list."""
    if argv in (["help"], ["--help"], ["-h"], []):
        import clihelp
        (sys.stdout if argv else sys.stderr).write(clihelp.front_page(PRODUCT["name"]))
        return 0 if argv else 2
    if argv[0] == "help" and len(argv) == 2:
        import clihelp
        if argv[1] in clihelp.SUBJECTS:
            sys.stdout.write(clihelp.subject(argv[1], HELP))
            return 0
        if argv[1] == "all":
            ap.print_help()
            return 0
    return None


class _Unasked:
    """In the place of a command that was not typed: takes what is said of it and keeps nothing."""

    def __getattr__(self, name):
        return lambda *a, **kw: self


def build_parser(only: str | None = None) -> argparse.ArgumentParser:
    """Every command, its arguments and its help (pctl help all). `only`: that one alone. Ninety were made for each run of each timer, 15 % of the
    CPU of a pass that finds nothing to do."""
    unasked = _Unasked()
    ap = Parser(prog="pctl", description=f"{PRODUCT['name']} control plane - GitOps platform for your own servers.",
                                 epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true", help="machine-readable output (stable keys, for scripts and AI agents)")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="command")
    def cmd(name, **kw):
        if only is not None and name != only:
            return unasked
        return sub.add_parser(name, help=HELP[name], description=HELP[name], **kw)
    def target(p, release=False):
        p.add_argument("app"); p.add_argument("env")
        if release:
            p.add_argument("release")
        return p
    for part in (_state, _releases, _steps, _bring_in, _server_settings, _backups, _server,
                 _people, _upkeep, _builds, _elsewhere, _panel, _services):
        part(cmd, target)
    return ap


APPS = set("""
    validate plan deploy resume restart approve rollback reconcile status releases diff explain signals events situation
    doctor logs destroy watchdog routes audit drift boot canary data rehearse release-step jobs env repo
    readiness autodeploy build release-integrity capacity scale objectives egress ports secrets-restore secrets
""".split())


def _commands(name: str):
    """The module that has cmd_NAME(): the others are not even loaded (docs/footprint.md)."""
    if name in APPS:
        import cmd_apps as module
    elif name == "service":
        import cmd_service as module
    elif name in ("org", "usage", "servers"):
        import cmd_people as module
    else:
        import cmd_platform as module
    return module


def main(argv: list[str] | None = None) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    first = next((w for w in words if w != "--json"), None)
    ap = build_parser(first if first in HELP else None)
    if (said := about(words, ap)) is not None:
        return said
    args = ap.parse_args(words_first(ap, either_order(words)))
    os.umask(0o077)  # state files are root-only unless written with an explicit mode
    import dockerguard
    if args.cmd not in ("docker-guard",):
        dockerguard.use_guard_by_default()     # every docker/compose child goes through the guard when installed
    # SIGTERM (unit timeout, shutdown) unwinds normally: locks are released and the deploy journal
    # tells the next run exactly where we stopped
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(143))
    if os.environ.get("INVOCATION_ID") and os.geteuid() == 0:     # a run of one of the platform's units
        import atexit
        atexit.register(_record_peak)

    def emit(data, human=None):
        if callable(human):                    # words for a person only: a program goes on reading the JSON it always got
            human = human(data) if sys.stdout.isatty() and not args.json else None
        if args.json or human is None:
            human = json.dumps(data, indent=2, default=str)
        terminal.say(pctl.redact(human), sys.stdout)

    c = args.cmd
    role, who = pctl.caller()
    need = pctl.required_role(args)
    if pctl.ROLES[role] < pctl.ROLES[need] and not pctl.own_user_may(c):
        what = c + (f" {args.action}" if isinstance(getattr(args, "action", None), str) else "")
        pctl.log("error", f"'{what}' needs role {need}; {who} has {role}")
        print(f"pctl: permission denied - '{what}' needs the {need} role (you: {who}, role {role}).", file=sys.stderr)
        print("hint: run through sudo as a member of paas-ops (read), paas-deploy (deploy) or paas-admin.", file=sys.stderr)
        return 77
    if c == "convert":
        import migrate
        try:
            pl = migrate.read_dir(args.path.resolve(), args.source)
        except migrate.MigrateError as e:
            print(f"pctl: {e}", file=sys.stderr)
            return 1
        if not pl:
            print(f"pctl: no deploy file of another platform in {args.path} (looked for "
                  f"{', '.join(r for r, _, _ in migrate.SOURCES)})", file=sys.stderr)
            return 1
        emit(pl, migrate.human(pl) + f"\nnext: Bridge > Launch with this repository writes it into the app "
             f"(or `{PRODUCT['cli']} init` for the manifests in the repository)")
        return 0
    if c in ("version", "init"):
        if c == "version":
            try:
                inst_name = instance_identity(pctl.Ctx().p)["name"]
            except Exception:              # version must work even with an unreadable config
                inst_name = None
            try:                               # written by install.sh and its --upgrade; root-only to a plain user
                src = pctl.read_json(Path("/var/lib/paas/install.json"), None)
            except OSError:
                src = None
            emit({"version": pctl.VERSION, "render": pctl.RENDER_VERSION, "product": PRODUCT["name"], "instance": inst_name,
                  "installed": src},
                 f"{PRODUCT['cli']} {pctl.VERSION} ({PRODUCT['name']})" + (f" - instance {inst_name}" if inst_name else "")
                 + (f"\ninstalled from {src.get('release') or str(src.get('commit', ''))[:12]} in {src.get('checkout')} "
                    f"({src.get('ts')})" if isinstance(src, dict) else ""))
            return 0
        if os.geteuid() == 0 and os.environ.get("SUDO_UID", "0") != "0":  # elevated: would leave root-owned files
            print("pctl: run 'init' as yourself, not through sudo (it writes into your repository)", file=sys.stderr)
            return 2
        try:
            res = pctl.init_project(args.path.resolve(), args.name, args.write)
            import cmd_apps
            cmd_apps.pctl = pctl
            emit(res, cmd_apps._human("init", res))
            return 0
        except pctl.PctlError as e:
            print(f"pctl: {e}" + (f"\nhint: {e.hint}" if e.hint else ""), file=sys.stderr)
            return 1
    if os.geteuid() == 0 and c not in ("doctor", "docker-guard", "hostctl"):    # those two carry the doctor's questions
        import stateformat
        if why := stateformat.refusal():
            print(f"pctl: {why}\nhint: install that release again (docs/upgrade.md); {PRODUCT['cli']} version and "
                  f"{PRODUCT['cli']} doctor still answer", file=sys.stderr)
            return 78
    try:
        ctx = pctl.Ctx()                           # in here: a slip in platform.toml is a sentence too
        ctx.actor = f"{who}" if who != "root" else None
        if sys.stderr.isatty() and not args.json:
            ctx.progress = lambda stage, detail: terminal.say(f"  ✓ {stage:<8} {detail}")
        if getattr(args, "app", None) and getattr(args, "env", None):
            pctl.validate_target(args.app, args.env)
        if getattr(args, "app", None) and (args.cmd == "plan" or (getattr(args, "env", None) and (args.cmd != "deploy" or args.dry_run))):
            __import__("starter").known(pctl, ctx, args.app, args.env)      # a deploy reads Git first, and says it itself
        if getattr(args, "release", None):
            args.release = pctl.resolve_rid(ctx, args.app, args.env, args.release)
        module = _commands(c)
        module.pctl = pctl
        return getattr(module, "cmd_" + c.replace("-", "_"))(ctx, args, emit, role, who) or 0
    except BlockingIOError:
        print("pctl: another pctl operation holds the lock; retry shortly", file=sys.stderr)
        return 75
    except (EOFError, KeyboardInterrupt) as e:      # at a question, or Ctrl-C: like a stop, it unwinds and the locks are released
        print("\npctl: " + ("no answer: the command ended at its question" if isinstance(e, EOFError) else "stopped (Ctrl-C)"), file=sys.stderr)
        return 1 if isinstance(e, EOFError) else 130
    except (pctl.PctlError, OSError, safefs.Damaged, dockerask.NoAnswer) as e:
        if isinstance(e, dockerask.Silent):
            e = pctl.PctlError(f"{e}: the command ended there", hint="systemctl status docker; journalctl -u docker -n 100; then pctl doctor")
        elif isinstance(e, dockerask.NoAnswer):         # restic, git, age: it said so in a traceback
            what = " ".join(str(x) for x in (e.cmd if isinstance(e.cmd, (list, tuple)) else [e.cmd])[:3])
            e = pctl.PctlError(f"{pctl.redact(what)}: no answer within {round(e.timeout)} seconds, and the command ended there",
                               hint="it hangs, or what it talks to does not answer (the network, the server at the other end); then the same command again")
        if isinstance(e, safefs.Damaged):         # one record, by its name, where every command that needs it ended in a traceback
            e = pctl.PctlError(str(e), hint="it was cut off or changed by hand; docs/runbooks/troubleshooting.md, \"A record cannot be read\", says where an older one is")
        if not isinstance(e, pctl.PctlError):
            full = e.errno in (errno.ENOSPC, errno.EDQUOT, errno.EROFS)
            if not full and not (why := __import__("plainwords").typed(words, e)):
                raise
            e = pctl.PctlError(f"{e.strerror}{': ' + str(e.filename) if e.filename else ''}. Nothing that runs was touched",
                               hint="the file system went read-only: the kernel log says why (journalctl -k)" if e.errno == errno.EROFS
                               else "pctl doctor names what fills the disk; the same command continues once there is room") if full else pctl.PctlError(why)
            if full and args.cmd == "watchdog":
                import doctor
                doctor.unwritable(pctl, pctl.Ctx(), str(e))
        if sys.stderr.isatty():
            print(pctl.redact(f"pctl: {e}" + (f"\nhint: {e.hint}" if e.hint else "")), file=sys.stderr)
        else:                                                          # a timer's journal, scripts, agents: the way out too
            pctl.log("error", str(e), **({"hint": e.hint} if e.hint else {}))
        return 1

