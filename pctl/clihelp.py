"""What `pctl` says about itself: the ten commands of every day first, all others by subject. A list of eighty commands
answered nobody's question (scorecard, operational simplicity, in the reassessment of 0.25.0); `pctl help all` still prints it."""
from __future__ import annotations

import difflib

EVERY_DAY = {
    "guide": "what is set up on this server, and the one next step",
    "status": "what is running, and is it healthy?",
    "plan": "what would the next reconcile do?",
    "deploy": "APP ENV: deploy what Git says, with progress",
    "explain": "APP ENV: why did the last deploy fail, and what now?",
    "logs": "APP ENV: what the app says (secrets redacted); --grep TEXT: back in time",
    "rollback": "APP ENV: back to the previous healthy release, until you resume",
    "resume": "APP ENV: deploy what Git asks for again",
    "doctor": "everything that needs attention, the most urgent first",
    "console": "open Bridge in the browser (a one-time link)",
}
SUBJECTS = {
    "releasing": ("releases: what waits, what changed, how the last one behaves",
                  "situation approve restart reconcile releases diff drift signals events canary rehearse release-step"),
    "apps": ("bring an app in, give it an environment, take it away",
             "init convert import catalog validate repo env secrets export destroy"),
    "databases": ("data services, data and jobs", "service data jobs"),
    "safety": ("backups, and what to do when the server is gone", "backup recovery recovery-kit standby vault"),
    "building": ("push to deploy, and builds on this server", "autodeploy build image-gc image-signatures scan automation"),
    "server": ("this server: set up, open to the internet, watched; and others",
               "setup readiness config servers capacity scale objectives egress ports host net domain ingress edge watch notify telemetry integrations audit crypto metrics report upgrade-list version"),
    "people": ("who may sign in, whose apps they are, what AI clients may do", "users org usage access api-key api-doc mcp context actions confirm ask"),
    "internal": ("run by the platform's own timers, sockets and installer",
                 "watchdog boot routes serve broker bridge hostctl docker-guard registry-fence broker-access release-integrity secrets-restore dashboard"),
}


def _rows(rows: dict[str, str], width: int = 12) -> str:
    return "\n".join(f"  {k:<{width}}{v}" for k, v in rows.items())


def _wrapped(words: str, width: int, room: int = 100) -> str:
    lines = [""]
    for w in words.split():
        if len(lines[-1]) + len(w) + 1 > room - width:
            lines.append("")
        lines[-1] += (" " if lines[-1] else "") + w
    return ("\n" + " " * width).join(lines)


def front_page(product: str) -> str:
    return (f"usage: pctl [--json] COMMAND ...\n\n{product}: apps on your own server, from Git. Every day:\n\n{_rows(EVERY_DAY)}\n\n"
            "Everything else, by subject:\n\n" + "\n".join(f"  {k:<12}{_wrapped(names, 14)}" for k, (_, names) in SUBJECTS.items()) +
            "\n\n  pctl help SUBJECT   what each of them does\n  pctl help COMMAND   its arguments\n  pctl help all       every command in one list\n\n"
            "--json with any command prints machine-readable output.\n")


def subject(name: str, texts: dict[str, str]) -> str:
    about, names = SUBJECTS[name]
    return f"{name}: {about}\n\n" + _rows({n: texts[n] for n in names.split()}, 19) + "\n\npctl help COMMAND prints its arguments.\n"


def unknown(word: str, texts: dict[str, str]) -> str:
    near = difflib.get_close_matches(word, texts, 2, 0.6)
    return f"there is no command {word!r}." + (f" Did you mean {' or '.join(near)}?" if near else "") + " `pctl help` shows what there is."
