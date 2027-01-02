"""What a person at a terminal gets from the commands that answered everybody with JSON: plan, releases, drift, audit,
validate, capacity, automation, backup status and recovery show. Whoever reads the output with a program (a pipe, a file, --json) gets the
JSON it always got: emit() in cli.py asks these only for a terminal."""
from __future__ import annotations

import errno
import os

from words import in_days

GB = 1 << 30
MISTYPED = {errno.ENOENT: "no such file or directory", errno.EACCES: "this user may not open it", errno.EISDIR: "it is a directory",
            errno.ENOTDIR: "a part of the path is no directory", errno.EEXIST: "it exists already", errno.ELOOP: "it is a symbolic link"}


def typed(argv: list[str], e: OSError) -> str | None:
    """The sentence for a path that was typed on this command line and cannot be used; None: the platform's own file,
    whose traceback names the place in the code that did not expect it."""
    name = os.fsdecode(e.filename) if isinstance(e.filename, (str, bytes, os.PathLike)) else ""
    words = [w for a in argv for w in {a, a.partition("=")[2]} if w and w != "/"]
    if e.errno in MISTYPED and name and any(os.path.abspath(name) == os.path.abspath(w) for w in words):
        return f"{name}: {MISTYPED[e.errno]}"
    return None


def _table(rows: list[list[str]], indent: str = "") -> list[str]:
    """Columns as wide as their longest cell; the last one is as long as it is."""
    if not rows:
        return []
    wide = [max(len(r[i]) for r in rows) for i in range(len(rows[0]) - 1)]
    return [(indent + "  ".join([*(c.ljust(w) for c, w in zip(r, wide)), r[-1]])).rstrip() for r in rows]


def _rid(r) -> str:
    return str(r or "-")[:12]


def plan(d: dict) -> str:
    rows, after = [], []
    for i in d["items"]:
        at = f"{i['app']}/{i.get('env') or '*'}"
        if i["action"] == "error":
            rows.append([at, "cannot tell", i["error"]])
        elif i["action"] == "deploy":
            risk = i.get("risk") or {}
            rows.append([at, "blocked" if risk.get("level") == "blocked" else "deploy",
                         f"{_rid(i.get('from'))} -> {_rid(i['release'])}, risk {risk.get('level', '?')}"
                         + (f": {'; '.join(map(str, risk['reasons']))}" if risk.get("reasons") else "")
                         + (f"; {i['note']}" if i.get("note") else "")])
        else:
            rows.append([at, "as it is", f"serves {_rid(i['serving'])}" if i.get("serving") and not i.get("skipped") else str(i.get("skipped") or "nothing runs")])
        if i.get("next"):
            after.append(f"{at}: {i['next']}")
    out = _table(rows) or ["no app in the state repository (pctl guide)"]
    out += [f"next: {x}" for x in after] + [f"warning: {x}" for x in d.get("warnings") or []]
    return "\n".join([*out, *([f"note: {d['note']}"] if d.get("note") else [])])


def releases(d: dict) -> str:
    act = d.get("active") or {}
    rows = []
    for h in reversed(d["history"]):
        why = h.get("error") or "; ".join(map(str, h.get("reasons") or [])) or h.get("reason") or ""
        rows.append([str(h.get("ts")), _rid(h.get("release")), str(h.get("result")) + (f" at {h['stage']}" if h.get("stage") else ""),
                     " ".join(str(why).split())[:120] + (f"  by {h['actor']}" if h.get("actor") else "")])
    first = (f"serves {_rid(act['release'])} since {act.get('since')}" + (f"; before it: {_rid(act['previous'])}" if act.get("previous") else "")
             if act.get("release") else "nothing is served")
    return "\n".join([first, *_table(rows, "  ")])


def drift(d: dict) -> str:
    wait = [f"waiting: {k}: {w.get('why') or w.get('kind')}" + (f" (next: {w['next']})" if w.get("next") else "") for k, w in d["waiting"].items()]
    return "\n".join([*(f"differs: {x}" for x in d["issues"]), *wait]) or "what runs is what Git asks for"


def audit(d: dict) -> str:
    return "\n".join(_table([[f"[{f['severity']}]", f["kind"], str(f["detail"])] for f in d["findings"]])) or "no findings"


def validate(d: dict) -> str:
    out = []
    for env, r in d.items():
        out.append(f"{env}: " + ("valid, " if not r["violations"] else "NOT valid, ") + f"release {_rid(r['release'])}")
        out += [f"  violation: {v}" for v in r["violations"]] + [f"  warning: {w}" for w in r.get("warnings") or []]
    return "\n".join(out) or "the app has no environment"


def capacity(d: dict) -> str:
    m, out = d["memory"], []
    if m.get("budget"):
        out.append(f"memory: apps are promised {m['committed'] / GB:.1f} of {m['budget'] / GB:.1f} GiB ({100 * m['committed'] / m['budget']:.0f}%); "
                   f"{(m.get('available_now') or 0) / GB:.1f} GiB are free on the server now")
    for key, what in (("mem_used", "memory in use"), ("disk_used", "disk in use")):
        f = d["forecast"].get(key) or {}
        out.append(f"{what}: " + (f"{f.get('limit_pct', 90)}% {in_days(f['days_to_limit'])} at this rate ({f.get('confidence') or 'low'} confidence)"
                                  if isinstance(f.get("days_to_limit"), (int, float)) else
                                  f"no forecast yet, {f.get('hours_covered', 0):.0f} hours of samples" if f.get("status") == "collecting" else
                                  "does not grow towards its limit"))
    return "\n".join(out)


def automation(d: dict) -> str:
    rows = []
    for j in d["jobs"]:
        p = j.get("paused")
        state = ("PAUSED" if p else "running" if j.get("running") else "FAILED" if j.get("failed") else "on" if j.get("enabled") else "off")
        rows.append([j["name"], state, f"last {j.get('last_run') or 'never'}", f"since {p.get('since')}: {p.get('reason') or 'no reason given'}" if p
                     else f"next {j['next_run']}" if j.get("next_run") else ""])
    return "\n".join([f"automation: {d['mode']}", *_table(rows, "  ")])


def backups(d: dict) -> str:
    if not d.get("configured"):
        return "Is the data safe? " + str((d.get("safety") or {}).get("said") or "No: no backup is configured")
    s, run, t = d.get("safety") or {}, d.get("last_run") or {}, d.get("target") or {}
    gone = "; ".join(f"{x.get('part')}: {' '.join(str(x.get('error')).split())[:160]}" for x in run.get("failed") or [])
    rows = [["to", f"{t.get('provider')} at {t.get('endpoint')} ({t.get('where')})"],
            ["last run", f"{run.get('ts') or 'never'}  {run.get('status') or ''}" + (f", without {gone}" if gone else "")],
            ["last complete", str((d.get("last_complete") or {}).get("ts") or "never")]]
    if was := d.get("inherited"):
        r = was.get("run") or {}
        rows.append([f"by {was.get('from')}", f"{r.get('ts') or 'never'}  {r.get('status') or ''}".rstrip() + ", before this server took over from it"])
    for key, what in (("last_verify", "checked"), ("last_restore_test", "restored as a test"), ("last_drill", "whole server restored")):
        r = d.get(key) or {}
        rows.append([what, f"{r['ts']}  {'ok' if r.get('ok') else 'FAILED'}" if r.get("ts") else "never"])
    rows.append(["protection", str((d.get("protection") or {}).get("label") or "?")])
    rows.append(["recovery kit", "made, the keys are off this server" if d.get("keys_escrowed") else "none that is current: sudo pctl recovery-kit"])
    return "\n".join([f"Is the data safe? {s.get('said') or 'not known'}", *_table(rows, "  "), *(f"  {w}" for w in s.get("why") or [])])


def recovery(d: dict) -> str:
    """If this server were lost now: what comes back, as of when, and what is missing."""
    out = [f"If this server were lost now, would it come back? {d['verdict']}"]
    out += _table([[lv["name"], "no" if not lv["ok"] else "in part" if lv.get("missing") else "yes",
                    f"missing: {lv['missing']}" if lv.get("missing") else f"from {lv['from']}"] for lv in d["levels"]], "  ")
    n = d.get("newest")
    if n:
        out += ["", f"{'A restore takes' if n['status'] == 'complete' else 'No recovery point is whole. The newest is'} {n['point']}, "
                f"{n['from'][:16].replace('T', ' ')} UTC ({n['age_hours']} h ago); {n['written_after']}"]
        out += _table([["apps", ", ".join(f"{k} at {v}" for k, v in n["apps"].items()) or "none"],
                       ["databases", ", ".join(f"{k} ({v})" for k, v in n["databases"].items()) or "none"],
                       ["volumes", ", ".join(n["volumes"]) or "none"], ["images", f"{n['images']} that were built on this server"],
                       *(["missing", m] for m in n["missing"])], "  ")
    elif "newest" in d:
        out += ["", "No recovery point yet: pctl backup run makes one"]
    out += [f"  later, and not whole: {x}" for x in (d.get("later") or [])[:5]]
    bk = d.get("backup") or {}
    out.append("")
    for key, what in (("last_restore_test", "Files read back from the backups"), ("last_drill", "The whole server restored on another machine")):
        r = bk.get(key) or {}
        out.append(f"{what}: " + (f"{r['ts']} {'ok' if r.get('ok') else 'FAILED'}" if r.get("ts") else "never"))
    return "\n".join(out)


def runs(rows: list) -> str:
    """The runs of one scheduled job, the newest first; a run's start is a line of its own only while nothing ended it."""
    ended = {r.get("run") for r in rows if r.get("result") != "started"}
    out = []
    for r in reversed(rows):
        if r.get("result") == "started" and r.get("run") in ended:
            continue
        out.append([str(r.get("ts")), str(r.get("result")), f"exit {r['exit']}, {r.get('seconds')} s" if "exit" in r else str(r.get("why") or ""),
                    f"{r.get('trigger') or ''}  {' '.join(str(r.get('output') or '').split())[:100]}".strip()])
    return "\n".join(_table(out)) or "it has not run yet"
