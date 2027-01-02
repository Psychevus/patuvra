"""Docker's own rules in this server's firewall, after another program took them out.

Docker writes them when it starts and never looks again. `iptables -F`, a firewall that loads its own set of rules, or `nft flush
ruleset` (the first line of Debian's /etc/nftables.conf: to start nftables again does it) leaves none of them. Where what is forwarded is
dropped unless a rule lets it through, as Docker sets it up, every app answers 502 from then on; where it is let through, the apps answer,
find each other's networks open and nothing outside. Docker, `pctl status` and the doctor saw nothing of either until 0.26, and it stayed
until somebody happened to start Docker again (R14-244).

The watchdog starts the daemon again, and the containers go on meanwhile (live-restore). After two looks in a row, because a program may
take the rules out and put them back; and three times an hour, because one that takes them out again and again is for the owner to find."""
from __future__ import annotations

import json
import shutil

import clock
import dockerdown
import issues

PASSES = 2                                 # looks in a row, 30 seconds apart
TRIES, WINDOW = 3, 3600                    # restarts of the daemon for this, within so many seconds
STATE = "docker-rules.json"
JUMPS = (("filter", "FORWARD", "DOCKER-USER"), ("nat", "PREROUTING", "DOCKER"))        # one that Docker writes into each table, always
NEXT = "systemctl restart docker"
WHO = "journalctl --since -2h | grep -iE 'iptables|nftables|firewall'"


def gone(p) -> list[str]:
    """The tables that Docker's rules are gone from. None where they are not Docker's to write, or where the tool says nothing."""
    conf = dockerdown.settings()
    if conf.get("iptables") is False:
        return []
    if conf.get("firewall-backend") == "nftables":
        r = p.run(["nft", "list", "table", "ip", "docker-bridges"], check=False) if shutil.which("nft") else None
        return ["docker-bridges"] if r and "No such file" in (r.stderr or "") else []
    out = []
    for table, chain, jump in JUMPS if shutil.which("iptables") else ():
        rules = (p.run(["iptables", "-t", table, "-S", chain], check=False).stdout or "").splitlines()
        if rules[:1] and rules[0].startswith(f"-P {chain} ") and not any(x.endswith(f" -j {jump}") for x in rules):
            out.append(table)
    return out


def coming_back(p, ctx) -> list[str]:
    """The tables that the watchdog is about to fill again. A deploy waits for that; what a person has to put right first holds nothing up."""
    return [] if (p.read_json(ctx.state / STATE, {}) or {}).get("why") else gone(p)


def back(p, ctx) -> list[str]:
    """For the watchdog's list of what it did. Under the platform's lock: a deploy is not cut off by it."""
    f, now, lost = ctx.state / STATE, p.now(), gone(p)
    was = p.read_json(f, {}) or {}
    tried = [t for t in was.get("tried") or [] if clock.within(t, WINDOW, now)]
    if not lost:
        if tried and was != {"tried": tried}:
            p.write_atomic(f, json.dumps({"tried": tried}))
        elif was and not tried:
            f.unlink(missing_ok=True)
        return []
    rec = {"passes": int(was.get("passes") or 0) + 1, "since": was.get("since") or p.iso(), "tables": lost, "tried": tried, "why": was.get("why")}
    words = f"Docker's own rules are gone from this server's firewall ({', '.join(lost)})"
    no = "" if dockerdown.keeps_containers() else "Docker is not started again for it, because every container would stop with it (live-restore is off)"
    no = no or (f"Docker was started again {TRIES} times within the hour, and they were taken out again" if len(tried) >= TRIES else "")
    if rec["passes"] >= PASSES and not no:
        rec["tried"] = [*tried, now]
        p.write_atomic(f, json.dumps(rec))                       # before the restart: this run may end in the middle of it
        done = dockerdown.again(p)
        rec["why"] = (p.redact(done.stderr or "").strip()[-200:] or "Docker did not start again") if done.returncode else \
            "Docker was started again and they are not there" if gone(p) else ""
        _ours(p, ctx)
    elif rec["passes"] >= PASSES and rec["why"] != no:
        rec["why"] = no
    else:                                                        # the first look, or told already
        p.write_atomic(f, json.dumps(rec))
        return [f"firewall: {words}" + (f"; {rec['why']}" if rec["why"] else "")]
    why = rec["why"]
    p.write_atomic(f, json.dumps(rec if why else {"tried": rec["tried"]}))
    ctx.event("host.docker_rules_lost", ok=not why, tables=lost, since=rec["since"], next=NEXT if why else WHO,
              **({"error": f"{words}: {why}"} if why else {"detail": "Docker was started again and wrote them; the containers went on"}))
    return [f"firewall: {words}; " + (why or "Docker was started again and wrote them")]


def _ours(p, ctx) -> None:
    """What took Docker's rules out took this platform's own tables out as well, and nothing loads those before the next start."""
    import egress
    import svcfence
    import wgaccess
    p.fence_registry(ctx)
    svcfence.keep(p, ctx, again=True)
    egress.keep(p, ctx, again=True)
    wgaccess.fence_again(p)


def findings(p, ctx) -> list[dict]:
    """For the doctor: rules that are still gone after the watchdog tried, or that it may not bring back."""
    rec = p.read_json(ctx.state / STATE, {}) or {}
    if not rec.get("why"):
        return []
    return [issues.finding(
        "critical", "Docker's own rules are gone from this server's firewall",
        [f"nothing of Docker's in {', '.join(rec.get('tables') or [])} since {rec.get('since')}: apps cannot be reached, or are not kept apart", str(rec["why"])],
        [{"text": "Another program loads its own set of rules over Docker's (`iptables -F`, `nft flush ruleset`, a firewall of its own)", "confidence": "high"}],
        [issues.act(WHO, "safe", "who did it: its rules belong into a table of their own"),
         issues.act(NEXT, "changes-state", "Docker writes its rules again when it starts")])]
