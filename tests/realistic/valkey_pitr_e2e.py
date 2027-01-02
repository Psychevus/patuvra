#!/usr/bin/env python3
"""A Valkey service back to any moment, on a real Docker with the server's own commands and its own timer (docs/pitr.md, R15-76).

    sudo python3 tests/realistic/valkey_pitr_e2e.py

What the engine holds is compared key by key: the digest of what DUMP says of each of them.

  on           `pitr on`: a base backup, the log in the archive, and the doctor has nothing to say about it
  minute       the timer that runs every minute brings what an app writes into the archive, which the engine itself cannot reach
  moment       three moments with rewrites between them: each comes back the same to the last key, and the live engine is not touched
  grown        an app writes 150 MB over the same keys: the engine's files stay small, and all of it is in the archive, compressed
  killed       the engine is killed in the middle of writing: it goes on, and so does the archive
  whole        FLUSHALL, and `service restore --to` the moment before it: every key, and the app's own password
  former       a moment from before that restore, from the archive that was set aside
  lost         container and volume are gone: `--to latest` brings back what the last minute's copy had
  hole         a part of the log is lost: the status says so, a restore past it is refused in words, a base backup mends it
  gone         `pitr off` leaves every key; `delete --purge` leaves nothing

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import mariadb_e2e as other  # noqa: E402 - its repository, where the server has no backups of its own
import moments  # noqa: E402
import pctl  # noqa: E402
import services as svc  # noqa: E402

CHECKS, NAME, ROLE = 10, "vkpite2e", "shop_production"
ENGINE, DATA, ARCHIVE = f"paas-svc-{NAME}", f"paas-svc-{NAME}-data", moments.volume(NAME)
check, ctl = ci.check, ci.ctl
SAME = ("local o = {} for _, k in ipairs(redis.call('KEYS', '*')) do o[#o + 1] = k .. redis.sha1hex(redis.call('DUMP', k)) end table.sort(o) "
        "return #o .. ' ' .. redis.sha1hex(table.concat(o))")


def sh(*cmd: str, ok: bool = True, **kw) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600, **kw)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:6])}: {r.stderr.strip()[-300:]}")
    return r.stdout.strip()


def ask(ctx, *args: str) -> str:
    return svc._vk(pctl, ctx, svc.load(ctx, NAME), *args).strip()


def holds(ctx) -> str:
    return ask(ctx, "EVAL", SAME, "0")


def app(ctx, lines: str, ok: bool = True) -> str:
    """What the app sends, with its own name and password, from its place in the service's network."""
    s = svc.load(ctx, NAME)
    word = svc._open(pctl, ctx, svc.secret_dir(ctx) / NAME / "roles" / f"{ROLE}.age").strip()
    return sh("docker", "run", "--rm", "-i", "--network", s["network"], "-e", "REDISCLI_AUTH", "--entrypoint", "valkey-cli", s["image"], "--no-auth-warning", "-h", s["ip"], "--user", ROLE,
              *(["--pipe"] if ok else []), input=lines, ok=ok, env={**os.environ, "REDISCLI_AUTH": word})


def some(tag: str, n: int = 500) -> str:
    return "".join(f"SET {tag}:{i} {tag}{i}\r\n" for i in range(n)) + f"HSET seen {tag} 1\r\nMULTI\r\nINCR rounds\r\nRPUSH list {tag}\r\nEXEC\r\n"


def moment() -> str:
    """A time with a second of nothing on both sides: a restore goes to whole seconds."""
    time.sleep(1.1)
    at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    time.sleep(1.1)
    return at


def told(*args: str) -> dict:
    r = subprocess.run(["pctl", "--json", *args], capture_output=True, text=True, timeout=900)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"error": (r.stdout + r.stderr)[-600:]}


def minute() -> None:
    if ci.a_pass("metrics"):
        raise RuntimeError("the metrics unit failed")


def files() -> dict[str, int]:
    d = Path(json.loads(sh("docker", "volume", "inspect", ARCHIVE))[0]["Mountpoint"]) / "archive"
    return {f.name: f.stat().st_size for f in sorted(d.iterdir()) if not f.name.endswith(".sums")}


def own_files() -> int:
    d = Path(json.loads(sh("docker", "volume", "inspect", DATA))[0]["Mountpoint"]) / "appendonlydir"
    return sum(f.stat().st_size for f in d.iterdir())


def back_at(at: str) -> tuple[str, dict]:
    """What an engine that was brought to that moment holds; it goes away again."""
    r = told("service", "pitr", NAME, "restore", "--to", at, "--keep")
    if not r.get("ok"):
        return "", r
    c, v = r["kept"]["container"], r["kept"]["volume"]
    try:
        return sh("docker", "exec", c, "valkey-cli", "EVAL", SAME, "0"), r
    finally:
        sh("docker", "rm", "-f", c)
        sh("docker", "volume", "rm", v)


def past(ctx) -> dict[str, str]:
    r = told("service", "pitr", NAME, "on", "--keep-days", "3")
    st = told("service", "pitr", NAME)
    check("on", r.get("on") and st.get("writing") and st.get("findings") == [] and st["window"]["bases"] == 1, first=r, findings=st.get("findings"))
    app(ctx, some("first"))
    was, at = holds(ctx), moment()
    seen = {at: was}
    time.sleep(3)                                       # what is copied is said to be whole up to three seconds before
    minute()
    inside = sh("docker", "exec", ENGINE, "sh", "-c", "ls /wal 2>&1; ls /data", ok=False)
    end = told("service", "pitr", NAME)["window"]["to"]
    check("minute", end >= at and "No such file" in inside and any(files().values()), until=end, written=at, files=files())
    for tag in ("second", "third"):
        ask(ctx, "BGREWRITEAOF")
        app(ctx, some(tag) + "DEL first:1 first:2\r\n")
        was, at = holds(ctx), moment()
        seen[at] = was
        minute()
    app(ctx, some("later"))
    live = holds(ctx)
    got = {at: back_at(at) for at in seen}
    check("moment", all(got[at][0] == seen[at] for at in seen) and len(set(seen.values())) == 3 and holds(ctx) == live,
          seconds=[r.get("seconds_to_recover") for _, r in got.values()], wrong=[{"at": at, "was": seen[at], "is": got[at][0], "said": got[at][1]} for at in seen if got[at][0] != seen[at]])
    return seen


def grows(ctx) -> None:
    before, most = len(files()), 0
    for turn in range(3):
        app(ctx, "".join(f"SET big:{i % 500} {'v' * 980}{turn}:{i}\r\n" for i in range(50_000)))
        minute()
        most = max(most, own_files())
        time.sleep(2)                                   # the engine writes its dataset; the next minute sees that it has
    minute()
    was, at = holds(ctx), moment()
    got, r = back_at(at)
    kept = files()
    check("grown", own_files() < 80 << 20 and len(kept) > before and got == was and sum(kept.values()) < 100 << 20, engine_mb=[most >> 20, own_files() >> 20],
          archive_mb=sum(kept.values()) >> 20, parts=len(kept), said=None if got == was else r)


def is_killed(ctx) -> None:
    s = subprocess.Popen(["docker", "exec", "-i", "-e", "REDISCLI_AUTH", ENGINE, "valkey-cli", "--no-auth-warning", "--user", "paas-admin", "--pipe"], stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
                         env={**os.environ, "REDISCLI_AUTH": svc._open(pctl, ctx, svc.secret_dir(ctx) / NAME / "admin.age").strip()})
    with contextlib.suppress(BrokenPipeError):
        for i in range(400):
            s.stdin.write("".join(f"SET kill:{i}:{k} {'k' * 200}\r\n" for k in range(100)))
            if i == 200:
                minute()
            if i == 300:
                sh("docker", "kill", "-s", "KILL", ENGINE)
        s.stdin.close()
    s.wait()
    svc.start(pctl, ctx, NAME)
    app(ctx, some("again"))
    was, at = holds(ctx), moment()
    got, r = back_at(at)
    minute()
    st = told("service", "pitr", NAME)
    check("killed", got == was and st["findings"] == [] and len(st["window"].get("spans") or [1]) == 1, keys=was.split()[0], findings=st["findings"], said=None if got == was else r)


def whole(ctx, seen: dict[str, str]) -> None:
    was, at = holds(ctx), moment()
    ask(ctx, "FLUSHALL")
    app(ctx, "SET wrong 1\r\n")
    r = told("service", "restore", NAME, "--to", at, "--replace", "--confirm", NAME)
    works = app(ctx, "INCR rounds\n", ok=False)
    ask(ctx, "DECR", "rounds")
    check("whole", r.get("ok") and works.isdigit() and holds(ctx) == was, app=works, seconds=r.get("seconds"), said=None if r.get("ok") else r)
    at = min(seen)
    got, r = back_at(at)
    check("former", got == seen[at] and r.get("archive", "").startswith("before-restore-"), archive=r.get("archive"), said=None if got == seen[at] else r)


def is_lost(ctx) -> None:
    app(ctx, some("last"))
    was = holds(ctx)
    time.sleep(4)
    minute()
    sh("docker", "rm", "-f", ENGINE)
    sh("docker", "volume", "rm", DATA)
    r = told("service", "restore", NAME, "--to", "latest")
    check("lost", r.get("ok") and holds(ctx) == was, seconds=r.get("seconds"), keys=was.split()[0], said=None if r.get("ok") else r)


def has_a_hole(ctx) -> None:
    was, at = holds(ctx), moment()
    for tag in ("one", "two"):
        app(ctx, some(tag))
        time.sleep(4)
        ask(ctx, "BGREWRITEAOF")
        time.sleep(1)
        minute()
    d = Path(json.loads(sh("docker", "volume", "inspect", ARCHIVE))[0]["Mountpoint"]) / "archive"
    parts = sorted(d.glob("log.*.gz"))
    parts[-1].unlink()
    after = moment()
    minute()
    st, refused, (got, _) = told("service", "pitr", NAME), told("service", "pitr", NAME, "restore", "--to", after), back_at(at)
    mended = told("service", "pitr", NAME, "base")
    app(ctx, some("three"))
    now, later = holds(ctx), moment()
    again, r = back_at(later)
    check("hole", any(f["severity"] == "high" and "cannot be brought back" in f["title"] for f in st["findings"]) and "a part of the log after that is missing" in json.dumps(refused)
          and got == was and mended.get("id") and again == now, titles=[f["title"] for f in st["findings"]], refused=json.dumps(refused)[:300], said=None if again == now else r)


def ends(ctx) -> None:
    was = holds(ctx)
    off = told("service", "pitr", NAME, "off")
    same, own = holds(ctx) == was, ask(ctx, "CONFIG", "GET", "auto-aof-rewrite-percentage").split()[-1]
    left = sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}").split()
    for v in left:                                      # what the restores put aside is refused with the service: it is in no backup
        if v not in (DATA, ARCHIVE):
            sh("docker", "volume", "rm", v)
    ctl("service", "backup", NAME)
    gone = told("service", "delete", NAME, "--purge", "--confirm", NAME)
    stays = sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}") + sh("docker", "ps", "-aq", "--filter", f"label=paas.service-name={NAME}")
    check("gone", off.get("on") is False and same and own == "100" and stays == "" and "error" not in gone, percent=own, stays=stays, said=gone if "error" in gone else None)


def away(ctx) -> None:
    if svc.load(ctx, NAME):
        ctl("service", "delete", NAME, "--confirm", NAME)
    for c in sh("docker", "ps", "-aq", "--filter", f"label=paas.service-name={NAME}").split():
        sh("docker", "rm", "-f", c, ok=False)
    for v in sh("docker", "volume", "ls", "-q", "--filter", f"label=paas.service-name={NAME}").split():
        sh("docker", "volume", "rm", v, ok=False)


def main() -> int:
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root, on an installed server")
    ctx = pctl.Ctx()
    try:
        away(ctx)
        other.backups(True)
        ctl("service", "create", "valkey", NAME, "--memory", "128m")
        svc.ensure_binding(pctl, ctx, {"service": NAME, "kind": "valkey", "database": "0", "role": ROLE})
        seen = past(ctx)
        grows(ctx)
        is_killed(ctx)
        whole(ctx, seen)
        is_lost(ctx)
        has_a_hole(ctx)
        ends(ctx)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        away(ctx)
        other.backups(False)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"Valkey: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
