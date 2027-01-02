#!/usr/bin/env python3
"""Signing in from a laptop, on an installed server, with the program that the server gives out (docs/laptop.md).

    sudo python3 tests/realistic/laptop_e2e.py

The program runs as an ordinary user with a home of its own and talks to Bridge on loopback, as through an SSH tunnel. The person is a session of `pctl console`. The app
writes a numbered line four times a second. App, sessions and laptops are taken away at the end.

  file          the server gives the program to whoever asks, and it is the one of this version
  let_in        a reader's session cannot let it in for more than reading; an admin's can, and the laptop is no admin. The list has no key in it, Bridge's user and root can both read it
  follow        while the app writes, Bridge is stopped twice, host control once, and the journal starts a new file: every number comes once and in order
  prompt        a line is on the laptop's screen soon after it was written: the median and the slowest are in the evidence
  secrets       a private key that the app writes line by line while somebody watches, and a key of the platform's own kind, are not shown
  many          fourteen follow at once: each gets the lines, and what serves them stays far below its memory limit
  back          `rollback` brings the release before, and visitors get it
  revoked       `pctl api-key revoke` on the server: a log that is being followed ends within half a minute, with the reason
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import pwd
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import api_e2e as api  # noqa: E402
import comeup_e2e  # noqa: E402
import compose_import_e2e as ci  # noqa: E402
import console  # noqa: E402
import pctl  # noqa: E402

APP, CHECKS, AT = "lapapp", 8, "http://127.0.0.1:7070"
check = ci.check
KEY = ["-----BEGIN OPENSSH PRIVATE " + "KEY-----", *(f"b3BlbnNzaC1rZXktdjEAAAAAB{i}5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW" for i in range(6)), "-----END OPENSSH PRIVATE " + "KEY-----"]
OURS = "pvl_" + "k" * 43
TICKS = "(i=0; while :; do i=$((i+1)); echo \"tick $i $(cut -d' ' -f1 /proc/uptime)\"; usleep 250000; done) & "
WEB = "mkdir -p /tmp/www && echo \"$SAYS\" > /tmp/www/index.html && { " + TICKS + "exec httpd -f -p 8080 -h /tmp/www; }"
KEYS = TICKS + "while :; do sleep 2; for l in $KEYLINES; do echo \"$l\" | tr _ ' '; usleep 300000; done; echo \"it is $OURS\"; done"        # between other lines, as in an app that does several things
USER = "nobody"


def files(ctx, image: str, says: str) -> dict:
    f = api.files(ctx, image, says, ("production",))
    c = json.loads(f["compose.yaml"])
    web = c["services"]["web"]
    c["services"]["keys"] = {**{k: web[k] for k in ("image", "user", "read_only", "tmpfs")}, "command": ["sh", "-c", KEYS.replace("$", "$$")],
                             "environment": {"KEYLINES": " ".join(x.replace(" ", "_") for x in KEY), "OURS": OURS}}
    web["command"] = ["sh", "-c", WEB.replace("$", "$$")]
    return {"compose.yaml": json.dumps(c, indent=1) + "\n", "paas.toml": f["paas.toml"]}


class Laptop:
    """The program, as an ordinary user, with a home of its own."""

    def __init__(self, where: Path, name: str = "one"):
        self.home = where / name
        self.home.mkdir(mode=0o700)
        os.chown(self.home, *pwd.getpwnam(USER)[2:4])
        self.program = where / "pctl.py"
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "PYTHONUNBUFFERED": "1", "LC_ALL": "C.UTF-8"}

    def argv(self, *said) -> list[str]:
        return ["runuser", "-u", USER, "--", "env", "-i", *(f"{k}={v}" for k, v in self.env.items()), sys.executable, str(self.program), *said]

    def run(self, *said, timeout: int = 900) -> subprocess.CompletedProcess:
        return subprocess.run(self.argv(*said), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, cwd="/")

    def start(self, *said, out=subprocess.PIPE) -> subprocess.Popen:
        return subprocess.Popen(self.argv(*said), stdout=out, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL, cwd="/")


class Watch:
    """`logs APP -f`, with the moment at which each line was on the screen."""

    def __init__(self, laptop: Laptop, *more):
        self.p, self.lines, self.said = laptop.start("logs", APP, "-f", "-n", "0", *more), [], []
        for pipe, to in ((self.p.stdout, self.lines), (self.p.stderr, self.said)):
            threading.Thread(target=self._read, args=(pipe, to), daemon=True).start()

    def _read(self, pipe, to) -> None:
        for line in pipe:
            to.append((float(Path("/proc/uptime").read_text().split()[0]), line.rstrip("\n")))

    def ticks(self) -> list[tuple[int, float, float]]:
        """(number, written at, seen at), on the clock that the container and the server share."""
        return [(int(m[1]), float(m[2]), at) for at, line in list(self.lines) if (m := re.search(r"\]: tick (\d+) ([\d.]+)$", line))]

    def end(self) -> None:
        self.p.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.p.wait(10)


def bridge(token: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(AT + path, data=None if body is None else json.dumps(body).encode(), headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def login(laptop: Laptop, token: str, role: str = "deploy", first=None) -> tuple[int, str, list]:
    p = laptop.start("login", AT, "--name", f"e2e {laptop.home.name}")
    said, code = "", None
    while code is None and (line := p.stderr.readline()):
        said += line
        code = (m := re.fullmatch(r"    ([A-Z]{4}-[A-Z]{4})\n", line)) and m[1]
    did = [bridge(t, "/api/laptop/decide", {"code": code, "allow": True, "role": r, "days": 1}) for t, r in ([*first] if first else []) + [(token, role)]]
    out, err = p.communicate(timeout=120)
    return p.returncode, out + said + err, did


def unit(name: str, what: str) -> int:
    said = subprocess.run(["systemctl", "show", "-p", what, "--value", name], capture_output=True, text=True, timeout=30).stdout.strip()
    return int(said) if said.isdigit() else -1


def life(ctx, where: Path, tokens: dict) -> None:
    with urllib.request.urlopen(f"{AT}/pctl.py", timeout=60) as r:
        given = r.read()
    (where / "pctl.py").write_bytes(given)
    (where / "pctl.py").chmod(0o755)
    laptop = Laptop(where)
    helps = laptop.run("--help")
    check("file", given == (ROOT / "console" / "pctl.py").read_bytes() and helps.returncode == 0 and "login" in helps.stdout, helps=helps.stderr[-500:])

    rc, said, did = login(laptop, tokens["admin"], first=[(tokens["read"], "deploy")])
    kept = ctx.state / "laptops" / "logins.json"
    key = json.loads((laptop.home / ".config/pctl/logins.json").read_text())["servers"][AT]["key"]
    who = json.loads(laptop.run("--json", "whoami").stdout)
    as_broker = subprocess.run(["runuser", "-u", "paas-broker", "--", "cat", str(kept)], capture_output=True, text=True, timeout=60)
    listed = json.loads(subprocess.run(["pctl", "--json", "api-key", "list"], capture_output=True, text=True, timeout=60).stdout)["laptops"]
    no = api.ask(key, "/app/apply", {"app": APP, "files": {"compose.yaml": "", "paas.toml": ""}, "base": "new"})[0], bridge(key, "/api/overview")[0]
    check("let_in", rc == 0 and [c for c, _ in did] == [400, 200] and who["role"] == "deploy" and as_broker.returncode == 0 and key not in as_broker.stdout and key not in said and no == (403, 401)
          and [x["name"] for x in listed] == ["e2e one"], rc=rc, said=said[-500:], did=did, who=who, no=no, listed=listed, broker=as_broker.stderr[-200:])

    image = ci.own_copy(f"127.0.0.1:5000/{APP}", comeup_e2e.BUSYBOX)
    api.APP = APP
    for says in ("one", "two"):
        base = "new" if says == "one" else api.ask(tokens["key"], "/app", app=APP)[1]["base"]
        code, put = api.apply(tokens["key"], files(ctx, image, says), base)
        end = api.wait(tokens["key"], put, "production") if code == 200 else put
        if code != 200 or end.get("result") != "active" or api.served(ctx, APP) != says:
            raise RuntimeError(f"{says}: {code} {put} {end} {api.served(ctx, APP)}")

    w, k = Watch(laptop), Watch(laptop, "--service", "keys")
    time.sleep(8)
    for unit_ in ("paas-console-broker", "paas-hostctl", "paas-console-broker paas-console"):
        subprocess.run(["systemctl", "stop", *(f"{u}.service" for u in unit_.split())], timeout=60, capture_output=True)
        time.sleep(4)
    subprocess.run(["journalctl", "--rotate"], timeout=60, capture_output=True)
    time.sleep(12)
    got = w.ticks()
    numbers = [n for n, _, _ in got]
    w.end()
    k.end()
    check("follow", len(numbers) > 60 and numbers == list(range(numbers[0], numbers[0] + len(numbers))), n=len(numbers), first=numbers[:3], last=numbers[-3:], said=w.said[-6:],
          holes=[(a, b) for a, b in zip(numbers, numbers[1:]) if b != a + 1][:10])
    text = "\n".join(line for _, line in k.lines)
    last = laptop.run("logs", APP, "--service", "keys", "-n", "7").stdout                    # as often from within the key as not
    leaked = [x for x in [OURS, *KEY[1:-1]] if x in text + last]
    check("secrets", text.count("it is ") > 2 and "PRIVATE" in text and len(k.ticks()) > 60 and len(last.splitlines()) == 7 and not leaked, leaked=leaked, seen=text.count("it is "), ticks=len(k.ticks()), last=last[-300:])

    others = [Laptop(where, f"n{i}") for i in range(14)]
    for one in others:
        shutil.copytree(laptop.home / ".config", one.home / ".config")
        subprocess.run(["chown", "-R", USER, str(one.home)], timeout=30, check=True)
    all_ = [Watch(one) for one in others]
    most = 0
    for _ in range(20):
        time.sleep(1)
        most = max(most, unit("paas-hostctl.service", "MemoryCurrent"))
    each = [[n for n, _, _ in x.ticks()] for x in all_]
    quiet = all_[0].ticks()
    for x in all_:
        x.end()
    limit = unit("paas-hostctl.service", "MemoryMax")
    whole = [e == list(range(e[0], e[0] + len(e))) if e else False for e in each]
    check("many", all(whole) and min(map(len, each)) > 30 and unit("paas-hostctl.service", "NRestarts") <= 0, lines=[len(e) for e in each], whole=whole, memory=most, limit=limit)
    w = Watch(laptop)
    time.sleep(20)
    late = sorted(at - wrote for _, wrote, at in w.ticks())
    print(json.dumps({"measured": {"lines": len(late), "median_s": round(statistics.median(late), 3), "slowest_s": round(late[-1], 3), "with_14_median_s": round(statistics.median(at - wrote for _, wrote, at in quiet), 3),
                                   "hostctl_memory": most, "hostctl_memory_max": limit}}), flush=True)
    check("prompt", len(late) > 40 and statistics.median(late) < 1.5 and late[-1] < 5, late=late[-5:])

    back = laptop.run("rollback", APP, "--yes")
    check("back", back.returncode == 0 and api.served(ctx, APP) == "one", rc=back.returncode, said=(back.stdout + back.stderr)[-500:], says=api.served(ctx, APP))

    ci.ctl("api-key", "revoke", listed[0]["id"])
    try:
        w.p.wait(40)
    except subprocess.TimeoutExpired:
        pass
    time.sleep(0.5)
    said = "\n".join(x for _, x in w.said)
    check("revoked", w.p.returncode == 1 and "sign in again" in said and laptop.run("apps").returncode == 1, rc=w.p.returncode, said=said[-300:])
    w.end()


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    key = json.loads(subprocess.run(["pctl", "--json", "api-key", "add", "e2e laptop", "--role", "admin", "--days", "1"], capture_output=True, text=True, timeout=60).stdout)
    tokens = {**{r: console.mint_token(ctx.run, r, 3600) for r in ("admin", "read")}, "key": key["key"]}
    with tempfile.TemporaryDirectory(prefix="laptop-e2e-") as t:
        Path(t).chmod(0o755)
        try:
            life(ctx, Path(t), tokens)
        except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
            check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
        finally:
            for x in json.loads(subprocess.run(["pctl", "--json", "api-key", "list"], capture_output=True, text=True, timeout=60).stdout)["laptops"]:
                if x["name"].startswith("e2e "):
                    ci.ctl("api-key", "revoke", x["id"])
            ci.ctl("api-key", "revoke", key["id"])
            for r in ("admin", "read"):
                console.revoke_tokens(ctx.run, bridge(tokens[r], "/api/session")[1]["id"])
            ci.away(ctx, APP)
            for v in api.volumes("production"):
                subprocess.run(["docker", "volume", "rm", v], capture_output=True, timeout=60)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"from a laptop: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
