#!/usr/bin/env python3
"""Several servers in one Bridge, between two real servers (docs/servers.md, R15-71).

    sudo python3 tests/realistic/servers_e2e.py --other ADDRESS --login KEYFILE

Run it on the server whose Bridge is to show the other one. ADDRESS is a second server with the same version installed; KEYFILE logs in there as root,
for what its owner types and for looking at it. The test's app is in that server's own Git, and is taken away at the end.

  paired       the first call only says what to do; the other server takes the key with a role; a wrong fingerprint changes nothing, the right one adds it
  one_command  the key of the link starts no shell there and opens no tunnel, and an answer to something else is a refusal
  looked       what this server shows of the other one is what that one says of itself; one that may only look changes nothing
  deployed     a new version in the other server's Git goes live from here; its own records name this server and the person
  refused      a version that is not healthy is refused there with the reason, and the one before goes on serving
  approved     a release that waits for a person is seen here with its reasons, and goes live once it is approved from here
  back         one step back, and a restart, from here
  busy         something else that changes there is waited for a while, and then it is said
  bridge       Bridge shows both servers; a deploy session changes the other one with the typed name, a read-only one and an account limited to some apps do not
  cut          the link is cut in the middle of a deploy: that server finishes it, this one says that it does not know, and then sees it
  alone        the other server is out of reach: here everything goes on and Bridge shows what was known, with its time; there everything goes on too
  shut_out     the other server takes the permission back; this one says so; removed here, nothing of it is left

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402
import servers as sv  # noqa: E402

CHECKS, APP, NAME, ME = 12, "srvse2e", "srvs-e2e", "srvs-e2e-home"
REPO, SOURCE = "127.0.0.1:5000/servers-e2e", f"{ci.MIRROR}/busybox:1.37"
FAR = "/root/servers-e2e"
ARGS = argparse.Namespace()
ctl = ci.ctl


def check(name: str, ok, **what) -> None:
    ci.RESULTS.append({"check": name, "ok": bool(ok), **what})
    print(json.dumps(ci.RESULTS[-1], default=str), flush=True)


def sh(*cmd: str, ok: bool = True, timeout: int = 300, **kw) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:4])}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r.stdout.strip()


def ssh(*more: str) -> list[str]:
    return ["ssh", "-i", ARGS.login, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "LogLevel=ERROR", *more, f"root@{ARGS.other}"]


def there(script: str, ok: bool = True) -> str:
    """As the owner of the other server."""
    return sh(*ssh(), script, ok=ok)


def far(*words: str) -> dict:
    """This program on the other server."""
    return json.loads(there(f"python3 {FAR}/tests/realistic/servers_e2e.py --there {' '.join(words)}").splitlines()[-1])


# ---------------------------------------------------------------------------------------------------------- on the other server
def write_app(ctx, image: str, version: str, how: str) -> None:
    serves = {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m"], "environment": {"VERSION": version},
              "command": ["sh", "-c", f"{'sleep 12; ' if how == 'slow' else ''}mkdir /tmp/www && echo {version} > /tmp/www/index.html && exec httpd -f -p {8081 if how == 'ill' else 8080} -h /tmp/www"],
              "healthcheck": {"test": ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"], "interval": "5s", "start_interval": "1s", "start_period": "20s" if how == "slow" else "3s",
                              "timeout": "3s", "retries": 2}}
    services = {"web": serves, **({"second": {**serves, "environment": {}}} if how == "more" else {})}

    def write(repo: Path) -> None:
        d = repo / "apps" / APP
        d.mkdir(parents=True, exist_ok=True)
        (d / "compose.yaml").write_text(json.dumps({"services": services}))
        (d / "paas.toml").write_text(f'name = "{APP}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "{96 if how == "more" else 64}m"\ncpus = 0.5\npids = 64\n\n'
                                     f'[env.production]\nhosts = ["{APP}.{ctx.p["domain"]}"]\n\n[migration]\nkind = "none"\n')
    ci.commit(ctx, f"{APP} {version}", write)


def on_the_other(words: list[str]) -> dict:
    ctx, do = pctl.Ctx(), words[0]
    if do == "image":
        return {"image": ci.own_copy(REPO, SOURCE)}
    if do == "write":
        write_app(ctx, words[1], words[2], words[3] if len(words) > 3 else "")
    if do == "away":
        if (ctx.repo / "apps" / APP).exists() or ctx.active(APP, "production"):
            ci.commit(ctx, "the test's app goes", lambda repo: shutil.rmtree(repo / "apps" / APP, ignore_errors=True))
            ctl("reconcile")
            ctl("destroy", APP, "production", "--purge-volumes", "--yes")
        return {}
    act = ctx.active(APP, "production") or {}
    st = pctl.status(ctx)
    record = Path("/var/lib/paas-ledger/bridge-actions.jsonl")
    return {"release": act.get("release"), "since": act.get("since"), "page": ci.page(ctx, APP, "/") if act else None, "version": pctl.VERSION,
            "apps": sorted((a["app"], a["env"], a["release"]) for a in st["apps"]),
            "who": sorted({e.get("actor") for e in pctl.read_events(ctx, 60) if e.get("app") == APP and e.get("actor")}),
            "record": [json.loads(x) for x in record.read_text().splitlines()[-4:]] if record.exists() else []}


# ---------------------------------------------------------------------------------------------------------------------- the checks
def asked(*words: str) -> tuple[int, str]:
    return ctl("servers", *words)


def row() -> dict:
    return next((r for r in json.loads(sh("pctl", "--json", "servers", "list", NAME, ok=False))["servers"]), {})


def ours(r: dict) -> dict:
    return next((a for a in (r.get("said") or {}).get("apps") or [] if a["app"] == APP), {})


def paired(ctx) -> None:
    rc, first = asked("add", NAME, ARGS.other)
    accept = next(x.strip() for x in first.splitlines() if "servers accept" in x)
    none_yet = NAME not in sv.conf(pctl, ctx)
    accept = accept.removeprefix("sudo ").replace("--role deploy", "--role read")
    accept = " ".join(ME if i == 3 else w for i, w in enumerate(accept.split(" ")))
    said = there(accept)
    fp = said.split("SSH host key is ")[1].split(":", 1)[0] + ":" + said.split("SSH host key is ")[1].split(":")[1].split()[0]
    wrong = asked("add", NAME, ARGS.other, "--fingerprint", "SHA256:" + "A" * 43)
    still = NAME not in sv.conf(pctl, ctx)
    right = asked("add", NAME, ARGS.other, "--fingerprint", fp)
    ARGS.accept = accept
    check("paired", rc == 0 and none_yet and wrong[0] and "another machine" in wrong[1] and still and right[0] == 0 and "only look" in right[1],
          first=first[-300:], said=said, wrong=wrong, right=right)


def one_command(ctx) -> None:
    kd = sv.key_dir(ctx)
    base = ["ssh", "-F", "/dev/null", "-i", str(kd / "id_ed25519"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", f"UserKnownHostsFile={kd / f'{NAME}.known'}", "-o", "LogLevel=ERROR"]
    shell = subprocess.run([*base, f"root@{ARGS.other}", "id; cat /etc/shadow"], input="id\n", capture_output=True, text=True, timeout=60)
    tunnel = subprocess.run([*base, "-o", "ExitOnForwardFailure=yes", "-W", "127.0.0.1:22", f"root@{ARGS.other}"], input="", capture_output=True, text=True, timeout=60)
    odd = subprocess.run([*base, f"root@{ARGS.other}"], input=json.dumps({"v": 1, "do": "destroy", "app": APP, "env": "production"}) + "\n", capture_output=True, text=True, timeout=60)
    check("one_command", shell.returncode and "uid=" not in shell.stdout and "root:" not in shell.stdout and "starts nothing else" in shell.stdout and "SSH-" not in tunnel.stdout and tunnel.returncode
          and "nothing another server can ask" in odd.stdout, shell=shell.stdout[-300:], tunnel=[tunnel.returncode, tunnel.stderr[-200:]], odd=odd.stdout[-200:])


def looked() -> None:
    far("write", ARGS.image, "one")
    there(f"pctl deploy {APP} production")
    now, r = far("state"), row()
    same = sorted((a["app"], a["env"], a["release"]) for a in r["said"]["apps"]) == [tuple(x) for x in now["apps"]] and r["said"]["version"] == now["version"]
    rc, said = asked("restart", NAME, APP, "production")
    after = far("state")
    check("looked", same and now["page"] == [200, "one\n"] and rc and "may only look" in said and after["since"] == now["since"], same=same, refused=said[-200:], page=now["page"])
    there(ARGS.accept.replace("--role read", "--role deploy"))


def deployed(ctx) -> None:
    mine = sorted((a, e, r.get("release")) for (a, e), r in ((k, ctx.active(*k) or {}) for k in ((x["app"], x["env"]) for x in pctl.status(ctx)["apps"])))
    far("write", ARGS.image, "two")
    rc, said = asked("deploy", NAME, APP, "production")
    now, r = far("state"), sv.kept(ctx, NAME)
    rec = now["record"][-1] if now["record"] else {}
    who = f"server:{ME}/root"
    check("deployed", rc == 0 and now["page"] == [200, "two\n"] and ours(r).get("release") == now["release"] and who in now["who"] and rec.get("asserted_by") == who and rec.get("ok")
          and mine == sorted((x["app"], x["env"], x["release"]) for x in pctl.status(ctx)["apps"]), said=said[-300:], page=now["page"], who=now["who"], record=rec, shown=ours(r))


def refused() -> None:
    far("write", ARGS.image, "ill", "ill")
    rc, said = asked("deploy", NAME, APP, "production")
    now = far("state")
    check("refused", rc and now["page"] == [200, "two\n"] and "health" in said, said=said[-400:], page=now["page"])


def approved() -> None:
    far("write", ARGS.image, "three", "more")
    rc, said = asked("deploy", NAME, APP, "production")
    w = ours(row()).get("waits") or {}
    before = far("state")
    rc2, yes = asked("approve", NAME, APP, "production")
    there(ci.PASS)
    now = far("state")
    check("approved", before["page"] == [200, "two\n"] and w.get("reasons") and rc2 == 0 and now["page"] == [200, "three\n"] and now["release"] == w["release"], rc=rc, said=said[-300:], waits=w, yes=yes[-200:], page=now["page"])


def back() -> None:
    was = far("state")
    rc, said = asked("rollback", NAME, APP, "production")
    now = far("state")
    rc2, again = asked("restart", NAME, APP, "production")
    end = far("state")
    check("back", rc == 0 and now["page"] == [200, "two\n"] and now["release"] != was["release"] and rc2 == 0 and end["page"] == [200, "two\n"] and end["release"] == now["release"],
          said=said[-300:], again=again[-300:], pages=[was["page"], now["page"], end["page"]])


def busy() -> None:
    hold = subprocess.Popen([*ssh(), "flock -x /run/paas/pctl.lock sleep 60"])
    time.sleep(2)
    t = time.monotonic()
    rc, said = asked("restart", NAME, APP, "production")
    took = time.monotonic() - t
    hold.kill()
    there("pkill -f 'flock -x /run/paas/pctl.loc[k]' ; pkill -x sleep; true")
    check("busy", rc and "in progress" in said and 25 < took < 50, rc=rc, said=said[-200:], seconds=round(took, 1))


def session(ctx, role: str, **limits):
    """Bridge's own requests with a session of this role."""
    token = ci.console.mint_token(ctx.run, role, 900, **limits)

    def ask(path: str, body: dict | None = None) -> tuple[int, dict]:
        r = urllib.request.Request("http://127.0.0.1:7070" + path, data=None if body is None else json.dumps(body).encode(), headers={
            "Host": "127.0.0.1:7070", "Origin": "http://127.0.0.1:7070", "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(r, timeout=300) as a:
                return a.status, json.loads(a.read())
        except urllib.error.HTTPError as e:
            return e.code, {"error": e.read(1000).decode(errors="replace")}
    return ask


def bridge(ctx) -> None:
    import appscope
    read, deploy = session(ctx, "read"), session(ctx, "deploy")
    c1, both = read("/api/servers")
    c2, over = read("/api/overview")
    shown = next((r for r in both.get("servers") or [] if r["name"] == NAME), {})
    ask = {"server": NAME, "app": APP, "env": "production", "action": "restart"}
    was = far("state")
    no = [read("/api/servers/act", {**ask, "confirm": f"{NAME}/{APP}/production"})[0], deploy("/api/servers/act", {**ask, "confirm": f"{APP}/production"})[0],
          deploy("/api/servers/act", {**ask, "action": "serve", "confirm": f"{NAME}/{APP}/production"})[0]]
    limited = [appscope.check_get({"apps": {"own": "deploy"}}, "/api/servers", {}), appscope.check_post({"apps": {"own": "deploy"}}, "/api/servers/act", {**ask})]
    between = far("state")
    c3, did = deploy("/api/servers/act", {**ask, "confirm": f"{NAME}/{APP}/production"})
    now = far("state")
    c4, looks = deploy("/api/servers/act", {"action": "look"})
    by = [x["asserted_by"] for x in now["record"]][-1:]
    check("bridge", c1 == c2 == c3 == c4 == 200 and ours(shown).get("release") == was["release"] and over.get("servers") and no == [403, 400, 400] and all(limited) and between["since"] == was["since"]
          and now["page"] == [200, "two\n"] and by and by[0].startswith(f"server:{ME}/"), codes=[c1, c2, c3, c4], refused=no, limited=limited, did=did, by=by)


def cut(ctx) -> None:
    far("write", ARGS.image, "four", "slow")
    got = {}
    t = threading.Thread(target=lambda: got.update(zip(("rc", "said"), asked("deploy", NAME, APP, "production"))))
    t.start()
    for _ in range(60):
        if there("pgrep -f 'servers serve " + ME + " deplo[y]'", ok=False):
            break
        time.sleep(0.5)
    time.sleep(4)
    sh("pkill", "-f", f"{NAME}.known", ok=False)                          # the ssh of the link, and nothing else
    t.join(120)
    end = time.time() + 90
    while time.time() < end and ((now := far("state"))["page"] != [200, "four\n"] or now["record"][-1]["phase"] != "answered"):
        time.sleep(3)
    r = row()
    check("cut", got.get("rc") and "is not known here" in got["said"] and now["page"] == [200, "four\n"] and now["record"][-1].get("ok") and ours(r).get("release") == now["release"],
          said=got.get("said", "")[-300:], page=now["page"], record=now["record"][-1])


def alone(ctx) -> None:
    before = row()
    rule = ["OUTPUT", "-d", ARGS.other, "-p", "tcp", "--dport", "22", "-j", "REJECT"]
    sh("iptables", "-I", *rule)
    try:
        t = time.monotonic()
        rc, said = asked("list", NAME)
        took = time.monotonic() - t
        r = sv.kept(ctx, NAME)
        act = asked("deploy", NAME, APP, "production")
        other = pctl.doctor_findings(ctx, fast=True)
        f = sv.record_path(ctx, NAME)
        rec = json.loads(f.read_text())
        f.write_text(json.dumps({**rec, "since": pctl.iso(time.time() - sv.AWAY - 60)}))
        doctor = [x["title"] for x in pctl.doctor_findings(ctx, fast=True)]
        here = ctl("status")[0]
    finally:
        sh("iptables", "-D", *rule)
    there(f"pctl restart {APP} production")                              # it needs nobody for what it does itself
    again = row()
    check("alone", rc == 1 and "does not answer since" in said and took < 45 and r["said"] == before["said"] and r["at"] == before["at"] and r["failed"] and act[0] and here == 0
          and not any(NAME in x["title"] for x in other) and f"The server {NAME} does not answer" in doctor and not again.get("failed"), said=said[-300:], seconds=round(took, 1), act=act[1][-200:], again=again.get("failed"))


def shut_out(ctx) -> None:
    gone = there(f"pctl servers refuse {ME}")
    rc, said = asked("list", NAME)
    rc2, removed = asked("remove", NAME)
    left = [str(x) for x in (sv.record_path(ctx, NAME), sv.key_dir(ctx) / f"{NAME}.known") if x.exists()]
    check("shut_out", "1 removed" in gone and rc == 1 and "ermission denied" in said and rc2 == 0 and not left and NAME not in sv.conf(pctl, ctx) and ME not in there("cat /root/.ssh/authorized_keys"),
          gone=gone, said=said[-300:], removed=removed, left=left)


def away(ctx) -> None:
    if NAME in sv.conf(pctl, ctx):
        asked("remove", NAME)
    there(f"pctl servers refuse {ME}; systemctl start paas-reconcile.timer", ok=False)
    far("away")
    there(f"rm -rf {FAR}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--other", help="the second server's address")
    ap.add_argument("--login", help="a key that logs in there as root")
    ap.add_argument("--there", nargs="+", help=argparse.SUPPRESS)
    ap.parse_args(namespace=ARGS)
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    if ARGS.there:
        print(json.dumps(on_the_other(ARGS.there), default=str))
        return 0
    if not (ARGS.other and ARGS.login):
        ap.error("--other and --login are needed")
    ctx = pctl.Ctx()
    if sv.conf(pctl, ctx):
        print("this server's Bridge shows other servers already: run this on one that does not", file=sys.stderr)
        return 2
    there(f"rm -rf {FAR}; mkdir -p {FAR}/tests/realistic; ln -s $(dirname $(readlink -f /usr/local/sbin/pctl)) {FAR}/pctl")
    for f in (Path(__file__), Path(ci.__file__)):
        subprocess.run([*ssh(), f"cat > {FAR}/tests/realistic/{f.name}"], input=f.read_bytes(), check=True, timeout=60)
    try:
        there("systemctl stop paas-reconcile.timer")                    # what goes live there goes live because it was asked for
        ARGS.image = far("image")["image"]
        paired(ctx)
        one_command(ctx)
        looked()
        deployed(ctx)
        refused()
        approved()
        back()
        busy()
        bridge(ctx)
        cut(ctx)
        alone(ctx)
        shut_out(ctx)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        away(ctx)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"several servers in one Bridge: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
