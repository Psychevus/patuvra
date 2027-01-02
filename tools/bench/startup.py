#!/usr/bin/env python3
"""What starting a command costs: peak memory and CPU of `pctl` runs, and what the console front and broker hold
while Bridge is open, for one or more checkouts, each started the way its own host/bootstrap.sh links it
(docs/footprint.md, "Starting from bytecode"; P-MEM-1).

Up to 0.22.0 the installed commands were links to the modules themselves, and Python compiles the file it runs
on every start; from 0.23 they are links to pctl/entry.py, which runs the module from cached bytecode. This tool
installs each checkout's pctl/ into a temporary directory exactly as its bootstrap does (the links, and the
bytecode of everything the command imports, as a root-run server has it), then measures:

  pctl       N runs of each command given (default: `version`, `--help`): median peak RSS (getrusage
             ru_maxrss of the child) and median CPU time (user + system)
  resident   the services that run pctl: the Docker guard and hostctl (root helpers, started by the first docker
             or systemctl call and kept by every timer's), the broker (`pctl broker`, PAAS_SANDBOXED=1 as its
             unit sets it) and the front (`paas-console-front front`); one GET / through the front (which asks
             the broker for its configuration), the broker's warm-up given time to run; PSS of each process
             from smaps_rollup

The resident part runs as root in a private mount namespace (unshare -m) with a tmpfs over each socket directory,
so no socket of an installed platform is replaced; without root or unshare it is skipped and the output says
why. Nothing outside the temporary directory is read or written: the broker's configuration points every state
directory into it.

  tools/bench/startup.py --tree /path/to/0.22.0 --tree . [--runs 7] [--out startup.json]
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

SOCK_DIRS = ("/run/paas-console", "/run/paas-guard", "/run/paas-hostctl")   # tmpfs over each, in the namespace
COMMANDS = ("pctl", "paas-console-front", "paas-routewatch", "paas-intake", "paas-metrics-export", "paas-logrelay", "paas-names", "paas-ports")


def links_of(tree: Path) -> dict[str, str]:
    """name -> file in pctl/, as this checkout's host/bootstrap.sh links /usr/local/sbin."""
    if (tree / "host" / "releases.sh").exists():                # from 0.26: a directory for each release
        names = re.search(r"^COMMANDS=\(([^)]+)\)", (tree / "host" / "releases.sh").read_text(), re.M).group(1).split()
        return {n: "entry.py" for n in names}
    text = (tree / "host" / "bootstrap.sh").read_text()
    if 'ln -s "$LIB/entry.py" "/usr/local/sbin/$link"' in text:
        names = re.search(r"^for link in ([^;]+); do", text, re.M).group(1).split()
        return {n: "entry.py" for n in names}
    out = {"pctl": "pctl.py"}                                   # up to 0.22.0: each link is its module
    m = re.search(r"^for link in ([^;]+); do", text, re.M)
    for w in (m.group(1).split() if m else []):
        name, _, mod = w.partition(":")
        out[name] = mod
    return out


def install(tree: Path, into: Path) -> tuple[Path, Path]:
    lib, sbin = into / "lib", into / "sbin"
    lib.mkdir(parents=True)
    sbin.mkdir()
    for f in (tree / "pctl").glob("*.py"):
        shutil.copy2(f, lib / f.name)
    # the bytecode of every module, as a server has it: root's timers write it on first import up to 0.22.0, the
    # installer writes it from 0.23. What 0.22.0 never had cached is the file each command runs.
    subprocess.run([sys.executable, "-I", "-m", "compileall", "-q", "-l", "--invalidation-mode", "checked-hash", str(lib)],
                   check=True, capture_output=True, timeout=600)
    for name, target in links_of(tree).items():
        os.symlink(lib / target, sbin / name)
    return lib, sbin


def conf(into: Path) -> Path:
    for d in ("state", "run", "build", "git"):
        (into / d).mkdir(exist_ok=True)
    p = into / "platform.toml"
    p.write_text("[platform]\n" + "".join(f'{k}_dir = "{into / d}"\n' for k, d in
                                           (("state", "state"), ("run", "run"), ("build", "build"), ("git", "git"))))
    return p


def run_once(argv: list[str], env: dict) -> dict:
    t0 = time.monotonic()
    pid = os.fork()
    if pid == 0:                                                 # the child: the command alone, output discarded
        fd = os.open(os.devnull, os.O_RDWR)
        for n in (0, 1, 2):
            os.dup2(fd, n)
        try:
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)
    _, status, ru = os.wait4(pid, 0)
    return {"rc": os.waitstatus_to_exitcode(status), "maxrss_kb": ru.ru_maxrss,
            "cpu_s": ru.ru_utime + ru.ru_stime, "wall_s": time.monotonic() - t0}


def pctl_runs(sbin: Path, env: dict, commands: list[list[str]], runs: int) -> dict:
    out = {}
    for args in commands:
        rs = [run_once([sys.executable, "-I", str(sbin / "pctl"), *args], env) for _ in range(runs)]
        out[" ".join(args)] = {"rc": sorted({r["rc"] for r in rs}),
                               "peak_rss_mb": round(statistics.median(r["maxrss_kb"] for r in rs) / 1024, 1),
                               "cpu_s": round(statistics.median(r["cpu_s"] for r in rs), 3),
                               "wall_s": round(statistics.median(r["wall_s"] for r in rs), 3)}
    return out


def smaps(pid: int) -> dict:
    r = {}
    with open(f"/proc/{pid}/smaps_rollup") as f:
        for line in f:
            k, _, v = line.partition(":")
            if k in ("Rss", "Pss", "Anonymous"):
                r[k.lower() + "_mb"] = round(int(v.split()[0]) / 1024, 1)
    return r


def wait_socket(path: str, proc, seconds: float = 15) -> str | None:
    for _ in range(int(seconds / 0.05)):
        if os.path.exists(path):
            return None
        if proc.poll() is not None:
            return proc.stderr.read().decode(errors="replace")[-300:]
        time.sleep(0.05)
    return "no socket"


def resident(sbin: Path, env: dict, assets: Path, warm: float) -> dict:
    """Inside the private namespace: the root helpers pctl runs as services (the Docker guard, hostctl), the
    broker and the front, one page through the front, then each one's PSS."""
    procs, out = {}, {}
    root = [sys.executable, "-I", str(sbin / "pctl")]
    try:
        for name, argv, sock, extra in (
                ("docker-guard", root + ["docker-guard", "serve", "--idle", "0"], "/run/paas-guard/docker.sock", {}),
                ("hostctl", root + ["hostctl", "serve", "--idle", "0"], "/run/paas-hostctl/ctl.sock", {}),
                ("broker", root + ["broker", "--idle", "0"], f"{SOCK_DIRS[0]}/broker.sock", {"PAAS_SANDBOXED": "1"})):
            procs[name] = subprocess.Popen(argv, env=dict(env, **extra), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            err = wait_socket(sock, procs[name])
            if err:
                out[name] = {"error": f"did not start: {err}"}
        port = 17000 + os.getpid() % 1000
        procs["front"] = fr = subprocess.Popen(
            [sys.executable, "-I", str(sbin / "paas-console-front"), "front", "--port", str(port), "--idle", "0",
             "--assets", str(assets), "--broker", f"{SOCK_DIRS[0]}/broker.sock"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            try:
                out["get_status"] = urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5).status
                break
            except OSError:
                if fr.poll() is not None:
                    out["front"] = {"error": "did not start: " + fr.stderr.read().decode(errors="replace")[-300:]}
                    break
                time.sleep(0.1)
        time.sleep(warm)                         # the broker's warm-up starts 4 s after it does
        for name, p in procs.items():
            if name not in out and p.poll() is None:
                out[name] = smaps(p.pid)
        ok = lambda *n: all("pss_mb" in out.get(x, {}) for x in n)
        if ok("broker", "front"):
            out["bridge_pss_mb"] = round(out["broker"]["pss_mb"] + out["front"]["pss_mb"], 1)
        if ok("docker-guard", "hostctl"):
            out["helpers_pss_mb"] = round(out["docker-guard"]["pss_mb"] + out["hostctl"]["pss_mb"], 1)
        return out
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()


def measure(tree: Path, runs: int, commands: list[list[str]], warm: float) -> dict:
    with tempfile.TemporaryDirectory(prefix="startup-") as d:
        into = Path(d)
        lib, sbin = install(tree, into)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "PAAS_CONF": str(conf(into)), "HOME": str(into)}
        links = links_of(tree)
        git = lambda *a: subprocess.run(["git", "-C", str(tree), *a], capture_output=True, text=True).stdout.strip()
        res = {"tree": str(tree), "links": links, "commit": git("rev-parse", "--short=12", "HEAD") or None,
               "uncommitted_changes": bool(git("status", "--porcelain", "--untracked-files=no", "--", "pctl", "host")),
               "pctl": pctl_runs(sbin, env, commands, runs)}
        if os.geteuid() != 0 or not shutil.which("unshare"):
            res["resident"] = {"skipped": "needs root and unshare (a private mount namespace for the sockets)"}
            return res
        inner = ["unshare", "-m", "--propagation", "private", sys.executable, "-I", os.path.abspath(__file__),
                 "--_resident", str(sbin), str(tree / "console"), str(warm)]
        r = subprocess.run(inner, env=env, capture_output=True, text=True, timeout=300)
        try:
            res["resident"] = json.loads(r.stdout)
        except ValueError:
            res["resident"] = {"error": (r.stderr or r.stdout)[-400:]}
        return res


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[1] == "--_resident":      # inside unshare -m: a tmpfs over each socket dir
        for d in SOCK_DIRS:
            os.makedirs(d, exist_ok=True)
            subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", d], check=True)
        print(json.dumps(resident(Path(sys.argv[2]), dict(os.environ), Path(sys.argv[3]), float(sys.argv[4]))))
        return 0
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tree", action="append", required=True, help="a checkout (repeat to compare)")
    ap.add_argument("--runs", type=int, default=7)
    ap.add_argument("--command", action="append", help="pctl arguments, quoted (default: version, --help)")
    ap.add_argument("--warm", type=float, default=8.0, help="seconds the broker gets for its warm-up")
    ap.add_argument("--label", default="")
    ap.add_argument("--out")
    a = ap.parse_args()
    commands = [c.split() for c in (a.command or ["version", "--help"])]
    res = {"label": a.label, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": "tools/bench/startup.py",
           "host": {"python": platform.python_version(), "kernel": platform.release(), "cpus": os.cpu_count()},
           "runs": a.runs, "trees": [measure(Path(t).resolve(), a.runs, commands, a.warm) for t in a.tree]}
    text = json.dumps(res, indent=1)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
