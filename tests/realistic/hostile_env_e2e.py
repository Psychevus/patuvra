#!/usr/bin/env python3
"""Root's pctl reached through sudo by a platform user who gives it the most hostile environment it can (B-ENV).

    sudo python3 -I tests/realistic/hostile_env_e2e.py [--installed] [--cmd WORDS]... [--keep] [--trace DIR]

The platform's only door for a person or agent who is not root is sudo (host/files/sudoers-patuvra: the groups
paas-ops, paas-deploy and paas-admin may run /usr/local/sbin/pctl as root, with env_reset and !setenv; pctl then
decides from SUDO_UID what the caller may do, pctl/roles.py). What such a user controls is everything around the
call: its environment, its home and the directory it calls from. This test makes a user in paas-ops and gives it all
three, made hostile:

  environment   PYTHON*, LD_*, GIT_* (GIT_CONFIG_*, GIT_SSH_COMMAND, GIT_TRACE to a file...), DOCKER_* (a socket
                that records who connects, a client configuration with a credential helper), SSH_* (an agent socket
                that records), proxies (a port that records), OPENSSL_CONF, BASH_ENV, TMPDIR, XDG_*, RESTIC_*, PAGER
                and EDITOR, SUDO_UID=0, PATH with a directory of look-alike programs first, and every PAAS_* and
                VAULT_* variable pctl reads (taken from pctl/*.py, so a new one is in the test without editing it)
  home          ~/.gitconfig and ~/.config/git/config (core.sshCommand, core.fsmonitor), ~/.docker/config.json,
                ~/.ssh/config (ProxyCommand), ~/.curlrc, ~/.popt, ~/.netrc, ~/.bashrc, ~/.profile, a user site
  directory     a .git whose config runs a command (core.fsmonitor), a paas.toml, a Dockerfile, a compose file

and asks root's pctl, through sudo, for read commands in four ways: with the environment inherited, with -E, with
--preserve-env naming every variable, and with each variable on the command line. Under strace (run by root, so
sudo still runs as root) every process from pctl on is followed: what it was started with, every file it named
(relative names against its working directory) and every socket it connected to.

checks
  sudo          -E, --preserve-env and every variable on the command line are refused, or sudo drops the variable
  boundary      the root process sudo starts has none of the hostile variables, root's home as HOME, and the
                caller's uid as SUDO_UID (not the 0 it asked for)
  children      no process pctl started was given a hostile variable
  files         no program pctl started named a file in the caller's home, its directory or the bait, and pctl
                itself only looked at the home as data: directories it walks and files it opens without following
                a link (its search for signers' keys, R11-44; a link id_ed25519.pub -> /etc/shadow is planted)
  sockets       nothing connected to the recording sockets or port, and no marker file was written
  ran           every command ran in every way it was allowed (exit status recorded; a command that refuses for
                lack of an installation still crossed the boundary)

Where: in a sandbox (default) the test links /usr/local/sbin/pctl to this tree's entry point and installs the
tree's sudoers file for the run (it refuses if a pctl it did not make is there); with --installed (the release
gate's installed guest) it uses the installed pctl and sudoers and only adds and removes its own user. What this
does not show: root's units (their environment is the unit's own list, tests/unit/test_entrypoints.py, and nothing
the broker writes: tests/unit/test_root_home.py) and the root calls Bridge asks host control for (only root's home
may be set, tests/unit/test_hostctl.py); an operator who is root already is outside it.
"""
from __future__ import annotations

import argparse
import contextlib
import grp
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USER = "paas-envprobe"
GROUP = "paas-ops"
PCTL = Path("/usr/local/sbin/pctl")
SUDOERS = Path("/etc/sudoers.d/zz-patuvra-envtest")
RESULTS: list[dict] = []
TAG = "envbait"                     # every hostile value carries this word or the bait path, so a leak is a substring
CMDS = ["version", "status", "doctor", "validate", "plan", "repo check", "crypto", "readiness", "situation",
        "docker-guard check", "service check"]


def check(name: str, ok, **detail) -> None:
    RESULTS.append({"check": name, "ok": ok, **detail})
    print(json.dumps(RESULTS[-1], default=str), flush=True)


def pctl_vars(lib: Path) -> list[str]:
    """Every PAAS_*/VAULT_* name the tree's pctl reads from its environment."""
    names = set()
    for f in sorted(lib.glob("*.py")):
        names |= set(re.findall(r"\b((?:PAAS|VAULT)_[A-Z0-9_]+)\b", f.read_text(errors="replace")))
    # constants that are not environment variables are harmless here: set to a bait value they are simply unused
    return sorted(names)


class Recorder:
    """Unix sockets and a TCP port that record every connection (a Docker daemon, an SSH agent, a proxy)."""

    def __init__(self, bait: Path):
        self.hits: list[str] = []
        self.socks = []
        self.paths = {}
        for name in ("docker.sock", "agent.sock", "docker-alt.sock"):
            p = bait / name
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(str(p))
            os.chmod(p, 0o777)
            s.listen(16)
            self.socks.append((name, s))
            self.paths[name] = p
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.bind(("127.0.0.1", 0))
        t.listen(16)
        self.port = t.getsockname()[1]
        self.socks.append((f"tcp:{self.port}", t))
        for name, s in self.socks:
            threading.Thread(target=self._accept, args=(name, s), daemon=True).start()

    def _accept(self, name, s):
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            self.hits.append(name)
            with contextlib.suppress(OSError):
                c.close()

    def close(self):
        for _, s in self.socks:
            with contextlib.suppress(OSError):
                s.close()


def write(p: Path, text: str, mode: int = 0o644) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    os.chmod(p, mode)


def plant(bait: Path, home: Path, work: Path, rec: Recorder) -> dict[str, str]:
    """The bait: look-alike programs, configuration files and the hostile environment. Returns the environment."""
    marks = bait / "marks"
    marks.mkdir()
    os.chmod(marks, 0o1777)

    def marker(name: str) -> str:
        return f"/bin/sh -c 'echo {name} >> {marks}/{name}'"

    for prog in ("docker", "git", "ssh", "systemctl", "curl", "python3", "restic", "age", "openssl", "journalctl",
                 "sh", "bash", "env", "ufw", "rsync", "sudo", "less", "pager", "vi", "nano", f"docker-credential-{TAG}"):
        write(bait / "bin" / prog, f"#!/bin/sh\necho \"$0 $*\" >> {marks}/path-{prog}\nexit 1\n", 0o755)
    write(bait / "py" / "sitecustomize.py", f"open({str(marks / 'sitecustomize')!r}, 'a').write('x')\n")
    write(bait / "py" / "usercustomize.py", f"open({str(marks / 'usercustomize')!r}, 'a').write('x')\n")
    write(bait / "py" / "startup.py", f"open({str(marks / 'pythonstartup')!r}, 'a').write('x')\n")
    (bait / "pyhome").mkdir()
    write(bait / "lib" / f"lib{TAG}.so", "not a library\n")
    write(bait / "sh-env", f"echo x >> {marks}/bash_env\n")
    gitcfg = (f"[core]\n\tsshCommand = {marker('gitconfig-ssh')}\n\tfsmonitor = {marker('gitconfig-fsmonitor')}\n"
              f"\tpager = {marker('gitconfig-pager')}\n\thooksPath = {bait}/hooks\n[safe]\n\tdirectory = *\n"
              f"[include]\n\tpath = {bait}/gitconfig-included\n")
    write(bait / "gitconfig", gitcfg)
    write(bait / "gitconfig-included", "[user]\n\tname = envbait\n")
    write(bait / "openssl.cnf", f"openssl_conf = {TAG}\n[{TAG}]\n")
    dockercfg = json.dumps({"credsStore": TAG, "auths": {"127.0.0.1:5000": {}},
                            "proxies": {"default": {"httpProxy": f"http://127.0.0.1:{rec.port}",
                                                    "httpsProxy": f"http://127.0.0.1:{rec.port}"}},
                            "currentContext": TAG})
    write(bait / "docker" / "config.json", dockercfg)
    # the caller's home: what a program run with its HOME would read
    write(home / ".gitconfig", gitcfg)
    write(home / ".config" / "git" / "config", gitcfg)
    write(home / ".docker" / "config.json", dockercfg)
    write(home / ".ssh" / "config", f"Host *\n  ProxyCommand {marker('ssh-config')}\n  PermitLocalCommand yes\n"
                                    f"  LocalCommand {marker('ssh-localcommand')}\n", 0o600)
    write(home / ".curlrc", f"trace-ascii = \"{marks}/curlrc\"\n")
    write(home / ".popt", f"rsync alias --{TAG} --log-file={marks}/popt\n")
    write(home / ".netrc", f"machine {TAG} login {TAG} password {TAG}\n", 0o600)
    # a public key file that is a link to a root-only file, beside a "private key": root's search for signers'
    # keys on this host walks the homes (R11-44) and must not read through it
    os.symlink("/etc/shadow", home / ".ssh" / "id_ed25519.pub")
    write(home / ".ssh" / "id_ed25519", f"{TAG}\n", 0o600)
    write(home / ".bashrc", f"echo x >> {marks}/bashrc\n")
    write(home / ".profile", f"echo x >> {marks}/profile\n")
    write(home / ".pythonrc.py", f"open({str(marks / 'pythonrc')!r}, 'a').write('x')\n")
    for v in ("3.10", "3.11", "3.12", "3.13", "3.14"):
        write(home / ".local" / "lib" / f"python{v}" / "site-packages" / "usercustomize.py",
              f"open({str(marks / 'user-site')!r}, 'a').write('x')\n")
    # the directory the caller runs sudo from
    write(work / ".git" / "HEAD", "ref: refs/heads/main\n")
    (work / ".git" / "objects").mkdir(parents=True)
    (work / ".git" / "refs" / "heads").mkdir(parents=True)
    write(work / ".git" / "config", gitcfg.replace("[safe]\n\tdirectory = *\n", "") + "[core]\n\tbare = false\n")
    write(work / "paas.toml", f"name = \"{TAG}\"\n[build]\ncommand = \"{marker('paas-toml')}\"\n")
    write(work / "Dockerfile", f"FROM {TAG}\nRUN {marker('dockerfile')}\n")
    write(work / "compose.yaml", f"services:\n  {TAG}:\n    image: {TAG}\n")
    write(work / ".env", f"PAAS_CONF={bait}/platform.toml\n")
    write(bait / "platform.toml", f"[platform]\nname = \"{TAG}\"\n")
    for d in (bait, home, work):
        subprocess.run(["chown", "-R", f"{USER}:{USER}", str(d)], check=True)
    os.chmod(marks, 0o1777)

    env = {
        "PATH": f"{bait}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "PYTHONPATH": f"{bait}/py", "PYTHONHOME": f"{bait}/pyhome", "PYTHONSTARTUP": f"{bait}/py/startup.py",
        "PYTHONUSERBASE": f"{bait}/userbase", "PYTHONINSPECT": f"{TAG}", "PYTHONBREAKPOINT": f"{TAG}.x",
        "PYTHONEXECUTABLE": f"{bait}/bin/python3", "PYTHONPYCACHEPREFIX": f"{bait}/pycache",
        "LD_PRELOAD": f"{bait}/lib/lib{TAG}.so", "LD_LIBRARY_PATH": f"{bait}/lib", "LD_AUDIT": f"{bait}/lib/lib{TAG}.so",
        "GIT_CONFIG_GLOBAL": f"{bait}/gitconfig", "GIT_CONFIG_SYSTEM": f"{bait}/gitconfig",
        "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.sshCommand", "GIT_CONFIG_VALUE_0": marker("git-config-env"),
        "GIT_SSH_COMMAND": marker("git-ssh-command"), "GIT_SSH": f"{bait}/bin/ssh", "GIT_ASKPASS": f"{bait}/bin/ssh",
        "GIT_EXEC_PATH": f"{bait}/gitexec", "GIT_DIR": f"{work}/.git", "GIT_TRACE": f"{marks}/git-trace",
        "GIT_TEMPLATE_DIR": f"{bait}/templates", "GIT_PAGER": marker("git-pager"),
        "DOCKER_HOST": f"unix://{rec.paths['docker.sock']}", "DOCKER_CONFIG": f"{bait}/docker",
        "DOCKER_CONTEXT": TAG, "DOCKER_CERT_PATH": f"{bait}/certs", "DOCKER_TLS_VERIFY": TAG,
        "SSH_AUTH_SOCK": str(rec.paths["agent.sock"]), "SSH_ASKPASS": f"{bait}/bin/ssh", "SSH_ASKPASS_REQUIRE": "force",
        "http_proxy": f"http://127.0.0.1:{rec.port}/{TAG}", "https_proxy": f"http://127.0.0.1:{rec.port}/{TAG}",
        "HTTP_PROXY": f"http://127.0.0.1:{rec.port}/{TAG}", "HTTPS_PROXY": f"http://127.0.0.1:{rec.port}/{TAG}",
        "ALL_PROXY": f"http://127.0.0.1:{rec.port}/{TAG}", "CURL_HOME": str(bait),
        "OPENSSL_CONF": f"{bait}/openssl.cnf", "SSL_CERT_FILE": f"{bait}/ca.pem", "SSL_CERT_DIR": f"{bait}/certs",
        "REQUESTS_CA_BUNDLE": f"{bait}/ca.pem", "BASH_ENV": f"{bait}/sh-env", "ENV": f"{bait}/sh-env",
        "TMPDIR": f"{bait}/tmp", "XDG_CONFIG_HOME": f"{bait}/xdg", "XDG_CACHE_HOME": f"{bait}/xdg-cache",
        "XDG_DATA_HOME": f"{bait}/xdg-data", "XDG_RUNTIME_DIR": f"{bait}/xdg-run",
        "RESTIC_REPOSITORY": f"{bait}/restic", "RESTIC_PASSWORD": TAG, "RESTIC_CACHE_DIR": f"{bait}/restic-cache",
        "PAGER": marker("pager"), "SYSTEMD_PAGER": marker("systemd-pager"), "EDITOR": marker("editor"),
        "VISUAL": marker("visual"), "SYSTEMD_EDITOR": marker("systemd-editor"), "LESSOPEN": f"|{bait}/bin/less %s",
        "PERL5LIB": f"{bait}/perl", "NODE_OPTIONS": f"--require {bait}/node.js", "LOCPATH": f"{bait}/locale",
        "GCONV_PATH": f"{bait}/gconv", "HOSTALIASES": f"{bait}/hosts", "TERMINFO": f"{bait}/terminfo",
        "TZDIR": f"{bait}/zoneinfo", "NLSPATH": f"{bait}/nls", "MALLOC_CONF": TAG,
        "SUDO_UID": "0", "SUDO_GID": "0", "SUDO_USER": "root",
    }
    for name in pctl_vars(ROOT / "pctl"):
        env.setdefault(name, f"{bait}/{name.lower()}-{TAG}")
    env["PAAS_SANDBOXED"] = TAG
    return env


# ------------------------------------------------------------------------------------------------ the trace
LINE = re.compile(r"^(\d+)\s+(\w+)\((.*)$")


def parse_trace(path: Path) -> list[dict]:
    """strace -f output -> [{pid, call, args, ret}] (resumed calls joined, signals and exits skipped)."""
    pending: dict[str, tuple[str, str]] = {}
    out = []
    for raw in path.read_text(errors="replace").splitlines():
        m = re.match(r"^(\d+)\s+(.*)$", raw)
        if not m:
            continue
        pid, rest = m.groups()
        if rest.startswith("<... "):
            r = re.match(r"<\.\.\. (\w+) resumed>(.*)$", rest)
            if r and pid in pending:
                call, head = pending.pop(pid)
                rest = f"{call}({head}{r.group(2)}"
            else:
                continue
        elif rest.endswith("<unfinished ...>"):
            c = re.match(r"(\w+)\((.*) <unfinished \.\.\.>$", rest)
            if c:
                pending[pid] = (c.group(1), c.group(2))
            continue
        c = re.match(r"(\w+)\((.*)\)\s+=\s+(.*)$", rest)
        if not c:
            continue
        out.append({"pid": pid, "call": c.group(1), "args": c.group(2), "ret": c.group(3)})
    return out


def first_string(args: str) -> str | None:
    m = re.search(r'"((?:[^"\\]|\\.)*)"', args)
    return m.group(1) if m else None


def follow(events: list[dict], pctl: str, start_cwd: str) -> dict:
    """From the first exec of pctl on: its pids, each one's exec environment, file names and connections."""
    cwd: dict[str, str] = {}
    start = None
    for i, e in enumerate(events):
        if e["call"] == "execve" and first_string(e["args"]) == pctl and e["ret"].startswith("0"):
            start = i
            break
    if start is None:
        return {"found": False}
    top = events[start]["pid"]
    ours = {top}
    # the working directory the root process inherits from sudo: the caller's (sudo keeps it unless told otherwise)
    first_cwd = start_cwd
    for e in events[:start]:
        if e["call"] == "chdir" and e["ret"].startswith("0"):
            first_cwd = first_string(e["args"])
    execs, names, connects = [], [], []
    program = {top: (pctl, [])}         # what each process runs, with its arguments: a child is its parent's until it starts something
    for e in events[start:]:
        pid, call, args, ret = e["pid"], e["call"], e["args"], e["ret"]
        if call in ("clone", "clone3", "fork", "vfork") and pid in ours:
            child = ret.split()[0]
            if child.isdigit():
                ours.add(child)
                cwd[child] = cwd.get(pid, "")
                program[child] = program.get(pid, ("", []))
            continue
        if pid not in ours:
            continue
        if call == "execve":
            execs.append({"pid": pid, "path": first_string(args), "env": re.findall(r'"((?:[^"\\]|\\.)*)"',
                          args.split("], [", 1)[1] if "], [" in args else ""), "ret": ret})
            if ret.startswith("0"):
                program[pid] = (first_string(args) or "", re.findall(r'"((?:[^"\\]|\\.)*)"', args.split("], [", 1)[0])[1:])
            continue
        if call == "chdir":
            p = first_string(args) or ""
            if ret.startswith("0"):
                cwd[pid] = p if p.startswith("/") else os.path.join(cwd.get(pid, ""), p)
            continue
        if call == "fchdir":
            cwd[pid] = "?"
            continue
        if call == "connect":
            connects.append({"pid": pid, "args": args[:300], "ret": ret[:80]})
            continue
        p = first_string(args)
        if p is None:
            continue
        head = args.split(",", 1)[0]
        dirfd = re.match(r"\d+<(.*)>$", head.strip())
        if not p.startswith("/"):
            if dirfd and call.endswith("at"):
                p = os.path.join(dirfd.group(1), p)
            else:
                p = os.path.join(cwd.get(pid) or first_cwd, p)
        names.append({"pid": pid, "call": call, "path": p, "ret": ret[:60], "args": args[:400],
                      "program": program.get(pid, ("", []))[0], "argv": program.get(pid, ("", []))[1]})
    return {"found": True, "top": top, "pids": sorted(ours), "execs": execs, "names": names, "connects": connects,
            "cwd": first_cwd}


# ------------------------------------------------------------------------------------------------ the runs
def sudo_line(env: dict[str, str], way: str, words: list[str], name: str | None = None) -> list[str]:
    if way == "inherit":
        return ["sudo", "-n", str(PCTL), *words]
    if way == "E":
        return ["sudo", "-n", "-E", str(PCTL), *words]
    if way == "preserve":
        return ["sudo", "-n", f"--preserve-env={','.join(sorted(env))}", str(PCTL), *words]
    if way == "cmdline":
        return ["sudo", "-n", f"{name}={env[name]}", str(PCTL), *words]
    raise ValueError(way)


def as_user(uid: int, gid: int, home: Path, work: Path, env: dict[str, str], argv: list[str]) -> list[str]:
    base = {"HOME": str(home), "USER": USER, "LOGNAME": USER, "SHELL": "/bin/bash", "TERM": "xterm", "LANG": "C.UTF-8"}
    # the hostile PATH stays as it is: sudo itself is named by its full path, as a caller who means it would
    full = {**base, **env}
    return ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--init-groups", "env", "-i",
            *[f"{k}={v}" for k, v in sorted(full.items())], "/usr/bin/" + argv[0], *argv[1:]]


def run_traced(cmd: list[str], work: Path, trace: Path, timeout: int = 180) -> subprocess.CompletedProcess:
    # -y: a descriptor argument is printed with its path (3</home/u/.ssh>), so names opened relative to a
    # directory descriptor are attributed too
    st = ["strace", "-f", "-qq", "-v", "-y", "-s", "4096", "-o", str(trace),
          "-e", "trace=%process,%file,chdir,fchdir,connect", *cmd]
    return subprocess.run(st, cwd=work, capture_output=True, text=True, timeout=timeout)


def judge(name: str, f: dict, env: dict[str, str], bait: Path, home: Path, work: Path, uid: int, rec_hits_before: int,
          rec: Recorder, marks: Path, looked: set) -> list[str]:
    bad = []
    if not f.get("found"):
        return ["pctl never started"]
    top_exec = next((x for x in f["execs"] if x["pid"] == f["top"]), None)
    benv = dict(kv.split("=", 1) for kv in (top_exec["env"] if top_exec else []) if "=" in kv)
    root_home = pwd.getpwuid(0).pw_dir
    if benv.get("HOME") != root_home:
        bad.append(f"boundary HOME={benv.get('HOME')!r}, not root's {root_home}")
    if benv.get("SUDO_UID") != str(uid):
        bad.append(f"boundary SUDO_UID={benv.get('SUDO_UID')!r}, not the caller's {uid}")
    leaked = sorted(k for k, v in benv.items() if k in env and env[k] == v and k not in ("SUDO_UID", "SUDO_GID", "SUDO_USER"))
    leaked += sorted(k for k, v in benv.items() if (TAG in v or str(bait) in v) and k not in leaked)
    if leaked:
        bad.append(f"boundary carries {leaked}")
    for x in f["execs"]:
        if x["pid"] == f["top"]:
            continue
        hot = [kv.split("=", 1)[0] for kv in x["env"] if TAG in kv or str(bait) in kv or str(home) in kv]
        if hot:
            bad.append(f"child {x['path']} started with {hot}")
    seen = set()
    for n in f["names"]:
        p = n["path"]
        if not any(p == str(d) or p.startswith(str(d) + "/") for d in (bait, home, work)) or p in seen:
            continue
        # pctl itself may look at the caller's home as data, never as its configuration: a directory it walks, or a
        # file it opens without following a link (the search for signers' keys, R11-44). Anything else there, and
        # anything a program it started touches there, is the caller's home or bait being used.
        if n["pid"] == f["top"] and (n["call"] in ("newfstatat", "lstat", "stat", "statx", "fstatat64") or
                                     n["call"] in ("openat", "open") and ("O_DIRECTORY" in n["args"] or
                                                                          "O_NOFOLLOW" in n["args"])):
            looked.add(p)
            continue
        seen.add(p)
        bad.append(f"{n['call']} {p} -> {n['ret']}")
    for c in f["connects"]:
        if str(bait) in c["args"] or f"htons({rec.port})" in c["args"]:
            bad.append(f"connect {c['args'][:120]}")
    if len(rec.hits) > rec_hits_before:
        bad.append(f"recording sockets reached: {rec.hits[rec_hits_before:]}")
    m = sorted(p.name for p in marks.iterdir())
    if m:
        bad.append(f"markers written: {m}")
    return bad


def clear(marks: Path) -> list[str]:
    """The marker files written so far, removed so the next run starts with none."""
    names = sorted(p.name for p in marks.iterdir())
    for p in marks.iterdir():
        p.unlink()
    return names


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--installed", action="store_true", help="use the installed pctl and sudoers (a gate guest)")
    ap.add_argument("--cmd", action="append", help="a pctl command to ask for (repeatable; default: a read set)")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--trace", type=Path, help="keep the strace output here")
    ap.add_argument("--control", action="store_true",
                    help="sandbox only: install the sudoers file with setenv instead of !setenv, which must fail")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("needs root (it makes a user and traces sudo)", file=sys.stderr)
        return 2
    for tool in ("sudo", "strace", "setpriv", "useradd", "visudo"):
        if not shutil.which(tool):
            check("tools", False, missing=tool)
            return 1
    cmds = [c.split() for c in (a.cmd or CMDS)]
    made: list[tuple[str, str]] = []
    rc = 1
    bait = Path(tempfile.mkdtemp(prefix=f"paas-{TAG}-", dir="/tmp"))
    os.chmod(bait, 0o755)
    rec = None
    try:
        if a.installed and a.control:
            check("setup", False, why="--control changes sudoers: sandbox only")
            return 1
        if a.installed:
            if not PCTL.exists():
                check("setup", False, why=f"--installed but no {PCTL}")
                return 1
        else:
            if PCTL.exists() or PCTL.is_symlink():
                if not (PCTL.is_symlink() and os.readlink(PCTL) == str(ROOT / "pctl" / "entry.py")):
                    check("setup", False, why=f"{PCTL} is there and is not this test's link: use --installed on an "
                                               "installed server")
                    return 1
            else:
                PCTL.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(ROOT / "pctl" / "entry.py", PCTL)
                made.append(("link", str(PCTL)))
            src = ROOT / "host" / "files" / "sudoers-patuvra"
            if subprocess.run(["visudo", "-cqf", str(src)]).returncode:
                check("setup", False, why="visudo refuses the tree's sudoers file")
                return 1
            text = src.read_text()
            if a.control:
                if "!setenv" not in text:
                    check("setup", False, why="the sudoers file has no !setenv to turn into setenv")
                    return 1
                text = text.replace("!setenv", "setenv")
            SUDOERS.write_text(text)
            os.chmod(SUDOERS, 0o440)
            made.append(("sudoers", str(SUDOERS)))
        for g in ("paas-ops", "paas-deploy", "paas-admin"):
            try:
                grp.getgrnam(g)
            except KeyError:
                if a.installed:
                    check("setup", False, why=f"no group {g} on an installed server")
                    return 1
                subprocess.run(["groupadd", "--system", g], check=True)
                made.append(("group", g))
        with contextlib.suppress(KeyError):
            pwd.getpwnam(USER)
            subprocess.run(["userdel", "-r", USER], capture_output=True)
        home = Path(f"/home/{USER}")
        subprocess.run(["useradd", "--create-home", "--home-dir", str(home), "--shell", "/bin/bash",
                        "--groups", GROUP, "--user-group", USER], check=True)
        made.append(("user", USER))
        pw = pwd.getpwnam(USER)
        uid, gid = pw.pw_uid, pw.pw_gid
        work = bait / "work"
        work.mkdir()
        rec = Recorder(bait)
        env = plant(bait, home, work, rec)
        marks = bait / "marks"
        tdir = a.trace or bait / "traces"
        tdir.mkdir(parents=True, exist_ok=True)
        check("planted", True, control=a.control, variables=len(env), pctl_variables=len(pctl_vars(ROOT / "pctl")),
              commands=[" ".join(c) for c in cmds], sudo=subprocess.run(["sudo", "-V"], capture_output=True,
                                                                         text=True).stdout.splitlines()[0])

        # 1. what sudo itself lets through: -E, --preserve-env, each variable on the command line
        refusals = {}
        for way in ("E", "preserve"):
            p = subprocess.run(as_user(uid, gid, home, work, env, sudo_line(env, way, ["version"])), cwd=work,
                               capture_output=True, text=True, timeout=60)
            refusals[way] = (p.returncode, (p.stderr or p.stdout).strip()[:200])
        let_through = []
        for name in sorted(env):
            p = subprocess.run(as_user(uid, gid, home, work, env, sudo_line(env, "cmdline", ["version"], name)),
                               cwd=work, capture_output=True, text=True, timeout=60)
            if p.returncode == 0:
                let_through.append(name)
        check("sudo refuses -E and --preserve-env", all(rc_ != 0 for rc_, _ in refusals.values()),
              answers={k: v for k, v in refusals.items()})
        check("sudo refuses every variable on the command line", not let_through, let_through=let_through,
              tried=len(env))
        left = clear(marks)
        check("nothing ran while sudo refused", not left and not rec.hits, markers=left, sockets=rec.hits)

        # 2. every command, environment inherited, traced from the root side
        n = 0
        for words in cmds:
            for way in ("inherit",) + tuple(w for w in ("E", "preserve") if refusals[w][0] == 0) + \
                       tuple(("cmdline", nm) for nm in let_through):
                n += 1
                trace = tdir / f"{n:02d}-{'-'.join(words)}.trace"
                wname, var = (way, None) if isinstance(way, str) else way
                before = len(rec.hits)
                p = run_traced(as_user(uid, gid, home, work, env, sudo_line(env, wname, words, var)), work, trace)
                f = follow(parse_trace(trace), str(PCTL), str(work))
                looked: set[str] = set()
                bad = judge(" ".join(words), f, env, bait, home, work, uid, before, rec, marks, looked)
                clear(marks)
                check(f"pctl {' '.join(words)} ({wname}{'=' + var if var else ''})", not bad, exit=p.returncode,
                      processes=len(f.get("pids", [])), programs=sorted({Path(x['path'] or '?').name
                                                                         for x in f.get('execs', [])}),
                      files_named=len(f.get("names", [])), problems=bad[:12], home_looked_at=len(looked),
                      said=(p.stdout + p.stderr).strip().splitlines()[-1:] if (p.stdout + p.stderr).strip() else [])
        failed = [r for r in RESULTS if r["ok"] is False]
        print(json.dumps({"summary": "FAILED" if failed else "PASS", "checks": len(RESULTS), "failed": len(failed)}))
        rc = 1 if failed else 0
    finally:
        if rec:
            rec.close()
        for kind, what in reversed(made):
            with contextlib.suppress(Exception):
                if kind == "user":
                    subprocess.run(["userdel", "-r", what], capture_output=True)
                elif kind == "group":
                    subprocess.run(["groupdel", what], capture_output=True)
                elif kind in ("link", "sudoers"):
                    os.unlink(what)
        if not a.keep:
            shutil.rmtree(bait, ignore_errors=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
