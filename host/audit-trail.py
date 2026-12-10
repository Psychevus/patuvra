#!/usr/bin/python3 -I
"""Readable audit trail from auditd (ADR-0009): commands run from login sessions, and changes to
watched configuration.
  host/audit-trail.py [--since 'today'|'recent'|'HH:MM'|'MM/DD/YYYY HH:MM'] [--config] [--grep TEXT]
Values after password/token/secret/key flags are redacted before printing."""
import argparse, re, subprocess, sys
from collections import OrderedDict

SECRET = re.compile(r"(?i)((?:password|passwd|token|secret|api[_-]?key|authorization)[=: ]+)(\S+)")
CONFIG_KEYS = ("ssh", "sudo", "identity", "firewall", "docker", "paas", "systemd", "patuvra", "audit")


def decode(v: str) -> str:
    if v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    try:
        return bytes.fromhex(v).decode("utf-8", "replace").replace("\x00", " ")
    except ValueError:
        return v


def events(keys, since):
    cmd = ["ausearch", "--raw", "-ts", *since.split()]
    for k in keys:
        cmd += ["-k", k]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    ev = OrderedDict()
    for line in out.splitlines():
        m = re.match(r"type=(\w+) msg=audit\((\d+)\.\d+:(\d+)\): (.*)", line)
        if m:
            ev.setdefault(m.group(3), {"ts": int(m.group(2)), "recs": []})["recs"].append((m.group(1), m.group(4)))
    return ev


def fields(s: str) -> dict:
    return {k: v for k, v in re.findall(r'(\w+)=("[^"]*"|\S+)', s)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--since", default="today")
    ap.add_argument("--config", action="store_true", help="configuration changes instead of commands")
    ap.add_argument("--grep", default="")
    a = ap.parse_args()
    import time
    keys = CONFIG_KEYS if a.config else ("exec",)
    rows = []
    for key in keys:
        for eid, e in events((key,), a.since).items():
            sc = next((fields(r) for t, r in e["recs"] if t == "SYSCALL"), {})
            if a.config:
                paths = [decode(fields(r).get("name", "?")) for t, r in e["recs"] if t == "PATH"
                         and fields(r).get("nametype") in ("CREATE", "DELETE", "NORMAL")]
                if not paths:
                    continue          # rule loads and other events without a file
                what = f"[{key}] {sc.get('comm', '?').strip(chr(34))} -> {', '.join(sorted(set(paths)))}"
            else:
                ex = next((fields(r) for t, r in e["recs"] if t == "EXECVE"), None)
                if not ex:
                    continue
                argv = [decode(ex[f"a{i}"]) for i in range(int(ex.get("argc", 0))) if f"a{i}" in ex]
                cwd = next((decode(fields(r).get("cwd", "")) for t, r in e["recs"] if t == "CWD"), "")
                what = f"{cwd}$ {' '.join(argv)}"
            what = SECRET.sub(r"\1[redacted]", what)
            if a.grep and a.grep not in what:
                continue
            rows.append((e["ts"], f"{time.strftime('%m-%d %H:%M:%S', time.localtime(e['ts']))}  "
                                  f"ses={sc.get('ses', '?'):<4} auid={sc.get('auid', '?'):<5} {what[:400]}"))
    for _, r in sorted(rows):
        print(r)
    return 0


if __name__ == "__main__":
    sys.exit(main())
