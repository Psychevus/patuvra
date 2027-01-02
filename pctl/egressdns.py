"""The name server of the apps that may go to some places only (paas-names.service, docs/egress.md). It runs only where there is such an app.

It answers for the names in an app's list, by asking this server's own resolvers, and tells the kernel the addresses before it tells the app: so what
the app connects to is always what is open, however often a name moves (egressrule.py). Another name does not exist for that app. That also leaves no
way out through the names themselves, which carry data as well as any connection does.

It reads what containers and the internet's name servers send, so it is nobody: no file of the platform is open to it but the list (RULES). Of root's
powers it has the one over the network. If it stops, these apps find no new name, and nothing opens."""
from __future__ import annotations

import argparse
import collections
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

import egressrule
import unittime

RULES, LOCK, SEEN = "/run/paas-egress/rules.json", "/run/paas-egress/lock", "/run/paas-names/seen.json"
RESOLVERS = ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
WAIT, ROUNDS, SERVERS = 2.0, 2, 3
ASKING, OF_ONE = 256, 64                             # questions at a time, and of one environment
LOOK_S = 15
A, AAAA, SVCB, HTTPS, PTR = 1, 28, 64, 65, 12
NOERROR, SERVFAIL, NXDOMAIN, NOTIMP = 0, 2, 3, 4
IP_FREEBIND = 15
SIOCGIFADDR, SIOCGIFNETMASK = 0x8915, 0x891B


class Unread(ValueError):
    pass


def question(data: bytes) -> tuple[str, int, int]:
    """(name as asked, type, where the question ends). Unread: no question of the plain kind."""
    if len(data) < 17 or data[2] & 0xF8 or struct.unpack(">H", data[4:6])[0] != 1:
        raise Unread("not one plain question")
    at, labels = 12, []
    while True:
        if at >= len(data):
            raise Unread("cut off")
        n = data[at]
        if n == 0:
            break
        if n > 63 or at + 1 + n > len(data):
            raise Unread("a name is not one")
        labels.append(data[at + 1:at + 1 + n].decode("latin-1"))
        at += 1 + n
    if at - 12 > 254 or at + 5 > len(data):
        raise Unread("cut off")
    kind, clas = struct.unpack(">HH", data[at + 1:at + 5])
    if clas != 1:
        raise Unread("not of the internet's class")
    return ".".join(labels), kind, at + 5


def answer(data: bytes, end: int, code: int) -> bytes:
    """An answer without records."""
    return data[:2] + bytes([0x80 | data[2] & 0x01, 0x80 | code]) + b"\0\1\0\0\0\0\0\0" + data[12:end]


def _skip(data: bytes, at: int) -> int:
    while True:
        n = data[at]
        if n >= 0xC0:
            return at + 2
        at += 1 + n
        if n == 0:
            return at


def addresses(data: bytes, end: int) -> list[str]:
    """The IPv4 addresses among the answers."""
    out, at = [], end
    try:
        for _ in range(struct.unpack(">H", data[6:8])[0]):
            at = _skip(data, at)
            kind, clas, _, n = struct.unpack(">HHIH", data[at:at + 10])
            if kind == A and clas == 1 and n == 4 and at + 14 <= len(data):
                out.append(str(ipaddress.IPv4Address(data[at + 10:at + 14])))
            at += 10 + n
    except (IndexError, struct.error):
        raise Unread("an answer is cut off") from None
    return out


def _whole(s: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        part = s.recv(n - len(out))
        if not part:
            raise OSError("closed")
        out += part
    return out


def resolvers(files=RESOLVERS) -> list[str]:
    """This server's own. systemd-resolved's list first: what /etc/resolv.conf names is then its stub, which answers as well but only after it."""
    for f in files:
        out = []
        with contextlib.suppress(OSError):
            with open(f, encoding="utf-8", errors="replace") as h:
                for w in (line.split() for line in h):
                    if len(w) > 1 and w[0] == "nameserver" and w[1] != egressrule.SERVER:
                        out.append(w[1].partition("%")[0])
        if out:
            return out[:SERVERS]
    return []


def ask(query: bytes, end: int, servers: list[str], wait: float = WAIT, port: int = 53) -> bytes | None:
    """The first good answer; None: nobody gave one. Each try has a socket and a number of its own, so a forged answer has to guess both."""
    last = None
    for server in list(servers) * ROUNDS:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        mine = secrets.token_bytes(2)
        until = time.monotonic() + wait
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((server, port))
                s.send(mine + query[2:])
                while True:
                    left = until - time.monotonic()
                    if left <= 0:
                        raise TimeoutError
                    s.settimeout(left)
                    got = s.recv(65535)
                    if got[:2] == mine and len(got) >= end and got[2] & 0x80 and got[12:end].lower() == query[12:end].lower():
                        break
            if got[2] & 0x02:                                                                    # it did not fit: once more, over TCP
                with socket.create_connection((server, port), wait) as s:
                    s.sendall(struct.pack(">H", len(query)) + mine + query[2:])
                    got = _whole(s, struct.unpack(">H", _whole(s, 2))[0])
                if got[:2] != mine or got[12:end].lower() != query[12:end].lower():
                    continue
        except OSError:
            continue
        last = query[:2] + got[2:]
        if got[3] & 0x0F in (NOERROR, NXDOMAIN):
            return last
    return last


def _network_of(link: str) -> ipaddress.IPv4Network | None:
    """The network behind an interface, from the kernel; None while there is no such interface."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            a, m = (fcntl.ioctl(s, what, struct.pack("256s", link.encode()))[20:24] for what in (SIOCGIFADDR, SIOCGIFNETMASK))
        except OSError:
            return None
    return ipaddress.IPv4Network((a, str(ipaddress.IPv4Address(m))), strict=False)


def _nft(script: str) -> str | None:
    """None: done. Else why not."""
    try:
        r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return type(e).__name__
    return None if r.returncode == 0 else (r.stderr or "nft does not say why").strip()[-200:]


@contextlib.contextmanager
def held(path: str):
    """Root replaces the whole table, and this adds to it: one after the other, or an address that an app was just told is gone."""
    with open(path, encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


class Names:
    def __init__(self, rules: str = RULES, lock: str = LOCK, seen: str = SEEN, servers=resolvers, nft=_nft, network_of=_network_of, now=time.time, port: int = 53):
        self.rules, self.seen, self.servers, self.nft, self.network_of, self.now, self.port = rules, seen, servers, nft, network_of, now, port
        self.lock, self.turn = threading.RLock(), lock
        self.stamp, self.envs, self.nets, self.nets_at = None, {}, [], 0.0
        self.open: dict[str, dict[tuple, float]] = {}                    # app/env: {(address, proto, port): until}
        self.refused: dict[str, collections.OrderedDict] = {}            # app/env: {name: [times, last]}
        self.busy = collections.Counter()
        self.changed = False
        with contextlib.suppress(OSError, ValueError, TypeError, AttributeError, KeyError):
            with open(seen, encoding="utf-8") as f:
                for key, e in json.load(f)["envs"].items():
                    self.refused[key] = collections.OrderedDict((n, [int(x["times"]), float(x["last"])]) for n, x in e["names"].items())

    def look(self) -> None:
        """The list as it is now."""
        try:
            st = os.stat(self.rules)
            stamp = (st.st_ino, st.st_mtime_ns)
            if stamp == self.stamp:
                return
            with open(self.rules, encoding="utf-8") as f:
                envs = json.load(f)["envs"]
            new = {k: {"to": [egressrule.parse(x) for x in e["to"]], "try": bool(e.get("try")), "links": list(e["links"]), "raw": e} for k, e in envs.items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            print(f"the list could not be read, so the one from before goes on: {type(e).__name__}", flush=True)
            return
        with self.lock:
            self.stamp, self.envs, self.nets_at = stamp, new, 0.0
            self.open = {}                                               # the table was made anew: what it has of names is asked again

    def whose(self, address: str) -> str | None:
        a = ipaddress.ip_address(address)
        for again in (False, True):
            with self.lock:
                if again or not self.nets_at:
                    if again and time.monotonic() - self.nets_at < 1:
                        return None
                    self.nets = [(n, k) for k, e in self.envs.items() for x in e["links"] if (n := self.network_of(x))]
                    self.nets_at = time.monotonic()
                key = next((k for n, k in self.nets if a in n), None)
            if key:
                return key
        return None

    def note(self, key: str, name: str) -> None:
        with self.lock:
            mine, name = self.refused.setdefault(key, collections.OrderedDict()), re.sub(r"[^a-z0-9_.*> -]", "?", name)[:160]
            had = mine.pop(name, [0, 0.0])
            mine[name] = [had[0] + 1, self.now()]
            while len(mine) > egressrule.REFUSED_MOST:
                mine.popitem(last=False)
            self.changed = True

    def let(self, key: str, name: str, found: list[str], dests: list, every: list) -> bool:
        """The addresses are open when this returns True. Raises OSError without root's lock: then nothing is told either."""
        now, until = self.now(), self.now() + egressrule.KEEP
        good = [a for a in found if egressrule.reachable(a, every)]
        for a in set(found) - set(good):
            self.note(key, f"{name} -> {a}")
        with self.lock:
            have = self.open.setdefault(key, {})
            new = sorted({(a, d.proto, p) for a in good for d in dests for p in range(d.low, d.high + 1)})
            new = [e for e in new if have.get(e, 0) - now < egressrule.KEEP / 2]
            if not new:
                return True
            with held(self.turn):
                self.look()                                              # what root loaded meanwhile
                why = self.nft(egressrule.learn(key, new, name)) if key in self.envs else "it has no list any more"
                have = self.open.setdefault(key, {})
            if why:
                print(f"the kernel did not take an address of {name} for {key}: {why}", flush=True)
                self.stamp = None
                return False
            have.update(dict.fromkeys(new, until))
            for e in [e for e, t in have.items() if t < now]:
                del have[e]
        return True

    def reply(self, data: bytes, source: str) -> bytes | None:
        """What `source` is told. None: nothing (it is no app with a list, or it sent no question)."""
        self.look()
        key = self.whose(source)
        if not key:
            return None
        try:
            name, kind, end = question(data)
        except Unread:
            return data[:2] + bytes([0x80 | (data[2] & 0x79), NOTIMP]) + b"\0" * 8 if len(data) >= 12 and not data[2] & 0x80 else None
        e = self.envs.get(key)
        if not e:
            return None
        dests, name = egressrule.of_name(name, e["to"]), name.lower()
        if not dests:
            if kind != PTR:
                self.note(key, name)
            if not e["try"]:
                return answer(data, end, NXDOMAIN)
        if kind in (AAAA, SVCB, HTTPS):                                  # containers have no IPv6, and the other two bring addresses past this
            return answer(data, end, NOERROR)
        with self.lock:
            if self.busy[key] >= OF_ONE:
                return answer(data, end, SERVFAIL)
            self.busy[key] += 1
        try:
            got = ask(data, end, self.servers(), port=self.port)
            if got is None:
                return answer(data, end, SERVFAIL)
            if kind == A and dests and not self.let(key, name, addresses(got, end), dests, e["to"]):
                return answer(data, end, SERVFAIL)
            return got
        except (Unread, OSError):
            return answer(data, end, SERVFAIL)
        finally:
            with self.lock:
                self.busy[key] -= 1

    def keep(self) -> None:
        """Every few seconds: the table is there and whole (another program may have taken it out: then it is loaded again), and what was refused is
        written down for `pctl egress`."""
        try:
            with self.lock, held(self.turn):
                self._keep()
        except OSError as e:
            print(f"the rules could not be looked at: {type(e).__name__}", flush=True)

    def _keep(self) -> None:
        self.look()
        try:
            r = subprocess.run(["nft", "-j", "list", "table", "inet", egressrule.TABLE], capture_output=True, text=True, timeout=30)
            have = egressrule.held(r.stdout) if r.returncode == 0 else {}
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            print(f"the rules could not be looked at: {type(e).__name__}", flush=True)
            return
        with self.lock:
            envs = {k: e["raw"] for k, e in self.envs.items()}
            if any(not (h := have.get(egressrule.ident(k))) or not h["whole"] or h["links"] != sorted(e["links"]) for k, e in envs.items()):
                why = self.nft(egressrule.script(envs, have))
                self.open = {}
                print(f"the rules were not in the kernel any more; loaded again{f': {why}' if why else ''}", flush=True)
            out = {"at": self.now(), "envs": {k: {
                "names": {n: {"times": t, "last": at} for n, (t, at) in self.refused.get(k, {}).items() if self.now() - at < egressrule.REFUSED_KEEP},
                "refused": [[a, proto, port, self.now() - ago] for a, proto, port, ago in (have.get(egressrule.ident(k)) or {}).get("refused", [])],
                "named": sorted([n, a, proto, port] for a, proto, port, n, _ in (have.get(egressrule.ident(k)) or {}).get("named", []))} for k in envs}}
        tmp = f"{self.seen}.new"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), "w", encoding="utf-8") as f:      # root reads it, nobody else
            json.dump(out, f)
        os.replace(tmp, self.seen)


def _udp(names: Names, s: socket.socket, room: threading.Semaphore) -> None:
    def one(data, source):
        try:
            got = names.reply(data, source[0])
            if got is not None:
                most = 512
                with contextlib.suppress(IndexError, struct.error):      # what the asker says it takes (EDNS): the last record, by its shape
                    if data[10:12] == b"\0\1" and data[-11:-8] == b"\0\0\x29":
                        most = max(512, struct.unpack(">H", data[-8:-6])[0])
                if len(got) > most:
                    end = question(data)[2]
                    got = got[:2] + bytes([got[2] | 0x02]) + got[3:4] + b"\0\1\0\0\0\0\0\0" + data[12:end]
                s.sendto(got, source)
        except (OSError, Unread):
            pass
        finally:
            room.release()
    while True:
        try:
            data, source = s.recvfrom(4096)
        except OSError:
            return
        if room.acquire(blocking=False):                                  # past that many at a time, the asker asks again by itself
            threading.Thread(target=one, args=(data, source), daemon=True).start()


def _tcp(names: Names, s: socket.socket, room: threading.Semaphore) -> None:
    def one(c, source):
        try:
            with c:
                c.settimeout(10)
                while True:
                    data = _whole(c, struct.unpack(">H", _whole(c, 2))[0])
                    got = names.reply(data, source[0])
                    if got is None:
                        return
                    c.sendall(struct.pack(">H", len(got)) + got)
        except OSError:
            pass
        finally:
            room.release()
    while True:
        try:
            c, source = s.accept()
        except OSError:
            return
        if room.acquire(blocking=False):
            threading.Thread(target=one, args=(c, source), daemon=True).start()
        else:
            c.close()


def serve(names: Names, address: str = egressrule.SERVER, port: int = egressrule.PORT) -> tuple[socket.socket, socket.socket]:
    udp, tcp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        for s in (udp, tcp):
            s.setsockopt(socket.IPPROTO_IP, IP_FREEBIND, 1)               # whether or not the address is there yet
            s.bind((address, port))
            port = s.getsockname()[1]
        tcp.listen(64)
    except OSError:
        udp.close()
        tcp.close()
        raise
    for how, s, n in ((_udp, udp, ASKING), (_tcp, tcp, OF_ONE)):
        threading.Thread(target=how, args=(names, s, threading.Semaphore(n)), daemon=True).start()
    return udp, tcp


def main(argv: list[str]) -> int:
    """paas-names (paas-names.service, pctl/entry.py): no arguments; it runs until it is stopped."""
    argparse.ArgumentParser(prog="paas-names", description=__doc__.splitlines()[0]).parse_args(argv)
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    names = Names()
    names.look()
    serve(names)
    said = False
    while True:
        subprocess.run(["ip", "address", "replace", f"{egressrule.SERVER}/32", "dev", "lo"], capture_output=True, timeout=30)      # whoever sets up the network anew takes it off
        if not said:
            unittime.ready()                                                     # before the lock: whoever starts this holds it
            said = True
        names.keep()
        time.sleep(LOOK_S)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
