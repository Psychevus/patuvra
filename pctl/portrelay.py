"""paas-ports: takes the TCP connections that apps have a port for, and hands them on (docs/ports.md; the rules: portrule.py; root's side: ports.py).

It is nobody: it reads one file, in which root says which port leads to which addresses and who may connect, and writes one, in which it says what it
does. It passes bytes on and understands none of them. A connection goes to where the file says at that moment and stays there: a new release gets the new
ones, and the old one keeps its own until it is stopped. One that nobody takes yet waits (`HOLD`), as a visitor of a site does at the proxy."""
from __future__ import annotations

import argparse
import asyncio
import collections
import contextlib
import errno
import ipaddress
import json
import os
import signal
import socket
import struct
import time

import portrule
import unittime

TARGETS, SEEN = "/run/paas-port-targets/ports.json", "/run/paas-ports/seen.json"
HOLD, TRY = 15.0, 5.0                                    # seconds: for an app that is just coming back; for one address to take the connection
ALL, EACH, SOURCE = 2000, 1000, 500                      # connections at once: of everybody, of one port, of one address at one port
ROOM = 32 << 10                                          # bytes that wait for one side, and as many are read at a time
FAR, FROM = 256 << 10, 128 << 10                         # and those on the way to somebody far off, and from there: with 64 KB a line of 100 ms carries 1 MB/s at most
LAST = 60                                                # seconds for the rest to be read after the other side has gone
HALF = 300                                               # and for one side to go on alone without a byte, once the other has ended
NOTED = 500                                              # addresses that were refused, for each port
KEEP = 7 * 86400
NEAR = 128 << 10                                         # on the way to the app: with room for one full segment each waits for an answer that comes 40 ms late (25 MB/s, not 790)
NOTSENT = 25                                             # TCP_NOTSENT_LOWAT, which Python has no name for before 3.13
SAY = 10                                                 # seconds between two looks at what it does, for others to read


class Port:
    def __init__(self, want: dict):
        self.servers: list = []
        self.error: str | None = None
        self.now: set = set()                            # connections
        self.total = self.unserved = self.full = 0
        self.refused: collections.OrderedDict = collections.OrderedDict()
        self.at: collections.Counter = collections.Counter()               # connections by address of the app
        self.by: collections.Counter = collections.Counter()               # and by where they come from
        self.take(want)

    def take(self, want: dict) -> None:
        self.want, self.nets = want, want["nets"]

    def note(self, address: str, now: float) -> None:
        times = self.refused.pop(address, (0, 0))[0]
        self.refused[address] = (times + 1, now)
        while len(self.refused) > NOTED:
            self.refused.popitem(last=False)


def _whose(address: str) -> str:
    """One visitor: an IPv4 address, or the network that a line gets with IPv6."""
    return str(ipaddress.ip_network((address.partition("%")[0], 64), strict=False)) if ":" in address else address


_in = memoryview(bytearray(ROOM))                         # one for all: what comes in is on its way before the next one reads


class Side(asyncio.BufferedProtocol):
    """One end of a connection. What comes in goes out at the other one, no faster than that is read."""

    def __init__(self) -> None:
        self.other: Side | None = None
        self.transport: asyncio.Transport | None = None
        self.ended = False                               # it says nothing more
        self.moved = time.monotonic()

    def connection_made(self, transport) -> None:
        self.transport = transport
        transport.set_write_buffer_limits(high=ROOM)
        s = transport.get_extra_info("socket")
        for level, what, value in ((socket.IPPROTO_TCP, socket.TCP_NODELAY, 1), (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1), (socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60),
                                   (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15), (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 4), (socket.IPPROTO_TCP, NOTSENT, ROOM)):
            with contextlib.suppress(OSError):
                s.setsockopt(level, what, value)

    def get_buffer(self, sizehint: int) -> memoryview:   # asyncio's own takes 256 KB at a time, and with 2,000 that nobody reads they were half a gigabyte
        return _in

    def buffer_updated(self, nbytes: int) -> None:
        self.moved = time.monotonic()
        self.other.transport.write(bytes(_in[:nbytes]))

    def pause_writing(self) -> None:                     # this side does not read what waits for it
        if self.other and self.other.transport:
            self.other.transport.pause_reading()

    def resume_writing(self) -> None:
        if self.other and self.other.transport and not self.other.transport.is_closing():
            self.other.transport.resume_reading()

    def eof_received(self) -> bool:
        """It says nothing more and may still listen: many protocols end a question that way."""
        self.ended, self.moved = True, time.monotonic()
        if self.other.ended:
            self.finish()
        elif not self.other.transport.is_closing():
            self.other.transport.write_eof()
        return True

    def finish(self) -> None:
        for side in (self, self.other):
            if side and side.transport and not side.transport.is_closing():
                side.transport.close()                   # after what waits for it
                asyncio.get_running_loop().call_later(LAST, side.transport.abort)

    def connection_lost(self, exc) -> None:
        if self.other and self.other.transport and not self.other.transport.is_closing():
            if exc:
                _reset(self.other.transport)
            else:
                self.finish()


class Client(Side):
    def __init__(self, relay: "Relay", port: Port):
        super().__init__()
        self.relay, self.port, self.who, self.target, self.task = relay, port, "", None, None

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        self.came, self.here = transport.get_extra_info("peername")[:2], transport.get_extra_info("sockname")[:2]
        port, self.who = self.port, _whose(self.came[0])
        if not portrule.lets(port.nets, self.came[0]):
            port.note(self.came[0], time.time())
            return _reset(transport)
        if len(port.now) >= EACH or port.by[self.who] >= SOURCE or self.relay.many() >= ALL:
            port.full += 1
            return _reset(transport)
        port.now.add(self)
        port.by[self.who] += 1
        port.total += 1
        # until there is somebody to tell it to. Not at once: asyncio begins to read after this method, and Debian 12's (Python 3.11.2) does so whatever it says
        asyncio.get_running_loop().call_soon(transport.pause_reading)
        self.task = asyncio.get_running_loop().create_task(self.relay.lead(self))

    def connection_lost(self, exc) -> None:
        if self in self.port.now:
            self.port.now.discard(self)
            _less(self.port.by, self.who)
            _less(self.port.at, self.target)
        if self.task and not self.task.done():
            self.task.cancel()
        super().connection_lost(exc)


def _less(count: collections.Counter, key) -> None:
    if key is not None:
        count[key] -= 1
        if count[key] <= 0:
            del count[key]


def _reset(transport) -> None:
    """Closed at once: nothing of it stays here, and the other end is told."""
    with contextlib.suppress(OSError):
        transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    transport.abort()


class Relay:
    def __init__(self, targets: str = TARGETS, seen: str = SEEN, host4: str = "0.0.0.0", host6: str | None = "::"):
        self.targets, self.seen, self.host4, self.host6 = targets, seen, host4, host6
        self.ports: dict[int, Port] = {}
        self.stamp = None
        self.error: str | None = None

    def many(self) -> int:
        return sum(len(p.now) for p in self.ports.values())

    # ---- what root says

    async def look(self) -> None:
        self.read()
        for n, port in list(self.ports.items()):
            if not port.servers:
                await self.open(n, port)

    def read(self) -> None:
        try:
            st = os.stat(self.targets)
            stamp = (st.st_mtime_ns, st.st_ino, st.st_size)
            if stamp != self.stamp:
                with open(self.targets, encoding="utf-8") as f:
                    want = {int(x["port"]): {**x, "to": [(str(a), int(n)) for a, n in x["to"]], "nets": portrule.networks(x["from"])} for x in json.load(f)["ports"]}
                self.take(want)
                self.stamp, self.error = stamp, None
        except FileNotFoundError:
            self.take({})
            self.stamp = None
        except (OSError, ValueError, KeyError, TypeError) as e:     # what counted before goes on counting
            self.error = f"{type(e).__name__}: {e}"[:200]

    def take(self, want: dict[int, dict]) -> None:
        for n in [n for n in self.ports if n not in want]:
            port = self.ports.pop(n)
            for s in port.servers:
                s.close()
            for c in list(port.now):                     # nobody has given the port to that app any more
                _reset(c.transport)
        for n, x in want.items():
            if n not in self.ports:
                self.ports[n] = Port(x)
                continue
            port = self.ports[n]
            other = (port.want["app"], port.want["env"]) != (x["app"], x["env"])
            port.take(x)
            for c in list(port.now):                     # who may not connect any more does not stay connected
                if other or not portrule.lets(port.nets, c.came[0]):
                    _reset(c.transport)

    async def open(self, n: int, port: Port) -> None:
        loop, socks = asyncio.get_running_loop(), []
        try:
            for family, host in ((socket.AF_INET, self.host4), (socket.AF_INET6, self.host6)):
                if host is None:
                    continue
                try:
                    s = socket.socket(family, socket.SOCK_STREAM)
                except OSError:
                    if family == socket.AF_INET6:        # a server without IPv6
                        continue
                    raise
                socks.append(s)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                for what, room in ((socket.SO_SNDBUF, FAR), (socket.SO_RCVBUF, FROM)):     # else up to 4 MB wait for each side that reads slowly, as this program's memory
                    s.setsockopt(socket.SOL_SOCKET, what, room)
                if family == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    s.bind((host, n))
                except OSError:
                    if family == socket.AF_INET6 and not os.path.exists("/proc/net/if_inet6"):
                        socks.pop().close()
                        continue
                    raise
                s.setblocking(False)
            port.servers = [await loop.create_server(lambda: Client(self, port), sock=s, backlog=1024) for s in socks]
            port.error = None
        except OSError as e:
            for s in socks:
                s.close()
            port.servers, port.error = [], "another program has this port" if e.errno == errno.EADDRINUSE else (e.strerror or type(e).__name__)

    # ---- a connection

    async def lead(self, c: Client) -> None:
        """To one of the addresses, the one with the fewest connections first. An app that is just coming back is waited for."""
        port, loop, end = c.port, asyncio.get_running_loop(), time.monotonic() + HOLD
        while True:
            left = list(port.want["to"])
            while left:
                host, n = min(left, key=lambda a: port.at[a])
                left.remove((host, n))
                there = Side()
                there.other = c
                port.at[(host, n)] += 1                  # before the wait: many that come at once are spread as well
                c.target = (host, n)
                try:
                    await asyncio.wait_for(loop.create_connection(lambda: there, sock=await _dial(host, n)), TRY)
                except (OSError, TimeoutError):
                    _less(port.at, c.target)
                    c.target = None
                    continue
                if c.transport.is_closing():
                    return there.transport.abort()
                c.other = there
                with contextlib.suppress(ValueError):
                    there.transport.write(portrule.header(port.want.get("proxy_protocol"), c.came, c.here))
                c.transport.resume_reading()
                return None
            if time.monotonic() >= end:
                port.unserved += 1
                return _reset(c.transport)
            await asyncio.sleep(0.25)
            self.read()

    def lone(self) -> None:
        """An app that was stopped has ended its side, and a visitor who does not see that would keep the place for good."""
        for port in self.ports.values():
            for c in list(port.now):
                if c.other and (c.ended or c.other.ended) and time.monotonic() - max(c.moved, c.other.moved) > HALF:
                    _reset(c.transport)

    # ---- what it says

    def say(self) -> None:
        old = time.time() - KEEP
        rows = {}
        for n, port in self.ports.items():
            for a in [a for a, (_, last) in port.refused.items() if last < old]:
                del port.refused[a]
            rows[n] = {"open": bool(port.servers), "error": port.error, "now": len(port.now), "total": port.total, "unserved": port.unserved, "full": port.full,
                       "refused": [[a, times, round(last)] for a, (times, last) in list(port.refused.items())[-50:]]}
        with contextlib.suppress(OSError):
            tmp = f"{self.seen}.new"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"at": round(time.time()), "error": self.error, "ports": rows}, f)
            os.replace(tmp, self.seen)

    async def run(self, stop: asyncio.Event, ready=lambda: None) -> None:
        await self.look()
        self.say()
        ready()
        said = time.monotonic()
        was = None
        while not stop.is_set():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), 1)
            await self.look()
            state = [(n, bool(p.servers), p.error) for n, p in self.ports.items()]
            if state != was or time.monotonic() - said >= SAY:
                self.lone()
                self.say()
                was, said = state, time.monotonic()
        for port in self.ports.values():
            for s in port.servers:
                s.close()


async def _dial(host: str, n: int) -> socket.socket:
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
    try:
        for what, room in ((socket.SO_SNDBUF, NEAR), (socket.SO_RCVBUF, NEAR // 2)):
            s.setsockopt(socket.SOL_SOCKET, what, room)
        await asyncio.wait_for(asyncio.get_running_loop().sock_connect(s, (host, n)), TRY)
        return s
    except (OSError, TimeoutError, asyncio.CancelledError):
        s.close()
        raise


async def _main(targets: str, seen: str) -> None:
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    await Relay(targets, seen).run(stop, unittime.ready)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="paas-ports", description="hands TCP connections on to the apps that have a port of this server (docs/ports.md)")
    ap.add_argument("--targets", default=TARGETS, help="what root wrote: which port leads where, and who may connect")
    ap.add_argument("--seen", default=SEEN, help="where to say what it does")
    args = ap.parse_args(argv)
    asyncio.run(_main(args.targets, args.seen))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
