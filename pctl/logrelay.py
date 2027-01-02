"""Each container its own share of the logs (docs/adr/0010-each-container-its-own-log-share.md).

Docker's journald driver writes for all containers as one sender, and journald takes so many lines of a sender in half a
minute: an app in debug mode took the lines of its neighbours with it (R14-343 said so afterwards; R15-35 ends it). journald
knows no share below a unit, and Docker no way to name another sender.

So a container that stays writes into a file of its own (Docker's `local` driver, FILE). Nobody else's lines are in it, and
nobody can take their room. This relay (paas-logs.service) follows these files over the engine's socket and hands every line
to the journal with the fields Docker's driver gave it, up to BURST lines in WINDOW seconds of each container and stream:
`pctl logs`, `journalctl CONTAINER_TAG=...` and whatever ships the journal elsewhere work as before, and an app's lines
outlive its containers. What a container writes past its share stays in its file, is counted for it, and is said in its log.

The app never waits for the relay and never needs it: when it is down the files go on, and it begins where the journal ends. That is a time and a number: two
lines may have the same one, and a record that is not the first of its moment says which it is (SEQ). What the journal does not know for certain is sent again.

Runs of a job and of a release command write to the journal themselves, as before: they are gone within a second of their end."""
from __future__ import annotations

import http.client
import json
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

from logshare import BURST, FILE, LABEL, MARK, WINDOW

ENOUGH = 200000                                       # so many past its share in one half minute: the rest of it is not even read
TAG_RE = re.compile(r"paas/[a-z0-9][a-z0-9_./-]{0,180}\Z")
DOCKER, JOURNAL = "/run/docker.sock", "/run/systemd/journal/socket"
PIECE, LINE = 48 << 10, 256 << 10                     # of one line in one record; of one line at all
SEQ = "PAAS_SEQ"                                      # journal field: so many lines of this very time are in the journal with this record; without it one
MOST = 32 << 20                                       # of one answer of the engine: it holds the labels images brought with them


# ------------------------------------------------------------------------------------------------------- the engine
class _Docker(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("docker")
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)


def _ask(docker: str, path: str, **query) -> http.client.HTTPResponse:
    """The answer, to be read by whoever asked; HTTPException when the engine says no."""
    c = _Docker(docker)
    try:
        c.request("GET", f"{path}?{urllib.parse.urlencode(query)}", headers={"Connection": "close"})       # the socket is the answer's then
        r = c.getresponse()
        if r.status != 200:
            raise http.client.HTTPException(f"{r.status}: {r.read(500).decode(errors='replace')}")
        return r
    except BaseException:
        c.close()
        raise


def _exactly(r, n: int) -> bytes:
    got = b""
    while len(got) < n and (more := r.read(n - len(got))):
        got += more
    return got


def _pieces(r, tty: bool):
    """(is it stderr, "TIME text") as the engine hands them out: framed, or with a terminal line by line."""
    if tty:
        while line := r.readline(LINE):
            yield False, line.rstrip(b"\r\n") + b"\n"
        return
    while len(head := _exactly(r, 8)) == 8:
        yield head[0] == 2, _exactly(r, struct.unpack(">I", head[4:])[0])


def lines(r, tty: bool = False):
    """(is it stderr, its time, the line). Docker cuts a long line into pieces of 16 KB, each with the time; only the last one
    ends in a newline. Of a line without end LINE bytes are kept."""
    begun: dict[bool, tuple[bytes, bytes]] = {}
    for err, piece in _pieces(r, tty):
        ts, _, text = piece.partition(b" ")
        first, before = begun.pop(err, (ts, b""))
        whole = before + text if len(before) < LINE else before
        if text.endswith(b"\n"):
            yield err, first, whole.removesuffix(b"\n")
        else:
            begun[err] = (first, whole)
    for err, (ts, text) in begun.items():
        yield err, ts, text


# ----------------------------------------------------------------------------------------------------- the journal
def record(who: dict, err: bool, ts: bytes, text: bytes, **more: str) -> bytes:
    """One record of journald's native protocol. The text is the app's: it goes with its length, so it can end no field and begin none."""
    head = "".join(f"{k}={v}\n" for k, v in {"PRIORITY": "3" if err else "6", **who, "SYSLOG_TIMESTAMP": ts.decode("ascii", "replace"), **more}.items())
    return head.encode() + b"MESSAGE\n" + struct.pack("<Q", len(text)) + text + b"\n"


def fields(c: dict) -> dict:
    """What Docker's journald driver says of a container, from what the engine says of it."""
    cfg = c.get("Config") or {}
    labels = cfg.get("Labels") or {}
    out = {"CONTAINER_ID": c["Id"][:12], "CONTAINER_ID_FULL": c["Id"], "CONTAINER_NAME": str(c.get("Name") or "").lstrip("/"),
           "CONTAINER_TAG": labels[LABEL], "SYSLOG_IDENTIFIER": labels[LABEL], "IMAGE_NAME": cfg.get("Image"),
           **{k.upper().replace(".", "_"): labels.get(k) for k in ("paas.app", "paas.env", "paas.release")}}
    return {k: str(v) for k, v in out.items() if v and "\n" not in str(v)}


def _first(*asked: str) -> dict:
    """The first record journalctl has to say; not read to the end."""
    with subprocess.Popen(["journalctl", "-q", "--no-pager", "-o", "json", f"--output-fields=SYSLOG_TIMESTAMP,{SEQ}", *asked],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        line = proc.stdout.readline()
        proc.kill()
    return json.loads(line) if line else {}


def newest(cid: str) -> tuple[bytes, int]:
    """The time of the last line of this container that the journal has, and how many lines of that very time: there the relay goes on. The journal is the
    only record of it. Where it has none, those from before its beginning were in it once and went with its oldest file."""
    last = _first("-r", "-n", "1", f"CONTAINER_ID_FULL={cid}")
    ts, n = last.get("SYSLOG_TIMESTAMP"), last.get(SEQ, "1")
    if isinstance(ts, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z", ts):
        return ts.encode(), int(n) if isinstance(n, str) and re.fullmatch(r"[0-9]{1,9}", n) else 1
    return _time(int(_first().get("__REALTIME_TIMESTAMP") or 0) / 1e6), 0


def _time(t: float) -> bytes:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000000000Z", time.gmtime(t)).encode()


def _since(ts: bytes) -> str:
    """As the engine takes it: seconds, a dot, nanoseconds."""
    import calendar
    return f"{calendar.timegm(time.strptime(ts[:19].decode(), '%Y-%m-%dT%H:%M:%S'))}.{ts[20:29].decode()}"


def _seq(n: int) -> dict:
    return {} if n == 1 else {SEQ: str(n)}


def _say(msg: str, **more) -> None:
    sys.stderr.write(json.dumps({"msg": msg, **more}) + "\n")


class Share:
    """What one container may write to one of its streams in half a minute."""

    def __init__(self, burst: int = BURST, window: float = WINDOW) -> None:
        self.burst, self.window, self.lock = burst, window, threading.Lock()
        self.began, self.used, self.over = 0.0, 0, 0

    def take(self, now: float, n: int = 1) -> tuple[bool, int]:
        """(may it go, how many before it did not). With n=0 only the second is asked: a flood may be the last a container writes."""
        gone = 0
        with self.lock:
            if now - self.began >= self.window and (n or self.over):
                gone, self.began, self.used, self.over = self.over, now, 0, 0
            self.used += n
            self.over += n if self.used > self.burst else 0
            return self.used <= self.burst, gone


# ------------------------------------------------------------------------------------------------------- the relay
class Relay:
    def __init__(self, docker: str = DOCKER, journal: str = JOURNAL, log=_say, last=newest, share=Share) -> None:
        self.docker, self.journal, self.log, self.last, self.share = docker, journal, log, last, share
        self.lock, self.on, self.anew = threading.Lock(), set(), set()              # followed now; started again meanwhile
        self.came: dict[str, tuple[bytes, int]] = {}                                # the last time that is dealt with, and how many lines of it
        self.shares: dict[tuple[str, bool], tuple[Share, dict]] = {}
        self.flood, self.out = threading.Event(), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)

    def say(self, data: bytes) -> None:
        """Into the journal. While it starts again the line waits here, and those after it in the container's file."""
        while True:
            try:
                self.out.sendto(data, self.journal)               # by its name each time: journald makes its socket anew
                return
            except (FileNotFoundError, ConnectionError, BlockingIOError):
                time.sleep(.2)

    def missing(self, cid: str, who: dict, n: int) -> None:
        """In the app's own log, at its place. Its time is that of the last line counted: there a relay that starts again goes on."""
        ts, n_th = self.came[cid]
        self.say(record(who, True, ts,
                        f"[{'at least ' if n >= ENOUGH else ''}{n:,} lines of this container are not in the journal: it wrote more than {BURST:,} in {WINDOW} "
                        f"seconds. The newest are in its own file: docker logs {who['CONTAINER_NAME']}]".encode(),
                        PRIORITY="4", MESSAGE_ID=MARK, PAAS_DROPPED=str(n), **_seq(n_th)))

    def one_pass(self, cid: str) -> None:
        """Follows a container until it stops."""
        c = json.loads(_ask(self.docker, f"/containers/{cid}/json").read(MOST))
        cfg = c.get("Config") or {}
        if ((c.get("HostConfig") or {}).get("LogConfig") or {}).get("Type") != FILE["driver"] or not TAG_RE.match(str((cfg.get("Labels") or {}).get(LABEL) or "")):
            return                                                 # not ours, or it writes to the journal itself
        if cid not in self.came:
            at = self.last(cid)
            self.came[cid] = at if isinstance(at, tuple) else (at, 1)
        who, tty, (start, done) = fields(c), bool(cfg.get("Tty")), self.came[cid]
        before, nth = b"", 0                                       # the line before this one, and how many of its time there were with it
        with _ask(self.docker, f"/containers/{cid}/logs", follow=1, stdout=1, stderr=1, timestamps=1, since=_since(start)) as r:
            for err, ts, text in lines(r, tty):
                before, nth = ts, nth + 1 if ts == before else 1
                if ts == start and nth <= done:                    # it is in the journal. Not "or before it": the clock may have been set back
                    continue
                start = b""
                if (cid, err) not in self.shares:
                    with self.lock:
                        self.shares[cid, err] = (self.share(), who)
                share = self.shares[cid, err][0]
                goes, gone = share.take(time.monotonic())
                if gone:
                    self.missing(cid, who, gone)
                if goes:
                    for i in range(0, max(len(text), 1), PIECE):   # one that ends between two parts begins again with the first
                        self.say(record(who, err, ts, text[i:i + PIECE], **_seq(nth if i + PIECE >= len(text) else nth - 1)))
                self.came[cid] = ts, nth                           # and not before it was said
                if goes:
                    continue
                self.flood.set()
                if share.over >= ENOUGH:                           # to count it all would cost a processor of its own
                    break
            else:
                return
        time.sleep(max(0, share.began + share.window - time.monotonic()))
        self.came[cid] = _time(time.time()), 0
        with self.lock:
            self.anew.add(cid)

    def _follow(self, cid: str) -> None:
        wait, gone = 0, False
        while True:
            try:
                self.one_pass(cid)
                wait = 0
            except Exception as e:  # noqa: BLE001 - whatever it is, a thread that ends here would end the log of one app without a word
                gone = str(e).startswith(("404", "409"))           # or going
                if not gone:
                    if not wait:                                   # Docker starts again, for one: said once
                        self.log("a container's log could not be followed; trying again", container=cid[:12], error=f"{type(e).__name__}: {e}"[:300])
                    wait = min(wait * 2 or .5, 5)
                    time.sleep(wait)
                    continue
            with self.lock:
                if cid not in self.anew:
                    self.on.discard(cid)
                    break
                self.anew.discard(cid)
        if gone:
            self.forget(cid)

    def follow(self, cid: str) -> None:
        with self.lock:
            if cid in self.on:
                self.anew.add(cid)                                 # it was started again before its last lines were through
                return
            self.on.add(cid)
        threading.Thread(target=self._follow, args=(cid,), daemon=True).start()

    def made(self, cid: str) -> None:
        """It was just made: nobody has read a line of it. The question for the last one takes longer than some containers live, and one that is
        removed the moment it ends would be gone (a server short of time: a third of such last words)."""
        with self.lock:
            self.came[cid] = _time(0), 0

    def forget(self, cid: str) -> None:
        """It was removed. A flood of it that was not said yet still is."""
        with self.lock:
            for err in (False, True):
                if (cid, err) in self.shares and not self.shares[cid, err][0].over:
                    del self.shares[cid, err]
            if cid in self.on:
                self.anew.add(cid)                                 # its last lines are not through: the next look finds it gone
            elif not any((cid, err) in self.shares for err in (False, True)):
                self.came.pop(cid, None)

    def floods(self) -> None:
        """What is missing after a flood is said when its half minute is over, also when nothing comes after it. Asleep until there is one."""
        while self.flood.wait():
            self.flood.clear()
            time.sleep(1)
            with self.lock:
                all_ = list(self.shares.items())
            for (cid, _), (share, who) in all_:
                if gone := share.take(time.monotonic(), 0)[1]:
                    self.missing(cid, who, gone)
                elif share.over:
                    self.flood.set()

    def session(self) -> None:
        """Until the engine goes away. First the ear, then the question who is there: nobody starts between the two unheard."""
        with _ask(self.docker, "/events", filters=json.dumps({"type": ["container"], "event": ["create", "start", "destroy"], "label": [LABEL]})) as r:
            for c in json.loads(_ask(self.docker, "/containers/json", filters=json.dumps({"label": [LABEL]})).read(MOST)):
                self.follow(c["Id"])
            while line := r.readline(MOST):
                e = json.loads(line)
                {"create": self.made, "start": self.follow}.get(e.get("Action"), self.forget)(e["Actor"]["ID"])

    def serve(self) -> None:
        subprocess.run(["journalctl", "--sync"], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)      # what the relay before this one sent last
        threading.Thread(target=self.floods, daemon=True).start()
        silent = False
        while True:
            try:
                self.session()
                silent = False
            except Exception as e:  # noqa: BLE001 - Docker is restarted, or down: said once
                if not silent:
                    self.log("the engine does not answer; the containers write on into their files", error=f"{type(e).__name__}: {e}"[:300])
                silent = True
            time.sleep(1)


def main(argv: list[str] | None = None) -> int:
    """paas-logrelay (paas-logs.service, pctl/entry.py): no arguments; it runs until stopped."""
    import argparse
    argparse.ArgumentParser(prog="paas-logrelay", description=__doc__.splitlines()[0]).parse_args(argv)
    Relay().serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
