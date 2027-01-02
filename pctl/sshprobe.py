"""Which key exchange an SSH client of this server and an SSH server elsewhere agree on, without signing in (docs/crypto.md).

Both sides of SSH say what they can do before anything is encrypted (RFC 4253, 7.1): the client's own list, in its order,
decides, and the first of it that the server has as well is used. `ssh -G` prints the client's list for exactly the arguments it
will be started with; the server's comes in its first message. The connection ends there: no key is shown, none is asked for."""
from __future__ import annotations

import socket
import struct
import time

HYBRID = ("mlkem768x25519-", "sntrup761x25519-", "mlkem768nistp256-", "mlkem1024nistp384-")      # a post-quantum part beside a classical one
MOST = 35000                                       # RFC 4253 6.1: what every side takes; the lists need about 1,500


def _read(s: socket.socket, n: int, end: float) -> bytes:
    """`end`: when all of it has to be here. A socket's own limit begins anew with each byte."""
    out = b""
    while len(out) < n:
        if (left := end - time.monotonic()) <= 0:
            raise TimeoutError("it answers a piece at a time and never ends")
        s.settimeout(left)
        part = s.recv(n - len(out))
        if not part:
            raise ConnectionError("closed by the server")
        out += part
    return out


def offers(host: str, port: int = 22, timeout: float = 5.0) -> dict:
    """{"ok", "version", "kex": [...]} or {"ok": False, "error"}. Never raises for the network."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            end = time.monotonic() + 2 * timeout
            s.sendall(b"SSH-2.0-key_exchange_question\r\n")
            line, before = b"", 0
            while not line.startswith(b"SSH-"):    # a server may say something first
                line = b""
                while not line.endswith(b"\n"):
                    line += _read(s, 1, end)
                    before += 1
                    if before > 8192:
                        return {"ok": False, "error": "no SSH server"}
            size, _ = struct.unpack("!IB", _read(s, 5, end))
            if not 20 < size <= MOST:
                return {"ok": False, "error": "no SSH server"}
            body = _read(s, size - 1, end)
            n = struct.unpack("!I", body[17:21])[0] if body[0] == 20 else -1
            if not 0 < n <= len(body) - 21:
                return {"ok": False, "error": "its first message is not the list of its algorithms"}
            return {"ok": True, "version": line[4:].decode("ascii", "replace").strip()[:80],
                    "kex": body[21:21 + n].decode("ascii", "replace").split(",")}
    except (OSError, struct.error, IndexError) as e:
        return {"ok": False, "error": type(e).__name__ + (f": {e}" if str(e) else "")}


def agreed(client: list[str], server: list[str]) -> str:
    """The one both use; "" where they have none in common."""
    return next((k for k in client if k in server), "")


def hybrid(kex: str) -> bool:
    return kex.startswith(HYBRID)
