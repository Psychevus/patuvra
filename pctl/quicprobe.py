"""Which key-exchange group a QUIC server picks, asked with one ClientHello (docs/crypto.md).

The Cloudflare Tunnel's connector speaks QUIC to Cloudflare by default: the question of tlsprobe, asked over UDP. A QUIC
version 1 handshake begins with Initial packets (RFC 9000, RFC 9001). They are encrypted with keys that anyone can
derive from the packet itself (from the connection ID its sender chose), so they hide nothing: this encryption belongs
to the packet format. Python's standard library has no AES, so the few lines below are AES-128 and GCM's checksum. They only ever work with these
public keys; nothing secret may go through them, for table lookups in Python take different times for different bytes.

One ClientHello goes out (in two datagrams: an ML-KEM share does not fit one), the server's ServerHello names the group,
and the connection is closed by a last packet that says so, before any handshake is complete."""
from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import time

import tlsprobe

V1 = 1
SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")          # RFC 9001 5.2
SIZE = 1200                                                             # a client's Initial datagrams are at least this long
PIECE = 1000                                                            # of the ClientHello in one of them


# --- AES-128 (encryption only) and GCM -----------------------------------------------------------------------------
def _sbox() -> bytes:
    p = q = 1
    box = [0x63] * 256
    while True:
        p = p ^ (p << 1 & 0xFF) ^ (0x1B if p & 0x80 else 0)             # p goes through every element, times 3
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        q ^= 0x09 if q & 0x80 else 0                                    # q is p's inverse, divided by 3
        x = q | q << 8
        box[p] = (q ^ x >> 7 ^ x >> 6 ^ x >> 5 ^ x >> 4) & 0xFF ^ 0x63
        if p == 1:
            return bytes(box)


SBOX = _sbox()
TWICE = bytes((x << 1 & 0xFF) ^ (0x1B if x & 0x80 else 0) for x in range(256))


def _expand(key: bytes) -> list[bytes]:
    w = [key[i:i + 4] for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = w[-1]
        if i % 4 == 0:
            t = bytes((SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]))
            rcon = TWICE[rcon]
        w.append(bytes(a ^ b for a, b in zip(w[-4], t)))
    return [b"".join(w[i:i + 4]) for i in range(0, 44, 4)]


def _block(keys: list[bytes], data: bytes) -> bytes:
    s = bytes(a ^ b for a, b in zip(data, keys[0]))
    for n in range(1, 11):
        s = bytes(SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16))    # SubBytes and ShiftRows
        if n < 10:
            out = bytearray()
            for c in range(0, 16, 4):
                a, b, d, e = s[c:c + 4]
                x = a ^ b ^ d ^ e
                out += bytes((a ^ x ^ TWICE[a ^ b], b ^ x ^ TWICE[b ^ d], d ^ x ^ TWICE[d ^ e], e ^ x ^ TWICE[e ^ a]))
            s = bytes(out)
        s = bytes(a ^ b for a, b in zip(s, keys[n]))
    return s


def _ghash(h: int, aad: bytes, text: bytes) -> int:
    y = 0
    for part in (aad, text):
        for i in range(0, len(part), 16):
            y = _times(y ^ int.from_bytes(part[i:i + 16].ljust(16, b"\0"), "big"), h)
    return _times(y ^ (len(aad) * 8 << 64 | len(text) * 8), h)


def _times(x: int, y: int) -> int:
    z = 0
    for i in range(127, -1, -1):
        if x >> i & 1:
            z ^= y
        y = y >> 1 ^ (0xE1 << 120 if y & 1 else 0)
    return z


def _gcm(key: bytes, iv: bytes, aad: bytes, data: bytes, opening: bool) -> tuple[bytes, bytes]:
    """(the other text, the tag over the encrypted one)."""
    keys = _expand(key)
    pad = b"".join(_block(keys, iv + struct.pack("!I", n)) for n in range(2, 2 + (len(data) + 15) // 16))
    out = bytes(a ^ b for a, b in zip(data, pad))
    s = _ghash(int.from_bytes(_block(keys, bytes(16)), "big"), aad, data if opening else out)
    return out, bytes(a ^ b for a, b in zip(s.to_bytes(16, "big"), _block(keys, iv + b"\0\0\0\1")))


# --- QUIC's Initial packets ----------------------------------------------------------------------------------------
def _label(secret: bytes, label: str, size: int) -> bytes:
    full = b"tls13 " + label.encode()
    return hmac.new(secret, struct.pack("!HB", size, len(full)) + full + b"\0\1", hashlib.sha256).digest()[:size]


def initial_keys(dcid: bytes, side: str) -> tuple[bytes, bytes, bytes]:
    """(key, iv, header protection) of one side, "client" or "server", for the connection ID the client chose."""
    secret = _label(hmac.new(SALT, dcid, hashlib.sha256).digest(), side + " in", 32)
    return _label(secret, "quic key", 16), _label(secret, "quic iv", 12), _label(secret, "quic hp", 16)


def _varint(n: int) -> bytes:
    return bytes([n]) if n < 64 else struct.pack("!H", n | 0x4000) if n < 16384 else struct.pack("!I", n | 0x80000000)


def _read_varint(b: bytes, q: int) -> tuple[int, int]:
    size = 1 << (b[q] >> 6)
    if q + size > len(b):
        raise IndexError(q)
    return int.from_bytes(b[q:q + size], "big") & (1 << 8 * size - 2) - 1, q + size


def seal(keys: tuple[bytes, bytes, bytes], dcid: bytes, scid: bytes, token: bytes, number: int, frames: bytes) -> bytes:
    """One Initial packet, padded to a datagram of SIZE bytes."""
    key, iv, hp = keys
    front = (b"\xc3" + struct.pack("!I", V1) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
             + _varint(len(token)) + token)
    frames = frames.ljust(SIZE - len(front) - 2 - 4 - 16, b"\0")
    header = front + struct.pack("!H", 0x4000 | 4 + len(frames) + 16) + struct.pack("!I", number)
    nonce = (int.from_bytes(iv, "big") ^ number).to_bytes(12, "big")
    text, tag = _gcm(key, nonce, header, frames, False)
    text += tag
    mask = _block(_expand(hp), text[:16])                               # the number is four bytes long here: the sample is this
    return (bytes([header[0] ^ mask[0] & 0x0F]) + header[1:-4]
            + bytes(a ^ b for a, b in zip(header[-4:], mask[1:5])) + text)


def packets(datagram: bytes) -> list[dict]:
    """The long-header packets of one datagram, as far as they can be told apart without keys."""
    out, q = [], 0
    while q < len(datagram) and datagram[q] & 0x80:
        start, first = q, datagram[q]
        version = int.from_bytes(datagram[q + 1:q + 5], "big")
        q += 5
        dcid, q = datagram[q + 1:q + 1 + datagram[q]], q + 1 + datagram[q]
        scid, q = datagram[q + 1:q + 1 + datagram[q]], q + 1 + datagram[q]
        kind = "versions" if version == 0 else ("initial", "0rtt", "handshake", "retry")[first >> 4 & 3]
        pkt = {"kind": kind, "version": version, "dcid": dcid, "scid": scid}
        if kind in ("versions", "retry"):
            return out + [{**pkt, "rest": datagram[q:]}]
        if kind == "initial":
            size, q = _read_varint(datagram, q)
            q += size
        size, q = _read_varint(datagram, q)
        out.append({**pkt, "bytes": datagram[start:q + size], "at": q - start})
        q += size
    return out


def unseal(keys: tuple[bytes, bytes, bytes], pkt: dict) -> bytes | None:
    """The frames of an Initial packet; None when its checksum is not right (it is not from this connection)."""
    key, iv, hp = keys
    b, at = pkt["bytes"], pkt["at"]
    if len(b) < at + 20:
        return None
    mask = _block(_expand(hp), b[at + 4:at + 20])
    first = b[0] ^ mask[0] & 0x0F
    n = (first & 3) + 1
    number = bytes(x ^ y for x, y in zip(b[at:at + n], mask[1:1 + n]))
    nonce = (int.from_bytes(iv, "big") ^ int.from_bytes(number, "big")).to_bytes(12, "big")
    text, tag = _gcm(key, nonce, bytes([first]) + b[1:at] + number, b[at + n:-16], True)
    return text if tag == b[-16:] else None


def read_frames(frames: bytes, crypto: dict[int, bytes]) -> dict | None:
    """Collects the pieces of the handshake; an answer at once when the other side closes the connection."""
    q = 0
    while q < len(frames):
        kind = frames[q]
        q += 1
        if kind in (0x00, 0x01):                                        # padding, ping
            continue
        if kind in (0x02, 0x03):                                        # what it received
            _, q = _read_varint(frames, q)
            _, q = _read_varint(frames, q)
            count, q = _read_varint(frames, q)
            for _ in range(1 + 2 * count + (3 if kind == 0x03 else 0)):
                _, q = _read_varint(frames, q)
        elif kind == 0x06:
            off, q = _read_varint(frames, q)
            size, q = _read_varint(frames, q)
            if q + size > len(frames):
                raise ValueError("a piece longer than its packet")
            crypto[off] = frames[q:q + size]
            q += size
        elif kind == 0x1C:
            code, q = _read_varint(frames, q)
            if code >> 8 == 1:                                          # 0x0100 + a TLS alert
                return {"ok": False, "alert": tlsprobe.ALERTS.get(code & 0xFF, str(code & 0xFF))}
            return {"ok": False, "error": f"closed by the server (QUIC error {code:#x})"}
        else:
            raise ValueError(f"unexpected frame {kind:#04x}")
    return None


def joined(crypto: dict[int, bytes]) -> bytes:
    """The handshake message from its beginning, as far as it is without a hole."""
    out = b""
    for off in sorted(crypto):
        if off > len(out):
            break
        out = out[:off] + crypto[off] if off + len(crypto[off]) > len(out) else out
    return out


def _frames(hello: bytes) -> list[bytes]:
    return [b"\x06" + _varint(i) + _varint(len(hello[i:i + PIECE])) + hello[i:i + PIECE] for i in range(0, len(hello), PIECE)]


def _server_hello(message: bytes) -> dict | None:
    size = 4 + int.from_bytes(message[1:4], "big")
    return tlsprobe.parse_answer(0x16, message[:size]) if len(message) >= max(4, size) else None


def ask(host: str, port: int, groups: tuple[str, ...], server_name: str, alpn: tuple[str, ...],
        shares: tuple[str, ...] | None = None, timeout: float = 4.0) -> dict:
    """{"ok", "group", "hrr", "version"} or {"ok": False, "alert" | "error"}. Never raises for the network."""
    dcid, scid, token = os.urandom(8), os.urandom(8), b""
    parameters = b"\x0f\x08" + scid                                     # the one a client must send: the ID it uses itself
    hello = tlsprobe.hello(server_name, [tlsprobe.GROUPS[g] for g in groups],
                           [tlsprobe.GROUPS[g] for g in (groups if shares is None else shares)], alpn, sid=b"",
                           more=struct.pack("!HH", 0x0039, len(parameters)) + parameters)
    crypto: dict[int, bytes] = {}
    end, again, peer = time.monotonic() + timeout, 0.0, dcid
    try:
        family, _, _, _, where = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect(where)                                            # an ICMP refusal comes back as an error, others' packets not at all
            number = 0
            while (now := time.monotonic()) < end:
                if now >= again:                                        # the first time, after a loss, and after a Retry
                    for f in _frames(hello):
                        s.send(seal(initial_keys(dcid, "client"), dcid, scid, token, number, f))
                        number += 1
                    again = now + 1.0
                s.settimeout(max(0.01, min(again, end) - now))
                try:
                    data = s.recv(65536)
                except TimeoutError:
                    continue
                for pkt in _whole(data):
                    if pkt["dcid"] != scid:
                        continue
                    if pkt["kind"] == "versions":
                        return {"ok": False, "error": "the server does not speak QUIC version 1", "offered": list(groups)}
                    if pkt["kind"] == "retry" and not token and len(pkt["rest"]) > 16:
                        dcid = peer = pkt["scid"]
                        token, again = pkt["rest"][:-16], 0.0
                    if pkt["kind"] != "initial" or (frames := unseal(initial_keys(dcid, "server"), pkt)) is None:
                        continue
                    peer = pkt["scid"]
                    answer = read_frames(frames, crypto) or _server_hello(joined(crypto))
                    if answer:
                        if "alert" not in answer:
                            s.send(seal(initial_keys(dcid, "client"), peer, scid, token, number, b"\x1c\0\0\0"))
                        return {**answer, "offered": list(groups)}
        return {"ok": False, "error": "no answer over UDP", "offered": list(groups)}
    except (OSError, ValueError, IndexError, struct.error) as e:
        return {"ok": False, "error": type(e).__name__ + (f": {e}" if str(e) else ""), "offered": list(groups)}


def _whole(data: bytes) -> list[dict]:
    try:
        return packets(data)
    except IndexError:                                                  # cut short: as good as lost
        return []
