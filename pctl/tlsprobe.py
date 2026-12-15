"""Which TLS 1.3 key-exchange group a server picks, asked the way a browser asks (docs/crypto.md, C-PQ).

Up to 0.21.0 `pctl crypto` measured Bridge's TLS with the host's own `openssl s_client`. Ubuntu 24.04's OpenSSL 3.0
does not offer X25519MLKEM768, so the answer described that client, not the server: the edge (Caddy, Go's TLS) may
well agree on a post-quantum hybrid exchange with every current browser while the posture said "classical".

This sends one ClientHello and reads the server's first answer, nothing more. It offers the groups it is asked to,
each with a key share, and reports the group the ServerHello names (or the alert the server sends). It implements
no cryptography and never completes a handshake: the X25519MLKEM768 share is an ML-KEM-768 encapsulation key whose
vector t-hat is zero (a valid encoding, accepted by FIPS 203's input check) followed by 32 random bytes in place of
an X25519 public key. The server encapsulates to it and answers; the secret it derives is never used, because the
connection is closed after the ServerHello. Certificates are not checked either: only the key exchange is asked.
"""
from __future__ import annotations

import os
import socket
import struct

GROUPS = {"X25519MLKEM768": 0x11EC, "X25519": 0x001D, "secp256r1": 0x0017, "secp384r1": 0x0018,
          "SecP256r1MLKEM768": 0x11EB}
NAMES = {v: k for k, v in GROUPS.items()}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version", 71: "insufficient_security",
          80: "internal_error", 109: "missing_extension", 112: "unrecognized_name", 120: "no_application_protocol"}
MLKEM768_EK = 1184                                  # 3 * 384 + 32 (FIPS 203, ML-KEM-768)


def _share(group: int) -> bytes:
    if group == GROUPS["X25519MLKEM768"]:
        return bytes(MLKEM768_EK - 32) + os.urandom(32) + os.urandom(32)   # ek (t-hat = 0, random rho) || x25519
    if group == GROUPS["X25519"]:
        return os.urandom(32)
    raise ValueError(f"no key share for group {group:#06x}")


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def client_hello(host: str, groups: list[int], shares: list[int] | None = None) -> bytes:
    shares = groups if shares is None else shares
    sni = host.encode("idna") if host and not _is_ip(host) else b""
    exts = b""
    if sni:
        exts += _ext(0x0000, struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni)
    exts += _ext(0x000A, struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups))
    sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807]
    exts += _ext(0x000D, struct.pack("!H", 2 * len(sigs)) + b"".join(struct.pack("!H", s) for s in sigs))
    exts += _ext(0x002B, b"\x02\x03\x04")                                   # supported_versions: TLS 1.3 only
    ks = b"".join(struct.pack("!HH", g, len(k)) + k for g, k in ((g, _share(g)) for g in shares))
    exts += _ext(0x0033, struct.pack("!H", len(ks)) + ks)
    exts += _ext(0x002D, b"\x01\x01")                                       # psk_dhe_ke
    exts += _ext(0x0010, b"\x00\x0c\x02h2\x08http/1.1")                     # ALPN, as a browser sends it
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _is_ip(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            pass
    return False


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        b = s.recv(n - len(buf))
        if not b:
            raise ConnectionError("closed by the server")
        buf += b
    return buf


def parse_answer(rec_type: int, payload: bytes) -> dict:
    """The server's first record: a ServerHello (or HelloRetryRequest) or an alert."""
    if rec_type == 0x15 and len(payload) >= 2:
        return {"ok": False, "alert": ALERTS.get(payload[1], str(payload[1]))}
    if rec_type != 0x16 or len(payload) < 4 or payload[0] != 0x02:
        return {"ok": False, "error": f"unexpected record {rec_type:#x}"}
    p = payload[4:]
    random, sid_len = p[2:34], p[34]
    q = 35 + sid_len
    suite = struct.unpack("!H", p[q:q + 2])[0]
    q += 3
    end = q + 2 + struct.unpack("!H", p[q:q + 2])[0]
    q += 2
    out = {"ok": True, "hrr": random == HRR_RANDOM, "cipher": f"{suite:#06x}", "version": "1.2"}
    while q + 4 <= end:
        kind, n = struct.unpack("!HH", p[q:q + 4])
        data = p[q + 4:q + 4 + n]
        if kind == 0x002B and n == 2:
            out["version"] = "1.3" if data == b"\x03\x04" else data.hex()
        elif kind == 0x0033 and n >= 2:
            g = struct.unpack("!H", data[:2])[0]
            out["group"] = NAMES.get(g, f"{g:#06x}")
            if n >= 4:
                out["share_bytes"] = struct.unpack("!H", data[2:4])[0]
        q += 4 + n
    return out


def probe(host: str, port: int = 443, groups: tuple[str, ...] = ("X25519MLKEM768", "X25519"),
          shares: tuple[str, ...] | None = None, server_name: str | None = None, timeout: float = 6.0) -> dict:
    """{"ok", "group", "hrr", "version"} or {"ok": False, "alert" | "error"}. Never raises for the network."""
    ids = [GROUPS[g] for g in groups]
    sh = [GROUPS[g] for g in (shares if shares is not None else groups)]
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(client_hello(server_name or host, ids, sh))
            head = _recv_exact(s, 5)
            n = struct.unpack("!H", head[3:5])[0]
            if n > 1 << 15:
                return {"ok": False, "error": "record too long"}
            return {**parse_answer(head[0], _recv_exact(s, n)), "offered": list(groups)}
    except (OSError, ConnectionError, struct.error, IndexError) as e:
        return {"ok": False, "error": type(e).__name__ + (f": {e}" if str(e) else ""), "offered": list(groups)}


def browser_view(host: str, port: int = 443, server_name: str | None = None) -> dict:
    """What a current browser gets (it offers X25519MLKEM768 and X25519, a key share for each), and whether the server
    can do the post-quantum hybrid at all (only X25519MLKEM768 offered)."""
    both = probe(host, port, ("X25519MLKEM768", "X25519"), server_name=server_name)
    only = probe(host, port, ("X25519MLKEM768",), server_name=server_name)
    return {"browser": both, "pq_only": only,
            "pq": bool(only.get("ok") and only.get("group") == "X25519MLKEM768"),
            "pq_preferred": bool(both.get("ok") and both.get("group") == "X25519MLKEM768")}
