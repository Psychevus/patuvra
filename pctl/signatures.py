"""Signature checks for passkeys (WebAuthn) and single sign-on (OpenID Connect ID tokens), with the standard library.

Only verification: every input is public (a public key, a message, a signature), so these run in plain Python
integers without the constant-time care that signing would need.

* ES256: ECDSA over P-256 with SHA-256 (FIPS 186-5; curve constants from SEC 2), signatures in DER (WebAuthn) or
  as r || s (JOSE).
* RS256: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017, 8.2.2): the expected encoding is built in full and compared, so
  nothing in the signature is parsed. Keys of 2048 bits or more.
* EdDSA: Ed25519 (RFC 8032), from vault_restore.
"""
from __future__ import annotations

import base64
import hashlib
import hmac


class SignatureError(Exception):
    pass


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64u(s: str) -> bytes:
    if not isinstance(s, str) or len(s) > 1 << 20:
        raise SignatureError("not base64url")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (ValueError, TypeError) as e:
        raise SignatureError("not base64url") from e


# ------------------------------------------------------------------------------------------------- P-256
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _on_curve(pt) -> bool:
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def _jadd(p1, p2):
    """Jacobian addition (None is the point at infinity)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1z1, z2z2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2z2 % P, x2 * z1z1 % P
    s1, s2 = y1 * z2 * z2z2 % P, y2 * z1 * z1z1 % P
    if u1 == u2:
        return _jdouble(p1) if s1 == s2 else None
    h, r = (u2 - u1) % P, (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    return x3, y3, z1 * z2 * h % P


def _jdouble(p1):
    if p1 is None:
        return None
    x1, y1, z1 = p1
    if y1 == 0:
        return None
    yy = y1 * y1 % P
    s = 4 * x1 * yy % P
    zz = z1 * z1 % P
    m = 3 * (x1 - zz) * (x1 + zz) % P       # a = -3
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * yy * yy) % P
    return x3, y3, 2 * y1 * z1 % P


def _jmul(k: int, pt):
    acc, add = None, (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jadd(acc, add)
        add, k = _jdouble(add), k >> 1
    return acc


def _affine_x(pt) -> int | None:
    if pt is None:
        return None
    x, _, z = pt
    return x * pow(z * z % P, -1, P) % P


def der_to_rs(sig: bytes) -> tuple[int, int]:
    """ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (strict DER, short lengths only)."""
    def integer(b: bytes, i: int) -> tuple[int, int]:
        if i + 2 > len(b) or b[i] != 0x02 or b[i + 1] > 33 or b[i + 1] == 0:
            raise SignatureError("bad DER integer")
        n = b[i + 1]
        v = b[i + 2:i + 2 + n]
        if len(v) != n or v[0] & 0x80 or (n > 1 and v[0] == 0 and not v[1] & 0x80):
            raise SignatureError("bad DER integer")
        return int.from_bytes(v, "big"), i + 2 + n
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise SignatureError("bad DER signature")
    r, i = integer(sig, 2)
    s, i = integer(sig, i)
    if i != len(sig):
        raise SignatureError("bad DER signature")
    return r, s


def es256_verify(x: bytes, y: bytes, msg: bytes, sig: bytes, *, der: bool = True) -> bool:
    try:
        Q = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
        if len(x) != 32 or len(y) != 32 or not _on_curve(Q):
            return False
        if der:
            r, s = der_to_rs(sig)
        else:
            if len(sig) != 64:
                return False
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    except SignatureError:
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, -1, N)
    pt = _jadd(_jmul(e * w % N, G), _jmul(r * w % N, Q))
    xr = _affine_x(pt)
    return xr is not None and xr % N == r


# -------------------------------------------------------------------------------------------------- RSA
_SHA256_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rs256_verify(n: int, e: int, msg: bytes, sig: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if n.bit_length() < 2048 or e < 3 or e % 2 == 0 or len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = _SHA256_INFO + hashlib.sha256(msg).digest()
    if k < len(t) + 11:
        return False
    want = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, want)


# ------------------------------------------------------------------------------------------------ Ed25519
def ed25519_verify(public: bytes, msg: bytes, sig: bytes) -> bool:
    import vault_restore
    return vault_restore.ed25519_verify(public, msg, sig)


def ed25519ph_verify(public: bytes, msg: bytes, sig: bytes) -> bool:
    """The signature of the message's SHA-512 (RFC 8032, 5.1): what cosign makes with an Ed25519 key since 3.0."""
    import vault_restore
    return vault_restore.ed25519_verify(public, hashlib.sha512(msg).digest(), sig, b"SigEd25519 no Ed25519 collisions\x01\x00")


# ------------------------------------------------------------------------------------------------ JOSE keys
def jwk_verify(jwk: dict, alg: str, msg: bytes, sig: bytes) -> bool:
    """A JWS signature (RFC 7515) by a key from a JWKS (RFC 7517/7518/8037)."""
    try:
        kty = jwk.get("kty")
        if alg == "RS256" and kty == "RSA":
            return rs256_verify(int.from_bytes(unb64u(jwk["n"]), "big"), int.from_bytes(unb64u(jwk["e"]), "big"), msg, sig)
        if alg == "ES256" and kty == "EC" and jwk.get("crv") == "P-256":
            return es256_verify(unb64u(jwk["x"]), unb64u(jwk["y"]), msg, sig, der=False)
        if alg == "EdDSA" and kty == "OKP" and jwk.get("crv") == "Ed25519":
            return ed25519_verify(unb64u(jwk["x"]), msg, sig)
    except (KeyError, TypeError, SignatureError):
        return False
    return False
