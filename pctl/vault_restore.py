#!/usr/bin/env python3
"""Vault restore: rebuild a server's backups from its vault, on any computer, without the server.

The vault (docs/vault.md) is a private Telegram channel that holds the server's restic repository
as age-encrypted volumes, plus one pinned, encrypted and signed manifest. This file is standalone:
Python 3.9+ and the standard library, plus the `age` command (https://age-encryption.org) and,
for --check, `restic`. It is also the reference implementation of the vault format; the server
imports it, so both sides always agree.

Your age identity (private key) stays on this computer: it is handed to `age` as a file path and
never read, printed or sent anywhere by this tool.

  Restore from Telegram (the bot token is asked for without echo, or read from VAULT_BOT_TOKEN):
    python3 vault_restore.py fetch --chat -1001234567890 --identity vault.key --signer SHA256:... --out restore --check
  Restore from a Telegram Desktop export ("Export chat history" with files), no bot needed:
    python3 vault_restore.py folder ChatExport_2026-12-03 --identity vault.key --signer SHA256:... --out restore --check
  Keep an encrypted copy on this computer or an external drive (resumable, only new volumes):
    python3 vault_restore.py mirror --chat -1001234567890 --identity vault.key --signer SHA256:... --dir D:/vault
    python3 vault_restore.py folder D:/vault --identity vault.key --signer SHA256:... --out restore
  Then, with restic:
    restic -r restore/repo --password-file restore/kit/keys/restic.pass snapshots
    restic -r restore/repo --password-file restore/kit/keys/restic.pass restore latest --target restored

Every restore names the key that signs your server's manifests: --signer SHA256:... (Bridge > Recovery
and `pctl vault status` show it as the manifest signer; the recovery kit's RECOVERY.md records it). A
manifest signed by any other key, or by none, is refused: the channel's members, Telegram and whoever
holds the bot token can post files encrypted to your public key, and the manifest's kit holds the
restic password and the steps a new machine follows. Lost the fingerprint? --any-signer accepts a
manifest signed by any key (never an unsigned one) and prints that key first: compare it with every
record you have before you use what it rebuilds. If the bot was deleted, create a new one, make it an
administrator of the channel and add --rebind: messages are forwarded once to obtain file ids for the
new bot, then deleted.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

VOL_MAGIC = b"PVLT1\n"
MAN_MAGIC = b"PVMF1\n"
AGE_MAGIC = b"age-encryption.org/v1\n"
SIG_BEGIN, SIG_END = b"-----BEGIN SSH SIGNATURE-----", b"-----END SSH SIGNATURE-----"
NAMESPACE = "paas-vault"
PROOF = "PVPROOF1"
API = "https://api.telegram.org"
DOWNLOAD_MAX = 20_000_000              # Bot API: bots download files up to 20 MB
UPLOAD_MAX = 50_000_000                # Bot API: bots upload files up to 50 MB
PATH_RE = re.compile(r"^(config|(keys|snapshots|index|data)/[0-9a-f]{64})$")
UA = "paas-vault"


class VaultError(Exception):
    pass


# --------------------------------------------------------------------------------- age
# Recipient types the vault accepts. Each has one honest description of what it protects against;
# docs/crypto.md explains them. age refuses to mix post-quantum and classical recipients in one file
# (a classical one would undo the post-quantum protection), so a vault is in exactly one mode.
RECIPIENT_TYPES = {
    "age1pq": {"type": "mlkem768x25519", "stanza": "mlkem768x25519", "size": 1216, "pq": True, "min_age": (1, 3, 0),
               "label": "ML-KEM-768 + X25519 hybrid (post-quantum)"},
    "age": {"type": "x25519", "stanza": "X25519", "size": 32, "pq": False, "min_age": (1, 0, 0),
            "label": "X25519 (classical)"},
}
SSH_TYPES = {"ssh-ed25519": "Ed25519 SSH key (classical)", "ssh-rsa": "RSA SSH key (classical)"}
MODE_PQ, MODE_CLASSICAL = "post-quantum hybrid", "classical"
_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


# The bech32 checksum follows the reference function in BIP-173 (Pieter Wuille, Greg Maxwell; BSD-2-Clause).
# Notice at the end of this file.
def _bech32_polymod(values) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def bech32_decode(s: str) -> tuple[str, bytes]:
    """BIP-173 bech32 (the encoding age uses for keys), without BIP-173's 90-character limit: age
    post-quantum recipients are 1959 characters. Returns (human-readable part, payload bytes)."""
    if s != s.lower():
        raise VaultError("age keys are lower-case: this one was changed while copying")
    pos = s.rfind("1")
    if pos < 1 or len(s) - pos < 7:
        raise VaultError("not an age key")
    hrp, data = s[:pos], [_B32.find(c) for c in s[pos + 1:]]
    if -1 in data or any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise VaultError("the key contains characters age keys never contain")
    if _bech32_polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data) != 1:
        raise VaultError("the key's checksum does not match: a character was lost or changed while copying")
    acc = bits = 0
    out = bytearray()
    for v in data[:-6]:
        acc, bits = (acc << 5) | v, bits + 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or acc & ((1 << bits) - 1):
        raise VaultError("the key has invalid padding")
    return hrp, bytes(out)


def _mlkem768_ek_ok(ek: bytes) -> bool:
    """FIPS 203 section 7.2 'modulus check' on an ML-KEM-768 encapsulation key: every 12-bit
    coefficient of t is below q = 3329 (the last 32 bytes are the seed rho)."""
    for i in range(0, 1152, 3):
        b0, b1, b2 = ek[i], ek[i + 1], ek[i + 2]
        if (b0 | (b1 & 0x0F) << 8) >= 3329 or (b1 >> 4 | b2 << 4) >= 3329:
            return False
    return True


def parse_recipient(key: str) -> dict:
    """Validate one recipient exactly as given (no trimming inside, no case change, no conversion) and
    describe it. Raises VaultError with what is wrong, so a damaged paste is caught before use."""
    k = key.strip()
    if "AGE-SECRET-KEY" in k.upper() or "PRIVATE KEY" in k or "AGE-PLUGIN-" in k.upper():
        raise VaultError("that is a PRIVATE key: give the public one (age1...) and keep the private key off this server")
    if k.startswith("ssh-"):
        parts = k.split()
        if parts[0] not in SSH_TYPES or len(parts) < 2 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", parts[1]):
            raise VaultError("an SSH recipient is 'ssh-ed25519 AAAA...' or 'ssh-rsa AAAA...'")
        return {"recipient": " ".join(parts[:2]), "type": parts[0], "stanza": parts[0], "pq": False,
                "min_age": (1, 0, 0), "label": SSH_TYPES[parts[0]], "fingerprint": fingerprint_of(" ".join(parts[:2]))}
    if any(c.isspace() for c in k):
        raise VaultError("the key contains spaces or line breaks: paste it as one unbroken line (or pass a file)")
    if not k.lower().startswith("age1"):
        raise VaultError("a recipient is an age public key (age1...) or an ssh-ed25519 / ssh-rsa public key")
    hrp, payload = bech32_decode(k)
    t = RECIPIENT_TYPES.get(hrp)
    if t is None:
        if hrp in ("age1tag", "age1tagpq"):
            raise VaultError("hardware-key (tag) recipients are not supported by the vault yet")
        raise VaultError(f"'{hrp}1...' is an age plugin recipient: the vault accepts only native age keys "
                         "(plugins run external programs)")
    if len(payload) != t["size"]:
        raise VaultError(f"the key holds {len(payload)} bytes; a {t['label']} key holds {t['size']}: it was truncated or altered")
    if t["type"] == "mlkem768x25519" and not _mlkem768_ek_ok(payload[:1184]):
        raise VaultError("the key is not a valid ML-KEM-768 public key (FIPS 203 modulus check)")
    if not any(payload[-32:]):
        raise VaultError("the key's X25519 part is all zeros")
    return {"recipient": k, "type": t["type"], "stanza": t["stanza"], "pq": t["pq"], "min_age": t["min_age"],
            "label": t["label"], "fingerprint": "age:" + hashlib.sha256(k.encode()).hexdigest()[:16]}


def recipient_mode(recipients: list[str]) -> str:
    kinds = {parse_recipient(r)["pq"] for r in recipients}
    if len(kinds) > 1:
        raise VaultError("post-quantum and classical recipients cannot be mixed: age refuses, because the classical "
                         "key would make the file breakable by a future quantum computer. Use one kind for the vault.")
    return MODE_PQ if kinds == {True} else MODE_CLASSICAL


def age_bin() -> str:
    b = os.environ.get("AGE") or shutil.which("age")
    if not b:
        raise VaultError("the `age` command is not installed (https://age-encryption.org; Windows: winget install FiloSottile.age)")
    return b


def age_version(binary: str | None = None) -> tuple[int, int, int] | None:
    try:
        out = subprocess.run([binary or age_bin(), "--version"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"\b(?:v|)(\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in m.groups()) if m else None


def require_age(minimum: tuple[int, int, int], why: str) -> None:
    v = age_version()
    if v is not None and v < minimum:
        raise VaultError(f"age {'.'.join(map(str, v))} cannot {why}: install age {'.'.join(map(str, minimum))} or newer "
                         "(https://github.com/FiloSottile/age/releases; Windows: winget upgrade FiloSottile.age)")


def age_stanzas(blob: bytes) -> list[str]:
    """Recipient stanza types in an age file's header (binary or ASCII-armored), without decrypting."""
    if blob.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----"):
        body = b"".join(blob.split(b"-----")[2].split())
        blob = base64.b64decode(body[:4 * 1024 * 1024])
    if not blob.startswith(AGE_MAGIC):
        return []
    out = []
    for line in blob[len(AGE_MAGIC):len(AGE_MAGIC) + 4 * 1024 * 1024].split(b"\n"):
        if line.startswith(b"---"):
            break
        if line.startswith(b"-> "):
            out.append(line[3:].split(b" ")[0].decode(errors="replace"))
    return out


def assert_encrypted(blob: bytes, recipients: list[str]) -> None:
    """Before anything leaves this machine: it is an age file, encrypted to exactly these recipients' kinds
    (one stanza each, nothing else), so a plaintext or a downgraded file can never be sent."""
    want = sorted(parse_recipient(r)["stanza"] for r in recipients)
    if sorted(age_stanzas(blob)) != want:
        raise VaultError("refusing to send: the output is not encrypted to the configured recipients")


def age_encrypt(data: bytes, recipients: list[str], armor: bool = False) -> bytes:
    if not recipients:
        raise VaultError("no recipients")
    info = [parse_recipient(r) for r in recipients]
    recipient_mode(recipients)
    require_age(max(i["min_age"] for i in info), "encrypt to post-quantum recipients")
    fd, rfile = tempfile.mkstemp(prefix="vault-recipients-")
    try:                                    # a file, not argv: 1959-character keys, and nothing lands in process lists
        with os.fdopen(fd, "w") as fh:
            fh.write("".join(i["recipient"] + "\n" for i in info))
        p = subprocess.run([age_bin(), "-R", rfile] + (["-a"] if armor else []), input=data, capture_output=True, timeout=600)
    finally:
        os.unlink(rfile)
    if p.returncode != 0:
        raise VaultError("age encryption failed: " + p.stderr.decode(errors="replace")[-200:])
    assert_encrypted(p.stdout, [i["recipient"] for i in info])
    return p.stdout


def age_decrypt(data: bytes, identity: str) -> bytes:
    if "mlkem768x25519" in age_stanzas(data):
        require_age((1, 3, 0), "open post-quantum (ML-KEM-768 + X25519) files")
    p = subprocess.run([age_bin(), "-d", "-i", identity], input=data, capture_output=True, timeout=600)
    if p.returncode != 0:
        raise VaultError("age could not decrypt it (another identity, or the file is damaged)")
    return p.stdout


# ------------------------------------------------------------------- volumes and manifest
def build_volume(meta: dict, entries: list[tuple[dict, bytes]]) -> bytes:
    """PVLT1 volume: magic, one JSON header line, then the entries' bytes in header order.
    Entry: {"p": repository path, "o": offset in the file, "n": length, "size": file size, "h": file SHA-256}."""
    hdr = dict(meta, entries=[e for e, _ in entries])
    return VOL_MAGIC + json.dumps(hdr, separators=(",", ":")).encode() + b"\n" + b"".join(b for _, b in entries)


def parse_volume(plain: bytes) -> tuple[dict, list[tuple[dict, bytes]]]:
    if not plain.startswith(VOL_MAGIC):
        raise VaultError("not a vault volume")
    nl = plain.index(b"\n", len(VOL_MAGIC))
    hdr = json.loads(plain[len(VOL_MAGIC):nl])
    pos, out = nl + 1, []
    for e in hdr.get("entries", []):
        if not PATH_RE.match(str(e.get("p", ""))) or e["n"] < 0 or e["o"] < 0 or e["o"] + e["n"] > e["size"]:
            raise VaultError("volume entry with an invalid path or range")
        b = plain[pos:pos + e["n"]]
        if len(b) != e["n"]:
            raise VaultError("truncated volume")
        out.append((e, b))
        pos += e["n"]
    if pos != len(plain):
        raise VaultError("volume has trailing bytes")
    return hdr, out


def build_manifest(man: dict, signature: bytes = b"") -> tuple[bytes, bytes]:
    """PVMF1 manifest: magic, the JSON body on one line, then the SSH signature over exactly that body."""
    body = json.dumps(man, separators=(",", ":"), sort_keys=True).encode()
    return MAN_MAGIC + body + b"\n" + signature, body


def parse_manifest(plain: bytes) -> tuple[dict, bytes, bytes]:
    if not plain.startswith(MAN_MAGIC):
        raise VaultError("not a vault manifest")
    nl = plain.index(b"\n", len(MAN_MAGIC))
    body = plain[len(MAN_MAGIC):nl]
    return json.loads(body), body, plain[nl + 1:]


def kind_of(plain: bytes) -> str | None:
    return "volume" if plain.startswith(VOL_MAGIC) else "manifest" if plain.startswith(MAN_MAGIC) else None


def repo_path(root: Path, p: str) -> Path:
    if not PATH_RE.match(p):
        raise VaultError(f"refusing path {p!r}")
    if p.startswith("data/"):
        name = p[5:]
        return root / "data" / name[:2] / name
    return root / p


# ----------------------------------------------------------- Ed25519 / SSHSIG (verify only)
# Adapted from the reference implementation in RFC 8032, section 6 (a Code Component under the Revised BSD
# License; notice at the end of this file). Verification handles public data only, so timing does not matter.
_p = 2 ** 255 - 19
_q = 2 ** 252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_sqrt_m1 = pow(2, (_p - 1) // 4, _p)


def _add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % _p, (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C, D = 2 * P[3] * Q[3] * _d % _p, 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P, s = _add(P, P), s >> 1
    return Q


def _recover_x(y, sign):
    if y >= _p:
        return None
    x2 = (y * y - 1) * pow(_d * y * y + 1, _p - 2, _p)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p:
        x = x * _sqrt_m1 % _p
    if (x * x - x2) % _p:
        return None
    return _p - x if (x & 1) != sign else x


def _decompress(s: bytes):
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


_gy = 4 * pow(5, _p - 2, _p) % _p
_G = (_recover_x(_gy, 0), _gy, 1, _recover_x(_gy, 0) * _gy % _p)


def ed25519_verify(public: bytes, msg: bytes, sig: bytes, dom: bytes = b"") -> bool:
    if len(public) != 32 or len(sig) != 64:
        return False
    A, R = _decompress(public), _decompress(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= _q:
        return False
    h = int.from_bytes(hashlib.sha512(dom + sig[:32] + public + msg).digest(), "little") % _q
    P, Q = _mul(s, _G), _add(R, _mul(h, A))
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _sshstr(b: bytes, i: int) -> tuple[bytes, int]:
    n = int.from_bytes(b[i:i + 4], "big")
    if i + 4 + n > len(b):
        raise VaultError("malformed SSH signature")
    return b[i + 4:i + 4 + n], i + 4 + n


def _pack(*items: bytes) -> bytes:
    return b"".join(len(x).to_bytes(4, "big") + x for x in items)


def key_fingerprint(pub_blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(pub_blob).digest()).decode().rstrip("=")


def fingerprint_of(pubkey_line: str) -> str:
    """`ssh-ed25519 AAAA... comment` -> SHA256:... (the same text `ssh-keygen -lf` prints)."""
    return key_fingerprint(base64.b64decode(pubkey_line.split()[1]))


def sshsig_verify(armored: bytes, message: bytes, namespace: str = NAMESPACE) -> str:
    """Verify an OpenSSH `ssh-keygen -Y sign` signature (PROTOCOL.sshsig, ssh-ed25519 only).
    Returns the signer's key fingerprint; raises when the signature does not hold."""
    a = armored.strip()
    if not (a.startswith(SIG_BEGIN) and a.endswith(SIG_END)):
        raise VaultError("the manifest carries no signature")
    blob = base64.b64decode(b"".join(a[len(SIG_BEGIN):-len(SIG_END)].split()))
    if blob[:6] != b"SSHSIG" or int.from_bytes(blob[6:10], "big") != 1:
        raise VaultError("unsupported signature format")
    pub, i = _sshstr(blob, 10)
    ns, i = _sshstr(blob, i)
    reserved, i = _sshstr(blob, i)
    halg, i = _sshstr(blob, i)
    sigblob, i = _sshstr(blob, i)
    ktype, j = _sshstr(pub, 0)
    kbytes, _ = _sshstr(pub, j)
    stype, j = _sshstr(sigblob, 0)
    sig, _ = _sshstr(sigblob, j)
    if ktype != b"ssh-ed25519" or stype != b"ssh-ed25519" or ns.decode() != namespace:
        raise VaultError("signature has the wrong key type or namespace")
    h = {b"sha512": hashlib.sha512, b"sha256": hashlib.sha256}.get(halg)
    if not h:
        raise VaultError("unsupported signature hash")
    signed = b"SSHSIG" + _pack(ns, reserved, halg, h(message).digest())
    if not ed25519_verify(kbytes, signed, sig):
        raise VaultError("the manifest signature is NOT valid")
    return key_fingerprint(pub)


NO_SIGNER = ("say which key signs this vault's manifests: --signer SHA256:... (Bridge > Recovery and `pctl vault "
             "status` show it as the manifest signer; the recovery kit's RECOVERY.md records it), or --any-signer to "
             "accept any key and see which one signed")


def open_manifest(cipher: bytes, identity: str, signer: str | None, any_signer: bool = False) -> tuple[dict, str]:
    """The manifest, once its signature holds and its signer is the one the owner named. Unsigned is refused
    whatever the flags: every manifest the server writes is signed, and age encryption to the owner's public key
    proves nothing about who wrote it."""
    man, body, sig = parse_manifest(age_decrypt(cipher, identity))
    if not sig.strip():
        raise VaultError("the manifest carries no signature (every manifest the server writes is signed): refused")
    fp = sshsig_verify(sig, body)
    if signer:
        if fp != signer:
            raise VaultError(f"manifest signed by {fp}, expected {signer}")
    elif not any_signer:
        raise VaultError(NO_SIGNER)
    return man, fp


def warn_any_signer(fp: str) -> None:
    print(f"WARNING: --any-signer: this manifest is signed by {fp}, which nothing here checked. Compare it with "
          "the manifest signer you wrote down, Bridge > Recovery or your recovery kit's RECOVERY.md before you use "
          "what this rebuilds: whoever can post to the channel can sign with a key of their own.", flush=True)


# ---------------------------------------------------------------------------------- proof
def proof_line(man: dict, files: int, nbytes: int, check: str, at: str | None = None) -> str:
    """A one-line receipt that this vault was decrypted and rebuilt: an HMAC under the key that only
    the decrypted manifest reveals, so the server can tell a real restore from a claim."""
    at = at or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    msg = f"{man['vault']}.{man['gen']}.{man['n']}.{files}.{nbytes}.{check}.{at}"
    mac = hmac.new(bytes.fromhex(man["proof_key"]), msg.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{PROOF} {msg}.{mac}"


def parse_proof(line: str) -> dict:
    m = re.fullmatch(rf"\s*{PROOF} ([0-9a-f]{{16}})\.(\d+)\.(\d+)\.(\d+)\.(\d+)\.(ok|failed|skipped)\.(\d{{8}}T\d{{6}}Z)\.([0-9a-f]{{32}})\s*", line)
    if not m:
        raise VaultError("not a vault proof line")
    v, g, n, f, b, c, at, mac = m.groups()
    return {"vault": v, "gen": int(g), "n": int(n), "files": int(f), "bytes": int(b), "check": c, "at": at, "mac": mac,
            "msg": f"{v}.{g}.{n}.{f}.{b}.{c}.{at}"}


# ------------------------------------------------------------------------------- Telegram
class TgError(VaultError):
    def __init__(self, code: int, description: str, retry_after: int = 0):
        super().__init__(f"Telegram {code}: {description}")
        self.code, self.description, self.retry_after = code, description, retry_after


class Bot:
    """Minimal Bot API client. The token is part of every URL, so URLs are never logged or put in
    errors; redirects are refused; 429 waits for retry_after, 5xx and network errors back off."""

    def __init__(self, token: str, base: str | None = None, *, sleep=time.sleep, max_wait: float = 120,
                 tries: int = 4, send_interval: float = 3.2):
        if not re.fullmatch(r"\d{5,16}:[A-Za-z0-9_-]{30,60}", token or ""):
            raise VaultError("that does not look like a bot token (digits:letters from @BotFather)")
        self.token, self.base = token, (base or os.environ.get("VAULT_TELEGRAM_API") or API).rstrip("/")
        if not self.base.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise VaultError("refusing a non-TLS Bot API endpoint")
        self.sleep, self.max_wait, self.tries, self.send_interval = sleep, max_wait, tries, send_interval
        self._last_send = 0.0
        self.waited = 0.0

    def _open(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as r:
                return r.status, r.read(UPLOAD_MAX)
        except urllib.error.HTTPError as e:
            return e.code, e.read(65536)
        except (urllib.error.URLError, TimeoutError, OSError, ConnectionError) as e:
            raise TgError(0, f"cannot reach the Bot API ({type(getattr(e, 'reason', e)).__name__})")

    def call(self, method: str, params: dict | None = None, files: dict | None = None, timeout: float = 120):
        if method in ("sendDocument", "sendMessage", "forwardMessage"):
            gap = self.send_interval - (time.monotonic() - self._last_send)
            if gap > 0:
                self.sleep(gap)
        attempt = 0
        while True:
            attempt += 1
            if files:
                boundary = uuid.uuid4().hex
                parts = []
                for k, v in (params or {}).items():
                    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
                for k, (fname, data) in files.items():
                    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{fname}"\r\n'
                                 f'Content-Type: application/octet-stream\r\n\r\n'.encode() + data + b"\r\n")
                body = b"".join(parts) + f"--{boundary}--\r\n".encode()
                ctype = f"multipart/form-data; boundary={boundary}"
            else:
                body, ctype = json.dumps(params or {}).encode(), "application/json"
            req = urllib.request.Request(f"{self.base}/bot{self.token}/{method}", data=body, method="POST",
                                         headers={"Content-Type": ctype, "User-Agent": UA})
            try:
                code, raw = self._open(req, timeout)
            except TgError:
                if attempt >= self.tries:
                    raise
                self.sleep(2 ** attempt)
                continue
            if method in ("sendDocument", "sendMessage", "forwardMessage"):
                self._last_send = time.monotonic()
            try:
                res = json.loads(raw or b"{}")
            except ValueError:
                res = {}
            if res.get("ok"):
                return res.get("result")
            desc = str(res.get("description") or f"HTTP {code}")[:200]
            ra = int((res.get("parameters") or {}).get("retry_after") or 0)
            if code == 429 and ra and ra <= self.max_wait and attempt < self.tries + 2:
                self.waited += ra
                self.sleep(ra + 0.5)
                continue
            if (code >= 500 or code == 0) and attempt < self.tries:
                self.sleep(2 ** attempt)
                continue
            raise TgError(code, desc, ra)

    def download(self, file_id: str, limit: int = DOWNLOAD_MAX) -> bytes:
        f = self.call("getFile", {"file_id": file_id})
        if not f or not f.get("file_path"):
            raise TgError(400, "file is not downloadable")
        if int(f.get("file_size") or 0) > limit:
            raise TgError(400, "file is larger than the bot download limit")
        attempt = 0
        while True:
            attempt += 1
            req = urllib.request.Request(f"{self.base}/file/bot{self.token}/{urllib.parse.quote(f['file_path'])}",
                                         headers={"User-Agent": UA})
            try:
                code, raw = self._open(req, 300)
            except TgError:
                code, raw = 0, b""
            if code == 200:
                return raw
            if attempt >= self.tries:
                raise TgError(code, "download failed")
            self.sleep(2 ** attempt)

    def send_document(self, chat_id, name: str, data: bytes) -> dict:
        if len(data) > UPLOAD_MAX:
            raise VaultError("volume larger than the bot upload limit")
        return self.call("sendDocument", {"chat_id": chat_id, "disable_notification": "true",
                                          "disable_content_type_detection": "true"},
                         files={"document": (name, data)}, timeout=600)


# ---------------------------------------------------------------------------- rebuilding
class RepoWriter:
    """Writes repository files from volume entries and proves each one: every byte range present,
    size as recorded, SHA-256 as recorded (and, for content-addressed files, equal to the name)."""

    def __init__(self, root: Path, files: dict | None):
        self.root, self.files = root, files
        self.got: dict[str, list[tuple[int, int]]] = {}
        self.meta: dict[str, tuple[int, str]] = {}
        (root / "repo").mkdir(parents=True, exist_ok=True)

    def wanted(self, entry: dict, seq: int) -> bool:
        if self.files is None:
            return True
        f = self.files.get(entry["p"])
        return bool(f) and seq in f["v"] and f["h"] == entry["h"] and f["s"] == entry["size"]

    def add(self, entry: dict, data: bytes) -> None:
        p = entry["p"]
        if p in self.meta and self.meta[p] != (entry["size"], entry["h"]):
            raise VaultError(f"conflicting copies of {p}")
        self.meta[p] = (entry["size"], entry["h"])
        dst = repo_path(self.root / "repo", p).with_suffix(".part")
        dst.parent.mkdir(parents=True, exist_ok=True)
        with open(dst, "r+b" if dst.exists() else "wb") as f:
            f.seek(entry["o"])
            f.write(data)
        self.got.setdefault(p, []).append((entry["o"], entry["n"]))

    def finish(self) -> tuple[int, int]:
        want = set(self.files) if self.files is not None else set(self.meta)
        missing = sorted(want - set(self.meta))
        if missing:
            raise VaultError(f"{len(missing)} file(s) missing from the volumes, e.g. {missing[0]}")
        total = 0
        for p in sorted(want):
            size, digest = self.meta[p]
            covered = 0
            for o, n in sorted(set(self.got[p])):
                if o > covered:
                    raise VaultError(f"{p}: bytes {covered}..{o} missing")
                covered = max(covered, o + n)
            part = repo_path(self.root / "repo", p).with_suffix(".part")
            data = part.read_bytes()
            if covered != size or len(data) != size:
                raise VaultError(f"{p}: incomplete ({len(data)} of {size} bytes)")
            h = hashlib.sha256(data).hexdigest()
            if h != digest or (p != "config" and p.rsplit("/", 1)[1] != h):
                raise VaultError(f"{p}: SHA-256 mismatch")
            os.replace(part, repo_path(self.root / "repo", p))
            total += size
        return len(want), total


def write_kit(out: Path, man: dict) -> bool:
    if not man.get("kit"):
        return False
    raw = base64.b64decode(man["kit"])
    if hashlib.sha256(raw).hexdigest() != man.get("kit_sha256"):
        raise VaultError("recovery kit digest mismatch")
    (out / "kit.tgz").write_bytes(raw)
    kit = out / "kit"
    kit.mkdir(exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for m in tar.getmembers():
            name = Path(m.name)
            if not m.isfile() or name.is_absolute() or ".." in name.parts:
                raise VaultError(f"unexpected kit member {m.name!r}")
            dst = kit / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(tar.extractfile(m).read())
            with _suppress():
                os.chmod(dst, 0o600)
    return True


class _suppress:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return True


def restic_check(out: Path) -> str:
    restic = shutil.which("restic")
    pw = out / "kit" / "keys" / "restic.pass"
    if not restic or not pw.exists():
        print("  restic check skipped: " + ("restic not installed" if not restic else "no kit in this vault"))
        return "skipped"
    p = subprocess.run([restic, "-r", str(out / "repo"), "--password-file", str(pw), "--no-cache", "check", "--read-data"],
                       capture_output=True, text=True, timeout=24 * 3600)
    print("  restic check --read-data: " + ("ok" if p.returncode == 0 else "FAILED\n" + p.stdout[-800:] + p.stderr[-800:]))
    return "ok" if p.returncode == 0 else "failed"


def finish(out: Path, man: dict | None, writer: RepoWriter, check: bool, signer_fp: str | None) -> int:
    files, nbytes = writer.finish()
    print(f"  rebuilt {files} repository files ({nbytes} bytes) in {out / 'repo'}; every file verified by SHA-256")
    if man is not None:
        kit = write_kit(out, man)
        print("  recovery kit: " + (f"{out / 'kit'} (restic password and host keys; keep it private)" if kit
                                    else "not in this vault (use your offline recovery kit)"))
        snaps = man.get("snapshots") or []
        if snaps:
            print(f"  snapshots: {len(snaps)}, newest {snaps[-1].get('time')}")
    res = restic_check(out) if check else "skipped"
    if man is not None and man.get("proof_key"):
        print("\nRecovery proof (paste into Bridge > Recovery, or run `pctl vault proof '<line>'` on the server):")
        print("  " + proof_line(man, files, nbytes, res))
    if signer_fp:
        print(f"\nmanifest signed by {signer_fp}")
    return 0 if res != "failed" else 2


def read_token() -> str:
    tok = os.environ.get("VAULT_BOT_TOKEN", "").strip()
    if not tok:
        tok = getpass.getpass("Bot token (input hidden): ").strip()
    return tok


def _volume_ok(cipher: bytes, v: dict) -> None:
    if hashlib.sha256(cipher).hexdigest() != v["h"]:
        raise VaultError(f"volume {v['name']} does not match the manifest (SHA-256)")


def _download_message(bot: Bot, chat, msg_id: int, file_id: str | None, rebind: bool) -> bytes:
    if file_id:
        try:
            return bot.download(file_id)
        except TgError as e:
            if not rebind or e.code != 400:
                raise
    if not rebind:
        raise VaultError("no file id")
    fwd = bot.call("forwardMessage", {"chat_id": chat, "from_chat_id": chat, "message_id": msg_id, "disable_notification": True})
    try:
        doc = (fwd or {}).get("document") or {}
        if not doc:
            raise VaultError(f"message {msg_id} is not a vault document (deleted?)")
        return bot.download(doc["file_id"])
    finally:
        try:
            bot.call("deleteMessage", {"chat_id": chat, "message_id": fwd["message_id"]})
        except (TgError, TypeError, KeyError):
            pass


INDEX = "PVIDX1"


def index_text(vault: str, gen: int, n: int, msg: int, sha256: str, fid: str) -> str:
    """The one message the vault keeps editing: it points at the newest manifest. Pin it once; the bot then
    needs only 'Post messages' (it edits its own message instead of pinning each new manifest)."""
    return (f"Vault index: pin this message once, never delete it. It points at the newest encrypted manifest.\n"
            f"{INDEX} v={vault} g={gen} n={n} m={msg} h={sha256} f={fid}")


def parse_index(text: str) -> dict | None:
    m = re.search(INDEX + r" v=(\S+) g=(\d+) n=(\d+) m=(\d+) h=([0-9a-f]{64}) f=(\S*)", text or "")
    if not m:
        return None
    return {"vault": m[1], "gen": int(m[2]), "n": int(m[3]), "msg": int(m[4]), "sha256": m[5], "fid": m[6] or None}


def _forwarded(bot: Bot, chat, msg_id: int) -> dict:
    """A message's content by id: forward it inside the channel (needs only 'Post messages'), read the copy,
    delete the copy (bots may delete their own channel posts)."""
    fwd = bot.call("forwardMessage", {"chat_id": chat, "from_chat_id": chat, "message_id": msg_id, "disable_notification": True})
    with _suppress():
        bot.call("deleteMessage", {"chat_id": chat, "message_id": fwd["message_id"]})
    return fwd or {}


def locate_manifest(bot: Bot, chat, manifest_message: int | None = None, index_message: int | None = None) -> bytes:
    """The newest manifest: an explicit message, else the index message (pinned, or given by id), else a
    pinned manifest document (vaults written before the index existed)."""
    if manifest_message:
        return _download_message(bot, chat, manifest_message, None, True)
    pm = (bot.call("getChat", {"chat_id": chat}) or {}).get("pinned_message") or {}
    if index_message and pm.get("message_id") != index_message:
        pm = _forwarded(bot, chat, index_message)
    if pm.get("document"):
        return bot.download(pm["document"]["file_id"])
    idx = parse_index(pm.get("text") or "")
    if not idx:
        raise VaultError("no vault index is pinned in this chat: pin the index message (or pass --index-message ID "
                         "or --manifest-message ID), or use the folder mode with a Telegram Desktop export")
    cipher = _download_message(bot, chat, idx["msg"], idx["fid"], True)
    if hashlib.sha256(cipher).hexdigest() != idx["sha256"]:
        raise VaultError("the manifest does not match the index (SHA-256)")
    return cipher


def cmd_fetch(a) -> int:
    bot = Bot(read_token(), a.api)
    man_cipher = locate_manifest(bot, a.chat, a.manifest_message, a.index_message)
    man, fp = open_manifest(man_cipher, a.identity, a.signer, a.any_signer)
    if not a.signer:
        warn_any_signer(fp)
    print(f"vault {man['vault']} generation {man['gen']} manifest {man['n']} from {man['ts']}: "
          f"{len(man['files'])} files in {len(man['volumes'])} volumes")
    out = Path(a.out)
    writer = RepoWriter(out, man["files"])
    need = sorted({s for f in man["files"].values() for s in f["v"]})
    vols = {v["seq"]: v for v in man["volumes"]}
    for i, s in enumerate(need, 1):
        v = vols[s]
        cipher = _download_message(bot, a.chat, v["msg"], v.get("fid"), a.rebind)
        _volume_ok(cipher, v)
        hdr, entries = parse_volume(age_decrypt(cipher, a.identity))
        if (hdr["vault"], hdr["gen"], hdr["seq"]) != (man["vault"], man["gen"], s):
            raise VaultError(f"volume {v['name']} belongs elsewhere")
        for e, b in entries:
            if writer.wanted(e, s):
                writer.add(e, b)
        print(f"  [{i}/{len(need)}] {v['name']} ok", flush=True)
    return finish(out, man, writer, a.check, fp)


SCAN = {"opened": 0, "unopened": 0}


def scan_folder(root: Path, identity: str) -> tuple[list, dict]:
    """Every vault object under root, whatever Telegram Desktop named the files."""
    mans, vols = [], {}
    SCAN.update(opened=0, unopened=0)
    for f in sorted(root.rglob("*")):
        if not f.is_file() or f.stat().st_size > UPLOAD_MAX:
            continue
        with open(f, "rb") as fh:
            if fh.read(len(AGE_MAGIC)) != AGE_MAGIC:
                continue
        cipher = f.read_bytes()
        try:
            plain = age_decrypt(cipher, identity)
        except VaultError:
            SCAN["unopened"] += 1
            continue                                     # someone else's age file
        SCAN["opened"] += 1
        k = kind_of(plain)
        h = hashlib.sha256(cipher).hexdigest()
        if k == "manifest":
            mans.append((f, cipher, plain))
        elif k == "volume":
            vols.setdefault(h, (f, plain))
    return mans, vols


def cmd_folder(a) -> int:
    root, out = Path(a.folder), Path(a.out)
    mans, vols = scan_folder(root, a.identity)
    best, fp = None, None
    for f, cipher, plain in mans:
        try:
            man, sfp = open_manifest(cipher, a.identity, a.signer, a.any_signer)
        except VaultError as e:
            print(f"  skipping manifest {f.name}: {e}")
            continue
        if best is None or (man["gen"], man["n"]) > (best["gen"], best["n"]):
            best, fp = man, sfp
    if best is None and not a.no_manifest:
        if SCAN["unopened"] and not SCAN["opened"]:
            raise VaultError(f"{SCAN['unopened']} encrypted file(s) in that folder, but none opens with this key: "
                             "is it the key whose public half the vault encrypts to? (Restore-Vault.ps1 -KeyCheck tests a key)")
        raise VaultError("no readable manifest in that folder (pass --no-manifest to rebuild from volumes alone)")
    by_seq = {}
    for h, (f, plain) in vols.items():
        hdr, entries = parse_volume(plain)
        if best is not None:
            v = {x["seq"]: x for x in best["volumes"]}.get(hdr["seq"])
            if hdr["vault"] != best["vault"] or hdr["gen"] != best["gen"] or not v or v["h"] != h:
                continue
        by_seq.setdefault((hdr["vault"], hdr["gen"]), {})[hdr["seq"]] = entries
    if best is None:
        if not by_seq:
            raise VaultError("no vault volumes in that folder")
        key = max(by_seq, key=lambda k: k[1])
        print(f"WARNING: no manifest: rebuilding generation {key[1]} from volumes alone; the result is NOT "
              "authenticated (no signature) and completeness rests on restic check")
        man_files, chosen = None, by_seq[key]
    else:
        if not a.signer:
            warn_any_signer(fp)
        print(f"vault {best['vault']} generation {best['gen']} manifest {best['n']} from {best['ts']}")
        man_files, chosen = best["files"], by_seq.get((best["vault"], best["gen"]), {})
    writer = RepoWriter(out, man_files)
    for s, entries in sorted(chosen.items()):
        for e, b in entries:
            if writer.wanted(e, s):
                writer.add(e, b)
    return finish(out, best, writer, a.check, fp)


def cmd_mirror(a) -> int:
    bot = Bot(read_token(), a.api)
    d = Path(a.dir)
    d.mkdir(parents=True, exist_ok=True)
    cipher = locate_manifest(bot, a.chat, None, a.index_message)
    man, fp = open_manifest(cipher, a.identity, a.signer, a.any_signer)
    if not a.signer:
        warn_any_signer(fp)
    new = 0
    for v in man["volumes"]:
        dst = d / v["name"]
        if dst.exists() and hashlib.sha256(dst.read_bytes()).hexdigest() == v["h"]:
            continue
        c = _download_message(bot, a.chat, v["msg"], v.get("fid"), a.rebind)
        _volume_ok(c, v)
        tmp = dst.with_suffix(".tmp")
        tmp.write_bytes(c)
        os.replace(tmp, dst)
        new += 1
        print(f"  {v['name']}", flush=True)
    mname = d / f"pv-g{man['gen']}-manifest-{man['n']:05d}.age"
    if not mname.exists():
        mname.write_bytes(cipher)
    removed = 0
    if a.prune:
        keep = {v["name"] for v in man["volumes"]} | {mname.name}
        for f in d.glob("pv-g*.age"):
            if f.name not in keep:
                f.unlink()
                removed += 1
    print(f"mirror {d}: generation {man['gen']}, {len(man['volumes'])} volumes, {new} new, {removed} pruned"
          + (f"; signed by {fp}" if fp else ""))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vault_restore", description="Rebuild backups from a vault, without the server.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("fetch", "folder", "mirror"):
        p = sub.add_parser(name)
        p.add_argument("--identity", required=True, help="your age identity file (or SSH private key)")
        p.add_argument("--signer", help="the manifest signer you wrote down, SHA256:... (anything else is refused)")
        p.add_argument("--any-signer", action="store_true",
                       help="accept a manifest signed by any key (never an unsigned one) and print that key first")
        if name != "folder":
            p.add_argument("--chat", required=True, help="the vault channel id, e.g. -1001234567890")
            p.add_argument("--api", help=argparse.SUPPRESS)
            p.add_argument("--rebind", action="store_true", help="the bot was replaced: forward messages to get new file ids")
        if name != "folder":
            p.add_argument("--index-message", type=int, help="message id of the vault index, if it is not pinned")
        if name == "fetch":
            p.add_argument("--manifest-message", type=int, help="message id of a manifest (overrides the index)")
        if name == "folder":
            p.add_argument("folder")
            p.add_argument("--no-manifest", action="store_true", help="rebuild from volumes alone (unauthenticated)")
        if name in ("fetch", "folder"):
            p.add_argument("--out", required=True)
            p.add_argument("--check", action="store_true", help="run restic check --read-data on the result")
        if name == "mirror":
            p.add_argument("--dir", required=True)
            p.add_argument("--prune", action="store_true", help="delete local volumes the current manifest no longer lists")
    a = ap.parse_args(argv)
    try:
        if a.signer and a.any_signer:
            raise VaultError("--signer and --any-signer exclude each other")
        if a.signer and not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", a.signer):
            raise VaultError(f"--signer {a.signer!r}: expected SHA256: and 43 characters, as `pctl vault status` shows it")
        if not a.signer and not a.any_signer and not getattr(a, "no_manifest", False):
            raise VaultError(NO_SIGNER)          # before any download: a restore always knows whose manifest it takes
        if a.cmd != "mirror" and Path(a.out).exists() and any(Path(a.out).iterdir()):
            raise VaultError(f"{a.out} is not empty")
        return {"fetch": cmd_fetch, "folder": cmd_folder, "mirror": cmd_mirror}[a.cmd](a)
    except (VaultError, OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())


# ----------------------------------------------------------------------------- third-party notices
# Ed25519 arithmetic above (_add, _mul, _recover_x, _decompress, ed25519_verify) is adapted from RFC 8032,
# section 6:
#   Copyright (c) 2017 IETF Trust and the persons identified as authors of the code (S. Josefsson,
#   I. Liusvaara). All rights reserved.
#   Redistribution and use in source and binary forms, with or without modification, are permitted provided
#   that the following conditions are met:
#   - Redistributions of source code must retain the above copyright notice, this list of conditions and
#     the following disclaimer.
#   - Redistributions in binary form must reproduce the above copyright notice, this list of conditions and
#     the following disclaimer in the documentation and/or other materials provided with the distribution.
#   - Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may
#     be used to endorse or promote products derived from this software without specific prior written
#     permission.
#   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
#   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
#   PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY
#   DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
#   PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
#   HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
#   NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
#   POSSIBILITY OF SUCH DAMAGE.
#
# The bech32 checksum (_bech32_polymod) follows BIP-173, "Base32 address format for native v0-16 witness
# outputs", licensed BSD-2-Clause:
#   Copyright (c) 2017 Pieter Wuille, Greg Maxwell
#   Redistribution and use in source and binary forms, with or without modification, are permitted provided
#   that the following conditions are met:
#   1. Redistributions of source code must retain the above copyright notice, this list of conditions and
#      the following disclaimer.
#   2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and
#      the following disclaimer in the documentation and/or other materials provided with the distribution.
#   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
#   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
#   PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY
#   DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
#   PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
#   HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
#   NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
#   POSSIBILITY OF SUCH DAMAGE.
