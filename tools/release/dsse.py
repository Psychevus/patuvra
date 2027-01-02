#!/usr/bin/env python3
"""The provenance of a release in an envelope of its own (DSSE), signed with the release key.

  tools/release/dsse.py sign STATEMENT --key FILE --out ENVELOPE       asks ssh-keygen for the signature (the key stays where it is)
  tools/release/dsse.py check ENVELOPE STATEMENT --signers FILE [--at TIME]

SHA256SUMS and its signature say which files belong to a release. The envelope says the same of the provenance alone, in the form other tools read
(https://github.com/secure-systems-lab/dsse; one line of JSON, as in-toto keeps them in *.intoto.jsonl): whoever gets only this file can tell who vouches for
the statement in it. What is signed is DSSE's pre-authentication encoding, which holds the type of the statement beside its bytes. The signature is an SSH one
(ssh-keygen -Y, namespace "patuvra-release"), like all that this key signs, so `sig` is an SSHSIG in base64 and `keyid` the key's SHA-256 as ssh-keygen says it.
A tool that wants a bare Ed25519 signature has to take it out of the SSHSIG first, and to know what SSH signs around the message.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

NAMESPACE = "patuvra-release"
TYPE = "application/vnd.in-toto+json"
MEDIA = "application/vnd.dsse.envelope.v1+json"
MOST = 4 << 20                      # a statement is a few KB


def pae(kind: str, body: bytes) -> bytes:
    """What is signed: "DSSEv1", then each of the two with its length before it, so that neither can pass for a part of the other."""
    k = kind.encode()
    return b"DSSEv1 %d %s %d %s" % (len(k), k, len(body), body)


def announced(statement: bytes) -> str | None:
    """The name of the envelope that a provenance says it has; None for one of a release before 0.28."""
    try:
        by = json.loads(statement)["predicate"]["runDetails"].get("byproducts") or []
        return next((b["name"] for b in by if b.get("mediaType") == MEDIA), None)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def armored(sig: bytes) -> str:
    b = base64.b64encode(sig).decode()
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(b[i:i + 70] for i in range(0, len(b), 70)) + "\n-----END SSH SIGNATURE-----\n"


def bare(text: str) -> bytes:
    m = re.fullmatch(r"\s*-----BEGIN SSH SIGNATURE-----\s(.*)-----END SSH SIGNATURE-----\s*", text, re.S)
    if not m:
        raise ValueError("ssh-keygen gave no signature")
    return base64.b64decode("".join(m[1].split()), validate=True)


def sign(statement: bytes, key: Path) -> bytes:
    """The envelope, one line. ssh-keygen asks for the passphrase itself."""
    with tempfile.TemporaryDirectory() as t:
        f = Path(t) / "pae"
        f.write_bytes(pae(TYPE, statement))
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", NAMESPACE, str(f)], check=True)
        sig = bare(Path(f"{f}.sig").read_text())
    said = subprocess.run(["ssh-keygen", "-l", "-E", "sha256", "-f", str(key)], check=True, capture_output=True, text=True).stdout.split()
    return json.dumps({"payloadType": TYPE, "payload": base64.b64encode(statement).decode(),
                       "signatures": [{"keyid": said[1], "sig": base64.b64encode(sig).decode()}]}).encode() + b"\n"


def principals(signers: Path) -> list[str]:
    lines = [ln.split() for ln in signers.read_text().splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    return sorted({p for ln in lines for p in ln[0].split(",")})


def check(envelope: bytes, statement: bytes, signers: Path, at: str = "") -> str:
    """Who signed it. ValueError when nobody in `signers` did, or when what they signed is not this statement."""
    if len(envelope) > MOST or envelope.count(b"\n") > 1:
        raise ValueError("it is not one envelope")
    try:
        e = json.loads(envelope)
        kind, body = e["payloadType"], base64.b64decode(e["payload"], validate=True)
        sigs = [base64.b64decode(s["sig"], validate=True) for s in e["signatures"]]
    except (ValueError, KeyError, TypeError, binascii.Error) as x:
        raise ValueError(f"it is no DSSE envelope ({type(x).__name__})") from None
    if kind != TYPE:
        raise ValueError(f"it holds {str(kind)[:80]!r}, not an in-toto statement")
    if body != statement:
        raise ValueError("the statement in it is not the provenance beside it")
    with tempfile.TemporaryDirectory() as t:
        for i, sig in enumerate(sigs[:8]):
            f = Path(t) / f"{i}.sig"
            f.write_text(armored(sig))
            for who in principals(signers):
                r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", who, "-n", NAMESPACE, *([f"-Overify-time={at}"] if at else []),
                                    "-s", str(f)], input=pae(kind, body), capture_output=True)
                if r.returncode == 0:
                    return who
    raise ValueError(f"no key in {signers} signed it" + (f" that was valid at {at}" if at else ""))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("statement", type=Path)
    s.add_argument("--key", type=Path, required=True)
    s.add_argument("--out", type=Path, required=True)
    c = sub.add_parser("check")
    c.add_argument("envelope", type=Path)
    c.add_argument("statement", type=Path)
    c.add_argument("--signers", type=Path, required=True)
    c.add_argument("--at", default="")
    n = sub.add_parser("announced", help="the envelope a provenance says it has; nothing for a release before 0.28")
    n.add_argument("statement", type=Path)
    a = ap.parse_args(argv)
    try:
        statement = a.statement.read_bytes()
        if a.cmd == "announced":
            print(announced(statement) or "", end="")
        elif a.cmd == "sign":
            made = sign(statement, a.key)
            a.out.write_bytes(made)
        else:
            print(f"provenance: in a signed envelope, by {check(a.envelope.read_bytes(), statement, a.signers, a.at)}")
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"dsse: {getattr(a, 'envelope', a.statement)}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
