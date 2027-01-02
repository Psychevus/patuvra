#!/usr/bin/env python3
"""The keys an installation trusts for releases: what is listed, and changes to the list (docs/release-keys.md, R-04 of the
review of 0.27.0). It works with public keys only. The private keys are made and kept by the owner, never here.

  tools/release/keys.py show                         each key in release-signers, and whether losing one strands everybody
  tools/release/keys.py add KEY.pub                  list a second key (its public half), here and in get.sh
  tools/release/keys.py retire SHA256:... YYYYMMDD   what it signs from that day on is refused; what it signed before stays good
  tools/release/keys.py remove SHA256:...            nothing it ever signed is good any more: for a key that may be stolen
  tools/release/keys.py rehearse                     the whole rotation and the loss of the signing key, with throwaway keys in a
                                                     temporary directory: that this machine's OpenSSH does all of it

add, retire and remove change two files of this checkout (release-signers and the copy in get.sh) and nothing else: they take
effect with a release that a key already listed signs."""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRINCIPAL, NAMESPACE = "patuvra-release", "patuvra-release"
TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com")          # a file, or a hardware key
LINE = re.compile(r"^(\S+) (?:((?:valid-after|valid-before|namespaces)=\"[^\"\s]*\"(?:,(?:valid-after|valid-before|namespaces)=\"[^\"\s]*\")*) )?"
                  r"(\S+) ([A-Za-z0-9+/]+=*)$")
BLOCK = re.compile(r"(<<'KEYS'\n)(.*?)(^KEYS$)", re.M | re.S)


class Refused(Exception):
    pass


def fingerprint(blob: str) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


def listed(root: Path) -> list[str]:
    return [x for x in (root / "release-signers").read_text(encoding="utf-8").splitlines() if x.strip() and not x.lstrip().startswith("#")]


def copies(root: Path) -> list[str]:
    m = BLOCK.search((root / "get.sh").read_text(encoding="utf-8"))
    if not m:
        raise Refused("get.sh has no KEYS block")
    return [x for x in m[2].splitlines() if x.strip()]


def parse(line: str) -> dict:
    m = LINE.match(line)
    if not m:
        raise Refused(f"release-signers: a line that is no allowed signer ({line[:60]})")
    opts = dict(re.findall(r'([a-z-]+)="([^"]*)"', m[2] or ""))
    return {"principal": m[1], "type": m[3], "blob": m[4], "options": opts, "fingerprint": fingerprint(m[4])}


def put(root: Path, lines: list[str]) -> None:
    """The same list in both files. Each is written beside itself and moved into place."""
    signers, get = root / "release-signers", root / "get.sh"
    old = signers.read_text(encoding="utf-8")
    notes = [x for x in old.splitlines() if not x.strip() or x.lstrip().startswith("#")]
    block = "".join(x + "\n" for x in lines)
    text = get.read_text(encoding="utf-8")
    for f, new in ((signers, "".join(x + "\n" for x in notes) + block), (get, BLOCK.sub(lambda m: m[1] + block + m[3], text, count=1))):
        tmp = f.with_name(f.name + ".new")
        tmp.write_text(new, encoding="utf-8", newline="\n")
        shutil.copymode(f, tmp)
        os.replace(tmp, f)


def public_key(f: Path) -> tuple[str, str]:
    """(type, blob) of one public key file. A private one is refused before anything of it is shown or written."""
    text = f.read_text(encoding="utf-8", errors="replace").strip()
    if "PRIVATE KEY" in text:
        raise Refused(f"{f} is a PRIVATE key: it stays where it is; give the file that ends in .pub")
    parts = text.split()
    if len(text.splitlines()) != 1 or len(parts) < 2 or parts[0] not in TYPES:
        raise Refused(f"{f} is not one public key of type {' or '.join(TYPES)}")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        blob = b""
    n = int.from_bytes(blob[:4], "big")
    if blob[4:4 + n] != parts[0].encode():
        raise Refused(f"{f}: the key's own type is not {parts[0]}")
    return parts[0], parts[1]


def add(root: Path, f: Path) -> str:
    kind, blob = public_key(f)
    lines = listed(root)
    if any(parse(x)["blob"] == blob for x in lines):
        raise Refused(f"{fingerprint(blob)} is listed already")
    put(root, [*lines, f"{PRINCIPAL} {kind} {blob}"])
    return fingerprint(blob)


def usable(line: str, day: str) -> bool:
    end = parse(line)["options"].get("valid-before", "")
    return not end or end[:8] > day


def change(root: Path, which: str, end: str | None) -> str:
    """end: the day a key stops being good for new releases; None: it is taken off the list."""
    lines, today = listed(root), dt.date.today().strftime("%Y%m%d")
    hit = [x for x in lines if parse(x)["fingerprint"] == which]
    if len(hit) != 1:
        raise Refused(f"{which} is not listed (tools/release/keys.py show)")
    if not [x for x in lines if x != hit[0] and usable(x, today)]:
        raise Refused(f"{which} is the only key that can sign a release: without another one no installation could ever upgrade again")
    k = parse(hit[0])
    if end is None:
        put(root, [x for x in lines if x != hit[0]])
        return f"{which} is off the list: what it signed is good no longer, also in the past"
    try:
        dt.datetime.strptime(end, "%Y%m%d")
    except ValueError:
        raise Refused(f"{end} is no day (YYYYMMDD)") from None
    opts = ",".join(f'{o}="{v}"' for o, v in {**k["options"], "valid-before": end}.items())
    put(root, [f"{k['principal']} {opts} {k['type']} {k['blob']}" if x == hit[0] else x for x in lines])
    return f"{which} signs nothing dated {end} or later"


def show(root: Path) -> tuple[list[str], int]:
    lines, today, out = listed(root), dt.date.today().strftime("%Y%m%d"), []
    for x in lines:
        k = parse(x)
        end = k["options"].get("valid-before")
        out.append(f"{k['fingerprint']}  {k['type']}" + (f", for releases before {end}" if end else ""))
    good = [x for x in lines if usable(x, today)]
    if copies(root) != lines:
        return [*out, "get.sh has another list: a new installation would trust other keys than an upgraded one"], 1
    if len(good) == 0:
        return [*out, "no key can sign a release"], 1
    if len(good) == 1:
        out.append("one key: when it is lost, no installation can take another release, and when it is stolen nothing but it can sign the "
                   "way out. Make a second one, on a device that is offline (docs/release-keys.md, \"The second key\"), and list it: keys.py add")
    return out, 0


# ------------------------------------------------------------------------------------------------------- the rehearsal
def rehearse(root: Path, say) -> int:
    """docs/release-keys.md, "Rotation" and "If a key is compromised", step by step with keys nobody uses."""
    bad = 0
    with tempfile.TemporaryDirectory(prefix="release-keys-") as t:
        t = Path(t)
        tree = t / "tree"
        tree.mkdir()
        for name in ("old", "new"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "rehearsal", "-f", str(t / name)], check=True)
        shutil.copy(root / "get.sh", tree / "get.sh")
        (tree / "release-signers").write_text("# rehearsal\n")
        kind, blob = public_key(t / "old.pub")
        put(tree, [f"{PRINCIPAL} {kind} {blob}"])
        old = fingerprint(blob)

        def release(name: str, key: str, day: str) -> Path:
            d = t / name
            d.mkdir()
            prov = json.dumps({"startedOn": f"{day[:4]}-{day[4:6]}-{day[6:]}T00:00:00Z"})
            (d / "patuvra-0.0.1.provenance.json").write_text(prov)
            (d / "SHA256SUMS").write_text(f"{hashlib.sha256(prov.encode()).hexdigest()}  patuvra-0.0.1.provenance.json\n")
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(t / key), "-n", NAMESPACE, str(d / "SHA256SUMS")], check=True, capture_output=True)
            return d

        def server(name: str) -> Path:                          # what an installation trusts after it took this list over
            return Path(shutil.copy(tree / "release-signers", t / f"server-{name}"))

        def step(what: str, d: Path, trusts: Path, good: bool) -> None:
            nonlocal bad
            r = subprocess.run(["bash", str(root / "tools/release/verify.sh"), str(d), str(trusts)], capture_output=True, text=True)
            ok = (r.returncode == 0) == good
            bad += not ok
            say(f"{'ok  ' if ok else 'FAIL'}  {what}" + ("" if ok else f": {(r.stderr or r.stdout).strip()[:200]}"))
        before = server("before")
        n = release("n", "old", "20300101")
        new = add(tree, t / "new.pub")
        both = server("both")
        step("release N, signed with the key in use, brings the list with both keys", n, before, True)
        n1 = release("n1", "new", "20300201")
        step("release N+1, signed with the second key, is good for a server that took N", n1, both, True)
        step("... and for no server that skipped N", n1, before, False)
        change(tree, old, "20300201")
        after = server("after")
        step("the first key is retired: what it signed before its end stays good", n, after, True)
        step("... and what it signs after its end is refused", release("late", "old", "20300301"), after, False)
        put(tree, [f"{PRINCIPAL} {kind} {blob}", f"{PRINCIPAL} {' '.join(public_key(t / 'new.pub'))}"])
        way_out = release("lost", "new", "20300401")
        change(tree, old, None)
        step("the key in use is lost or stolen: a release signed with the second key gets every server that knows both", way_out, both, True)
        step("... and nothing the first one signed is good after it", n, server("out"), False)
        assert new != old
    say("the rotation works with this machine's OpenSSH; no real key was touched" if not bad else f"{bad} step(s) did not do what docs/release-keys.md says")
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=ROOT)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show")
    sub.add_parser("rehearse")
    sub.add_parser("add").add_argument("key", type=Path)
    r = sub.add_parser("retire")
    r.add_argument("fingerprint")
    r.add_argument("day")
    sub.add_parser("remove").add_argument("fingerprint")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "show":
            lines, rc = show(a.root)
            print("\n".join(lines))
            return rc
        if a.cmd == "rehearse":
            return rehearse(a.root, print)
        if copies(a.root) != listed(a.root):
            raise Refused("release-signers and get.sh list different keys already: settle that by hand first")
        if a.cmd == "add":
            print(f"{add(a.root, a.key)} is listed in release-signers and get.sh. It counts once a release signed with a key of before lists it.")
        else:
            print(change(a.root, a.fingerprint, getattr(a, "day", None)))
        return 0
    except (Refused, OSError) as e:
        print(f"keys: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
