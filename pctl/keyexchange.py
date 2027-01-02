"""What the ends this server talks to agree on with it, asked on the wire: the tunnel, direct HTTPS, the backups' way out, the calls to
providers and SSH to other servers (docs/crypto.md, `pctl crypto`).

A version number or a provider's page says what a program could do; the first answer of the other end says what is used. Each question is a
first handshake message without a second one: no account, no key and no name of an app goes with it, except the name a certificate is asked for.
Whom to ask is farends.py's; its answers are what `measure` there returns and what Bridge's broker reads here."""
from __future__ import annotations

import contextlib
import re
import ssl
import time
from pathlib import Path

import quicprobe
import safefs
import sshprobe
import tlsprobe

RECORD = "crypto/channels.json"        # below the state directory: root's last answers
FRESH = 3 * 86400                      # an answer older than three days is none
PORT = 7844                            # Cloudflare's edge, for the tunnel's connectors (both protocols)
EDGE = {"quic": ("quic.cftunnel.com", ("argotunnel",)), "http2": ("h2.cftunnel.com", ())}      # as cloudflared asks it
GO = ("X25519MLKEM768", "X25519", "secp256r1", "secp384r1")          # restic's TLS (Go): what it offers, by its order
BUCKETS = {"b2": "api.backblazeb2.com", "gs": "storage.googleapis.com"}      # these repositories name a bucket, not an address


# --- the questions -------------------------------------------------------------------------------------------------
def tunnel(connections: list[dict]) -> list[dict]:
    """One row for each address the connector is connected to now, asked by the connector's protocol with its own offer."""
    out = []
    for c in connections:
        name, alpn = EDGE[c["protocol"]]
        ask = quicprobe.ask if c["protocol"] == "quic" else tlsprobe.probe
        r = ask(c["address"], PORT, tlsprobe.CLOUDFLARED, shares=tlsprobe.CLOUDFLARED[:1], server_name=name, alpn=alpn, timeout=4.0)
        out.append({"protocol": c["protocol"], "address": c["address"], **_kept(r)})
    return out


def _kept(r: dict) -> dict:
    return {"group": r["group"]} if r.get("ok") and r.get("group") else {"error": str(r.get("alert") or r.get("error") or "no group named")[:200]}


def https(host: str, port: int, offer: tuple[str, ...] = tlsprobe.BROWSER, name: str | None = None) -> dict:
    offer = tuple(g for g in offer if g in tlsprobe.GROUPS)
    shares = tuple(g for g in offer if g in tlsprobe.BROWSER)         # for another one the server says that it wants it, and names it so
    return {"host": name or host, **_kept(tlsprobe.probe(host, port, offer, shares, name or host, 5.0))}


def backup(p, target: dict, keys: str) -> dict:
    """The way restic takes to a repository elsewhere (backupstate.backup_target)."""
    way, host = target.get("transport"), BUCKETS.get(str(target.get("kind"))) or str(target["endpoint"]).strip("[]")
    if way == "tls" and target.get("kind") != "azure":               # its address is in the account's name, a secret of backup.env
        return https(host, int(target.get("port") or 443), GO)
    if way == "ssh":
        import resticcmd
        return over_ssh(p, "the backups", ["ssh", *resticcmd.ssh_args(keys).split(), host], host, int(target.get("port") or 22))
    return {"host": host, "error": "no encryption on the way: the repository's address begins with http://" if way == "plain" else
            f"not asked: {target.get('provider')} names no address here"}


def own_offer() -> list[str]:
    """The groups this Python offers as a client, from a ClientHello it makes here and that is never sent."""
    to, fro = ssl.MemoryBIO(), ssl.MemoryBIO()
    with contextlib.suppress(ssl.SSLWantReadError):
        ssl.create_default_context().wrap_bio(to, fro, server_hostname="offer.invalid").do_handshake()
    return tlsprobe.offer_of(fro.read()[5:])["groups"]


def over_ssh(p, what: str, argv: list[str], host: str, port: int) -> dict:
    """The key exchange of `ssh ...` to that machine: its own list for these arguments, and the machine's."""
    row = {"what": what, "host": host}
    r = p.run([argv[0], "-G", *argv[1:]], check=False, timeout=10)
    m = re.search(r"^kexalgorithms (\S+)", r.stdout or "", re.M)
    if not m:
        return {**row, "error": "ssh -G does not say what this server's client offers"}
    far = sshprobe.offers(host, port)
    if not far["ok"]:
        return {**row, "error": far["error"][:200]}
    kex = sshprobe.agreed(m.group(1).split(","), far["kex"])
    return {**row, "kex": kex, "server": far["version"]} if kex else {**row, "error": "the two have no key exchange in common"}


# --- the record of the answers (farends.record) ---------------------------------------------------------------------
def recorded(state: Path) -> dict | None:
    """Root's answers, when they are no older than three days."""
    with contextlib.suppress(OSError, ValueError):
        rec = safefs.load_json(Path(state) / RECORD, 65536)
        if isinstance(rec, dict) and isinstance(rec.get("t"), (int, float)) and 0 <= time.time() - rec["t"] < FRESH:
            return rec
    return None
