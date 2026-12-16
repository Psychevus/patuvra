"""Cryptographic posture: what each channel of this host protects, with which algorithms (measured here,
not assumed), and what a future quantum computer would change for it. Read-only. docs/crypto.md

The point is honesty: one post-quantum component (the vault) does not make the platform quantum-resistant,
and a signature is not threatened the way recorded traffic is. Every item says which of these it is."""
from __future__ import annotations

import contextlib
import glob
import os
import re
import shutil
import subprocess
from pathlib import Path
from words import plural
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

CLASSES = {
    "pq-hybrid": ("post-quantum hybrid", "confidentiality holds against a future quantum computer (ML-KEM or NTRU Prime) "
                  "and against today's attacks (X25519)"),
    "symmetric": ("symmetric 256-bit", "not materially weakened by known quantum attacks"),
    "harvest-risk": ("classical key exchange", "traffic or files recorded today could be decrypted by a future quantum computer"),
    "signature": ("classical signature", "forging needs a quantum computer at the time of the attack; recordings give no head start"),
    "local": ("key beside the data", "the decryption key is on the same disk, so a quantum computer adds nothing for an attacker who has it"),
    "inactive": ("not in use", "nothing to protect on this host yet"),
}
ORDER = ["harvest-risk", "signature", "local", "pq-hybrid", "symmetric", "inactive"]


def _run(cmd: list[str], timeout: int = 10) -> str:
    if not shutil.which(cmd[0]):
        return ""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (r.stdout or "") + (r.stderr or "")


def item(id_: str, name: str, protects: str, mechanism: str, cls: str, evidence: str, note: str = "") -> dict:
    return {"id": id_, "name": name, "protects": protects, "mechanism": mechanism, "class": cls,
            "class_label": CLASSES[cls][0], "meaning": CLASSES[cls][1], "evidence": evidence, "note": note}


def vault_items(vault, vr) -> list[dict]:
    conf = vault.load_conf()
    keys = [r["key"] for r in conf.get("recipients", [])]
    v = vr.age_version()
    ver = ".".join(map(str, v)) if isinstance(v, tuple) else (v or "?")
    if not keys:
        return [item("vault", "Vault copies (Telegram, offline package)", "off-server copies of the backups",
                     "age, no recipient yet", "inactive", f"age {ver}; /etc/paas/vault.json has no recipient")]
    types = sorted({vr.parse_recipient(k)["type"] for k in keys})
    mode = vr.recipient_mode(keys)
    out = [item("vault", "Vault copies (Telegram, offline package)", "off-server copies of the backups and the recovery kit",
                f"age {ver}: {', '.join(types)} ({plural(len(keys), 'recipient')})",
                "pq-hybrid" if mode == vr.MODE_PQ else "harvest-risk",
                "recipients parsed from /etc/paas/vault.json; every file's stanzas are checked before upload",
                "" if mode == vr.MODE_PQ else "add an age1pq1 key (age-keygen -pq) to move new copies to post-quantum hybrid")]
    pub = Path("/etc/paas/keys/vault_sign.pub")
    out.append(item("vault-sign", "Vault manifest signatures", "that a manifest was written by this server",
                    "Ed25519 (SSH signature)" if pub.is_file() else "Ed25519, key not created yet",
                    "signature" if pub.is_file() else "inactive", str(pub) if pub.is_file() else "created on the first push or package",
                    "the copies stay confidential either way; a forged manifest still could not decrypt anything"))
    return out


def restic_item(target: dict | None) -> dict:
    ver = _run(["restic", "version"]).strip().splitlines()[:1]
    go = re.search(r"go(\d+)\.(\d+)", ver[0]) if ver else None
    remote = bool(target) and target.get("where") == "off-server"
    where = (f"{target['provider']} ({target['where']})" if target else "not configured")
    note = ("transport to the storage provider: Go "
            f"{go.group(1)}.{go.group(2)} offers X25519MLKEM768 by default; whether it is used depends on the provider"
            if remote and go and (int(go.group(1)), int(go.group(2))) >= (1, 24) else
            "the repository password is in the recovery kit: protect the kit like the key it is")
    return item("restic", "Backup repository (restic)", "every backup snapshot, on this host and any copy of it",
                "AES-256-CTR + Poly1305-AES, keys from scrypt(password)", "symmetric",
                f"{ver[0] if ver else 'restic not found'}; repository: {where}", note)


HOST_RECORD = "crypto/host.json"      # root's count of /etc/paas's encrypted files and its reading of WireGuard


def _in_broker() -> bool:
    return os.environ.get("PAAS_SANDBOXED") == "1"


def _age_files() -> int:
    return len(glob.glob("/etc/paas/**/*.age", recursive=True))


def _wg_facts(iface: str) -> dict:
    """WireGuard's state as root reads it: `wg show IFACE preshared-keys` needs CAP_NET_ADMIN (a netlink request of
    the kind only an administrator may send), so without it every peer is missed and the interface reads as unused."""
    up = iface in _run(["wg", "show", "interfaces"]).split()
    t = _run(["wg", "show", iface, "preshared-keys"]) if up else ""
    peers = [ln.split() for ln in t.splitlines() if ln.strip()]
    return {"up": up, "peers": len(peers), "psk": sum(1 for p in peers if len(p) > 1 and p[1] != "(none)")}


def _host_record(state_dir: Path | None) -> dict | None:
    """In the broker: root's record from the last two hours, or None."""
    if state_dir is None:
        return None
    import json
    import time
    try:
        rec = safefs.load_json(Path(state_dir) / HOST_RECORD, 16384)
        if isinstance(rec, dict) and isinstance(rec.get("t"), (int, float)) and time.time() - rec["t"] < SSHD_FRESH:
            return rec
    except (OSError, ValueError):
        pass
    return None


def record_host(state_dir: Path, write_atomic, now: float, iface: str = "wg0") -> bool:
    """Root (metrics collect, at most hourly): what the broker's own user cannot read for the posture (A-BROKER-UID
    step 3b): how many encrypted files /etc/paas holds (it may not list /etc/paas) and WireGuard's peers (it has no
    CAP_NET_ADMIN, nor had the broker before as root). Only the counts, never a name."""
    import json
    path = Path(state_dir) / HOST_RECORD
    try:
        if now - safefs.load_json(path, 16384).get("t", 0) < SSHD_FRESH / 2:
            return False
    except (OSError, ValueError, AttributeError):
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    write_atomic(path, json.dumps({"t": now, "age_files": _age_files(), "wg": {iface: _wg_facts(iface)}}))
    return True


def secrets_item(state_dir: Path | None = None) -> dict:
    if _in_broker():
        rec = _host_record(state_dir)
        n = rec.get("age_files") if rec else None
        count = plural(int(n), "encrypted file") if isinstance(n, int) else "not counted by root in the last two hours"
    else:
        count = plural(_age_files(), "encrypted file")
    return item("secrets", "Secrets at rest (/etc/paas/*.age)", "app and integration secrets on this host",
                "age X25519 to the host identity /etc/paas/keys/host.agekey", "local",
                count, "protection here is file permissions and disk access, not the cipher")


SSHD_RECORD = "crypto/sshd.json"      # below the state directory: root's reading of `sshd -T`, for Bridge
SSHD_FRESH = 7200
SSHD_KEEP = ("kexalgorithms ", "hostkey ", "passwordauthentication ")


def _sshd_text(state_dir: Path | None) -> str:
    """`sshd -T` loads the host's private keys and fails without them. The console broker cannot read them (its unit
    hides them, R11-7): it shows root's reading from the last two hours (record_sshd, from metrics collect)."""
    if os.environ.get("PAAS_SANDBOXED") != "1" or state_dir is None:
        return _run(["sshd", "-T"])
    import json
    import time
    import safefs
    try:
        rec = safefs.load_json(Path(state_dir) / SSHD_RECORD, 16384)
        if isinstance(rec, dict) and isinstance(rec.get("t"), (int, float)) and time.time() - rec["t"] < SSHD_FRESH:
            return str(rec.get("text") or "")[:8192]
    except (OSError, ValueError):
        pass
    return ""


def record_sshd(state_dir: Path, write_atomic, now: float) -> bool:
    """Root (metrics collect, at most hourly): the lines of `sshd -T` the posture reads, for the broker. The broker
    writes the state directory: what is there is read as a bounded regular file (no FIFO, link target or device
    stalls root's collect) and only its time is used."""
    import json
    import safefs
    path = Path(state_dir) / SSHD_RECORD
    try:
        if now - safefs.load_json(path, 16384).get("t", 0) < SSHD_FRESH / 2:
            return False
    except (OSError, ValueError, AttributeError):
        pass
    text = "".join(f"{ln}\n" for ln in _run(["sshd", "-T"]).splitlines() if ln.startswith(SSHD_KEEP))
    if not text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    write_atomic(path, json.dumps({"t": now, "text": text}))
    return True


def ssh_item(state_dir: Path | None = None) -> dict:
    t = _sshd_text(state_dir)
    kex = re.search(r"^kexalgorithms (\S+)", t, re.M)
    hk = re.findall(r"^hostkey (\S+)", t, re.M)
    pw = re.search(r"^passwordauthentication (\S+)", t, re.M)
    ver = _run(["ssh", "-V"]).strip()
    if not kex:
        return item("ssh", "SSH (administration)", "your sessions and everything typed in them",
                    "unknown (sshd -T needs root, and root has not read it in the last two hours)",
                    "harvest-risk", ver or "sshd not readable")
    first = kex.group(1).split(",")[0]
    pq = first.startswith(("sntrup761x25519", "mlkem768x25519"))
    return item("ssh", "SSH (administration)", "your sessions and everything typed in them",
                f"key exchange {first} first; host keys {', '.join(Path(h).name.replace('ssh_host_', '').replace('_key', '') for h in hk)}",
                "pq-hybrid" if pq else "harvest-risk", f"{ver.split(',')[0]}; sshd -T",
                ("only with clients that offer it (OpenSSH 9.0+; on Windows check ssh -V, 8.1 does not): check with ssh -v, "
                 "which prints 'kex: algorithm: " + first + "'. Authentication (host key, "
                 + ("password" if pw and pw.group(1) == "yes" else "your key") + ") stays classical") if pq else
                "OpenSSH 9.0+ offers sntrup761x25519 by default; this sshd does not prefer it")


def wg_item(wgaccess, state_dir: Path | None = None) -> dict:
    iface = wgaccess.IFACE
    where = f"wg show {iface} preshared-keys"
    if _in_broker():                     # up to 0.23 the broker read it itself and, without CAP_NET_ADMIN, saw no peer
        rec = _host_record(state_dir)
        f = ((rec or {}).get("wg") or {}).get(iface) if rec else None
        if not isinstance(f, dict):
            return item("wireguard", "WireGuard (Bridge access)", "the way your devices reach Bridge",
                        "unknown (root has not read it in the last two hours)", "harvest-risk", where)
        where += " (root's reading)"
    else:
        f = _wg_facts(iface)
    if not f.get("up"):
        return item("wireguard", "WireGuard (Bridge access)", "the way your devices reach Bridge", "interface down",
                    "inactive", where)
    peers, psk = int(f.get("peers") or 0), int(f.get("psk") or 0)
    cls = "inactive" if not peers else ("symmetric" if psk == peers else "harvest-risk")
    return item("wireguard", "WireGuard (Bridge access)", "the way your devices reach Bridge",
                "Noise IK: Curve25519, ChaCha20-Poly1305, BLAKE2s; "
                + (f"{psk} of {plural(peers, 'device')} with a preshared key" if peers else "up, no device registered yet"), cls,
                where,
                "a per-device preshared key mixes a symmetric secret into every handshake, which WireGuard's design gives as "
                "its post-quantum option; the key must reach the device over a channel that is itself post-quantum (SSH here)")


def bridge_tls_item(wgaccess) -> dict:
    """Bridge's TLS as a browser meets it. Up to 0.21.0 this ran the host's own `openssl s_client`, which described
    that client (Ubuntu 24.04's OpenSSL 3.0 never offers a post-quantum group), not the server. tlsprobe sends the
    ClientHello a current browser sends and reads the group the server picks (docs/crypto.md, C-PQ)."""
    import ssl
    import tlsprobe
    st = wgaccess.load()
    ip = st.get("host_ip")
    if not ip:
        return item("bridge-tls", "Bridge HTTPS", "Bridge pages and API calls", "listener not enabled", "inactive", "pctl access status")
    v = tlsprobe.browser_view(ip, 443, st.get("bridge_host") or None)
    b = v["browser"]
    lib = ssl.OPENSSL_VERSION.replace("OpenSSL ", "").split()[0]
    if not b.get("ok"):
        return item("bridge-tls", "Bridge HTTPS (inside WireGuard)", "Bridge pages and API calls",
                    f"no answer to a browser's ClientHello ({b.get('alert') or b.get('error')})", "harvest-risk",
                    f"ClientHello to {ip}:443 on this host", "not measured: the listener did not answer")
    mech = f"TLS {b.get('version')}, key exchange {b.get('group')} with a browser that offers X25519MLKEM768 and X25519"
    if v["pq_preferred"]:
        return item("bridge-tls", "Bridge HTTPS (inside WireGuard)", "Bridge pages and API calls", mech, "pq-hybrid",
                    f"ClientHello to {ip}:443 on this host (tlsprobe); Python's TLS on OpenSSL {lib}",
                    "only with browsers that offer it (current Chrome, Edge and Firefox do by default); an older client "
                    "gets X25519. The certificate's signature stays classical")
    return item("bridge-tls", "Bridge HTTPS (inside WireGuard)", "Bridge pages and API calls", mech, "harvest-risk",
                f"ClientHello to {ip}:443 on this host (tlsprobe; X25519MLKEM768 alone: "
                f"{v['pq_only'].get('group') or v['pq_only'].get('alert') or v['pq_only'].get('error')}); OpenSSL {lib}",
                "carried inside WireGuard, which is also classical without preshared keys; Bridge's TLS is Python's on the "
                "host's OpenSSL, which offers X25519MLKEM768 from 3.5 (Ubuntu 26.04 LTS: measured, "
                "release/evidence/review9/pq_tls_e2e.jsonl)")


def gitops_item(ctx) -> dict:
    path = Path(ctx.p["allowed_signers"]) if hasattr(ctx, "p") else Path("/etc/paas/allowed_signers")
    keys = []
    if path.is_file():
        for ln in safefs.read_text(path).splitlines():
            if ln.strip() and not ln.startswith("#"):
                keys += [t for t in ln.split() if t.startswith(("ssh-", "ecdsa-", "sk-"))][:1]
    return item("gitops", "GitOps commit signatures", "that a desired-state change comes from an allowed signer",
                f"SSH signatures: {', '.join(sorted(set(keys))) or 'no signer'}", "signature" if keys else "inactive", str(path))


def _process_named(name: str, proc: str = "/proc") -> bool:
    """A process of that name runs, from /proc/PID/comm (anyone may read it). `pgrep -a` resolved every process's
    terminal through /proc/PID/fd, which the broker's own user is refused for root's (release gate 0.23.0 r2)."""
    for pid in os.listdir(proc):
        if pid.isdigit():
            with contextlib.suppress(OSError, ValueError):
                if safefs.read_text(Path(f"{proc}/{pid}/comm")).strip() == name:
                    return True
    return False


def tunnel_item() -> dict:
    running = _process_named("cloudflared")
    if not running:
        return item("tunnel", "Cloudflare Tunnel (public sites)", "visitors' traffic between Cloudflare and this host",
                    "not running", "inactive", "no cloudflared process")
    ver = _run(["cloudflared", "--version"]).strip()
    return item("tunnel", "Cloudflare Tunnel (public sites)", "visitors' traffic between Cloudflare and this host",
                ver or "cloudflared", "harvest-risk", "cloudflared process",
                "not verified here: check the tunnel's post-quantum status before relying on it")


def outbound_item() -> dict:
    osl = _run(["openssl", "version"]).split()[1:2]
    return item("outbound", "API calls from this host (Telegram, Cloudflare, GitHub)", "tokens and requests to providers",
                f"Python TLS via OpenSSL {osl[0] if osl else '?'}: X25519 or ECDHE", "harvest-risk", "OpenSSL version on this host",
                "a recorded token is only useful while it is valid: rotating tokens bounds the risk; vault content is already "
                "post-quantum encrypted before it is sent")


def posture(ctx, vault, vr, wgaccess, backup_target: dict | None = None) -> dict:
    items = []
    for f in (lambda: vault_items(vault, vr), lambda: [restic_item(backup_target)], lambda: [secrets_item(getattr(ctx, "state", None))],
              lambda: [ssh_item(getattr(ctx, "state", None))], lambda: [wg_item(wgaccess, getattr(ctx, "state", None))], lambda: [bridge_tls_item(wgaccess)], lambda: [gitops_item(ctx)],
              lambda: [tunnel_item()], lambda: [outbound_item()]):
        try:
            items += f()
        except Exception as e:          # one unreadable source must not hide the others
            items.append(item("error", "measurement failed", "", str(e)[:120], "harvest-risk", type(e).__name__))
    items.sort(key=lambda i: ORDER.index(i["class"]))
    counts = {c: sum(1 for i in items if i["class"] == c) for c in ORDER}
    active = [i for i in items if i["class"] != "inactive"]
    return {"items": items, "counts": counts,
            "verdict": (f"{counts['pq-hybrid']} of {plural(len(active), 'channel')} in use are post-quantum hybrid and "
                        f"{counts['symmetric']} symmetric; {counts['harvest-risk']} still use classical key exchange. "
                        "This host is not quantum-resistant as a whole."
                        if counts["harvest-risk"] else
                        f"no channel in use relies on classical key exchange alone ({plural(counts['signature'], 'classical signature')} remain)"),
            "uid": os.geteuid()}


def human(r: dict) -> str:
    out = [r["verdict"], ""]
    for i in r["items"]:
        out.append(f"[{i['class_label']}] {i['name']}")
        out.append(f"    protects:  {i['protects']}")
        out.append(f"    uses:      {i['mechanism']}")
        out.append(f"    evidence:  {i['evidence']}")
        if i["note"]:
            out.append(f"    note:      {i['note']}")
    out.append("")
    out.append("classes: " + "; ".join(f"{CLASSES[c][0]} = {CLASSES[c][1]}" for c in ORDER if c != "inactive"))
    return "\n".join(out)
