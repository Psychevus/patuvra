#!/usr/bin/env python3
"""Which key exchange each channel of an installed server agrees on, asked on the wire and held against the programs themselves (docs/crypto.md, C-PQ).

    sudo python3 tests/realistic/key_exchange_e2e.py

The tunnel's connector is the pinned one, taken out of its image as the platform does it. It is pointed at a listener of this test instead of
Cloudflare, with a token that belongs to nobody, and what it says first is read. Nothing is sent to an account of anybody.

  connector_quic    the first message of the pinned connector over QUIC offers what `pctl crypto` asks Cloudflare's edge with, group for group
  connector_http2   the same over HTTP/2
  proxy             the pinned proxy, asked over QUIC with the connector's offer and over TCP with a browser's, picks X25519MLKEM768 both times
  python            what this server's Python offers in a real connection is what the posture says of it
  ssh               the key exchange the posture names for another server is the one `ssh -v` reports of a real connection to it
  posture           `pctl crypto` names every channel, asks each and has no item that failed
  bridge            the metrics unit, in its own sandbox, leaves the same answers for Bridge

One more line, without a verdict: what Cloudflare's own edge answers to the connector's offer, where this server reaches it (port 7844)."""
from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import keyexchange as kx  # noqa: E402
import quicprobe  # noqa: E402
import sshprobe  # noqa: E402
import tlsprobe  # noqa: E402

CHECKS, BINARIES = 7, Path("/usr/local/lib/paas")
check = ci.check
NOBODY = base64.b64encode(json.dumps({"a": "0" * 32, "s": base64.b64encode(bytes(32)).decode(), "t": str(uuid.UUID(int=0))}).encode()).decode()
SERVERS = Path("/etc/paas/servers.json")


def free(kind) -> socket.socket:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    s.settimeout(1)
    return s


def heard_quic(s: socket.socket, pieces: dict) -> dict | None:
    for pkt in quicprobe.packets(s.recv(65536)):
        frames = quicprobe.unseal(quicprobe.initial_keys(pkt["dcid"], "client"), pkt) if pkt["kind"] == "initial" else None
        if frames is None:
            continue
        mine = pieces.setdefault(pkt["dcid"], {})
        quicprobe.read_frames(frames, mine)
        whole = quicprobe.joined(mine)
        if len(whole) >= 4 and len(whole) >= 4 + int.from_bytes(whole[1:4], "big"):
            return tlsprobe.offer_of(whole)
    return None


def heard_tcp(s: socket.socket, _pieces: dict) -> dict | None:
    c, _ = s.accept()
    with c:
        c.settimeout(5)
        head = tlsprobe._recv_exact(c, 5)
        return tlsprobe.offer_of(tlsprobe._recv_exact(c, int.from_bytes(head[3:5], "big")))


def connector(protocol: str, name: str) -> list[dict]:
    """What the connector offers to `name` in 25 seconds at most: each different offer once."""
    s = free(socket.SOCK_DGRAM if protocol == "quic" else socket.SOCK_STREAM)
    if protocol == "http2":
        s.listen(16)
    port, seen, pieces = s.getsockname()[1], [], {}
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen([str(BINARIES / "cloudflared"), "tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:0", "--protocol", protocol,
                                 "--edge", f"127.0.0.1:{port}", "run", "--token", NOBODY], stdout=log, stderr=log, env=env)
        try:
            end = time.time() + 25
            while time.time() < end and not any(o["server_name"] == name for o in seen):
                with contextlib.suppress(TimeoutError, OSError, ValueError, IndexError):
                    if (o := (heard_quic if protocol == "quic" else heard_tcp)(s, pieces)) and o not in seen:
                        seen.append(o)
        finally:
            proc.terminate()
            proc.wait(30)
            s.close()
    return seen


def the_connector() -> None:
    for protocol, id_ in (("quic", "connector_quic"), ("http2", "connector_http2")):
        name, alpn = kx.EDGE[protocol]
        seen = connector(protocol, name)
        # before it connects it tries the way with another name; the offer is the same one
        check(id_, bool(seen) and all(o["groups"] == list(tlsprobe.CLOUDFLARED) and o["shares"] == [tlsprobe.CLOUDFLARED[0]] and o["alpn"] == list(alpn) for o in seen)
              and (protocol == "quic" or name in [o["server_name"] for o in seen]), seen=seen)


def the_proxy(tmp: Path) -> None:
    a, b = free(socket.SOCK_STREAM), free(socket.SOCK_STREAM)
    port, plain = a.getsockname()[1], b.getsockname()[1]
    a.close()
    b.close()
    (tmp / "Caddyfile").write_text("{\n\tlocal_certs\n\tskip_install_trust\n\tadmin off\n\thttp_port %d\n\thttps_port %d\n}\nprobe.test {\n\ttls internal\n\trespond ok\n}\n" % (plain, port))
    with (tmp / "log").open("wb") as log:
        proc = subprocess.Popen([str(BINARIES / "caddy"), "run", "--config", str(tmp / "Caddyfile"), "--adapter", "caddyfile"], stdout=log, stderr=log,
                                env={"PATH": "/usr/bin:/bin", "HOME": str(tmp), "XDG_DATA_HOME": str(tmp), "XDG_CONFIG_HOME": str(tmp)})
        try:
            end, udp, tcp = time.time() + 30, {}, {}
            while time.time() < end and not udp.get("ok"):
                time.sleep(0.5)
                udp = quicprobe.ask("127.0.0.1", port, tlsprobe.CLOUDFLARED, "probe.test", ("h3",), tlsprobe.CLOUDFLARED[:1])
                tcp = tlsprobe.probe("127.0.0.1", port, server_name="probe.test")
        finally:
            proc.terminate()
            proc.wait(30)
    check("proxy", udp.get("group") == tcp.get("group") == "X25519MLKEM768", quic=udp, tcp=tcp)


def this_python() -> list[str]:
    s = free(socket.SOCK_STREAM)
    s.listen(1)
    with contextlib.ExitStack() as st:
        st.enter_context(s)
        c = st.enter_context(socket.create_connection(s.getsockname(), timeout=5))
        a, _ = s.accept()
        st.enter_context(a)
        c.setblocking(False)
        w = ssl.create_default_context().wrap_socket(c, server_hostname="offer.invalid", do_handshake_on_connect=False)
        with contextlib.suppress(ssl.SSLWantReadError):
            w.do_handshake()
        a.settimeout(5)
        head = tlsprobe._recv_exact(a, 5)
        said = tlsprobe.offer_of(tlsprobe._recv_exact(a, int.from_bytes(head[3:5], "big")))["groups"]
    check("python", said == kx.own_offer() and bool(said), said=said, posture=kx.own_offer())
    return said


def crypto() -> dict:
    r = subprocess.run(["pctl", "--json", "crypto"], capture_output=True, text=True, timeout=120)
    return {i["id"]: i for i in json.loads(r.stdout)["items"]} if r.returncode == 0 else {"error": r.stdout[-300:] + r.stderr[-300:]}


def posture_and_ssh(offer: list[str]) -> None:
    r = subprocess.run(["ssh", "-v", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no",
                        "paas-nobody@127.0.0.1", "true"], capture_output=True, text=True, timeout=30)
    m = re.search(r"kex: algorithm: (\S+)", r.stderr)
    real = m.group(1) if m else ""
    record = Path("/var/lib/paas") / kx.RECORD
    before = SERVERS.read_bytes() if SERVERS.is_file() else None
    SERVERS.write_text(json.dumps({"servers": {"kxprobe": {"host": "127.0.0.1", "port": 22, "fingerprint": "SHA256:probe"}}}))
    SERVERS.chmod(0o600)
    try:
        items = crypto()
        record.unlink(missing_ok=True)
        ci.a_pass("metrics")
        kept = json.loads(record.read_text()) if record.is_file() else {}
    finally:
        SERVERS.unlink() if before is None else SERVERS.write_bytes(before)
        record.unlink(missing_ok=True)                     # the next collect asks for what this server really has
    out = items.get("ssh-out") or {}
    check("ssh", bool(real) and f"server kxprobe: {real}" == out.get("mechanism") and (out["class"] == "pq-hybrid") == sshprobe.hybrid(real), ssh_says=real, posture=out)
    want = {"tunnel", "https", "restic-way", "outbound", "ssh-out", "bridge-tls", "ssh", "wireguard", "restic", "vault"}
    calls = items.get("outbound") or {}
    check("posture", want <= set(items) and "error" not in items and offer[0] in calls.get("mechanism", ""), missing=sorted(want - set(items)), error=items.get("error"), outbound=calls)
    check("bridge", [x.get("kex") for x in kept.get("ssh") or []] == [real] and (kept.get("outbound") or {}).get("offer") == offer, record=kept)


def cloudflare() -> None:
    """Measured where it can be: the test's own networks often let nothing out on 7844."""
    out = {}
    for protocol, (name, alpn) in kx.EDGE.items():
        ask = quicprobe.ask if protocol == "quic" else tlsprobe.probe
        r = ask("region1.v2.argotunnel.com", kx.PORT, tlsprobe.CLOUDFLARED, shares=tlsprobe.CLOUDFLARED[:1], server_name=name, alpn=alpn, timeout=5.0)
        out[protocol] = r.get("group") or r.get("alert") or r.get("error")
    print(json.dumps({"measured": "cloudflare_edge", "at": "region1.v2.argotunnel.com:7844", **out}), flush=True)


def main() -> int:
    if os.geteuid() != 0:
        print("run as root on an installed server", file=sys.stderr)
        return 2
    done, taken = 0, []
    try:
        for what, name in (("tunnel-binary", "cloudflared"), ("ingress-binary", "caddy")):
            taken += [] if (BINARIES / name).exists() else [name]
            subprocess.run(["pctl", "edge", what], check=True, capture_output=True, timeout=900)
        with tempfile.TemporaryDirectory(prefix="kx-") as t:
            the_connector()
            the_proxy(Path(t))
            posture_and_ssh(this_python())
            cloudflare()
        done = len(ci.RESULTS)
    except Exception as e:  # noqa: BLE001 - a run that stopped is not a pass
        traceback.print_exc()
        said = getattr(e, "stderr", b"") or b""
        check("run", False, error=f"{type(e).__name__}: {e}"[:300], said=said.decode("utf-8", "replace")[-300:])
    finally:
        for name in taken:                                 # a door this server does not have needs no program here
            for f in (BINARIES / name, BINARIES / f"{name}.json"):
                f.unlink(missing_ok=True)
    ok = done == CHECKS and all(r["ok"] for r in ci.RESULTS)
    print(json.dumps({"ok": ok, "passed": sum(r["ok"] for r in ci.RESULTS), "of": CHECKS}), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
