#!/usr/bin/env python3
"""Which key exchange this platform's TLS servers agree on with a browser, measured with real servers (C-PQ).

    python3 tests/realistic/pq_tls_e2e.py [--keep]

Each server gets two ClientHellos from pctl/tlsprobe.py: one as a current browser sends it (X25519MLKEM768 and
X25519, a key share for each) and one that offers X25519MLKEM768 alone. The group in the server's ServerHello is
the answer; nothing is assumed from version numbers.

  bridge_ubuntu2404   Bridge's own TLS context (console.tls_context, unchanged) under Ubuntu 24.04's python3 and
                      OpenSSL: the live server's operating system
  bridge_ubuntu2604   the same code under Ubuntu 26.04's python3 and OpenSSL
  caddy_pinned        the Caddy image this tree pins (edge/compose.yaml; also the Supabase engine's TLS), `tls internal`

One line of JSON per server: {"check", "system", "browser_group", "pq_only", "pq"}; exit 0 when every server
answered (whatever the group: this measures, it does not demand). Needs Docker and the images through
mirror.gcr.io; the Ubuntu containers install python3 from archive.ubuntu.com. Debian 12 is not measured here (its
packages come from deb.debian.org, which the test sandbox cannot reach); it ships OpenSSL 3.0 like Ubuntu 24.04.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import tlsprobe  # noqa: E402

SERVE = r"""
import socket, ssl, sys
sys.path.insert(0, "/pctl")
import console
ctx = console.tls_context("/cred")
print("ready", sys.version.split()[0], ssl.OPENSSL_VERSION, flush=True)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 443)); s.listen(8)
while True:
    c, _ = s.accept()
    try:
        ctx.wrap_socket(c, server_side=True).close()
    except Exception:
        c.close()
"""
SYSTEMS = {
    "bridge_ubuntu2404": "mirror.gcr.io/library/ubuntu:24.04",
    "bridge_ubuntu2604": "mirror.gcr.io/library/ubuntu:26.04",
}


def sh(*cmd, check=True, timeout=600):
    return subprocess.run(list(cmd), capture_output=True, text=True, check=check, timeout=timeout)


def wait_log(name: str, pattern: str, seconds: int = 300) -> str:
    end = time.time() + seconds
    while time.time() < end:
        out = sh("docker", "logs", name, check=False).stdout + sh("docker", "logs", name, check=False).stderr
        m = re.search(pattern, out, re.M)
        if m:
            return m.group(0)
        time.sleep(2)
    raise TimeoutError(f"{name}: {pattern!r} not seen in {seconds} s")


def measure(check: str, port: int, system: str) -> dict:
    v = tlsprobe.browser_view("127.0.0.1", port, "probe.test")
    rec = {"check": check, "system": system,
           "browser_group": v["browser"].get("group") or v["browser"].get("alert") or v["browser"].get("error"),
           "pq_only": v["pq_only"].get("group") or v["pq_only"].get("alert") or v["pq_only"].get("error"),
           "pq": v["pq_preferred"]}
    print(json.dumps(rec), flush=True)
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    tmp = Path(tempfile.mkdtemp(prefix="pq-tls-"))
    cred = tmp / "cred"
    cred.mkdir()
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
       "-subj", "/CN=probe.test", "-addext", "subjectAltName=DNS:probe.test",
       "-keyout", str(cred / "tls.key"), "-out", str(cred / "tls.crt"))
    for f in cred.iterdir():
        f.chmod(0o644)
    (tmp / "serve.py").write_text(SERVE)
    (tmp / "Caddyfile").write_text('{\n\tlocal_certs\n\tskip_install_trust\n\tadmin off\n}\n'
                                   'probe.test:443 {\n\ttls internal\n\trespond "ok"\n}\n')
    caddy = re.search(r"image:\s*(\S+/caddy:\S+)", (ROOT / "edge" / "compose.yaml").read_text()).group(1)
    caddy = caddy.replace("docker.io/", "mirror.gcr.io/").split(":", 1)[0].rsplit("/caddy", 1)[0] + "/caddy@" \
        + caddy.split("@", 1)[1]
    names, ok = [], True
    try:
        port = 18600
        for check, image in SYSTEMS.items():
            port += 1
            name = f"pq-tls-{check}"
            names.append(name)
            sh("docker", "rm", "-f", name, check=False)
            sh("docker", "run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:443",
               "-v", f"{ROOT / 'pctl'}:/pctl:ro", "-v", f"{cred}:/cred:ro", "-v", f"{tmp / 'serve.py'}:/serve.py:ro",
               image, "sh", "-c", "apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive "
               "apt-get install -y -qq python3 >/dev/null 2>&1; python3 /serve.py")
            ready = wait_log(name, r"^ready .*$")
            measure(check, port, f"{image.rsplit('/', 1)[1]}: python {ready.split()[1]}, {' '.join(ready.split()[2:4])}")
        port += 1
        names.append("pq-tls-caddy")
        sh("docker", "rm", "-f", "pq-tls-caddy", check=False)
        sh("docker", "run", "-d", "--name", "pq-tls-caddy", "-p", f"127.0.0.1:{port}:443",
           "-v", f"{tmp / 'Caddyfile'}:/etc/caddy/Caddyfile:ro", caddy)
        wait_log("pq-tls-caddy", r"certificate obtained successfully")
        ver = sh("docker", "exec", "pq-tls-caddy", "caddy", "version").stdout.split()[0]
        measure("caddy_pinned", port, f"caddy {ver} ({caddy.split('@')[1][:19]})")
    except Exception as e:  # noqa: BLE001 - reported as a failed run
        print(json.dumps({"check": "run", "error": f"{type(e).__name__}: {e}"[:300]}), flush=True)
        ok = False
    finally:
        if not a.keep:
            for n in names:
                sh("docker", "rm", "-f", n, check=False)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
