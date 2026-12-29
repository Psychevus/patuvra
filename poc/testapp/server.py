"""Test application for platform acceptance tests (not for production use).

Endpoints exercise platform behaviour: health, secrets, persistence, resource limits,
network isolation and failure handling.
"""
import hashlib
import json
import os
import socket
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = os.environ.get("APP_VERSION", "dev")
APP = os.environ.get("APP_NAME", "testapp")
START = time.time()
HOLD = []


def secret_fingerprint():
    out = {}
    d = "/run/secrets"
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            with open(os.path.join(d, name), "rb") as f:
                out[name] = hashlib.sha256(f.read()).hexdigest()[:12]
    return out


def ledger_db():
    con = sqlite3.connect("/data/ledger.db", timeout=30)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY, ts REAL, debit INT, credit INT)")
    return con


def keep_writing():
    """SQLITE_LOOP=1: a small app that never stops writing, for the backup's consistent copy. Every commit adds two rows
    whose sums are equal; half of a commit would show."""
    con = ledger_db()
    while True:
        n = int(time.time() * 1000) % 997
        with con:
            con.execute("INSERT INTO entries(ts, debit, credit) VALUES(?, ?, 0)", (time.time(), n))
            con.execute("INSERT INTO entries(ts, debit, credit) VALUES(?, 0, ?)", (time.time(), n))
        time.sleep(0.005)


class Handler(BaseHTTPRequestHandler):
    server_version = "testapp"

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        p = u.path
        if p == "/healthz":
            bad = os.environ.get("FAIL_HEALTH") == "1" or os.path.exists("/tmp/unhealthy")
            return self.reply(503 if bad else 200, {"ok": not bad})
        if p == "/":
            return self.reply(200, {"app": APP, "version": VERSION, "host": socket.gethostname(),
                                    "secrets": secret_fingerprint(), "uptime": round(time.time() - START, 1)})
        if p == "/sick":
            open("/tmp/unhealthy", "w").close()
            return self.reply(200, {"sick": True})
        if p == "/crash":
            self.reply(200, {"crashing": True})
            self.wfile.flush()
            os._exit(3)
        if p == "/mem":
            mb = int(q.get("mb", "64"))
            HOLD.append(bytearray(b"x") * (mb * 1024 * 1024))
            return self.reply(200, {"held_mb": sum(len(b) for b in HOLD) // 1048576})
        if p == "/cpu":
            end, n = time.time() + float(q.get("sec", "1")), 0
            while time.time() < end:
                n += 1
            return self.reply(200, {"iterations": n})
        if p == "/slow":
            time.sleep(int(q.get("ms", "1000")) / 1000)
            return self.reply(200, {"slept_ms": int(q.get("ms", "1000"))})
        if p == "/write":
            name = os.path.basename(q.get("name", "file"))
            blob = os.urandom(int(q.get("kb", "64")) * 1024)
            with open(f"/data/{name}", "wb") as f:
                f.write(blob)
            return self.reply(200, {"name": name, "sha256": hashlib.sha256(blob).hexdigest()})
        if p == "/files":
            files = {}
            for n in sorted(os.listdir("/data")):
                if n.startswith("ledger.db"):
                    continue
                with open(f"/data/{n}", "rb") as f:
                    files[n] = hashlib.sha256(f.read()).hexdigest()
            return self.reply(200, files)
        if p == "/sqlite":
            con = ledger_db()
            rows, first, last, debit, credit = con.execute("SELECT count(*), min(ts), max(ts), sum(debit), sum(credit) FROM entries").fetchone()
            ok = con.execute("PRAGMA quick_check").fetchone()[0]
            con.close()
            return self.reply(200, {"rows": rows, "first": first, "last": last, "balanced": debit == credit, "check": ok})
        if p == "/probe":
            host, port = q.get("host", ""), int(q.get("port", "80"))
            try:
                socket.create_connection((host, port), timeout=2).close()
                return self.reply(200, {"reachable": True, "target": f"{host}:{port}"})
            except OSError as e:
                return self.reply(200, {"reachable": False, "target": f"{host}:{port}", "error": type(e).__name__})
        return self.reply(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        sys.stdout.write(json.dumps({"ts": time.time(), "app": APP, "version": VERSION,
                                     "msg": fmt % args}) + "\n")


class Server(ThreadingHTTPServer):
    # default listen backlog is 5: under concurrent load SYNs are dropped and clients see
    # 1 s / 3 s retransmit stalls (measured as p99 ~1 s in the first baseline run)
    request_queue_size = 256
    daemon_threads = True


if __name__ == "__main__":
    if os.environ.get("SQLITE_LOOP") == "1":
        threading.Thread(target=keep_writing, daemon=True).start()
    Server(("0.0.0.0", 8080), Handler).serve_forever()
