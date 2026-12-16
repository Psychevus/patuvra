#!/usr/bin/env python3
"""Realistic release switch: what really happens to live traffic of a Next.js app when a new release
goes live. Runs inside the PoC VM (root) against the proxy, stdlib only.

    python3 switch_test.py --host shop.poc.test --switch-cmd 'bash /root/switch-to-v2.sh' --out result.json

Clients started BEFORE the switch, all through the proxy (127.0.0.1:8080):
  * long text streams (/api/stream?seconds=N)  -> must complete, every line from the release they started on
  * Server-Sent Events (/api/events?seconds=N) -> must complete
  * WebSockets (/ws)                           -> old release closes with 1001 (going away); clients
                                                  reconnect and must then receive ticks from the new release
  * slow requests (/api/slow?ms=N)             -> must complete with 200
  * keep-alive load on / and static assets     -> no 5xx, no resets; new requests reach the new release
"""
import argparse
import base64
import http.client
import json
import os
import socket
import struct
import subprocess
import threading
import time

ap = argparse.ArgumentParser()
ap.add_argument("--proxy", default="127.0.0.1:8080")
ap.add_argument("--host", required=True)
ap.add_argument("--switch-cmd", required=True)
ap.add_argument("--stream-seconds", type=int, default=45)
ap.add_argument("--out", default="switch-result.json")
a = ap.parse_args()
PH, PP = a.proxy.split(":")[0], int(a.proxy.split(":")[1])
lock = threading.Lock()
import re
VERSION_RE = re.compile(r'version[=":\s]+"?([\w.-]+)')
R = {"streams": [], "sse": [], "ws": [], "slow": [], "load": {"ok": 0, "err5xx": 0, "errors": 0, "by_version": {}},
     "static": {"ok": 0, "bad": 0}}
stop = threading.Event()


def conn():
    return http.client.HTTPConnection(PH, PP, timeout=120)


def stream(kind, path):
    t0, rec = time.time(), {"kind": kind, "lines": 0, "versions": set(), "complete": False, "error": None}
    try:
        c = conn(); c.request("GET", path, headers={"Host": a.host}); r = c.getresponse()
        rec["status"] = r.status
        buf = b""
        while True:
            chunk = r.read1(4096) if hasattr(r, "read1") else r.read(1)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                s = line.decode(errors="replace")
                if not s.strip() or s.startswith(":"):
                    continue
                rec["lines"] += 1
                m = VERSION_RE.search(s)
                if m:
                    rec["versions"].add(m.group(1))
                if s.startswith("done") or s == "event: done":
                    rec["complete"] = True
                if s.startswith("aborted") or s == "event: shutdown":
                    rec["cut"] = s[:80]
    except Exception as e:
        rec["error"] = f"{type(e).__name__}: {e}"
    rec["seconds"] = round(time.time() - t0, 1)
    rec["versions"] = sorted(rec["versions"])
    with lock:
        R["streams" if kind == "stream" else "sse"].append(rec)


def ws_frame_read(sock):
    hdr = sock.recv(2)
    if len(hdr) < 2:
        return None, None
    op, ln = hdr[0] & 0x0F, hdr[1] & 0x7F
    if ln == 126:
        ln = struct.unpack(">H", sock.recv(2))[0]
    elif ln == 127:
        ln = struct.unpack(">Q", sock.recv(8))[0]
    data = b""
    while len(data) < ln:
        part = sock.recv(ln - len(data))
        if not part:
            break
        data += part
    return op, data


def ws_client(idx):
    rec = {"id": idx, "connections": [], "ticks": {}, "close_codes": [], "error": None}
    deadline = time.time() + a.stream_seconds + 40
    while time.time() < deadline and not stop.is_set():
        try:
            s = socket.create_connection((PH, PP), timeout=30)
            key = base64.b64encode(os.urandom(16)).decode()
            s.sendall((f"GET /ws HTTP/1.1\r\nHost: {a.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                       f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                resp += s.recv(1024)
            head = resp.split(b"\r\n\r\n")[0].decode(errors="replace")
            ver = next((l.split(":", 1)[1].strip() for l in head.split("\r\n") if l.lower().startswith("x-app-version")), "?")
            rec["connections"].append({"t": round(time.time(), 1), "status": head.split(" ")[1], "version": ver})
            if " 101 " not in head.split("\r\n")[0] + " ":
                time.sleep(1); continue
            while not stop.is_set() and time.time() < deadline:
                op, data = ws_frame_read(s)
                if op is None:
                    rec["close_codes"].append("eof"); break
                if op == 8:
                    rec["close_codes"].append(struct.unpack(">H", data[:2])[0] if len(data) >= 2 else "none"); break
                if op == 1:
                    try:
                        v = json.loads(data).get("version", "?")
                        rec["ticks"][v] = rec["ticks"].get(v, 0) + 1
                    except ValueError:
                        pass
            s.close()
            time.sleep(0.5)          # reconnect like a browser would
        except Exception as e:
            rec["error"] = f"{type(e).__name__}: {e}"; time.sleep(1)
    with lock:
        R["ws"].append(rec)


def slow(ms):
    t0 = time.time()
    try:
        c = conn(); c.request("GET", f"/api/slow?ms={ms}", headers={"Host": a.host}); r = c.getresponse(); r.read()
        rec = {"ms": ms, "status": r.status, "version": r.getheader("X-App-Version"), "seconds": round(time.time() - t0, 1)}
    except Exception as e:
        rec = {"ms": ms, "error": f"{type(e).__name__}: {e}"}
    with lock:
        R["slow"].append(rec)


def load():
    c = conn()
    paths = ["/", "/api/healthz", "/logo.svg", "/big.bin"]
    i = 0
    while not stop.is_set():
        p = paths[i % len(paths)]; i += 1
        try:
            c.request("GET", p, headers={"Host": a.host}); r = c.getresponse(); r.read()
            v = r.getheader("X-App-Version") or "?"
            with lock:
                if r.status >= 500 or (r.status == 404 and p == "/"):
                    R["load"]["err5xx"] += 1
                else:
                    R["load"]["ok"] += 1
                    R["load"]["by_version"][v] = R["load"]["by_version"].get(v, 0) + 1
                if p in ("/logo.svg", "/big.bin"):
                    R["static"]["ok" if r.status == 200 else "bad"] += 1
            if r.getheader("Connection", "").lower() == "close":
                c.close(); c = conn()
        except Exception:
            with lock:
                R["load"]["errors"] += 1
            c.close(); c = conn(); time.sleep(0.05)


threads = [threading.Thread(target=stream, args=("stream", f"/api/stream?seconds={a.stream_seconds}")) for _ in range(4)]
threads += [threading.Thread(target=stream, args=("sse", f"/api/events?seconds={a.stream_seconds}")) for _ in range(2)]
threads += [threading.Thread(target=ws_client, args=(i,)) for i in range(4)]
threads += [threading.Thread(target=slow, args=(ms,)) for ms in (8000, 15000, 25000)]
loaders = [threading.Thread(target=load) for _ in range(4)]
for t in threads + loaders:
    t.start()
time.sleep(3)
t_switch = time.time()
sw = subprocess.run(a.switch_cmd, shell=True, capture_output=True, text=True, timeout=600)
R["switch"] = {"rc": sw.returncode, "seconds": round(time.time() - t_switch, 1), "tail": sw.stdout[-300:] + sw.stderr[-300:]}
for t in threads:
    t.join(timeout=a.stream_seconds + 120)
time.sleep(3)
stop.set()
for t in loaders:
    t.join(timeout=10)
ok = (all(s["complete"] and not s["error"] and len(s["versions"]) <= 1 for s in R["streams"] + R["sse"])
      and all(s.get("status") == 200 for s in R["slow"])
      and R["load"]["err5xx"] == 0
      and all(any(c in (1001, 1000) for c in w["close_codes"]) or len(w["ticks"]) == 1 for w in R["ws"])
      and all(len(w["ticks"]) >= 2 for w in R["ws"])                    # reconnected and served by the new release
      and R["static"]["bad"] == 0
      and R["switch"]["rc"] == 0                                         # the switch itself worked
      and len(set(R["load"]["by_version"]) - {"?"}) >= 2)                   # and new requests reached the new release
R["ok"] = ok
json.dump(R, open(a.out, "w"), indent=1, default=list)
summary = {"ok": ok, "switch_s": R["switch"]["seconds"], "switch_rc": R["switch"]["rc"],
           "switch_said": R["switch"]["tail"].strip().splitlines()[-3:],    # why, when the switch failed
           "streams": [f"{s['lines']}l {'+'.join(s['versions'])} {'ok' if s['complete'] else 'CUT'}" for s in R["streams"]],
           "sse": [f"{s['lines']}l {'ok' if s['complete'] else 'CUT'}" for s in R["sse"]],
           "ws": [{"ticks": w["ticks"], "close": w["close_codes"], "conns": len(w["connections"])} for w in R["ws"]],
           "slow": [f"{s.get('ms')}ms->{s.get('status')}" for s in R["slow"]], "load": R["load"], "static": R["static"]}
print(json.dumps(summary))
