#!/usr/bin/env python3
"""Visitors who keep arriving while a server is upgraded, and the verdict on what they got (poc/upgrade-test-guest.sh).

  upgrade-load.py ask STOPFILE RESULT HOST...        two askers for each host, each request on a connection of its own, until STOPFILE is there
  upgrade-load.py judge RESULT < the proxy's log     exit 1 with what was wrong

A failed request is any answer but 200, no answer in time, a connection that is refused or cut. One thing is not counted as one, and is not passed
over either: Go's HTTP server closes a connection without a byte of an answer when it reads the first request just after its own stop began, which
is one request in twenty reloads of the proxy at 200 a second (docs/architecture.md; an upgrade has one or two). Such a request is asked once more,
as cloudflared does by itself, its second answer is the one that counts, and the moment is written down: the verdict is good only when the proxy
was given a new configuration within that very second."""
import http.client
import json
import os
import sys
import threading
import time

NEAR = 1.0                 # seconds between a connection that was closed without an answer and the reload that did it


def once(port: int, host: str) -> str:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("GET", "/", headers={"Host": host})
        r = c.getresponse()
        r.read()
        return str(r.status)
    finally:
        c.close()


def ask(stop: str, out: str, hosts: list[str], port: int = 8080) -> None:
    res = {h: {"requests": 0, "errors": 0, "kinds": {}, "again": []} for h in hosts}
    lock = threading.Lock()

    def probe(h: str) -> None:
        while not os.path.exists(stop):
            cut = None
            try:
                try:
                    kind = once(port, h)
                except http.client.RemoteDisconnected:
                    cut = round(time.time(), 3)
                    kind = once(port, h)
            except (OSError, http.client.HTTPException) as e:
                kind = type(e).__name__
            with lock:
                r = res[h]
                r["requests"] += 1
                if cut is not None:
                    r["again"].append(cut)
                if kind != "200":
                    r["errors"] += 1
                    r["kinds"][kind] = r["kinds"].get(kind, 0) + 1
            time.sleep(0.02)
    threads = [threading.Thread(target=probe, args=(h,)) for h in hosts for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with open(out, "w") as f:
        json.dump(res, f)


def judge(res: dict, log: list[str]) -> tuple[bool, str]:
    reloads = []
    for line in log:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if isinstance(d, dict) and str(d.get("msg", "")).startswith("servers shutting down"):
            reloads.append(float(d["ts"]))
    bad = {h: v for h, v in res.items() if v["errors"] or not v["requests"]}
    if bad or not res:
        return False, json.dumps(bad) if bad else "nobody was asked"
    cut = sorted(t for v in res.values() for t in v["again"])
    if off := [t for t in cut if not any(abs(t - r) <= NEAR for r in reloads)]:
        return False, f"closed without an answer, and the proxy got no new configuration then: {off} (its reloads: {reloads})"
    return True, "no failed request" + (f"; {len(cut)} of {sum(v['requests'] for v in res.values())} met the proxy's closing server at a reload and had their answer "
                                        "on the second connection (docs/architecture.md)" if cut else "")


if __name__ == "__main__":
    if sys.argv[1] == "ask":
        ask(sys.argv[2], sys.argv[3], sys.argv[4:])
    else:
        with open(sys.argv[2]) as f:
            well, said = judge(json.load(f), sys.stdin.read().splitlines())
        print(said)
        sys.exit(0 if well else 1)
