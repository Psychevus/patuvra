#!/usr/bin/env python3
"""Many clients at once at one front door, held open: what a proxy is killed by is not requests a second but open connections.

usage: crowd.py SECONDS CLIENTS HOST PORT PATH [slow|upload] [tls] [at=ADDRESS] [with=HEADER]...
Each client keeps its connection and asks again every 50 ms; with `slow` it asks for PATH once and does not read the answer, with
`upload` it sends PATH a body for as long as somebody takes it. A client that is turned away tries again. Prints one line of
JSON: the most connections open at once, and the answers by status. With `tls` it does so from several processes.
"""
import asyncio
import collections
import json
import socket
import ssl
import subprocess
import sys
import time

secs, clients, host, port, path = float(sys.argv[1]), int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), sys.argv[5]
slow, upload, tls = ("slow" in sys.argv[6:], "upload" in sys.argv[6:], "tls" in sys.argv[6:])
address = next((x[3:] for x in sys.argv[6:] if x.startswith("at=")), "127.0.0.1")
headers = "".join(x[5:] + "\r\n" for x in (f"with=Host: {host}", *sys.argv[6:], *[f"with=Content-Length: {1 << 40}"] * upload) if x.startswith("with="))
ask = f"{'POST' if upload else 'GET'} {path} HTTP/1.1\r\n{headers}\r\n".encode()
how, EACH = {}, 625                                       # clients of one process: Python takes a while over a handshake
if tls:
    how = {"ssl": ssl.create_default_context(), "server_hostname": host}
    how["ssl"].check_hostname, how["ssl"].verify_mode = False, ssl.CERT_NONE
answers, held = collections.Counter(), {"now": 0, "most": 0}


async def answer(r):
    head = (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 30)).decode("latin-1").lower()
    answers[head.split()[1]] += 1
    length = head.partition("content-length: ")[2].split("\r\n")[0]
    if length:
        await r.readexactly(int(length))
    elif "chunked" in head:
        while n := int((await r.readline()).strip() or b"0", 16):
            await r.readexactly(n + 2)
        await r.readline()


async def client(i, end):
    await asyncio.sleep(i / (150 if tls else 1000))        # a thousand new ones a second
    while time.time() < end:
        w = None
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(address, port, limit=65536, **how), 20)
            held["now"] += 1
            held["most"] = max(held["most"], held["now"])
            while time.time() < end:
                w.write(ask)
                await w.drain()
                if upload:                                 # what is on its way is the server's to hold, not this program's
                    w.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
                    w.transport.set_write_buffer_limits(0)
                    answers["sending"] += 1
                    while time.time() < end:
                        w.write(b"x" * 16384)
                        await asyncio.wait_for(w.drain(), max(0.1, end - time.time()))
                    return
                if slow:
                    w.transport.pause_reading()
                    answers["asked"] += 1
                    await asyncio.sleep(max(0, end - time.time()))
                    return
                await answer(r)
                await asyncio.sleep(0.05)
        except (OSError, EOFError, asyncio.IncompleteReadError, asyncio.TimeoutError) as e:
            answers[type(e).__name__] += 1
        finally:
            if w is not None:
                held["now"] -= 1
                w.transport.abort()
        await asyncio.sleep(0.2)


async def main():
    end = time.time() + secs
    await asyncio.gather(*(client(i, end) for i in range(clients)))
    print(json.dumps({"clients": clients, "most": held["most"], "answers": dict(answers)}))


if tls and clients > EACH:
    parts = [subprocess.Popen([sys.executable, __file__, sys.argv[1], str(len(range(i, clients, -(-clients // EACH)))), *sys.argv[3:]],
                              stdout=subprocess.PIPE) for i in range(-(-clients // EACH))]
    got = [json.loads(p.communicate()[0]) for p in parts]
    print(json.dumps({"clients": clients, "most": sum(g["most"] for g in got),
                      "answers": dict(sum((collections.Counter(g["answers"]) for g in got), collections.Counter()))}))
else:
    asyncio.run(main())
