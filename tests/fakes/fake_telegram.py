#!/usr/bin/env python3
"""A fake Telegram Bot API for vault tests (docs/vault.md), with the limits that matter and fault injection.

Behaves like the real API where the vault depends on it: per-bot file ids (a new bot cannot use the old
bot's ids), 20 MB bot downloads, 50 MB uploads, deleteMessage only within 48 hours, the most recent
pin in getChat, getUpdates with my_chat_member/channel_post, forwardMessage returning the new message,
and channel administrator rights as the Bot API documents them: with only "Post messages" (the default
here) a bot may post, edit and delete its OWN posts; deleting others' posts needs can_delete_messages;
pinning in a channel needs can_edit_messages.

Control (POST /_control, JSON):
  {"fail": {"method": "sendDocument", "code": 429, "retry_after": 2, "times": 1}}   error responses
  {"drop": {"method": "sendDocument", "times": 1}}          do the work, then cut the connection (lost reply)
  {"corrupt": 1, "corrupt_after": 0}                         flip a byte in N file downloads, after skipping some
  {"advance": 172800}                                        move the clock (48 h rule)
  {"add_bot": "123:ABC..."}                                  another bot (e.g. a replacement), admin in the channel
  {"public": true}                                           give the channel a public username
  {"rights": {"can_edit_messages": true}}                    change the bots' administrator rights
  {"owner_pin": 123}                                         the owner pins a message by hand
  {"owner_post": "hi"}                                       the owner posts a text message
  {"add_channel": {"id": -100222, "title": "other"}}        another private channel the bot administers
GET /_export?dir=/path writes every document of the channel like Telegram Desktop's "Export chat history".
GET /_state returns counts for assertions.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CHAT = -1001000000001


class World:
    def __init__(self, tokens: list[str]):
        self.lock = threading.Lock()
        self.bots = {}
        for t in tokens:
            self.add_bot(t)
        self.offset = 0.0
        self.files: dict[str, bytes] = {}            # file_unique_id -> bytes
        self.messages: dict[int, dict] = {}
        self.next_id = 100
        self.pins: list[int] = []
        self.faults: list[dict] = []
        self.drops: list[dict] = []
        self.corrupt = 0
        self.corrupt_after = 0
        self.public = False
        self.rights = {"can_post_messages": True}
        self.calls: dict[str, int] = {}
        self.updates = [{"update_id": 1, "my_chat_member": {"chat": {"id": CHAT, "type": "channel", "title": "vault"},
                                                            "new_chat_member": {"status": "administrator"}}}]

    def add_bot(self, token: str) -> None:
        bid = int(token.split(":")[0])
        self.bots[token] = {"id": bid, "username": f"vault{bid}_bot"}

    def now(self) -> float:
        return time.time() + self.offset

    def fid(self, bot: dict, uid: str) -> str:
        return f"F{bot['id']}_{uid}"

    def doc(self, bot, m):
        d = dict(m["document"])
        d["file_id"] = self.fid(bot, d["file_unique_id"])
        return d

    def msg_view(self, bot, m):
        out = {"message_id": m["id"], "date": int(m["date"]), "chat": {"id": CHAT, "type": "channel"}}
        if m.get("edited"):
            out["edit_date"] = int(m["edited"])
        if "document" in m:
            out["document"] = self.doc(bot, m)
        if "text" in m:
            out["text"] = m["text"]
        return out


class Handler(BaseHTTPRequestHandler):
    world: World = None

    def log_message(self, *a):
        pass

    def reply(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def ok(self, result):
        self.reply(200, {"ok": True, "result": result})

    def err(self, code: int, desc: str, **params):
        self.reply(code, {"ok": False, "error_code": code, "description": desc, **({"parameters": params} if params else {})})

    def body_params(self) -> tuple[dict, dict]:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("application/json"):
            return json.loads(raw or b"{}"), {}
        if ctype.startswith("multipart/form-data"):
            boundary = ctype.split("boundary=")[1].encode()
            params, files = {}, {}
            for part in raw.split(b"--" + boundary):
                if not part.strip() or part.strip() == b"--":
                    continue
                head, _, data = part.lstrip(b"\r\n").partition(b"\r\n\r\n")
                data = data[:-2] if data.endswith(b"\r\n") else data
                disp = head.decode(errors="replace")
                name = disp.split('name="')[1].split('"')[0]
                if 'filename="' in disp:
                    files[name] = (disp.split('filename="')[1].split('"')[0], data)
                else:
                    params[name] = data.decode()
            return params, files
        return {}, {}

    def do_GET(self):
        w = self.world
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/_state":
            with w.lock:
                return self.ok({"messages": len(w.messages), "documents": sum("document" in m for m in w.messages.values()),
                                "pins": list(w.pins), "calls": dict(w.calls), "texts": [m["text"] for m in w.messages.values() if "text" in m and "PVIDX1" not in m["text"]],
                                "index": [m["id"] for m in w.messages.values() if "PVIDX1" in (m.get("text") or "")]})
        if u.path == "/_export":
            d = Path(urllib.parse.parse_qs(u.query)["dir"][0]) / "files"
            d.mkdir(parents=True, exist_ok=True)
            n = 0
            with w.lock:
                for m in sorted(w.messages.values(), key=lambda m: m["id"]):
                    if "document" not in m:
                        continue
                    name = m["document"]["file_name"]
                    dst, i = d / name, 0
                    while dst.exists():
                        i += 1
                        dst = d / f"{Path(name).stem} ({i}){Path(name).suffix}"
                    dst.write_bytes(w.files[m["document"]["file_unique_id"]])
                    n += 1
            (d.parent / "result.json").write_text(json.dumps({"name": "vault", "type": "private_channel"}))
            return self.ok({"exported": n})
        parts = u.path.split("/")
        if len(parts) >= 4 and parts[1] == "file":
            token = parts[2][3:]
            bot = w.bots.get(token)
            uid = parts[3]
            with w.lock:
                data = w.files.get(uid)
                if not bot or data is None:
                    return self.err(404, "Not Found")
                if w.corrupt and w.corrupt_after:
                    w.corrupt_after -= 1
                elif w.corrupt:
                    w.corrupt -= 1
                    data = bytes([data[0] ^ 1]) + data[1:]
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.err(404, "Not Found")

    def do_POST(self):
        w = self.world
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/_control":
            c = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            with w.lock:
                if "fail" in c:
                    w.faults.append(dict(c["fail"]))
                if "drop" in c:
                    w.drops.append(dict(c["drop"]))
                w.corrupt += int(c.get("corrupt", 0))
                w.corrupt_after += int(c.get("corrupt_after", 0))
                w.offset += float(c.get("advance", 0))
                if c.get("add_bot"):
                    w.add_bot(c["add_bot"])
                if "public" in c:
                    w.public = bool(c["public"])
                if "rights" in c:
                    w.rights.update(c["rights"])
                if c.get("owner_pin"):
                    w.pins = [x for x in w.pins if x != int(c["owner_pin"])] + [int(c["owner_pin"])]
                if c.get("owner_post"):
                    w.messages[w.next_id] = {"id": w.next_id, "date": w.now(), "bot": None, "text": c["owner_post"]}
                    w.next_id += 1
                if c.get("add_channel"):
                    ch = c["add_channel"]
                    w.updates.append({"update_id": len(w.updates) + 1, "my_chat_member": {
                        "chat": {"id": ch["id"], "type": "channel", "title": ch.get("title", "")},
                        "new_chat_member": {"status": "administrator"}}})
            return self.ok(True)
        parts = u.path.split("/")
        if len(parts) != 3 or not parts[1].startswith("bot"):
            return self.err(404, "Not Found")
        bot = w.bots.get(parts[1][3:])
        method = parts[2]
        if not bot:
            return self.err(401, "Unauthorized")
        params, files = self.body_params()
        with w.lock:
            w.calls[method] = w.calls.get(method, 0) + 1
            for f in w.faults:
                if f["method"] == method and f.get("times", 1) > 0:
                    f["times"] = f.get("times", 1) - 1
                    return self.err(int(f["code"]), f.get("description", "injected"), **({"retry_after": f["retry_after"]} if f.get("retry_after") else {}))
            drop = next((d for d in w.drops if d["method"] == method and d.get("times", 1) > 0), None)
            if drop:
                drop["times"] = drop.get("times", 1) - 1
            res = self.dispatch(bot, method, params, files)
        if drop:
            self.close_connection = True
            self.connection.close()                       # the work happened, the reply is lost
            return
        code, payload = res
        if code == 200:
            return self.ok(payload)
        return self.err(code, payload)

    def dispatch(self, bot, method, p, files):
        w = self.world
        chat_ok = lambda: str(p.get("chat_id")) == str(CHAT)   # noqa: E731
        if method == "getMe":
            return 200, {"id": bot["id"], "is_bot": True, "username": bot["username"], "first_name": "vault"}
        if method == "getUpdates":
            return 200, w.updates
        if method == "getChat":
            if not chat_ok():
                return 400, "Bad Request: chat not found"
            out = {"id": CHAT, "type": "channel", "title": "vault"}
            if w.public:
                out["username"] = "publicvault"
            if w.pins and w.pins[-1] in w.messages:
                out["pinned_message"] = w.msg_view(bot, w.messages[w.pins[-1]])
            return 200, out
        if method == "getChatMember":
            return 200, {"status": "administrator", "user": {"id": bot["id"]}, **{k: bool(v) for k, v in w.rights.items()}}
        can = lambda k: bool(w.rights.get(k))   # noqa: E731
        if method in ("sendDocument", "sendMessage", "forwardMessage", "editMessageText") and not can("can_post_messages"):
            return 400, "Bad Request: need administrator rights in the channel chat"
        if method == "editMessageText":
            m = w.messages.get(int(p.get("message_id", 0)))
            if not m or "text" not in m:
                return 400, "Bad Request: message to edit not found"
            if m.get("bot") != bot["id"] and not can("can_edit_messages"):
                return 400, "Bad Request: message can't be edited"
            if m["text"] == p.get("text"):
                return 400, "Bad Request: message is not modified: specified new message content and reply markup are exactly the same"
            m["text"], m["edited"] = p.get("text", ""), w.now()
            return 200, w.msg_view(bot, m)
        if method in ("sendDocument", "sendMessage"):
            if not chat_ok():
                return 400, "Bad Request: chat not found"
            m = {"id": w.next_id, "date": w.now(), "bot": bot["id"]}
            if method == "sendDocument":
                name, data = files["document"]
                if len(data) > 50_000_000:
                    return 413, "Request Entity Too Large"
                uid = hashlib.sha256(data).hexdigest()[:24]
                w.files[uid] = data
                m["document"] = {"file_name": name, "file_size": len(data), "file_unique_id": uid, "mime_type": "application/octet-stream"}
            else:
                m["text"] = p.get("text", "")
            w.messages[w.next_id] = m
            w.next_id += 1
            return 200, w.msg_view(bot, m)
        if method == "forwardMessage":
            src = w.messages.get(int(p.get("message_id", 0)))
            if not src:
                return 400, "Bad Request: message to forward not found"
            m = {**src, "id": w.next_id, "date": w.now(), "bot": bot["id"], "edited": None}
            w.messages[w.next_id] = m
            w.next_id += 1
            return 200, w.msg_view(bot, m)
        if method == "getFile":
            fid = str(p.get("file_id", ""))
            prefix = f"F{bot['id']}_"
            uid = fid[len(prefix):] if fid.startswith(prefix) else None
            if not uid or uid not in w.files:
                return 400, "Bad Request: wrong file_id or the file is temporarily unavailable"
            if len(w.files[uid]) > 20_000_000:
                return 400, "Bad Request: file is too big"
            return 200, {"file_id": fid, "file_unique_id": uid, "file_size": len(w.files[uid]), "file_path": uid}
        if method in ("pinChatMessage", "unpinChatMessage") and not can("can_edit_messages"):
            return 400, "Bad Request: not enough rights to manage pinned messages in the chat"
        if method == "pinChatMessage":
            mid = int(p["message_id"])
            if mid not in w.messages:
                return 400, "Bad Request: message to pin not found"
            w.pins = [x for x in w.pins if x != mid] + [mid]
            return 200, True
        if method == "unpinChatMessage":
            w.pins = [x for x in w.pins if x != int(p.get("message_id", 0))]
            return 200, True
        if method == "deleteMessage":
            mid = int(p["message_id"])
            m = w.messages.get(mid)
            if not m:
                return 400, "Bad Request: message to delete not found"
            if m.get("bot") != bot["id"] and not can("can_delete_messages"):
                return 400, "Bad Request: message can't be deleted"
            if w.now() - m["date"] >= 48 * 3600:
                return 400, "Bad Request: message can't be deleted"
            del w.messages[mid]
            w.pins = [x for x in w.pins if x != mid]
            return 200, True
        return 404, "Not Found: method not found"


def serve(tokens: list[str], port: int = 0) -> tuple[ThreadingHTTPServer, World]:
    world = World(tokens)
    handler = type("H", (Handler,), {"world": world})
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, world


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18443
    toks = os.environ.get("FAKE_TG_TOKENS", "").split(",") if os.environ.get("FAKE_TG_TOKENS") else []
    if not toks:
        sys.exit("FAKE_TG_TOKENS=token[,token] required")
    srv, _ = serve(toks, port)
    print(f"fake telegram on 127.0.0.1:{srv.server_address[1]}", flush=True)
    threading.Event().wait()
