"""Which statements of MariaDB's binary log its replaying thread may run, and which another has to run for it (binlog.py; R15-99). It imports nothing
of the platform.

The thread has every right there is, in every database. The rows of the log are data; its statements are those that make and change things, and an app
wrote them. Nearly all of them only make what they say. One that looks into a view is different: it calls the view's functions, and a function
with SQL SECURITY INVOKER then has the rights of the thread: over the other apps' rows and over the table of logins, in an engine that may go live.
Two kinds do that (measured on 12.3.4, each statement there is against 22 views that call a function where the server looks for a constant):

* CREATE and ALTER of a VIEW. The server writes them in one form whatever the app wrote, with the login they are for: they are run as that login.
* REPAIR and CHECK of one: the first stands there in the app's own words, of the second only what it called (`SELECT db.function()`; a function that is
  called to any purpose is in the log as the rows it wrote). They change nothing a restore has to bring back, and are passed over.

What is neither, nor one of the kinds known to make only what it says, is run as the login that owns the database it was said in."""
from __future__ import annotations

import re
import struct
import zlib

ZIPPED = 165                            # the event type of a statement of 256 bytes and more
MOST = 1 << 30                          # what a statement may be: the largest packet there is
MAKES = {b"CREATE", b"ALTER", b"DROP", b"RENAME", b"TRUNCATE", b"GRANT", b"REVOKE", b"FLUSH", b"BEGIN", b"COMMIT", b"ROLLBACK", b"SAVEPOINT", b"RELEASE", b"XA"}
LOOKS = {b"REPAIR", b"CHECK", b"ANALYZE", b"OPTIMIZE", b"SELECT"}

_VIEW = re.compile(rb"""(?:CREATE OR REPLACE|CREATE|ALTER) ALGORITHM=\w+ DEFINER=(?:`((?:[^`]|``){1,512})`@`((?:[^`]|``){0,512})`|"((?:[^"]|""){1,512})"@"((?:[^"]|""){0,512})")"""
                   rb""" SQL SECURITY \w+ VIEW """)
# before the first word: space, a comment, or the opening of one that the server reads as part of the statement (its number is a version older than any
# engine of the catalogue; what stands behind another number the server may skip, and nobody here guesses)
_BEFORE = re.compile(rb"\s+|/\*(?:!(?:[34]\d{4}|50[0-6]\d\d)|M?!10\d{4}|M?!)(?!\d)|/\*(?!M?!)(?:[^*]|\*(?!/))*\*/|(?:--\s|#)[^\n]*(?:\n|$)")
_WORD = re.compile(rb"[A-Za-z]+(?![\w$])")
# `SET STATEMENT name=value, ... FOR statement`, with values that cannot hide where they end
_FOR = re.compile(rb"SET\s+STATEMENT\s+\w+\s*=\s*(?:\w+|'[\w ,.:+-]*')(?:\s*,\s*\w+\s*=\s*(?:\w+|'[\w ,.:+-]*'))*\s+FOR\s", re.I)
_SET = re.compile(rb"SET\s+(?:PASSWORD|DEFAULT\s+ROLE)\s", re.I)


def statement(body: bytes, zipped: bool) -> dict:
    """What an event holds of a statement (without the event's head and its checksum): its words, and what it was said in."""
    names, _, more = struct.unpack_from("<BHH", body, 8)
    said, at = body[13:13 + more], 13 + more
    db, text = body[at:at + names], body[at + names + 1:]
    if zipped:
        n = 1 + (text[0] & 7)
        unzip = zlib.decompressobj()
        text = unzip.decompress(text[n:], MOST)
        if not unzip.eof:
            raise ValueError("a statement of the log cannot be read")
    out, i = {"db": db.decode(), "text": text, "mode": 0, "charset": (45, 45)}, 0
    while i < len(said):                                                    # the settings it depends on, each by its number, the first ones in this order
        code, i = said[i], i + 1
        if code == 1:
            out["mode"] = struct.unpack_from("<Q", said, i)[0]
        elif code == 4:
            out["charset"] = struct.unpack_from("<HH", said, i)
        size = {0: 4, 1: 8, 3: 4, 4: 6}.get(code) or (1 + said[i] if code in (5, 6) else None)
        if size is None:
            break
        i += size
    return out


def how(text: bytes) -> tuple[str, str, str]:
    """Who runs it: ("thread", "", ""), ("as", user, host), ("owner", "", "") or, nobody, ("pass", "", "")."""
    if m := _VIEW.match(text):
        q = b"`" if m[1] is not None else b'"'
        user, host = ((m[1] or m[3]).replace(q * 2, q).decode(), (m[2] if m[1] is not None else m[4]).replace(q * 2, q).decode())
        return ("as", user, host) if host else ("owner", "", "")           # a role made it: nobody signs in as one
    for _ in range(2):
        at = 0
        while m := _BEFORE.match(text, at):
            at = m.end()
        word = m[0].upper() if (m := _WORD.match(text, at)) else b""
        if word in LOOKS:
            return "pass", "", ""
        if word in MAKES or _SET.match(text, at):
            return "thread", "", ""
        if not (m := _FOR.match(text, at)):
            break
        text = text[m.end():]
    return "owner", "", ""
