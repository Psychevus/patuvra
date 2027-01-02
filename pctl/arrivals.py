"""Requests that are still on their way, for the two web servers strangers reach: Bridge's front and the intake.

Each request has a thread of its own, and there are about sixty. A client that sends its body one byte at a time keeps one for
as long as it likes, before anybody asked who it is: eighty of them, and nobody else got an answer. A time limit alone does
not end that, eighty more are there when it is over. So those whose body is not all there yet have a few places, and when
these are taken the one that has waited longest is cut off for the next. A request that arrives whole is never in question.

Imports nothing of the platform: the front has no rights to anything else."""
from __future__ import annotations

import contextlib
import socket
import sys
import threading
from http.server import ThreadingHTTPServer

PLACES = 24
BUSY = (b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 34\r\nRetry-After: 1\r\n"
        b"Connection: close\r\n\r\n" b'{"error": "busy; try again now"}\r\n')


class Arrivals:
    def __init__(self, places: int = PLACES):
        self.places, self.lock, self.waiting = places, threading.Lock(), {}

    @contextlib.contextmanager
    def one(self, connection: socket.socket):
        """While its body is read. Cut off, it reads an early end."""
        key = object()
        with self.lock:
            while len(self.waiting) >= self.places:
                oldest = self.waiting.pop(next(iter(self.waiting)))
                with contextlib.suppress(OSError):
                    socket.socket.shutdown(oldest, socket.SHUT_RDWR)          # the socket under a TLS one: no farewell to wait for
            self.waiting[key] = connection
        try:
            yield
        finally:
            with self.lock:
                self.waiting.pop(key, None)

    def body(self, handler, n: int) -> bytes | None:
        """The request's n bytes, or None when they did not come."""
        if not n:
            return b""
        with self.one(handler.connection), contextlib.suppress(OSError, ValueError):
            raw = handler.rfile.read(n)
            return raw if len(raw) == n else None
        return None


class Server(ThreadingHTTPServer):
    """No thread left (the unit's TasksMax): said to the client in one line, not to the journal in twenty. Nor is a client that left before its answer
    was there: a tab that is closed is no fault."""
    daemon_threads = True
    plain = True                                      # False: the bytes on this socket are TLS

    def process_request(self, request, client_address):
        try:
            super().process_request(request, client_address)
        except RuntimeError:
            with contextlib.suppress(OSError):
                request.settimeout(0)
                with contextlib.suppress(OSError):
                    request.recv(65536)               # closed with this unread, the answer would not arrive
                if self.plain:
                    request.sendall(BUSY)
            self.shutdown_request(request)

    def handle_error(self, request, client_address):
        if not isinstance(sys.exception(), ConnectionError):
            super().handle_error(request, client_address)
