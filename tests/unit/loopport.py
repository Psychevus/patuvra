"""A port on loopback for a program that a test starts, kept for it until the test ends.

A test that asks the system for a free port and lets go of it gives it back before its program has it: another test at work
beside it, or any connection that leaves the machine, can be given the same one in between. The program then ends at once, and
the test says that it did not start, or talks to a stranger. Here the port stays taken by a socket that never listens: nobody
else is given it, a connection to it is refused, and a program that sets SO_REUSEADDR for its listener, as servers do, gets it."""
import socket


def kept(at_the_end) -> int:
    """`at_the_end` is the test's addCleanup, or its class's addClassCleanup."""
    s = socket.socket()
    at_the_end(s.close)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    return s.getsockname()[1]
