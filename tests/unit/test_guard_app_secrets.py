"""R11-58 (R4-1's residual): the console's broker, taken over, read any app's secret values through the Docker
guard: an exec in the app's container (`cat /run/secrets/...`, `env`), a copy out of it, its logs, a commit, a new
container mounting the rendered secrets of another app, or the inspect of an app that takes its secrets as
environment variables. The guard now knows who connects (SO_PEERCRED): root's pctl as before; any other client does
not reach into an app's container, cannot mount the secrets, and sees an app's environment values hidden."""
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import dockerguard as g  # noqa: E402
from test_dockerguard import FakeDocker, not_here  # noqa: E402

BROKER = 996
APP = {"Id": "a" * 64, "Config": {"Labels": {"paas.app": "shop", "paas.env": "prod"},
                                  "Env": ["PATH=/usr/bin", "STRIPE_KEY=sk_live_canary"]},
       "HostConfig": {}, "Mounts": [{"Type": "bind", "Source": "/run/paas/secrets/shop-prod-0123456789ab",
                                     "Destination": "/run/secrets"}]}
SERVICE = {"Id": "b" * 64, "Config": {"Labels": {"paas.stateful": "postgres"}, "Env": ["POSTGRES_PASSWORD_FILE=/x"]},
           "HostConfig": {}, "Mounts": []}


def policy(uid):
    p = g.Policy(["/run/paas/secrets"], lambda kind, name: {"shop": APP, "db": SERVICE}.get(name))
    if not hasattr(p, "peer_uid"):
        raise AssertionError("the guard does not know who connects: the broker reaches into every app (R11-58)")
    p.peer_uid = uid
    p.lstat = not_here
    return p


class NotIntoAnApp(unittest.TestCase):
    def refused(self, uid, method, path, query=None, body=None):
        with self.assertRaises(g.Denied) as cm:
            policy(uid).check(method, path, query or {}, body)
        return str(cm.exception)

    def test_the_broker_does_not_exec_copy_export_log_or_commit_an_apps_container(self):
        for method, path, query, body in (("POST", "/containers/shop/exec", {}, {"Cmd": ["cat", "/run/secrets/KEY"]}),
                                          ("GET", "/containers/shop/archive", {"path": ["/run/secrets"]}, None),
                                          ("HEAD", "/containers/shop/archive", {"path": ["/"]}, None),
                                          ("PUT", "/containers/shop/archive", {"path": ["/tmp"]}, None),
                                          ("GET", "/containers/shop/export", {}, None),
                                          ("GET", "/containers/shop/logs", {}, None),
                                          ("POST", "/containers/shop/attach", {}, None),
                                          ("POST", "/commit", {"container": ["shop"]}, None)):
            with self.subTest(path=path):
                self.assertIn("R11-58", self.refused(BROKER, method, path, query, body))

    def test_nor_does_a_client_whose_uid_could_not_be_read(self):
        self.assertIn("R11-58", self.refused(None, "POST", "/containers/shop/exec", body={"Cmd": ["env"]}))

    def test_root_still_does_and_the_broker_still_reads_a_service(self):
        policy(0).check("POST", "/containers/shop/exec", {}, {"Cmd": ["true"]})
        policy(0).check("GET", "/containers/shop/archive", {"path": ["/"]}, None)
        policy(BROKER).check("POST", "/containers/db/exec", {}, {"Cmd": ["psql", "-c", "select 1"]})
        policy(BROKER).check("GET", "/containers/shop/json", {}, None)       # inspect: answered, values hidden

    def test_the_broker_cannot_mount_an_apps_secrets(self):
        body = {"Image": "alpine", "HostConfig": {"Binds": ["/run/paas/secrets/shop-prod-0123456789ab:/s:ro"]}}
        with mock.patch.object(g.Policy, "_no_links", lambda self, p: True):
            self.assertIn("R11-58", self.refused(BROKER, "POST", "/containers/create", body=body))
            policy(0).check("POST", "/containers/create", {}, body)

    def test_an_apps_environment_values_are_hidden_from_the_broker(self):
        if not hasattr(g, "redact_inspect"):
            self.fail("R11-58")
        out = g.redact_inspect(policy(BROKER), json.loads(json.dumps(APP)))
        self.assertEqual(out["Config"]["Env"], ["PATH=" + g.HIDDEN, "STRIPE_KEY=" + g.HIDDEN])
        svc = g.redact_inspect(policy(BROKER), json.loads(json.dumps(SERVICE)))
        self.assertEqual(svc["Config"]["Env"], SERVICE["Config"]["Env"])


class Relayed(unittest.TestCase):
    """Through the guard's socket: the peer's uid decides."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.up = FakeDocker(os.path.join(self.tmp, "docker.sock"))
        self.gpath = os.path.join(self.tmp, "guard.sock")
        started = threading.Event()
        threading.Thread(target=g.serve, kwargs=dict(
            log=lambda m: None, path=self.gpath, upstream=self.up.path, state_dir=Path(self.tmp),
            ready=lambda guard: started.set(),
            policy_factory=lambda inspect: g.Policy(["/run/paas/secrets"], inspect)), daemon=True).start()
        started.wait(5)

    def get(self, path):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(self.gpath)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: docker\r\n\r\n".encode())
        out = b""
        try:
            while chunk := s.recv(65536):
                out += chunk
        except socket.timeout:
            pass
        s.close()
        return out

    def test_inspect_as_the_broker_hides_the_values_as_root_shows_them(self):
        if not hasattr(g, "peer_uid"):
            self.fail("R11-58")
        self.up.answer = APP
        with mock.patch.object(g, "peer_uid", lambda sock: BROKER):
            out = self.get("/v1.47/containers/shop/json")
        self.assertIn(b"200", out.split(b"\r\n")[0])
        self.assertNotIn(b"sk_live_canary", out)
        self.assertIn(b"STRIPE_KEY=", out)
        body = out.partition(b"\r\n\r\n")[2]
        self.assertEqual(json.loads(body)["Id"], "a" * 64)
        with mock.patch.object(g, "peer_uid", lambda sock: 0):
            self.assertIn(b"sk_live_canary", self.get("/v1.47/containers/shop/json"))

    def test_an_exec_as_the_broker_never_reaches_dockerd(self):
        if not hasattr(g, "peer_uid"):
            self.fail("R11-58")
        self.up.answer = APP                         # the guard's own inspect of the target
        body = json.dumps({"Cmd": ["env"]}).encode()
        with mock.patch.object(g, "peer_uid", lambda sock: BROKER):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(self.gpath)
            s.sendall(b"POST /v1.47/containers/shop/exec HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\n"
                      b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            out = b""
            try:
                while chunk := s.recv(65536):
                    out += chunk
            except socket.timeout:
                pass
            s.close()
        self.assertIn(b"403", out.split(b"\r\n")[0])
        self.assertFalse(any(b"/exec" in x for x in self.up.seen), "the exec reached dockerd")


if __name__ == "__main__":
    unittest.main()
