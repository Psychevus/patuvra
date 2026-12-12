"""The Docker guard (pctl/dockerguard.py): the policy floor and the relay. Real sockets, a fake dockerd."""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import dockerguard as g  # noqa: E402


def create(**hc):
    return {"Image": "x", "HostConfig": hc}


class Floor(unittest.TestCase):
    def setUp(self):
        self.peers = {"plain": {"HostConfig": {"NetworkMode": "bridge"}},
                      "hostnet": {"HostConfig": {"NetworkMode": "host"}},
                      "priv": {"HostConfig": {"Privileged": True}}}
        self.vols = {"data": {"Driver": "local", "Options": None},
                     "evil": {"Driver": "local", "Options": {"type": "none", "o": "bind", "device": "/"}},
                     "nfs": {"Driver": "local", "Options": {"type": "nfs", "o": "addr=192.0.2.4", "device": ":/x"}}}
        self.p = g.Policy(["/run/paas/secrets", "/srv/media"],
                          lambda kind, name: (self.peers if kind == "container" else self.vols).get(name))

    def ok(self, method, path, body=None, query=None):
        self.p.check(method, path, query or {}, body)

    def no(self, method, path, body=None, query=None, why=""):
        with self.assertRaises(g.Denied) as cm:
            self.p.check(method, path, query or {}, body)
        self.assertIn(why, str(cm.exception))

    def test_an_ordinary_app_container_passes(self):
        self.ok("POST", "/containers/create", create(
            NetworkMode="paas.shop.prod", CapDrop=["ALL"], CapAdd=["NET_BIND_SERVICE"], ReadonlyRootfs=True,
            SecurityOpt=["no-new-privileges:true"], Binds=["data:/data", "/run/paas/secrets/p1/k:/run/secrets/k:ro"],
            Mounts=[{"Type": "tmpfs", "Target": "/tmp"}, {"Type": "bind", "Source": "/srv/media", "Target": "/m"}],
            PortBindings={"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "5000"}]}, LogConfig={"Type": "journald"},
            Sysctls={"net.ipv4.ip_unprivileged_port_start": "0"}, Init=True))

    def test_privileges_and_host_namespaces_are_refused(self):
        self.no("POST", "/containers/create", create(Privileged=True), why="privileged")
        for key in g.NS_MODES:
            self.no("POST", "/containers/create", create(**{key: "host"}), why=f"{key}=host")
        self.no("POST", "/containers/create", create(UsernsMode="remap"), why="UsernsMode")
        self.no("POST", "/containers/create", create(CapAdd=["SYS_ADMIN"]), why="SYS_ADMIN")
        self.no("POST", "/containers/create", create(CapAdd=["CAP_SYS_PTRACE"]), why="SYS_PTRACE")
        self.no("POST", "/containers/create", create(CapAdd=["ALL"]), why="ALL")
        self.no("POST", "/containers/create", create(Devices=[{"PathOnHost": "/dev/sda"}]), why="Devices")
        self.no("POST", "/containers/create", create(DeviceRequests=[{"Count": -1}]), why="DeviceRequests")
        self.no("POST", "/containers/create", create(CgroupParent="/"), why="CgroupParent")
        self.no("POST", "/containers/create", create(MaskedPaths=[]), why="unmask")
        self.no("POST", "/containers/create", create(Runtime="kata-unsafe"), why="runtime")
        self.no("POST", "/containers/create", create(Sysctls={"kernel.core_pattern": "|/x"}), why="sysctl")
        self.no("POST", "/containers/create", create(VolumesFrom=["edge"]), why="VolumesFrom")
        self.no("POST", "/containers/create", create(LogConfig={"Type": "syslog"}), why="log driver")
        for opt in ("seccomp=unconfined", "apparmor=unconfined", "label=disable", "systempaths=unconfined",
                    "seccomp={}"):
            self.no("POST", "/containers/create", create(SecurityOpt=[opt]), why="security option")

    def test_host_paths_only_from_the_granted_roots(self):
        for src in ("/", "/etc", "/var/run/docker.sock", "/run/paas", "/run/paas/secrets/../../etc",
                    "/srv/media-other", "/srv//media", "relative/../x"):
            body = create(Binds=[f"{src}:/x"]) if src.startswith("/") else create(Mounts=[{"Type": "bind", "Source": src}])
            self.no("POST", "/containers/create", body, why="may not be mounted")
        self.no("POST", "/containers/create", create(Mounts=[{"Type": "bind", "Source": "/etc", "Target": "/e"}]))
        self.no("POST", "/containers/create",
                create(Mounts=[{"Type": "bind", "Source": "/srv/media", "BindOptions": {"Propagation": "rshared"}}]),
                why="propagation")
        self.no("POST", "/containers/create", create(Mounts=[{"Type": "npipe", "Source": "x"}]), why="mount type")

    def test_volumes_cannot_be_bind_backed_elsewhere(self):
        self.no("POST", "/volumes/create", {"Name": "x", "DriverOpts": {"type": "none", "o": "bind", "device": "/"}},
                why="host path /")
        self.ok("POST", "/volumes/create", {"Name": "x", "DriverOpts": {"type": "none", "o": "bind",
                                                                         "device": "/srv/media/sub"}})
        self.ok("POST", "/volumes/create", {"Name": "x", "DriverOpts": {"type": "tmpfs", "device": "tmpfs", "o": "size=64m"}})
        self.no("POST", "/volumes/create", {"Name": "x", "DriverOpts": {"type": "nfs", "o": "addr=192.0.2.4", "device": ":/"}})
        self.no("POST", "/volumes/create", {"Name": "x", "Driver": "rclone"}, why="driver")
        self.no("POST", "/containers/create", create(Binds=["evil:/x"]), why="host path /")
        self.no("POST", "/containers/create", create(Mounts=[{"Type": "volume", "Source": "nfs", "Target": "/x"}]))
        self.no("POST", "/containers/create", create(Mounts=[{"Type": "volume", "Target": "/x", "VolumeOptions": {
            "DriverConfig": {"Name": "local", "Options": {"type": "none", "o": "bind", "device": "/etc"}}}}]))
        self.ok("POST", "/containers/create", create(Binds=["data:/data", "fresh:/f"]))

    def test_published_ports_bind_loopback_only(self):
        for ip in ("", "0.0.0.0", "::", "10.0.0.5"):
            self.no("POST", "/containers/create", create(PortBindings={"80/tcp": [{"HostIp": ip, "HostPort": "80"}]}),
                    why="published")
        self.no("POST", "/containers/create", create(PublishAllPorts=True))
        self.ok("POST", "/containers/create", create(PortBindings={"5000/tcp": [{"HostIp": "::1", "HostPort": "5000"}]}))

    def test_joining_another_container_is_checked_against_it(self):
        self.ok("POST", "/containers/create", create(NetworkMode="container:plain"))
        self.no("POST", "/containers/create", create(NetworkMode="container:hostnet"), why="host namespaces")
        self.no("POST", "/containers/create", create(PidMode="container:priv"), why="privileges")
        self.no("POST", "/containers/create", create(IpcMode="container:nobody"), why="unknown")

    def test_endpoints_off_the_list_are_refused(self):
        self.no("POST", "/plugins/pull", {}, why="plugins")
        self.no("POST", "/swarm/init", {}, why="swarm")
        self.no("POST", "/services/create", {}, why="services")
        self.no("POST", "/session", None, why="session")
        self.no("POST", "/grpc", None, why="grpc")
        self.no("POST", "/containers/x/copy", None, why="not on the guard's list")
        self.no("POST", "/containers/x/start", {"Privileged": True}, why="host configuration")
        self.no("POST", "/containers/x/update", {"Devices": [{}]}, why="Devices")
        self.no("POST", "/containers/x/exec", {"Privileged": True, "Cmd": ["sh"]}, why="privileged exec")
        self.no("POST", "/networks/create", {"Name": "n", "Driver": "macvlan"}, why="driver")
        self.no("POST", "/build", None, {"networkmode": ["host"]}, why="host network")
        self.no("GET", "/containers/x/attach/ws", None, why="not on the guard's list")
        self.ok("GET", "/containers/json")
        self.ok("GET", "/plugins")
        self.ok("GET", "/plugins/paas-svc-gone/json")    # `docker inspect NAME` of a missing container asks plugins last
        self.no("POST", "/plugins/x/enable", None, why="plugins")
        self.no("GET", "/plugins/x/privileges", None, why="not on the guard's list")
        self.ok("POST", "/containers/x/start", None)
        self.ok("POST", "/containers/x/exec", {"Cmd": ["sh"], "User": "0"})
        self.ok("POST", "/images/create", None, {"fromImage": ["busybox"]})
        self.ok("DELETE", "/containers/abc", None)
        self.ok("PUT", "/containers/abc/archive", None)

    def test_paths_and_versions(self):
        self.assertEqual(g.split_target("/v1.47/containers/create?name=a")[0], "/containers/create")
        self.assertEqual(g.split_target("/containers/json")[0], "/containers/json")
        for bad in ("/v1.24/containers/create", "/v1.39/info", "/containers/../plugins/pull", "/containers//create",
                    "/containers/%2e%2e/plugins"):
            with self.assertRaises(g.Denied):
                path, _, _ = g.split_target(bad)
                if ".." in path:
                    raise g.Denied("..")

    def test_host_roots_come_from_platform_toml(self):
        p = g.Policy.for_host({"platform": {"run_dir": "/run/paas"},
                               "host_dirs": {"media": {"path": "/srv/media", "grants": ["a/prod:rw"]},
                                             "bad": {"path": "/"}}})
        self.assertIn("/run/paas/secrets", p.bind_roots)
        self.assertIn("/srv/media", p.bind_roots)
        self.assertIn("/run/paas-edge", p.bind_roots)
        self.assertNotIn("/", p.bind_roots)
        self.assertFalse(p.allowed_path("/run/paas"))


class FakeDocker:
    """A unix socket that records what reaches it and answers 200 with a JSON body (or echoes an upgraded stream)."""

    def __init__(self, path):
        self.path, self.seen = path, []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(16)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        data = b""
        c.settimeout(2)
        try:
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    break
                data += chunk
                if b"Upgrade: tcp" in data and b"\r\n\r\n" in data:
                    self.seen.append(data)
                    c.sendall(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                    while True:
                        x = c.recv(65536)
                        if not x:
                            return
                        c.sendall(x.upper())
                if data.endswith(b"\r\n\r\n") and b"Content-Length" not in data and b"chunked" not in data:
                    break
                if b"0\r\n\r\n" in data and b"chunked" in data:
                    break
                head, _, body = data.partition(b"\r\n\r\n")
                if b"Content-Length:" in head:
                    n = int(head.split(b"Content-Length:")[1].split(b"\r\n")[0])
                    if len(body) >= n:
                        time.sleep(0.2)             # anything smuggled behind the body would arrive now
                        with self.quiet():
                            more = c.recv(65536)
                            data += more
                        break
        except (socket.timeout, OSError):
            pass
        self.seen.append(data)
        body = json.dumps({"Id": "abc"}).encode()
        try:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                      str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        except OSError:
            pass
        c.close()

    class quiet:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return True


class Relay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.up = FakeDocker(os.path.join(self.tmp, "docker.sock"))
        self.gpath = os.path.join(self.tmp, "guard.sock")
        state = Path(self.tmp)
        started = threading.Event()
        threading.Thread(target=g.serve, kwargs=dict(log=lambda m: None,
            path=self.gpath, upstream=self.up.path, state_dir=state, ready=lambda guard: started.set(),
            policy_factory=lambda inspect: g.Policy(["/run/paas/secrets"], inspect)), daemon=True).start()
        started.wait(5)
        self.state = state

    def send(self, raw: bytes, read=True) -> bytes:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(self.gpath)
        s.sendall(raw)
        out = b""
        if read:
            try:
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    out += chunk
            except socket.timeout:
                pass
        s.close()
        return out

    def post(self, path, obj, extra=b""):
        body = json.dumps(obj).encode()
        return self.send(f"POST {path} HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\n"
                         f"Content-Length: {len(body)}\r\n\r\n".encode() + body + extra)

    def test_allowed_request_is_relayed_with_connection_close(self):
        out = self.post("/v1.47/containers/create", create(Binds=["data:/d"]))
        self.assertIn(b"200 OK", out)
        posts = [x for x in self.up.seen if x.startswith(b"POST")]
        self.assertEqual(len(posts), 1)
        self.assertIn(b"Connection: close", posts[0])
        self.assertTrue(any(x.startswith(b"GET /volumes/data") for x in self.up.seen))     # the named volume was looked at

    def test_refused_request_never_reaches_docker_and_is_counted(self):
        out = self.post("/v1.47/containers/create", create(Privileged=True))
        self.assertIn(b"403 Forbidden", out)
        self.assertIn(b"privileged", out)
        self.assertEqual(self.up.seen, [])
        st = g.stats(self.state)
        self.assertEqual(st["refused_total"], 1)
        f = g.findings(self.state, True)
        self.assertEqual(f[0]["severity"], "high")

    def test_routine_probes_are_refused_without_an_alarm(self):
        """Compose dials BuildKit's gRPC endpoint on every command; HTTP/2 prior knowledge may follow (gate r1)."""
        out = self.send(b"POST /v1.47/grpc HTTP/1.1\r\nHost: d\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n")
        self.assertIn(b"403 Forbidden", out)
        self.assertIn(b"400 Bad Request", self.send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
        self.assertIn(b"403 Forbidden", self.post("/v1.47/session", {}))
        self.assertEqual(self.up.seen, [])
        self.assertEqual(g.stats(self.state)["refused_total"], 0)
        self.assertEqual(g.findings(self.state, True), [])
        self.assertIn(b"403", self.post("/v1.47/plugins/pull", {}))     # anything else is still an alarm
        self.assertEqual(g.stats(self.state)["refused_total"], 1)

    def test_nothing_rides_behind_a_checked_request(self):
        smuggled = (b"POST /v1.47/containers/create HTTP/1.1\r\nHost: d\r\nContent-Length: 40\r\n\r\n"
                    b'{"HostConfig":{"Privileged":true}}      ')
        out = self.post("/v1.47/containers/create", create(), extra=smuggled)
        self.assertIn(b"200 OK", out)
        time.sleep(0.4)
        posts = [x for x in self.up.seen if x.startswith(b"POST")]
        self.assertEqual(len(posts), 1)
        self.assertNotIn(b"Privileged", posts[0])

    def test_chunked_bodies_are_inspected_too(self):
        body = json.dumps(create(Privileged=True)).encode()
        raw = (b"POST /containers/create HTTP/1.1\r\nHost: d\r\nTransfer-Encoding: chunked\r\n\r\n" +
               f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
        self.assertIn(b"403", self.send(raw))
        self.assertEqual(self.up.seen, [])

    def test_ambiguous_framing_is_refused(self):
        raw = (b"POST /containers/create HTTP/1.1\r\nHost: d\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"{}")
        self.assertIn(b"403", self.send(raw))
        raw = b"POST /containers/create HTTP/1.1\r\nHost: d\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}"
        self.assertIn(b"403", self.send(raw))
        raw = b"POST /containers/create HTTP/1.1\r\nHost: d\r\nContent-Length: 9\r\n\r\nnot json!"
        self.assertIn(b"403", self.send(raw))
        self.assertIn(b"400", self.send(b"GARBAGE\r\n\r\n"))
        self.assertIn(b"400", self.send(b"GET /v1.20/info HTTP/1.1\r\nHost: d\r\n\r\n"))
        self.assertEqual(self.up.seen, [])

    def test_upgraded_streams_are_relayed_both_ways(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(self.gpath)
        s.sendall(b"POST /v1.47/containers/abc/attach?stream=1 HTTP/1.1\r\nHost: d\r\nConnection: Upgrade\r\n"
                  b"Upgrade: tcp\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1024)
        self.assertIn(b"101", head)
        s.sendall(b"hello")
        got = b""
        while len(got) < 5:
            got += s.recv(1024)
        self.assertEqual(got, b"HELLO")
        s.close()


if __name__ == "__main__":
    unittest.main()
