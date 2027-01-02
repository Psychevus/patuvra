"""The Docker guard (pctl/dockerguard.py): the policy floor and the relay. Real sockets, a fake dockerd."""
import contextlib
import ctypes
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import dockerguard as g  # noqa: E402


def create(**hc):
    return {"Image": "x", "HostConfig": hc}


def not_here(path):
    """Whether this machine has the platform's own directories is nothing to these tests: an ordinary user may not look into them."""
    if path.startswith("/run/paas"):
        raise FileNotFoundError(path)
    return os.lstat(path)


class Floor(unittest.TestCase):
    def setUp(self):
        self.peers = {"plain": {"HostConfig": {"NetworkMode": "bridge"}},
                      "hostnet": {"HostConfig": {"NetworkMode": "host"}},
                      "priv": {"HostConfig": {"Privileged": True}}}
        for i, c in enumerate(self.peers.values()):
            c["Id"] = f"{i + 1:x}" * 64
        self.vols = {"data": {"Driver": "local", "Options": None},
                     "evil": {"Driver": "local", "Options": {"type": "none", "o": "bind", "device": "/"}},
                     "nfs": {"Driver": "local", "Options": {"type": "nfs", "o": "addr=192.0.2.4", "device": ":/x"}}}
        self.p = g.Policy(["/run/paas/secrets", "/srv/media"],
                          lambda kind, name: (self.peers if kind == "container" else self.vols).get(name))
        self.p.lstat = not_here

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

    def test_docker_update_passes_as_the_command_sends_it(self):
        """`docker update --memory 384m x` of Docker 29.10: every field is named, whatever was asked for."""
        said = {"CpuShares": 0, "Memory": 402653184, "NanoCpus": 0, "CgroupParent": "", "BlkioWeight": 0, "BlkioWeightDevice": None,
                "BlkioDeviceReadBps": None, "BlkioDeviceWriteBps": None, "BlkioDeviceReadIOps": None, "BlkioDeviceWriteIOps": None,
                "CpuPeriod": 0, "CpuQuota": 0, "CpuRealtimePeriod": 0, "CpuRealtimeRuntime": 0, "CpusetCpus": "", "CpusetMems": "", "Devices": None,
                "DeviceCgroupRules": None, "DeviceRequests": None, "MemoryReservation": 0, "MemorySwap": 402653184, "MemorySwappiness": None,
                "OomKillDisable": None, "PidsLimit": None, "Ulimits": None, "CpuCount": 0, "CpuPercent": 0, "IOMaximumIOps": 0,
                "IOMaximumBandwidth": 0, "RestartPolicy": {"Name": "", "MaximumRetryCount": 0}}
        sent = self.p.check("POST", "/containers/x/update", {}, said)
        self.assertEqual((sent["Memory"], sent["MemorySwap"], sent["RestartPolicy"]["Name"]), (402653184, 402653184, ""))
        self.assertEqual([k for k in ("Devices", "DeviceRequests", "DeviceCgroupRules", "CgroupParent") if k in sent], [])

    def test_endpoints_off_the_list_are_refused(self):
        self.no("POST", "/plugins/pull", {}, why="plugins")
        self.no("POST", "/swarm/init", {}, why="swarm")
        self.no("POST", "/services/create", {}, why="services")
        self.no("POST", "/session", None, why="session")
        self.no("POST", "/grpc", None, why="grpc")
        self.no("POST", "/containers/x/copy", None, why="not on the guard's list")
        self.no("POST", "/containers/x/start", {"Privileged": True}, why="host configuration")
        for k, v in {"Devices": [{}], "DeviceRequests": [{"Count": -1}], "DeviceCgroupRules": ["a *:* rwm"], "CgroupParent": "/"}.items():
            self.no("POST", "/containers/x/update", {k: v}, why=f"update of {k}")
        self.no("POST", "/containers/x/exec", {"Privileged": True, "Cmd": ["sh"]}, why="privileged exec")
        self.no("POST", "/networks/create", {"Name": "n", "Driver": "macvlan"}, why="driver")
        self.no("POST", "/build", None, {"networkmode": ["host"]}, why="host network")
        self.no("GET", "/containers/x/attach/ws", None, why="not on the guard's list")
        self.ok("GET", "/containers/json")
        self.ok("GET", "/plugins")
        self.ok("GET", "/plugins/paas-svc-gone/json")    # `docker inspect NAME` of a missing container asks plugins last
        self.no("POST", "/plugins/x/enable", None, why="plugins")
        self.no("GET", "/plugins/x/privileges", None, why="not on the guard's list")
        with self.assertRaises(g.Denied) as cm:                 # a target that does not exist is not forwarded by name:
            self.ok("POST", "/containers/x/start", None)         # one could be created under it meanwhile (R8-3)
        self.assertEqual(cm.exception.status, 404)
        self.ok("POST", "/containers/plain/start", None)
        self.assertEqual(self.p.pinned, "1" * 64)
        self.ok("POST", "/containers/plain/exec", {"Cmd": ["sh"], "User": "0"})
        self.ok("POST", "/images/create", None, {"fromImage": ["busybox"]})
        self.ok("DELETE", "/containers/abc", None)
        self.ok("PUT", "/containers/plain/archive", None)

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
        p.lstat = not_here
        self.assertIn("/run/paas/secrets", p.bind_roots)
        self.assertIn("/run/paas/svc", p.bind_roots)      # managed services' rendered files (Supabase stacks)
        self.assertTrue(p.allowed_path("/run/paas/svc/main/gw"))
        self.assertIn("/srv/media", p.bind_roots)
        self.assertIn("/run/paas-edge", p.bind_roots)
        self.assertNotIn("/", p.bind_roots)
        self.assertFalse(p.allowed_path("/run/paas"))


class FakeDocker:
    """A unix socket that records what reaches it and answers 200 with a JSON body (or echoes an upgraded stream)."""

    def __init__(self, path):
        self.path, self.seen = path, []
        self.answer, self.status = {"Id": "a" * 64}, b"200 OK"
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
            threading.Thread(target=self.whole, args=(c,), daemon=True).start()

    def whole(self, c):
        with c:
            self.one(c)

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
        body = json.dumps(self.answer).encode()
        try:
            c.sendall(b"HTTP/1.1 " + self.status + b"\r\nContent-Type: application/json\r\nContent-Length: " +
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
        self.addCleanup(s.close)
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

    def test_dockerd_receives_the_checked_body_not_the_clients(self):
        out = self.post("/v1.47/containers/create", {"image": "x", "hostconfig": {"readonlyrootfs": True}})
        self.assertIn(b"200 OK", out)
        posts = [x for x in self.up.seen if x.startswith(b"POST")]
        self.assertEqual(posts[0].partition(b"\r\n\r\n")[2], b'{"Image":"x","HostConfig":{"ReadonlyRootfs":true}}')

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

    def test_a_container_that_has_just_gone_is_no_alarm_and_is_answered(self):
        """`docker start` of a copy that a deploy had just taken away: no answer at all ("EOF"), and the doctor said "high:
        something asked Docker for more than the platform's policy allows" for a day (seen after an upgrade from 0.25.0)."""
        self.up.status = b"404 Not Found"
        for path, body in (("start", None), ("exec", {"Cmd": ["true"]}), ("attach", None)):
            with self.subTest(path):
                out = self.post(f"/v1.47/containers/gone/{path}", body)
                self.assertIn(b"404 Not Found\r\n", out)
                self.assertIn(b"no such container: gone", json.loads(out.partition(b"\r\n\r\n")[2])["message"].encode())
        self.up.status = b"500 Internal Server Error"              # dockerd is there and cannot say
        self.assertIn(b"503 Service Unavailable\r\n", self.post("/v1.47/containers/web/start", None))
        self.assertIn(b"503 Service Unavailable\r\n", self.post("/v1.47/containers/create", create(Binds=["data:/d"])))
        self.assertFalse([x for x in self.up.seen if not x.startswith(b"GET /containers/") and not x.startswith(b"GET /volumes/")])
        self.assertEqual((g.stats(self.state)["refused_total"], g.findings(self.state, True)), (0, []))

    def test_what_an_older_guard_wrote_down_of_a_container_that_was_gone_is_no_alarm(self):
        rec = g.recorder(self.state)
        rec("POST", "/containers/x/start", "POST /containers/x/start: no container 'x'")
        rec("POST", "/containers/x/exec", "POST /containers/x/exec: container 'x' could not be checked")
        self.assertEqual(g.findings(self.state, True), [])
        rec("POST", "/containers/x/exec", "privileged exec is refused")
        self.assertIn("1 request", g.findings(self.state, True)[0]["title"])

    def test_a_client_that_was_killed_is_no_alarm(self):
        """A `docker` command that was killed or timed out: the doctor said "high: something asked Docker for more than the
        platform's policy allows"."""
        def cut(raw):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(self.gpath)
                s.sendall(raw)
                s.shutdown(socket.SHUT_WR)
                return s.recv(65536)
        head = b"POST /v1.47/containers/create HTTP/1.1\r\nHost: d\r\n"
        for raw in (b"", head, head + b"Content-Length: 40\r\n\r\n{", head + b"Transfer-Encoding: chunked\r\n\r\n5\r\nab"):
            with self.subTest(raw):
                self.assertIn(b"ended before the request did", cut(raw))
        self.assertEqual((self.up.seen, g.stats(self.state)["refused_total"], g.findings(self.state, True)), ([], 0, []))
        with contextlib.suppress(OSError):                                              # it hangs up on the rest
            self.send(b"GET /v1.47/info HTTP/1.1\r\nX: " + b"a" * (g.MAX_HEADER + 70000))
        self.assertEqual(g.stats(self.state)["refused_total"], 1)                       # one that is too long still is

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

    def test_a_connection_that_ended_never_touches_the_next_one(self):
        """Seen once in the 0.26 lab: a rollback failed on "error during connect: ... EOF". The thread that watches the client
        was still on its way to shutdown() when both sockets were closed, and the next connection had their numbers."""
        libc, began = ctypes.CDLL(None), threading.Event()

        class Preempted(socket.socket):
            def shutdown(self, how):                 # as the C code does when it loses the CPU after it read the number
                fd = self.fileno()
                began.set()
                time.sleep(0.2)
                libc.shutdown(fd, how)
        a, dockerd = socket.socketpair()
        up = Preempted(fileno=a.detach())
        client, cli = socket.socketpair()
        dockerd.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        dockerd.close()
        g._pipe_down(up, client)
        self.assertTrue(began.wait(5))
        up.close()                                   # Guard.handle, as soon as the answer is through
        client.close()
        later = [socket.socketpair() for _ in range(4)]
        self.addCleanup(lambda: [s.close() for pair in later for s in pair] + [cli.close()])
        time.sleep(0.4)
        for one, other in later:
            one.sendall(b"answer")
            self.assertEqual(other.recv(16), b"answer")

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

    def test_how_a_command_ended_is_told_only_of_one_whose_output_came_through(self):
        """The guard was started anew in the middle of a dump (needrestart does that after each update of libc). dockerd said that pg_dump still ran,
        `docker exec` ended with 0, and half a dump was the night's backup (R14-331)."""
        mine, other = "a" * 64, "b" * 64
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(self.gpath)
        s.sendall(f"POST /v1.47/exec/{mine}/start HTTP/1.1\r\nHost: d\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n".encode())
        self.assertIn(b"101", s.recv(1024))
        s.close()
        self.assertIn(b"200 OK", self.send(f"GET /v1.47/exec/{mine}/json HTTP/1.1\r\nHost: d\r\n\r\n".encode()))
        out = self.send(f"GET /v1.47/exec/{other}/json HTTP/1.1\r\nHost: d\r\n\r\n".encode())
        self.assertTrue(out.startswith(b"HTTP/1.1 410 "), out)
        self.assertIn(b"was cut off", out)
        self.assertFalse([x for x in self.up.seen if other.encode() in x])
        self.assertEqual(g.stats(self.state)["refused_total"], 0, "no alarm: nobody asked for anything")

    def test_it_remembers_the_last_ones_only(self):
        guard = g.Guard(lambda inspect: None)
        for i in range(5000):
            self.assertFalse(guard.cut_off(f"/exec/{i}/start"))
        self.assertEqual((len(guard.execs), guard.cut_off("/exec/4999/json"), guard.cut_off("/exec/3/json")), (4096, False, True))
        self.assertFalse(guard.cut_off("/containers/abc/json"))


class LongCommands(unittest.TestCase):
    """What `docker exec` says comes through the guard for as long as the command runs. Up to 0.26 that was an hour: a dump that took longer was cut off
    there, `docker exec` ended with 0, and every night's backup of a large database was half a dump (R14-331)."""

    def setUp(self):
        look = mock.patch.object(g, "RECHECK", 0.05)
        look.start()
        self.addCleanup(look.stop)
        (client, self.cli), (up, self.dockerd) = socket.socketpair(), socket.socketpair()
        self.addCleanup(lambda: [s.close() for s in (client, self.cli, up, self.dockerd)])
        self.cli.settimeout(10)
        self.dockerd.settimeout(10)
        self.relay = threading.Thread(target=g._pipe_both, args=(client, up), daemon=True)
        self.relay.start()

    def test_to_the_end(self):
        self.cli.shutdown(socket.SHUT_WR)                 # as `docker exec` does at once: it has nothing to send
        self.assertEqual(self.dockerd.recv(9), b"")
        for piece in (b"one ", b"two ", b"three"):
            time.sleep(0.2)                                # four looks
            self.dockerd.sendall(piece)
        self.dockerd.shutdown(socket.SHUT_RDWR)
        self.relay.join(10)
        self.assertEqual((self.relay.is_alive(), self.cli.recv(99)), (False, b"one two three"))

    def test_nobody_is_left_who_reads(self):
        self.cli.close()                                   # `docker exec` was killed, and the command says nothing for hours
        self.relay.join(10)
        self.assertEqual((self.relay.is_alive(), self.dockerd.recv(9)), (False, b""), "it holds one of the guard's connections")


class NewLibraries(unittest.TestCase):
    """The system's updates start none of the platform's services anew (R14-330), so the guard, which a server in use never leaves idle, does it."""

    def test_what_counts(self):
        line = "7f00-7f01 r-xp 00000000 08:01 42                         "
        with tempfile.TemporaryDirectory() as d:
            for path, old in (("/usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)", True), ("/usr/bin/python3.12 (deleted)", True), ("/usr/lib/libc.so.6", False),
                              ("/dev/shm/x (deleted)", False), ("/usr/lib/locale/locale-archive (deleted)", False), ("", False)):
                Path(d, "maps").write_text(f"{line}/usr/lib/libm.so.6\n{line}{path}\n")
                self.assertEqual(g.outdated(f"{d}/maps"), old, path)
            self.assertFalse(g.outdated(f"{d}/none"))
        self.assertFalse(g.outdated())

    RUN = ("import os, socket, sys\nsys.path.insert(0, sys.argv[1])\nimport dockerguard as g\n"
           "srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\nsrv.bind(sys.argv[2] + '/s')\nsrv.listen(8)\nos.dup2(srv.fileno(), 3)\n"
           "os.environ.update(LISTEN_FDS='1', LISTEN_PID=str(os.getpid()))\n"
           "g.RENEW, g.LOOK, g.outdated = -1, -1, lambda: os.path.exists(sys.argv[2] + '/new')\nprint('up', flush=True)\n"
           "os._exit(g.serve(upstream=sys.argv[2] + '/none', state_dir=g.Path(sys.argv[2])))\n")

    def test_it_leaves_in_a_quiet_second(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.Popen([sys.executable, "-c", self.RUN, str(Path(g.__file__).parent), d], stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
            self.addCleanup(p.stdout.close)
            self.addCleanup(p.wait, 10)
            self.addCleanup(p.kill)
            self.assertEqual(p.stdout.readline(), b"up\n")
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(c.close)
            c.connect(f"{d}/s")
            time.sleep(1.2)
            Path(d, "new").touch()
            with self.assertRaises(subprocess.TimeoutExpired):          # something is on its way
                p.wait(1.6)
            c.close()
            self.assertEqual(p.wait(10), 0)


if __name__ == "__main__":
    unittest.main()


class Audit019(unittest.TestCase):
    """0.19 audit: findings reproduced against dockerd 29.9.3 (tests/realistic/docker_guard_e2e.py), kept here."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "root").mkdir()
        self.containers = {
            "app": {"HostConfig": {"NetworkMode": "paas.a.p", "CgroupnsMode": "host"},
                    "Mounts": [{"Type": "bind", "Source": str(self.tmp / "root")}, {"Type": "volume", "Name": "data"}]},
            "outside": {"HostConfig": {"Privileged": True}, "Mounts": []},
            "sock": {"HostConfig": {}, "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock"}]},
            "evilvol": {"HostConfig": {}, "Mounts": [{"Type": "volume", "Name": "evil"}]},
            "unconfined": {"HostConfig": {"SecurityOpt": ["seccomp=unconfined"]}, "Mounts": []}}
        self.vols = {"data": {"Driver": "local"}, "evil": {"Driver": "local", "Options": {"type": "none", "o": "bind",
                                                                                          "device": "/"}}}
        for i, c in enumerate(self.containers.values()):
            c["Id"] = f"{i:x}" * 64
        self.p = g.Policy([str(self.tmp / "root")], self.inspect)

    def inspect(self, kind, name):
        if name == "flaky":
            return g.UNCHECKED
        return (self.containers if kind == "container" else self.vols).get(name)

    def test_the_network_of_a_container_whose_cgroup_namespace_is_dockerds_own_default(self):
        """On cgroup v1 dockerd gives every container the host's. The base backup of MariaDB, beside the engine in its network, was refused there."""
        self.containers["pid"] = {"Id": "e" * 64, "HostConfig": {"PidMode": "host"}, "Mounts": []}
        self.p.check("POST", "/containers/create", {}, {"Image": "x", "HostConfig": {"NetworkMode": "container:app"}})
        for name in ("outside", "pid", "gone"):
            with self.assertRaises(g.Denied, msg=name):
                self.p.check("POST", "/containers/create", {}, {"Image": "x", "HostConfig": {"NetworkMode": f"container:{name}"}})

    def test_keys_are_read_the_way_dockerd_reads_them(self):
        for hc in ({"privileged": True}, {"PRIVILEGED": True}, {"binds": ["/:/h"]}, {"usernsmode": "host"},
                   {"Mounts": [{"type": "bind", "source": "/"}]}, {"capadd": ["SYS_ADMIN"]}):
            with self.assertRaises(g.Denied, msg=hc):
                self.p.check("POST", "/containers/create", {}, {"Image": "x", "hostconfig": hc})
        with self.assertRaises(g.Denied):        # two spellings of one field: refused, whichever dockerd would take
            self.p.check("POST", "/containers/create", {}, {"Image": "x", "HostConfig": {}, "hostConfig": {}})
        with self.assertRaises(g.Denied):        # Go folds some non-ASCII letters onto ASCII ones (U+017F onto s)
            self.p.check("POST", "/containers/create", {}, {"Image": "x", "Hoſtconfig": {"Privileged": True}})
        with self.assertRaises(g.Denied):        # a field the guard does not know, with a value: not passed unchecked
            self.p.check("POST", "/containers/create", {}, {"Image": "x", "HostConfig": {"NewThing": "x"}})
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/containers/x/exec", {}, {"privileged": True, "cmd": ["sh"]})
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/containers/create", {}, ["not", "an", "object"])
        out = self.p.check("POST", "/containers/create", {}, {"image": "x", "hostconfig": {"readonlyrootfs": True,
                                                                                          "NewEmpty": None},
                                                             "Labels": {"lower.case": "kept"}})
        self.assertEqual(out, {"Image": "x", "HostConfig": {"ReadonlyRootfs": True}, "Labels": {"lower.case": "kept"}})

    def test_existing_containers_are_held_to_the_floor(self):
        self.p.check("POST", "/containers/app/start", {}, None)
        self.p.check("POST", "/containers/app/exec", {}, {"Cmd": ["true"]})
        self.p.check("GET", "/containers/app/archive", {}, None)
        with self.assertRaisesRegex(g.Denied, "no such container"):          # not forwarded by name (R8-3)
            self.p.check("POST", "/containers/missing/start", {}, None)
        for name in ("outside", "sock", "evilvol", "unconfined", "flaky"):
            for method, path in (("POST", f"/containers/{name}/start"), ("POST", f"/containers/{name}/exec"),
                                 ("POST", f"/containers/{name}/attach"), ("PUT", f"/containers/{name}/archive"),
                                 ("GET", f"/containers/{name}/archive"), ("GET", f"/containers/{name}/export"),
                                 ("HEAD", f"/containers/{name}/archive"), ("POST", f"/containers/{name}/restart")):
                with self.assertRaises(g.Denied, msg=(name, method, path)):
                    self.p.check(method, path, {}, {"Cmd": ["true"]} if path.endswith("exec") else None)
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/commit", {"container": ["outside"]}, None)

    def test_a_symlink_under_an_allowed_root_is_not_followed(self):
        os.symlink("/", self.tmp / "root" / "up")
        (self.tmp / "root" / "real").mkdir()
        os.symlink(self.tmp / "root" / "real", self.tmp / "root" / "alias")
        self.assertTrue(self.p.allowed_path(str(self.tmp / "root" / "real")))
        self.assertTrue(self.p.allowed_path(str(self.tmp / "root" / "not-yet")))
        for src in ("up", "alias", "up/etc", "alias/x"):
            self.assertFalse(self.p.allowed_path(str(self.tmp / "root" / src)), src)
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/volumes/create", {}, {"Name": "v", "DriverOpts": {"type": "none", "o": "bind",
                                                                                     "device": str(self.tmp / "root" / "up")}})

    def test_a_volume_that_cannot_be_checked_is_refused(self):
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/containers/create", {}, {"Image": "x", "HostConfig": {"Binds": ["flaky:/d"]}})

    def test_more_of_the_floor(self):
        for hc in ({"VolumeDriver": "rclone"}, {"Annotations": {"a": "b"}}, {"Cgroup": "host"},
                   {"OomScoreAdj": -1000}, {"Isolation": "hyperv"}):
            with self.assertRaises(g.Denied, msg=hc):
                self.p.check("POST", "/containers/create", {}, {"Image": "x", "HostConfig": hc})
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/volumes/create", {}, {"Name": "v", "DriverOpts": {"type": "tmpfs", "o": "bind",
                                                                                     "device": "tmpfs"}})
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/images/create", {"fromSrc": ["http://169.254.169.254/x"]}, None)
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/build", {"remote": ["http://192.0.2.1/ctx.tar"]}, None)
        with self.assertRaises(g.Denied):
            self.p.check("POST", "/build", {"networkmode": ["bridge", "host"]}, None)

    def test_strict_request_heads(self):
        for raw in (b"POST /containers/json HTTP/1.1\r\nX: a\nTransfer-Encoding: chunked\r\n\r\n",
                    b"POST /containers/json HTTP/1.1\r\nX: a\rb\r\n\r\n",
                    b"GET http://docker/containers/json HTTP/1.1\r\n\r\n",
                    b"GET /containers/json#frag HTTP/1.1\r\n\r\n",
                    b"GET /a\x00b HTTP/1.1\r\n\r\n",
                    b"CONNECT /x HTTP/1.1\r\n\r\n",
                    b"GET /x HTTP/1.2\r\n\r\n"):
            with self.assertRaises(g.Denied, msg=raw):
                g.parse_head(raw)
        self.assertEqual(g.parse_head(b"GET /v1.45/info HTTP/1.1\r\nHost: d\r\n\r\n")[1], "/v1.45/info")


class Pinning(unittest.TestCase):
    """R8-3 (Review #8): the guard sends dockerd the id of the container it checked, never the name."""

    def test_the_target_is_rewritten_to_the_checked_id(self):
        cid = "b" * 64
        self.assertEqual(g.pin_target("/v1.47/containers/web/exec", cid), f"/v1.47/containers/{cid}/exec")
        self.assertEqual(g.pin_target("/containers/web/archive?path=%2Fetc", cid), f"/containers/{cid}/archive?path=%2Fetc")
        self.assertEqual(g.pin_target("/v1.47/commit?container=web&repo=x", cid), f"/v1.47/commit?container={cid}&repo=x")
        with self.assertRaises(g.Denied):
            g.pin_target("/containers/web/exec", "web")

    def test_policy_pins_what_it_checked(self):
        p = g.Policy([], lambda kind, name: {"Id": "c" * 64, "HostConfig": {}, "Mounts": []} if name == "web" else None)
        p.check("POST", "/containers/web/exec", {}, {"Cmd": ["true"]})
        self.assertEqual(p.pinned, "c" * 64)
        p2 = g.Policy([], lambda kind, name: {"HostConfig": {}, "Mounts": []})       # no id: cannot be pinned
        with self.assertRaisesRegex(g.Denied, "could not be checked"):
            p2.check("POST", "/containers/web/start", {}, None)

