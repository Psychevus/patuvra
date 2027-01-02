"""Builds on this server (builder.py): config, the guest command line, the VM's isolation and sandbox, the build
queue and its states, the import of a build's OCI archive (each blob against its digest) and the checks autodeploy
runs before it deploys a server build. No VM starts here: QEMU, SSH and the registry are not touched."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import exposure  # noqa: E402
import autodeploy as ad  # noqa: E402
import builder as bd  # noqa: E402
import safefs  # noqa: E402

PAAS = {"name": "shop", "route_service": "web", "port": 3000, "health_path": "/", "env": {"production": {}}}
SERVER = {"repo": "github-shop:Acme/shop.git", "build": "server"}
COMMIT, TREE = "c" * 40, "a" * 40


def ctx_in(tmp: Path):
    return types.SimpleNamespace(p={"build_dir": str(tmp / "build")}, state=tmp / "state", run=tmp / "run",
                                 event=lambda *a, **k: None)


def job(**cfg):
    c = {"repo": "github-shop:Acme/shop.git", "branch": "main", "github": "Acme/shop",
         "source_url": "https://github.com/Acme/shop", "dockerfile": "Dockerfile", "context": ".", "check_target": None,
         "build_timeout": 30, "build_env": False, "envs": ["production"], **cfg}
    return {"app": "shop", "commit": COMMIT, "tree": TREE, "cfg": c}


class Config(unittest.TestCase):
    def test_server_build(self):
        c = ad.validate("shop", SERVER, PAAS)
        self.assertEqual(c["source"], "server")
        self.assertEqual((c["dockerfile"], c["context"], c["check_target"], c["build_timeout"]),
                         ("Dockerfile", ".", None, 30))
        c = ad.validate("shop", {**SERVER, "dockerfile": "infra/web/Dockerfile", "context": "apps/web",
                                 "check_target": "test", "build_timeout": 45, "build_env": True}, PAAS)
        self.assertEqual((c["dockerfile"], c["context"], c["check_target"], c["build_timeout"], c["build_env"]),
                         ("infra/web/Dockerfile", "apps/web", "test", 45, True))

    def test_default_stays_github(self):
        self.assertEqual(ad.validate("shop", {"repo": SERVER["repo"]}, PAAS)["source"], "intake")

    def test_rejects(self):
        bad = [{**SERVER, "build": "laptop"}, {**SERVER, "image": "ghcr.io/acme/shop"}, {**SERVER, "require_ci": True},
               {**SERVER, "dockerfile": "../Dockerfile"}, {**SERVER, "dockerfile": "/etc/passwd"},
               {**SERVER, "context": "a/../../b"}, {**SERVER, "dockerfile": "Docker file"},
               {**SERVER, "dockerfile": "x;rm -rf /"}, {**SERVER, "check_target": "-x"},
               {**SERVER, "check_target": "a b"}, {**SERVER, "build_timeout": 2}, {**SERVER, "build_timeout": "30"},
               {**SERVER, "build_timeout": True}, {"repo": SERVER["repo"], "dockerfile": "Dockerfile"}]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(ad.AutodeployError):
                ad.validate("shop", raw, PAAS)


class TryBuildOfACiApp(unittest.TestCase):
    def test_ci_keys_are_left_out_and_settings_unchanged(self):
        paas = {**PAAS, "autodeploy": {"repo": "github-shop:Acme/shop.git", "branch": "main", "require_ci": True,
                                       "workflow": "deploy.yml", "events": ["workflow_dispatch"]}}
        cfg = pctl.try_build_config("shop", paas, "Dockerfile")
        self.assertEqual((cfg["source"], cfg["dockerfile"], cfg["branch"]), ("server", "Dockerfile", "main"))
        self.assertNotIn("workflow", cfg)
        self.assertEqual(paas["autodeploy"]["workflow"], "deploy.yml")       # the app's own table is untouched
        with self.assertRaises(pctl.PctlError):
            pctl.try_build_config("shop", PAAS, None)


class GuestCommand(unittest.TestCase):
    def test_build_names_the_commit_and_labels_the_image(self):
        cmd = shlex.split(bd.build_command(job()))
        self.assertEqual(cmd[:3], ["docker", "buildx", "build"])
        self.assertIn(f"paas.tree={TREE}", cmd)
        self.assertIn(f"org.opencontainers.image.revision={COMMIT}", cmd)
        self.assertIn("org.opencontainers.image.source=https://github.com/Acme/shop", cmd)
        self.assertIn("--provenance=false", cmd)
        self.assertEqual(cmd[cmd.index("--platform") + 1], "linux/amd64")
        self.assertEqual((cmd[cmd.index("-f") + 1], cmd[-1]), ("src/Dockerfile", "src"))
        self.assertTrue(cmd[cmd.index("--output") + 1].startswith("type=oci,dest=/work/image.tar"))
        self.assertNotIn("--secret", cmd)

    def test_build_variables_and_paths(self):
        cmd = shlex.split(bd.build_command(job(build_env=True, dockerfile="infra/Dockerfile", context="web")))
        self.assertEqual(cmd[cmd.index("--secret") + 1], "id=buildenv,src=/work/buildenv")
        self.assertEqual((cmd[cmd.index("-f") + 1], cmd[-1]), ("src/infra/Dockerfile", "src/web"))

    def test_check_stage_builds_only_into_the_cache(self):
        cmd = shlex.split(bd.build_command(job(), target="test"))
        self.assertEqual(cmd[cmd.index("--target") + 1], "test")
        self.assertEqual(cmd[cmd.index("--output") + 1], "type=cacheonly")
        self.assertNotIn("--label", cmd)

    def test_dotenv(self):
        self.assertEqual(bd.dotenv({"NEXT_PUBLIC_B": "x y", "VITE_A": "https://a/b?c=d"}),
                         "NEXT_PUBLIC_B='x y'\nVITE_A='https://a/b?c=d'\n")
        for env in ({"lower": "x"}, {"A": "it's"}, {"A": "a\nB=c"}, {"A-B": "x"}, {"A": 1}):
            with self.subTest(env=env), self.assertRaises(bd.BuildError):
                bd.dotenv(env)


class Isolation(unittest.TestCase):
    def test_guest_is_cut_off_from_the_host_private_side(self):
        r = bd.nft_rules()
        self.assertIn('socket cgroupv2 level 2 "system.slice/paas-build-vm.service" jump vm', r)
        self.assertIn("fib daddr type local counter drop", r)
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16"):
            self.assertIn(net, r)
        self.assertIn("fc00::/7", r)
        self.assertIn("fec0::/10", r)                          # deprecated site-local: QEMU's own IPv6 side
        self.assertLess(r.index("ct state established,related accept"), r.index("fib daddr"))

    def test_guest_lookups_reach_the_resolvers_qemu_forwards_to_port_53_only(self):
        # a fresh Ubuntu points /etc/resolv.conf at systemd-resolved's stub: without this, cloud-init in the build VM
        # cannot resolve archive.ubuntu.com and the base is never prepared (install test round 12)
        r = bd.nft_rules(["127.0.0.53", "10.0.2.3", "fec0::3"])
        dns4 = r.index('ip daddr { 127.0.0.53, 10.0.2.3 } meta l4proto { tcp, udp } th dport 53 accept')
        self.assertLess(dns4, r.index("fib daddr type local"))
        self.assertLess(r.index('ip6 daddr { fec0::3 } meta l4proto { tcp, udp } th dport 53 accept'), r.index("fec0::/10 }"))
        self.assertEqual(r.split("chain vm")[1].count("accept"), 3)   # established, and DNS per family: nothing else
        self.assertNotIn("dport 53", bd.nft_rules([]))
        with tempfile.TemporaryDirectory() as t, mock.patch.object(bd, "Path", lambda f: Path(t) / Path(f).name):
            (Path(t) / "resolv.conf").write_text("# stub\nnameserver 127.0.0.53\noptions edns0\nnameserver fe80::1%eth0\n")
            self.assertEqual(bd.vm_resolvers(), ["127.0.0.53", "fe80::1"])

    def test_vm_starts_paused_and_ssh_is_loopback_only(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = ctx_in(Path(t))
            P = bd.Paths(ctx)
            a = bd.qemu_args(ctx, P, disk=P.disk, cache=P.cache / "shop.qcow2", seed=None)
            self.assertIn("-S", a)
            net = a[a.index("-netdev") + 1]
            self.assertIn("hostfwd=tcp:127.0.0.1:2223-:22", net)
            # not QEMU's default 10.0.2.0/24: on a host that is itself a QEMU guest that is the host's own address
            self.assertIn("net=192.0.2.0/24", net)
            self.assertNotIn("10.0.2.", " ".join(a))
            self.assertIn("virtio-blk-pci,drive=cache,serial=paascache", a)
            self.assertIn("virtio-blk-pci,drive=sys,bootindex=0", a)
            self.assertFalse(any("serial=" in x for x in a if x.startswith("file=")))     # not a -drive option
            self.assertEqual(a[a.index("-m") + 1], "4096")
            u = bd.unit_args(ctx, P)
            props = dict(x.split("=", 1) for x in u if "=" in x and not x.startswith("--"))
            self.assertEqual((props["User"], props["DevicePolicy"], props["DeviceAllow"]),
                             ("paas-build", "closed", "/dev/kvm rw"))
            self.assertEqual(props["CapabilityBoundingSet"], "")
            self.assertEqual(props["MemoryMax"], "4864M")
            self.assertEqual(props["ProtectSystem"], "strict")

    def test_cache_disk_and_ssh_options(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = ctx_in(Path(t))
            s = bd._ssh(ctx, bd.Paths(ctx))
            self.assertIn("StrictHostKeyChecking=yes", s)
            self.assertIn("BatchMode=yes", s)
            self.assertEqual(s[-1], "build@127.0.0.1")


class ContainerIsolation(unittest.TestCase):
    """The opt-in for hosts without KVM (build_isolation = "container"): what the container may and may not do."""

    def ctx(self, t, **p):
        c = ctx_in(Path(t))
        c.p.update({"build_isolation": "container", **p})
        return c

    def test_the_vm_stays_the_default_and_anything_else_is_refused(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(bd.isolation(ctx_in(Path(t))), "vm")
            self.assertEqual(bd.isolation(self.ctx(t)), "container")
            with self.assertRaises(bd.BuildError):
                bd.isolation(self.ctx(t, build_isolation="docker"))
            self.assertEqual(bd.memory_needed(ctx_in(Path(t))), 4096 + 1024)
            self.assertEqual(bd.memory_needed(self.ctx(t)), 3072 + 1024)

    def test_the_buildkit_image_is_pinned_by_digest(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertRegex(bd.buildkit_image(self.ctx(t)), r"^docker\.io/moby/buildkit:v[0-9.]+-rootless@sha256:[0-9a-f]{64}$")
            mirror = "mirror.example/moby/buildkit@sha256:" + "1" * 64
            self.assertEqual(bd.buildkit_image(self.ctx(t, build_container_image=mirror)), mirror)
            for bad in ("moby/buildkit:rootless", "moby/buildkit:latest@sha256:short", "x;rm -rf /@sha256:" + "1" * 64):
                with self.assertRaises(bd.BuildError):
                    bd.buildkit_image(self.ctx(t, build_container_image=bad))

    def test_every_docker_call_of_the_build_container_bypasses_the_guard(self):
        """The build container's options are outside the Docker guard's floor (release gate 0.18.0 r1: "MaskedPaths may
        not be changed"): the build run itself, not only the helper calls, must talk to dockerd directly."""
        import dockerguard
        seen = []

        def fake_run(args, **kw):
            seen.append((args[:2], (kw.get("env") or {}).get("DOCKER_HOST")))
            return subprocess.CompletedProcess(args, 0, "", "")
        with tempfile.TemporaryDirectory() as t:
            ctx = self.ctx(t)
            P = bd.Paths(ctx)
            log = open(Path(t) / "log", "wb+")
            old = bd.subprocess.run
            bd.subprocess.run = fake_run
            try:
                bd._ctr_run(ctx, P, "shop", bd.buildkit_image(ctx), "apparmor=paas-build", "true",
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, log=log, timeout=60)
            finally:
                bd.subprocess.run = old
                log.close()
        self.assertIn((["docker", "run"], f"unix://{dockerguard.UPSTREAM}"), seen)
        self.assertTrue(seen and all(h == f"unix://{dockerguard.UPSTREAM}" for _, h in seen), seen)

    def test_container_is_unprivileged_read_only_and_on_its_own_network(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = self.ctx(t)
            P = bd.Paths(ctx)
            a = bd.ctr_args(ctx, P, "shop", bd.buildkit_image(ctx), "apparmor=paas-build", "true")
            pairs = list(zip(a, a[1:]))
            for flag in (("--user", "1000:1000"), ("--network", "paas-build"), ("--cap-drop", "ALL"),
                         ("--memory", "3072m"), ("--memory-swap", "3072m"), ("--pids-limit", "4096"),
                         ("--security-opt", "apparmor=paas-build"), ("--log-driver", "none"), ("--name", "paas-build")):
                self.assertIn(flag, pairs)
            self.assertIn("--read-only", a)
            self.assertEqual([v for k, v in pairs if k == "--cap-add"], ["SETUID", "SETGID"])
            env = dict(v.split("=", 1) for k, v in pairs if k == "--env")
            self.assertEqual(set(env), {"DOCKER_CONFIG", "BUILDCTL_CONNECT_RETRIES_MAX"})
            self.assertIn("--tmpfs", a)                              # the token seed lives in BuildKit's own tmpfs
            self.assertTrue(env["DOCKER_CONFIG"].startswith("/run/user/1000/"))
            self.assertTrue(any(v.startswith("/run/user/1000:uid=1000,gid=1000,mode=0700") for k, v in pairs
                                if k == "--tmpfs"))
            self.assertGreaterEqual(int(env["BUILDCTL_CONNECT_RETRIES_MAX"]), 60)
            opts = [v for k, v in pairs if k == "--security-opt"]
            self.assertEqual(sorted(opts), sorted(["apparmor=paas-build", *bd.CTR_SECURITY]))
            for never in ("--privileged", "--userns", "--pid", "--ipc", "--device", "-v", "--volume", "--volumes-from"):
                self.assertNotIn(never, a)
            self.assertFalse(any(x.startswith(("--network=host", "--userns=")) for x in a))
            mounts = [v for k, v in pairs if k == "--mount"]
            binds = [m for m in mounts if m.startswith("type=bind")]
            self.assertEqual(binds, [f"type=bind,src={P.subid},dst=/etc/subuid,readonly",
                                     f"type=bind,src={P.subid},dst=/etc/subgid,readonly"])
            self.assertIn(f"type=volume,src=paas-build-cache-shop,dst={bd.CTR_CACHE}", mounts)
            self.assertIn(f"type=volume,dst={bd.CTR_WORK}", mounts)        # the source: anonymous, removed with it
            self.assertEqual(a[a.index("--entrypoint") + 1:], ["/bin/sh", bd.buildkit_image(ctx), "-c", "true"])
            with self.assertRaises(bd.BuildError):
                bd.cache_volume("shop--pr-1")                                # previews share the app's cache

    def test_setup_is_done_only_when_a_test_build_pulled_and_ran(self):
        cmd = bd.ctr_probe_command(bd.PROBE_IMAGE)
        self.assertRegex(bd.PROBE_IMAGE, r"^docker\.io/library/busybox:[0-9.]+@sha256:[0-9a-f]{64}$")
        self.assertIn(shlex.quote(f"FROM {bd.PROBE_IMAGE}\nRUN echo paas-probe-$((6*7))\n"), cmd)
        self.assertNotIn(bd.PROBE_SAYS, cmd)                     # only a step that really ran prints it
        self.assertTrue(cmd.endswith(" 2>&1"))
        with tempfile.TemporaryDirectory() as t:
            ctx = self.ctx(t)
            P = bd.Paths(ctx)
            with self.assertRaises(bd.BuildError):
                bd.probe_image(self.ctx(t, build_container_probe_image="busybox:latest"))
            runs, said = [], []

            def fake_run(args, **kw):
                runs.append(args)
                return subprocess.CompletedProcess(args, 0 if out else 1, out, "")
            saved = {k: getattr(bd, k) for k in ("ctr_ready", "ctr_stop", "_run", "apparmor_enabled")}
            try:
                bd.ctr_ready = lambda *a: (bd.buildkit_image(ctx), "apparmor=unconfined")
                bd.ctr_stop = lambda: None
                bd.apparmor_enabled = lambda: False
                bd._run = fake_run
                for out in ("buildkitd github.com/moby/buildkit v0.35.1 x\n#5 [2/2] RUN echo paas-probe-$((6*7))\n",
                            "could not connect to unix:///run/user/1000/buildkit/buildkitd.sock after 70 trials\n",
                            "#2 ERROR: failed to resolve\n > [internal] load metadata for docker.io/library/busybox\n"
                            "error: failed to solve: dial tcp: lookup registry-1.docker.io: no such host\n"):
                    with self.assertRaises(bd.BuildError) as e:
                        bd.setup_container(ctx, P, log=said.append, locked=True)
                    self.assertFalse(P.ctr_meta.exists(), out)
                self.assertIn("could not pull docker.io/library/busybox", str(e.exception))
                self.assertIn("no such host", str(e.exception))
                out = "buildkitd github.com/moby/buildkit v0.35.1 x\n#5 0.112 paas-probe-42\n#5 DONE 0.2s\n"
                r = bd.setup_container(ctx, P, log=said.append, locked=True)
                self.assertEqual(r["buildkit"], "v0.35.1")
                self.assertTrue(P.ctr_meta.exists())
                self.assertIn("a test build pulled docker.io/library/busybox", said[-1])
                self.assertEqual(runs[-1][-1], bd.ctr_probe_command(bd.PROBE_IMAGE))
            finally:
                for k, v in saved.items():
                    setattr(bd, k, v)

    def test_id_map_stays_inside_dockers_remapped_range(self):
        ranges = [ln.split(":") for ln in bd.CTR_SUBID.split()]
        self.assertTrue(all(u == "user" for u, _, _ in ranges))
        ids = sorted((int(a), int(a) + int(n)) for _, a, n in ranges)
        self.assertEqual(ids, [(1, 1000), (1001, 65536)])            # never 0 and never 1000 (BuildKit's own user)
        self.assertEqual(sum(b - a for a, b in ids) + 1, 65535)        # 0..65534 in a build: nobody (65534) maps

    def test_command_builds_from_stdin_to_stdout_and_quotes_everything(self):
        j = job(dockerfile="docker/Dockerfile.prod", context="web app", source_url="https://github.com/Acme/shop",
                build_env=True)
        c = bd.ctr_command(j, keep_mb=12288)
        self.assertTrue(c.startswith(f"set -eu; cd {bd.CTR_WORK}; tar -xf -; buildctl-daemonless.sh build"))
        build = shlex.split(c.split("; ")[3])
        self.assertIn(f"context={bd.CTR_WORK}/src/web app", build)
        self.assertIn(f"dockerfile={bd.CTR_WORK}/src/docker", build)
        self.assertIn("filename=Dockerfile.prod", build)
        self.assertIn("platform=linux/amd64", build)
        self.assertIn(f"build-arg:REVISION={COMMIT}", build)
        self.assertIn(f"label:paas.tree={TREE}", build)
        self.assertIn(f"label:org.opencontainers.image.revision={COMMIT}", build)
        self.assertIn("label:org.opencontainers.image.source=https://github.com/Acme/shop", build)
        self.assertIn(f"id=buildenv,src={bd.CTR_WORK}/buildenv", build)
        self.assertEqual(build[build.index("--output") + 1].split(",")[:2], ["type=oci", "dest=-"])
        self.assertTrue(c.endswith(f"|| rc=$?; echo '{bd.TIDYING}' >&2; buildctl-daemonless.sh prune --keep-storage 12288 >&2 || true; exit ${{rc:-0}}"))
        check = bd.ctr_command(j, target="test")
        self.assertIn("--opt target=test", check)
        self.assertNotIn("--output", check)                    # the check stage only fills the cache
        self.assertTrue(check.endswith(" >&2"))                # nothing but an image ever reaches stdout
        self.assertNotIn("prune", check)

    def test_network_cut_off_from_the_host_and_private_ranges_dns_only_to_resolvers(self):
        r = bd.ctr_nft_rules(["203.0.113.53", "2001:db8::53"])
        self.assertIn('iifname "paasbuild0" counter drop', r.split("chain forward")[0])   # input: nothing to the host
        fwd = r.split("chain forward")[1]
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8"):
            self.assertIn(net, fwd)
        self.assertIn("fc00::/7", fwd)
        self.assertIn('oifname "paasbuild0" counter drop', fwd)                           # nothing opens a way in
        dns4 = fwd.index('ip daddr { 203.0.113.53 } meta l4proto { tcp, udp } th dport 53 accept')
        self.assertLess(dns4, fwd.index("10.0.0.0/8"))
        self.assertIn('ip6 daddr { 2001:db8::53 } meta l4proto { tcp, udp } th dport 53 accept', fwd)
        self.assertNotIn("dport 53", bd.ctr_nft_rules([]))
        self.assertTrue(r.startswith("table inet paas_buildnet\ndelete table inet paas_buildnet\n"))

    def test_resolvers_skip_loopback(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "resolv.conf"
            f.write_text("nameserver 127.0.0.53\nnameserver 10.0.0.2\nnameserver fe80::1%eth0\nsearch x\n")
            orig = bd.Path
            try:
                bd.Path = lambda x: orig(str(f)) if x in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf") else orig(x)
                self.assertEqual(bd.resolvers(), ["10.0.0.2", "fe80::1"])
            finally:
                bd.Path = orig

    def test_the_profile_is_only_for_hosts_that_withhold_user_namespaces(self):
        """Ubuntu 24.04 restricts user namespaces for unconfined programs, so the build container gets its own
        profile; Debian 12 (AppArmor 3, no such switch) runs it unconfined, which is what that profile amounts to."""
        saved = (bd.apparmor_enabled, bd.userns_restricted, bd.apparmor_loaded)
        try:
            bd.apparmor_enabled, bd.userns_restricted = (lambda: True), (lambda: False)
            self.assertEqual(bd.apparmor_option(), "apparmor=unconfined")
            bd.userns_restricted, bd.apparmor_loaded = (lambda: True), (lambda: True)
            self.assertEqual(bd.apparmor_option(), f"apparmor={bd.APPARMOR}")
            bd.apparmor_loaded = lambda: False
            with self.assertRaises(bd.BuildError):
                bd.apparmor_option()
            bd.apparmor_enabled = lambda: False
            self.assertEqual(bd.apparmor_option(), "apparmor=unconfined")
        finally:
            bd.apparmor_enabled, bd.userns_restricted, bd.apparmor_loaded = saved

    def test_apparmor_profile_adds_only_user_namespaces(self):
        prof = bd.APPARMOR_PROFILE
        self.assertIn("profile paas-build flags=(unconfined) {", prof)
        body = prof.split("{", 1)[1]
        rules = [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith(("#", "}", "include"))]
        self.assertEqual(rules, ["userns,"])


class HowAContainerEnded(unittest.TestCase):
    def test_a_container_that_was_killed_says_what_its_log_said_last(self):
        # up to 0.27 the build's log had no name to read it by, and the record of such a build said "TypeError: argument should be a str or an os.PathLike object ..."
        with tempfile.TemporaryDirectory() as t:
            ctx = ctx_in(Path(t))
            P = bd.Paths(ctx)
            P.logs.mkdir(parents=True)

            def run(argv, **k):
                k["stderr"].write(b"#9 [4/6] RUN npm ci\nKilled\n" + bd.TIDYING.encode() + b"\nReclaimable:\t0B\nTotal:\t0B\n")
                k["stderr"].flush()
                return subprocess.CompletedProcess(argv, 137)
            with safefs.fopen(P.logs / "x.log", "ab", {P.root}) as log, mock.patch.object(bd, "ctr_args", lambda *a: ["docker"]), mock.patch.object(bd, "ctr_stop"), \
                    mock.patch.object(bd.subprocess, "run", run), self.assertRaises(bd.BuildError) as e:
                log.write(b"an earlier build said this\n")
                bd._ctr_run(ctx, P, "shop", "image", "apparmor=x", "true", stdin=None, stdout=None, log=log, timeout=5)
            self.assertEqual(str(e.exception), "the build container exited with 137: Killed")

    def test_one_that_was_killed_a_moment_ago_does_not_end_the_next_build(self):
        """R15-123: the worker comes back at once after a kill, and Docker may still be making the container that the last one asked for."""
        said = f'docker: Error response from daemon: Conflict. The container name "/{bd.CTR}" is already in use by container "{"ab" * 32}". You have to remove it.\n'
        for runs, ends in ((2, None), (999, "exited with 125: docker: Error response.*already in use")):
            asked, now = [], [0.0]

            def run(argv, **k):
                asked.append(argv[1])
                if argv[1] != "run" or asked.count("run") > runs:                       # inspect: not there yet
                    return subprocess.CompletedProcess(argv, int(argv[1] == "inspect"), "", "")
                k["stderr"].write(said.encode())
                k["stderr"].flush()
                return subprocess.CompletedProcess(argv, 125)
            clock = types.SimpleNamespace(monotonic=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
            with tempfile.TemporaryDirectory() as t, mock.patch.object(bd, "ctr_args", lambda *a: ["docker", "run"]), mock.patch.object(bd.subprocess, "run", run), \
                    mock.patch.object(bd.making, "time", clock), mock.patch.object(bd.time, "monotonic", clock.monotonic):
                ctx = ctx_in(Path(t))
                P = bd.Paths(ctx)
                P.logs.mkdir(parents=True)
                with safefs.fopen(P.logs / "x.log", "ab", {P.root}) as log, self.assertRaisesRegex(bd.BuildError, ends) if ends else contextlib.nullcontext():
                    bd._ctr_run(ctx, P, "shop", "image", "apparmor=x", "true", stdin=None, stdout=None, log=log, timeout=5)
            self.assertEqual(asked.count("run") > 99 and 29 < now[0] < 31 if ends else asked.count("run") == 3, True, (asked.count("run"), now))


class AuditOfTheBuildContainer(unittest.TestCase):
    """The hourly audit flags relaxed confinement. The opt-in build container is the one exception, and only while
    it is exactly what builder.py starts."""

    def inspect(self, ctx, **over):
        P = bd.Paths(ctx)
        args = bd.ctr_args(ctx, P, "shop", bd.buildkit_image(ctx), "apparmor=paas-build", "true")
        opts = [v for k, v in zip(args, args[1:]) if k == "--security-opt"]
        c = {"Name": "/paas-build",
             "Config": {"Image": bd.buildkit_image(ctx), "User": "1000:1000",
                        "Labels": {"paas.platform": "true", "paas.role": "build", "paas.build": "shop"}},
             "HostConfig": {"SecurityOpt": opts, "CapAdd": ["SETUID", "SETGID"], "CapDrop": ["ALL"],
                            "NetworkMode": "paas-build", "UsernsMode": "", "Privileged": False},
             "Mounts": [{"Type": "bind", "Source": str(P.subid)}, {"Type": "volume", "Name": "paas-build-cache-shop"}]}
        for k, v in over.items():
            where, key = k.split("__")
            (c if where == "top" else c[where])[key] = v
        weak = [o for o in c["HostConfig"]["SecurityOpt"] if o.startswith(("apparmor", "seccomp", "label", "systempaths"))
                or o.replace("=", ":") == "no-new-privileges:false"]
        return c, weak

    def test_exactly_the_build_container_is_accepted(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = ctx_in(Path(t))
            ctx.p["build_isolation"] = "container"
            c, weak = self.inspect(ctx)
            self.assertTrue(weak)
            self.assertTrue(exposure.build_container_expected(ctx, c, weak))
            for over in ({"HostConfig__Privileged": True}, {"HostConfig__CapAdd": ["SETUID", "SETGID", "SYS_ADMIN"]},
                         {"HostConfig__UsernsMode": "host"}, {"HostConfig__NetworkMode": "host"},
                         {"Config__Image": "docker.io/library/alpine@sha256:" + "2" * 64}, {"top__Name": "/web"},
                         {"top__Mounts": [{"Type": "bind", "Source": "/"}]}, {"HostConfig__CapDrop": []},
                         {"Config__Labels": {"paas.role": "build"}}):
                c2, w2 = self.inspect(ctx, **over)
                self.assertFalse(exposure.build_container_expected(ctx, c2, w2), over)
            c3, _ = self.inspect(ctx)
            self.assertFalse(exposure.build_container_expected(ctx, c3, ["label=disable"]))

    def test_not_while_builds_use_the_vm(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = ctx_in(Path(t))
            c, weak = self.inspect(ctx)
            self.assertFalse(exposure.build_container_expected(ctx, c, weak))


class FakeRegistry:
    def __init__(self):
        self.blobs, self.manifests = {}, {}

    def has(self, repo, digest):
        return (repo, digest) in self.blobs

    def push_blob(self, repo, digest, path):
        data = Path(path).read_bytes()
        assert "sha256:" + hashlib.sha256(data).hexdigest() == digest
        self.blobs[(repo, digest)] = data

    def put_manifest(self, repo, tag, body, media_type):
        d = "sha256:" + hashlib.sha256(body).hexdigest()
        self.manifests[(repo, d)] = self.manifests[(repo, tag)] = body
        return d

    def get_manifest(self, repo, ref):
        if (repo, ref) not in self.manifests:
            raise ad._intake().Refused(404, "no manifest")
        return self.manifests[(repo, ref)], "application/vnd.oci.image.manifest.v1+json"

    def get_blob(self, repo, digest):
        return self.blobs[(repo, digest)]


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def oci_archive(labels=None, arch="amd64", corrupt=False, extra_platform=True) -> tuple[bytes, str, bytes]:
    config = json.dumps({"os": "linux", "architecture": arch, "config": {"Labels": labels if labels is not None else {
        "paas.tree": TREE, "org.opencontainers.image.revision": COMMIT,
        "org.opencontainers.image.source": "https://github.com/Acme/shop"}}, "rootfs": {"type": "layers",
                                                                                      "diff_ids": []}}).encode()
    layer = b"layer-bytes" * 100
    manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha(config),
                                      "size": len(config)},
                           "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": sha(layer),
                                       "size": len(layer)}]}).encode()
    other = b'{"schemaVersion": 2}'
    manifests = [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": sha(other), "size": len(other),
                  "platform": {"os": "linux", "architecture": "arm64"}}] if extra_platform else []
    manifests.append({"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": sha(manifest),
                      "size": len(manifest), "platform": {"os": "linux", "architecture": "amd64"}})
    index = json.dumps({"schemaVersion": 2, "manifests": manifests}).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        add("index.json", index)
        add("oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        for digest, blob in ((sha(config), config), (sha(layer), layer[:-1] + bytes([layer[-1] ^ 0xFF]) if corrupt else layer),
                             (sha(manifest), manifest), (sha(other), other)):
            add(f"blobs/sha256/{digest[7:]}", blob)             # corrupt: same size, other bytes, the layer's name
    return buf.getvalue(), sha(manifest), config


class Import(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.dir = Path(self.t.name)

    def tearDown(self):
        self.t.cleanup()

    def archive(self, **kw) -> tuple[Path, str, bytes]:
        data, digest, config = oci_archive(**kw)
        p = self.dir / "image.tar"
        p.write_bytes(data)
        return p, digest, config

    def test_imports_the_amd64_image_blob_by_blob(self):
        p, digest, config = self.archive()
        reg = FakeRegistry()
        got, cfg, size = bd.import_image(p, "shop", "build-x", reg, self.dir)
        self.assertEqual((got, cfg), (digest, config))
        self.assertIn(("shop", digest), reg.manifests)
        self.assertEqual(len(reg.blobs), 2)
        bd.check_config(cfg, job())
        self.assertEqual(list(self.dir.glob("*")), [p])          # no blob left behind

    def test_a_damaged_blob_never_reaches_the_registry(self):
        p, _, _ = self.archive(corrupt=True)
        reg = FakeRegistry()
        with self.assertRaises(bd.BuildError):
            bd.import_image(p, "shop", "build-x", reg, self.dir)
        self.assertEqual(reg.manifests, {})

    def test_labels_and_platform_are_checked(self):
        for labels in ({}, {"paas.tree": TREE, "org.opencontainers.image.revision": "b" * 40,
                            "org.opencontainers.image.source": "https://github.com/Acme/shop"},
                       {"paas.tree": TREE, "org.opencontainers.image.revision": COMMIT,
                        "org.opencontainers.image.source": "https://github.com/Evil/shop"}):
            with self.subTest(labels=labels), self.assertRaises(bd.BuildError):
                bd.check_config(oci_archive(labels=labels)[2], job())
        with self.assertRaises(bd.BuildError):
            bd.check_config(oci_archive(arch="arm64")[2], job())

    def test_no_amd64_image(self):
        data, _, _ = oci_archive(arch="arm64", extra_platform=False)
        idx_fixed = data.replace(b'"architecture": "amd64"}}]', b'"architecture": "arm64"}}]')
        p = self.dir / "image.tar"
        p.write_bytes(idx_fixed)
        with self.assertRaises(bd.BuildError):
            bd.import_image(p, "shop", "build-x", FakeRegistry(), self.dir)


class LogReadableToTheBroker(unittest.TestCase):
    """R11-49: a build log is made 0600 in a tree the broker's user reads through a default ACL; up to 0.23.0 the build
    chmod'ed it 0600 after the open, which set the ACL's mask to nothing (the live server's doctor after two deploys:
    "logs/<app>/<id>.log: needs r (0 where 4 is needed)"). Fails on 7a618f8."""

    def test_a_new_log_keeps_the_read_its_directory_hands_down(self):
        import brokeraccess as ba
        with tempfile.TemporaryDirectory() as t:
            ctx = ctx_in(Path(t))
            P = bd.Paths(ctx)
            (P.logs / "shop").mkdir(parents=True)
            P.tmp.mkdir(parents=True)
            g = 4242
            try:
                for d in (P.logs, P.logs / "shop"):
                    os.setxattr(d, ba.ACCESS, ba.access_acl(0o700, g, 5))
                    os.setxattr(d, ba.DEFAULT, ba.default_acl(g, 5))
            except OSError as e:
                self.skipTest(f"no ACLs here: {e}")
            boom = mock.patch.object(bd, "source_tar", side_effect=bd.BuildError("stopped after the log was opened"))
            with boom, mock.patch.object(safefs, "READABLE", {P.logs}), mock.patch.object(bd, "isolation", lambda c: "container"), \
                    mock.patch.object(bd, "ctr_stop") as stopped:            # not the build this server may have in hand
                rec = bd.build(pctl, ctx, job())
            stopped.assert_called()
            log = Path(rec["log"])
            self.assertTrue(log.is_file(), rec)
            self.assertEqual(ba.group_perm(str(log), g), 4)
            self.assertEqual(log.stat().st_mode & 0o707, 0o600)        # owner only, apart from the broker's read

    def test_the_vm_setup_leaves_the_broker_its_read_of_records_and_logs(self):
        # the VM builder's layout chmod'ed records/ and logs/ 0700 at every setup: their ACL's mask went to nothing,
        # and Bridge lost the build history (setup_container already kept it). Fails on 7a618f8.
        import brokeraccess as ba
        with tempfile.TemporaryDirectory() as t:
            ctx = ctx_in(Path(t))
            P = bd.Paths(ctx)
            for d in (P.root, P.records, P.logs, P.ssh):
                d.mkdir(parents=True, exist_ok=True)
            for k in (P.key, P.host_key):
                k.write_text("key\n"); k.with_suffix(".pub").write_text("ssh-ed25519 AAAA x\n")
            g = 4242
            try:
                for d in (P.records, P.logs):
                    os.setxattr(d, ba.ACCESS, ba.access_acl(0o700, g, 5))
                    os.setxattr(d, ba.DEFAULT, ba.default_acl(g, 5))
            except OSError as e:
                self.skipTest(f"no ACLs here: {e}")
            me = os.getuid()
            with mock.patch.object(bd, "_ensure_user", lambda: me), \
                    mock.patch.object(bd.pwd, "getpwnam", lambda n: mock.Mock(pw_uid=me, pw_gid=os.getgid())), \
                    mock.patch.object(safefs, "READABLE", {P.records, P.logs}), mock.patch.object(os, "chown"):
                bd._layout(P)
            for d in (P.records, P.logs):
                self.assertEqual(ba.group_perm(str(d), g), 5, d)
                self.assertEqual(d.stat().st_mode & 0o707, 0o700, d)
            self.assertEqual(P.ssh.stat().st_mode & 0o777, 0o700)     # what the broker is not given stays root's


class Recipe(unittest.TestCase):
    """No Dockerfile in the repository: the build writes one (recipes.py) and sends it beside the source."""

    def test_builder_choice(self):
        c = ad.validate("shop", SERVER, PAAS)
        self.assertEqual((c["builder"], c["dockerfile"], c["recipe"]), ("auto", "Dockerfile", {"port": 3000}))
        c = ad.validate("shop", {**SERVER, "context": "web", "recipe": {"start": "node srv.js"}}, PAAS)
        self.assertEqual((c["builder"], c["dockerfile"], c["recipe"]),
                         ("auto", "web/Dockerfile", {"start": "node srv.js", "port": 3000}))
        self.assertEqual(ad.validate("shop", {**SERVER, "dockerfile": "D"}, PAAS)["builder"], "dockerfile")
        self.assertEqual(ad.validate("shop", {**SERVER, "builder": "recipe"}, PAAS)["builder"], "recipe")
        bad = [{**SERVER, "builder": "nixpacks"}, {**SERVER, "builder": "recipe", "dockerfile": "D"},
               {**SERVER, "builder": "recipe", "check_target": "test"}, {**SERVER, "recipe": "node a.js"},
               {**SERVER, "recipe": {"port": 8080}}, {**SERVER, "recipe": {"run": "x"}},
               {**SERVER, "builder": "dockerfile", "recipe": {"start": "x"}}, {**SERVER, "recipe": {"start": "a\nb"}},
               {"repo": SERVER["repo"], "builder": "recipe"}]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(ad.AutodeployError):
                ad.validate("shop", raw, PAAS)
        with self.assertRaisesRegex(ad.AutodeployError, "1024 or higher"):
            ad.validate("shop", SERVER, {**PAAS, "port": 80})

    def test_commands_take_the_generated_dockerfile_and_its_context(self):
        j = {**job(context="web"), "recipe": {"label": "Vite"}}
        cmd = shlex.split(bd.build_command(j))
        self.assertEqual(cmd[cmd.index("-f") + 1], "recipe/Dockerfile")
        self.assertEqual(cmd[cmd.index("--build-context") + 1], "recipe=/work/recipe")
        self.assertEqual(cmd[-1], "src/web")
        c = bd.ctr_command(j)
        build = shlex.split(c.split("; ")[3])
        self.assertIn(f"dockerfile={bd.CTR_WORK}/recipe", build)
        self.assertIn("filename=Dockerfile", build)
        self.assertIn(f"recipe={bd.CTR_WORK}/recipe", build)
        self.assertIn("context:recipe=local:recipe", build)
        self.assertIn(f"context={bd.CTR_WORK}/src/web", build)
        self.assertNotIn("--build-context", bd.build_command(job()))

    def repo(self, tmp: Path, files: dict) -> tuple[types.SimpleNamespace, dict]:
        env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(tmp)}
        w = tmp / "w"
        for rel, text in files.items():
            (w / rel).parent.mkdir(parents=True, exist_ok=True)
            (w / rel).write_text(text)
        for a in (["init", "-q", "-b", "main"], ["add", "-A"],
                  ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(w), *a], check=True, env=env)
        out = lambda *a: subprocess.run(["git", "-C", str(w), *a], capture_output=True, text=True, env=env).stdout.strip()
        ctx = ctx_in(tmp)
        cfg = {**ad.validate("shop", SERVER, PAAS), "repo": str(w)}
        return ctx, {"app": "shop", "commit": out("rev-parse", "HEAD"), "tree": out("rev-parse", "HEAD^{tree}"),
                     "cfg": bd.job_cfg(cfg)}

    def test_source_tar_adds_the_recipe_beside_the_source(self):
        with tempfile.TemporaryDirectory() as d:
            ctx, j = self.repo(Path(d), {"index.html": "<p>hi", "assets/a.css": "x"})
            plan = bd.source_tar(ctx, "shop", j, Path(d) / "s.tar")
            with tarfile.open(Path(d) / "s.tar") as tf:
                names = sorted(m.name for m in tf if m.isfile())
            self.assertEqual(plan["stack"], "static")
            self.assertEqual(plan["port"], 3000)                          # the app's port, not the recipe's default
            self.assertEqual(names, ["recipe/Caddyfile", "recipe/Dockerfile", "recipe/Dockerfile.dockerignore",
                                     "src/assets/a.css", "src/index.html"])
            s = bd.recipe_summary(plan)
            self.assertEqual((s["label"], s["port"]), ("Static site (served by Caddy)", 3000))
            self.assertTrue(all("@sha256:" in i for i in s["images"]))

    def test_own_dockerfile_wins_unless_the_recipe_is_asked_for(self):
        with tempfile.TemporaryDirectory() as d:
            ctx, j = self.repo(Path(d), {"index.html": "", "Dockerfile": "FROM scratch\n"})
            self.assertIsNone(bd.source_tar(ctx, "shop", j, Path(d) / "s.tar"))
            with tarfile.open(Path(d) / "s.tar") as tf:
                self.assertNotIn("recipe/Dockerfile", tf.getnames())
            j["cfg"]["builder"] = "recipe"
            self.assertEqual(bd.source_tar(ctx, "shop", j, Path(d) / "t.tar")["stack"], "static")

    def test_no_dockerfile_and_no_recipe_or_a_dockerfile_asked_for(self):
        with tempfile.TemporaryDirectory() as d:
            ctx, j = self.repo(Path(d), {"README.md": "x"})
            with self.assertRaisesRegex(bd.BuildError, "no Dockerfile at Dockerfile, and no recipe fits"):
                bd.source_tar(ctx, "shop", j, Path(d) / "s.tar")
            j["cfg"].update(builder="dockerfile")
            with self.assertRaisesRegex(bd.BuildError, "there is no Dockerfile"):
                bd.source_tar(ctx, "shop", j, Path(d) / "s.tar")
            j["cfg"].update(builder="auto", check_target="test")
            with self.assertRaisesRegex(bd.BuildError, "check_target"):
                bd.source_tar(ctx, "shop", j, Path(d) / "s.tar")

    def test_a_job_queued_before_recipes_still_builds_its_dockerfile(self):
        with tempfile.TemporaryDirectory() as d:
            ctx, j = self.repo(Path(d), {"index.html": ""})
            j["cfg"] = {k: v for k, v in j["cfg"].items() if k not in ("builder", "recipe")}
            with self.assertRaisesRegex(bd.BuildError, "there is no Dockerfile"):
                bd.source_tar(ctx, "shop", j, Path(d) / "s.tar")

    def test_eject_writes_a_new_folder_only(self):
        with tempfile.TemporaryDirectory() as d:
            r = {"uses": "recipe", "eject": {"Dockerfile": "FROM x\n", ".patuvra/Caddyfile": ":8080\n"}}
            out = bd.write_eject(r, Path(d) / "new")
            self.assertEqual(sorted(Path(p).name for p in out), ["Caddyfile", "Dockerfile"])
            with self.assertRaisesRegex(bd.BuildError, "not empty"):
                bd.write_eject(r, Path(d) / "new")
            with self.assertRaisesRegex(bd.BuildError, "own Dockerfile"):
                bd.write_eject({"uses": "dockerfile"}, Path(d) / "other")


class Queue(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.ctx = ctx_in(Path(self.t.name))
        self.kicks = []
        self._kick = bd.kick_worker
        bd.kick_worker = lambda: self.kicks.append(1)
        self.cfg = ad.validate("shop", SERVER, PAAS)

    def tearDown(self):
        bd.kick_worker = self._kick
        self.t.cleanup()

    def test_new_head_is_queued_then_building(self):
        rec, state, why = bd.lookup(self.ctx, "shop", self.cfg, COMMIT, TREE, registry=FakeRegistry())
        self.assertEqual((rec, state), (None, "waiting-for-build"))
        self.assertIn("queued", why)
        q = bd.queued(self.ctx, "shop")
        self.assertEqual((q["commit"], q["tree"], q["cfg"]["dockerfile"]), (COMMIT, TREE, "Dockerfile"))
        bd._write(bd.Paths(self.ctx).queue / "shop.json", {**q, "started": 1, "started_at": "now"})
        self.assertEqual(bd.lookup(self.ctx, "shop", self.cfg, COMMIT, TREE)[1], "building")
        self.assertEqual(len(self.kicks), 2)

    def test_a_newer_head_replaces_the_waiting_request(self):
        bd.request(self.ctx, "shop", self.cfg, COMMIT, TREE)
        bd.request(self.ctx, "shop", self.cfg, "d" * 40, "e" * 40)
        self.assertEqual(bd.queued(self.ctx, "shop")["commit"], "d" * 40)

    def test_finished_build_by_commit_or_tree(self):
        reg = FakeRegistry()
        reg.manifests[("shop", "sha256:" + "1" * 64)] = b"{}"
        P = bd.Paths(self.ctx)
        P.records.mkdir(parents=True)
        bd._save_record(P, "shop", {"id": "1", "sha": "b" * 40, "tree": TREE, "state": "ok", "digest": "sha256:" + "1" * 64})
        rec, state, _ = bd.lookup(self.ctx, "shop", self.cfg, COMMIT, TREE, registry=reg)
        self.assertEqual((rec["id"], state), ("1", ""))              # same content, built for another commit
        reg.manifests.clear()                                         # gone from the registry: build again
        self.assertEqual(bd.lookup(self.ctx, "shop", self.cfg, COMMIT, TREE, registry=reg)[1], "waiting-for-build")

    def test_failed_build_waits_for_a_push_or_retry(self):
        P = bd.Paths(self.ctx)
        P.records.mkdir(parents=True)
        bd._save_record(P, "shop", {"id": "2", "sha": COMMIT, "tree": TREE, "state": "failed", "detail": "npm ci failed"})
        rec, state, why = bd.lookup(self.ctx, "shop", self.cfg, COMMIT, TREE, registry=FakeRegistry())
        self.assertEqual(state, "build-failed")
        self.assertIn("npm ci failed", why)
        self.assertIsNone(bd.queued(self.ctx, "shop"))
        self.assertEqual(bd.lookup(self.ctx, "shop", self.cfg, COMMIT, TREE, retry=True, registry=FakeRegistry())[1],
                         "waiting-for-build")
        self.assertEqual(bd.queued(self.ctx, "shop")["commit"], COMMIT)

    def test_an_image_of_a_recipe_that_does_not_know_the_command_is_built_anew(self):
        """A release command that was added later: its program may be missing in an image that was made before (R14-356)."""
        reg, P, run = FakeRegistry(), bd.Paths(self.ctx), ["prisma", "migrate", "deploy"]
        reg.manifests[("shop", "sha256:" + "1" * 64)] = b"{}"
        P.records.mkdir(parents=True)
        cfg = {**self.cfg, "runs": [run]}
        for more, builds in (({"recipe": "Next.js", "runs": []}, True), ({"recipe": "Next.js", "runs": [["node", "work.js"]]}, True), ({"recipe": "Next.js", "runs": [["node", "work.js"], run]}, False),
                             ({"recipe": "Next.js"}, False), ({}, False), ({"runs": []}, False)):             # built by 0.26, which says nothing; a Dockerfile of its own
            for state in ("ok", "failed"):
                with self.subTest(more=more, state=state):
                    rec = {"id": "3", "sha": COMMIT, "tree": TREE, "state": state, "digest": "sha256:" + "1" * 64, "detail": "npm ci failed", **more}
                    with mock.patch.object(bd, "records", lambda ctx, app, rec=rec: [rec]):
                        got = bd.lookup(self.ctx, "shop", cfg, COMMIT, TREE, dry_run=True, registry=reg)[:2]
                        self.assertEqual(got, (None, "waiting-for-build") if builds else (rec, "") if state == "ok" else (None, "build-failed"))
                        self.assertEqual(bd.lookup(self.ctx, "shop", self.cfg, COMMIT, TREE, dry_run=True, registry=reg)[1], "" if state == "ok" else "build-failed")
                        self.assertEqual(bd.outgrown(self.ctx, "shop", cfg, COMMIT), builds)
                        self.assertFalse(bd.outgrown(self.ctx, "shop", self.cfg, COMMIT) or bd.outgrown(self.ctx, "shop", cfg, "d" * 40))

    def test_what_the_apps_files_have_the_image_run(self):
        repo = Path(self.t.name) / "state-repo"
        (repo / "apps/shop").mkdir(parents=True)
        self.ctx.repo = repo
        paas = {**PAAS, "autodeploy": {**SERVER, "also": ["worker"]}, "release": {"command": ["prisma", "migrate", "deploy"]},
                "jobs": {"clean": {"command": ["node", "clean.js"]}, "dump": {"command": ["pg_dump"], "service": "db"}, "late": {"command": ["tsx", "a.ts"], "service": "worker"}}}
        compose = {"services": {"web": {"image": "a"}, "worker": {"image": "a", "command": ["npm", "run", "work"]}, "db": {"image": "b", "command": ["postgres"]}}}
        p = types.SimpleNamespace(load_paas=lambda r, app: paas, normalize_compose=lambda path: compose)
        got = bd.with_runs(p, self.ctx, "shop", self.cfg)
        self.assertEqual(got, {**self.cfg, "runs": [["prisma", "migrate", "deploy"], ["node", "clean.js"], ["tsx", "a.ts"], ["npm", "run", "work"]]})
        own = {**self.cfg, "builder": "dockerfile"}
        self.assertIs(bd.with_runs(p, self.ctx, "shop", own), own, "it says itself what is in it")
        paas = {**PAAS, "autodeploy": SERVER}
        compose = {}
        self.assertEqual(bd.with_runs(p, self.ctx, "shop", self.cfg)["runs"], [])
        bd.request(self.ctx, "shop", got, COMMIT, TREE)
        self.assertEqual(bd.queued(self.ctx, "shop")["cfg"]["runs"], got["runs"], "the build is told")

        def broken(*_):
            raise pctl.PctlError("compose.yaml: line 3")
        for more in ({"load_paas": broken, "normalize_compose": lambda path: {}}, {"load_paas": lambda r, app: PAAS, "normalize_compose": broken}):
            self.assertIs(bd.with_runs(types.SimpleNamespace(PctlError=pctl.PctlError, **more), self.ctx, "shop", self.cfg), self.cfg, "files that cannot be read stop no build")

    def test_dry_run_queues_nothing(self):
        state = bd.lookup(self.ctx, "shop", self.cfg, COMMIT, TREE, dry_run=True, registry=FakeRegistry())[1]
        self.assertEqual(state, "waiting-for-build")
        self.assertIsNone(bd.queued(self.ctx, "shop"))
        self.assertEqual(self.kicks, [])

    def test_records_keep_the_newest_and_their_logs(self):
        P = bd.Paths(self.ctx)
        (P.logs / "shop").mkdir(parents=True)
        P.records.mkdir(parents=True)
        for i in range(bd.RECORDS_KEPT + 3):
            log = P.logs / "shop" / f"{i}.log"
            log.write_text("x")
            bd._save_record(P, "shop", {"id": str(i), "sha": COMMIT, "state": "ok", "log": str(log)})
        recs = bd.records(self.ctx, "shop")
        self.assertEqual((len(recs), recs[0]["id"]), (bd.RECORDS_KEPT, str(bd.RECORDS_KEPT + 2)))
        self.assertEqual(len(list((P.logs / "shop").iterdir())), bd.RECORDS_KEPT)


class BringIn(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.dir = Path(self.t.name)
        self.cfg = ad.validate("shop", SERVER, PAAS)

    def tearDown(self):
        self.t.cleanup()

    def imported(self, **kw):
        data, digest, _ = oci_archive(**kw)
        p = self.dir / "image.tar"
        p.write_bytes(data)
        reg = FakeRegistry()
        bd.import_image(p, "shop", "build-x", reg, self.dir)
        return reg, digest

    def test_checked_build_is_deployed_by_digest(self):
        reg, digest = self.imported()
        local, named = ad.bring_in_server(None, "shop", self.cfg, {"sha": COMMIT, "digest": digest}, TREE, registry=reg)
        self.assertEqual((local, named), (f"127.0.0.1:5000/shop@{digest}", COMMIT))

    def test_mismatches_are_refused(self):
        reg, digest = self.imported()
        for entry, tree in (({"sha": "b" * 40, "digest": digest}, TREE), ({"sha": COMMIT, "digest": digest}, "f" * 40),
                            ({"sha": COMMIT, "digest": "sha256:" + "0" * 64}, TREE), ({"sha": COMMIT, "digest": "x"}, TREE)):
            with self.subTest(entry=entry, tree=tree), self.assertRaises(ad.AutodeployError):
                ad.bring_in_server(None, "shop", self.cfg, entry, tree, registry=reg)


class Shown(unittest.TestCase):
    """The status shows the build behind what ships, not an older failure of a commit that is no longer the head."""
    OLD_FAIL = {"id": "old-2", "state": "failed"}
    OK = {"id": "new-1", "state": "ok"}

    def test_build_behind_the_current_deploy(self):
        rec = {"state": "awaiting-approval", "build": {"id": "new-1"}}
        self.assertIs(ad.build_behind(rec, [self.OLD_FAIL, self.OK]), self.OK)

    def test_a_failed_head_shows_its_failure(self):
        rec = {"state": "build-failed", "build": {"id": "new-1"}}
        self.assertIs(ad.build_behind(rec, [self.OLD_FAIL, self.OK]), self.OLD_FAIL)

    def test_no_deploy_yet_shows_the_newest(self):
        self.assertIs(ad.build_behind({}, [self.OLD_FAIL, self.OK]), self.OLD_FAIL)
        self.assertIsNone(ad.build_behind({}, []))


if __name__ == "__main__":
    unittest.main()
