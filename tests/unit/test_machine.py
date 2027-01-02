"""One place knows the server's processor (pctl/machine.py, host/os.sh), and everything that differs asks it (R15-47).

No release has run on ARM64 (docs/install.md, "ARM64"): these tests make the platform take this machine for one and look at what it would do there, up to
0.27 the same as on x86_64 in thirty places. What an ARM64 server really does is the release gate's to say.
"""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(ROOT / "tools" / "release"), str(Path(__file__).resolve().parent)]
import autodeploy  # noqa: E402
import builder  # noqa: E402
import catalog  # noqa: E402
import doctor  # noqa: E402
import images  # noqa: E402
import intake  # noqa: E402
import machine  # noqa: E402
import machines  # noqa: E402
import standby  # noqa: E402
import standbycare  # noqa: E402
import test_builder as tb  # noqa: E402
import test_catalog as tc  # noqa: E402
import test_standby as ts  # noqa: E402
from test_autodeploy import pctl  # noqa: E402

ARM = {"os": "linux", "architecture": "arm64"}
AMD = {"os": "linux", "architecture": "amd64"}


def on(arch: str):
    return mock.patch.object(machine, "ARCH", arch)


class Names(unittest.TestCase):
    def test_the_kernels_word_becomes_dockers(self):
        self.assertEqual([machine.of(x) for x in ("x86_64", "aarch64", "arm64", "riscv64")], ["amd64", "arm64", "arm64", "riscv64"])

    def test_ours_is_this_processor_and_nothing_that_is_not_said(self):
        with on("arm64"):
            self.assertEqual(machine.platform(), "linux/arm64")
            self.assertEqual([machine.is_ours(x) for x in (ARM, AMD, {"os": "windows", "architecture": "arm64"}, {}, None, "arm64")],
                             [True, False, False, False, False, False])
        self.assertEqual(machine.named(None), "of no platform")

    def test_only_what_the_gate_ran_on_is_promised(self):
        self.assertIsNone(machine.why_not("amd64"))
        self.assertIn("arm64", machine.why_not("arm64"))

    def test_the_shell_says_the_same(self):
        for kernel, tried in (("x86_64", "0"), ("aarch64", "1"), ("riscv64", "1")):
            with tempfile.TemporaryDirectory() as d:
                shim(Path(d), "uname", f'echo {kernel}')
                r = subprocess.run(["bash", "-c", f". {ROOT}/host/os.sh; os_arch; os_tried; echo $?"], text=True, capture_output=True, timeout=20,
                                   env={"PATH": f"{d}:{os.environ['PATH']}"})
            self.assertEqual(r.stdout.split(), [machine.of(kernel), tried], r.stderr)


def shim(d: Path, name: str, body: str) -> None:
    (d / name).write_text(f"#!/bin/bash\n{body}\n")
    (d / name).chmod(0o755)


class Images(unittest.TestCase):
    """What is built for, taken from and refused of each processor."""

    def test_a_build_is_made_for_this_processor_in_both_ways_of_building(self):
        for arch in ("arm64", "amd64"):
            with on(arch):
                self.assertIn(f"--platform linux/{arch} ", builder.build_command(tb.job()))
                self.assertIn(f"platform=linux/{arch}", builder.ctr_command(tb.job()))
                self.assertIn(f"platform=linux/{arch}", builder.ctr_probe_command("x@sha256:1"))

    def test_the_archives_image_for_this_processor_is_brought_in(self):
        data, digest, config = tb.oci_archive(arch="arm64", extra_platform=False)
        with tempfile.TemporaryDirectory() as d:
            tar = Path(d) / "image.tar"
            tar.write_bytes(data.replace(b'"architecture": "amd64"}}]', b'"architecture": "arm64"}}]'))
            with self.assertRaisesRegex(builder.BuildError, "no linux/amd64 image"), on("amd64"):
                builder.import_image(tar, "shop", "t", tb.FakeRegistry(), Path(d))
            with on("arm64"):
                self.assertEqual(builder.import_image(tar, "shop", "t", tb.FakeRegistry(), Path(d))[:2], (digest, config))

    def test_an_image_for_another_is_refused_wherever_one_comes_in(self):
        config = tb.oci_archive(arch="amd64")[2]
        claims = {"sha": tb.COMMIT, "repository": "Acme/shop"}
        with on("amd64"):
            builder.check_config(config, tb.job())
            intake.check_config(config, claims)
        with on("arm64"):
            for refused, call in ((builder.BuildError, lambda: builder.check_config(config, tb.job())),
                                  (intake.Refused, lambda: intake.check_config(config, claims)),
                                  (autodeploy.AutodeployError, lambda: autodeploy.check_image(config, tb.TREE, {}))):
                with self.assertRaisesRegex(refused, "linux/amd64.*linux/arm64"):
                    call()

    def test_of_an_index_the_one_for_this_processor_is_taken(self):
        def of(arch):
            config = json.dumps({**AMD, "architecture": arch, "config": {}}).encode()
            m = json.dumps({"schemaVersion": 2, "mediaType": intake.MANIFEST_TYPES[0], "config": {"digest": tb.sha(config), "size": len(config)},
                            "layers": [{"digest": tb.sha(b"l"), "size": 1}]}).encode()
            return config, m
        parts = {a: of(a) for a in ("amd64", "arm64")}
        index = json.dumps({"schemaVersion": 2, "mediaType": images.INDEX_TYPES[0], "manifests": [
            {"digest": tb.sha(m), "size": len(m), "platform": {**AMD, "architecture": a}} for a, (_, m) in parts.items()]}).encode()
        held = {tb.sha(x): x for pair in parts.values() for x in pair}

        def up(req, timeout=None):
            what = req.full_url.rsplit("/", 1)[1]
            raw = held.get(what, index)
            return tc.Resp(raw, "" if "/blobs/" in req.full_url else json.loads(raw).get("mediaType", ""))
        for arch in parts:
            with on(arch):
                self.assertEqual(images.resolve("ghcr.io/a/b:1", up, public=lambda h: True)["digest"], tb.sha(parts[arch][1]))
        with on("riscv64"), self.assertRaisesRegex(images.ImageError, "no linux/riscv64 image .it has linux/amd64, linux/arm64"):
            images.resolve("ghcr.io/a/b:1", up, public=lambda h: True)

    def test_the_build_machine_is_one_that_exists_there(self):
        """ARM has no BIOS inside QEMU, and its console has another name: the build VM never started, and never said that it was ready."""
        paths = builder.Paths(mock.Mock(p={}))
        with mock.patch.object(builder, "QEMU", machine.QEMU["arm64"]), mock.patch.object(builder, "opt", lambda ctx, k: 1):
            a = builder.qemu_args(None, paths, disk=Path("d"), cache=None, seed=None)
        self.assertEqual(a[0], "/usr/bin/qemu-system-aarch64")
        self.assertTrue(a[a.index("-machine") + 1].startswith("virt,"))
        self.assertIn("-bios", a)
        with mock.patch.object(builder, "opt", lambda ctx, k: 1), mock.patch.object(builder, "QEMU", machine.QEMU["amd64"]):
            self.assertNotIn("-bios", builder.qemu_args(None, paths, disk=Path("d"), cache=None, seed=None))


class ReadyMade(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        env = mock.patch.dict(os.environ, {"PAAS_CATALOG_TMP": t.name})
        env.start()
        self.addCleanup(env.stop)
        self.manifest, self.digest, self.blobs = tc.image("arm64")
        self.file = self.d / "apps.toml"
        self.ctx, self.reg = tc.Ctx(self.d), tc.Registry()

    def entries(self, arm: str = "") -> None:
        text = tc.ENTRY.format(digest="sha256:" + "a" * 64)
        self.file.write_text(text.replace('user = "1000', f'digest_arm64 = "{arm}"\nuser = "1000') if arm else text)

    def test_each_processor_gets_its_own_digest(self):
        self.entries(self.digest)
        with on("arm64"):
            self.assertEqual(catalog.fetch(self.ctx, "demo", self.reg, tc.Upstream(self.manifest, self.blobs), self.file)["image"],
                             f"127.0.0.1:5000/catalog/demo@{self.digest}")
        with on("amd64"):
            self.assertEqual(catalog.entry("demo", self.file)["digest"], "sha256:" + "a" * 64)

    def test_an_app_without_an_image_for_this_one_says_so(self):
        self.entries()
        with on("arm64"):
            row = catalog.status(self.ctx, self.reg, self.file)["apps"][0]
            self.assertEqual((row["state"], row["image"]), ("failed", None))
            self.assertIn("linux/arm64", row["error"])
            up = tc.Upstream(self.manifest, self.blobs)
            with self.assertRaisesRegex(catalog.CatalogError, "linux/arm64"):
                catalog.fetch(self.ctx, "demo", self.reg, up, self.file)
            self.assertEqual(up.seen, [])

    def test_a_digest_that_is_none_is_refused(self):
        self.entries("latest")
        with self.assertRaisesRegex(catalog.CatalogError, "linux/arm64 manifest"):
            catalog.entries(self.file)

    def test_the_shipped_ones_have_both(self):
        for arch in machine.QEMU:
            with on(arch):
                self.assertTrue(all(e["digest"] for e in catalog.entries().values()))


class Programs(unittest.TestCase):
    """restic and age: the build for this processor, checked against its own digest."""

    def fetch(self, kernel: str, spoil: str = "") -> tuple[subprocess.CompletedProcess, str]:
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        d = Path(t.name)
        for x in ("bin", "host", "lib", "src/age", "none"):
            (d / x).mkdir(parents=True)
        tools = (ROOT / "host" / "tools.sh").read_text()
        pin = dict(re.findall(r'^([A-Z0-9_]+)="([^"]+)"', tools, re.M))
        shim(d / "src", "restic", f'echo "restic {pin["RESTIC_VERSION"]} compiled"')
        for n in ("age", "age-keygen", "age-inspect", "LICENSE"):
            shim(d / "src" / "age", n, f'echo v{pin["AGE_VERSION"]}')
        subprocess.run(["bzip2", "-k", str(d / "src" / "restic")], check=True)
        subprocess.run(["tar", "-C", str(d / "src"), "-czf", str(d / "src" / "a.tgz"), "age"], check=True)
        for key, f in (("RESTIC_SHA256", "restic.bz2"), ("AGE_SHA256", "a.tgz")):
            made = hashlib.sha256((d / "src" / f).read_bytes()).hexdigest()
            for arch, k in (("amd64", key), ("arm64", key + "_ARM64")):
                tools = tools.replace(pin[k], made if arch == machine.of(kernel) and k != spoil else "0" * 64)
        (d / "host" / "tools.sh").write_text(tools)
        (d / "host" / "os.sh").write_text((ROOT / "host" / "os.sh").read_text())
        shim(d / "bin", "uname", f"echo {kernel}")
        shim(d / "bin", "curl", f'echo "$4" >> {d}/asked; case $4 in *restic*) cp {d}/src/restic.bz2 "$3" ;; *) cp {d}/src/a.tgz "$3" ;; esac')
        r = subprocess.run(["bash", str(d / "host" / "tools.sh"), "fetch"], text=True, capture_output=True, timeout=60,
                           env={"PATH": f"{d}/bin:{os.environ['PATH']}", "LIB": str(d / "lib"), "PAAS_BIN": str(d / "none")})
        return r, (d / "asked").read_text() if (d / "asked").exists() else ""

    def test_the_build_of_each_processor(self):
        for kernel, arch in (("x86_64", "amd64"), ("aarch64", "arm64")):
            r, asked = self.fetch(kernel)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(re.findall(r"linux[-_](\w+?)\.", asked), [arch, arch])

    def test_a_file_with_another_digest_is_not_used(self):
        for spoil in ("RESTIC_SHA256_ARM64", "AGE_SHA256_ARM64"):
            r, _ = self.fetch("aarch64", spoil)
            self.assertEqual(r.returncode, 1)
            self.assertIn("could not be fetched", r.stderr)


class Installer(unittest.TestCase):
    """An ARM64 server is refused, unless whoever installs says that it is a look and no more."""

    def ask(self, kernel: str, arm: int, conf: str = "/nowhere") -> subprocess.CompletedProcess:
        block = re.search(r"^\[\[ ! -e \$CONF \]\] [^\n]*\ncase \$\(os_arch\):\$ARM in\n.*?^esac\n", (ROOT / "install.sh").read_text(), re.S | re.M).group(0)
        with tempfile.TemporaryDirectory() as d:
            shim(Path(d), "uname", f"echo {kernel}")
            return subprocess.run(["bash", "-c", f'say() {{ echo "$*"; }}; die() {{ echo "$*" >&2; exit 1; }}; ARM={arm}; CONF={conf}; . {ROOT}/host/os.sh\n{block}echo on'],
                                  text=True, capture_output=True, timeout=20, env={"PATH": f"{d}:{os.environ['PATH']}"})

    def test_what_happens_on_each(self):
        self.assertEqual(self.ask("x86_64", 0).stdout, "on\n")
        r = self.ask("aarch64", 0)
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("--try-arm64", r.stderr)
        r = self.ask("aarch64", 1)
        self.assertEqual(r.returncode, 0)
        self.assertIn("no release has been tried", r.stdout)
        self.assertEqual(self.ask("riscv64", 1).returncode, 1)
        self.assertEqual(self.ask("aarch64", 0, "/etc/hostname").stdout, "on\n")     # `--finish` on one that is installed: it ended there at first

    def test_the_doctor_goes_on_saying_it(self):
        def said(arch):
            with tempfile.TemporaryDirectory() as d, on(arch):
                ctx = tc.Ctx(Path(d))
                r = doctor.Run(pctl, ctx, False)
                doctor._machine(r, None, None)
                return [(f["severity"], f["title"]) for f in r.out]
        self.assertEqual(said("amd64"), [])
        self.assertEqual(said("arm64"), [("info", "No release has been tried on this server's processor")])


class Pair(unittest.TestCase):
    """A standby whose processor is not its primary's has everything and can start nothing."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.inc = Path(t.name) / "in"
        (self.inc / "state").mkdir(parents=True)
        out = mock.patch.object(standby, "_reaches", return_value=True)
        out.start()
        self.addCleanup(out.stop)

    def plan(self, force=False, **beat) -> dict:
        ts.heard(self.inc, standby.STALE_HEARTBEAT + 5, **beat)
        return standby.plan_promote(None, pctl, None, incoming=self.inc, probe=False, force=force)

    def test_a_takeover_is_refused_and_can_be_forced(self):
        with on("amd64"):
            self.assertEqual(self.plan(arch="amd64")["blockers"], [])
            self.assertEqual(self.plan()["blockers"], [])                      # a primary of 0.27 does not say it
            self.assertRegex(" ".join(self.plan(arch="arm64")["blockers"]), "this server is amd64, its primary arm64")
            self.assertEqual(self.plan(force=True, arch="arm64")["blockers"], [])

    def test_it_is_told_long_before(self):
        f = standbycare.findings({"heartbeat": {"age": 5}, "services": {}, "incoming": "/x", "other_processor": "this server is amd64, its primary arm64"})
        self.assertEqual([(x["severity"], x["title"]) for x in f], [("high", "This standby has another processor than its primary")])


class TestVM(unittest.TestCase):
    """R15-121: the first gate on a host that had got a way to the internet over IPv6 ended before its first step. The test VM's network card was asked
    for with `ipv6=on`, and QEMU takes that alone for "IPv6 only": no address of IPv4, and SSH is forwarded to that one."""

    def net(self, host_has_v6: bool) -> dict:
        with tempfile.TemporaryDirectory() as d:
            shim(Path(d), "ip", f"exit {0 if host_has_v6 else 2}")
            r = subprocess.run(["bash", "-euo", "pipefail", "-c", f". {ROOT}/poc/vm/image.sh; guest_net 47222"], capture_output=True, text=True,
                               env={"PATH": f"{d}:/usr/bin:/bin"})
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        kind, _, rest = r.stdout.strip().partition(",")
        self.assertEqual(kind, "user")
        return dict(one.split("=", 1) for one in rest.split(","))

    def test_FIX_its_network_is_the_same_on_every_host_and_has_ipv4(self):
        a, b = self.net(True), self.net(False)
        self.assertEqual(a, b)
        self.assertEqual((a["ipv4"], a["ipv6"]), ("on", "off"), "both are named: QEMU takes one alone for that one only")
        self.assertEqual(a["hostfwd"], "tcp:127.0.0.1:47222-:22", "SSH answers on this host only")

    def test_the_vm_is_started_with_it(self):
        text = (ROOT / "poc" / "vm" / "create.sh").read_text()
        self.assertEqual(re.findall(r"-netdev (\S+ \S+)", text), ['"$(guest_net "$PORT")"'])


class Pins(unittest.TestCase):
    """tools/release/machines.py: is each pin there for both?"""

    def test_an_image_that_is_there_for_one_only_is_named(self):
        def index(*archs):
            return json.dumps({"manifests": [{"digest": "sha256:" + a, "platform": {"os": "linux", "architecture": a}} for a in archs]}).encode()
        held = {"both": index("amd64", "arm64"), "one": index("amd64"), "alone": b'{"schemaVersion": 2}'}
        pins = [{"type": "container", "name": f"docker.io/x/{n}", "version": "1", "hashes": [{"content": hashlib.sha256(b).hexdigest()}],
                 "properties": [{"value": "platform"}]} for n, b in held.items()]
        pins.append({**pins[0], "name": "docker.io/x/moved", "hashes": [{"content": "0" * 64}]})
        with mock.patch.object(machines.sbom, "components", return_value=pins):
            got = dict(machines.images(ROOT, lambda url, headers=None: held.get(url.split("/v2/x/")[1].split("/")[0], held["both"])))
        self.assertEqual(got.pop("docker.io/x/both:1"), "")
        self.assertRegex(got.pop("docker.io/x/moved:1"), "the registry answers sha256:")
        self.assertEqual(got, {"docker.io/x/one:1": "not for arm64", "docker.io/x/alone:1": "not for amd64, arm64"})

    def test_a_catalog_entry_gets_the_digest_of_the_tag_it_was_reviewed_under(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "apps.toml"
            for now, written in (("a", 1), ("b", 0)):                   # the tag has moved: nobody has looked at that image
                f.write_text(tc.ENTRY.format(digest="sha256:" + "a" * 64))
                index = json.dumps({"manifests": [{"digest": "sha256:" + x * 64, "platform": {"os": "linux", "architecture": arch}}
                                                  for arch, x in (("amd64", now), ("arm64", "c"))]}).encode()
                found = machines.apps(f, lambda url, headers=None: index)
                self.assertEqual(machines.write(f, found), written)
                self.assertEqual(f'digest_arm64 = "sha256:{"c" * 64}"' in f.read_text(), bool(written))


if __name__ == "__main__":
    unittest.main()
