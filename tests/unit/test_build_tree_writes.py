"""Root's tools write their outputs in the build tree without following a link (R11-3, a residual of R8-12).

The build tree (/var/lib/paas-build) is written by others: the build VM's user owns run/ and cache/ (qemu writes the
guest's disks and console there), and up to 0.23 the console broker could write all of it. R8-12 put pctl's own writes
there through safefs, but root's tools still wrote by name: ssh-keygen the build keys, curl the cloud image, qemu-img
the disks, cloud-localds the seed, and root then chowned and chmodded them by name. A link left at one of those names
made root create or truncate another file (measured with the real ssh-keygen: it writes the public key through a link
and creates the private key where a dangling link points) and give it to the build user. Root's console reads followed
a link too, and an error showed what they read.

The fake tool below writes its output path by name, following links, as qemu-img, cloud-localds and curl do; ssh-keygen
is the real one. On 0.22.0 and aa89ac7 these tests fail (release/evidence/apex3/build_tree-*.txt).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import builder  # noqa: E402

ME = types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
OUTPUT_AT = {"qemu-img": -1, "cloud-localds": 1}       # where each tool takes its output path


def fake_tool(args, **kw):
    """Write the output path by name, following a link, the way the real tools do."""
    name = Path(args[0]).name
    if name == "curl":
        out = args[args.index("-o") + 1]
    elif name == "qemu-img" and args[1] == "create":
        out = args[-2] if args[-1].endswith("G") else args[-1]
    elif name in OUTPUT_AT:
        out = args[OUTPUT_AT[name]]
    else:
        raise builder.BuildError(f"{name}: not part of this test")
    with open(out, "w") as f:
        f.write(f"written by {name}\n")
    return subprocess.CompletedProcess(args, 0, "", "")


class Tree(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.P = builder.Paths(types.SimpleNamespace(p={"build_dir": str(self.t / "build")}))
        for d in (self.P.root, self.P.images, self.P.ssh, self.P.run, self.P.cache, self.P.tmp):
            d.mkdir(parents=True, exist_ok=True)
        self.victim = self.t / "victim"
        self.victim.write_text("root's file\n")
        os.chmod(self.victim, 0o644)
        self.absent = self.t / "absent"
        for p in (mock.patch.object(builder, "_ensure_user", return_value=os.getuid()),
                  mock.patch.object(builder.pwd, "getpwnam", return_value=ME)):
            p.start()
            self.addCleanup(p.stop)

    def untouched(self):
        self.assertEqual(self.victim.read_bytes(), b"root's file\n")
        self.assertEqual(self.victim.stat().st_mode & 0o777, 0o644)
        self.assertFalse(self.absent.exists())

    def regular(self, f: Path, mode: int):
        self.assertTrue(f.is_file() and not f.is_symlink(), f)
        self.assertEqual(f.stat().st_mode & 0o777, mode)


@unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen required")
class Keys(Tree):
    def test_the_build_keys_are_made_without_following_a_link(self):
        self.P.key.with_suffix(".pub").symlink_to(self.victim)          # truncated and rewritten up to 0.23
        self.P.host_key.symlink_to(self.absent)                         # created there up to 0.23
        builder._layout(self.P)
        self.untouched()
        for k in (self.P.key, self.P.host_key):
            self.regular(k, 0o600)
            self.regular(k.with_suffix(".pub"), 0o644)
            self.assertIn(b"PRIVATE KEY", k.read_bytes())


class Disks(Tree):
    def test_a_builds_disk_is_made_without_following_a_link(self):
        self.P.base.write_text("base")
        self.P.disk.symlink_to(self.victim)
        with mock.patch.object(builder, "_run", side_effect=fake_tool):
            builder._overlay(self.P)
        self.untouched()
        self.regular(self.P.disk, 0o600)

    def test_a_cache_disk_is_made_without_following_a_link(self):
        (self.P.cache / "shop.qcow2").symlink_to(self.absent)
        with mock.patch.object(builder, "_run", side_effect=fake_tool):
            f = builder._cache_disk(types.SimpleNamespace(p={"build_cache_gb": 1}), self.P, "shop")
        self.untouched()
        self.regular(f, 0o600)

    def test_the_cloud_image_is_fetched_without_following_a_link(self):
        (self.P.images / "SHA256SUMS").symlink_to(self.victim)
        (self.P.images / "SHA256SUMS.gpg").symlink_to(self.absent)
        stop = builder.BuildError("stop before the signature check")

        def tool(args, **kw):
            if Path(args[0]).name == "gpgv":
                raise stop
            return fake_tool(args, **kw)
        with mock.patch.object(builder, "_run", side_effect=tool):          # (no /var/lib/paas-poc here)
            with self.assertRaises(builder.BuildError):
                builder._cloud_image(self.P, lambda s: None)
        self.untouched()
        for f in (builder.CLOUD_IMG, "SHA256SUMS", "SHA256SUMS.gpg"):
            self.regular(self.P.images / f, 0o600)
        self.assertEqual(list(self.P.root.glob(".make-*")), [])         # nothing left behind


class Console(Tree):
    def test_the_guests_console_is_read_without_following_a_link(self):
        secret = self.t / "secret"
        secret.write_text("root:$6$hash:19000:0:99999:7:::\n")
        self.P.console.symlink_to(secret)
        self.assertNotIn("$6$hash", builder.console_tail(self.P))


class TheBrokerUnit(unittest.TestCase):
    def test_the_broker_cannot_write_the_build_tree(self):
        unit = (ROOT / "host" / "systemd" / "paas-console-broker.service").read_text()
        rw = " ".join(ln.split("=", 1)[1] for ln in unit.splitlines() if ln.startswith("ReadWritePaths="))
        self.assertNotIn("paas-build", rw)


if __name__ == "__main__":
    unittest.main()
