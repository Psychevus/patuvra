"""What the build worker (root) spends on what the build VM hands it (R11-15).

The build VM writes the image archive root imports and answers on QEMU's monitor socket. Up to here root read the
archive's index.json whole, followed every manifest an index names however many and however nested, listed every
entry of the archive, and read the monitor's lines to their end: a build VM whose guest was taken over (or a QEMU
that was) could make the root process that imports a build spend gigabytes or run for hours. Each case runs in a
child limited to 1 GiB of address space and a time limit; the answer must be the build's refusal, quickly.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIMIT_AS = 1 << 30
SECONDS = 10

PRELUDE = textwrap.dedent('''
    import json, os, resource, sys, time, types
    sys.path.insert(0, sys.argv[1])
    from pathlib import Path
    import builder
    t = Path(sys.argv[2])

    class Reg:
        def has(self, app, digest):
            return False

    def measure(fn):
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        t0 = time.process_time()          # its own work: what else the machine does is not in it
        try:
            fn(); err = None
        except Exception as e:
            err = f"{type(e).__name__}: {str(e)[:120]}"
        print(json.dumps({"seconds": round(time.process_time() - t0, 2), "error": err,
                          "added_mb": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // 1024}))
''')


def child(body: str, tmp: Path) -> dict:
    try:
        p = subprocess.run([sys.executable, "-c", PRELUDE + textwrap.dedent(body), str(ROOT / "pctl"), str(tmp)],
                           capture_output=True, text=True, timeout=SECONDS * 6,
                           preexec_fn=lambda: __import__("resource").setrlimit(
                               __import__("resource").RLIMIT_AS, (LIMIT_AS, LIMIT_AS)))
    except subprocess.TimeoutExpired:
        return {"seconds": SECONDS * 6, "error": "still importing when stopped", "added_mb": None}
    lines = [ln for ln in p.stdout.splitlines() if ln.startswith("{")]
    return json.loads(lines[-1]) if lines else {"seconds": None, "error": f"crashed: {p.stderr.strip()[-200:]}",
                                                "added_mb": None}


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def archive(path: Path, index: bytes, blobs: list[bytes], extra: int = 0) -> None:
    with tarfile.open(path, "w") as tf:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        add("index.json", index)
        add("oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        for b in blobs:
            add(f"blobs/sha256/{sha(b)[7:]}", b)
        for i in range(extra):
            add(f"x/{i}", b"")


class Archive(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="build-archive-"))
        self.addCleanup(__import__("shutil").rmtree, self.t, True)

    def imports(self) -> dict:
        return child(f'''
            measure(lambda: builder.import_image(t / "image.tar", "shop", "build-x", Reg(), t))
        ''', self.t)

    def assert_refused(self, r: dict, why: str):
        self.assertIsNotNone(r["seconds"], r)
        self.assertLess(r["seconds"], SECONDS, r)
        self.assertLess(r["added_mb"] or 0, 150, r)
        self.assertTrue(str(r["error"]).startswith("BuildError"), r)
        self.assertIn(why, r["error"])

    def test_a_huge_index_is_refused_before_it_is_parsed(self):
        body = b'{"manifests": [' + b"{}," * ((60 << 20) // 3) + b"{}]}"
        archive(self.t / "image.tar", body, [])
        self.assert_refused(self.imports(), "index.json is larger than")

    def test_indexes_naming_indexes_are_not_followed_forever(self):
        leaf = b'{"manifests": []}'
        entry = lambda b: {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": sha(b), "size": len(b)}
        mid = json.dumps({"manifests": [entry(leaf)] * 5000}).encode()        # 5,000 leaves
        top = json.dumps({"manifests": [entry(mid)] * 5000}).encode()         # 5,000 mids: 25 million visits
        archive(self.t / "image.tar", json.dumps({"manifests": [entry(top)]}).encode(), [leaf, mid, top])
        self.assert_refused(self.imports(), "more than 256 manifests")

    def test_an_archive_of_endless_entries_is_refused(self):
        archive(self.t / "image.tar", b'{"manifests": []}', [], extra=100_001)
        self.assert_refused(self.imports(), "more than 100000 entries")

    def test_a_deep_index_is_the_builds_refusal(self):
        archive(self.t / "image.tar", b"[" * 100_000 + b"]" * 100_000, [])
        self.assert_refused(self.imports(), "unreadable index")


class Monitor(unittest.TestCase):
    def test_a_monitor_line_that_never_ends_is_refused(self):
        t = Path(tempfile.mkdtemp(prefix="build-qmp-"))
        self.addCleanup(__import__("shutil").rmtree, t, True)
        r = child('''
            import socket, threading
            P = types.SimpleNamespace(qmp=t / "qmp.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(P.qmp)); srv.listen(1)

            def qemu():                          # a monitor that sends 1.5 GB without a newline
                c, _ = srv.accept()
                chunk = b"x" * (1 << 20)
                try:
                    for _ in range(1536):
                        c.sendall(chunk)
                except OSError:
                    pass
                c.close()
            threading.Thread(target=qemu, daemon=True).start()
            builder.vm_active = lambda: True
            measure(lambda: builder._qmp(P, "cont"))
        ''', t)
        self.assertIsNotNone(r["seconds"], r)
        self.assertLess(r["seconds"], SECONDS, r)
        self.assertLess(r["added_mb"] or 0, 150, r)
        self.assertTrue(str(r["error"]).startswith("BuildError"), r)


if __name__ == "__main__":
    unittest.main()
