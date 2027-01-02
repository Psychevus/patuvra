"""Release files, signatures and key rotation (docs/release-keys.md): tools/release/attest.py, sbom.py, verify.sh.
Run: python3 -m unittest discover -s tests/unit -v"""
import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = all(shutil.which(t) for t in ("git", "ssh-keygen", "sha256sum", "tar"))
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sbom = load("sbom", "tools/release/sbom.py")
dsse = load("dsse", "tools/release/dsse.py")


class Sbom(unittest.TestCase):
    def test_every_pinned_digest_is_in_the_bill_of_materials(self):
        b = sbom.sbom()
        listed = {h["content"] for c in b["components"] for h in c.get("hashes", [])}
        self.assertEqual(sbom.pinned_digests() - listed, set(), "a pin the SBOM does not know: teach tools/release/sbom.py")

    def test_it_is_cyclonedx_and_reproducible(self):
        a, b = sbom.sbom(), sbom.sbom()
        self.assertEqual(json.dumps(a), json.dumps(b))
        self.assertEqual((a["bomFormat"], a["specVersion"]), ("CycloneDX", "1.6"))
        roles = {p["value"] for c in a["components"] for p in c["properties"] if p["name"] == "patuvra:role"}
        self.assertLessEqual({"proxy", "tunnel", "local registry", "build container", "database service"}, roles)
        for c in a["components"]:
            if c["type"] == "container":
                self.assertRegex(c["purl"], r"^pkg:oci/[^@]+@sha256%3A[0-9a-f]{64}\?repository_url=")


class Extract(unittest.TestCase):
    """attest.py unpacks the tag's archive the same way on Python 3.11.2 (Debian 12, no tarfile filter) as on 3.12."""
    def tar(self, *members):
        import io
        import tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, kind, link in members:
                ti = tarfile.TarInfo(name)
                if kind == "file":
                    ti.size = 2
                    tf.addfile(ti, io.BytesIO(b"ok"))
                else:
                    ti.type, ti.linkname = (tarfile.SYMTYPE if kind == "sym" else tarfile.LNKTYPE), link
                    tf.addfile(ti)
        buf.seek(0)
        return tarfile.open(fileobj=buf)

    def test_without_the_tarfile_filter_the_same_members_are_refused(self):
        attest = load("attest_x", "tools/release/attest.py")
        for native in ([False, True] if hasattr(__import__("tarfile"), "data_filter") else [False]):
            with tempfile.TemporaryDirectory() as d:
                attest.extract(self.tar(("a/b.txt", "file", ""), ("a/l", "sym", "b.txt")), Path(d), native=native)
                self.assertEqual((Path(d) / "a" / "l").read_text(), "ok")
            with tempfile.TemporaryDirectory() as d:      # an absolute name: refused here, made relative by Python
                try:
                    attest.extract(self.tar(("/patuvra-extract-test", "file", "")), Path(d), native=native)
                except BaseException:                       # noqa: B036 - SystemExit or tarfile's own error
                    pass
                self.assertFalse(Path("/patuvra-extract-test").exists())
            for bad in ((("../x", "file", ""),), (("l", "sym", "/etc/passwd"),), (("l", "sym", "../../x"),)):
                with tempfile.TemporaryDirectory() as d, self.assertRaises(BaseException, msg=f"{bad} native={native}"):
                    attest.extract(self.tar(*bad), Path(d), native=native)


@unittest.skipUnless(TOOLS, "needs git, ssh-keygen, sha256sum and tar")
class Release(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.t = Path(self.tmp.name)
        self.repo = t / "repo"
        self.repo.mkdir()
        for rel in load("ev", "tools/release/evidence.py").files(ROOT):   # a checkout, or a copy without .git
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)       # (the install test runs it from one)
            shutil.copy2(ROOT / rel, self.repo / rel)
        self.git("init", "-q"); self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "r")
        self.version = load("ev", "tools/release/evidence.py").tree_version(self.repo)
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "tag", "-a", f"v{self.version}", "-m", "r")
        for k in ("key", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", str(t / k)], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *a, **kw):
        return subprocess.run(["git", "-C", str(self.repo), *a], check=True, capture_output=True, text=True, env={**ENV, **kw})

    def attest(self, out, *extra):
        return subprocess.run(["python3", "-I", str(self.repo / "tools/release/attest.py"), "--repo", str(self.repo),
                               "--tag", f"v{self.version}", "--out", str(out), *extra], capture_output=True, text=True, env=ENV)

    def signers(self, key, opts=""):
        f = self.t / f"signers-{key}"
        f.write_text(f"patuvra-release {opts}{' ' if opts else ''}{' '.join((self.t / f'{key}.pub').read_text().split()[:2])}\n")
        return f

    def verify(self, out, signers):
        return subprocess.run(["bash", str(self.repo / "tools/release/verify.sh"), str(out), str(signers)],
                              capture_output=True, text=True)

    def test_no_release_without_the_gate_and_the_same_bytes_every_time(self):
        r = self.attest(self.t / "a")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("release gate has not proved", r.stderr)
        self.assertEqual(self.attest(self.t / "a", "--without-evidence").returncode, 0)
        self.assertEqual(self.attest(self.t / "b", "--without-evidence").returncode, 0)
        self.assertEqual((self.t / "a" / "SHA256SUMS").read_text(), (self.t / "b" / "SHA256SUMS").read_text())
        prov = json.loads((self.t / "a" / f"patuvra-{self.version}.provenance.json").read_text())
        self.assertEqual(prov["predicateType"], "https://slsa.dev/provenance/v1")
        names = {s["name"] for s in prov["subject"]}
        self.assertEqual(names, {f"patuvra-{self.version}.tar.gz", f"patuvra-{self.version}.sbom.cdx.json"})
        self.assertEqual(prov["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"],
                         self.git("rev-parse", "HEAD").stdout.strip())

    def test_FIX_the_bill_of_materials_names_the_tree_whatever_the_files_modes_became(self):
        """R-01 of the review of 0.27.0: made on Windows, where unpacked files have no executable bit, the published bill named the
        digest of a tree that does not exist, and the provenance beside it the right one."""
        tool = self.t / "windows.py"
        tool.write_text(f"""import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("attest", {str(self.repo / "tools/release/attest.py")!r})
at = importlib.util.module_from_spec(spec)
spec.loader.exec_module(at)
unpack = at.extract
def bare(tf, dest, **kw):
    unpack(tf, dest, **kw)
    for d, _, names in os.walk(dest):
        for n in names:
            if not os.path.islink(os.path.join(d, n)):
                os.chmod(os.path.join(d, n), 0o644)
if sys.argv[1] == "bare":
    at.extract = bare
os.umask(int(sys.argv[2], 8))
at.attest(__import__("pathlib").Path({str(self.repo)!r}), {f"v{self.version}"!r}, __import__("pathlib").Path(sys.argv[3]), require_evidence=False)
""")
        made = {}
        for how, umask in (("modes", "022"), ("modes", "077"), ("bare", "022")):
            out = self.t / f"{how}{umask}"
            r = subprocess.run([sys.executable, "-I", str(tool), how, umask, str(out)], capture_output=True, text=True, env=ENV)
            self.assertEqual(r.returncode, 0, r.stderr)
            made[how, umask] = (out / "SHA256SUMS").read_text()
        self.assertEqual(len(set(made.values())), 1, made)
        digest = load("ev", "tools/release/evidence.py").digest(self.repo)
        bill = (out / f"patuvra-{self.version}.sbom.cdx.json").read_text()
        self.assertEqual(json.loads(bill)["metadata"]["component"]["hashes"], [{"alg": "SHA-256", "content": digest}])

        there = self.t / "unpacked"                                          # sbom.py on its own, on what a person unpacked
        there.mkdir()
        subprocess.run(["tar", "-xzf", str(out / f"patuvra-{self.version}.tar.gz"), "-C", str(there)], check=True)
        root = there / f"patuvra-{self.version}"
        when = self.git("log", "-1", "--format=%ct").stdout.strip()
        ask = lambda *a: subprocess.run([sys.executable, "-I", str(root / "tools/release/sbom.py"), *a], capture_output=True, text=True,
                                        env={**ENV, "SOURCE_DATE_EPOCH": when})
        self.assertEqual(ask(str(root)).stdout, bill)
        self.assertEqual(ask(str(self.repo)).stdout, bill)
        for f in root.rglob("*"):
            if f.is_file() and not f.is_symlink():
                f.chmod(0o644)
        r = ask(str(root))
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("was unpacked without its files' modes", r.stderr)
        self.assertEqual(ask("--digest", digest, str(root)).stdout, bill)
        self.assertEqual(ask("--digest", "abc", str(root)).returncode, 2)

    def test_signed_files_verify_and_anything_else_does_not(self):
        out = self.t / "rel"
        self.assertEqual(self.attest(out, "--without-evidence").returncode, 0)
        self.sign(out)
        self.assertEqual(self.verify(out, self.signers("key")).returncode, 0)
        self.assertNotEqual(self.verify(out, self.signers("other")).returncode, 0)        # someone else's key
        with open(out / f"patuvra-{self.version}.sbom.cdx.json", "a") as f:
            f.write(" ")
        self.assertNotEqual(self.verify(out, self.signers("key")).returncode, 0)          # a file changed on the way

    def sign(self, out, key="key", envelope=True):
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(self.t / key), "-n", "patuvra-release", str(out / "SHA256SUMS")], check=True, capture_output=True)
        if envelope:
            prov = out / f"patuvra-{self.version}.provenance.json"
            r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/release/dsse.py"), "sign", str(prov), "--key", str(self.t / key), "--out",
                                str(out / f"patuvra-{self.version}.intoto.jsonl")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_provenance_has_a_signed_envelope_of_its_own(self):
        """W-F-SUPPLY: up to 0.27 only SHA256SUMS was signed, so a provenance that somebody passed on alone said nothing about who vouches for it."""
        out = self.t / "rel"
        self.assertEqual(self.attest(out, "--without-evidence").returncode, 0)
        self.sign(out)
        prov, env = out / f"patuvra-{self.version}.provenance.json", out / f"patuvra-{self.version}.intoto.jsonl"
        good, key, other = env.read_bytes(), self.signers("key"), self.signers("other")
        r = self.verify(out, key)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("provenance: in a signed envelope, by patuvra-release", r.stdout)
        # read by nothing of ours: the format's own encoding, the key's own signature
        e = json.loads(good)
        body = base64.b64decode(e["payload"])
        self.assertEqual((e["payloadType"], body), ("application/vnd.in-toto+json", prov.read_bytes()))
        pae = b"DSSEv1 " + b" ".join([str(len(e["payloadType"])).encode(), e["payloadType"].encode(), str(len(body)).encode(), body])
        blob = base64.b64encode(base64.b64decode(e["signatures"][0]["sig"])).decode()
        (self.t / "s.sig").write_text(f"-----BEGIN SSH SIGNATURE-----\n{blob}\n-----END SSH SIGNATURE-----\n")
        for signers, rc in ((key, 0), (other, 255)):
            r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "patuvra-release", "-n", "patuvra-release", "-s", str(self.t / "s.sig")],
                               input=pae, capture_output=True)
            self.assertEqual(r.returncode, rc, r.stderr)
        said = subprocess.run(["ssh-keygen", "-l", "-f", str(self.t / "key.pub")], capture_output=True, text=True, check=True).stdout
        self.assertEqual(e["signatures"][0]["keyid"], said.split()[1])

        def changed(**k):
            return json.dumps({**e, **k}).encode() + b"\n"
        theirs = self.t / "theirs"
        shutil.copytree(out, theirs)
        self.sign(theirs, "other")
        for what, now, words in (("another key", (theirs / env.name).read_bytes(), "no key in"),
                                 ("another statement", changed(payload=base64.b64encode(body.replace(b"slsa", b"alsa")).decode()), "not the provenance beside it"),
                                 ("another type", changed(payloadType="text/plain"), "not an in-toto statement"),
                                 ("no signature", changed(signatures=[]), "no key in"), ("two lines", good + good, "not one envelope"), ("none", b"{}", "no DSSE envelope")):
            with self.subTest(what):
                env.write_bytes(now)
                r = self.verify(out, key)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn(words, r.stderr)
        env.unlink()
        r = self.verify(out, key)
        self.assertEqual(r.returncode, 1, "one that is taken away is noticed: the provenance names it")
        self.assertIn(env.name, r.stderr)

    def test_a_release_from_before_it_verifies_as_it_is(self):
        (self.repo / "tools/release/dsse.py").unlink()
        self.git("rm", "-q", "--cached", "tools/release/dsse.py")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "older")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "tag", "-fa", f"v{self.version}", "-m", "r")
        out = self.t / "rel"
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/release/attest.py"), "--repo", str(self.repo), "--tag", f"v{self.version}",
                            "--out", str(out), "--without-evidence"], capture_output=True, text=True, env=ENV)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("byproducts", (out / f"patuvra-{self.version}.provenance.json").read_text())
        self.sign(out, envelope=False)
        r = subprocess.run(["bash", str(ROOT / "tools/release/verify.sh"), str(out), str(self.signers("key"))], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_what_is_signed_is_what_the_format_says(self):
        self.assertEqual(dsse.pae("http://example.com/HelloWorld", b"hello world"), b"DSSEv1 29 http://example.com/HelloWorld 11 hello world")     # its own example

    def test_an_envelope_is_judged_at_the_time_of_the_release(self):
        """A key that has ended since vouches for what it signed before, and for nothing later."""
        signers = Path(self.signers("key", 'valid-before="20261201"'))
        statement = b'{"_type": "https://in-toto.io/Statement/v1"}'
        envelope = dsse.sign(statement, self.t / "key")
        self.assertEqual(dsse.check(envelope, statement, signers, "20261120000000Z"), "patuvra-release")
        for at in ("20261210000000Z", ""):                                                # after its end, and today
            with self.subTest(at), self.assertRaisesRegex(ValueError, "no key in"):
                dsse.check(envelope, statement, signers, at)

    def test_a_retired_key_no_longer_signs_releases_dated_after_its_end(self):
        signers = self.signers("key", 'valid-before="20261201"')
        sign = lambda tag, date: self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "gpg.format=ssh",
                                          "-c", f"user.signingkey={self.t / 'key'}", "tag", "-s", tag, "-m", tag,
                                          GIT_COMMITTER_DATE=date)
        sign("v0.0.1", "2026-11-20T00:00:00Z"); sign("v0.0.2", "2026-12-10T00:00:00Z")
        ok = lambda tag: subprocess.run(["git", "-C", str(self.repo), "-c", f"gpg.ssh.allowedSignersFile={signers}",
                                         "verify-tag", tag], capture_output=True, env=ENV).returncode == 0
        self.assertTrue(ok("v0.0.1"))
        self.assertFalse(ok("v0.0.2"))


if __name__ == "__main__":
    unittest.main()
