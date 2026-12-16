"""`host/uninstall.sh --purge-data` deletes every directory the platform keeps (R10-1, docs/threat-model.md Review #10).

Up to 0.22.0 the purge deleted /var/lib/paas and /etc/paas but not the root-only directories beside them: the copies
of /etc/paas that upgrades keep (keys and secrets included), the state repository, the network-change records, the
build worker's tree and the intake's. Every /var/lib/paas-* and /run/paas-* path the code uses must match a path the
purge removes."""
import fnmatch
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "host" / "uninstall.sh"


def purged() -> list[str]:
    text = SCRIPT.read_text()
    block = text[text.index("if ((PURGE_DATA)); then"):]
    block = block[:block.index("\nfi")]
    out = []
    for line in block.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("rm -rf "):
            out += line.split()[2:]
    return out


def used() -> set[str]:
    r = subprocess.run(["git", "-C", str(ROOT), "grep", "-ohE", r"/(var/lib|run)/paas-[a-z-]+", "--", "pctl", "host",
                        "install.sh"], capture_output=True, text=True)
    found = set(r.stdout.split())
    if not found:                       # not a git checkout (a release tarball): read the files instead
        for f in [*(ROOT / "pctl").glob("*.py"), *(ROOT / "host").rglob("*"), ROOT / "install.sh"]:
            if f.is_file():
                found |= set(re.findall(r"/(?:var/lib|run)/paas-[a-z-]+", f.read_text(errors="replace")))
    return {p.rstrip("-") for p in found}


class Purge(unittest.TestCase):
    def test_every_platform_directory_is_purged(self):
        pats = purged()
        self.assertIn("/var/lib/paas", pats)
        self.assertIn("/etc/paas", pats)
        missing = sorted(d for d in used() if not any(fnmatch.fnmatchcase(d, p) for p in pats))
        self.assertEqual(missing, [], f"--purge-data leaves {missing}")

    def test_the_known_root_only_directories_are_among_them(self):
        pats = purged()
        for d in ("/var/lib/paas-git", "/var/lib/paas-upgrades", "/var/lib/paas-net-changes", "/var/lib/paas-ledger",
                  "/var/lib/paas-build", "/var/lib/paas-ingress", "/run/paas-exec"):
            self.assertTrue(any(fnmatch.fnmatchcase(d, p) for p in pats), d)

    def test_patterns_stay_inside_the_platforms_names(self):
        for p in purged():
            self.assertRegex(p, r"^/(var/lib|etc|run)/(docker|containerd|paas|paas-\*|private/paas-\*)$|^/run/paas-\*$")

    def test_script_parses(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(SCRIPT)]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
