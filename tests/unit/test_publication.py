"""Licence and publication readiness (docs/licensing.md).

The licence is stated in several places; they must agree. Items that only the owner can settle are
marked "BEFORE PUBLICATION" where they live, and listed here and in docs/licensing.md. A release run
(PAAS_RELEASE=1) fails while any of them is open."""
import os
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import product  # noqa: E402

MARK = "BEFORE PUBLICATION"
# files that still carry an open item; closing one removes it here and from docs/licensing.md
OPEN: set[str] = set()
COMMUNITY = ["LICENSE", "NOTICE", "README.md", "SECURITY.md", "CONTRIBUTING.md", "CLA.md", "CODE_OF_CONDUCT.md",
             "THIRD_PARTY_NOTICES.md", "docs/licensing.md", ".github/PULL_REQUEST_TEMPLATE.md",
             ".github/ISSUE_TEMPLATE/bug_report.yml", ".github/ISSUE_TEMPLATE/feature_request.yml",
             ".github/SUPPORT.md", "get.sh"]
RELEASE = os.environ.get("PAAS_RELEASE") == "1"


def text(rel):
    return (ROOT / rel).read_text()


class TestLicence(unittest.TestCase):
    def test_the_licence_file_is_the_agpl_unchanged(self):
        t = text("LICENSE")
        self.assertTrue(t.lstrip().startswith("GNU AFFERO GENERAL PUBLIC LICENSE\n"))
        self.assertIn("Version 3, 19 November 2007", t[:200])
        self.assertIn("13. Remote Network Interaction; Use with the GNU General Public License.", t)
        self.assertIn("END OF TERMS AND CONDITIONS", t)
        # the licence text stays verbatim: the project's own notices live in NOTICE
        self.assertNotIn(product.PRODUCT["vendor"], t)

    def test_templates_and_examples_are_apache(self):
        for d in ("templates", "examples"):
            t = text(f"{d}/LICENSE")
            self.assertIn("Apache License", t[:200], d)
            self.assertIn("Version 2.0, January 2004", t[:200], d)

    def test_every_place_names_the_same_licence(self):
        spdx = product.PRODUCT["license"]
        self.assertEqual(spdx, "AGPL-3.0-only")
        self.assertEqual(product.public()["license"], spdx)
        for rel in ("NOTICE", "README.md", "docs/licensing.md"):
            self.assertIn(spdx, text(rel), rel)
        self.assertNotIn("All rights reserved", text("README.md") + text("NOTICE") + text("docs/licensing.md"))
        self.assertIn(f"Copyright (C) 2026 {product.PRODUCT['vendor']}", text("NOTICE"))

    def test_community_files_exist(self):
        self.assertEqual([f for f in COMMUNITY if not (ROOT / f).is_file()], [])


class TestOpenItems(unittest.TestCase):
    def marked(self):
        return {f for f in COMMUNITY if f != "docs/licensing.md" and MARK in text(f)}

    def test_open_items_are_the_listed_ones(self):
        self.assertEqual(self.marked(), OPEN, "an item was opened or closed: update OPEN and docs/licensing.md")
        table = text("docs/licensing.md").split("## Before publication", 1)[1].split("\n## ", 1)[0]
        for f in sorted(OPEN) + ["pctl/product.py"]:
            self.assertIn(f"`{f}`", table, f"docs/licensing.md does not list {f}")

    def test_the_source_link_is_public_or_absent(self):
        repo = product.PRODUCT["repository"]
        self.assertTrue(repo is None or re.fullmatch(r"https://[\w.-]+/[\w./-]+", repo), repo)

    @unittest.skipUnless(RELEASE, "release gate: set PAAS_RELEASE=1")
    def test_nothing_is_open_at_release(self):
        self.assertEqual(sorted(self.marked()), [], "open items before publication (docs/licensing.md)")
        self.assertIsNotNone(product.PRODUCT["repository"], "set the public repository in pctl/product.py")
        self.assertNotIn("(draft)", text("CLA.md"))
        keys = [l for l in text("release-signers").splitlines() if l.strip() and not l.lstrip().startswith("#")]
        self.assertTrue(keys, "release-signers lists no key: installations could only upgrade with --unsigned (docs/upgrade.md)")

    @unittest.skipUnless(RELEASE, "release gate: set PAAS_RELEASE=1")
    def test_the_vm_gate_passed_on_this_very_tree(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("evidence", ROOT / "tools" / "release" / "evidence.py")
        ev = importlib.util.module_from_spec(spec); spec.loader.exec_module(ev)
        version = ev.tree_version(ROOT)
        self.assertEqual(ev.problems(ev.load(version, ROOT), version, ROOT), [], "docs/release-gate.md")

    def test_release_signers_lines_are_allowed_signers(self):
        for line in text("release-signers").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                # principal, then optionally valid-after/valid-before/namespaces (docs/release-keys.md, rotation), the key
                opt = r'(?:valid-after|valid-before|namespaces)="[^"\s]*"'
                self.assertRegex(line, rf"^\S+ (?:{opt}(?:,{opt})* )?(ssh-ed25519|sk-ssh-ed25519@openssh.com|"
                                       r"ecdsa-sha2-nistp256|sk-ecdsa-sha2-nistp256@openssh.com) [A-Za-z0-9+/=]+$")


class TestBootstrap(unittest.TestCase):
    """get.sh, the one-command install: its repository and release keys are copies that must match the repository's."""

    def parts(self):
        t = text("get.sh")
        repo = re.search(r'^  local REPO="([^"]*)"', t, re.M)
        keys = re.search(r"<<'KEYS'\n(.*?)^KEYS$", t, re.M | re.S)
        self.assertIsNotNone(repo, "get.sh: the line  local REPO=\"...\"  is missing")
        self.assertIsNotNone(keys, "get.sh: the KEYS block is missing")
        return repo.group(1), [l for l in keys.group(1).splitlines() if l.strip()]

    def test_it_parses(self):
        import subprocess
        subprocess.run(["bash", "-n", str(ROOT / "get.sh")], check=True)

    def test_its_copies_match_the_repository(self):
        repo, keys = self.parts()
        signers = [l for l in text("release-signers").splitlines() if l.strip() and not l.lstrip().startswith("#")]
        self.assertEqual(keys, signers, "get.sh's KEYS block must list exactly the keys of release-signers")
        if repo:
            self.assertEqual(repo, product.PRODUCT["repository"], "get.sh's REPO must be pctl/product.py's repository")

    @unittest.skipUnless(RELEASE, "release gate: set PAAS_RELEASE=1")
    def test_it_is_set_at_release(self):
        repo, keys = self.parts()
        self.assertTrue(repo, "get.sh: set REPO to the public repository")
        self.assertTrue(keys, "get.sh: copy release-signers into the KEYS block")


if __name__ == "__main__":
    unittest.main()
