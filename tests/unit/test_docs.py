"""The documentation against the code: every link leads somewhere, every `pctl` command it names exists, and no page
still calls a shipped version unreleased. CHANGELOG.md is history and is left as it was written.
Run: python3 -m unittest discover -s tests/unit -v"""
import argparse
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import mcptools  # noqa: E402
import pctl  # noqa: E402

EXTERNAL_DOCS = {"docs/netquirk.md"}     # named as a file of another project (wireguard-windows), not of this one


def pages():
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "*.md"], capture_output=True, text=True, check=True).stdout
        names = out.split()
    except (OSError, subprocess.CalledProcessError):
        names = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*.md") if ".git" not in p.parts]
    return [ROOT / n for n in names if n != "CHANGELOG.md" and (ROOT / n).exists()]


def commands():
    """{verb: set of first positional choices, or None when the verb takes free arguments}"""
    sub = next(a for a in pctl.build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    out = {}
    for verb, p in sub.choices.items():
        pos = [a for a in p._actions if not a.option_strings and a.dest != "help"]
        out[verb] = set(pos[0].choices) if pos and pos[0].choices else None
    return out


class Docs(unittest.TestCase):
    def test_every_link_leads_somewhere(self):
        broken = []
        for f in pages():
            t = f.read_text()
            for m in re.finditer(r"\]\(([^)\s#]+)(?:#[^)]*)?\)", t):
                u = m.group(1)
                if re.match(r"[a-z][a-z0-9+.-]*:", u):
                    continue
                if not (f.parent / u).resolve().exists():
                    broken.append(f"{f.relative_to(ROOT)}: {u}")
            for m in re.finditer(r"(?<![\w/])docs/[\w./-]+\.md\b", t):
                if m.group(0) not in EXTERNAL_DOCS and not (ROOT / m.group(0)).exists():
                    broken.append(f"{f.relative_to(ROOT)}: {m.group(0)}")
        self.assertEqual(broken, [])

    def test_every_page_and_section_that_code_names_exists(self):
        """Messages, units and comments send people to a page, often to a part of it (docs/standby.md, "Fencing"). Until 0.27 the
        unit that starts everything after a boot named a runbook that was no longer there."""
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "pctl", "host", "console", "tools", "poc", "tests", "install.sh", ".github"],
                             capture_output=True, text=True)
        names = out.stdout.split() if out.returncode == 0 and out.stdout else \
            [str(f.relative_to(ROOT)) for d in ("pctl", "host", "console", "tools", "poc", "tests") for f in (ROOT / d).rglob("*") if f.is_file()]
        heads, bad, seen = {}, [], 0
        for name in names:
            f = ROOT / name
            if f.is_symlink() or not f.is_file() or f.suffix not in (".py", ".sh", ".js", ".service", ".timer", ".socket", ".yml", ".toml", ""):
                continue
            text = f.read_text(errors="replace")
            for m in re.finditer(r"""\bdocs/(?:[\w.-]+/)*[\w-]+\.md(?:, \\?["']((?:[A-Z])[^"'\\\n]{2,60})\\?["'])?""", text):
                page, part = m.group(0).split(",")[0], m.group(1)
                if page in EXTERNAL_DOCS:
                    continue
                seen += 1
                if page not in heads:
                    heads[page] = re.findall(r"(?m)^#+ +(.*)$", (ROOT / page).read_text()) if (ROOT / page).exists() else None
                if heads[page] is None or part and not any(part.lower() in h.lower() for h in heads[page]):
                    bad.append(f"{name}:{text.count(chr(10), 0, m.start()) + 1}: {m.group(0)}")
        self.assertGreater(seen, 200, "the references were not found")
        self.assertEqual(bad, [])

    def test_the_index_leads_to_every_page(self):
        """docs/README.md is what somebody sees who opens the folder: each page once, and the five first ones first."""
        index = ROOT / "docs" / "README.md"
        named = [str((index.parent / u).resolve().relative_to(ROOT)) for u in re.findall(r"\]\(([\w./-]+\.md)\)", index.read_text())]
        there = [str(f.relative_to(ROOT)) for f in pages() if f.parent.name in ("docs", "runbooks") and f != index]
        self.assertEqual(sorted(named), sorted(there))

    def test_every_pctl_command_named_exists(self):
        cmds = commands()
        there = re.findall(r'cmd\("([a-z]+)"', (ROOT / "console" / "pctl.py").read_text())
        cmds.update({verb: None for verb in there if verb not in cmds})     # the laptop's own (docs/laptop.md)
        unknown = set()
        for f in pages():
            for m in re.finditer(r"`(?:sudo )?pctl ([a-z][a-z-]*)(?: ([a-z][a-z-]*))?", f.read_text()):
                verb, action = m.group(1), m.group(2)
                if verb == "help":
                    continue                                     # argparse's own: pctl --help, pctl help VERB
                if verb not in cmds:
                    unknown.add(f"{f.relative_to(ROOT)}: pctl {verb}")
                elif action and cmds[verb] is not None and action not in cmds[verb]:
                    unknown.add(f"{f.relative_to(ROOT)}: pctl {verb} {action}")
        self.assertEqual(sorted(unknown), [])

    def test_every_link_to_a_part_of_a_page_leads_there(self):
        gone = []
        for f in pages():
            for u, part in re.findall(r"\]\(([^)\s#:]*)#([^)\s]+)\)", f.read_text()):
                to = (f.parent / u).resolve() if u else f
                if to.suffix != ".md" or not to.exists():
                    continue
                heads = re.findall(r"^#+\s+(.+?)\s*$", re.sub(r"^\s*```.*?^\s*```", "", to.read_text(), flags=re.S | re.M), re.M)
                ids = {re.sub(r"[^\w\- ]", "", re.sub(r"\]\([^)]*\)", "", h)).strip().lower().replace(" ", "-") for h in heads}
                ids |= set(re.findall(r'<a (?:id|name)="([^"]+)"', to.read_text()))
                if part not in ids:
                    gone.append(f"{f.relative_to(ROOT)}: {u}#{part}")
        self.assertEqual(gone, [])

    def test_no_shipped_version_is_called_unreleased(self):
        version = tuple(int(x) for x in pctl.VERSION.split(".")[:2])
        stale = []
        for f in pages():
            for m in re.finditer(r"\b(\d+)\.(\d+)(?:\.\d+)? \(unreleased\)", f.read_text()):
                if (int(m.group(1)), int(m.group(2))) < version:
                    stale.append(f"{f.relative_to(ROOT)}: {m.group(0)}")
        self.assertEqual(stale, [])

    def test_the_quoted_footprint_is_what_that_releases_evidence_says(self):
        """LEAD-9: 0.25.0's README quoted the gate of 0.24.0. The page names the release it quotes, the numbers are that
        evidence's, and it is the newest gate before this version (this one's own comes after its text is frozen)."""
        sealed = sorted((tuple(map(int, f.stem.split("."))), f) for f in (ROOT / "release" / "evidence").glob("*.*.*.json"))
        before = [f for v, f in sealed if v < tuple(map(int, pctl.VERSION.split(".")))]
        for page in ("README.md", "docs/product.md"):
            text = " ".join((ROOT / page).read_text().split())
            ver = re.search(r"measured by the (\S+) release gate|release evidence for (\S+?);", text)
            ver = ver[1] or ver[2]
            self.assertEqual(ver, before[-1].stem, page)
            ms = {m["label"]: m for m in json.loads(before[-1].read_text())["measurements"] if "platform_total" in m}
            for os_, words in (("ubuntu 24.04", ("at rest", "Bridge open")), ("debian 12", ("at rest", "Bridge open"))):
                if page != "README.md" and os_ != "ubuntu 24.04":
                    continue
                for w in words:
                    m = ms[f"fresh install, one app, {w}, {os_}"]
                    for part in ("platform_total", "without_engine"):
                        self.assertRegex(text, rf"\b{round(m[part]['median_mb'])}\b", f"{page}: {os_}, {w}, {part}")

    def test_every_interface_has_a_stability_the_promise_defines(self):
        """docs/interfaces.md: the Stability column only uses words its compatibility promise explains."""
        known = ("stable", "additive", "experimental", "internal", "operator-facing", "versioned path", "template")
        text = (ROOT / "docs" / "interfaces.md").read_text()
        self.assertIn("## Compatibility promise from 1.0", text)
        rows = 0
        for line in text.splitlines():
            if not line.startswith("| ") or line.startswith("| Interface ") or line.startswith("|---"):
                continue
            cells = [c.strip() for c in re.sub(r"`[^`]*`", "x", line.replace("\\|", "/")).strip("|").split("|")]
            self.assertEqual(len(cells), 5, line[:80])
            self.assertTrue(any(k in cells[2] for k in known), f"{cells[0]}: stability {cells[2]!r}")
            rows += 1
        self.assertGreater(rows, 30)

    def test_the_number_of_mcp_tools_is_the_real_one(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            conf = Path(d) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{d}/s"\nrun_dir = "{d}/r"\nmemory_budget = "1g"\n')
            n = len(mcptools.tools(pctl, pctl.Ctx(conf), "admin", True))
        claims = []
        for f in ("docs/interfaces.md", "docs/architecture.md", "docs/mcp.md", "README.md"):
            claims += [(f, int(m.group(1))) for m in re.finditer(r"\b(\d+) (?:MCP )?tools\b", (ROOT / f).read_text())]
        self.assertTrue(claims)
        self.assertEqual([c for c in claims if c[1] != n], [])


if __name__ == "__main__":
    unittest.main()
