"""The documentation against the code: every link leads somewhere, every `pctl` command it names exists, and no page
still calls a shipped version unreleased. CHANGELOG.md is history and is left as it was written.
Run: python3 -m unittest discover -s tests/unit -v"""
import argparse
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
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

    def test_every_pctl_command_named_exists(self):
        cmds = commands()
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

    def test_no_shipped_version_is_called_unreleased(self):
        version = tuple(int(x) for x in pctl.VERSION.split(".")[:2])
        stale = []
        for f in pages():
            for m in re.finditer(r"\b(\d+)\.(\d+)(?:\.\d+)? \(unreleased\)", f.read_text()):
                if (int(m.group(1)), int(m.group(2))) < version:
                    stale.append(f"{f.relative_to(ROOT)}: {m.group(0)}")
        self.assertEqual(stale, [])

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
            n = len(pctl.mcp_tools(pctl.Ctx(conf), "admin", True))
        claims = []
        for f in ("docs/interfaces.md", "docs/architecture.md", "docs/mcp.md", "README.md"):
            claims += [(f, int(m.group(1))) for m in re.finditer(r"\b(\d+) (?:MCP )?tools\b", (ROOT / f).read_text())]
        self.assertTrue(claims)
        self.assertEqual([c for c in claims if c[1] != n], [])


if __name__ == "__main__":
    unittest.main()
