"""Every command the platform names is one its own parser takes (OPX-10): in hints, findings, events, Bridge's texts and the
documentation. Until 0.25 the doctor told a person in the middle of an incident to run `pctl release-step APP ENV rerun`, and
pctl answered with a usage error. Names in capitals, in <> and in {} stand for a value."""
import ast
import contextlib
import importlib.util
import io
import os
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import cli  # noqa: E402
import pctl  # noqa: E402

cli.pctl = pctl
VALUE = "\x01"                                     # stands for any value
NAMED = re.compile(r"(?<![\w./-])(?:sudo )?pctl(?: --json)? ([a-z][a-z-]+(?: [^\n]*)?)")
END = re.compile(r"\u2500| < | -- |[?;,`\"()]|: |\.(?=\s|$)|  | \u2192 | -> | - | \u2014 | & |&&|\|\||\$\(| > | 2>| # |\\$|\\\\n| \| (?=\w+ )|'(?=[\s.,)]|$)")
WORDS = {"and", "or", "then", "when", "once", "if", "to", "with", "on", "in", "from", "for", "is", "says", "again", "also", "which", "that",
         "after", "before", "shows", "it", "the", "a", "an", "as", "does", "do", "has", "was", "not", "by", "of", "now", "names", "this", "now",
         "instead", "needs", "itself", "answers", "asks", "run", "runs", "can", "will", "would", "still", "writes", "reads", "makes", "commands",
         "reaches", "holds", "lists", "deploys", "pairs", "builds", "starts", "them", "command", "could", "cannot", "never", "always", "there", "brings", "at", "exits", "while", "only", "keeps", "must", "may", "takes", "calls", "said"}
"""Words of prose that follow a command's name; a command whose own argument is one of them (`backup run`) is tried first."""


def strings(path: Path) -> list[tuple[int, str]]:
    if path.suffix == ".js":
        return [(i, re.sub(r"\$\{[^}]*\}", VALUE, x)) for i, x in enumerate(path.read_text().splitlines(), 1)]
    if path.suffix != ".py":                       # what a reader copies: `code` and the lines of a block of it
        code, block = [], False
        for i, x in enumerate(path.read_text().splitlines(), 1):
            if x.lstrip().startswith("```"):
                block = not block
            else:
                code += [(i, x)] if block else [(i, c) for c in re.findall(r"`([^`]+)`", x)]
        return code
    out, inner = [], set()                          # not the docstrings: nobody is shown them
    tree = ast.parse(path.read_text())
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and ast.get_docstring(n, clean=False) is not None:
            inner.add(id(n.body[0].value))
    for n in ast.walk(tree):
        if isinstance(n, ast.JoinedStr):
            text = "".join(v.value if isinstance(v, ast.Constant) else VALUE for v in n.values)
            inner.update(id(v) for v in n.values)
            out.append((n.lineno, text))
    out += [(n.lineno, n.value) for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in inner]
    return [(i, line) for i, text in out for line in text.splitlines()]


def commands(text: str) -> list[str]:
    out = []
    for m in NAMED.finditer(text):
        rest = re.sub(r"<[^>]*>", VALUE, m[1])
        end = END.search(rest)
        out.append((rest[:end.start()] if end else rest).strip())
    return out


def _is_value(w: str) -> bool:
    return VALUE in w or bool(re.fullmatch(r"[A-Z][A-Z0-9_/.-]*|\S*\.\.+|<[^>]*>|\{[^}]*\}", w))


def takes(words: list[str], parser=None) -> bool:
    """Whether the parser takes these words, with each value replaced by something of the kind it wants there. A command
    without its arguments, or an option without its value, is a mention of it ("see pctl rollback"), which is fine too:
    what is missing is added until it is whole."""
    for fill in ("shop", "production", "5", "a" * 64, "2026-01-01T00:00:00Z"):
        free = {i for i, w in enumerate(words) if _is_value(w)}
        tries = [fill if i in free else w for i, w in enumerate(words)]
        for _ in range(12):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                try:
                    (parser or PARSER).parse_args(cli.either_order(tries))
                    return True
                except SystemExit as e:
                    if e.code == 0:                                          # --help
                        return True
            said = err.getvalue()
            if m := re.search(r"arguments are required: (.*)", said):
                more = [w for x in m[1].split(", ") for w in ([x.split("/")[-1], fill] if x.startswith("-") else [fill])]
            elif m := re.search(r"one of the arguments (--[\w-]+)", said):
                more = [m[1], fill]
            elif re.search(r"expected (?:one|at least one) argument", said):
                more = [fill]
            elif (m := re.search(r"invalid choice: '([^']*)' \(choose from '?([\w-]+)", said)) and m[1] == fill and \
                    (at := next((i for i in sorted(free) if tries[i] == fill), None)) is not None:
                tries[at], more = m[2], []                                   # a value that is one of a list
                free.discard(at)
            else:
                break
            free.update(range(len(tries), len(tries) + len(more)))
            tries += more
    return False


spec = importlib.util.spec_from_file_location("laptop_program", ROOT / "console" / "pctl.py")
LAPTOPS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LAPTOPS)
PARSER, LAPTOP = cli.build_parser(), LAPTOPS.parser()                       # on the server, and for a laptop (docs/laptop.md)
NAMES = set(next(a for a in PARSER._actions if a.dest == "cmd").choices)
ONLY_THERE = set(next(a for a in LAPTOP._actions if a.dest == "cmd").choices) - NAMES


def wrong(line: str) -> list[str]:
    out = []
    for cmd in commands(line):
        # as documentation writes it: [what may be left out], one|other
        text = re.sub(r"'[^']*'?", VALUE, cmd.replace("\u2026", "..."))
        text = text.split(" \\")[0]                      # goes on in the next line
        while (short := re.sub(r"\[[^\[\]]*\]", " ", text)) != text:
            text = short
        words = [re.split(r"\||/(?=--)", w)[0].rstrip("\\") for w in re.sub(r"\s\.{2,3}$", "", text.split("[")[0].rstrip()).split()]
        if words[0] in ONLY_THERE and takes(words[:1], LAPTOP):
            continue
        if words[0] not in NAMES:
            if words[0] not in WORDS | {"help", "operation"}:                        # `help` is either_order's; "a pctl operation"
                out.append(cmd)
            continue
        # prose may follow the command
        if not any(takes(words[:k]) for k in range(len(words), 0, -1) if k == len(words) or words[k].strip(".,:") in WORDS):
            out.append(cmd)
    return out


class CommandsThatAreNamed(unittest.TestCase):
    def assertCommand(self, text: str, right: bool) -> None:
        self.assertEqual(not wrong(text), right, text)

    def look(self, paths) -> list[str]:
        bad = []
        for f in paths:
            for line, text in strings(f):
                bad += [f"{f.relative_to(ROOT)}:{line}: pctl {c}".replace(VALUE, "{}") for c in wrong(text)]
        return bad

    def test_in_the_code(self):
        self.assertEqual(self.look(sorted((ROOT / "pctl").glob("*.py"))), [])

    def test_in_bridge(self):
        self.assertEqual(self.look(sorted((ROOT / "console").glob("*.js"))), [])

    def test_help_and_the_older_order(self):
        for argv, want in {("help",): ["--help"], ("help", "deploy"): ["deploy", "--help"],
                           ("release-step", "shop", "production", "rerun"): ["release-step", "rerun", "shop", "production"],
                           ("release-step", "done", "shop", "production"): ["release-step", "done", "shop", "production"],
                           ("--json", "status"): ["--json", "status"]}.items():
            self.assertEqual(cli.either_order(list(argv)), want)

    def test_it_finds_what_the_parser_refuses(self):
        for good in ("next: pctl rollback {x} {y} --to {z}, or fix forward", "see pctl rollback", "pctl notify --set", "`pctl automation resume JOB`",
                     "pctl standby pair HOST pairs another standby", "pctl service backup|drill NAME", "pctl export"):
            self.assertCommand(good, True)
        for bad in ("next: pctl services", "pctl edge status", "pctl release-step rerunn {x} {y}", "run `pctl rolback APP ENV`", "pctl deploy --now APP ENV"):
            self.assertCommand(bad, False)

    def test_in_the_documentation(self):
        self.assertEqual(self.look([ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]), [])


SCRIPT = re.compile(r"/usr/local/lib/[\w-]+/current/host/([\w.-]+)(?: ([a-z][a-z-]+))?")


class HostScripts(unittest.TestCase):
    """A script of host/ that a finding or a page names has the path it has on every server. Until 0.26 the doctor said
    `host/maintenance.sh status`, which only somebody inside a checkout can run."""

    def named(self) -> set[tuple[str, str]]:
        import product
        out = set()
        for f in [*sorted((ROOT / "pctl").glob("*.py")), ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]:
            text = f.read_text()
            if f.suffix == ".py":
                text = " ".join(product.host_script(x) for x in re.findall(r'host_script\("([^"]+)"', text))
            out |= set(SCRIPT.findall(text))
        return out

    def test_what_is_named_is_there_and_takes_the_word(self):
        named = self.named()
        self.assertLess({("maintenance.sh", "status"), ("grub-refresh.sh", "check"), ("ssh-access.sh", "install-keys")}, named)
        for script, word in sorted(named):
            f = ROOT / "host" / script
            self.assertTrue(f.is_file() and os.access(f, os.X_OK), script)
            if word and script != "checkpoint.sh":                         # that one takes any label
                self.assertRegex(f.read_text(), rf"(?m)^\s*(?:[\w-]+\|)*{word}(?:\|[\w-]+)*\)", f"{script} {word}")

    def test_no_finding_names_a_path_that_only_a_checkout_has(self):
        for f in sorted((ROOT / "pctl").glob("*.py")):
            for line, text in strings(f):
                self.assertNotRegex(text, r"(?:^|[\s`(\"])(?:\./)?host/[\w-]+\.sh", f"{f.name}:{line}")


if __name__ == "__main__":
    unittest.main()
