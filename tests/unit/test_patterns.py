"""No regular expression of the platform needs quadratic time (R14-294). What they read is somebody else's: an app's log, a repository, a Compose
file, a registry's answer. `^\\s*NAME` with re.M looks harmless, and half a megabyte of empty lines in a requirements.txt kept it busy for half an
hour; a search holds Python's lock, so nothing else of Bridge's broker ran meanwhile.

The texts that find it are made of what the pattern itself looks for: its own beginning, over and over, so that a search begins again at each of
them. With a few texts for all of them, four of the shapes that are taken out of every log and answer went through (R14-310)."""
import ast
import functools
import re
import re._constants as op
import re._parser as parser
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
CALLS = {"compile", "search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer"}
ANYWHERE = CALLS - {"compile", "match", "fullmatch"}
FEW, MANY = 1500, 6000                            # characters: what is linear takes four times as long for the second, what is quadratic sixteen times
LOOKS, APART = 5, 0.02                            # looks before a pattern is called quadratic; the pause before each is so many seconds longer than the last
UNITS, AFTER_ITS_WORD = (" ", "\n", "f", "0", "/a", "."), (" ", "f", " -f")
LETTERS = "a0A -_./:=\n\t\"'<>[](){}@,;#%&+*!?$^|~\\`\x01"
KINDS = {op.CATEGORY_DIGIT: r"\d", op.CATEGORY_NOT_DIGIT: r"\D", op.CATEGORY_SPACE: r"\s", op.CATEGORY_NOT_SPACE: r"\S", op.CATEGORY_WORD: r"\w",
         op.CATEGORY_NOT_WORD: r"\W"}


def text(node) -> str | None:
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and (left := text(node.left)) is not None and (right := text(node.right)) is not None:
        return left + right
    return None


def flags(call: ast.Call) -> int:
    named = (x.attr for a in [*call.args[1:], *(k.value for k in call.keywords)] for x in ast.walk(a) if isinstance(x, ast.Attribute))
    out = 0
    for name in named:
        out |= getattr(re, name, 0) if isinstance(getattr(re, name, None), re.RegexFlag) else 0
    return out


def patterns(sources: dict[str, str]) -> dict[tuple[str, int, str], str]:
    """{(the pattern, its flags, how it is used): where it stands}. One that has a name counts as anchored when nobody searches with it."""
    found: dict[tuple[str, int, str], str] = {}
    used = {x for source in sources.values() for x in re.findall(r"\b([A-Za-z_]\w*)\.(\w+)", source)}
    for file, source in sources.items():
        tree = ast.parse(source)
        called = {id(n.value): n.targets[0].id for n in ast.walk(tree) if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)}
        for n in ast.walk(tree):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == "re"
                    and n.func.attr in CALLS and n.args and (said := text(n.args[0])) is not None):
                continue
            how, name = "match" if n.func.attr in ("match", "fullmatch") else "search", called.get(id(n))
            if n.func.attr == "compile" and {(name, "match"), (name, "fullmatch")} & used and not {(name, x) for x in ANYWHERE} & used:
                how = "match"
            found.setdefault((said, flags(n), how), f"{file}:{n.lineno}")
    return found


def seconds(pattern: re.Pattern, how: str, said: str, times: int) -> float:
    """Of processor time, the least of several tries: whatever else the machine does is not in it."""
    took = []
    for _ in range(times):
        began = time.process_time()
        getattr(pattern, how)(said)
        took.append(time.process_time() - began)
    return min(took)


@functools.cache
def noticed() -> float:
    """A small part of what one that is known to be quadratic takes on this machine: less than that is not looked at."""
    return seconds(re.compile(r"\s*x"), "search", " " * FEW, 5) / 150


def member(items: list) -> str:
    """One letter of a set: [a-z], [^:\\s]."""
    def has(ch: str, item: tuple) -> bool:
        kind, what = item
        return what == ord(ch) if kind is op.LITERAL else what[0] <= ord(ch) <= what[1] if kind is op.RANGE else \
            kind is op.CATEGORY and re.fullmatch(KINDS[what], ch) is not None
    but = items[0][0] is op.NEGATE
    mine = (chr(what if kind is op.LITERAL else what[0]) for kind, what in items if kind in (op.LITERAL, op.RANGE))
    return next((ch for ch in LETTERS if any(has(ch, x) for x in items) != but), None) or next(mine)


def said_by(tree, turn: int, groups: dict, line: str) -> str:
    """A text that these parts of a pattern match; `turn`: which one of several ways, `line`: where `^` matches. What it only looks at is left out."""
    out = ""
    for kind, what in tree:
        if kind is op.LITERAL:
            out += chr(what)
        elif kind in (op.NOT_LITERAL, op.ANY):
            out += "b" if what == ord("a") else "a"
        elif kind is op.IN:
            out += member(what)
        elif kind is op.BRANCH:
            out += said_by(what[1][min(turn, len(what[1]) - 1)], turn, groups, line)
        elif kind is op.SUBPATTERN:
            groups[what[0]] = said_by(what[3], turn, groups, line)
            out += groups[what[0]]
        elif kind in (op.MAX_REPEAT, op.MIN_REPEAT, op.POSSESSIVE_REPEAT):
            out += said_by(what[2], turn, groups, line) * max(what[0], 1)
        elif kind is op.ATOMIC_GROUP:
            out += said_by(what, turn, groups, line)
        elif kind is op.GROUPREF:
            out += groups[what]
        elif kind is op.AT and what is op.AT_BEGINNING:
            out += line
    return out


def beginnings(pattern: re.Pattern) -> set[str]:
    """What it takes for the beginning of what it looks for, up to each of its parts."""
    whole, out, line = parser.parse(pattern.pattern, pattern.flags), set(), "\n" if pattern.flags & re.M else ""
    parts = [y for x in whole for y in (x[1][3] if x[0] is op.SUBPATTERN else [x])]
    for turn in (0, 1):
        said_by(whole, turn, groups := {}, line)
        out |= {said_by(parts[:n], turn, groups, line) for n in range(1, len(parts) + 1)}
    return out - {""}


def grows(pattern: re.Pattern, how: str, few: str, many: str) -> bool:
    """It takes more than nine times as long for the second text as for the first, on each of several looks with a pause between them. What holds a machine up
    is counted as processor time of whoever runs: one such moment made two harmless patterns quadratic while all the tries of the long text fell into it."""
    for n in range(LOOKS):
        time.sleep(n * APART)
        before, long = seconds(pattern, how, few, 3), seconds(pattern, how, many, 3)
        if long <= 9 * min(before, seconds(pattern, how, few, 3)):
            return False
    return True


def quadratic(pattern: re.Pattern, how: str) -> str:
    """The beginning of a text for which it is, or ""."""
    words = [w for w in re.split(r"[^A-Za-z]+", re.sub(r"\\.", " ", pattern.pattern)) if len(w) > 1][:2]
    for lead, units in (("", (*UNITS, *words, *(f"{w} " for w in words), *sorted(beginnings(pattern)))), *((w, AFTER_ITS_WORD) for w in words)):
        for unit in units:
            few, many = (lead + unit * (n // len(unit)) + "\0" for n in (FEW, MANY))
            if seconds(pattern, how, few, 1) > noticed() and grows(pattern, how, few, many):
                return repr(lead + unit * 3)
    return ""


class HeldUp:
    """A pattern and the clock it is measured with: a try takes what its text costs, and three times that while the machine is held up."""
    pattern, flags = r"[0-9]+x", 0

    def __init__(self, cost, begins: float, lasts: float) -> None:
        self.cost, self.begins, self.ends, self.now = cost, begins, begins + lasts, 0.0

    def match(self, said: str) -> None:
        self.now += self.cost(len(said)) * (3 if self.begins <= self.now < self.ends else 1)

    def process_time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class Patterns(unittest.TestCase):
    def test_none_needs_quadratic_time(self):
        found = patterns({f.name: f.read_text() for f in sorted((ROOT / "pctl").glob("*.py"))})
        self.assertGreater(len(found), 400)
        slow = [f"{where} ({how}): a text of {of}...: {said[:100]}" for (said, flag, how), where in found.items()
                if re.search(r"[*+]|,\}", said) and (of := quadratic(re.compile(said, flag), how))]            # else nothing in it goes on for ever
        self.assertEqual(slow, [])

    def test_the_look_itself_finds_what_it_is_for(self):
        source = 'A = re.compile(r"^\\s*(include)", re.M)\nB = re.compile(r"\\s*x")\nB.match(1)\nC = re.compile(r"\\s*y")\nC.search(1)\nre.findall(r"(\\w+)" + "=1", t)\n'
        found = patterns({"a.py": source})
        self.assertEqual(sorted((said, how) for said, _, how in found), [(r"(\w+)=1", "search"), (r"\s*x", "match"), (r"\s*y", "search"), (r"^\s*(include)", "search")])
        slow = {said for (said, flag, how) in found if quadratic(re.compile(said, flag), how)}
        self.assertEqual(slow, {r"(\w+)=1", r"\s*y", r"^\s*(include)"})

    def test_one_that_begins_again_at_each_of_its_own_beginnings_is_found(self):
        """What the redaction had up to 0.27's gate, and one of each kind that said_by() reads."""
        for said, slow in ((r"eyJ[A-Za-z0-9_-]{10,}\.[a-z]+", True), (r"eyJ[A-Za-z0-9_-]{10,}+(\.[a-z]+)?", False), (r"-----BEGIN KEY-----[\s\S]*?-----END KEY-----", True),
                           (r"(?i)(postgres(?:ql)?://[^:\s]+:)[^@\s]+@", True), (r"AGE-[A-Z0-9-]+-1[0-9A-Z]+", True), (r"AGE-[A-Z0-9-]{1,64}-1[0-9A-Z]+", False),
                           (r"<%.*?%>", True), (r"(?:cat|dog) [^c]*c;", True), (r"(['\"])x\1 .*;", True), (r"(?m)^x[^;]*;", True), (r"(?>ab)\S+ \d", True)):
            self.assertEqual(bool(quadratic(re.compile(said), "search")), slow, said)

    def test_a_machine_that_is_held_up_is_no_pattern(self):
        """`[a-z0-9-]+(...)` and one of ufw's lines were called quadratic in one run of hundreds: whenever it is held up, and for how long, what is linear stays it."""
        with mock.patch(f"{__name__}.noticed", lambda: 1e-5):
            for lasts in (0.001, 0.003, 0.01, 0.03):
                for begins in range(0, 9000, 25):                  # microseconds
                    for cost, slow in ((lambda n: n * 2e-8, False), (lambda n: n * n * 1e-10, True)):
                        m = HeldUp(cost, begins / 1e6, lasts)
                        with mock.patch(f"{__name__}.time", m):
                            self.assertEqual(bool(quadratic(m, "match")), slow, (lasts, begins))


if __name__ == "__main__":
    unittest.main()
