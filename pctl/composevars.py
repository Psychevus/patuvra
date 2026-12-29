"""The variables of a Docker Compose file that is imported (composeimport.py): which ones it uses, with which defaults, and the text of a `.env`.

Compose puts a value in place of ${NAME} before it reads anything else, so afterwards nobody can tell where a value came from. The import therefore
gives every use of a variable a marker of its own, and finds it again in what Compose makes of the file. Where Compose needs to know the value itself
(a port, a yes or no, a size, the name of a volume) a marker is no answer: there that one use gets the value, or a stand-in."""
from __future__ import annotations

import re

# a variable in the texts of the import: two characters that no file has around its name. In the file that Compose reads, each use has a number
MARK = "\ue000{}\ue001"
MARK_RE = re.compile("\ue000([A-Za-z_][A-Za-z0-9_]{0,127})\ue001")
USE, USE_RE = "__paasvar{}__", re.compile(r"__paasvar(\d{1,6})__")
OWN, OWN_RE = "PAASVAR_{}", re.compile(r"\$?\{?PAASVAR_(\d{1,6})\b")
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
OPERATOR_RE = re.compile(r":?[-?+=]")
DEEPEST = 8                                      # ${A:-${B:-${C:-x}}}: how many inside one another
ENV_LIMIT = 64 * 1024
LINE_RE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*[=:]\s?(.*)\Z", re.S)


class Unreadable(Exception):
    """The file is not one that can be read; the text says why."""


def uses(text: str):
    """(start, end, name, operator, the words behind it) of each variable, the outer ones only. `$$` is a dollar and no variable."""
    ends, opened = {}, []                        # where each brace ends, in one pass; none goes on in the next line
    for j, c in enumerate(text):
        if c == "{":
            opened.append(j)
        elif c == "}" and opened:
            ends[opened.pop()] = j
        elif c == "\n":
            opened.clear()
    i = 0
    while (i := text.find("$", i)) >= 0:
        if text.startswith("$$", i):
            i += 2
            continue
        braces = text.startswith("${", i)
        m = NAME_RE.match(text, i + 1 + braces)
        if not m or braces and i + 1 not in ends:         # one that never ends: Compose says so in its own words
            i += 1
        elif not braces:
            yield i, m.end(), m.group(), "", ""
            i = m.end()
        else:
            end, op = ends[i + 1], OPERATOR_RE.match(text, m.end())
            yield i, end + 1, m.group(), op.group() if op else "", text[op.end():end] if op else ""
            i = end + 1


def variables(text: str, given: dict | None = None) -> dict:
    """Every ${VAR} of the file, also one that stands in the default of another: its default (${VAR:-x}, with a marker for each variable in it), whether
    the file requires it (${VAR:?msg}) and what it says then, and whether something stands there only when it has a value (${VAR:+x})."""
    out: dict[str, dict] = {}
    todo = [(text, 0)]
    while todo:
        part, depth = todo.pop(0)
        if depth > DEEPEST:
            raise Unreadable(f"the file nests variables more than {DEEPEST} deep")
        for _, _, name, op, words in uses(part):
            v = out.setdefault(name, {"default": None, "required": False})
            if op in (":-", "-", ":=", "="):
                default = expand(words, MARK.format, has=(given or {}).get)
                if v["default"] in (None, ""):
                    v["default"] = default
                elif default not in ("", v["default"]):
                    v.setdefault("others", []).append(default)
            elif op in (":?", "?"):
                v.update(required=True, says=words[:160])
            elif op in (":+", "+"):
                v["only_if"] = True
            if "$" in words:
                todo.append((words, depth + 1))
    return out


def numbered(text: str) -> tuple[str, list[tuple[str, str]]]:
    """(the file with a variable of its own for every use, [(the variable's name, the operator)] by their numbers). Of `${X:+words}` the words stay, for
    Compose to take or leave."""
    found: list[tuple[str, str]] = []

    def part(text: str) -> str:
        out, at = [], 0
        for start, end, name, op, words in uses(text):
            found.append((name, op))
            own = OWN.format(len(found) - 1)
            out += [text[at:start], f"${{{own}{op}{part(words)}}}" if op in (":+", "+") else f"${{{own}}}"]
            at = end
        return "".join([*out, text[at:]])
    return part(text), found


def expand(text: str, value, depth: int = 0, has=None) -> str:
    """`text` with a value for each variable, as Compose does it. `value(name)`: what is given for it, or None; `has(name)`: whether ${X:+y} is y."""
    if depth > DEEPEST:
        raise Unreadable(f"variables stand more than {DEEPEST} deep in one another")
    out, at, size = [], 0, 0
    for start, end, name, op, words in uses(text):
        got = value(name)
        if op in (":-", ":=") and not got or op in ("-", "=") and got is None:
            got = expand(words, value, depth + 1, has)
        elif op in (":+", "+"):
            got = expand(words, value, depth + 1, has) if (has or value)(name) else ""
        out += [text[at:start].replace("$$", "$"), got or ""]
        at, size = end, size + len(got or "")
        if size > ENV_LIMIT:                     # lines that repeat the ones above them grow without an end
            raise Unreadable(f"a value is longer than {ENV_LIMIT // 1024} KB")
    return "".join([*out, text[at:].replace("$$", "$")])


def settled(name: str, vars_: dict, given: dict, depth: int = 0) -> str | None:
    """What a variable is: what was given, else its default with what stands in it settled the same way; None where the file says nothing."""
    default = (vars_.get(name) or {}).get("default")
    if given.get(name) or default is None or depth > DEEPEST:
        return given.get(name)
    return MARK_RE.sub(lambda m: settled(m.group(1), vars_, given, depth + 1) or "", default)


def shown(text: str | None) -> str | None:
    """For a person: each variable as the file writes it."""
    return None if text is None else MARK_RE.sub(r"${\1}", text)


def dotenv(text: str) -> dict[str, str]:
    """The lines of a `.env` as Compose reads them: NAME=value, comments, quotes, `export`, and ${OTHER} of a line above."""
    if len(text.encode()) > ENV_LIMIT:
        raise Unreadable(f"the file with the values is larger than {ENV_LIMIT // 1024} KB")
    out: dict[str, str] = {}
    lines = iter(text.replace("\r\n", "\n").lstrip("\ufeff").split("\n"))
    for n, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = LINE_RE.match(line)
        if not m and NAME_RE.fullmatch(line.strip()):
            continue                             # a name alone: taken from the shell, and there is none here
        if not m:
            raise Unreadable(f"line {n} of the file with the values is not NAME=VALUE")
        name, rest = m.group(1), m.group(2).strip()
        quote = rest[:1] if rest[:1] in ("'", '"') else ""
        if quote:
            rest = rest[1:]
            while (end := _closing(rest, quote)) is None:        # a value of several lines, such as a key
                more = next(lines, None)
                if more is None:
                    raise Unreadable(f"line {n} of the file with the values: the quote of {name} never ends")
                rest += "\n" + more
            rest = rest[:end]
        else:
            rest = re.split(r"\s#", rest, maxsplit=1)[0].rstrip() if not rest.startswith("#") else ""
        if quote == '"':
            rest = re.sub(r"\\([nrt\"\\])", lambda e: {"n": "\n", "r": "\r", "t": "\t"}.get(e.group(1), e.group(1)), rest)
        out[name] = rest if quote == "'" else expand(rest.replace("\\$", "$$"), out.get)
    return out


def _closing(text: str, quote: str) -> int | None:
    i = 0
    while i < len(text):
        if text[i] == "\\" and quote == '"':
            i += 1
        elif text[i] == quote:
            return i
        i += 1
    return None


# What Compose says when it was given a marker and needs the value itself: the pattern of what it can use, what stands in when the file gives
# none, and what somebody has to say then ("": it is not used here in any case, as a published port, an address of the host or a folder's path).
NUMBER, SIZE = r"-?\d+", r"-?\d+(\.\d+)?\s*([bkmgt]i?b?)?"
PORT = "a port inside a container"
KINDS = (("hostPort", r"\d+(-\d+)?", "1", ""), ("IP address", r"[0-9a-fA-F.:\[\]]+", "127.0.0.1", ""),
         ("containerPort", r"([0-9a-fA-F.:\[\]]*:)?\d+(-\d+)?(/(tcp|udp|sctp))?", None, PORT),
         (".target", NUMBER, None, PORT), ("undefined volume", r"\S+", "./{}", ""), ("boolean", r"(?i:true|false|yes|no|on|off|y|n|1|0)", "false", None),
         ("invalid size", f"(?i:{SIZE})", "0", None), ("invalid duration", r"[0-9.hmsun]+", "10s", None),
         ("ParseFloat", r"-?\d+(\.\d+)?", "1", None), ("Atoi", NUMBER, "1", None), ("ParseInt", NUMBER, "1", None))
GIVEN_RE = re.compile(r"[A-Za-z0-9_./:~@+-]{1,200}\Z")          # what the sandbox takes as a variable (manifest.sandboxed)
FIRST_PORT = 64001                                # stands for a port nobody has named: it is recognised afterwards


def told(name: str, error: str, value: str | None, taken: int) -> tuple[str, str | None]:
    """(what Compose is given for one use of `name` instead of its marker, what has to be known of it when nobody has said it): "" for a value that is not
    used here, None for one that Compose has now."""
    kind = next((k for k in KINDS if k[0] in error), None)
    unused = bool(kind) and kind[3] == ""
    if value and (not kind or re.fullmatch(kind[1], value)) and GIVEN_RE.match(value):
        return value, "" if unused else None
    if value and kind and not unused:
        raise Unreadable(f"{name} is {value[:60]!r}, and Compose cannot use that where the file has it")
    if not kind:
        raise Unreadable(f"the file gives no value for {name}, and Compose needs one where it stands: give it one")
    return (str(FIRST_PORT + taken) if kind[2] is None else kind[2].format(name.lower())), kind[3]
