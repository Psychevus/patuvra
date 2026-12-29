"""A small, strict YAML reader for other platforms' deploy files (render.yaml, Kamal's deploy.yml, app specs).

The platform is standard library only, and these files are untrusted input, so this reads the plain subset such
files are written in and refuses the rest instead of guessing:

* block mappings and sequences (`key: value`, `- item`, `- key: value`), any consistent indentation;
* plain, 'single' and "double" quoted scalars; true/false/null, integers and decimals; everything else is text;
* flow sequences and mappings on one line (`[a, b]`, `{a: 1}`), nested;
* block scalars `|`, `|-`, `|+`, `>`, `>-`;
* comments, one document (a leading `---` is fine).

Refused, with the line: anchors (&), aliases (*), tags (!), merge keys (<<), complex keys (?), several documents,
tabs used for indentation, duplicate keys. Bounded: LIMIT bytes, DEPTH levels, NODES values. No code runs, no
object is constructed but dict, list, str, int, float, bool and None.
"""
from __future__ import annotations

import json
import re

LIMIT, DEPTH, NODES = 256 * 1024, 32, 20000
INT_RE = re.compile(r"^[-+]?(0|[1-9][0-9]*)$")
FLOAT_RE = re.compile(r"^[-+]?([0-9]+\.[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?$")
KEY_RE = re.compile(r"""^(?P<key>"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^'"\s#:\[\]{},&*!|>?%@`-](?:[^#:]*[^#:\s])?|-[^\s#:](?:[^#:]*[^#:\s])?)\s*:(?:\s+|$)""")


class YamlError(ValueError):
    pass


def _strip_comment(s: str) -> str:
    """The line without a trailing comment (a # at the start or after a space, outside quotes)."""
    out, q, i = [], None, 0
    while i < len(s):
        c = s[i]
        if q:
            out.append(c)
            if c == "\\" and q == '"' and i + 1 < len(s):
                out.append(s[i + 1])
                i += 2
                continue
            if c == q:
                q = None
        elif c in "\"'" and (not out or out[-1] in " \t[{,:-"):
            q = c
            out.append(c)
        elif c == "#" and (not out or out[-1] in " \t"):
            break
        else:
            out.append(c)
        i += 1
    return "".join(out).rstrip()


class _Reader:
    def __init__(self, text: str):
        if len(text.encode()) > LIMIT:
            raise YamlError(f"larger than {LIMIT // 1024} KB")
        self.nodes = 0
        self.lines: list[tuple[int, int, str]] = []          # (line number, indent, content without comment)
        self.raw = text.split("\n")
        seen_doc = False
        for n, line in enumerate(self.raw, 1):
            if "\t" in line[:len(line) - len(line.lstrip())]:
                raise YamlError(f"line {n}: tabs are not allowed for indentation")
            body = _strip_comment(line)
            if not body.strip():
                continue
            if body.strip() in ("---", "...") and len(body) - len(body.lstrip()) == 0:
                if body.strip() == "---" and seen_doc:
                    raise YamlError(f"line {n}: one document only")
                seen_doc = True
                continue
            if body.startswith("%"):
                raise YamlError(f"line {n}: directives are not supported")
            seen_doc = True
            self.lines.append((n, len(body) - len(body.lstrip()), body.strip()))
        self.i = 0

    def count(self, n: int):
        self.nodes += 1
        if self.nodes > NODES:
            raise YamlError(f"line {n}: more than {NODES} values")

    # ---------------------------------------------------------------------------------------------- scalars
    def scalar(self, s: str, n: int):
        self.count(n)
        s = s.strip()
        if not s:
            return None
        if s[0] in "&*!":
            raise YamlError(f"line {n}: anchors, aliases and tags are not supported")
        if s[0] == "?" and (len(s) == 1 or s[1] == " "):
            raise YamlError(f"line {n}: complex keys are not supported")
        if s[0] == '"':
            return self.double(s, n)
        if s[0] == "'":
            if len(s) < 2 or not s.endswith("'"):
                raise YamlError(f"line {n}: unterminated quote")
            return s[1:-1].replace("''", "'")
        if s[0] in "[{":
            v, rest = self.flow(s, 0, n, 0)
            if s[rest:].strip():
                raise YamlError(f"line {n}: text after a flow value")
            return v
        if s in ("true", "True", "TRUE"):
            return True
        if s in ("false", "False", "FALSE"):
            return False
        if s in ("null", "Null", "NULL", "~"):
            return None
        if INT_RE.match(s):
            return int(s)
        if FLOAT_RE.match(s):
            return float(s)
        return s

    def double(self, s: str, n: int) -> str:
        end, i = None, 1
        while i < len(s):
            if s[i] == "\\":
                i += 2
                continue
            if s[i] == '"':
                end = i
                break
            i += 1
        if end is None or s[end + 1:].strip():
            raise YamlError(f"line {n}: unterminated or trailing text after a quoted value")
        try:
            return json.loads(s[:end + 1].replace("\\'", "'").replace("\\/", "/"))
        except ValueError:
            raise YamlError(f"line {n}: an escape that is not supported in a quoted value") from None

    def flow(self, s: str, i: int, n: int, depth: int):
        """A flow collection starting at s[i]; returns (value, index after it)."""
        if depth > DEPTH:
            raise YamlError(f"line {n}: nested deeper than {DEPTH}")
        opening = s[i]
        closing = "]" if opening == "[" else "}"
        out: list | dict = [] if opening == "[" else {}
        i += 1
        while True:
            while i < len(s) and s[i] == " ":
                i += 1
            if i >= len(s):
                raise YamlError(f"line {n}: a flow collection must close on the same line")
            if s[i] == closing:
                return out, i + 1
            if s[i] in "[{":
                item, i = self.flow(s, i, n, depth + 1)
                key = None
            else:
                j, q = i, None
                while j < len(s):
                    c = s[j]
                    if q:
                        if c == "\\" and q == '"':
                            j += 2
                            continue
                        if c == q:
                            q = None
                    elif c in "\"'" and j == i:
                        q = c
                    elif c in ",]}" or (c == ":" and isinstance(out, dict) and (j + 1 == len(s) or s[j + 1] in " ,}")):
                        break
                    j += 1
                token = s[i:j]
                i = j
                if isinstance(out, dict):
                    if i < len(s) and s[i] == ":":
                        i += 1
                        while i < len(s) and s[i] == " ":
                            i += 1
                        if i < len(s) and s[i] in "[{":
                            item, i = self.flow(s, i, n, depth + 1)
                        else:
                            k = i
                            q = None
                            while k < len(s):
                                c = s[k]
                                if q:
                                    if c == "\\" and q == '"':
                                        k += 2
                                        continue
                                    if c == q:
                                        q = None
                                elif c in "\"'" and k == i:
                                    q = c
                                elif c in ",}":
                                    break
                                k += 1
                            item = self.scalar(s[i:k], n)
                            i = k
                    else:
                        item = None
                    key = self.key_text(token.strip(), n)
                    if key in out:
                        raise YamlError(f"line {n}: duplicate key {key!r}")
                    out[key] = item
                    key = "set"
                else:
                    item = self.scalar(token, n)
                    key = None
            if isinstance(out, list):
                out.append(item)
            elif key is None:
                raise YamlError(f"line {n}: a mapping entry needs a key")
            while i < len(s) and s[i] == " ":
                i += 1
            if i < len(s) and s[i] == ",":
                i += 1
            elif i < len(s) and s[i] == closing:
                continue
            elif i >= len(s):
                raise YamlError(f"line {n}: a flow collection must close on the same line")
            else:
                raise YamlError(f"line {n}: unexpected {s[i]!r} in a flow collection")

    def key_text(self, k: str, n: int) -> str:
        if k == "<<":
            raise YamlError(f"line {n}: merge keys are not supported")
        if k[:1] in "&*!?":
            raise YamlError(f"line {n}: anchors, aliases, tags and complex keys are not supported")
        v = self.scalar(k, n) if k[:1] in "\"'" else k
        if not isinstance(v, str):
            v = k
        return v

    # ----------------------------------------------------------------------------------------------- blocks
    def block_scalar(self, header: str, n: int, parent_indent: int) -> str:
        m = re.fullmatch(r"([|>])([-+]?)([1-9]?)", header)
        if not m:
            raise YamlError(f"line {n}: unsupported block scalar header {header!r}")
        style, chomp = m.group(1), m.group(2)
        # read raw lines after line n until a non-empty line indented at or below parent_indent
        body, k = [], n
        while k < len(self.raw):
            line = self.raw[k]
            if line.strip() and len(line) - len(line.lstrip()) <= parent_indent:
                break
            body.append(line)
            k += 1
        # skip the structured lines that belong to this scalar
        while self.i < len(self.lines) and self.lines[self.i][0] <= k:
            self.i += 1
        while body and not body[-1].strip():
            trail = body.pop()
            del trail
        ind = min((len(x) - len(x.lstrip()) for x in body if x.strip()), default=0)
        lines = [x[ind:] if x.strip() else "" for x in body]
        if style == "|":
            text = "\n".join(lines)
        else:
            text, para = "", []
            for x in lines:
                if x == "":
                    text += " ".join(para) + "\n"
                    para = []
                else:
                    para.append(x)
            text += " ".join(para)
        if chomp != "-":
            text += "\n"
        self.count(n)
        return text

    def parse_block(self, indent: int, depth: int):
        if depth > DEPTH:
            raise YamlError(f"nested deeper than {DEPTH}")
        n, ind, body = self.lines[self.i]
        if body.startswith("- ") or body == "-":
            return self.seq(ind, depth)
        if KEY_RE.match(body):
            return self.mapping(ind, depth)
        self.i += 1
        return self.scalar(body, n)

    def value_after(self, rest: str, n: int, own_indent: int, depth: int, in_seq: bool = False):
        """The value of `key:` or `-` given what follows on the line."""
        rest = rest.strip()
        if rest and rest[0] in "|>":
            return self.block_scalar(rest, n, own_indent)
        if rest:
            return self.scalar(rest, n)
        if self.i < len(self.lines) and (self.lines[self.i][1] > own_indent or
                                         (not in_seq and self.lines[self.i][1] == own_indent and
                                          self.lines[self.i][2].startswith("- "))):
            return self.parse_block(self.lines[self.i][1], depth + 1)
        return None

    def mapping(self, indent: int, depth: int) -> dict:
        out: dict = {}
        while self.i < len(self.lines):
            n, ind, body = self.lines[self.i]
            if ind < indent:
                break
            if ind > indent:
                raise YamlError(f"line {n}: unexpected indentation")
            if body.startswith("- "):
                if out:
                    break
                raise YamlError(f"line {n}: a list item where a key was expected")
            m = KEY_RE.match(body)
            if not m:
                raise YamlError(f"line {n}: expected `key: value`")
            key = self.key_text(m.group("key").strip(), n)
            if key in out:
                raise YamlError(f"line {n}: duplicate key {key!r}")
            self.i += 1
            self.count(n)
            out[key] = self.value_after(body[m.end():], n, ind, depth)
        return out

    def seq(self, indent: int, depth: int) -> list:
        out: list = []
        while self.i < len(self.lines):
            n, ind, body = self.lines[self.i]
            if ind < indent or not (body.startswith("- ") or body == "-"):
                if ind > indent:
                    raise YamlError(f"line {n}: unexpected indentation")
                break
            if ind > indent:
                raise YamlError(f"line {n}: unexpected indentation")
            rest = body[1:].lstrip()
            item_indent = ind + (len(body) - len(rest))
            self.count(n)
            if rest and (KEY_RE.match(rest) or rest.startswith("- ")):
                # `- key: value` (more keys below at item_indent), or `- - nested`
                self.lines[self.i] = (n, item_indent, rest)
                out.append(self.parse_block(item_indent, depth + 1))
            else:
                self.i += 1
                out.append(self.value_after(rest, n, ind, depth, in_seq=True))
        return out


def loads(text: str):
    """The document as plain Python values. Raises YamlError (a ValueError) with the line for anything refused."""
    if not isinstance(text, str):
        raise YamlError("text expected")
    r = _Reader(text.replace("\r\n", "\n"))
    if not r.lines:
        return None
    v = r.parse_block(r.lines[0][1], 0)
    if r.i < len(r.lines):
        raise YamlError(f"line {r.lines[r.i][0]}: unexpected content")
    return v
