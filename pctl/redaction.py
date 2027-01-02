"""What is taken out of everything the platform says: logs, events, answers, alerts.

Two kinds: values it knows (an app's secrets, the platform's own credentials) and text that has the shape of a well-known
key. A shape is a guess, and up to 0.25 the guess was wrong twice:

* "sk-" and twenty more letters are also in `task-management-dashboard`. Bridge, `pctl --json` and the event log called that
  app "ta[REDACTED]", its page could not be opened, and the audit reported a secret in its release every hour. A piece of a
  name, words of at most fifteen letters between dashes, is not a key; what has the length or the letters of one still is.
* one in 12,000 random values of the platform's own has such a shape somewhere inside: a passkey's question, a session, an
  API key that is shown once. The answer that carried it was changed on its way out. `clean` makes another one instead, and
  `ours` names the ids that others made (a passkey's own id) as what they are: no secret."""
import json
import re
import secrets

KNOWN: set[str] = set()             # exact values: every caller that reads a secret adds it (pctl.load_redactions, ...)
_IDS: set[str] = set()              # what looks like a key inside ids that are public (see `ours`)
NAMES: set[str] = set()             # the platform's own names: databases, their roles, the addresses of services (see `names`)

_C = r"[A-Za-z0-9_-]"
# "sk-" where a word begins, also after an escape of JSON or of a URL and after a terminal's colour (the letter before it is
# not part of the word). Written after the letters, so that the search goes by them: this runs over every answer
_BEGIN = r"sk-(?:(?<![a-z0-9-]sk-)|(?<=\\[nrtbf]sk-)|(?<=\\u[0-9a-fA-F]{4}sk-)|(?<=%[0-9a-fA-F]{2}sk-)|(?<=\[[0-9]msk-)|(?<=[\[;][0-9]{2}msk-))"
# What is left alone. At a word's start: `sk-shop-frontend-production[-RELEASE-web-1]`. After a letter ("task-", "desk-",
# "risk-"): words, short pieces with digits (`k8s`), a day, a release. At most a dozen pieces of a bounded length, because
# apps' own output goes through here too: no text makes these patterns slow
_NAME = r"[a-z]{1,15}(?:-[a-z]{1,15}){0,8}(?:-[0-9a-f]{12}(?:-[a-z0-9]{1,15}){0,3})?"
_PART = r"(?>(?:[A-Za-z]{1,15}|[A-Za-z0-9]{1,7}|(?:19|20)[0-9]{6}|[0-9a-f]{12})(?![A-Za-z0-9]))"
SHAPES = [
    # The first three match what could become one as well, to its end, and have a `whole` when it is one. One that did not match there was tried again
    # at each later beginning: 1 MB of an app's log made of "eyJeyJeyJ" kept Bridge busy for four minutes (R14-310)
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}+(?P<whole>\.[A-Za-z0-9_-]{10,}+\.[A-Za-z0-9_-]{10,}+)?"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?(?P<whole>-----END [A-Z ]*PRIVATE KEY-----)|[\s\S]*)"),
    # and one whose end was cut off (the first 300 characters of what a program said): the lines of it that are there
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:(?:\s|\\+[nr])*+[A-Za-z0-9+/=]{40,}+)++(?:(?:\s|\\+[nr])++[A-Za-z0-9+/=]{1,39}+(?=[\s\"\\]|\Z))?"),
    re.compile(r"(?i)(?P<before>postgres(?:ql)?://[^:\s]+:)[^@\s]++(?P<whole>@)?"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(rf"{_BEGIN}(?!{_NAME}(?!{_C})){_C}{{20,}}"),
    re.compile(rf"sk-(?!{_PART}(?:-{_PART}){{0,11}}(?!{_C})){_C}{{20,}}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"pv[al]_[A-Za-z0-9_-]{40,}"),                   # our own, for the versioned API (apikeys.py, laptop.py)
    re.compile(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+"),          # classical and post-quantum age identities
    re.compile(r"AGE-PLUGIN-[A-Z0-9-]{1,64}-1[0-9A-Z]+"),
]


def names(*values) -> None:
    """These are what the platform calls a database, a role or an address, and no secret, whoever sealed one of them too (DB_NAME for a program that asks for it).
    Taken out, they were missing from the platform's own records: a release's history named the database "[REDACTED]", differed from root's copy for it, and every
    return to an earlier release was refused with "someone changed the history"."""
    NAMES.update(v for v in values if isinstance(v, str) and v)


def redact(text: str) -> str:
    for value in sorted(KNOWN - NAMES, key=len, reverse=True):
        # a bare word ("production", "database") sealed as a secret value is configuration, not a credential:
        # replacing it everywhere garbles logs and events ("shop/[REDACTED]") and protects nothing
        if len(value) >= 6 and not (value.isalpha() and len(value) <= 16):
            for form in {value, json.dumps(value)[1:-1], json.dumps(json.dumps(value)[1:-1])[1:-1]}:
                text = text.replace(form, "[REDACTED]")
    for shape in SHAPES:
        text = shape.sub(_hide, text)
    return text


def _is_one(m: re.Match) -> bool:
    return "whole" not in m.re.groupindex or m["whole"] is not None


def _hide(m: re.Match) -> str:
    if not _is_one(m) or m[0] in _IDS:
        return m[0]
    return m["before"] + "[REDACTED]@" if "before" in m.re.groupindex else "[REDACTED]"


def looks_like_a_key(value: str) -> bool:
    return any(_is_one(m) for shape in SHAPES for m in shape.finditer(value))


def clean(make, parts=lambda made: (made,)):
    """What `make` makes, made again as long as one of its parts would be taken for a key on its way out."""
    while True:
        made = make()
        if not any(looks_like_a_key(x) for x in parts(made)):
            return made


def token(n: int = 32) -> str:
    """A random value of n bytes that a person or a program is given: a session, an invitation, an API key."""
    return clean(lambda: secrets.token_urlsafe(n))


def ours(value: str) -> str:
    """An id that somebody else made and that is no secret (a passkey's): said as it is, whatever is in it."""
    for shape in SHAPES:
        _IDS.update(m[0] for m in shape.finditer(value) if _is_one(m))
    return value
