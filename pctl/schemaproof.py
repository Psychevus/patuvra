"""Is the schema of a restored copy the one the backup had? The part of the fingerprints that reads PostgreSQL's own text.

PostgreSQL keeps an expression parsed and writes it out when asked, and what it writes after a dump and a restore is not
always what it wrote before:

    CHECK (((status)::text = ANY ((ARRAY['new'::character varying, 'paid'::character varying])::text[])))
    CHECK (((status)::text = ANY (ARRAY[('new'::character varying)::text, ('paid'::character varying)::text])))

is one and the same `CHECK (status IN ('new', 'paid'))` on a varchar column, and `a BETWEEN 1 AND 5 AND b = 1` loses a pair
of parentheses. Up to 0.25 that counted as another schema: the drill of a sound backup failed for ever, and 0.26's
`pctl service restore` removed what it had restored. So the sections with such text are compared without casts, parentheses
and spaces. What is left is every name, operator, literal and their order; the types of columns are a text of their own.

A backup records which query measured it. Its sections are measured with that same query again when this release knows it
(FORMER: how 0.9 to 0.25 asked); where the old one then finds a difference, it is not known whether there is one."""
from __future__ import annotations

import hashlib

CAST = (r'::("[^"]+"\.)?("[^"]+"|character varying|double precision|bit varying|time(stamp)?(\([0-9]\))? with(out)? time zone|interval [a-z]+( to [a-z]+)?|[A-Za-z_][A-Za-z_0-9.]*)'
        r'(\([0-9, ]+\))?(\[\])*')
TEXT = ("columns", "constraints", "indexes", "triggers", "policies", "additions")       # sections that hold expressions as text
VIEW = "md5(pg_get_viewdef(c.oid))"


def alike(x: str) -> str:
    """SQL: the text `x` as it is before and after a dump and a restore."""
    return f"regexp_replace(regexp_replace({x}, '{CAST}', '', 'g'), '[()[:space:]]', '', 'g')"


def loosened(sections: dict) -> dict:
    out = {}
    for k, sql in sections.items():
        if k in TEXT:
            sql = f"SELECT {alike('x')} AS x FROM ({sql}) written"
        out[k] = sql.replace(VIEW, f"md5({alike('pg_get_viewdef(c.oid)')})")
    return out


def digest(sql: str) -> str:
    return hashlib.sha256(sql.encode()).hexdigest()[:12]


def as_measured(then: dict | None, now: dict, former: dict) -> dict:
    """The sections as this backup measured them: this release's queries, or the former one where its record says so. A
    backup without such a record is older than the record, and was measured the former way."""
    was = (then or {}).get("schema")
    return {k: former[k] if k in former and (was is None or was.get(k) == digest(former[k])) else sql for k, sql in now.items()}


def judge(cmp: dict, used: dict, now: dict) -> dict:
    """A difference that a former query finds is no proof of one: it is named as not comparable."""
    unsure = [k for k in cmp.get("different_schema_sections") or [] if k in now and used.get(k) != now[k]]
    if unsure:
        cmp["not_comparable_sections"] = sorted({*(cmp.get("not_comparable_sections") or []), *unsure})
        cmp["different_schema_sections"] = [k for k in cmp["different_schema_sections"] if k not in unsure]
        cmp["note"] = ("this backup was measured by an older release, which took another way of writing the same schema for a "
                       "difference: not proven - take a new backup")
    return cmp


def verdict(chk: dict, rest: bool) -> dict:
    """`ok`: all of it is proven. `unproven`: everything that could be compared is the same, and a section could not be."""
    chk["ok"] = bool(rest and chk.get("schema_identical", True))
    if rest and not chk["ok"] and chk.get("not_comparable_sections") and not chk.get("different_schema_sections"):
        chk["unproven"] = True
    return chk
