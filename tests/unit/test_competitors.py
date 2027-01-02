"""The comparison with other platforms (tools/competitors.py, release/competitors.json, docs/comparison.md; W-MATRIX): a claim
that its source does not carry, a "no" that the source contradicts, an old reading and a page that is not the record are all said."""
import contextlib
import copy
import datetime as dt
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("competitors", ROOT / "tools" / "competitors.py")
co = importlib.util.module_from_spec(spec)
spec.loader.exec_module(co)
RECORD = json.loads(co.RECORD.read_text(encoding="utf-8"))


def small(**cell) -> dict:
    return {"read": "2026-12-31", "intro": "# A", "outro": "B",
            "projects": [{"id": "o", "name": "Other", "repo": "https://x.example/o", "tag": "v1.2.3", "commit": "c" * 40, "released": "2026-12-01",
                          "licence": "MIT", "is": "a panel"}],
            "rows": [{"id": "r", "part": "P", "what": "W", "here": {"has": "yes", "how": "h", "where": ["docs/README.md"]}, "cells": {"o": cell}}]}


class TheRecord(unittest.TestCase):
    def test_every_row_speaks_of_everybody_and_the_page_is_made_from_it(self):
        self.assertEqual(co.check(RECORD, None, dt.date(2026, 12, 31)), [])

    def test_a_gap_of_ours_has_a_reason_on_the_page(self):
        page = co.PAGE.read_text(encoding="utf-8")
        gaps = [r for r in RECORD["rows"] if r["here"]["has"] in ("no", "part")]
        self.assertGreater(len(gaps), 3, "a comparison without a gap of ours is an advertisement")
        for r in gaps:
            self.assertIn(f"| {r['what']} | {r['here']['why']} |", page)

    def test_the_three_closest_were_tried(self):
        tried = {i for r in RECORD["rows"] for i, c in r["cells"].items() if c.get("tried")}
        self.assertEqual(tried, {"coolify", "dokploy", "caprover"})
        self.assertTrue((ROOT / "release/evidence/review17/competitors_tried.json").is_file())

    def test_what_is_incomplete_is_named(self):
        for change, said in ((lambda r: r["rows"][0]["cells"].clear(), "no word about o"),
                             (lambda r: r["rows"][0]["cells"].update(o={"has": "no"}), "names nothing it was searched by"),
                             (lambda r: r["rows"][0]["cells"].update(o={"has": "yes", "how": "x"}), "without its place"),
                             (lambda r: r["rows"][0]["cells"].update(o={"has": "n/a"}), "does not say why"),
                             (lambda r: r["rows"][0]["cells"].update(p={"has": "no", "searched": "x"}), "p is no project"),
                             (lambda r: r["rows"][0]["here"].update(has="part"), "without a reason"),
                             (lambda r: r["rows"][0]["here"].update(where=["none/at/all"]), "is not in the tree"),
                             (lambda r: r["rows"][0]["here"].pop("where"), "nothing shows"),
                             (lambda r: r["rows"].append(copy.deepcopy(r["rows"][0])), "twice"),
                             (lambda r: r["projects"][0].pop("commit"), "commit is missing")):
            r = small(has="no", searched="x")
            self.assertEqual(co.problems(r), [])
            change(r)
            self.assertTrue(any(said in p for p in co.problems(r)), (said, co.problems(r)))

    def test_an_old_reading_is_said_and_one_from_the_future_too(self):
        r = RECORD | {"read": "2026-12-20"}
        self.assertEqual(co.check(r, 7, dt.date(2026, 12, 27)), [])
        self.assertIn("8 days ago", co.check(r, 7, dt.date(2026, 12, 28))[0])
        self.assertEqual(len(co.check(r, 7, dt.date(2026, 12, 19))), 1)


class Newest(unittest.TestCase):
    def test_a_candidate_is_no_release_and_numbers_are_numbers(self):
        self.assertEqual(co.newest(["v1.9.0", "v1.10.0", "v2.0.0-rc.1", "nightly", "v1.10.0-beta", "1.2.3"]), "v1.10.0")
        self.assertEqual(co.newest(["x"]), "")

    def test_a_newer_release_is_named(self):
        r = small(has="no", searched="x")
        self.assertEqual(co.outdated(r, lambda repo: ["v1.2.3", "v1.2.2"]), [])
        self.assertEqual(co.outdated(r, lambda repo: ["v1.2.3", "v1.3.0"]), ["Other: v1.3.0 is there, v1.2.3 was read"])
        self.assertIn("no release tag", co.outdated(r, lambda repo: [])[0])


class Verify(unittest.TestCase):
    def setUp(self):
        self.d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, text in (("o/app/deploy.ts", "startCanary(10)"), ("o/node_modules/x/canary.ts", "canary"), ("o/.tools/notes.md", "canary"),
                           ("o/tests/canary.ts", "canary"), ("o/CHANGELOG.md", "no canary"), ("o/types.ts", "// the provider's canary")):
            p = self.d / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)

    def test_what_is_said_to_be_there_has_to_be_there(self):
        self.assertEqual(co.verify(small(has="yes", how="h", where="app/deploy.ts", says="startcanary"), self.d), [])
        self.assertIn("does not say", co.verify(small(has="yes", how="h", where="app/deploy.ts", says="rollout"), self.d)[0])
        self.assertIn("is not in v1.2.3", co.verify(small(has="part", how="h", where="app/gone.ts", says="x"), self.d)[0])
        self.assertIn("no source", co.verify(small(has="no", searched="x"), self.d / "app")[0])

    def test_FIX_a_no_is_refuted_by_the_source(self):
        """The first draft said that Coolify reads no secrets from a vault; twenty of its files name two."""
        said = co.verify(small(has="no", searched="canary"), self.d)
        self.assertEqual(said, ["r, o: said to be missing, and app/deploy.ts names it: 'Canary'", "r, o: said to be missing, and types.ts names it: 'canary'"])
        said = co.verify(small(has="no", searched="canary", apart={"types.ts": "a provider's API types"}), self.d)
        self.assertEqual(len(said), 1, "what is set apart is that file, and no other")
        self.assertEqual(co.verify(small(has="no", searched="blue.?green"), self.d), [])


class TheCommand(unittest.TestCase):
    def run_it(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            return co.main(list(argv)), out.getvalue(), err.getvalue()

    def test_check_says_good_or_what_is_wrong(self):
        self.assertEqual(self.run_it("check"), (0, "good\n", ""))
        with mock.patch.object(co, "PAGE", ROOT / "docs" / "README.md"):
            rc, out, err = self.run_it("check")
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("render", err)

    def test_fetch_names_a_tag_that_was_moved(self):
        """A tag is a name: the commit that was read is recorded beside it."""
        got = mock.Mock(stdout="d" * 40 + "\n")
        with mock.patch.object(co.subprocess, "run", return_value=got) as run, tempfile.TemporaryDirectory() as d:
            rc, _, err = self.run_it("fetch", d)
        self.assertEqual(rc, 1)
        self.assertEqual(err.count(" was read"), len(RECORD["projects"]))
        clone = run.call_args_list[0].args[0]
        self.assertEqual(clone[clone.index("--"):][:2], ["--", RECORD["projects"][0]["repo"]])


if __name__ == "__main__":
    unittest.main()
