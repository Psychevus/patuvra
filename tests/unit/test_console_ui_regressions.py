"""Bridge defects that 0.23.0's third gate round found in the browser (tests/browser/console_e2e.py on the acceptance VM).

* "g a" (Activity, listed in the shortcut sheet) opened Ask: the single key "a" was handled before the second key of
  a "g" sequence. Reproduced with the demo fixtures (tests/browser/mock_console.js): on 3b14e82 "g a" stays on the
  overview with Ask open; fixed, it reaches #/activity.
* The overview's live traffic map is an SVG with role="img" that holds a link per app environment: an image's
  children are presentational, so a screen reader announced the picture and none of its links (axe 4.10.2, the
  gate's version: nested-interactive, serious, on .fl-svg in "getting started" and "overview-dark").
* The platform page listed the scheduled jobs' timer by its id ("jobs"): it had no name in the job table.

These read console/app.js; the browser test checks the same on a real server. All three fail on 3b14e82.

And two that its fourth round found (both fail on 13415b9):

* The live traffic picture was empty for a frame each time the overview drew it again (when traffic data arrived
  and at every 10 s refresh): the new panel waited for the resize observer to measure it before drawing a stream.
  The gate's check sampled the page in that frame and found no stream (R11-42). With the demo fixtures
  (release/evidence/apex3/bridge_ui-r11-42-43.txt) the streams went from 4 to 0 four times in 12 s; now never.
* The overview transferred 127.7 KB against its 120 KB budget (CHANGELOG 0.13: "about 101 KB of the 120 KB budget").
  The browser check summed what had finished loading when it looked, and counted the 23.6 KB font only when it had
  arrived by then: round 3 passed, round 4 did not (R11-43). The pages the overview never shows now come with
  pages.js, and this test sums what Bridge serves for the overview, the way it serves it.
"""
import gzip
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP = (ROOT / "console" / "app.js").read_text()


class Keys(unittest.TestCase):
    def test_the_second_key_of_g_comes_before_every_single_key(self):
        start = APP.index('document.addEventListener("keydown", (e) => {\n  const typing')
        body = APP[start:start + 4000]
        g = body.index('if (pending === "g")')
        for single in ('if (e.key === "a")', 'if (e.key === "t")', 'if (e.key === "?")', 'if (e.key === "/")'):
            self.assertLess(g, body.index(single), single)

    def test_every_g_target_in_the_sheet_is_mapped(self):
        sheet = dict(re.findall(r'\["g (\w)", "([^"]+)"\]', APP))
        mapped = re.search(r'if \(pending === "g"\) \{[^{]*\{([^}]*)\}', APP).group(1)
        keys = set(re.findall(r"(\w): \"#/", mapped))
        self.assertTrue(sheet and set(sheet) <= keys, (sheet, keys))


class TrafficMap(unittest.TestCase):
    def test_the_map_that_holds_links_is_not_an_image(self):
        line = next(l for l in APP.splitlines() if 'class: "fl-svg"' in l)
        self.assertNotIn('role: "img"', line)
        self.assertIn('"aria-label"', APP[APP.index('class: "fl-svg"'):APP.index('class: "fl-svg"') + 400])


class TrafficRedraw(unittest.TestCase):
    def test_a_panel_drawn_again_starts_with_its_streams(self):
        panel = APP[APP.index("function trafficPanel("):APP.index("function drawFlow(")]
        observe = panel.index("flowRO.observe(box)")
        self.assertRegex(panel[:observe], r"if \(flowWidth\) drawFlow\(box, flowWidth\)")
        draw = APP[APP.index("function drawFlow("):APP.index("function drawFlow(") + 600]
        self.assertIn("flowWidth = W", draw)                 # the measured width is kept for the next panel


OVERVIEW_BUDGET = 120_000          # bytes on the wire for the overview's first load (CHANGELOG 0.13)


class OverviewBudget(unittest.TestCase):
    def test_the_overview_loads_within_its_budget(self):
        sys.path.insert(0, str(ROOT / "pctl"))
        import console
        d = ROOT / "console"
        html = console.versioned((d / "index.html").read_bytes(), d).decode()
        names = ["index.html"]
        names += re.findall(r'<link rel="(?:stylesheet|icon)" href="/([\w.-]+)', html)
        names += re.findall(r'<script src="/([\w.-]+)', html)                  # paas-lazy metas load later
        css = (d / "app.css").read_text()
        names += re.findall(r'url\("/([\w.-]+\.woff2)"\)', css)
        self.assertIn("app.js", names)
        self.assertIn("bridge-sans.woff2", names)
        sizes = {}
        for n in names:
            raw = html.encode() if n == "index.html" else (d / n).read_bytes()
            sizes[n] = len(gzip.compress(raw, 9, mtime=0)) if len(raw) > 1024 and not n.endswith(".woff2") else len(raw)
        total = sum(sizes.values())
        self.assertLess(total, OVERVIEW_BUDGET - 500, sizes)     # another zlib packs it less well: with Node's, in CI, 0.27.0 was 158 bytes over


class Jobs(unittest.TestCase):
    def test_every_background_job_has_a_name(self):
        import sys
        sys.path.insert(0, str(ROOT / "pctl"))
        src = (ROOT / "pctl" / "pctl.py").read_text()
        jobs = re.search(r"^AUTOMATION_JOBS = \(([^)]*)\)", src, re.M).group(1)
        names = re.findall(r'"(\w+)"', jobs)
        table = APP[APP.index("const JOBS = {"):APP.index("function automationPanel")]
        for n in names:
            self.assertRegex(table, rf"\b{n}: \[\"[A-Z]", n)


if __name__ == "__main__":
    unittest.main()
