#!/usr/bin/env node
// Bridge without a server: the real console files, the API answered from recorded fixtures (capture_api.py).
//
//   node tests/browser/mock_console.js --fixtures DIR [--out /tmp/bridge-shots] [--pages "#/,#/apps,#/apps/a/b>[>c,#/>a>click:.ask-chip"]
//        [--sizes 1440x900,390x844] [--dark] [--scale 1] [--theme light|dark] [--gate connect|login|invite] [--font FAMILY] [--dump SELECTOR]
//        [--now 2026-12-10T00:14:59Z] [--seen 2026-12-10T00:05:00Z] [--axe /path/to/axe.min.js [--axe-tags wcag2a,wcag2aa,...]]
//
// --seen sets the end of "your last visit" (the overview's activity marks what came after it).
//
// --axe runs axe-core (WCAG 2.1 A and AA rules) on every screen and reports each violation with the rest.
//
// --now fixes the page's clock, so "2 min ago" reads the same on every run; without it the file `now` in the
// fixtures folder is used when there is one (tests/browser/demo_fixtures.py writes it).
//
// --gate shows the screen before a session instead of the pages: connect (no token, on loopback), login, or invite
// (an invitation link; the fixture answers POST /api/session/invite)
// (web sign-in offered by the server).
//
// Screenshots every page at desktop and phone width, and reports text that overflows its box or overlaps its
// neighbours and any script error, so a UI change can be checked before it reaches a VM. Needs Playwright.
"use strict";
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const ROOT = path.resolve(__dirname, "..", "..");
const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(`--${name}`); return i >= 0 ? argv[i + 1] : def; };
const flag = (name) => argv.includes(`--${name}`);
const FIX = opt("fixtures");
if (!FIX) { console.error("--fixtures DIR is required"); process.exit(2); }
const OUT = opt("out", "/tmp/bridge-shots");
const NOW = opt("now") || (fs.existsSync(path.join(FIX, "now")) ? fs.readFileSync(path.join(FIX, "now"), "utf8").trim() : null);
fs.mkdirSync(OUT, { recursive: true });
const INDEX = JSON.parse(fs.readFileSync(path.join(FIX, "index.json"), "utf8"));
const byPath = {};
for (const [k, v] of Object.entries(INDEX)) if (!(k.split("?")[0] in byPath)) byPath[k.split("?")[0]] = v;
const TYPES = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2" };

function answer(url) {
  const u = new URL(url);
  const q = [...u.searchParams.entries()];
  const key = u.pathname + (q.length ? "?" + new URLSearchParams(q).toString() : "");
  let name = INDEX[key];
  if (!name) {   // the same route for another query: prefer the same app and environment
    const want = q.filter(([a]) => ["app", "env", "scope"].includes(a)).map(([a, b]) => new URLSearchParams([[a, b]]).toString());
    name = Object.entries(INDEX).find(([k]) => k.split("?")[0] === u.pathname && want.every((w) => k.includes(w)))?.[1]
      || byPath[u.pathname];
  }
  if (!name) return [404, JSON.stringify({ error: "no fixture", hint: u.pathname })];
  const rec = JSON.parse(fs.readFileSync(path.join(FIX, name), "utf8"));
  return [rec.status, JSON.stringify(rec.body)];
}

function pages() {
  if (opt("pages")) return opt("pages").split(",").map((s) => s.trim()).filter(Boolean);
  const out = ["#/", "#/apps", "#/deployments", "#/activity", "#/platform", "#/data", "#/doctor", "#/recovery",
    "#/situation", "#/integrations", "#/launch", "#/access"];
  const ov = byPath["/api/overview"] ? JSON.parse(fs.readFileSync(path.join(FIX, byPath["/api/overview"]), "utf8")).body : {};
  for (const a of (ov.apps || []).slice(0, 3)) for (const e of (a.envs || []).slice(0, 1))
    for (const tab of ["", "/signals", "/logs", "/history", "/settings"]) out.push(`#/apps/${a.name}/${e.env}${tab}`);
  return out;
}

// Text that does not fit: a text-bearing element wider inside than its box (and not meant to scroll or ellipsize),
// two text leaves whose boxes cross, and the page wider than the window.
const PROBE = () => {
  const out = [];
  // a dialog covers the page: only what is in it counts then
  const vis = [...document.querySelectorAll(document.querySelector(".scrim") ? ".scrim *" : "#app *")].filter((e) => {
    const s = getComputedStyle(e); if (s.display === "none" || s.visibility === "hidden" || !e.getClientRects().length) return false;
    const closed = e.closest("details:not([open])");          // the hidden part of a closed <details> is not shown
    return !closed || !!e.closest("summary");
  });
  const own = (e) => [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
  const label = (e) => e.tagName.toLowerCase() + (typeof e.className === "string" && e.className ? "." + e.className.split(" ")[0] : "");
  for (const e of vis) {
    const s = getComputedStyle(e);
    if (!own(e) || e.clientWidth <= 1) continue;   // 1 px: visually hidden on purpose (screen-reader text)
    const scrolls = ["auto", "scroll"].includes(s.overflowX), ellipsis = s.textOverflow === "ellipsis";
    if (!scrolls && !ellipsis && e.scrollWidth > e.clientWidth + 2)
      out.push({ kind: "overflow", what: label(e), text: e.textContent.trim().slice(0, 70), by: e.scrollWidth - e.clientWidth });
  }
  // the boxes of the text itself, line by line (an inline element that wraps has one box per line, and its
  // bounding box would cover its neighbours on those lines without touching them)
  // clipped by the nearest box that hides its overflow (an ellipsis shows only what fits)
  const clipOf = (e) => {
    for (let a = e; a && a !== document.body; a = a.parentElement) {
      const s = getComputedStyle(a);
      if (s.overflowX !== "visible" || s.overflowY !== "visible") return a.getBoundingClientRect();
    }
    return null;
  };
  const textBoxes = (e) => {
    const out_ = [], clip = clipOf(e);
    for (const n of e.childNodes) {
      if (n.nodeType !== 3 || !n.textContent.trim()) continue;
      const r = document.createRange(); r.selectNodeContents(n);
      for (const b of r.getClientRects()) {
        const box = clip ? { left: Math.max(b.left, clip.left), right: Math.min(b.right, clip.right), top: Math.max(b.top, clip.top), bottom: Math.min(b.bottom, clip.bottom) }
          : { left: b.left, right: b.right, top: b.top, bottom: b.bottom };
        if (box.right - box.left > 1 && box.bottom - box.top > 1) out_.push(box);
      }
    }
    return out_;
  };
  const leaves = vis.filter(own).map((e) => [e, textBoxes(e)]).filter(([, bs]) => bs.length);
  for (let i = 0; i < leaves.length && out.length < 80; i++) for (let j = i + 1; j < leaves.length; j++) {
    const [a, ba] = leaves[i], [b, bb] = leaves[j];
    if (a.contains(b) || b.contains(a)) continue;
    let w = 0, h = 0;
    for (const ra of ba) for (const rb of bb) {
      const w_ = Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left), h_ = Math.min(ra.bottom, rb.bottom) - Math.max(ra.top, rb.top);
      if (w_ > 3 && h_ > 3 && w_ * h_ > w * h) { w = w_; h = h_; }
    }
    if (w > 3 && h > 3) out.push({ kind: "overlap", what: `${label(a)} "${a.textContent.trim().slice(0, 40)}" x ${label(b)} "${b.textContent.trim().slice(0, 40)}"`, by: `${Math.round(w)}x${Math.round(h)}` });
  }
  const sw = document.documentElement.scrollWidth;
  if (sw > innerWidth + 1) out.push({ kind: "page-overflow", by: sw - innerWidth });
  return out;
};

(async () => {
  const report = {};
  const browser = await chromium.launch();
  for (const size of opt("sizes", "1440x900,390x844").split(",")) {
    const [w, h] = size.split("x").map(Number);
    const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: Number(opt("scale", "1")),
      colorScheme: flag("dark") ? "dark" : "light" });
    // Bridge is dark unless a person picks light (t, or the rail's theme button): --theme stands for that choice
    if (opt("theme")) await ctx.addInitScript((t) => { try { localStorage.setItem("paas.theme", t); } catch { /* none */ } }, opt("theme"));
    const serve = (route) => {
      const url = route.request().url();
      const p = new URL(url).pathname;
      if (p === "/api/session/access" && opt("gate") === "login")    // the fixture's sign-in methods when it has them
        return route.fulfill({ status: 401, contentType: "application/json", body: INDEX[p] ? answer(url)[1] : JSON.stringify({ error: "sign in", login: true }) });
      if (p.startsWith("/api/")) {
        const [status, body] = answer(url);
        return route.fulfill({ status, contentType: "application/json", body });
      }
      let f = path.join(ROOT, "console", p.replace(/^\/+/, "") || "index.html");
      if (!f.startsWith(path.join(ROOT, "console")) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(ROOT, "console", "index.html");
      let body = fs.readFileSync(f);
      if (f.endsWith("app.css") && opt("font"))   // --font "DejaVu Sans": a wider system font, as on a bare server's browser
        body = Buffer.concat([body, Buffer.from(`\n:root { --font: "${opt("font")}", sans-serif; }\n`)]);
      if (f.endsWith("index.html"))   // as pctl/console.py branded() serves it
        body = body.toString().replace("<title>Console</title>", "<title>Patuvra Bridge</title>")
          .replace('<meta name="application-name" content="Console">', '<meta name="application-name" content="Patuvra Bridge">');
      return route.fulfill({ status: 200, contentType: TYPES[path.extname(f)] || "text/plain", body });
    };
    if (opt("seen")) await ctx.addInitScript((t) => { try { localStorage.setItem("paas.seen", String(Date.parse(t))); } catch { /* none */ } }, opt("seen"));
    if (opt("axe")) await ctx.addInitScript({ path: opt("axe") });
    await ctx.route("http://bridge.test/**", serve);
    await ctx.route("http://127.0.0.1/**", serve);
    const page = await ctx.newPage();
    if (NOW) await page.clock.setFixedTime(new Date(NOW));   // Date.now() stands still; timers and animations still run
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e) + (e.stack ? " @ " + e.stack.split("\n").slice(1, 3).join(" <- ").replace(/\s+/g, " ") : "")));
    page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) errors.push(m.text()); });
    if (opt("gate")) {
      await page.goto(opt("gate") === "login" ? "http://bridge.test/" : opt("gate") === "invite"
        ? "http://bridge.test/#/invite/mock-invitation-token-0123456789" : "http://127.0.0.1/");
      await page.waitForTimeout(700);
      const name = `${w}-gate-${opt("gate")}`;
      await page.screenshot({ path: path.join(OUT, `${name}.png`), fullPage: true });
      const found = await page.evaluate(PROBE);
      for (const e of errors.splice(0)) found.push({ kind: "js-error", what: e.slice(0, 400) });
      report[name] = found;
      console.log(`${name}: ${found.length} problems`);
      await ctx.close();
      continue;
    }
    await page.goto("http://bridge.test/#k=mocktoken");
    await page.waitForTimeout(700);
    for (const p of pages()) {
      const [where, ...keys] = p.split(">");   // "#/apps/hello/production>[>c": keys pressed before the shot
      await page.goto("http://bridge.test/" + where);
      await page.waitForTimeout(900);
      for (const k of keys) {   // a key, "click:SELECTOR", "hover:SELECTOR@0.7" (that far across the first match) or "type:TEXT"
        if (k.startsWith("click:")) await page.click(k.slice(6));
        else if (k.startsWith("hover:")) {
          const [sel, at] = k.slice(6).split("@"), box = await page.locator(sel).first().boundingBox();
          await page.mouse.move(box.x + box.width * Number(at || 0.5), box.y + box.height / 2);
        }
        else if (k.startsWith("type:")) await page.keyboard.type(k.slice(5));
        else await page.keyboard.press(k);
        await page.waitForTimeout(k.startsWith("click:") ? 1500 : 500);
      }
      if (opt("dump"))   // --dump SELECTOR: the text of every match, to see what a page shows without a screenshot
        for (const t of await page.$$eval(opt("dump"), (els) => els.map((e) => e.textContent.trim().replace(/\s+/g, " ").slice(0, 80))))
          console.log(`  ${where} | ${t}`);
      if (keys.length) console.log(`${p}: now at ${new URL(page.url()).hash}`);
      const slug = p.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "overview";
      const name = `${w}-${slug}`;
      await page.screenshot({ path: path.join(OUT, `${name}.png`), fullPage: true });
      const found = await page.evaluate(PROBE);
      for (const e of errors.splice(0)) found.push({ kind: "js-error", what: e.slice(0, 400) });
      if (opt("axe")) for (const v of await page.evaluate(async (tags) => (await axe.run(document, {
        runOnly: { type: "tag", values: tags }, resultTypes: ["violations"] })).violations
        .map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.slice(0, 6).map((n) => n.target.join(" ") + (n.any[0]?.message ? " | " + n.any[0].message : "")) })),
        opt("axe-tags", "wcag2a,wcag2aa,wcag21a,wcag21aa").split(",")))
        found.push({ kind: "axe", what: `${v.id} (${v.impact})`, nodes: v.nodes });
      report[name] = found;
      console.log(`${name}: ${found.length} problems`);
    }
    await ctx.close();
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, "report.json"), JSON.stringify(report, null, 1));
  console.log(`${Object.values(report).reduce((n, v) => n + v.length, 0)} problems in ${Object.keys(report).length} screens -> ${OUT}/report.json`);
})();
