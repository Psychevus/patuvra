#!/usr/bin/env node
// node tests/browser/ui_regressions.js [TREE] [AXE]: R11-34 checked with the demo fixtures (no server): "g a" reaches
// Activity and axe (the gate uses 4.10.2) reports nothing on the overview. R11-42: how often the live traffic picture
// is empty after it was first drawn (every redraw left it empty for a frame). R11-43: what the overview transfers, as
// Bridge serves it (gzip -9 above 1 KB, the font as it is), and that the pages moved to pages.js open. Needs Playwright.
const fs = require("fs"), path = require("path"), zlib = require("zlib"), { chromium } = require("playwright");
const ROOT = process.argv[2] || path.resolve(__dirname, "..", ".."), FIX = path.join(ROOT, "tests/browser/fixtures/demo");
const INDEX = JSON.parse(fs.readFileSync(path.join(FIX, "index.json"), "utf8"));
const byPath = {}; for (const [k, v] of Object.entries(INDEX)) if (!(k.split("?")[0] in byPath)) byPath[k.split("?")[0]] = v;
const TYPES = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml", ".woff2": "font/woff2" };
const answer = (url) => { const u = new URL(url); const name = INDEX[u.pathname + u.search] || byPath[u.pathname];
  if (!name) return [404, "{}"]; const rec = JSON.parse(fs.readFileSync(path.join(FIX, name), "utf8")); return [rec.status, JSON.stringify(rec.body)]; };
(async () => {
  const b = await chromium.launch(), ctx = await b.newContext({ viewport: { width: 1440, height: 900 } });
  await ctx.addInitScript({ path: process.argv[3] || "/opt/uitest/axe.min.js" });
  await ctx.addInitScript(() => { window.__streams = [];
    new MutationObserver(() => { const n = document.querySelectorAll(".fl-route").length, last = window.__streams.at(-1);
      if (last !== n) window.__streams.push(n); }).observe(document, { childList: true, subtree: true }); });
  const sent = new Map(), errors = [];
  await ctx.route("http://bridge.test/**", async (route) => { const u = new URL(route.request().url());
    if (u.pathname.startsWith("/api/")) { if (u.pathname === "/api/traffic") await new Promise((r) => setTimeout(r, 400));
      const [s, body] = answer(route.request().url()); return route.fulfill({ status: s, contentType: "application/json", body }); }
    let f = path.join(ROOT, "console", u.pathname.replace(/^\/+/, "") || "index.html"); if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(ROOT, "console", "index.html");
    const raw = fs.readFileSync(f);
    if (!sent.has(u.pathname)) sent.set(u.pathname, raw.length > 1024 && !f.endsWith(".woff2") ? zlib.gzipSync(raw, { level: 9 }).length : raw.length);
    return route.fulfill({ status: 200, contentType: TYPES[path.extname(f)] || "text/plain", body: raw }); });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => errors.push(`${new URL(page.url()).hash} ${e.message}`));
  await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForSelector(".fl-svg", { timeout: 15000 }).catch(() => {});
  await page.evaluate(() => document.fonts.ready.then(() => true));
  console.log("overview transfer:", [...sent].map(([k, v]) => `${k} ${v}`).join(", "), "=", [...sent.values()].reduce((a, b) => a + b, 0), "bytes (budget 120000)");
  await page.waitForTimeout(11000);                                     // past one 10 s refresh
  const streams = await page.evaluate(() => window.__streams), drawn = streams.findIndex((n) => n > 0);
  console.log("streams at each change:", streams.join(" "), "| empty again after drawn:", drawn < 0 ? "never drawn" : streams.slice(drawn).filter((n) => n === 0).length);
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken");    // a fixture ends the session on refresh
  await page.waitForSelector(".fl-svg", { timeout: 15000 }).catch(() => {}); await page.waitForTimeout(800);
  const r = await page.evaluate(async () => (await axe.run(document, { resultTypes: ["violations"] })).violations.map((v) => `${v.id}(${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`));
  console.log("overview axe:", r.length ? r.join(" | ") : "none");
  for (const k of ["a", "d", "p"]) { await page.goto("http://bridge.test/#/"); await page.waitForTimeout(600);
    await page.keyboard.press("g"); await page.keyboard.press(k); await page.waitForTimeout(600);
    console.log(`g ${k} ->`, new URL(page.url()).hash, (await page.locator(".scrim").count()) ? "(a dialog is open)" : ""); }
  await page.goto("http://bridge.test/#/platform"); await page.waitForTimeout(1500);
  console.log("jobs:", (await page.locator("h2:has-text('Background jobs') + .panel tbody tr td:first-child b").allInnerTexts()).join(", "));
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1500);
  for (const r of ["deployments", "activity", "doctor", "access", "authorize"]) {
    await page.goto("http://bridge.test/#/" + r); await page.waitForTimeout(1200);
    console.log(`#/${r}: h1 ${JSON.stringify(await page.locator("#app h1").first().textContent())}, ${(await page.locator("#app").innerText()).length} characters`); }
  console.log("page errors:", errors.length ? errors.join(" | ") : "none");
  await b.close();
})();
