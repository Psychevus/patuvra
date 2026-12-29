#!/usr/bin/env node
// node tests/browser/ui_regressions.js [TREE] [AXE]: R11-34 checked with the demo fixtures (no server): "g a" reaches
// Activity and axe (the gate uses 4.10.2) reports nothing on the overview. R11-42: how often the live traffic picture
// is empty after it was first drawn (every redraw left it empty for a frame). R11-43: what the overview transfers, as
// Bridge serves it (gzip -9 above 1 KB, the font as it is), and that the pages moved to pages.js open. Needs Playwright.
// Every line it prints is held against ui_regressions.expected.txt (… stands for anything): exit 1 when one is another.
const fs = require("fs"), path = require("path"), zlib = require("zlib"), { chromium } = require("playwright");
const ROOT = process.argv[2] || path.resolve(__dirname, "..", ".."), FIX = path.join(ROOT, "tests/browser/fixtures/demo");
const INDEX = JSON.parse(fs.readFileSync(path.join(FIX, "index.json"), "utf8"));
const byPath = {}; for (const [k, v] of Object.entries(INDEX)) if (!(k.split("?")[0] in byPath)) byPath[k.split("?")[0]] = v;
const TYPES = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml", ".woff2": "font/woff2" };
const answer = (url) => { const u = new URL(url); const name = INDEX[u.pathname + u.search] || byPath[u.pathname];
  if (!name) return [404, "{}"]; const rec = JSON.parse(fs.readFileSync(path.join(FIX, name), "utf8")); return [rec.status, JSON.stringify(rec.body)]; };
const lines = [], say = (...a) => { const line = a.join(" ").trimEnd(); lines.push(line); console.log(line); };
const EXPECTED = fs.readFileSync(path.join(__dirname, "ui_regressions.expected.txt"), "utf8").split("\n").filter(Boolean);
const like = (line, want) => new RegExp("^" + want.split("…").map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$").test(line);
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
  say("overview transfer:", [...sent].map(([k, v]) => `${k} ${v}`).join(", "), "=", [...sent.values()].reduce((a, b) => a + b, 0), "bytes,", [...sent.values()].reduce((a, b) => a + b, 0) > 120000 ? "OVER its budget of 120000" : "within its budget of 120000");
  await page.waitForTimeout(11000);                                     // past one 10 s refresh
  const streams = await page.evaluate(() => window.__streams), drawn = streams.findIndex((n) => n > 0);
  say("streams at each change:", streams.join(" "), "| empty again after drawn:", drawn < 0 ? "never drawn" : streams.slice(drawn).filter((n) => n === 0).length);
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken");    // a fixture ends the session on refresh
  await page.waitForSelector(".fl-svg", { timeout: 15000 }).catch(() => {}); await page.waitForTimeout(800);
  const r = await page.evaluate(async () => (await axe.run(document, { resultTypes: ["violations"] })).violations.map((v) => `${v.id}(${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`));
  say("overview axe:", r.length ? r.join(" | ") : "none");
  for (const k of ["a", "d", "p"]) { await page.goto("http://bridge.test/#/"); await page.waitForTimeout(600);
    await page.keyboard.press("g"); await page.keyboard.press(k); await page.waitForTimeout(600);
    say(`g ${k} ->`, new URL(page.url()).hash, (await page.locator(".scrim").count()) ? "(a dialog is open)" : ""); }
  await page.goto("http://bridge.test/#/platform"); await page.waitForTimeout(1500);
  say("jobs:", (await page.locator("h2:has-text('Background jobs') + .panel tbody tr td:first-child b").allInnerTexts()).join(", "));
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1500);
  for (const r of ["deployments", "activity", "doctor", "access", "authorize"]) {
    await page.goto("http://bridge.test/#/" + r); await page.waitForTimeout(1200);
    say(`#/${r}: h1 ${JSON.stringify(await page.locator("#app h1").first().textContent())}, ${(await page.locator("#app").innerText()).length} characters`); }
  // a release that waits, of an app that deploys from the state repository: Review leads to the reasons and the button (0.26)
  const RID = "ab".repeat(32), waits = { release: RID, ts: new Date().toISOString(), reasons: ["a volume is removed"] };
  let asked = null;
  await ctx.route(/\/api\/(overview|app|approve)(\?|$)/, async (route) => { const u = new URL(route.request().url());
    if (u.pathname === "/api/approve") { asked = route.request().postDataJSON(); return route.fulfill({ status: 200, contentType: "application/json", body: "{}" }); }
    const [s, text] = answer(route.request().url()), body = JSON.parse(text);
    if (u.pathname === "/api/app") { if (body.app === "shop" && body.env === "production" && !asked) body.pending = waits; }
    else for (const a of body.apps || []) for (const e of a.envs || []) if (a.name === "shop" && e.env === "production") e.pending = asked ? null : waits;
    return route.fulfill({ status: s, contentType: "application/json", body: JSON.stringify(body) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(2000);
  await page.getByRole("link", { name: "Review", exact: true }).first().click(); await page.waitForTimeout(2000);
  const box = page.locator(".approve"), words = (await box.count()) ? await box.first().innerText() : "no box";
  if (await box.count()) { await box.locator("button").click(); await page.locator("input[aria-label^='Type']").fill("shop/production");
    await page.locator(".modal button.primary").click(); await page.waitForTimeout(1500); }
  say("a release that waits:", new URL(page.url()).hash, "|", words.replace(/\n+/g, " / "), "| asked:", JSON.stringify(asked));
  // the log of an app whose services are not called "web": the one visitors reach first, the others to choose (0.26)
  const logsOf = [];
  await ctx.route(/\/api\/(app|logs)(\?|$)/, async (route) => { const u = new URL(route.request().url());
    if (u.pathname === "/api/logs") { logsOf.push(u.searchParams.get("service")); return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ lines: [`a line of ${u.searchParams.get("service")}`] }) }); }
    const [st, text] = answer(route.request().url()), body = JSON.parse(text), rel = body.active && body.releases[body.active.release];
    if (rel) { rel.meta.route_service = "shopfront"; rel.compose.services = { queue: {}, shopfront: {} }; }
    return route.fulfill({ status: st, contentType: "application/json", body: JSON.stringify(body) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1500);
  await page.goto("http://bridge.test/#/apps/shop/production/logs"); await page.waitForTimeout(1200);
  const chooser = page.getByLabel("Service", { exact: true }), first = await page.locator(".logs").innerText();
  await chooser.selectOption("queue"); await page.waitForTimeout(500);
  say("logs:", (await chooser.locator("option").allInnerTexts()).join(", "), "|", first, "| then", await page.locator(".logs").innerText(), "| asked:", [...new Set(logsOf)].join(", "));
  // Docker gives no answer: what runs is not known, which is not "nothing running" (0.26)
  await ctx.route(/\/api\/overview(\?|$)/, async (route) => { const [s, text] = answer(route.request().url()), body = JSON.parse(text);
    for (const a of body.apps || []) for (const e of a.envs || []) Object.assign(e, { containers: [], pending: null, unknown: "Docker does not answer" });
    return route.fulfill({ status: s, contentType: "application/json", body: JSON.stringify(body) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(2000);
  const dark = await page.locator("#app").innerText();
  say("Docker silent:", JSON.stringify(await page.locator("#app h1").first().textContent()), "| not known:", (dark.match(/not known/gi) || []).length,
    "| said to be down:", (dark.match(/nothing running|none running/gi) || []).length);
  // Launch: a secret the code names and this server does not need is left empty on purpose, said once before it goes (0.27)
  const secret = (name) => ({ name, kind: "secret", where: ["app.py:7"], default: null, hint: null, why: "" }), launched = [];
  const analysis = { id: "a1", framework: "dockerfile", label: "Container (own Dockerfile)", port: 8080, health_path: "/up", claims: [], env: [secret("SENTRY_TOKEN"), secret("STRIPE_KEY")],
    sizing: { memory: "256m", why: [] }, dockerfile: { present: true }, candidates: [] };
  const proposal = { name: "till", environments: ["production"], hosts: { production: ["till.example.com"] }, files: {}, validation: { ok: true, errors: [] },
    capacity: { budget: 2 ** 31, free: 2 ** 30, need: 2 ** 28, fits: true }, risk: { level: "low", items: [] }, secrets_required: ["SENTRY_TOKEN", "STRIPE_KEY"], path: { mode: "local-commit", steps: ["commit"] }, workflow_hint: "" };
  await ctx.route(/\/api\/onboarding\/(analyze|propose|apply|progress)/, async (route) => { const what = new URL(route.request().url()).pathname.split("/").pop();
    if (what === "apply") launched.push(route.request().postDataJSON());
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ analyze: analysis, propose: proposal,
      apply: { app: "till", env: "production", commit: "c".repeat(40), unit: "paas-launch-till-1", hosts: {}, since: new Date().toISOString() }, progress: { stages: [], done: false } }[what]) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200);
  await page.goto("http://bridge.test/#/launch"); await page.waitForTimeout(800);
  await page.getByLabel(/Repository address/).fill("https://git.example.com/acme/till"); await page.getByRole("button", { name: "Analyse" }).click();
  await page.getByRole("button", { name: "Configure" }).click(); await page.getByRole("button", { name: "Review" }).click(); await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("STRIPE_KEY").fill("sk_1"); await page.getByRole("button", { name: "Launch till" }).click(); await page.waitForTimeout(300);
  const last = page.locator("main .actions button").last(), asks = await page.locator(".aside.warn").last().innerText(), says = await last.innerText(), early = launched.length;
  await last.click(); await page.waitForTimeout(500);
  say("a secret left empty:", asks.replace(/\n+/g, " / "), "| button:", says, "| sent before the second click:", early, "| then:", JSON.stringify(launched.map((x) => [x.options.without, x.secrets])));
  // its database is one that this server can run: made under Data, then chosen; it is no secret any more, and what was typed stays (R14-356)
  const asked3 = []; let bases = []; await ctx.route(/\/api\/onboarding\/propose/, async (route) => { const o = route.request().postDataJSON().options, chosen = (o.bind || {}).DATABASE_URL || null; asked3.push(chosen);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...proposal, secrets_required: chosen ? ["STRIPE_KEY"] : ["DATABASE_URL", "STRIPE_KEY"], release_needs: ["DATABASE_URL"],
      can_run_here: [{ name: "DATABASE_URL", kind: "postgres", label: "PostgreSQL", services: bases, chosen }] }) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200);
  await page.goto("http://bridge.test/#/launch"); await page.waitForTimeout(800);
  await page.getByLabel(/Repository address/).fill("https://git.example.com/acme/till"); await page.getByRole("button", { name: "Analyse" }).click();
  await page.getByRole("button", { name: "Configure" }).click(); await page.getByRole("button", { name: "Review" }).click(); await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("STRIPE_KEY").fill("sk_1"); bases = ["main-db"]; await page.getByRole("button", { name: "look again" }).click(); await page.waitForTimeout(300);
  const where = page.getByLabel("Where DATABASE_URL leads"), before = await where.inputValue(); await where.selectOption("main-db"); await page.waitForTimeout(500);
  const faults = (await page.evaluate(() => axe.run("#app main"))).violations.map((v) => v.id);
  await page.getByRole("button", { name: "Launch till" }).click(); await page.waitForTimeout(500);
  say("a database of this server:", JSON.stringify(asked3), "| chosen by itself:", before || "nothing", "| axe:", faults.join(", ") || "nothing", "| sent:", JSON.stringify(launched.slice(-1).map((x) => [x.options.bind, x.options.without, x.secrets])));
  // where the owner commits: the files, and the command that makes the secrets file; a name left out leaves the files too (0.27)
  const asked2 = []; await ctx.route(/\/api\/onboarding\/propose/, async (route) => { const o = route.request().postDataJSON().options, need = ["SENTRY_TOKEN", "STRIPE_KEY"].filter((k) => !(o.without || []).includes(k)); asked2.push(o.without || []);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...proposal, environments: ["production", "staging", "preview"], secrets_required: need, path: { mode: "pull-request", steps: ["Commit these files"] },
      files: { "apps/till/compose.yaml": "services: {}", "apps/till/paas.toml": `secrets_env = ${need.join(" ")}` } }) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200);
  await page.goto("http://bridge.test/#/launch"); await page.waitForTimeout(800);
  await page.getByLabel(/Repository address/).fill("https://git.example.com/acme/till"); await page.getByRole("button", { name: "Analyse" }).click();
  await page.getByRole("button", { name: "Configure" }).click(); await page.getByRole("button", { name: "Review" }).click(); await page.getByRole("button", { name: "Continue" }).click();
  const shown = async () => (await page.locator("main .aside pre").last().innerText()).replace(/\s*\\?\n\s*/g, " ; ");
  const both = await shown(); await page.getByLabel("SENTRY_TOKEN").uncheck(); await page.waitForTimeout(500);
  say("the owner commits:", both, "| one left out:", await shown(), "| file:", await page.locator("details.file pre").last().textContent(), "| asked:", JSON.stringify(asked2));
  // a database's archive: what it reaches, that it is not known, or that there is none; "off" only for the last (0.27)
  const reach = { from: "2026-12-10T01:00:00Z", to: "2026-12-12T09:30:00Z" }, cards = [["on", { archives: true }, { window: reach, keep_days: 7 }],
    ["unread", { archives: true }, { window: null, unread: "no reading" }], ["no base", { archives: true }, { window: { from: null } }], ["stopped", { archives: true }, undefined], ["off", { archives: false }, undefined]];
  await ctx.route(/\/api\/services(\?|$)/, async (route) => { const [s, text] = answer(route.request().url()), body = JSON.parse(text), one = body.services.find((x) => x.kind === "postgres");
    body.services = cards.map(([name, more, pitr]) => ({ ...one, name: name.replace(" ", "-"), ...more, health: { ...one.health, pitr } }));
    return route.fulfill({ status: s, contentType: "application/json", body: JSON.stringify(body) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200);
  await page.goto("http://bridge.test/#/data"); await page.waitForTimeout(1200);
  for (const line of await page.locator(".proof-chain li:has-text('Any second recoverable')").allInnerTexts()) say("archive:", line.replace(/\n+/g, " / "));
  // a server that waits to take over: what it waits for on every page, nothing to launch; and one whose pair has ended (0.27)
  const step = (id, done, next) => ({ id, title: `step ${id}`, done, optional: false, detail: "", next: next ? [next] : [] });
  for (const [what, standby] of [["waits", { headline: "This server waits to take over from another one.", ended: false, not_covered: [], steps: [step("hears", true), step("follows", false, "sudo pctl standby warm")] }],
    ["its pair has ended", { headline: "The other server has ended this pair.", ended: true, not_covered: ["volume x"], steps: [] }]]) {
    await ctx.unroute(/\/api\/overview(\?|$)/); await ctx.route(/\/api\/overview(\?|$)/, async (route) => { const [s, text] = answer(route.request().url());
      return route.fulfill({ status: s, contentType: "application/json", body: JSON.stringify({ ...JSON.parse(text), apps: [], standby }) }); });
    await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200);
    const said = []; for (const r of ["", "apps", "deployments", "data", "recovery", "launch"]) { await page.goto("http://bridge.test/#/" + r); await page.waitForTimeout(500);
      const text = await page.locator("#app main").innerText(); said.push(`${r || "overview"} ${text.includes(standby.headline) ? "says it" : "DOES NOT SAY IT"}${/unpair/.test(text) ? "" : " (no way out)"}`); }
    say(`a standby, ${what}:`, said.join(", "), "| New app:", await page.getByRole("link", { name: "New app" }).count()); }
  await ctx.unroute(/\/api\/overview(\?|$)/);
  // no backup at all: the Recovery page names none (0.27)
  await ctx.route(/\/api\/recovery(\?|$)/, async (route) => { const [s, text] = answer(route.request().url()), body = JSON.parse(text);
    Object.assign(body.backup, { target: null, recovery_kit: null, last_drill: null, offsite_copy: null }); for (const l of body.levels) if (["config", "data"].includes(l.id)) l.from = null;
    return route.fulfill({ status: s, contentType: "application/json", body: JSON.stringify(body) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200); await page.goto("http://bridge.test/#/recovery"); await page.waitForTimeout(1000);
  say("no backup:", ((await page.locator("#app main").innerText()).match(/Snapshots go to|From: null|\(unknown\)| \?/g) || []).join(", ") || "nothing unknown is named");
  // a sign-in page always has a way in or a reason (0.27)
  for (const [what, methods] of [["unreadable", { unreadable: true }], ["none yet", {}], ["a password", { password: true }]]) {
    const c = await b.newContext(), p = await c.newPage(); p.on("pageerror", (e) => errors.push(`sign-in ${e.message}`));
    await c.route("http://bridge.test/**", (route) => { const u = new URL(route.request().url());
      if (u.pathname.startsWith("/api/")) return route.fulfill({ status: 401, contentType: "application/json", body: JSON.stringify({ error: "sign in first", login: true, methods }) });
      const f = path.join(ROOT, "console", u.pathname.slice(1) || "index.html");
      return route.fulfill({ status: 200, contentType: TYPES[path.extname(f)] || "text/plain", body: fs.readFileSync(f) }); });
    await p.goto("http://bridge.test/"); await p.waitForSelector(".lede");
    say(`sign-in, ${what}:`, await p.locator(".lede").innerText(), "| fields:", await p.locator("form.login input").count()); await c.close(); }
  say("page errors:", errors.length ? errors.join(" | ") : "none");
  await b.close();
  const wrong = []; for (let i = 0; i < Math.max(lines.length, EXPECTED.length); i++)
    if (lines[i] == null || EXPECTED[i] == null || !like(lines[i], EXPECTED[i])) wrong.push(`line ${i + 1}: ${lines[i] == null ? "missing" : lines[i]}\n  expected: ${EXPECTED[i] == null ? "nothing" : EXPECTED[i]}`);
  console.log(wrong.length ? `NOT AS EXPECTED (${wrong.length})\n${wrong.join("\n")}` : `all ${lines.length} lines as expected`);
  process.exit(wrong.length ? 1 : 0);
})().catch((e) => { console.log("STOPPED: " + e.message); process.exit(1); });
