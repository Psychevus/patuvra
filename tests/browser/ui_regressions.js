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
  // every "g" key that the help names goes where it says, and none of them is taken for the key alone ("a" asks, "t" is the theme, "l" the logs)
  await page.goto("http://bridge.test/#/"); await page.waitForTimeout(600); await page.keyboard.press("?");
  const keys = (await page.locator('.modal[aria-label="Keyboard shortcuts"] tr').allInnerTexts()).map((x) => x.match(/\bg (\w)\s+(.+)/)).filter(Boolean);
  await page.keyboard.press("Escape");
  for (const [, k, named] of keys) { await page.goto("http://bridge.test/#/"); await page.waitForTimeout(600);
    await page.keyboard.press("g"); await page.keyboard.press(k); await page.waitForTimeout(600);
    say(`g ${k} (${named}) ->`, new URL(page.url()).hash, (await page.locator(".scrim").count()) ? "(a dialog is open)" : ""); }
  await page.goto("http://bridge.test/#/platform"); await page.waitForTimeout(1500);
  await page.waitForSelector("h2:has-text('Background jobs') + .panel tbody tr", { timeout: 15000 }).catch(() => {});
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
  const logsOf = [], sought = [];
  await ctx.route(/\/api\/(app|logs)(\?|$)/, async (route) => { const u = new URL(route.request().url());
    if (u.pathname === "/api/logs" && u.searchParams.get("since")) { const older = u.searchParams.get("until");
      sought.push([...u.searchParams].filter(([k]) => !["app", "env", "n"].includes(k)).map(([k, v]) => `${k}=${v}`).join("&"));
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(older
        ? { lines: ["2026-12-30T09:00:00+0000 h t[1]: refused first", "2026-12-30T10:00:00+0000 h t[1]: refused A", "2026-12-30T10:00:00+0000 h t[1]: refused B"], looked_at: 700, back_to: "2026-12-29T12:00:00Z", complete: true, why: null, lost: 0 }
        : { lines: ["2026-12-30T10:00:00+0000 h t[1]: refused B", "2026-12-30T11:00:00+0000 h t[1]: refused last"], looked_at: 400000, back_to: "2026-12-30T10:00:00Z", complete: false, why: "lines", lost: 3 }) }); }
    if (u.pathname === "/api/logs") { logsOf.push(u.searchParams.get("service")); return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ lines: [`a line of ${u.searchParams.get("service")}`] }) }); }
    const [st, text] = answer(route.request().url()), body = JSON.parse(text), rel = body.active && body.releases[body.active.release];
    if (rel) { rel.meta.route_service = "shopfront"; rel.compose.services = { queue: {}, shopfront: {} }; }
    return route.fulfill({ status: st, contentType: "application/json", body: JSON.stringify(body) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1500);
  await page.goto("http://bridge.test/#/apps/shop/production/logs"); await page.waitForTimeout(1200);
  const chooser = page.getByLabel("Service", { exact: true }), first = await page.locator(".logs").innerText();
  await chooser.selectOption("queue"); await page.waitForTimeout(500);
  say("logs:", (await chooser.locator("option").allInnerTexts()).join(", "), "|", first, "| then", await page.locator(".logs").innerText(), "| asked:", [...new Set(logsOf)].join(", "));
  // back in time: asked once for what was typed, and further back without a line twice (0.28)
  await page.getByLabel("Filter log lines").fill("refused"); await page.waitForTimeout(300); const typing = sought.length;
  await page.getByLabel("Look in", { exact: true }).selectOption("24h"); await page.waitForTimeout(500);
  const reached = (await page.locator(".log-reach").innerText()).replace(/back to .*?\. /, "back to T. ");
  await page.getByRole("button", { name: "Look further back" }).click(); await page.waitForTimeout(500);
  const got = (await page.locator(".logs").innerText()).split("\n").map((l) => l.split(": ")[1]).join(", ");
  await page.getByLabel("Filter log lines").press("End"); await page.getByLabel("Filter log lines").pressSequentially(" by", { delay: 50 }); await page.waitForTimeout(1100);
  say("log search:", typing, "while typing in the last lines |", reached.replace(/\n+/g, " / "), "| then", got, "| asked:", sought.join(" ; "));
  await page.getByLabel("Filter log lines").fill(""); await page.getByLabel("Look in", { exact: true }).selectOption("live"); await page.waitForTimeout(400);
  say("back to the last lines:", await page.locator(".logs").innerText(), "|", await page.locator(".log-reach").innerText() === "");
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
  // a store of buckets speaks of files, and of nothing that only a database has (0.28)
  const held = { kind: "s3", version: "1.12.0", backup: { ts: "2026-12-12T03:10:00Z", ok: true, seconds: 4, bytes: 5000000, databases: ["objects"] },
    drill: { ts: "2026-12-12T03:12:00Z", ok: true, seconds: 3, proved: ["restored", "bytes", "files", "app-login"], checks: [{ database: "objects", format: "s3", objects: 1204, ok: true, app: { role: "shop_production", login: true, ok: true } }] } };
  const store = { health: "healthy", ip: "10.9.0.10", counted: "2026-12-12T03:10:00Z", public: "files.example.org", bound_by: ["shop/production"], memory_used: "60MiB", memory_limit: 134217728,
    buckets: [{ name: "shop-production", owner: "shop_production", objects: 1200, bytes: 4999000 }, { name: "blog-production", owner: "blog_production", objects: 4, bytes: 1000 }] };
  await ctx.route(/\/api\/services(\?|$)/, async (route) => { const [s, text] = answer(route.request().url()), body = JSON.parse(text), one = body.services.find((x) => x.kind === "postgres");
    body.services = cards.map(([name, more, pitr]) => ({ ...one, name: name.replace(" ", "-"), ...more, health: { ...one.health, pitr } })).concat({ ...one, name: "files", ...held, health: store });
    return route.fulfill({ status: s, contentType: "application/json", body: JSON.stringify(body) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200);
  await page.goto("http://bridge.test/#/data"); await page.waitForTimeout(1200);
  for (const line of await page.locator(".proof-chain li:has-text('Any second recoverable')").allInnerTexts()) say("archive:", line.replace(/\n+/g, " / "));
  say("buckets:", (await page.locator("article.svc[aria-label='S3 buckets files']").innerText()).replace(/\n+/g, " / "));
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
  // a laptop asks to be let in: what the page says of it, what is sent, and the list (0.28)
  const nowS = Math.floor(Date.now() / 1000), laps = [{ id: "a1", name: "thinkpad (Linux)", role: "deploy", created: nowS - 9e5, exp: nowS + 20 * 86400, by: "ada@example.com", from: "198.51.100.7", last_used: nowS - 3600, mine: true, stopped: false },
    { id: "b2", name: "old mac", role: "read", created: nowS - 9e5, exp: nowS + 3 * 86400, by: "bob@example.com", from: "203.0.113.9", last_used: null, mine: false, stopped: true }]; let nearby = false; const sentTo = [];
  await ctx.route(/\/api\/laptop/, async (route) => { const u = new URL(route.request().url()); if (route.request().method() === "POST") sentTo.push([u.pathname, route.request().postDataJSON()]);
    const body = u.pathname === "/api/laptops" ? { laptops: laps } : u.pathname === "/api/laptop/request" ? u.searchParams.get("code") === "WDJB-MJHT" ? { code: "WDJB-MJHT", name: "thinkpad (Linux)", role: "deploy", may: ["read", "deploy"], apps: [], from: "203.0.113.9", minutes: 0, expires_in: 580, same_place: nearby } : null : { allowed: true, name: "thinkpad (Linux)", ended: 1 };
    return route.fulfill({ status: body ? 200 : 400, contentType: "application/json", body: JSON.stringify(body || { error: "there is no such code now" }) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200); await page.goto("http://bridge.test/#/access"); await page.waitForTimeout(1000);
  const lapPanel = page.locator('section[aria-label="Laptops"]'), axeOf = async () => (await page.evaluate(() => axe.run("#app main"))).violations.map((v) => v.id).join(", ") || "nothing";
  say("laptops:", (await lapPanel.locator("li").allInnerTexts()).map((x) => x.replace(/\n+/g, " / ")).join(" || "), "| on the laptop:", await lapPanel.locator("code").innerText(), "| axe:", await axeOf());
  await lapPanel.getByRole("button", { name: "End old mac" }).click(); await page.getByRole("button", { name: "End", exact: true }).last().click(); await page.waitForTimeout(400);
  await lapPanel.getByRole("link", { name: "Let one in" }).click(); await page.waitForTimeout(500);
  await page.getByLabel("The code in your own terminal").fill("BCDF-BCDF"); await page.getByRole("button", { name: "Go on" }).click(); await page.waitForTimeout(400);
  const refusedAs = await page.getByRole("alert").first().innerText(), axe1 = await axeOf();
  await page.getByLabel("The code in your own terminal").fill("WDJB-MJHT"); await page.keyboard.press("Enter"); await page.waitForTimeout(500);
  const warnedOf = await page.locator(".consent .note.warn").innerText(), axe2 = await axeOf();
  await page.getByLabel(/Read only/).check(); await page.getByLabel("For", { exact: true }).selectOption("7"); await page.getByRole("button", { name: "Let it in" }).click(); await page.waitForTimeout(500);
  say("a laptop asks:", refusedAs, "|", warnedOf, "|", await page.locator(".consent.done h2").innerText(), "| sent:", JSON.stringify(sentTo), "| axe:", axe1, axe2);
  nearby = true; await page.goto("http://bridge.test/#/access"); await page.waitForTimeout(500); await page.getByRole("link", { name: "Let one in" }).click(); await page.waitForTimeout(400);
  await page.getByLabel("The code in your own terminal").fill("WDJB-MJHT"); await page.keyboard.press("Enter"); await page.waitForTimeout(500);
  const near = await page.locator(".consent-ask").innerText(); await page.getByRole("button", { name: "Decline" }).click(); await page.waitForTimeout(400);
  say("from the same place:", near, "|", await page.locator(".consent.done h2").innerText(), "| sent:", JSON.stringify(sentTo.at(-1)));
  // organizations and usage, as an admin of the server and as the manager of one (0.28)
  const orgNow = Math.floor(Date.now() / 1000), acme = { id: "acme", name: "Acme GmbH", apps: ["shop", "status"], size: 2, customer: "cus_1", created: orgNow - 9e6, invites: [{ id: "i1", email: "new@example.com", role: "read", exp: orgNow + 86400 * 2 }],
    people: [{ id: "u1", email: "mia@example.com", name: "Mia", status: "active", role: "manager", apps: {}, last_sign_in: { at: orgNow - 3600 } }, { id: "u2", email: "lee@example.com", name: null, status: "active", role: "read", apps: { shop: "deploy", status: "none" }, last_sign_in: null }] };
  let boss = true; const orgSent = [];
  await ctx.route(/\/api\/(orgs|usage|org\/.*|people|account|session|overview)(\?|$)/, async (route) => { const u = new URL(route.request().url()), json = (x) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(x) });
    if (route.request().method() === "POST") { orgSent.push([u.pathname.slice(9), route.request().postDataJSON()]); return json(u.pathname.endsWith("invite") ? { invite: { email: "x@example.com", expires: orgNow + 9e4 }, link: "https://panel.example.com/#/invite/abc" } : { org: acme }); }
    if (u.pathname === "/api/orgs") return json({ admin: boss, me: boss ? "u0" : "u1", orgs: [boss ? acme : { ...acme, customer: undefined }, ...(boss ? [{ ...acme, id: "zeta", name: "Zeta", apps: [], people: [], invites: [], customer: null }] : [])] });
    if (u.pathname === "/api/usage") return json({ on: true, from: null, to: null, counted_to: "2026-12-30T14:00:00Z", rows: u.searchParams.get("month") ? [] : [{ period: "2026-12", org: "acme", app: "shop", env: "production", minutes: 43020, cpu_seconds: 45000, memory_gib_hours: 1234.5, storage_gib_hours: null, requests: 1234567, response_bytes: 8.1e10 }],
      ...(boss ? { failing: { since: "2026-12-30T12:00:00Z", times: 9, why: "503 no" } } : {}) });
    if (u.pathname === "/api/people") return json({ users: [{ id: "u0", email: "ada@example.com", role: "admin", status: "active", ways: ["passkey"], passkeys: [], apps: {}, orgs: [] }, { id: "u3", email: "rob@example.com", role: "read", status: "active", ways: ["passkey"], passkeys: [], apps: {}, orgs: [] },
      { id: "u1", email: "mia@example.com", role: "deploy", status: "active", ways: ["passkey"], passkeys: [], apps: {}, limited: true, orgs: [{ id: "acme", name: "Acme GmbH", role: "manager" }] }], invites: [], sso: {}, web: { on: true, role: "admin", host: "panel.example.com" }, me: "u0" });
    if (u.pathname === "/api/account") return json({ user: { id: "u1", email: "mia@example.com", role: "deploy", ways: ["passkey"], passkeys: [] } });
    const [st, text] = answer(route.request().url()), body = JSON.parse(text);
    if (!boss && u.pathname === "/api/session") Object.assign(body, { role: "deploy", via: "web", web: true });
    if (!boss && u.pathname === "/api/overview") Object.assign(body, { limited: ["shop", "status"] });
    return route.fulfill({ status: st, contentType: "application/json", body: JSON.stringify(body) }); });
  const access = async () => { await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1200); await page.goto("http://bridge.test/#/access"); await page.waitForTimeout(1200); };
  const flat = (x) => x.replace(/\s*\n+\s*/g, " / ").replace(/\t/g, " ").trim(), orgPanel = page.locator('section[aria-label="Organizations"]'), used = page.locator('section[aria-label="Usage"]');
  await access(); await orgPanel.locator("details", { hasText: "Acme" }).locator("summary").first().click();
  say("organizations, admin:", flat(await orgPanel.innerText()), "| axe:", await axeOf());
  say("usage:", flat(await used.locator("table").innerText()), "|", flat(await used.getByRole("alert").innerText()));
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/orgs-admin.png`, fullPage: true });
  await used.getByLabel("Month").selectOption({ index: 1 }); await page.waitForTimeout(500); say("usage, another month:", flat(await used.locator("p").last().innerText()), "| still chosen:", await used.getByLabel("Month").evaluate((x) => x.selectedIndex));
  await orgPanel.getByRole("button", { name: "New organization" }).click(); await page.getByLabel("Name", { exact: true }).fill("Über Café 24"); const idWas = await page.getByLabel("Short id").inputValue();
  await page.getByLabel("Short id").fill("cafe"); const takenBy = await page.locator(".modal .scope-row", { hasText: "shop" }).innerText(), free = page.locator('.modal input[type="checkbox"]:not([disabled])').first(), freeName = await free.getAttribute("id");
  await free.check(); const axeNew = (await page.evaluate(() => axe.run(".modal"))).violations.map((v) => v.id).join(", ") || "nothing"; if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/orgs-new.png` });
  await page.getByRole("button", { name: "Make it" }).click(); await page.waitForTimeout(400);
  say("a new one:", idWas, "|", flat(takenBy), "| sent:", JSON.stringify(orgSent.at(-1)).replace(freeName.slice(4), "FREE"), "| axe:", axeNew);
  await orgPanel.getByRole("button", { name: "Change lee@example.com in Acme GmbH" }).click(); await page.locator("#role-status").selectOption("read"); await page.getByRole("radio", { name: "Deploy" }).click();
  const kept = await page.locator("#role-shop").inputValue(); if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/orgs-person.png` }); await page.getByRole("button", { name: "Save" }).click(); await page.waitForTimeout(400);
  say("a role:", kept, "| sent:", JSON.stringify(orgSent.at(-1)));
  await orgPanel.locator("details", { hasText: "Acme" }).getByRole("button", { name: "Add an account" }).click(); const told = await page.locator(".modal p.muted").first().innerText(); await page.getByRole("radio", { name: "Manager" }).click();
  const single = await page.locator(".modal select[id^=role-]").count(); await page.getByRole("button", { name: "Add", exact: true }).click(); await page.waitForTimeout(400); say("an account:", told, "| single apps for a manager:", single, "| sent:", JSON.stringify(orgSent.at(-1)));
  await orgPanel.getByRole("button", { name: "Take lee@example.com out of Acme GmbH" }).click(); await page.getByRole("button", { name: "Take out", exact: true }).last().click(); await page.waitForTimeout(400);
  await orgPanel.getByRole("button", { name: "Withdraw the invitation to new@example.com" }).click(); await page.waitForTimeout(300); say("out and withdrawn:", JSON.stringify(orgSent.slice(-2)));
  boss = false; await access();
  say("organizations, manager:", (await orgPanel.locator(".panel-head").innerText()).trim(), "| can press:", (await orgPanel.getByRole("button").allInnerTexts()).map(flat).join(", "), "| axe:", await axeOf());
  await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(300); const wide = await page.evaluate(() => document.documentElement.scrollWidth); if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/orgs-phone.png`, fullPage: true }); await page.setViewportSize({ width: 1440, height: 900 });
  await orgPanel.getByRole("button", { name: "Invite someone" }).click(); await page.getByLabel("Email address").fill("x@example.com"); await page.getByRole("button", { name: "Create link" }).click(); await page.waitForTimeout(500);
  say("an invitation:", JSON.stringify(orgSent.at(-1)), "|", await page.locator(".linkbox code").innerText(), "| on a phone:", wide, "px wide");
  await page.getByRole("button", { name: "Done" }).click(); await ctx.unroute(/\/api\/(orgs|usage|org\/.*|people|account|session|overview)(\?|$)/);
  // the other servers of this Bridge (0.28)
  const RA = "a".repeat(64), RB_ = "b".repeat(64), RC = "c".repeat(64), srvSent = [], minutesAgo = (m) => new Date(Date.now() - m * 60000).toISOString();
  const shopRow = { app: "shop", env: "production", release: RA, since: minutesAgo(200), source: "git", hosts: ["shop.example.org"], private: false, healthy: 1, of: 2, restarts: 3, waits: { release: RB_, reasons: ["services added/removed"] }, back: RC, note: "" };
  const saidOf = (role, apps) => ({ name: "<img src=x onerror=alert(1)>", version: "0.28.0", role, bridge: "bridge.eu.example.org", apps, host: { mem_total: 8 * 2 ** 30, mem_available: 6 * 2 ** 30, disk_total: 100 * 2 ** 30, disk_free: 25 * 2 ** 30 }, waiting: "",
    not_serving: role === "deploy" ? [{ app: "blog", env: "production", said: "is not live: <b>its image is missing</b>", next: "pctl plan" }] : [], findings: [{ severity: "critical", title: "The disk is full" }, { severity: "low", title: "x" }], findings_total: 4 });
  let others = [{ name: "eu", host: "eu.example.org", port: 22, at: minutesAgo(2), asked: minutesAgo(2), said: saidOf("deploy", [shopRow]) },
    { name: "looked-at", host: "10.0.0.9", port: 22, at: minutesAgo(90), asked: minutesAgo(1), failed: "looked-at does not answer: Connection refused", since: minutesAgo(80), said: saidOf("read", [{ ...shopRow, waits: null }]) }, { name: "new-one", host: "h.example.org", port: 22 }];
  await ctx.route(/\/api\/(servers|overview)/, async (route) => { const u = new URL(route.request().url()), json = (x, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(x) });
    if (route.request().method() === "POST") { const q = route.request().postDataJSON(); srvSent.push(q);
      return q.action === "rollback" && !q.schema_changed_ok ? json({ error: "eu: the database changed", schema: { state: "changed", changes: ["users: a new column"] } }, 409) : q.action === "restart" ? json({ error: "eu: it is not healthy", hint: "look there" }, 400) : json({ server: "eu", result: { result: "active", detail: "it is live" } }); }
    if (u.pathname === "/api/servers") return json({ servers: others });
    const [st, text] = answer(route.request().url()); return route.fulfill({ status: st, contentType: "application/json", body: JSON.stringify({ ...JSON.parse(text), servers: others.length }) }); });
  await page.goto("about:blank"); await page.goto("http://bridge.test/#k=mocktoken"); await page.waitForTimeout(1000); await page.getByRole("link", { name: "Servers", exact: true }).click(); await page.waitForTimeout(700);
  const eu = page.locator('section[aria-label="eu"]'), away = page.locator('section[aria-label="looked-at"]'), noTimes = (x) => flat(x).replace(/\b\d+ ?(?:m|h|min|hours?|minutes?) ago\b/g, "AGO");
  say("servers:", noTimes(await eu.innerText()), "| axe:", await axeOf());
  say("one that is silent:", noTimes(await away.innerText()), "| buttons:", await away.getByRole("button").count(), "|", flat(await page.locator('section[aria-label="new-one"]').innerText()));
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/servers.png`, fullPage: true });
  await page.getByRole("button", { name: "Approve shop/production on eu" }).click(); const go = page.locator(".modal button[type=submit]"), typed = page.getByLabel("Type eu/shop/production to confirm");
  await typed.fill("shop/production"); const closedYet = await go.isDisabled(); await typed.fill("eu/shop/production"); await page.waitForTimeout(300); const axeAct = (await page.evaluate(() => axe.run(".modal"))).violations.map((v) => v.id).join(", ") || "nothing";
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/servers-act.png` }); await go.click(); await page.waitForTimeout(400);
  say("approved there:", closedYet, "| sent:", JSON.stringify(srvSent.at(-1)).replace(RB_, "RB"), "|", flat(await page.locator(".toast").last().innerText()), "| axe:", axeAct);
  await page.getByRole("button", { name: "Go back shop/production on eu" }).click(); await typed.fill("eu/shop/production"); await go.click(); await page.waitForTimeout(400); const warned = flat(await page.locator(".modal .callout").innerText()), shut = await go.isDisabled();
  await page.getByLabel("The older release works with the database as it is now").check(); await go.click(); await page.waitForTimeout(400); say("back over a changed database:", warned, "|", shut, "| sent:", JSON.stringify(srvSent.at(-1)).replace(RC, "RC"));
  await page.getByRole("button", { name: "Restart shop/production on eu" }).click(); await typed.fill("eu/shop/production"); await page.keyboard.press("Enter"); await page.waitForTimeout(400); say("refused there:", flat(await page.locator(".toast").last().innerText()));
  await page.getByRole("button", { name: "Ask them now" }).click(); await page.waitForTimeout(400); await page.setViewportSize({ width: 390, height: 844 }); await page.waitForTimeout(300);
  say("asked again:", JSON.stringify(srvSent.at(-1)), "| on a phone:", await page.evaluate(() => document.documentElement.scrollWidth), "px wide"); if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/servers-phone.png`, fullPage: true }); await page.setViewportSize({ width: 1440, height: 900 });
  others = []; await page.goto("http://bridge.test/#/platform"); await page.waitForTimeout(700); await page.getByRole("link", { name: "Other servers" }).click(); await page.waitForTimeout(700);
  say("none yet:", flat(await page.locator(".panel.empty").innerText()), "| in the navigation:", await page.locator('.nav a[href="#/servers"]').count()); await ctx.unroute(/\/api\/(servers|overview)/);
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
