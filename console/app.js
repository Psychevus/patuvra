/* Web console of the platform. Product and instance names come from the API (docs/brand-architecture.md).
 * No framework, no build step. All data is inserted as text nodes (never innerHTML).
 * Talks only to the local pctl API with a short-lived bearer token. */
"use strict";

// ------------------------------------------------------------------ dom helpers
const $ = (s, r = document) => r.querySelector(s);
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") setStyle(el, v);  // CSSOM: allowed under style-src 'self' (attributes are not)
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return el;
}
function setStyle(el, css) {
  for (const decl of String(css).split(";")) {
    const i = decl.indexOf(":"); if (i > 0) el.style.setProperty(decl.slice(0, i).trim(), decl.slice(i + 1).trim());
  }
}
const ICONS = {
  overview: "M4 5h7v6H4zM13 5h7v3h-7zM13 10h7v9h-7zM4 13h7v6H4z",
  activity: "M3 12h4l3-7 4 14 3-7h4",
  doctor: "M12 4v16M4 12h16M7 7l10 10M17 7L7 17",
  platform: "M5 6h14v4H5zM5 14h14v4H5zM8 8h.01M8 16h.01",
  search: "M11 18a7 7 0 1 1 0-14 7 7 0 0 1 0 14zM16 16l4 4",
  chev: "M9 6l6 6-6 6",
  alert: "M12 4l9 16H3zM12 10v4M12 17h.01",
  info: "M12 8h.01M11 12h1v5h1M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z",
  check: "M5 12l5 5 9-11",
  x: "M6 6l12 12M18 6L6 18",
  undo: "M9 7H4V2M4 7a9 9 0 1 1-1 7",
  rocket: "M12 3c4 2 6 6 6 10l-3 3H9l-3-3c0-4 2-8 6-10zM9 16l-2 5 4-2M15 16l2 5-4-2M12 9h.01",
  plug: "M9 3v5M15 3v5M7 8h10v3a5 5 0 0 1-10 0zM12 16v5",
  launch: "M5 19l4-1 9-9a2.8 2.8 0 0 0-4-4l-9 9zM13 6l4 4M5 15l4 4",
  shield: "M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z",
  data: "M4 7l8-4 8 4-8 4zM4 12l8 4 8-4M4 17l8 4 8-4",
  box: "M4 8l8-4 8 4v8l-8 4-8-4zM4 8l8 4 8-4M12 12v8",
  copy: "M9 9h10v10H9zM5 15V5h10",
  moon: "M20 14A8 8 0 0 1 10 4a8 8 0 1 0 10 10z",
  logs: "M5 6h14M5 10h14M5 14h9M5 18h6",
  compare: "M8 4v16M16 4v16M4 8h8M12 16h8",
  compass: "M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18zM15.5 8.5l-2 5-5 2 2-5z",
  refresh: "M20 7v5h-5M4 17v-5h5M5 10a7 7 0 0 1 12-4l3 6M4 12l3 6a7 7 0 0 0 12-4",
  menu: "M5 6h14M5 12h14M5 18h14",
  git: "M6 3v12M6 15a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9c0 6-12 3-12 6",
  key: "M8 16a4 4 0 1 1 0-8 4 4 0 0 1 0 8zM12 12h9M18 12v3M15 12v2",
  download: "M12 4v11M7 10l5 5 5-5M5 20h14",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  pencil: "M4 20l1-5L15.5 4.5a2.1 2.1 0 0 1 3 3L8 18zM13.5 6.5l3 3",
  plus: "M12 5v14M5 12h14",
  stack: "M4 5h16v5H4zM4 14h16v5H4zM8 7.5h.01M8 16.5h.01M12 10v4",
  upload: "M12 20V9M7 14l5-5 5 5M5 4h14",
  spark: "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM19 16l.7 2.3L22 19l-2.3.7L19 22l-.7-2.3L16 19l2.3-.7z",
};
// the product mark (docs/brand/): the p in the text colour, its live module in --signal; master geometry 302 x 426
function brandMark() {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "-62 0 426 426"); svg.setAttribute("aria-hidden", "true"); svg.setAttribute("class", "brand-mark");
  for (const [d, fill, rule] of [
    ["M0 335V148C0 66.3 67.6 0 151 0s151 66.3 151 148-67.6 148-151 148c-15.5 0-29.8-2.1-43-7v-24zM151 90.5a56.5 56.5 0 1 0 0 113 56.5 56.5 0 1 0 0-113z", "currentColor", "evenodd"],
    ["M0 360l96-64v66L0 426z", "var(--signal)", "nonzero"]]) {
    const p = document.createElementNS(ns, "path"); p.setAttribute("d", d); p.setAttribute("fill", fill); p.setAttribute("fill-rule", rule); svg.append(p);
  }
  return svg;
}

function icon(name, cls = "") {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("fill", "none"); svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.7"); svg.setAttribute("stroke-linecap", "round"); svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true"); svg.setAttribute("width", "16"); svg.setAttribute("height", "16");  // CSS may override
  if (cls) svg.setAttribute("class", cls);
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path"); p.setAttribute("d", ICONS[name] || ICONS.info);
  svg.append(p); return svg;
}

// ------------------------------------------------------------------ formatting
const fmtBytes = (n) => { if (!Number.isFinite(n)) return "–"; const u = ["B", "KB", "MB", "GB"]; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return `${n.toFixed(i >= 2 ? 1 : 0).replace(/\.0$/, "")}\u00a0${u[i]}`; };
// "384m", "1g" as written in paas.toml, for reading: 384 MB, 1 GB
const sizeText = (v) => { const b = parseSize(v); return b ? fmtBytes(b) : String(v ?? "–"); };
// seconds as people write them: one decimal under ten, whole above, a space before the unit
const secs = (n) => `${n < 10 ? (+n).toFixed(1) : Math.round(n)}\u00a0s`;
const short = (r) => (r || "").slice(0, 8);
// identity: the software (product) vs this installation (instance); never hard-coded here
const PROD = () => (S.data && S.data.platform && S.data.platform.product) || {};
const PN = () => PROD().name || "the platform";
const CONSOLE = () => PROD().console || "console";
const INST = () => (S.data && S.data.platform && S.data.platform.instance && S.data.platform.instance.name) || "Console";
const loopback = /^(127\.0\.0\.1|localhost|\[::1\])$/.test(location.hostname);
const ago = (iso) => {
  const time = Date.parse(iso);
  if (!Number.isFinite(time)) return "–";
  const s = (Date.now() - time) / 1000;
  if (s < 45) return "just now"; if (s < 3600) return `${Math.round(s / 60)}\u00a0min ago`;
  if (s < 86400) return `${Math.round(s / 3600)}\u00a0h ago`; return `${Math.round(s / 86400)}\u00a0d ago`;
};
// a full date and time in 24-hour form, for titles and detail rows
const fullTime = (t) => { const d = new Date(t); return Number.isFinite(d.getTime()) ? d.toLocaleString([], { dateStyle: "medium", timeStyle: "short", hourCycle: "h23" }) : "–"; };
const timeTag = (iso) => Number.isFinite(Date.parse(iso))
  ? h("time", { datetime: iso, title: fullTime(iso) }, ago(iso)) : h("span", { class: "muted" }, "Time unavailable");
const until = (iso) => {
  if (!iso) return "–"; const s = (Date.parse(iso) - Date.now()) / 1000;
  if (s < 5) return "due now"; if (s < 90) return `in ${Math.round(s)} s`; if (s < 3600) return `in ${Math.round(s / 60)} min`;
  return s < 86400 ? `in ${Math.round(s / 3600)} h` : `in ${Math.round(s / 86400)} d`;
};
const health = (c) => c.health || c.state || "unknown";
// the key that opens the palette on this machine
const MOD = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent) ? "⌘" : "Ctrl";
// a failed request in words: the browser's own message ("Failed to fetch") says nothing to a person
const errText = (e) => !e ? "" : e instanceof TypeError || /failed to fetch|networkerror|load failed/i.test(e.message || "")
  ? "The server did not answer: check the connection, or whether the server is up." : e.message;
// deploy stages and the ids events carry for who started something, in words
const STAGE = { "desired-state": "the desired state", history: "the history check", signature: "the signature check", policy: "the policy check",
  pull: "the image pull", prepare: "preparation", secrets: "the secrets", start: "the start", health: "the health check", switch: "the switch",
  bind: "the address binding", manifest: "the manifest", verify: "verification", repo: "the repository", boot: "boot" };
const stageText = (s) => STAGE[s] || String(s).replace(/-/g, " ");
const actorText = (a) => /^console:/.test(a) ? "a Bridge session" : /^mcp:/.test(a) ? a.slice(4) + " over MCP" : a;
// reason: "deploy", "rollback:console", "rollback:confirmed:mcp:admin"... known ones in words, the rest as written;
// quiet: the line already says it was a rollback
function viaText(reason, quiet) {
  if (!reason || reason === "deploy") return null;
  const m = /^rollback(?::(.*))?$/.exec(reason);
  if (!m) return reason;
  const how = m[1] === "console" ? "from Bridge" : m[1] === "manual" ? "from the command line" : m[1] === "watchdog" ? "by the watchdog"
    : /^confirmed:/.test(m[1] || "") ? "confirmed by " + actorText(m[1].slice(10)) : m[1] || "";
  return quiet ? how || null : ("rollback " + how).trim();
}
const envState = (e) => {
  const cs = e.containers || []; if (!cs.length) return e.pending ? "warn" : "bad";
  if (cs.some((c) => c.health === "unhealthy" || (c.state && c.state !== "running"))) return "bad";
  if (cs.some((c) => c.health === "starting") || e.pending) return "warn"; return "ok";
};

// ------------------------------------------------------------------ state + api
const S = { token: sessionStorage.getItem("paas.token"), role: null, data: null, app: null, route: [], timer: null,
            updated: 0, error: null, sel: [], tab: "overview", follow: true, filter: "all", logq: "",
            request: null, pageError: null, menuOpen: false, activity: null, activityAt: 0,
            fleetQuery: "", fleetState: "all", fleetEnvironment: "all",
            deployQuery: "", deployFilter: "all", activityQuery: "", loglevel: "all",
            session: null, sessions: null, warned: false, notice: null };
(function takeToken() {
  const m = location.hash.match(/[#&]k=([\w-]+)/);
  if (m) { S.token = m[1]; sessionStorage.setItem("paas.token", S.token); history.replaceState(null, "", location.pathname + "#/"); }
})();
// The last snapshot of each panel, kept for this tab only: a reload or a return to a page draws at once from it,
// marked "Connecting" until the live answer replaces it (stale-while-revalidate). Never outlives the tab.
const SNAP = "paas.snap.v1";
function remember(key, value) {
  try {
    const all = JSON.parse(sessionStorage.getItem(SNAP) || "{}");
    all[key] = { at: Date.now(), value };
    sessionStorage.setItem(SNAP, JSON.stringify(all));
  } catch { /* storage full or disabled: the live data still works */ }
}
function recall(key, maxAge = 6 * 3600 * 1000) {
  try {
    const v = JSON.parse(sessionStorage.getItem(SNAP) || "{}")[key];
    return v && Date.now() - v.at < maxAge ? v.value : null;
  } catch { return null; }
}
async function api(path, opts = {}) {
  const token = S.token;
  const res = await fetch(path, { ...opts, headers: { Authorization: `Bearer ${token}`, ...(opts.body ? { "Content-Type": "application/json" } : {}) } });
  let body = null; try { body = await res.json(); } catch { /* non-json */ }
  if (res.status === 401) {
    if (token && token === S.token) {
      S.notice = sessionLeft() <= 0 ? endedNotice()
        : `This session is no longer valid: it expired or was ended from the Access page. ${S.login ? "Sign in again" : "Open a new session"} to continue.`;
      clearSession();
    }
    throw new Error("unauthorized");
  }
  if (!res.ok) { const e = new Error((body && body.error) || `HTTP ${res.status}`); e.hint = body && body.hint; e.status = res.status; e.body = body; throw e; }
  return body;
}

// ------------------------------------------------------------------ toasts, modals, palette
function toast(kind, title, detail) {
  const t = h("div", { class: "toast", role: "status" }, icon(kind === "bad" ? "alert" : kind === "ok" ? "check" : "info", `sev ${kind === "bad" ? "high" : ""}`),
    h("div", null, h("b", null, title), detail ? h("div", { class: "muted" }, detail) : null));
  $("#toasts").append(t); setTimeout(() => t.remove(), kind === "bad" ? 9000 : 4500);
}
const dialogClosers = new Set();
function dismissDialogs() {
  for (const close of [...dialogClosers].reverse()) close();
}
function overlay(node, onClose) {
  const previous = document.activeElement;
  const root = $("#app");
  const scrim = h("div", { class: "scrim", onclick: (e) => { if (e.target === scrim) close(); } }, node);
  function close() {
    if (!scrim.isConnected) return;
    scrim.remove();
    dialogClosers.delete(close);
    document.removeEventListener("keydown", keys, true);
    root.inert = !!$(".scrim");
    onClose?.();
    if (previous?.isConnected) previous.focus();
  }
  function keys(e) {
    if ([...document.querySelectorAll(".scrim")].at(-1) !== scrim) return;
    if (e.key === "Escape") { e.preventDefault(); e.stopImmediatePropagation(); close(); return; }
    if (e.key !== "Tab") return;
    const items = [...node.querySelectorAll("a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex='0']")]
      .filter((el) => el.getClientRects().length);
    const first = items[0], last = items.at(-1), active = document.activeElement;
    if (!first || (e.shiftKey ? active === first || active === node : active === last)) {
      e.preventDefault();
      (e.shiftKey ? last || node : first || node).focus();
    }
  }
  node.setAttribute("aria-modal", "true");
  node.tabIndex = -1;
  root.inert = true;
  document.addEventListener("keydown", keys, true);
  document.body.append(scrim);
  dialogClosers.add(close);
  node.focus();
  return close;
}

function paletteItems() {
  const items = [
    { label: "Overview", grp: "Go to", run: () => go("#/") },
    { label: "Applications", grp: "Go to", run: () => go("#/apps") },
    { label: "Deployments", grp: "Go to", run: () => go("#/deployments") }, { label: "Situation: what changed, what could fail next", grp: "Go to", run: () => go("#/situation") }, { label: "Activity", grp: "Go to", run: () => go("#/activity") },
    { label: "Doctor", grp: "Go to", run: () => go("#/doctor") }, { label: "Deployments: push-to-deploy pipelines", grp: "Go to", run: () => go("#/deployments") }, { label: "Platform & topology", grp: "Go to", run: () => go("#/platform") },
    { label: "Launch an app", grp: "Action", run: () => go("#/launch") }, { label: "Recovery", grp: "Go to", run: () => go("#/recovery") }, { label: "Integrations", grp: "Go to", run: () => go("#/integrations") },
    ...["GitHub", "Cloudflare", "Cloudflare R2", "Neon", "Supabase", "GitHub Container Registry"].map((n) => ({ label: `Connect ${n}`, grp: "Integration", run: () => go("#/integrations") })),
    { label: "Access: sessions and sign-ins", grp: "Go to", run: () => go("#/access") },
    ...(S.role === "admin" ? [{ label: "End all other sessions", grp: "Security", run: () => go("#/access") }] : []),
    { label: "Ask Bridge a question", grp: "Action", run: openAsk }, { label: "Toggle theme", grp: "Action", run: toggleTheme }, { label: "Keyboard shortcuts", grp: "Help", run: shortcuts },
  ];
  for (const a of (S.data && S.data.apps) || []) for (const e of a.envs) {
    const name = `${a.name} · ${e.env}`;
    items.push({ label: `Open ${name}`, grp: "App", run: () => go(appHref(a.name, e.env)) });
    items.push({ label: `Logs ${name}`, grp: "App", run: () => go(appHref(a.name, e.env, "logs")) });
    items.push({ label: `Signals ${name}`, grp: "App", run: () => go(appHref(a.name, e.env, "signals")) });
    for (const host of e.hosts || []) items.push({ label: host, grp: `Domain · ${name}`, run: () => go(appHref(a.name, e.env)) });
  }
  for (const f of (S.data && S.data.findings) || []) items.push({ label: f.title, grp: "Finding", run: () => go("#/doctor") });
  return items;
}
function score(q, s) { // subsequence match, rewarding contiguous runs and word starts
  q = q.toLowerCase(); s = s.toLowerCase(); let i = 0, sc = 0, run = 0;
  for (let j = 0; j < s.length && i < q.length; j++) if (s[j] === q[i]) { run++; sc += run * 2 + (j === 0 || s[j - 1] === " " ? 3 : 0); i++; } else run = 0;
  return i === q.length ? sc : -1;
}
function palette() {
  const all = paletteItems();
  let selected = 0, shown = all.slice(0, 50);
  const input = h("input", { placeholder: "Search apps, domains, findings, actions…", "aria-label": "Command palette", role: "combobox", "aria-autocomplete": "list", "aria-expanded": "true", "aria-controls": "pal-list" });
  const list = h("ul", { id: "pal-list", role: "listbox", "aria-label": "Commands" });
  const empty = h("p", { class: "palette-empty", role: "status", hidden: true }, "No matching commands.");
  const select = (index, scroll = false) => {
    selected = index;
    [...list.children].forEach((item, i) => item.setAttribute("aria-selected", String(i === selected)));
    const option = list.children[selected];
    if (option) {
      input.setAttribute("aria-activedescendant", option.id);
      if (scroll) option.scrollIntoView({ block: "nearest" });
    } else input.removeAttribute("aria-activedescendant");
  };
  const run = (it) => { close(); it.run(); };
  const draw = () => {
    list.replaceChildren(...shown.map((it, i) => h("li", { id: `command-${i}`, role: "option", onclick: () => run(it),
      onpointerenter: () => select(i) }, it.label, h("span", { class: "grp" }, it.grp))));
    empty.hidden = !!shown.length;
    select(0);
  };
  input.addEventListener("input", () => {
    const q = input.value.trim();
    shown = (q ? all.map((it) => [score(q, it.label + " " + it.grp), it]).filter(([s]) => s >= 0).sort((a, b) => b[0] - a[0]).map(([, it]) => it) : all).slice(0, 50);
    list.scrollTop = 0;
    draw();
  });
  input.addEventListener("keydown", (e) => {
    if (["ArrowDown", "ArrowUp"].includes(e.key)) {
      e.preventDefault();
      if (shown.length) select(Math.max(0, Math.min(shown.length - 1, selected + (e.key === "ArrowDown" ? 1 : -1))), true);
    }
    if (e.key === "Enter" && shown[selected]) { e.preventDefault(); run(shown[selected]); }
  });
  const close = overlay(h("div", { class: "palette", role: "dialog", "aria-label": "Command palette" }, input, list, empty,
    h("div", { class: "hint" }, h("span", null, h("span", { class: "kbd" }, "↑↓"), " move"), h("span", null, h("span", { class: "kbd" }, "↵"), " open"), h("span", null, h("span", { class: "kbd" }, "esc"), " close"))));
  draw();
  input.focus();
}
function shortcuts() {
  const rows = [[MOD + " K  or  /", "Command palette"], ["g o", "Overview"], ["g f", "Applications"], ["g b", "Deployments"], ["g w", "Situation"], ["g a", "Activity"], ["g d", "Doctor"], ["g p", "Platform"], ["g i", "Integrations"], ["n  /  g l", "Launch an app"],
    ["[  ]", "Previous / next release on the rail"], ["c", "Compare selected release with live"], ["l", "Logs tab"], ["a", "Ask Bridge"], ["t", "Toggle theme"], ["?", "This help"]];
  overlay(h("div", { class: "modal", role: "dialog", "aria-label": "Keyboard shortcuts" }, h("h3", null, "Keyboard shortcuts"),
    h("table", { class: "table" }, h("tbody", null, rows.map(([k, d]) => h("tr", null, h("td", null, h("span", { class: "kbd" }, k)), h("td", null, d)))))));
}
function toggleTheme() {
  const cur = document.documentElement.dataset.theme || "dark";   // Bridge is drawn for the dark; light is a choice
  const next = cur === "dark" ? "light" : "dark"; document.documentElement.dataset.theme = next;
  try { localStorage.setItem("paas.theme", next); } catch { /* private mode */ }
}
try { const t = localStorage.getItem("paas.theme"); if (t) document.documentElement.dataset.theme = t; } catch { /* ignore */ }

// ------------------------------------------------------------------ routing + polling
function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }
function parse() {
  try { return location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent); }
  catch { return ["not-found"]; }
}
const APP_TABS = ["overview", "signals", "logs", "history", "jobs", "settings"];
const TAB_LABEL = { history: "Releases" };
const appHref = (app, env, tab = "overview") =>
  `#/apps/${encodeURIComponent(app)}/${encodeURIComponent(env)}${tab === "overview" ? "" : "/" + tab}`;
const appTarget = (r) => r[0] === "apps" && r[1] && r[2] ? JSON.stringify(r.slice(1, 3)) : null;

function clearSession() {
  S.request?.abort();
  clearTimeout(S.timer);
  S.request = S.token = S.role = S.data = S.app = S.deploys = S.activity = S.session = S.sessions = S.people = S.account = null;
  S.updated = S.deploysAt = S.activityAt = 0;
  S.warned = false;
  S.error = S.pageError = null;
  S.sel = [];
  S.logq = S.fleetQuery = S.deployQuery = S.activityQuery = "";
  S.follow = true;
  S.fleetState = S.fleetEnvironment = S.deployFilter = "all";
  S.web = false;
  buildLogViews.clear();
  sessionStorage.removeItem("paas.token");
  sessionStorage.removeItem(SNAP);
  dismissDialogs();
  RD.data = SI.data = GD.data = null;
  RD.at = SI.at = GD.at = 0;
  RD.open = GD.open = null;
  render();
}

async function refresh(silent = false) {
  if (!S.token || (silent && S.request)) return;
  S.request?.abort();
  const controller = new AbortController();
  S.request = controller;
  const timeout = setTimeout(() => controller.abort(), 15000);
  const current = S.route;
  const [page, app, env] = current;
  const fetchPanel = (url) => api(url, { signal: controller.signal });
  const panels = { overview: fetchPanel("/api/overview"), actions: fetchPanel("/api/actions") };
  if (appTarget(current)) panels.app = fetchPanel(`/api/app?app=${encodeURIComponent(app)}&env=${encodeURIComponent(env)}`);
  if (page === "deployments" || Date.now() - (S.deploysAt || 0) > 60000) {
    panels.deploys = fetchPanel("/api/deployments");
  }
  if (page === "access" && S.role === "admin") { panels.sessions = fetchPanel("/api/sessions"); panels.people = fetchPanel("/api/people"); }
  if (page === "access" && S.web) panels.account = fetchPanel("/api/account");
  if (page === "access") panels.mcp = fetchPanel("/api/mcp");
  if (page === "authorize" && current[1] && !S.mcpDone) panels.mcpReq = fetchPanel(`/api/mcp/request?id=${encodeURIComponent(current[1])}`);
  if (page === "activity" && (!silent || Date.now() - S.activityAt > 30000)) {
    S.activityAt = Date.now();
    panels.activity = fetchPanel("/api/events?limit=200");
  }
  const names = Object.keys(panels);
  const results = await Promise.allSettled(Object.values(panels));
  clearTimeout(timeout);
  if (S.request !== controller || !S.token || S.route !== current) return;
  S.request = null;
  const read = Object.fromEntries(names.map((name, i) => [name, results[i]]));
  if (read.overview.status === "fulfilled") {
    S.data = read.overview.value;
    S.updated = Date.now();
    S.error = null;
    remember("overview", S.data);
  } else {
    S.error = controller.signal.aborted ? new Error("The request timed out.") : read.overview.reason;
  }
  for (const name of ["app", "deploys", "activity", "sessions", "mcp", "mcpReq", "actions", "people", "account"]) {
    if (read[name]?.status === "fulfilled") S[name] = read[name].value;
  }
  if (read.mcpReq?.status === "rejected") S.mcpReqError = read.mcpReq.reason;
  if (read.deploys && !controller.signal.aborted) S.deploysAt = Date.now();
  if (read.deploys?.status === "fulfilled") remember("deploys", S.deploys);
  const detail = appTarget(current) ? read.app : page === "deployments" ? read.deploys : page === "activity" ? read.activity
    : page === "access" ? read.sessions || read.mcp : null;
  if (detail) S.pageError = detail.status === "rejected" ? (controller.signal.aborted ? new Error("The request timed out.") : detail.reason) : null;

  // A poll updates the status strip without interrupting an open dialog, a log reader or an unfinished form.
  if (silent && ($(".scrim") || (S.app && S.tab === "logs") || $(".stage input:focus, .stage select:focus, .stage textarea:focus, .field input:focus, .field textarea:focus"))) {
    const currentStatus = $(".live");
    const updatedStatus = connectionStatus();
    if (currentStatus?.textContent !== updatedStatus.textContent) currentStatus?.replaceWith(updatedStatus);
    else if (currentStatus) currentStatus.title = updatedStatus.title;
  } else render();
}

function schedule() {
  clearTimeout(S.timer);
  if (!S.token) return;
  const current = S.route;
  const every = appTarget(current) || current[0] === "deployments" ? 5000 : 10000;
  S.timer = setTimeout(async () => {
    if (document.visibilityState === "visible") await refresh(true);
    if (S.route === current) schedule();
  }, every);
}

function route() {
  const previous = S.route;
  const current = parse();
  if (appTarget(previous) !== appTarget(current)) {
    S.app = null;
    S.sel = [];
    S.logq = "";
    S.follow = true;
  }
  S.route = current;
  // back on Launch after a launch finished: a new one, not the old result
  if (current[0] === "launch" && previous[0] !== "launch" && typeof W !== "undefined" && W.progress?.done) resetLaunch();
  S.tab = APP_TABS.includes(current[3]) ? current[3] : "overview";
  S.filter = Object.hasOwn(ACTIVITY_GROUPS, current[1]) && current[0] === "activity" ? current[1] : "all";
  S.menuOpen = false;
  S.pageError = null;
  if (current[0] !== "deployments") buildLogViews.clear();
  const between = previous.length && (previous[0] !== current[0] || appTarget(previous) !== appTarget(current));
  if (between && document.startViewTransition && !matchMedia("(prefers-reduced-motion: reduce)").matches) document.startViewTransition(render);
  else render();
  refresh();
  schedule();
  if (previous[0] !== current[0] || appTarget(previous) !== appTarget(current)) window.scrollTo(0, 0);
}

// ------------------------------------------------------------------ shell
// a rail entry: an icon over a short word; the page's full name for screen readers and as a tooltip
function navLink(hash, ic, label, count, alert, word) {
  const cur = hash.slice(2) === (S.route[0] || "") ? "page" : null;
  return h("a", { href: hash, "aria-current": cur, "aria-label": word ? label : null, title: label }, icon(ic), h("span", { "aria-hidden": word ? "true" : null }, word || label),
    count != null ? h("span", { class: `count ${alert ? "alert" : ""}` }, count) : null);
}
function connectionStatus() {
  const state = S.error ? (S.data ? "Stale snapshot" : "Disconnected") : S.updated ? "Live" : "Connecting";
  const tip = [S.error ? errText(S.error) : "", S.updated ? "Last checked " + new Date(S.updated).toLocaleTimeString() : ""].filter(Boolean).join(" · ");
  return h("span", { class: "live", role: "status", title: tip }, h("i", { class: `dot ${S.error ? "warn" : S.updated ? "ok" : ""}`, "aria-hidden": "true" }),
    h("span", null, state));
}

function viewHeading(title, description, ...actions) {
  return h("header", { class: "view-heading" }, h("div", null, h("h1", null, title),
    description ? h("p", null, description) : null), actions.length ? h("div", { class: "view-actions" }, actions) : null);
}

// ------------------------------------------------------------------ session clock
// Every session ends on its own (web sign-in: an hour for admin). The console says when, warns five minutes ahead and,
// at the end, returns to sign-in with the reason instead of failing the next click.
const sessionLeft = () => S.session?.expires ? S.session.expires - Date.now() / 1000 : Infinity;
const hhmm = (sec) => new Date(sec * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
function endedNotice() {
  const at = S.session?.expires ? ` at ${hhmm(S.session.expires)}` : "";
  return `Your session ended${at}: sessions end on their own, for safety. ${S.web || S.login ? "Sign in again to continue." : "Open a new link with pctl console over SSH."}`;
}
function sessionEnds() {
  const left = sessionLeft();
  if (!Number.isFinite(left)) return "";
  const m = Math.ceil(left / 60);
  return left <= 0 ? "ending now" : m >= 120 ? `ends in ${Math.round(m / 60)} h` : `ends in ${m} min`;
}
function sessionClock() {
  if (!S.session?.expires) return null;
  return h("time", { class: `session-ends${sessionLeft() <= 300 ? " soon" : ""}`, datetime: new Date(S.session.expires * 1000).toISOString(),
    title: `This session ends at ${fullTime(S.session.expires * 1000)}` }, sessionEnds());
}
function tickSession() {
  if (!S.token || !S.session?.expires) return;
  const left = sessionLeft();
  if (left <= 0) { S.notice = endedNotice(); clearSession(); return; }
  for (const node of document.querySelectorAll(".session-ends")) { node.textContent = sessionEnds(); node.classList.toggle("soon", left <= 300); }
  if (left <= 300 && !S.warned) {
    S.warned = true;
    toast("info", `Your session ends at ${hhmm(S.session.expires)}`, S.web ? "Finish what you are doing; then sign in again with your password and code." : "Finish what you are doing; then open a new link over SSH.");
  }
}
setInterval(tickSession, 15000);

function shell(crumbs, content) {
  const d = S.data, issues = d?.findings.filter(serious).length;
  const deployAlerts = S.deploys?.apps.filter((a) => deployCategory(a) === "attention").length;
  const group = (name, ...links) => h("div", { class: "nav-group" }, h("span", { class: "nav-label" }, name), links);
  const nav = h("nav", { class: "nav", id: "primary-navigation", "aria-label": "Primary" },
    h("a", { class: "brand", href: "#/" }, brandMark(), h("div", null, h("b", null, PROD().name || "Platform"),
      h("small", null, loopback ? CONSOLE() : location.hostname))),
    d?.limited ? h("div", { class: "nav-groups" },              // an account limited to some apps: its apps and its own account
      group("Work", navLink("#/", "overview", "Overview"), navLink("#/apps", "box", "Applications", null, false, "Apps")),
      group("Management", navLink("#/access", "key", "Access", null, false, "Account"))) :
    h("div", { class: "nav-groups" },
      group("Work", navLink("#/", "overview", "Overview"), navLink("#/apps", "box", "Applications", null, false, "Apps"),
        navLink("#/deployments", "git", "Deployments", deployAlerts || null, deployAlerts > 0, "Deploys"), navLink("#/activity", "activity", "Activity")),
      group("Infrastructure", navLink("#/platform", "platform", "Platform", null, false, "Server"), navLink("#/data", "data", "Data"),
        navLink("#/doctor", "doctor", "Doctor", issues || null, issues > 0), navLink("#/recovery", "shield", "Recovery")),
      group("Management", navLink("#/situation", "compass", "Situation", null, false, "Briefing"), navLink("#/integrations", "plug", "Integrations", null, false, "Connect"),
        navLink("#/launch", "launch", "Launch"), navLink("#/access", "key", "Access"))),
    h("div", { class: "foot" },
      h("div", { class: "nav-tools" }, h("button", { class: "btn ghost", onclick: toggleTheme, "aria-label": "Toggle theme", title: "Light or dark (t)" }, icon("moon"), h("span", null, "Theme")),
        h("button", { class: "btn ghost icon-btn", onclick: shortcuts, "aria-label": "Keyboard shortcuts", title: "Keyboard shortcuts (?)" }, icon("info"))),
      h("span", { class: "session-label", title: S.role === "admin" ? "Admin session" : S.role === "deploy" ? "Deploy session" : "Read-only session" },
        S.role === "admin" ? "Admin" : S.role === "deploy" ? "Deploy" : "Read only", S.session?.expires ? h("small", null, sessionClock()) : null)));
  function setMenu(open) {
    S.menuOpen = open;
    layout.classList.toggle("nav-open", open);
    menu.setAttribute("aria-expanded", String(open));
    if (open) (nav.querySelector("[aria-current='page']") || nav.querySelector("a"))?.focus();
    else menu.focus();
  }
  const menu = h("button", { class: "btn ghost mobile-menu icon-btn", "aria-expanded": String(S.menuOpen), "aria-controls": "primary-navigation",
    "aria-label": "Toggle navigation", onclick: () => setMenu(!S.menuOpen) }, icon("menu"));
  const scrim = h("button", { class: "nav-scrim", tabindex: "-1", "aria-label": "Close navigation", onclick: () => setMenu(false) });
  const top = h("header", { class: "topbar" }, menu, h("div", { class: "crumbs" }, crumbs),
    h("button", { class: "search", onclick: palette, "aria-label": "Open command palette" }, icon("search"), h("span", null, "Jump to an app, page or command"), h("span", { class: "kbd" }, MOD + " K")),
    h("button", { class: "ask-btn", onclick: openAsk, "aria-label": "Ask Bridge", title: "Ask Bridge (a)" }, icon("spark"), h("span", null, "Ask")),
    connectionStatus(), h("button", { class: "btn ghost icon-btn refresh-btn", onclick: () => refresh(), "aria-label": "Refresh data", title: "Refresh data" }, icon("refresh")),
    S.web ? h("button", { class: "btn ghost signout", onclick: signOut, "aria-label": "Sign out" }, "Sign out") : null);
  const banner = S.error ? h("div", { class: "banner bad", role: "alert" }, icon("alert"),
    h("span", { class: "grow" }, S.data ? "Refresh failed. Showing the last available snapshot. " : "Unable to load platform status. ", errText(S.error)),
    h("button", { class: "btn", onclick: () => refresh() }, "Retry")) : null;
  const layout = h("div", { class: `shell${S.menuOpen ? " nav-open" : ""}` }, scrim, nav,
    h("main", { class: "main", id: "main", tabindex: "-1" }, top, banner, waitingForYou(), h("div", { class: "page" }, content)));
  return layout;
}

// changes an agent prepared (an AI client over MCP, Ask Bridge, pctl): they wait here for a person, on every page
function waitingForYou() {
  if (S.route[0] === "authorize") return null;      // one decision at a time on the consent screen
  const list = (S.actions?.actions || []).filter((a) => a.kind === "rollback" && !S.handled?.has(a.id));
  if (!list.length) return null;
  const ttl = S.actions.ttl_s || 900;
  const who = (by) => /^mcp:/.test(by) ? by.slice(4) : /^ask/.test(by) ? "Ask Bridge" : by?.replace(/^cli:/, "") || "an agent";
  const act = async (a, path, done) => {
    try {
      await api(path, { method: "POST", body: JSON.stringify({ id: a.id }) });
      (S.handled ||= new Set()).add(a.id);
      toast("ok", done, `${a.app}/${a.env}`);
    } catch (e) { toast("bad", "Could not finish", e.hint || e.message); }
    refresh();
  };
  return h("section", { class: "waiting", "aria-label": "Waiting for you" }, list.map((a) => {
    const left = Math.max(0, Math.round((a.ts + ttl - Date.now() / 1000) / 60));
    return h("div", { class: "waiting-row" }, h("span", { class: "waiting-mark" }, icon("spark")),
      h("div", { class: "waiting-text" }, h("b", null, ["Roll back ", h("a", { href: appHref(a.app, a.env) }, `${a.app}/${a.env}`),
        a.to ? [" to ", h("code", null, String(a.to).slice(0, 8))] : " to the previous release"]),
        h("span", { class: "muted" }, `Prepared by ${who(a.by)} · waits ${left} more min`)),
      S.role === "read" ? h("span", { class: "muted" }, "A deploy session can confirm") : [
        h("button", { class: "btn ghost", onclick: () => act(a, "/api/actions/dismiss", "Dismissed") }, "Dismiss"),
        h("button", { class: "btn primary", onclick: () => confirmPlain(`Roll back ${a.app}/${a.env}?`,
          `${who(a.by)} prepared this. The ${a.to ? "chosen" : "previous"} release takes traffic after its health check; you can roll forward again from Releases.`,
          "Roll back", () => act(a, "/api/actions/confirm", "Rolled back")) }, "Review and roll back")]);
  }));
}
const crumb = (...parts) => parts.flatMap((p, i) => [i ? h("span", { class: "sep" }, "/") : null, p]);

// ------------------------------------------------------------------ resource history (metrics.db through /api/metrics)
// Small multiples, one measure per chart and one axis each: a 2 px line of the bucket average over a light wash,
// a hairline limit where one exists, a crosshair shared by every chart of the panel, and the same data as a table.
const RANGES = [["1h", "1 hour"], ["6h", "6 hours"], ["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]];
const RES = { range: RANGES.some(([r]) => r === localStorage.getItem("paas.range")) ? localStorage.getItem("paas.range") : "24h",
  table: false, cache: new Map(), loading: new Set(), hover: new Map(), fallback: new Map() };
const pctText = (v) => !Number.isFinite(v) ? "–" : (v < 10 ? v.toFixed(1) : Math.round(v)) + "%";
const coreText = (v) => !Number.isFinite(v) ? "–" : (v < 1 ? v.toFixed(2) : v.toFixed(1)) + " CPU";
const loadText = (v) => Number.isFinite(v) ? v.toFixed(2) : "–";
const MiB = 1048576, GiB = 1073741824;
const niceBytes = (v) => v >= GiB ? niceCeil(v / GiB) * GiB : niceCeil(v / MiB) * MiB;   // 500 MB, not 476.8 MB
const axisText = (t) => String(t).replace(/\.0(?=\s|%|$)/, "");
function niceCeil(v) {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map((m) => m * p).find((n) => n >= v * 0.999);
}
function resourceCharts(scope, d) {
  const l = d.limits || {}, s = d.series || {};
  const peak = (key) => Math.max(0, ...(s[key] || []).map((p) => p[2]));
  if (scope === "host") {
    const hst = S.data?.host || {};
    const reserved = hst.memory_budget > 0 ? "apps reserve " + fmtBytes(hst.committed_app_memory) + " of " + fmtBytes(hst.memory_budget) : null;
    return [
      { key: "cpu_pct", title: "CPU", fmt: pctText, max: 100, total: l.cpus ? "of " + plural(l.cpus, "core") : null },
      { key: "mem_used", title: "Memory", fmt: fmtBytes, max: l.mem_total || niceBytes(peak("mem_used")),
        total: l.mem_total ? "of " + fmtBytes(l.mem_total) : null, context: reserved },
      { key: "disk_used", title: "Disk used", fmt: fmtBytes, max: l.disk_total || niceBytes(peak("disk_used")), nopeak: true,
        total: l.disk_total ? "of " + fmtBytes(l.disk_total) : null,
        context: l.disk_total && s.disk_used?.length ? fmtBytes(l.disk_total - s.disk_used.at(-1)[1]) + " free" : null },
      { key: "load1", title: "Load", fmt: loadText, max: niceCeil(Math.max(l.cpus || 1, peak("load1")) * 1.1),
        limit: l.cpus ? [l.cpus, plural(l.cpus, "core")] : null, total: "1 min average", context: l.cpus ? "busy above " + l.cpus : null },
    ];
  }
  return [
    { key: "cpu_cores", title: "CPU", fmt: coreText, max: niceCeil(Math.max(l.cpus || 0, peak("cpu_cores")) * 1.1 || 0.1),
      limit: l.cpus ? [l.cpus, "limit"] : null, total: l.cpus ? "limit " + coreText(l.cpus) : "no CPU limit" },
    { key: "mem", title: "Memory", fmt: fmtBytes, max: niceBytes(Math.max(l.memory || 0, peak("mem")) * 1.1),
      limit: l.memory ? [l.memory, "limit"] : null, total: l.memory ? "limit " + fmtBytes(l.memory) : "no memory limit" },
  ];
}
function metricsFor(scope) {
  const key = scope + "|" + RES.range;
  if (!RES.cache.has(key)) { const snap = recall("metrics." + key, 3600 * 1000); if (snap) RES.cache.set(key, { data: snap, at: 0 }); }
  const hit = RES.cache.get(key);
  if ((!hit || Date.now() - hit.at > 55000) && !RES.loading.has(key)) {
    RES.loading.add(key);
    api(`/api/metrics?scope=${encodeURIComponent(scope)}&range=${RES.range}`)
      .then((data) => { RES.cache.set(key, { data, at: Date.now() }); remember("metrics." + key, data); }, (error) => RES.cache.set(key, { data: hit?.data, error, at: Date.now() }))
      .finally(() => { RES.loading.delete(key); redrawResources(scope); });
  }
  return hit;
}
function redrawResources(scope) {
  if (scope === "host" && S.data) for (const node of document.querySelectorAll(".strip")) node.replaceWith(serverStrip(S.data));
  for (const node of document.querySelectorAll("[data-resources]")) {
    if (node.dataset.resources !== scope) continue;
    const label = node.contains(document.activeElement) ? document.activeElement.getAttribute("aria-label") : null;
    const next = resourcePanel(scope, node.dataset.title);
    node.replaceWith(next);
    if (label) next.querySelector(`[aria-label="${CSS.escape(label)}"]`)?.focus({ preventScroll: true });
  }
}
const TICK = { "1h": 900, "6h": 3600, "24h": 6 * 3600, "7d": 86400, "30d": 7 * 86400 };
function timeTicks(start, end, rng) {
  const day = 86400, step = TICK[rng] || day;
  const d = new Date(start * 1000);
  if (step < day) {
    const minutes = d.getHours() * 60 + d.getMinutes() + (d.getSeconds() ? 1 : 0), each = step / 60;
    d.setHours(0, Math.ceil(minutes / each) * each, 0, 0);
  } else {
    d.setHours(24, 0, 0, 0);
    if (step > day) while (d.getDay() !== 1) d.setDate(d.getDate() + 1);   // weeks start on Monday
  }
  const out = [];
  for (; d.getTime() / 1000 <= end; step < day ? d.setMinutes(d.getMinutes() + step / 60) : d.setDate(d.getDate() + step / day)) {
    const t = d.getTime() / 1000;
    const text = step < day ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" })
      : step === day ? d.toLocaleDateString([], { weekday: "short" }) : d.toLocaleDateString([], { month: "short", day: "numeric" });
    out.push([t, text]);
  }
  return out;
}
// time labels that would touch their left neighbour at this width are hidden, after layout and on every resize
const tickRoom = new ResizeObserver((entries) => {
  for (const { target } of entries) {
    let right = -Infinity;
    for (const tick of target.children) {
      tick.classList.remove("hide");
      const r = tick.getBoundingClientRect();
      if (r.left < right + 8) tick.classList.add("hide"); else right = r.right;
    }
  }
});
const stampText = (ts, rng) => new Date(ts * 1000).toLocaleString([], rng === "7d" || rng === "30d"
  ? { weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }
  : { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
function linePaths(points, x, y, gap) {
  let line = "", area = "", run = [];
  const flush = () => {
    if (!run.length) return;
    const seg = run.map(([px, py], i) => `${i ? "L" : "M"}${px.toFixed(2)} ${py.toFixed(2)}`).join("");
    line += seg + (run.length === 1 ? "l0.01 0" : "");
    area += seg + `L${run.at(-1)[0].toFixed(2)} 100L${run[0][0].toFixed(2)} 100Z`;
    run = [];
  };
  let prev = null;
  for (const p of points) {
    if (prev != null && p[0] - prev > gap) flush();   // the collector was off: no line across the hole
    run.push([x(p[0]), y(p[1])]);
    prev = p[0];
  }
  flush();
  return [line, area];
}
function resourceChart(c, d, scope, panel) {
  const pts = d.series?.[c.key] || [];
  const span = d.end - d.start, x = (t) => 1000 * (t - d.start) / span, y = (v) => 100 - 100 * Math.min(1, Math.max(0, v / c.max));
  const last = pts.at(-1), peak = pts.length ? Math.max(...pts.map((p) => p[2])) : null;
  const [line, area] = linePaths(pts, x, y, d.step * 2.5);
  const enough = pts.length > 1;               // one reading draws no line: say so instead of a dot in a corner
  const grid = !enough ? [] : [0.5, 1].map((f) => svgEl("line", { x1: 0, x2: 1000, y1: 100 - 100 * f, y2: 100 - 100 * f, class: "rc-grid" }));
  const lim = c.limit && c.limit[0] <= c.max ? c.limit : null;
  const svg = svgEl("svg", { viewBox: "0 0 1000 100", preserveAspectRatio: "none", "aria-hidden": "true", class: "rc-svg" },
    ...grid, svgEl("line", { x1: 0, x2: 1000, y1: 100, y2: 100, class: "rc-base" }),
    enough ? svgEl("path", { d: area, class: "rc-area" }) : "", enough ? svgEl("path", { d: line, class: "rc-line" }) : "",
    lim && enough ? svgEl("line", { x1: 0, x2: 1000, y1: y(lim[0]), y2: y(lim[0]), class: "rc-limit" }) : "");
  const axis = enough ? h("span", { class: "rc-y", style: "top:0" }, axisText(c.fmt(c.max))) : null;
  const limitLabel = lim && enough ? h("span", { class: "rc-limit-label", style: `top:${y(lim[0]).toFixed(1)}%` }, lim[1]) : null;
  const cross = h("i", { class: "rc-cross", hidden: true }), dot = h("i", { class: "rc-dot", hidden: true });
  const tip = h("div", { class: "rc-tip", hidden: true, "aria-live": "polite" });
  const ticks = timeTicks(d.start, d.end, d.range).map(([t, text]) => {
    const at = x(t) / 10;
    return h("span", { class: "rc-x" + (at < 6 ? " start" : at > 94 ? " end" : ""), style: `left:${at.toFixed(2)}%` }, text);
  });
  const nearest = (ts) => pts.reduce((best, p) => (!best || Math.abs(p[0] - ts) < Math.abs(best[0] - ts) ? p : best), null);
  const show = (ts) => {
    const p = ts == null ? null : nearest(ts);
    for (const n of [cross, dot, tip]) n.hidden = !p;
    if (!p) return;
    const left = x(p[0]) / 10;
    cross.style.left = dot.style.left = left + "%";
    dot.style.top = y(p[1]) + "%";
    tip.replaceChildren(...[h("b", null, c.fmt(p[1])), p[2] > p[1] * 1.05 ? h("span", null, "peak " + c.fmt(p[2])) : null,
      h("time", null, stampText(p[0], d.range))].filter(Boolean));
    tip.classList.toggle("flip", left > 62);
    tip.style.left = left + "%";
  };
  const plot = h("div", { class: "rc-plot", role: "group", tabindex: pts.length ? "0" : null,
    "aria-label": `${c.title}, last ${RANGES.find(([r]) => r === d.range)?.[1] || d.range}. Arrow keys read the values.`,
    onpointermove: (e) => {
      const r = e.currentTarget.getBoundingClientRect();
      const p = nearest(d.start + span * Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)));
      if (p) panel.hover(p[0]);
    },
    onpointerleave: () => { if (!panel.contains(document.activeElement)) panel.hover(null); },
    onfocus: () => { if (RES.hover.get(scope) == null && last) panel.hover(last[0]); },
    onblur: () => panel.hover(null),
    onkeydown: (e) => {
      if (!pts.length) return;
      const cur = RES.hover.get(scope), i = cur == null ? pts.length - 1 : pts.indexOf(nearest(cur));
      const next = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: pts.length - 1 }[e.key];
      if (e.key === "Escape") { panel.hover(null); return; }
      if (next == null) return;
      e.preventDefault();
      panel.hover(pts[Math.max(0, Math.min(pts.length - 1, next))][0]);
    } }, svg, axis, limitLabel, cross, dot, tip,
    enough ? null : h("span", { class: "rc-none" }, pts.length ? `First reading ${stampText(pts[0][0], d.range)}. The line starts with the next one.`
      : "No readings in the last " + (RANGES.find(([r]) => r === d.range)?.[1] || d.range)));
  const fig = h("figure", { class: "rc" },
    h("figcaption", null, h("span", { class: "rc-k" }, c.title),
      h("span", { class: "rc-v" }, last ? c.fmt(last[1]) : "–", c.total ? h("small", null, c.total) : null),
      h("small", { class: "rc-sub" }, [peak != null && !c.nopeak ? "peak " + c.fmt(peak) : null, c.context].filter(Boolean).join(" · ") || " ")),
    plot, h("div", { class: "rc-axis", "aria-hidden": "true" }, ticks));
  tickRoom.observe(fig.lastChild);
  fig.show = show;
  return fig;
}
function resourceTable(charts, d) {
  const rows = new Map();
  charts.forEach((c, i) => (d.series?.[c.key] || []).forEach((p) => {
    if (!rows.has(p[0])) rows.set(p[0], []);
    rows.get(p[0])[i] = p;
  }));
  const times = [...rows.keys()].sort((a, b) => b - a);
  return h("div", { class: "panel rc-table" }, h("table", { class: "table compact" },
    h("caption", { class: "sr-only" }, "Average per interval, peak in brackets where higher"),
    h("thead", null, h("tr", null, h("th", null, "Time"), charts.map((c) => h("th", { class: "num" }, c.title)))),
    h("tbody", null, times.map((t) => h("tr", null, h("td", null, h("time", { datetime: new Date(t * 1000).toISOString() }, stampText(t, d.range))),
      charts.map((c, i) => { const p = rows.get(t)[i]; return h("td", { class: "num" }, p ? c.fmt(p[1]) : "–", p && p[2] > p[1] * 1.05 ? h("small", null, " (" + c.fmt(p[2]) + ")") : null); }))))));
}
function resourcePanel(scope, title, fallback) {
  fallback ||= RES.fallback.get(scope);
  if (fallback) RES.fallback.set(scope, fallback);
  const hit = metricsFor(scope), d = hit?.data;
  const panel = h("section", { class: "resources", "data-resources": scope, "data-title": title, "aria-label": title });
  const ranges = h("div", { class: "seg-control", role: "group", "aria-label": "Time range" }, RANGES.map(([r, long]) =>
    h("button", { type: "button", "aria-pressed": String(RES.range === r), title: "Last " + long, onclick: () => {
      if (RES.range === r) return;
      RES.range = r;
      localStorage.setItem("paas.range", r);
      RES.hover.clear();
      for (const node of document.querySelectorAll("[data-resources]")) redrawResources(node.dataset.resources);
    } }, r)));
  const view = h("button", { type: "button", class: "btn ghost small", "aria-pressed": String(RES.table), onclick: () => {
    RES.table = !RES.table;
    for (const node of document.querySelectorAll("[data-resources]")) redrawResources(node.dataset.resources);
  } }, RES.table ? "Show charts" : "Show table");
  const since = d?.collecting_since && d.collecting_since > d.start + d.step ? h("span", { class: "rc-note" }, "Recording since ", timeTag(new Date(d.collecting_since * 1000).toISOString())) : null;
  const stale = hit?.error && d ? h("span", { class: "rc-note bad" }, "Not updated: " + hit.error.message) : null;
  const head = h("div", { class: "res-head" }, h("h2", null, title), since, stale, h("span", { class: "grow" }), d?.samples ? view : null, ranges);
  panel.hover = (ts) => {
    if (ts == null) RES.hover.delete(scope); else RES.hover.set(scope, ts);
    for (const fig of panel.querySelectorAll(".rc")) fig.show(ts);
  };
  // no history (yet): the figures of now, from the status answer, so the panel is never empty
  if (!d || !d.samples) {
    const why = !d && hit?.error ? "Resource history is unavailable: " + hit.error.message
      : !d ? null
      : scope === "host" ? "No history yet. The server records CPU, memory, disk and load every minute; the first points appear within two minutes."
      : "No history yet for this environment. Memory and CPU are recorded every minute while its containers run.";
    panel.append(...[head, fallback ? fallback() : null, why ? h("p", { class: "rc-empty" }, icon("info"), why)
      : !fallback ? h("div", { class: "rc-grid-wrap", "aria-busy": "true" }, [1, 2].map(() => h("div", { class: "rc rc-wait" }))) : null].filter(Boolean));
    return panel;
  }
  const charts = resourceCharts(scope, d);
  const most = Math.max(0, ...charts.map((c) => (d.series?.[c.key] || []).length));
  if (most < 2 && !RES.table) {   // one reading draws no line: show the reading and when the lines start, not empty frames
    const first = Math.min(...charts.map((c) => (d.series?.[c.key] || [])[0]?.[0]).filter(Boolean));
    panel.append(head, h("div", { class: "rc-first" },
      h("dl", null, charts.map((c) => {
        const p = (d.series?.[c.key] || []).at(-1);
        return h("div", null, h("dt", null, c.title), h("dd", null, p ? c.fmt(p[1]) : "–", p && c.total ? h("small", null, c.total) : null));
      })),
      h("p", null, icon("info"), Number.isFinite(first) ? `First reading ${stampText(first, d.range)}. The charts start with the next one, a minute later` +
        (charts.some((c) => !(d.series?.[c.key] || []).length) ? "; CPU needs two readings to measure." : "." )
        : "No readings in the last " + (RANGES.find(([r]) => r === d.range)?.[1] || d.range) + ".")));
    return panel;
  }
  if (RES.table) panel.append(head, resourceTable(charts, d));
  else {
    const grid = h("div", { class: "rc-grid-wrap" + (charts.length > 2 ? " four" : "") });
    for (const c of charts) grid.append(resourceChart(c, d, scope, panel));
    panel.append(head, grid);
    if (RES.hover.has(scope)) for (const fig of grid.children) fig.show(RES.hover.get(scope));
  }
  return panel;
}
// grouped: under a heading that already names the subject (Doctor), so the title drops its "app/env: " prefix
function findingRow(f, grouped) {
  const det = h("div", { class: "finding", "data-disclosure": ["finding", f.title, f.subject].join("-") });
  const toggle = () => { det.toggleAttribute("open"); btn.setAttribute("aria-expanded", String(det.hasAttribute("open"))); };
  const title = grouped && f.title.startsWith(f.subject + ": ") ? cap(f.title.slice(f.subject.length + 2)) : f.title;
  const btn = h("button", { "aria-expanded": "false", onclick: toggle }, icon(serious(f) ? "alert" : "info", `sev ${f.severity}`),
    h("span", null, h("b", null, title), grouped || f.subject === "platform" ? null : h("span", { class: "muted" }, "  " + f.subject)),
    h("span", { class: `pill ${sevTone(f.severity)}` }, cap(f.severity)), icon("chev", "chev"));
  const copy = (c) => h("button", { class: "btn ghost", "aria-label": "Copy command", onclick: () => { navigator.clipboard && navigator.clipboard.writeText(c); toast("ok", "Copied", c); } }, icon("copy"));
  det.append(btn, h("div", { class: "evidence" },
    h("div", null, h("h4", null, "Observed"), h("ul", null, f.observations.map((o) => h("li", null, o)))),
    h("div", null, h("h4", null, "Likely cause"), f.hypotheses.length ? h("ul", null, f.hypotheses.map((x) => h("li", null, x.text, h("span", { class: "muted" }, ` · ${x.confidence} confidence`)))) : h("p", { class: "muted" }, "No hypothesis needed: the observation is the cause.")),
    h("div", null, h("h4", null, "Next steps"), f.actions.length ? f.actions.map((a) => h("div", { class: "cmd" }, h("code", null, a.command), h("span", { class: `risk ${a.risk}` }, a.risk), copy(a.command))) : h("p", { class: "muted" }, "None"))));
  return det;
}
function evIcon(e) {
  const k = e.event || "";
  if (k === "service.drill") return e.ok === false ? ["x", "bad"] : ["shield", "ok"];
  if (k === "external.down" || k === "network.degraded" || k === "host.degraded" || k === "autodeploy.error" || k === "console.signin_failed") return ["alert", "warn"];
  if (k === "external.up" || k === "network.recovered" || k === "host.booted" || k === "service.started" || k === "autodeploy.deployed" || k === "deploy.approved") return ["check", "ok"];
  if (k.endsWith("failed") || k.includes("violation") || k.includes("giveup")) return ["x", "bad"];
  if (k.startsWith("service.") || k.startsWith("vault.") || k.startsWith("recovery.")) return ["data", "info"];
  if (k.startsWith("rollback")) return ["undo", "warn"];
  if (k.startsWith("deploy.succeeded")) return ["rocket", "ok"];
  if (k.startsWith("backup")) return ["shield", "info"];
  if (k.startsWith("deploy.awaiting")) return ["alert", "warn"];
  return ["info", "info"];
}
function evText(e) {
  const subj = [e.app, e.env].filter((part) => part && part !== "-").join("/") || "platform";
  const map = { "deploy.succeeded": `Deployed ${short(e.release)} to ${subj}`, "deploy.failed": e.app === "platform" ? `Desired state rejected${e.stage ? ` at ${stageText(e.stage)}` : ""}` : `Deploy to ${subj} failed${e.stage ? ` at ${stageText(e.stage)}` : ""}`,
    "rollback.auto": `Automatic rollback of ${subj}`, "deploy.awaiting_approval": `${subj} awaits approval`, "deploy.approved": `Approved ${short(e.release)} for ${subj}`,
    "build.started": `Build started for ${e.app || "app"}`, "build.finished": `Build finished for ${e.app || "app"}`,
    "build.failed": `Build failed for ${e.app || "app"}`, "autodeploy.build_failed": `Build failed for ${e.app || "app"}`,
    "autodeploy.ci_failed": `GitHub checks failed for ${e.app || "app"}`, "autodeploy.failed": `Delivery failed for ${subj}`,
    "autodeploy.deployed": `Published ${short(e.commit)} to ${subj}`,
    "backup.succeeded": "Backup completed", "backup.failed": "Backup failed", "backup.restore_test": `Restore test ${e.ok ? "passed" : "failed"}`,
    "audit.violation": `Security finding: ${String(e.kind || "").replace(/_/g, " ")}`, "destroyed": `Removed ${subj}`, "boot.completed": "Platform started after boot",
    "watchdog.giveup": `Watchdog gave up on ${e.container || subj}`, "watchdog.revived": `Revived missing containers of ${subj}`,
    "console.session": `Signed in${e.role ? ` as ${({ read: "read-only", deploy: "deploy", admin: "admin" })[e.role] || e.role}` : ""} ${SIGNIN_VIA[e.via || "ssh"] || "to the console"}${e.device ? ` (${e.device})` : ""}`, "deploy.recovered": `Recovered interrupted deploy of ${subj}`,
    "action.requested": `${cap(e.kind || "action")} of ${subj} requested by ${e.by ? actorText(e.by) : "an agent"}, waiting for a person`,
    "action.confirmed": `${cap(e.kind || "action")} of ${subj} confirmed (requested by ${e.requested_by ? actorText(e.requested_by) : "an agent"})`,
    "gc.removed": e.count ? `Cleaned up ${plural(e.count, "orphaned item")}` : "Cleaned up orphaned items", "backup.verify": "Backup verified",
    "service.backup": `Backed up ${e.service}`, "service.drill": `Restore of ${e.service} ${e.ok === false ? "failed" : "proven"}`,
    "service.stopped": `Stopped ${e.service} on purpose`, "service.started": `Started ${e.service}`, "service.created": `Created ${e.kind || "service"} ${e.service}`,
    "service.deleted": `Deleted ${e.service}`, "service.resized": `Resized ${e.service} to ${e.memory}`, "service.configured": `Changed the settings of ${e.service}`, "app.settings_changed": `Changed ${(e.settings || []).join(", ") || "the settings"} of ${e.app} · ${e.env}`,
    "service.jobs": `${cap(e.action || "changed")} scheduled jobs of ${e.service}`, "service.import": `Imported data into ${e.service}`,
    "service.migrate": `Applied migrations to ${e.service}`, "service.reset": `Reset ${e.service} from its backup`, "service.catch_up": `Caught up ${e.service}`,
    "routes.refreshed": "Re-addressed routes", "autodeploy.error": `Delivery of ${e.app || "an app"} could not start`,
    "autodeploy.awaiting_approval": `${subj} awaits approval`, "external.down": `${e.host} stopped answering`, "external.up": `${e.host} answers again`,
    "vault.package": "Made a recovery package", "recovery.kit_created": "Made a recovery kit", "host.booted": "Server started and serves every app",
    "boot.rerun": "Re-ran the boot checks", "network.degraded": `Network: ${e.title || "degraded"}`, "network.recovered": "Network recovered",
    "network.changed": "Network addresses changed", "host.degraded": `Server: ${String(e.kind || "degraded").replace(/_/g, " ")}`,
    "console.signin_failed": `Sign-in refused${e.closed ? "; web sign-in closed for an hour" : ""}`,
    "console.revoked": e.sessions != null ? `Ended ${plural(e.sessions, "console session")}${e.which === "others" ? " (all others)" : ""}` : "Console sessions ended",
    "access.disabled": "WireGuard access turned off", "access.enabled": "WireGuard access turned on",
    "access.dns": "WireGuard access: name published", "access.tls": "WireGuard access: certificate issued",
    "access.device.added": `Added WireGuard device ${e.device || ""}${e.role ? ` (${e.role})` : ""}`, "access.device.removed": `Removed WireGuard device ${e.device || ""}`,
    "access.web.setup": "Set up web sign-in: password and authenticator", "access.web.unlock": "Reopened web sign-in after a lockout",
    "access.web.host": "Chose the web sign-in address", "access.web.off": "Turned web sign-in off",
    "autodeploy.retry_requested": `Retry of ${e.app || "a delivery"} requested`,
    "automation.paused": `Paused ${e.job}`, "automation.resumed": `Resumed ${e.job}`, "integration.connected": `Connected ${e.provider}`,
    "host.profiled": "Measured the server's disk and memory",
    "onboarding.analyzed": `Read ${String(e.source || "a repository").replace(/^catalog:/, "the ready-made app ")} to plan a deploy`,
    "onboarding.launched": `Launched ${subj}${e.commit ? ` from ${short(e.commit)}` : ""}`,
    "catalog.fetch_started": `Started copying the ${e.app || "ready-made"} images`, "catalog.fetched": `Copied the ${e.app || "ready-made"} images${e.bytes ? ` (${fmtBytes(e.bytes)})` : ""}, every layer checked`,
    "catalog.fetch_failed": `Copying the ${e.app || "ready-made"} images failed`,
    "import.started": `Started importing ${e.app || "a Compose file"}${e.services ? ` (${plural(e.services, "service")})` : ""}`,
    "import.committed": `Imported ${e.app || "a Compose file"} and committed it${e.commit ? ` as ${short(e.commit)}` : ""}`, "import.failed": `Importing ${e.app || "a Compose file"} failed`,
    "preview.opened": `Opened a preview: ${subj}`, "preview.deployed": `Preview ${subj} is live${e.pr ? ` for pull request #${e.pr}` : ""}`,
    "preview.build_failed": `Preview build failed for ${subj}${e.pr ? ` (pull request #${e.pr})` : ""}`, "preview.removed": `Removed the preview ${subj}`,
    "platform.settings_changed": "Changed the server settings", "notify.configured": "Set the alert address", "notify.tested": `Test alert ${e.ok === false ? "failed" : "delivered"}`,
    "integration.disconnected": `Disconnected ${e.provider}`, "integration.rejected": `${e.provider} refused the credentials`,
    "ingress.direct": `Direct HTTPS turned ${e.state || "on"}`, "ingress.binary": "Installed the HTTPS proxy", "tunnel.binary": "Installed the tunnel connector",
    "setup.standalone": "Ran the standalone setup", "domain.verified": `Checked the domain ${e.domain || ""}${e.ok === false ? ": not ready" : ""}`,
    "domain.applied": `Applied the domain ${e.domain || ""}`, "doctor.finding": `New finding: ${e.title || "see Doctor"}`, "doctor.resolved": `Resolved: ${e.title || "a finding"}`,
    "build.setup_failed": "Build setup failed", "build.base_refresh_failed": "Refreshing the build VM's base failed", "host.changed": "The server's hardware or system changed",
    "service.functions": `Deployed the functions of ${e.service}`, "service.failed": `${e.service} did not start`, "service.import_login": `Imported a login for ${e.service}`,
    "access.device.psk": `Rotated the WireGuard key of ${e.device || "a device"}`, "vault.pushed": "Sent an encrypted copy to the vault", "vault.failed": "Vault copy failed" };
  return map[e.event] || `${String(e.event || "event").replace(/[._]/g, " ")}${e.app ? " · " + subj : e.service ? " · " + e.service : ""}`;
}
const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);
const SIGNIN_VIA = { web: "with password and code", ssh: "with a link made over SSH", wireguard: "from a WireGuard device", access: "through Cloudflare Access" };
const ACCESS = new Set(["console.session"]);
function timeline(events, limit, withAccess = false) {
  const out = []; let day = "", prev = null;
  const today = new Date().toDateString(), yesterday = new Date(Date.now() - 86400000).toDateString();
  const hm = (ts) => new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });   // 5 characters: fits the time column
  events = withAccess ? events : events.filter((e) => !ACCESS.has(e.event));
  for (const e of events.slice().reverse().slice(0, limit)) {
    const d = new Date(e.ts).toDateString(), text = evText(e);
    if (d !== day) {
      day = d; prev = null;
      out.push(h("li", { class: "day" }, d === today ? "Today" : d === yesterday ? "Yesterday" : new Date(e.ts).toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" })));
    }
    // the same thing again and again (a backup per database, a retried delivery) reads as one line with a count
    if (prev && prev.text === text && !e.reason && !prev.reason) {
      prev.count += 1;
      prev.badge.textContent = `×${prev.count} · ${hm(e.ts)}–${prev.last}`; prev.badge.hidden = false;
      continue;
    }
    const [ic, cls] = evIcon(e);
    const badge = h("span", { class: "pill", hidden: true }), time = h("time", { datetime: e.ts, title: fullTime(e.ts) }, hm(e.ts));
    const meta = [viaText(e.reason) || e.detail, e.seconds ? secs(e.seconds) : null, e.actor ? "by " + actorText(e.actor) : null].filter(Boolean).join(" · ");
    // the title is the way in: to the app's deployment or its environment, never a separate word link after it
    const href = e.app && e.app !== "platform" && /^(?:autodeploy|build)\./.test(e.event) ? deployHref(e.app)
      : e.app && e.env && e.app !== "platform" ? appHref(e.app, e.env) : null;
    out.push(h("li", null, time, h("span", { class: `ic ${cls}` }, icon(ic)),
      h("div", null, h(href ? "a" : "span", { class: "ev-title", href }, text), " ", badge, meta ? h("span", { class: "ev-meta" }, meta) : null)));
    prev = { text, count: 1, badge, time, last: hm(e.ts), reason: meta };
  }
  return out.length ? h("ul", { class: "timeline" }, out) : h("div", { class: "empty" }, "No activity yet.");
}
const HEALTH = {
  ok: ["Healthy", "ok"], warn: ["In progress", "warn"], bad: ["Needs attention", "bad"], empty: ["Not deployed", ""],
};
const appState = (a) => !a.envs.length ? "empty"
  : a.envs.some((e) => envState(e) === "bad") ? "bad"
    : a.envs.some((e) => envState(e) === "warn") ? "warn" : "ok";
const HEALTH_ORDER = { bad: 0, warn: 1, ok: 2, empty: 3 };
const plural = (number, noun) => number + "\u00a0" + noun + (number === 1 ? "" : "s");

function applicationOrder(apps) {
  return apps.slice().sort((a, b) => HEALTH_ORDER[appState(a)] - HEALTH_ORDER[appState(b)] || a.name.localeCompare(b.name));
}

// The Applications page: one berth per app, its environments in rows that line up across apps, with what an
// operator checks first: the release, how long it has been live, its containers, memory and address.
function fleetBoard(apps) {
  return h("div", { class: "berths" },
    h("div", { class: "berth-cols", "aria-hidden": "true" }, ["Environment", "Release", "Live", "Requests, 30 min", "Containers", "Memory", "Address"].map((t) => h("span", null, t))),
    h("ul", { "aria-label": "Applications" }, apps.map((a) => {
      const [label, tone] = HEALTH[appState(a)];
      const primary = a.envs.find((e) => e.env === "production") || a.envs[0];
      return h("li", { class: `berth ${tone}` },
        h("div", { class: "berth-head" },
          primary ? h("a", { class: "berth-name", href: appHref(a.name, primary.env) }, a.name) : h("span", { class: "berth-name" }, a.name),
          h("span", { class: `pill ${tone}` }, label)),
        a.envs.length ? h("ul", { class: "berth-envs", "aria-label": a.name + " environments" }, a.envs.map((e) => berthEnv(a, e)))
          : h("p", { class: "berth-none" }, "No active environments"));
    })));
}
function berthEnv(a, e) {
  const cs = e.containers || [], up = cs.filter((c) => c.state === "running").length;
  const restarts = cs.reduce((n, c) => n + (c.restarts || 0), 0), mem = cs.reduce((n, c) => n + (c.memory || 0), 0);
  const age = ago(e.since), hosts = e.hosts || [];
  const site = hosts[0] && !hosts[0].startsWith("*.") ? safeWebHref("https://" + hosts[0]) : null;
  return h("li", { class: "berth-env" },
    h("a", { class: "be-env", href: appHref(a.name, e.env) }, h("i", { class: `dot ${envState(e)}`, "aria-hidden": "true" }), e.env),
    h("span", { class: "be-rel" }, h("code", null, short(e.release)), e.pending ? h("small", { class: "be-warn", title: "Release " + short(e.pending.release) + " is waiting" +
      ((e.pending.reasons || []).length ? ": " + e.pending.reasons.join("; ") : "") }, "pending") : null),
    h("span", { class: "be-live" }, h("span", { class: "be-k" }, "Live "), h("time", { datetime: e.since || "", title: e.since ? fullTime(e.since) : "" },
      age === "just now" || age === "–" ? age : "for " + age.replace(/ ago$/, ""))),
    envTraffic(a.name + "/" + e.env, hosts.length > 0),
    h("span", { class: "be-run" }, cs.length ? (up === cs.length ? plural(up, "container") + " up" : `${up} of ${cs.length} up`) : "none running",
      restarts ? h("small", { class: "be-warn" }, plural(restarts, "restart")) : null),
    h("span", { class: "be-mem" }, mem ? fmtBytes(mem) : "–"),
    h("span", { class: "be-host", title: hosts.join(", ") }, site ? h("a", { href: site, target: "_blank", rel: "noopener" }, hosts[0])
      : hosts[0] || h("span", { class: "muted" }, "Private"), hosts.length > 1 ? h("small", null, " +" + (hosts.length - 1)) : null));
}

// one environment's last 30 minutes of requests: a small line and the rate now (from /api/traffic)
function envTraffic(key, public_ = true) {
  const t = (TR.data?.apps || []).find((x) => x.key === key), vals = t?.requests || [];
  const cell = h("span", { class: "be-traffic", "data-traffic-of": key });
  if (!public_ && !t) return cell.append(h("span", { class: "muted" }, "–")), cell;
  if (!t) return cell.append(h("span", { class: "muted" }, TR.data ? "No requests" : "Reading…")), cell;
  const errs = (t.errors || []).reduce((n, v) => n + v, 0);
  cell.append(...[vals.some((v) => v > 0) ? cardSpark(vals, `${key}: requests per minute, last ${vals.length} minutes`) : h("span", { class: "be-flat" }),
    h("b", null, rateText(t.per_second)), errs ? h("small", { class: "be-warn", title: `${errs} server errors in 30 minutes` }, `${errs} err`) : null].filter(Boolean));
  return cell;
}

function sectionHeading(title, href, link) {
  return h("div", { class: "section-heading" }, h("h2", null, title),
    href ? h("a", { href, class: "text-link" }, link, icon("chev")) : null);
}

function snapshotMessage(text, retry = false) {
  return h("div", { class: "panel empty", role: "status" }, h("p", null, text),
    retry ? h("button", { class: "btn", onclick: () => refresh() }, "Retry") : null);
}

function deliverySummary() {
  const apps = S.deploys?.apps || [];
  const sorted = apps.slice().sort((a, b) => deployPriority(a) - deployPriority(b) || (b.since || "").localeCompare(a.since || ""));
  return h("div", { class: "ops-summary" },
    sectionHeading("Delivery", "#/deployments", "View deployments"),
    sorted.length ? h("ul", { class: "list delivery-list" }, sorted.slice(0, 4).map((a) => {
      const [, , reason] = dstate(a.state, a);
      return h("li", null, h("div", { class: "delivery-name" }, h("a", { href: deployHref(a.app) }, a.app),
        h("small", { title: a.error || a.warning || a.detail || reason }, a.error || a.warning || a.detail || reason || a.branch || "")),
        pill(a.state, a));
    })) : h("div", { class: "panel panel-note" }, S.deploys ? "No repositories connected for automatic deployment." : "Deployment status unavailable."));
}

// ------------------------------------------------------------------ overview
// One picture and its instruments: the live flow of requests from visitors through the edge to every app (read
// from the proxy's own access log, /api/traffic), the server's readings in one strip, a card per app, and on wide
// screens a right column for what needs a look and what just happened.
function spark(points, max, label, none) {
  const W = 120, H = 30, vals = (points || []).filter((p) => Number.isFinite(p[1]));
  if (vals.length < 2 || !(max > 0)) return h("span", { class: "bb-nospark" }, vals.length ? "1 reading so far" : none || "no readings yet");
  const t0 = vals[0][0], t1 = vals.at(-1)[0] || t0 + 1;
  const xy = vals.map((p) => [((p[0] - t0) / Math.max(1, t1 - t0)) * W, H - 2 - Math.min(1, p[1] / max) * (H - 4)]);
  const line = xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join("");
  return svgEl("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", class: "bb-spark", role: "img", "aria-label": label },
    svgEl("path", { d: `${line}L${W},${H}L0,${H}Z`, class: "wash" }), svgEl("path", { d: line, class: "line" }));
}
function gauge(label, reading, sub, extra) {
  return h("a", { class: "gauge", href: "#/platform" }, h("span", { class: "g-k" }, label), h("span", { class: "g-v" }, reading),
    sub ? h("span", { class: "g-s" }, sub) : null, extra || null);
}
function bar(pct, label, tone) {
  const v = Math.max(0, Math.min(100, pct || 0));
  return h("span", { class: `g-bar ${tone || ""}`, role: "meter", "aria-label": label, "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(Math.round(v)) },
    h("i", { style: `width:${v.toFixed(1)}%` }));
}
function serverState(d) {
  const envs = d.apps.flatMap((a) => a.envs);
  const bad = envs.filter((e) => envState(e) === "bad").length, settling = envs.filter((e) => envState(e) === "warn").length;
  const tone = bad ? "bad" : settling ? "warn" : envs.length ? "ok" : "idle";
  const headline = !envs.length ? "No apps on this server yet."
    : bad ? `${plural(bad, "environment")} ${bad === 1 ? "needs" : "need"} attention.`
    : settling ? `${plural(settling, "environment")} settling, the rest serving.`
    : envs.length === 1 ? "Your app is serving." : "Everything is serving.";
  return { envs, tone, headline };
}
function overviewHead(d) {
  const { envs, tone, headline } = serverState(d), si = SI.data, inst = d.platform?.instance || {};
  return h("header", { class: `ov-head ${tone}` },
    h("div", { class: "ov-title" },
      h("p", { class: "ov-meta" }, h("span", null, INST()), inst.domain ? h("span", null, inst.domain) : null,
        d.platform?.version ? h("span", null, PN() + " " + d.platform.version) : null, h("span", null, "checked ", timeTag(d.ts))),
      h("h1", null, headline),
      si && !si.pending ? h("a", { class: "ov-brief", href: "#/situation" }, si.headline)
        : h("p", { class: "ov-brief" }, `${plural(d.apps.length, "app")} in ${plural(envs.length, "environment")}.`)),
    h("div", { class: "view-actions" }, h("a", { class: "btn", href: "#/platform" }, icon("platform"), "Server health"),
      S.role === "admin" ? h("a", { class: "btn primary", href: "#/launch" }, icon("plus"), "Launch an app") : null));
}
function serverStrip(d) {
  const hst = d.host || {}, m = (RES.range === "1h" ? metricsFor("host") : RES.cache.get("host|1h"))?.data, s = m?.series || {}, l = m?.limits || {};
  if (RES.range !== "1h" && !RES.cache.get("host|1h")) { const r = RES.range; RES.range = "1h"; metricsFor("host"); RES.range = r; }
  const last = (k) => { const v = (s[k] || []).filter((p) => Number.isFinite(p[1])); return v.length ? v.at(-1)[1] : null; };
  const memUsed = hst.mem_total > 0 && Number.isFinite(hst.mem_available) ? hst.mem_total - hst.mem_available : last("mem_used");
  const memTotal = hst.mem_total || l.mem_total;
  const cpu = last("cpu_pct"), load = (hst.load || []).filter(Number.isFinite);
  const budgetPct = hst.memory_budget > 0 ? 100 * hst.committed_app_memory / hst.memory_budget : null;
  const diskTotal = l.disk_total || hst.disk_total, diskUsedPct = diskTotal && hst.disk_free != null ? 100 * (diskTotal - hst.disk_free) / diskTotal : null;
  return h("section", { class: "strip", "aria-label": "This server" },
    gauge("CPU", cpu == null ? "–" : pctText(cpu), l.cpus ? "of " + plural(l.cpus, "core") : null, spark(s.cpu_pct, 100, "CPU over the last hour", s.mem_used?.length ? "needs 2 readings" : null)),
    gauge("Memory", fmtBytes(memUsed), memTotal ? "of " + fmtBytes(memTotal) : null, spark(s.mem_used, memTotal, "Memory over the last hour")),
    gauge("Reserved for apps", fmtBytes(hst.committed_app_memory), hst.memory_budget ? "of " + fmtBytes(hst.memory_budget) + " budget" : null,
      budgetPct == null ? null : bar(budgetPct, "Share of the app memory budget in use", budgetPct > 85 ? "warn" : "")),
    gauge("Disk free", fmtBytes(hst.disk_free), diskTotal ? "of " + fmtBytes(diskTotal) : null,
      diskUsedPct == null ? null : bar(diskUsedPct, "Share of the disk in use", diskUsedPct > 90 ? "bad" : diskUsedPct > 80 ? "warn" : "")),
    gauge("Load", load.length ? load[0].toFixed(2) : "–", l.cpus ? `busy above ${l.cpus}` : load.length > 2 ? `${load[1].toFixed(2)} at 5 min` : null,
      spark(s.load1, Math.max(l.cpus || 1, ...(s.load1 || []).map((p) => p[2] || 0)) * 1.1, "Load over the last hour")));
}

// ---- live traffic
const TR = { data: null, at: 0, busy: false, error: null, focus: null };
// requests in words: per second from one a second up, per minute below
const rateText = (ps) => !Number.isFinite(ps) ? "–" : ps >= 10 ? Math.round(ps) + "/s" : ps >= 1 ? ps.toFixed(1) + "/s" : ps > 0 ? Math.max(1, Math.round(ps * 60)) + "/min" : "0/min";
// an animation that is drawn again at every refresh resumes where it was instead of starting over
const phase = (seconds) => `animation-duration:${seconds.toFixed(2)}s;animation-delay:-${((performance.now() / 1000) % seconds).toFixed(2)}s`;
function loadTraffic() {
  if (TR.busy || Date.now() - TR.at < 9000) return;
  TR.busy = true;
  api("/api/traffic?minutes=30").then((d) => { TR.data = d; TR.error = null; }, (e) => { TR.error = e; }).finally(() => {
    TR.busy = false; TR.at = Date.now();
    if (!S.data) return;
    for (const n of document.querySelectorAll("[data-flow]")) n.replaceWith(trafficPanel(S.data));
    for (const n of document.querySelectorAll("[data-cards]")) n.replaceWith(appCards(applicationOrder(S.data.apps)));
    for (const n of document.querySelectorAll("[data-pulse]")) if (S.app) n.replaceWith(appPulse(S.app));
    for (const n of document.querySelectorAll("[data-traffic-of]")) n.replaceWith(envTraffic(n.dataset.trafficOf));
  });
}
function focusFlow(key) {
  TR.focus = key;
  for (const g of document.querySelectorAll(".fl-route")) g.classList.toggle("dim", !!key && g.dataset.key !== key);
}
const flowRO = typeof ResizeObserver === "function" ? new ResizeObserver((entries) => { for (const e of entries) drawFlow(e.target); }) : null;
function trafficPanel(d) {
  const tr = TR.data, total = tr?.total, w = total?.window || {};
  const by = new Map((tr?.apps || []).map((a) => [a.key, a]));
  const slow = Math.max(0, ...[...by.values()].map((a) => a.window?.p95_ms || 0));
  const fig = (k, v, sub) => h("div", { class: "fl-fig" }, h("span", null, k), h("b", null, v), h("small", null, sub));
  const box = h("div", { class: "fl-box" });
  box._model = { d, by, total };
  if (flowRO) flowRO.observe(box); else drawFlow(box, 900);
  return h("section", { class: "flow edge", "data-flow": "", "aria-labelledby": "fl-h" },
    h("div", { class: "fl-head" },
      h("div", { class: "fl-title" }, h("h2", { id: "fl-h" }, "Live traffic"),
        h("p", null, tr ? "From visitors to every app. A stream is as wide as its traffic in the last minute; hover an app to follow it."
          : TR.error ? "This server does not report traffic yet. Requests appear here once the front door logs them." : "Reading the front door's log…")),
      fig("Requests", tr ? rateText(total.per_second) : "–", "last minute"),
      fig("Errors", w.requests ? pctText(100 * (w.errors_5xx || 0) / w.requests) : "–", "30 minutes"),
      fig("Slowest p95", slow ? Math.round(slow) + " ms" : "–", "30 minutes")),
    box);
}
function drawFlow(box, width) {
  const W = width || box.clientWidth, m = box._model;
  if (!m) return;
  if (W < 10) { flowRO?.unobserve(box); return; }
  if (box._w === W) return;
  box._w = W;
  const { d, by, total } = m;
  const envOf = new Map(d.apps.flatMap((a) => a.envs.map((e) => [a.name + "/" + e.env, e])));
  const routes = (d.path?.routes || []).filter((r) => (r.hosts || []).length && envOf.has(r.key));
  const toneOf = (r) => { const e = envOf.get(r.key); return e.pending ? "run" : envState(e); };
  const rate = (r) => by.get(r.key)?.per_second || 0;
  if (W < 620 || !routes.length) {   // a phone: one row per app, its share of the traffic as a bar
    const max = Math.max(...routes.map(rate), 0.0001);
    box.replaceChildren(routes.length ? h("ul", { class: "fl-list" }, routes.map((r) => h("li", { class: toneOf(r) },
      h("a", { href: `#/apps/${r.key}` }, r.key), h("span", { class: "fl-bar" }, h("i", { style: `width:${(100 * rate(r) / max).toFixed(1)}%` })),
      h("b", null, rateText(rate(r))))))
      : h("p", { class: "fl-none" }, "No app has a public address yet. Apps you launch with one appear here with their traffic."));
    return;
  }
  const hops = (d.path?.hops || []).filter((x) => x.id !== "watcher");
  const ROW = 40, n = routes.length, H = Math.max(220, 44 + n * ROW), mid = Math.round(H / 2);
  const labelW = Math.max(230, Math.min(340, W * 0.3)), xN = W - labelW, vx = 34;
  const span = Math.max(120, xN - 260 - 150);
  const hx = hops.map((_, i) => Math.round(150 + (hops.length > 1 ? i * span / (hops.length - 1) : span / 2)));
  const x0 = (hx.at(-1) || 150) + 22;
  const ys = routes.map((_, i) => Math.round((H - n * ROW) / 2 + ROW / 2 + i * ROW));
  const thick = (ps) => (1.4 + Math.min(11, Math.sqrt(ps) * 2.4)).toFixed(1);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "fl-svg", role: "img",
    "aria-label": `Live traffic: ${rateText(total?.per_second)} from visitors through ${hops.map((x) => x.label).join(", ")} to ${plural(n, "app environment")}` });
  const defs = svgEl("defs");
  for (const t of ["ok", "warn", "bad", "run"]) {
    const g = svgEl("linearGradient", { id: "flg-" + t, gradientUnits: "userSpaceOnUse", x1: x0, y1: 0, x2: xN, y2: 0 },
      svgEl("stop", { offset: "0", class: "s0" }), svgEl("stop", { offset: "1", class: "s1 " + t }));
    defs.append(g);
  }
  defs.append(svgEl("radialGradient", { id: "flg-glow" }, svgEl("stop", { offset: "0", class: "g0" }), svgEl("stop", { offset: "1", class: "g1" })));
  svg.append(defs, svgEl("ellipse", { cx: x0 - 40, cy: mid, rx: Math.min(260, x0), ry: Math.min(140, H / 2), class: "fl-glow" }));
  const trunk = `M${vx} ${mid}H${x0}`, tw = thick(total?.per_second || 0);
  svg.append(svgEl("path", { d: trunk, class: "fl-trunk", "stroke-width": tw }));
  if (total?.per_second > 0) svg.append(svgEl("path", { d: trunk, class: "fl-dots", style: phase(Math.max(0.7, 2.2 / Math.sqrt(total.per_second + 0.2))) }));
  routes.forEach((r, i) => {
    const y = ys[i], ps = rate(r), t = by.get(r.key), tone = toneOf(r), [app, env] = r.key.split("/");
    const path = `M${x0} ${mid}C${x0 + (xN - x0) * 0.45} ${mid} ${xN - (xN - x0) * 0.45} ${y} ${xN - 6} ${y}`;
    const errs = t ? t.errors.at(-1) : 0;
    const g = svgEl("g", { class: "fl-route" + (TR.focus && TR.focus !== r.key ? " dim" : ""), "data-key": r.key },
      svgEl("path", { d: path, class: "fl-stream", stroke: `url(#flg-${tone})`, "stroke-width": thick(ps) }));
    if (ps > 0) g.append(svgEl("path", { d: path, class: `fl-dots ${tone}`, style: phase(Math.min(14, Math.max(0.8, 9 / Math.sqrt(ps * 60 / 4 + 0.5)))) }));
    if (errs) g.append(svgEl("path", { d: path, class: "fl-dots err", style: phase(4.2) }));
    const a = svgEl("a", { href: appHref(app, env), class: "fl-app" },
      svgEl("title", null, `${r.key}: ${(r.hosts || []).join(", ")}`),
      svgEl("circle", { cx: xN, cy: y, r: 4, class: `fl-end ${tone}` }),
      svgEl("text", { x: xN + 16, y: y + 4.5, class: "fl-name" }, app, svgEl("tspan", { class: "fl-env", dx: 7 }, env)),
      svgEl("text", { x: W - 4, y: y + 4.5, class: "fl-rate", "text-anchor": "end" }, rateText(ps)));
    if (ps > 0) a.insertBefore(svgEl("circle", { cx: xN, cy: y, r: 4, class: `fl-beat ${tone}`, style: phase(2.8) }), a.children[1]);
    g.append(a);
    g.addEventListener("mouseenter", () => focusFlow(r.key)); g.addEventListener("mouseleave", () => focusFlow(null));
    svg.append(g);
  });
  const node = (x, ic, label, sub, tone, tip) => svgEl("g", { class: `fl-node ${tone}` }, svgEl("title", null, tip || label),
    svgEl("rect", { x: x - 18, y: mid - 18, width: 36, height: 36, rx: 11 }),
    svgEl("svg", { x: x - 9, y: mid - 9, width: 18, height: 18, viewBox: "0 0 24 24", class: "fl-ic" }, svgEl("path", { d: ICONS[ic] })),
    svgEl("text", { x, y: mid + 36, "text-anchor": "middle", class: "fl-label" }, label),
    sub ? svgEl("text", { x, y: mid + 53, "text-anchor": "middle", class: "fl-sub" }, sub) : "");
  svg.append(svgEl("g", { class: "fl-node visitors" }, svgEl("circle", { cx: vx, cy: mid, r: 14, class: "fl-beat ok", style: phase(2.8) }),
    svgEl("circle", { cx: vx, cy: mid, r: 14 }), svgEl("svg", { x: vx - 9, y: mid - 9, width: 18, height: 18, viewBox: "0 0 24 24", class: "fl-ic" }, svgEl("path", { d: ICONS.compass })),
    svgEl("text", { x: Math.max(vx, 30), y: mid + 36, "text-anchor": "middle", class: "fl-label" }, "Visitors"),
    svgEl("text", { x: Math.max(vx, 30), y: mid + 53, "text-anchor": "middle", class: "fl-sub" }, total ? rateText(total.per_second) : "")));
  const HOP_IC = { tunnel: "lock", front: "shield", proxy: "stack" };
  hops.forEach((x, i) => svg.append(node(hx[i], HOP_IC[x.id] || "platform", x.label, x.state === "active" ? null : x.state,
    x.state === "active" ? "on" : x.state === "not set up" ? "off" : "bad", `${x.label}: ${x.detail}`)));
  box.replaceChildren(svg);
}

function appCards(apps) {
  const by = new Map((TR.data?.apps || []).map((a) => [a.key, a]));
  return h("ul", { class: "cards", "data-cards": "", "aria-label": "Applications" }, apps.map((a) => {
    const [label, tone] = HEALTH[appState(a)];
    const e = a.envs.find((x) => x.env === "production") || a.envs[0];
    const key = e ? a.name + "/" + e.env : "", t = by.get(key), hosts = e?.hosts || [];
    const mem = (e?.containers || []).reduce((n, c) => n + (c.memory || 0), 0);
    const series = t?.requests || [];
    const fig = (k, v) => h("div", null, h("dt", null, k), h("dd", null, v));
    const card = h("li", { class: `card ${tone}`, "data-key": key },
      h("div", { class: "card-head" }, h("i", { class: `dot ${tone}`, "aria-hidden": "true" }),
        e ? h("a", { class: "card-name", href: appHref(a.name, e.env) }, a.name) : h("span", { class: "card-name" }, a.name),
        h("span", { class: `pill ${tone}` }, label)),
      h("span", { class: "card-host", title: hosts.join(", ") }, hosts[0] || (e ? "Private app" : "No active environments")),
      series.some((v) => v > 0) ? cardSpark(series, `${a.name}: requests per minute over the last ${series.length} minutes`)
        : h("span", { class: "card-quiet" }, !e ? "" : !hosts.length ? "No public address" : TR.data ? "No requests in 30 minutes" : "Reading traffic…"),
      h("dl", { class: "card-figs" }, fig("Requests", t ? rateText(t.per_second) : "–"),
        fig("p95", t?.window?.p95_ms != null ? Math.round(t.window.p95_ms) + " ms" : "–"), fig("Memory", mem ? fmtBytes(mem) : "–")),
      h("div", { class: "card-foot" }, e?.release ? h("code", { title: e.release }, short(e.release)) : null,
        e?.since ? h("span", null, "deployed ", timeTag(e.since)) : null,
        a.envs.length > 1 ? h("span", { class: "card-envs" }, a.envs.filter((x) => x !== e).map((x) => h("a", { href: appHref(a.name, x.env), class: "env-chip",
          title: x.env + ": " + HEALTH[envState(x)][0] }, h("i", { class: `dot ${envState(x)}`, "aria-hidden": "true" }), x.env))) : null));
    if (key) {
      card.addEventListener("mouseenter", () => focusFlow(key)); card.addEventListener("mouseleave", () => focusFlow(null));
      card.addEventListener("focusin", () => focusFlow(key)); card.addEventListener("focusout", () => focusFlow(null));
    }
    return card;
  }));
}
function cardSpark(vals, label) {
  const W = 200, H = 34, max = Math.max(...vals, 1);
  const pts = vals.map((v, i) => `${(i * W / Math.max(1, vals.length - 1)).toFixed(1)},${(H - 2 - (v / max) * (H - 6)).toFixed(1)}`);
  return svgEl("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", class: "card-spark", role: "img", "aria-label": label },
    svgEl("path", { d: `M0,${H}L${pts.join("L")}L${W},${H}Z`, class: "wash" }), svgEl("path", { d: "M" + pts.join("L"), class: "line" }));
}

function overviewSide(d) {
  const findings = d.findings.filter(serious);
  return h("aside", { class: "ov-side", "aria-label": "Needs a look and recent activity" },
    h("section", null, sectionHeading("Needs a look", "#/doctor", findings.length ? `Doctor (${findings.length})` : "Doctor"),
      findings.length ? h("div", { class: "list" }, findings.slice(0, 4).map((f) => findingRow(f)))
        : h("div", { class: "panel panel-note" }, icon("check"), h("span", null, "Nothing needs attention. Checked " + ago(d.ts)))),
    (S.deploys?.apps || []).length ? deliverySummary() : null,
    h("section", null, sectionHeading("Recent activity", "#/activity", "Activity log"), storiesPanel(d, 6)));
}
function viewOverview() {
  const d = S.data;
  if (!d) return [viewHeading("Overview"), snapshotMessage(S.error ? "Platform status could not be loaded." : "Loading platform status…", !!S.error)];
  if (d.limited) {          // an account limited to some apps: those apps only, nothing about the server (docs/team.md)
    const mine = applicationOrder(d.apps);
    loadTraffic();
    return [viewHeading("Your apps", `This account can use ${plural(d.limited.length, "app")} on this server. Ask an admin for more.`),
      mine.length ? appCards(mine) : snapshotMessage("None of your apps is running yet.")];
  }
  loadSituation();
  loadTraffic();
  const rows = applicationOrder(d.apps);
  return [h("div", { class: "ov" },
    h("div", { class: "ov-main" }, overviewHead(d), guidePanel(), trafficPanel(d), serverStrip(d),
      sectionHeading("Applications", "#/apps", rows.length ? "All " + plural(rows.length, "app") : "All apps"),
      rows.length ? appCards(rows) : emptyApps(),
      resourcePanel("host", "Resource history"), readinessPanel()),
    overviewSide(d))];
}
function emptyApps() {
  return h("div", { class: "panel empty" }, icon("box", "glyph"), h("h3", null, "No apps yet"),
    h("p", null, "Launch one from a Git repository, a Docker Compose file or the ready-made apps."),
    S.role === "admin" ? h("a", { class: "btn primary", href: "#/launch" }, icon("plus"), "Launch an app") : null);
}

function filterField(label, value, options, oninput) {
  const select = h("select", { class: "input", "aria-label": label, onchange: () => oninput(select.value) },
    options.map(([key, name]) => h("option", { value: key, selected: key === value }, name)));
  return select;
}

function viewFleet() {
  const all = applicationOrder(S.data?.apps || []);
  loadTraffic();
  if (!S.data) return [viewHeading("Applications"), snapshotMessage(S.error ? "Applications could not be loaded." : "Loading applications…", !!S.error)];

  const envs = [...new Set(all.flatMap((a) => a.envs.map((e) => e.env)))].sort();
  if (S.fleetEnvironment !== "all" && !envs.includes(S.fleetEnvironment)) S.fleetEnvironment = "all";
  const list = h("div");
  const count = h("output", { class: "results-count", "aria-live": "polite" });
  const q = h("input", { type: "search", class: "input", value: S.fleetQuery, placeholder: "App, hostname or release",
    "aria-label": "Search applications", oninput: () => { S.fleetQuery = q.value; draw(); } });
  const state = filterField("Application health", S.fleetState,
    [["all", "Any health"], ...Object.entries(HEALTH).map(([key, [label]]) => [key, label])],
    (value) => { S.fleetState = value; draw(); });
  const env = filterField("Application environment", S.fleetEnvironment, [["all", "Any environment"], ...envs.map((name) => [name, name])],
    (value) => { S.fleetEnvironment = value; draw(); });

  function draw() {
    const needle = S.fleetQuery.trim().toLowerCase();
    const rows = all.filter((app) => {
      if (S.fleetState !== "all" && appState(app) !== S.fleetState) return false;
      if (S.fleetEnvironment !== "all" && !app.envs.some((e) => e.env === S.fleetEnvironment)) return false;
      return !needle || [app.name, ...app.envs.flatMap((e) => [e.env, e.release, ...(e.hosts || [])])].join(" ").toLowerCase().includes(needle);
    });
    count.textContent = rows.length + " of " + plural(all.length, "app");
    list.replaceChildren(rows.length ? fleetBoard(rows) : snapshotMessage(all.length ? "No applications match these filters." : "No applications configured."));
  }

  draw();
  return [
    viewHeading("Applications", plural(all.length, "app") + " across " + plural(envs.length, "environment"),
      S.role === "admin" ? h("a", { class: "btn primary", href: "#/launch" }, icon("launch"), "Launch app") : null),
    h("div", { class: "filter-bar" }, h("div", { class: "filter-search" }, icon("search"), q), state, env, count),
    list,
  ];
}

// ------------------------------------------------------------------ app view
function releaseList(a) {
  // ordered by latest activity (a rolled-back-to release moves to the right end, next to "now")
  const seen = new Map();
  a.history.forEach((r, i) => seen.set(r.release, { ...r, at: i }));
  const order = [...seen.keys()].sort((x, y) => seen.get(x).at - seen.get(y).at);
  if (a.active && seen.has(a.active.release)) { order.splice(order.indexOf(a.active.release), 1); order.push(a.active.release); }
  return order.map((rid) => {
    const last = seen.get(rid), active = a.active && a.active.release === rid;
    const status = active ? "active" : last.result === "failed" ? "failed" : last.result === "blocked" ? "blocked" : "retired";
    return { rid, status, rec: last, spec: a.releases[rid] };
  });
}
function rail(rels) {
  return h("div", { class: "rail-wrap" }, h("div", { class: "rail", role: "listbox", "aria-label": "Releases, oldest to newest" }, rels.map((r) => {
    const sel = S.sel.includes(r.rid);
    return h("button", { class: `notch ${r.status} ${sel ? "sel" : ""}`, role: "option", "aria-selected": String(sel),
      title: `${r.rid} · ${r.status} · ${fullTime(r.rec.ts)}`,
      onclick: (e) => { if (e.shiftKey && S.sel.length) S.sel = [S.sel[0], r.rid]; else S.sel = [r.rid]; render(); } },
      r.status === "active" ? h("b", null, "live") : null, h("i"), h("span", null, short(r.rid)));
  })), h("div", { class: "rail-legend" }, h("span", null, "● live"), h("span", null, "○ previous"), h("span", null, "◆ failed / blocked"), h("span", null, "Shift-click two releases to compare")));
}
function releaseDetails(r, a) {
  if (!r) return h("div", { class: "panel empty" }, "Select a release on the rail.");
  const sp = r.spec;
  const imgs = sp ? Object.entries(sp.compose.services).map(([n, s]) => h("div", null, h("span", { class: "muted" }, `${n} `), h("code", { title: s.image }, s.image.replace(/^(?:[\w.-]+(?::\d+)?\/)+(?=[\w.-]+@)/, "").replace(/@sha256:(\w{12})\w+/, "@$1…")))) : "spec pruned";
  const canRoll = canDeploy() && r.status === "retired" && a.active;
  return h("div", { class: "panel" }, h("dl", { class: "kv" },
    h("dt", null, "Release"), h("dd", null, h("code", null, r.rid), "  ", h("span", { class: `pill ${r.status === "active" ? "accent" : r.status === "retired" ? "" : "bad"}` }, r.status)),
    h("dt", null, "When"), h("dd", null, fullTime(r.rec.ts), h("span", { class: "muted" }, `  ${ago(r.rec.ts)}`)),
    h("dt", null, "Source"), h("dd", null, r.rec.source ? h("code", null, r.rec.source) : "–", viaText(r.rec.reason) ? h("span", { class: "muted" }, `  ${viaText(r.rec.reason)}`) : null),
    r.rec.seconds ? [h("dt", null, "Took"), h("dd", null, `${secs(r.rec.seconds)} · risk ${r.rec.risk || "–"}`)] : null,
    r.rec.stage ? [h("dt", null, "Failed at"), h("dd", null, h("span", { class: "pill bad" }, cap(stageText(r.rec.stage))))] : null,
    h("dt", null, "Images"), h("dd", null, imgs),
    sp ? [h("dt", null, "Resources"), h("dd", null, `${sizeText(sp.env_config.memory)} memory · ${sp.env_config.cpus} CPU · ${sp.env_config.strategy}`)] : null),
    h("div", { class: "row", style: "padding:0 16px 16px" },
      a.active && r.rid !== a.active.release && sp ? h("button", { class: "btn", onclick: () => { S.sel = [a.active.release, r.rid]; render(); } }, icon("compare"), "Compare with live") : null,
      canRoll ? h("button", { class: "btn primary", onclick: () => rollbackFlow(a, r) }, icon("undo"), "Roll back to this release")
        : (r.status === "retired" && !canDeploy() ? h("span", { class: "muted" }, "Read-only session: rollback disabled") : null)));
}
// Every deploy and rollback of this environment, newest first, by day.
function attempts(history) {
  const out = []; let day = "";
  const today = new Date().toDateString(), yesterday = new Date(Date.now() - 86400000).toDateString();
  for (const r of history.slice().reverse().slice(0, 200)) {
    const d = new Date(r.ts).toDateString();
    if (d !== day) { day = d; out.push(h("li", { class: "day" }, d === today ? "Today" : d === yesterday ? "Yesterday" : new Date(r.ts).toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" }))); }
    const back = (r.reason || "").startsWith("rollback") || (r.source || "").startsWith("rollback:");
    const bad = r.result === "failed" || r.result === "blocked";
    const title = r.result === "active" ? (back ? "Rolled back to " : "Deployed ") : bad ? (back ? "Rollback to " : "Deploy of ") : "";
    const tail = r.result === "active" ? "" : bad ? ` ${r.result}${r.stage ? " at " + stageText(r.stage) : ""}` : ` ${r.result}`;
    const via = viaText(r.reason, true);   // "by the watchdog" already says who: the account it ran under adds nothing
    const meta = [via, r.seconds ? secs(r.seconds) : null, r.actor && !/\bby\b/.test(via || "") && !(via === "from Bridge" && actorText(r.actor) === "a Bridge session") ? "by " + actorText(r.actor) : null, r.risk ? `risk ${r.risk}` : null].filter(Boolean).join(" · ");
    out.push(h("li", null, h("time", { datetime: r.ts, title: fullTime(r.ts) }, new Date(r.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" })),
      h("span", { class: `ic ${r.result === "active" ? "ok" : bad ? "bad" : "info"}` }, icon(r.result === "active" ? (back ? "undo" : "check") : bad ? "x" : "info")),
      h("div", null, h("span", { class: "ev-title" }, title, h("code", null, short(r.release)), tail), meta ? h("span", { class: "ev-meta" }, meta) : null)));
  }
  return out.length ? h("ul", { class: "timeline" }, out) : h("div", { class: "empty" }, "No deploys yet.");
}
// The broker ranks roles read < deploy < admin, so an admin session may roll back and approve too.
const canDeploy = () => S.role === "deploy" || S.role === "admin";
// "autodeploy:<sha>" is a commit of the app's repository; "git:<sha>" a commit of the state repository.
const appCommit = (source) => /^autodeploy:([0-9a-f]{7,40})$/.exec(source || "")?.[1] || null;

function liveOrigin(src, d) {
  const branch = d?.branch || "its branch";
  if (src.startsWith("rollback:")) return `Rolled back from ${short(src.slice(9))}. The next change merged to ${branch} deploys as usual.`;
  if (src.startsWith("autodeploy:")) return `Merged to ${branch}, then ${d?.source === "server" ? "built, tested and deployed on this server" : "deployed from the registry image"}.`;
  if (src.startsWith("git:")) return `Deployed from the state repository at ${short(src.slice(4))}.`;
  if (src === "cli") return "Deployed by hand from the command line.";
  return src ? `Deployed by ${src}.` : "How this release was deployed was not recorded.";
}

// What serves this environment now, where it came from, and the one-step way back.
// The environment at a glance: its traffic over the last 30 minutes as one wide chart, errors marked on it, and the
// four readings that say whether it is well (requests now, server errors, p95, memory against its limit).
function appPulse(a) {
  loadTraffic();
  const key = a.app + "/" + a.env, t = (TR.data?.apps || []).find((x) => x.key === key);
  const vals = t?.requests || [], errs = t?.errors || [], w = t?.window || {};
  const cs = a.status?.containers || [], mem = cs.reduce((n, c) => n + (c.memory || 0), 0);
  const limit = a.active && parseSize(a.releases[a.active.release]?.env_config?.memory || "");
  const memPct = limit ? 100 * mem / limit : null, errTotal = errs.reduce((n, v) => n + v, 0);
  const restarts = cs.reduce((n, c) => n + (c.restarts || 0), 0);
  const fig = (k, v, sub, tone) => h("div", { class: `pulse-fig ${tone || ""}` }, h("span", { class: "pf-k" }, k), h("span", { class: "pf-v" }, v),
    sub ? h("span", { class: "pf-s" }, sub) : null);
  const chart = h("div", { class: "pulse-chart" });
  if (vals.some((v) => v > 0)) chart.append(pulseChart(vals, errs, `${key}: requests per minute over the last ${vals.length} minutes`));
  else chart.append(h("p", { class: "pulse-quiet" }, !(a.status?.hosts || []).length ? "Private environment: no public traffic to show."
    : TR.data ? "No requests in the last 30 minutes." : "Reading traffic…"));
  return h("section", { class: "panel pulse edge", "data-pulse": "", "aria-label": "Traffic and health" },
    h("div", { class: "pulse-top" }, h("h2", null, "Last 30 minutes"),
      h("span", { class: "muted" }, t ? `${(w.requests ?? vals.reduce((n, v) => n + v, 0)).toLocaleString()} requests` : "")),
    chart,
    h("div", { class: "pulse-figs" },
      fig("Requests now", t ? rateText(t.per_second) : "–", w.p50_ms != null ? `median ${Math.round(w.p50_ms)} ms` : null),
      fig("Server errors", t ? (errTotal ? String(errTotal) : "None") : "–", t ? (errTotal ? `${(errTotal / Math.max(1, vals.reduce((n, v) => n + v, 0)) * 100).toFixed(2)}% of requests` : "in 30 minutes") : null, errTotal ? "bad" : ""),
      fig("Slowest 5%", w.p95_ms != null ? Math.round(w.p95_ms) + " ms" : "–", w.p99_ms != null ? `p99 ${Math.round(w.p99_ms)} ms` : null),
      fig("Memory", mem ? fmtBytes(mem) : "–", limit ? `of ${fmtBytes(limit)} limit` + (restarts ? ` · ${plural(restarts, "restart")}` : "") : null,
        memPct > 90 ? "bad" : memPct > 75 ? "warn" : "",
      )));
}
function pulseChart(vals, errs, label) {
  const W = 600, H = 120, n = vals.length, max = Math.max(...vals, 1) * 1.12;
  const x = (i) => (i * W / Math.max(1, n - 1)), y = (v) => H - 4 - (v / max) * (H - 12);
  const pts = vals.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", class: "pulse-svg", role: "img", "aria-label": label },
    svgEl("defs", null, svgEl("linearGradient", { id: "pulse-wash", x1: "0", y1: "0", x2: "0", y2: "1" },
      svgEl("stop", { offset: "0", class: "pw-a" }), svgEl("stop", { offset: "1", class: "pw-b" }))),
    [.25, .5, .75].map((f) => svgEl("line", { x1: 0, x2: W, y1: (H * f).toFixed(1), y2: (H * f).toFixed(1), class: "grid" })),
    svgEl("path", { d: `M0,${H}L${pts.join("L")}L${W},${H}Z`, fill: "url(#pulse-wash)" }),
    svgEl("path", { d: "M" + pts.join("L"), class: "line" }),
    errs.map((e, i) => e > 0 ? svgEl("line", { x1: x(i), x2: x(i), y1: H, y2: y(vals[i]), class: "err" }) : null).filter(Boolean),
    svgEl("circle", { cx: x(n - 1), cy: y(vals[n - 1]), r: 3.5, class: "now" }));
  const axis = h("div", { class: "pulse-axis", "aria-hidden": "true" }, h("span", null, `${n} min ago`), h("span", null, "now"));
  return h("div", null, svg, axis);
}
function liveCard(a) {
  if (!a.active) return null;
  const d = S.deploys?.apps.find((x) => x.app === a.app);
  const src = a.active.source || a.history.findLast((r) => r.release === a.active.release)?.source || "";
  const configOnly = !!d?.envs?.[a.env]?.config_only;
  // a configuration-only release runs the delivered commit: name that commit, not the state repository's
  const sha = appCommit(src) || (configOnly ? d.commit : null);
  const full = sha && d?.commit?.startsWith(sha) ? d.commit : null;
  const prev = releaseList(a).reverse().find((r) => r.status === "retired");
  const built = d?.envs?.[a.env]?.release;
  const drift = d?.commit && built && built !== a.active.release && !src.startsWith("rollback:") && !configOnly;
  return h("section", { class: "panel live-card", "aria-labelledby": "live-card-title" },
    h("div", { class: "live-head" }, h("h2", { id: "live-card-title" }, "What is live"), d ? pill(d.state, d) : null),
    h("div", { class: "dcommit" },
      sha ? ghLink(d, `/commit/${encodeURIComponent(full || sha)}`, short(full || sha), "sha") : h("code", { class: "sha" }, short(a.active.release)),
      h("span", { class: "grow subject" }, full ? d.subject || "Commit received" : sha ? `Commit from ${d?.branch || "Git"}` : src === "cli" ? "Manual release" : "Release"),
      h("span", { class: "muted" }, "since ", timeTag(a.active.since))),
    h("p", { class: "muted live-origin" }, liveOrigin(src, d)),
    drift ? h("p", { class: "muted live-origin" }, `The last build of ${d.branch} (${short(d.commit)}) is not what serves now. The next change merged to ${d.branch} replaces this release.`) : null,
    configOnly ? h("p", { class: "muted live-origin" }, `Same code as the last build of ${d.branch} (${short(d.commit)}); only its configuration changed since that delivery.`) : null,
    h("div", { class: "live-actions" },
      prev && canDeploy() ? h("button", { class: "btn", onclick: () => rollbackFlow(a, prev) }, icon("undo"), "Roll back to ", h("code", null, short(prev.rid)),
        h("span", { class: "muted" }, ago(prev.rec.ts))) : null,
      prev && !canDeploy() ? h("span", { class: "muted" }, "Read-only session: rollback disabled") : null,
      !prev ? h("span", { class: "muted" }, "No earlier healthy release to roll back to.") : null,
      d ? h("a", { class: "text-link", href: deployHref(a.app) }, "Delivery and build log", icon("chev")) : null));
}
async function diffPanel(a, from, to) {
  const box = h("div", { class: "panel" }, h("div", { style: "padding:16px" }, h("div", { class: "skeleton", style: "width:50%" })));
  api(`/api/diff?app=${a.app}&env=${a.env}&from=${from}&to=${to}`).then((d) => {
    const val = (v, cls) => { const full = typeof v === "string" ? v : JSON.stringify(v);
      const img = /^(?:[\w.-]+(?::\d+)?\/)*([\w.-]+)@sha256:([0-9a-f]{12})[0-9a-f]{52}$/.exec(full);   // an image: its name and digest, the registry path in the tooltip
      if (img) return h("code", { class: cls, title: full }, img[1], h("span", { class: "nowrap" }, "@" + img[2] + "…"));
      return h("code", { class: cls, title: full }, full.replace(/sha256:([0-9a-f]{12})[0-9a-f]{52}/g, "sha256:$1…")); };
    const rows = d.changes.map((c) => h("tr", null, h("td", null, h("span", { class: "pill" }, c.area)), h("td", null, h("code", null, c.field)),
      h("td", null, c.before == null ? h("span", { class: "muted" }, "–") : val(c.before, "diff-before")),
      h("td", null, c.after == null ? h("span", { class: "muted" }, "–") : val(c.after, "diff-after"), c.note ? h("div", { class: "muted" }, c.note) : null)));
    box.replaceChildren(h("div", { class: "row", style: "padding:12px 14px;border-bottom:1px solid var(--line)" }, icon("compare"),
      h("b", null, `${short(from)} → ${short(to)}`), h("span", { class: "muted" }, d.changes.length ? `${d.changes.length} change${d.changes.length === 1 ? "" : "s"}` : "identical configuration")),
      d.changes.length ? h("table", { class: "table" }, h("thead", null, h("tr", null, ["Area", "Field", "Before", "After"].map((t) => h("th", null, t)))), h("tbody", null, rows))
        : h("div", { class: "empty" }, "No differences in images, environment, resources, routing or secrets."));
  }).catch((e) => box.replaceChildren(h("div", { class: "empty" }, `Diff unavailable: ${e.message}`)));
  return box;
}
function rollbackFlow(a, r) {
  const want = `${a.app}/${a.env}`;
  const input = h("input", { class: "input", style: "width:100%", spellcheck: "false", "aria-label": `Type ${want} to confirm`, autocomplete: "off" });
  const go_ = h("button", { class: "btn primary", disabled: true }, icon("undo"), "Roll back");
  let schemaOk = false, needAck = false;
  input.addEventListener("input", () => { go_.disabled = input.value !== want || (needAck && !schemaOk); });
  const diffBox = h("div", { style: "margin:10px 0" });
  diffPanel(a, a.active.release, r.rid).then((p) => diffBox.append(p));
  const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": "Confirm rollback" },
    h("h3", null, `Roll back ${want}?`),
    h("p", null, "The previous release is started next to the live one, health-checked, then traffic switches atomically. If it fails its health check, nothing changes."),
    diffBox, h("label", { class: "muted" }, "Type ", h("code", null, want), " to confirm"), input,
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), go_)));
  input.focus();
  go_.addEventListener("click", async () => {
    go_.disabled = true; go_.textContent = "Rolling back…";
    try { const res = await api("/api/rollback", { method: "POST", body: JSON.stringify({ app: a.app, env: a.env, to: r.rid, confirm: want, ...(schemaOk ? { schema_changed_ok: true } : {}) }) });
      close(); toast("ok", "Rollback complete", `${want} now serves ${short(r.rid)} (${res.result})`); refresh();
    } catch (e) {
      const sch = e.status === 409 && e.body && e.body.schema;
      if (!sch) { close(); toast("bad", "Rollback failed", e.hint || e.message); refresh(); return; }
      // the database changed since that release ran: the person decides, with the changes in front of them
      needAck = true;
      const ack = h("input", { type: "checkbox", id: "schema-ok" });
      ack.addEventListener("change", () => { schemaOk = ack.checked; go_.disabled = !ack.checked || input.value !== want; });
      diffBox.before(h("div", { class: "callout warn", role: "alert" },
        h("b", null, "The database changed since this release ran"),
        h("ul", null, sch.changes.map((c) => h("li", null, c))),
        h("p", { class: "muted" }, "The older code will run on the database as it is now. If the change only added things, that usually works; if it renamed, removed or retyped something, fix forward instead or restore a backup first."),
        h("label", { for: "schema-ok", class: "row" }, ack, "The older release works with the database as it is now")));
      go_.replaceChildren(icon("undo"), "Roll back anyway"); go_.disabled = true;
    }
  });
}
// scheduled jobs of the live release (docs/jobs.md): what runs when, what happened, run one now
const JOB_TONE = { ok: "ok", failed: "bad", timeout: "bad", skipped: "warn", missed: "warn" };
function jobsPanel(a) {
  const box = h("div", null, h("div", { class: "panel" }, h("div", { style: "padding:16px" }, h("div", { class: "skeleton", style: "width:40%" }))));
  const detail = h("div");
  const showHistory = (j) => api(`/api/jobs?app=${a.app}&env=${a.env}&job=${encodeURIComponent(j.job)}`).then((d) => {
    const rows = (d.history || []).slice().reverse().map((r) => h("tr", null,
      h("td", null, timeTag(r.ts)), h("td", null, h("span", { class: `pill ${JOB_TONE[r.result] || ""}` }, r.result)),
      h("td", null, r.result === "missed" ? `${plural(r.slots, "slot")} while the server was down` : r.why || (r.exit != null ? `exit ${r.exit}, ${secs(r.seconds)}` : "")),
      h("td", null, h("code", null, short(r.release || ""))), h("td", null, (r.trigger || "").replace(/^manual:.*/, "by hand")),
      h("td", null, r.output ? h("details", null, h("summary", null, "Output"), h("pre", { class: "logs" }, r.output)) : null)));
    detail.replaceChildren(h("h2", null, `${j.job}: recent runs`), rows.length
      ? h("div", { class: "panel table-scroll", role: "region", tabindex: "0", "aria-label": `${j.job} runs` }, h("table", { class: "table" },
        h("thead", null, h("tr", null, ["When", "Result", "Detail", "Release", "Started", ""].map((t) => h("th", null, t)))), h("tbody", null, rows)))
      : h("div", { class: "panel empty" }, "No runs recorded yet."));
  }).catch((e) => detail.replaceChildren(h("div", { class: "panel empty" }, `History unavailable: ${e.message}`)));
  const runNow = (j) => {
    const input = h("input", { class: "input", style: "width:100%", spellcheck: "false", autocomplete: "off", "aria-label": `Type ${j.job} to confirm` });
    const ok = h("button", { class: "btn primary", disabled: true }, "Run now");
    input.addEventListener("input", () => { ok.disabled = input.value !== j.job; });
    const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": `Run ${j.job}` },
      h("h3", null, `Run ${j.job} on ${a.app}/${a.env} now?`),
      h("p", null, "It runs once, on the live release, with that release's image, secrets and limits. A run that is still going is not started twice."),
      h("pre", { class: "logs" }, j.command.join(" ")),
      h("label", { class: "muted" }, "Type ", h("code", null, j.job), " to confirm"), input,
      h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), ok)));
    input.focus();
    ok.addEventListener("click", async () => {
      ok.disabled = true;
      try { await api("/api/jobs/run", { method: "POST", body: JSON.stringify({ app: a.app, env: a.env, job: j.job, confirm: j.job }) });
        close(); toast("ok", `${j.job} started`, "Its result appears in the history below when it ends."); setTimeout(() => showHistory(j), 4000);
      } catch (e) { close(); toast("bad", "Could not start the job", e.hint || e.message); }
    });
  };
  api(`/api/jobs?app=${a.app}`).then((d) => {
    const mine = (d.jobs || []).filter((j) => j.env === a.env);
    if (!mine.length) return box.replaceChildren(h("div", { class: "panel empty" }, h("h3", null, "No scheduled jobs"),
      h("p", null, "Declare one in paas.toml, for example ", h("code", null, '[jobs.cleanup] schedule = "*/15 * * * *" command = ["node", "cleanup.js"]'),
        ". It ships with the next release and runs on its image.")));
    const rows = mine.map((j) => h("tr", null,
      h("td", null, h("button", { class: "job-name", type: "button", title: "Show its recent runs", onclick: () => showHistory(j) }, j.job)),
      h("td", null, h("code", null, j.schedule), j.timezone && j.timezone !== "UTC" ? h("div", { class: "muted" }, j.timezone) : null),
      h("td", null, h("code", { title: j.command.join(" ") }, j.command.join(" ").slice(0, 48))),
      h("td", null, j.next_run ? h("time", { datetime: j.next_run, title: fullTime(j.next_run) }, until(j.next_run)) : "–"),
      h("td", null, j.last ? [h("span", { class: `pill ${JOB_TONE[j.last.result] || ""}` }, j.last.result), " ", timeTag(j.last.ts)] : h("span", { class: "muted" }, "never ran")),
      h("td", null, j.recent.failed || j.recent.missed || j.recent.skipped
        ? h("span", { class: "muted" }, [j.recent.failed && `${j.recent.failed} failed`, j.recent.missed && `${j.recent.missed} missed`, j.recent.skipped && `${j.recent.skipped} skipped`].filter(Boolean).join(", "))
        : h("span", { class: "muted" }, `${j.recent.ok} ok`)),
      h("td", null, canDeploy() ? h("button", { class: "btn ghost small", onclick: () => runNow(j) }, "Run now") : null)));
    box.replaceChildren(h("div", { class: "panel table-scroll", role: "region", tabindex: "0", "aria-label": "Scheduled jobs" }, h("table", { class: "table jobs-table" },
      h("thead", null, h("tr", null, ["Job", "Schedule", "Command", "Next run", "Last run", "Recently", ""].map((t) => h("th", null, t)))), h("tbody", null, rows))), detail);
    showHistory(mine[0]);
  }).catch((e) => box.replaceChildren(h("div", { class: "panel empty" }, `Jobs unavailable: ${e.message}`)));
  return box;
}
function canaryCard(a) {
  const box = h("div");
  api(`/api/canary?app=${a.app}`).then((d) => {
    const c = (d.canaries || []).find((x) => x.env === a.env);
    if (!c) return;
    const now = c.now || {};
    const tone = now.verdict === "regression" ? "bad" : now.verdict === "ok" ? "ok" : "";
    const act = (action) => {
      const input = h("input", { class: "input", style: "width:100%", spellcheck: "false", autocomplete: "off", "aria-label": `Type ${a.env} to confirm` });
      const ok = h("button", { class: `btn ${action === "abort" ? "danger" : "primary"}`, disabled: true }, action === "abort" ? "Retreat" : "Promote now");
      input.addEventListener("input", () => { ok.disabled = input.value !== a.env; });
      const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": action === "abort" ? "Retreat the canary" : "Promote the canary" },
        h("h3", null, action === "abort" ? `Send all of ${a.app}/${a.env} back to ${short(c.previous)}?` : `Give ${short(c.release)} all of ${a.app}/${a.env}'s traffic now?`),
        h("p", null, action === "abort" ? "The canary is removed and marked failed; the previous release keeps serving everyone."
          : "The remaining steps are skipped. The previous release is drained and stopped, as in a normal switch."),
        h("label", { class: "muted" }, "Type ", h("code", null, a.env), " to confirm"), input,
        h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), ok)));
      input.focus();
      ok.addEventListener("click", async () => {
        ok.disabled = true;
        try { await api("/api/canary", { method: "POST", body: JSON.stringify({ app: a.app, env: a.env, action, confirm: a.env }) });
          close(); toast("ok", action === "abort" ? "Canary retreated" : "Canary promoted", `${a.app} · ${a.env}`); refresh();
        } catch (e) { close(); toast("bad", "That did not work", e.hint || e.message); }
      });
    };
    const side = (s) => s && s.requests ? `${s.requests} req, ${((s.error_rate || 0) * 100).toFixed(2)}% 5xx, p95 ${s.p95_ms} ms` : "no requests yet";
    box.replaceChildren(h("div", { class: "panel canary-card", role: "status" },
      h("div", { class: "row", style: "padding:12px 14px;gap:10px;flex-wrap:wrap" },
        h("b", null, "Canary"), h("code", null, short(c.release)), h("span", null, `${c.weight}% of traffic`),
        h("span", { class: "muted" }, `step ${c.step + 1} of ${c.steps.length}, ${c.step_left} s left`),
        h("span", { class: "grow" }), h("span", { class: `pill ${tone}`, title: now.reason || "" }, now.verdict || "measuring"),
        canDeploy() ? h("button", { class: "btn small", onclick: () => act("promote") }, "Promote now") : null,
        canDeploy() ? h("button", { class: "btn ghost small", onclick: () => act("abort") }, "Retreat") : null),
      h("div", { class: "meter canary-meter", "aria-hidden": "true" }, h("i", { style: `width:${c.weight}%` })),
      h("p", { class: "muted", style: "padding:6px 14px 12px;margin:0" },
        `Canary: ${side(now.canary)}. Previous ${short(c.previous)}: ${side(now.stable)}. `,
        now.reason ? `${cap(now.reason)}.` : "", c.evidence.length ? ` Steps passed: ${c.evidence.map((e) => `${e.weight}%${e.thin ? " (thin evidence)" : ""}`).join(", ")}.` : "")));
  }).catch(() => {});
  return box;
}
function containersTable(st) {
  if (!st || !st.containers.length) return h("div", { class: "panel empty" }, "No running containers for the active release.");
  const lim = st.limit;
  return h("div", { class: "panel" }, h("table", { class: "table stack" }, h("thead", null, h("tr", null, ["Container", "Health", "Restarts", "Memory"].map((t) => h("th", null, t)))),
    h("tbody", null, st.containers.map((c) => h("tr", null, h("td", { "data-label": "Container" }, h("code", null, c.name)),
      h("td", { "data-label": "Health" }, h("span", null, h("span", { class: `pill ${health(c) === "healthy" ? "ok" : health(c) === "starting" ? "warn" : "bad"}` }, health(c)))),
      h("td", { "data-label": "Restarts" }, String(c.restarts)),
      h("td", { "data-label": "Memory" }, h("span", null, fmtBytes(c.memory), lim ? h("div", { class: "meter inline" }, h("i", { style: `width:${Math.min(100, 100 * c.memory / lim)}%` })) : null)))))));
}
function signalsPanel(a) {
  const box = h("div", { class: "panel" }, h("div", { style: "padding:16px" }, h("div", { class: "skeleton", style: "width:40%" })));
  api(`/api/signals?app=${a.app}&env=${a.env}&minutes=120`).then((d) => {
    const rels = Object.entries(d.releases);
    if (!rels.length) return box.replaceChildren(h("div", { class: "empty" }, h("h3", null, "No traffic observed"), h("div", null, "Signals come from the proxy's access log, per release. Send some requests and check back.")));
    const prev = d.previous && d.releases[d.previous];
    // change against the previous release, with its unit; the verdict pill says whether it matters, not the arrow's colour
    const delta = (cur, old, fmt) => (old == null || cur == null || fmt(Math.abs(cur - old)) === fmt(0)) ? null
      : h("span", { class: "delta", title: "Compared with the previous release" }, ` ${cur > old ? "+" : "−"}${fmt(Math.abs(cur - old))}`);
    const pp = (v) => `${(v * 100).toFixed(2)}\u00a0pp`, msx = (v) => `${Math.round(v)}\u00a0ms`;
    box.replaceChildren(h("div", { class: "row", style: "padding:12px 14px;border-bottom:1px solid var(--line)" }, h("b", null, "Golden signals by release"), h("span", { class: "muted" }, `last ${d.minutes} min`),
      h("span", { class: "grow" }), d.verdict ? h("span", { class: `pill ${d.verdict.verdict === "regression" ? "bad" : d.verdict.verdict === "ok" ? "ok" : ""}`, title: d.verdict.reason }, d.verdict.verdict) : null),
      h("table", { class: "table stack" }, h("thead", null, h("tr", null, ["Release", "Requests", "5xx rate", "p50", "p95", "p99"].map((t) => h("th", null, t)))),
        h("tbody", null, rels.map(([rid, s]) => h("tr", null, h("td", { "data-label": "Release" }, h("span", null, h("code", null, short(rid)), rid === d.current ? h("span", { class: "pill accent", style: "margin-left:6px" }, "live") : null)),
          h("td", { "data-label": "Requests" }, String(s.requests)), h("td", { "data-label": "5xx rate" }, h("span", null, `${((s.error_rate || 0) * 100).toFixed(2)}%`, rid === d.current && prev ? delta(s.error_rate, prev.error_rate, pp) : null)),
          h("td", { "data-label": "p50" }, `${s.p50_ms} ms`), h("td", { "data-label": "p95" }, h("span", null, `${s.p95_ms} ms`, rid === d.current && prev ? delta(s.p95_ms, prev.p95_ms, msx) : null)), h("td", { "data-label": "p99" }, `${s.p99_ms} ms`))))),
      d.verdict ? h("p", { class: "muted", style: "padding:0 14px 12px;margin:0" }, d.verdict.reason) : null);
  }).catch((e) => box.replaceChildren(h("div", { class: "empty" }, `Signals unavailable: ${e.message}`)));
  return box;
}
function logsPanel(a) {
  const box = h("div", { class: "logs", role: "log", tabindex: "0", "aria-label": "Logs", "aria-live": "off" });
  const filter = h("input", { class: "input grow", placeholder: "Filter lines…", value: S.logq, "aria-label": "Filter log lines" });
  const follow = h("button", { class: "btn", "aria-pressed": String(S.follow), onclick: () => { S.follow = !S.follow; follow.setAttribute("aria-pressed", String(S.follow)); follow.textContent = S.follow ? "Following" : "Paused"; } }, S.follow ? "Following" : "Paused");
  let lines = [], shown = [];
  const kind = (l) => /"level":\s*"(error|fatal)"|\berror\b|traceback|exception/i.test(l) ? "e" : /"level":\s*"warn|\bwarn/i.test(l) ? "w" : "";
  const count = h("output", { class: "results-count", "aria-live": "polite" });
  const level = filterField("Log level", S.loglevel, [["all", "All lines"], ["warn", "Warnings and errors"], ["error", "Errors only"]], (v) => { S.loglevel = v; draw(); });
  const copy = h("button", { class: "btn", title: "Copy the lines shown", onclick: async () => {
    try { await navigator.clipboard.writeText(shown.join("\n")); toast("ok", `Copied ${plural(shown.length, "line")}`); }
    catch { toast("bad", "Copy failed", "The browser refused clipboard access."); }
  } }, icon("copy"), "Copy");
  const save = h("button", { class: "btn", title: "Download the lines shown", onclick: () => {
    const url = URL.createObjectURL(new Blob([shown.join("\n") + "\n"], { type: "text/plain" }));
    const link = h("a", { href: url, download: `${a.app}-${a.env}-${new Date().toISOString().slice(0, 19).replace(/:/g, "")}.log` });
    document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  } }, icon("download"), "Download");
  const draw = () => {
    const q = S.logq.toLowerCase();
    shown = lines.filter((l) => (!q || l.toLowerCase().includes(q)) && (S.loglevel === "all" || (S.loglevel === "error" ? kind(l) === "e" : kind(l) !== "")));
    count.textContent = `${shown.length} of ${plural(lines.length, "line")}`;
    box.replaceChildren(...shown.map((l) => {
      const cls = kind(l);
      if (!q) return h("div", { class: cls }, l);
      const i = l.toLowerCase().indexOf(q); return h("div", { class: cls }, l.slice(0, i), h("mark", null, l.slice(i, i + q.length)), l.slice(i + q.length));
    }));
    if (!shown.length) box.append(h("div", { class: "muted" }, lines.length ? "No lines match these filters." : "No log lines yet."));
    if (S.follow) box.scrollTop = box.scrollHeight;
  };
  filter.addEventListener("input", () => { S.logq = filter.value; draw(); });
  const load = () => api(`/api/logs?app=${a.app}&env=${a.env}&n=400`).then((d) => { lines = d.lines; draw(); }).catch((e) => box.replaceChildren(h("div", { class: "e" }, `Logs unavailable: ${e.message}`)));
  load(); const t = setInterval(() => { if (!document.body.contains(box)) return clearInterval(t); if (S.follow && document.visibilityState === "visible") load(); }, 3000);
  return [h("div", { class: "row log-tools", style: "margin-bottom:10px" }, filter, level, follow, copy, save, count), box,
    h("p", { class: "muted" }, "Known secret values and token patterns are redacted before logs leave the host.")];
}
// Settings of the live release, read-only: what a visitor reaches, what the app is given, and the limits it runs in.
// Secret values never reach the console (they are sealed in Git and decrypted only into memory on the server).
function settingsPanel(a) {
  const rid = a.active?.release, sp = rid ? a.releases[rid] : null;
  if (!sp) return h("div", { class: "panel empty" }, "No live release, so nothing is configured yet.");
  const ec = sp.env_config || {}, meta = sp.meta || {};
  const out = new Map((a.outside || []).map((r) => [r.host, r]));
  const d = S.deploys?.apps.find((x) => x.app === a.app);
  const hostCell = (host) => {
    const href = host.startsWith("*.") ? null : safeWebHref("https://" + host);
    return href ? h("a", { href, target: "_blank", rel: "noopener noreferrer" }, host) : h("code", null, host);
  };
  const reach = (host) => {
    const r = out.get(host);
    if (!r) return h("span", { class: "muted" }, host.startsWith("*.") ? "wildcard: not checked" : ec.preview ? "private preview" : "not checked yet");
    return h("span", { class: `pill ${r.ok ? "ok" : "bad"}`, title: (r.problems || []).join("; ") || `checked ${ago(r.ts)}` }, r.ok ? "reachable" : "problem");
  };
  const domains = h("section", { class: "panel" }, h("div", { class: "row panel-head" }, h("b", null, "Domains"),
      h("span", { class: "muted" }, "checked from outside every 10 minutes")),
    (ec.hosts || []).length ? h("div", { class: "table-scroll", role: "region", tabindex: "0", "aria-label": "Domains" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["Hostname", "From outside", "Certificate", "Answer"].map((c) => h("th", null, c)))),
      h("tbody", null, ec.hosts.map((host) => {
        const r = out.get(host);
        return h("tr", null, h("td", null, hostCell(host)), h("td", null, reach(host)),
          h("td", null, r?.cert_days != null ? h("span", { class: r.cert_days < 14 ? "warn-text" : "" }, `${r.cert_days} days left`) : "–"),
          h("td", null, r ? `HTTP ${r.status ?? "–"}${r.ms != null ? ` · ${r.ms} ms` : ""}` : "–"));
      })))) : h("p", { class: "muted pad" }, "Private environment: no public hostname."));
  const vars = Object.entries(ec.variables || {});
  const bindings = Object.entries(meta.bindings || {});
  const config = h("section", { class: "panel" }, h("div", { class: "row panel-head" }, h("b", null, "What the app is given")),
    h("dl", { class: "kv" },
      h("dt", null, "Secrets"), h("dd", null, a.secrets_count != null ? `${plural(a.secrets_count, "sealed value")}` : "Sealed values",
        h("span", { class: "muted" }, " · encrypted in Git, decrypted only into memory on this server; names and values are never shown here")),
      h("dt", null, "Variables"), h("dd", null, vars.length ? vars.map(([k, v]) => h("div", null, h("code", null, k), " = ", h("code", null, v)))
        : h("span", { class: "muted" }, "None declared for this environment")),
      h("dt", null, "Services"), h("dd", null, bindings.length ? bindings.map(([k, b]) => h("div", null, h("code", null, k), ` → ${b.kind || "service"} ${b.service}`,
        b.database ? h("span", { class: "muted" }, ` · database ${b.database}`) : null)) : h("span", { class: "muted" }, "None connected")),
      h("dt", null, "Release identity"), h("dd", null, ["PAAS_APP", "PAAS_ENV", "PAAS_RELEASE"].map((n) => h("code", { style: "margin-right:6px" }, n)),
        h("span", { class: "muted" }, " set by the platform on every release"))));
  const runtime = h("section", { class: "panel" }, h("div", { class: "row panel-head" }, h("b", null, "How it runs")),
    h("dl", { class: "kv" },
      h("dt", null, "Limits"), h("dd", null, `${ec.memory || "–"} memory · ${ec.cpus ?? "–"} CPU · ${ec.pids ?? "–"} processes`),
      h("dt", null, "Health check"), h("dd", null, meta.health_path ? [h("code", null, `GET ${meta.health_path}`), ` on port ${meta.port}`] : "Container health check only"),
      h("dt", null, "Releases"), h("dd", null, ec.strategy === "blue-green" ? "Blue-green: the new release starts beside the live one and takes traffic only after its health check" : ec.strategy || "–",
        ec.drain_seconds != null ? h("span", { class: "muted" }, ` · ${ec.drain_seconds} s for open requests to finish`) : null),
      h("dt", null, "File system"), h("dd", null, ec.read_only ? "Read-only, with a private /tmp in memory" : "Writable"),
      h("dt", null, "Outbound network"), h("dd", null, ec.egress === "none" ? "Sealed: no route out" : "Open"),
      d ? [h("dt", null, "Source"), h("dd", null, ghLink(d, `/tree/${encodeURIComponent(d.branch || "")}`, [d.repo, d.branch].filter(Boolean).join(" · ")),
        h("span", { class: "muted" }, d.source === "server" ? " · built and tested on this server" : " · image from the registry",
          d.previews_on ? " · a private preview for each pull request" : ""))] : null));
  const editable = !ec.preview;
  const edit = editable ? h("div", { class: "settings-edit" },
    h("div", null, h("b", null, "Change these settings"),
      h("p", { class: "muted" }, "Memory, CPUs, host names, private and variables. Every change is a signed commit to ",
        h("code", null, `apps/${a.app}/paas.toml`), ", checked by the same validator as a deploy. Secrets stay in ",
        h("code", null, `secrets.${a.env}.env.age`), ".")),
    h("div", { class: "row" },
      h("button", { class: "btn", disabled: !isAdmin() || null, title: isAdmin() ? null : needAdmin,
        onclick: () => cloneEditor(a) }, icon("copy"), "Clone environment"),
      h("button", { class: "btn primary", disabled: !isAdmin() || null, title: isAdmin() ? null : needAdmin,
        onclick: () => settingsEditor(a) }, icon("pencil"), "Edit settings"))) : null;
  return h("div", { class: "settings" }, edit, domains, config, runtime);
}

// ------------------------------------------------------------------ settings editor (paas.toml, via the validator)
const SIZES = ["64m", "96m", "128m", "192m", "256m", "384m", "512m", "768m", "1g", "1536m", "2g", "3g", "4g"];
async function settingsEditor(a) {
  let cur;
  try { cur = await api(`/api/app/settings?${new URLSearchParams({ app: a.app, env: a.env })}`); }
  catch (e) { toast("bad", "Could not read the settings", e.hint || e.message); return; }
  const v = cur.settings, form = { ...v, variables: Object.entries(v.variables) };
  const mem = h("select", { class: "input", id: "set-mem" }, [...new Set([...SIZES, v.memory])].sort((x, y) => parseSize(x) - parseSize(y))
    .map((m) => h("option", { value: m, selected: m === v.memory || null }, m === v.memory ? `${m} (now)` : m)));
  const cpus = h("input", { class: "input", id: "set-cpu", type: "number", min: "0.05", step: "0.05", value: String(v.cpus), inputmode: "decimal" });
  const hosts = h("textarea", { class: "input", id: "set-hosts", rows: String(Math.max(2, v.hosts.length + 1)), spellcheck: "false" }, v.hosts.join("\n"));
  const priv = h("input", { type: "checkbox", id: "set-priv", checked: v.private || null });
  const rows = h("div", { class: "varrows" });
  const drawVars = () => rows.replaceChildren(...form.variables.map((pair, i) => {
    const k = h("input", { class: "input mono", value: pair[0], placeholder: "NAME", "aria-label": `Variable ${i + 1} name`, spellcheck: "false", autocapitalize: "characters" });
    const val = h("input", { class: "input mono", value: pair[1], placeholder: "value", "aria-label": `Variable ${i + 1} value`, spellcheck: "false" });
    k.addEventListener("input", () => { pair[0] = k.value.toUpperCase(); });
    val.addEventListener("input", () => { pair[1] = val.value; });
    return h("div", { class: "varrow" }, k, val, h("button", { class: "btn icon", "aria-label": `Remove ${pair[0] || "variable"}`, onclick: () => { form.variables.splice(i, 1); drawVars(); } }, icon("x")));
  }), h("button", { class: "btn ghost", onclick: () => { form.variables.push(["", ""]); drawVars(); rows.querySelector(".varrow:last-of-type input")?.focus(); } }, icon("plus"), "Add variable"));
  drawVars();
  const out = h("div", { class: "settings-review", "aria-live": "polite" });
  const review = h("button", { class: "btn primary" }, "Review change");
  const field = (id, label, hint, el) => h("div", { class: "field" }, h("label", { for: id }, label), el, hint ? h("small", { class: "why" }, hint) : null);
  const close = overlay(h("div", { class: "modal wide settings-modal", role: "dialog", "aria-label": `Settings of ${a.app} · ${a.env}` },
    h("h3", null, "Settings of ", h("span", { class: "mono" }, `${a.app} · ${a.env}`)),
    h("p", null, "Nothing changes until you apply the reviewed change. The app is redeployed with blue-green, so visitors are not cut off."),
    h("div", { class: "set-grid" }, field("set-mem", "Memory", "per container; the server's budget is checked", mem), field("set-cpu", "CPUs", "0.25 is a quarter of one core", cpus)),
    field("set-hosts", "Host names", `one per line; under ${cur.domains.join(", ")}`, hosts),
    h("label", { class: "check" }, priv, h("span", null, h("b", null, "Private"), h("small", { class: "muted" }, " · only a browser opened from Bridge reaches it"))),
    h("div", { class: "field" }, h("label", null, "Variables ", h("small", null, "plain settings, visible in Git; secrets do not belong here")), rows),
    out, h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), review)));
  const changes = () => ({ memory: mem.value, cpus: Number(cpus.value), hosts: hosts.value.split(/[\s,]+/).filter(Boolean), private: priv.checked,
    variables: Object.fromEntries(form.variables.filter(([k]) => k.trim()).map(([k, x]) => [k.trim(), x])) });
  for (const el of [mem, cpus, hosts, priv]) el.addEventListener("input", () => out.replaceChildren());
  review.addEventListener("click", async () => {
    review.disabled = true; out.replaceChildren(h("div", { class: "skeleton" }));
    let p;
    try { p = await api("/api/app/settings/propose", { method: "POST", body: JSON.stringify({ app: a.app, env: a.env, changes: changes() }) }); }
    catch (e) { out.replaceChildren(h("div", { class: "igerr" }, icon("alert"), e.hint || e.message)); review.disabled = false; return; }
    review.disabled = false;
    if (p.nothing) { out.replaceChildren(h("div", { class: "okline" }, icon("check"), "These are the current settings: nothing to change.")); return; }
    const sev = { high: "bad", medium: "warn", info: "info" };
    const parts = [h("h4", null, "The change")];
    if (!p.validation.ok) parts.push(h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, "The validator refuses this"), h("ul", null, p.validation.errors.map((e) => h("li", null, e))))));
    for (const r of p.risks) parts.push(h("div", { class: `riskline ${sev[r.level] || ""}` }, icon(r.level === "info" ? "info" : "alert"), r.text));
    if (p.capacity) parts.push(h("p", { class: "muted" }, `Memory: ${fmtBytes(p.capacity.before)} → ${fmtBytes(p.capacity.after)} for this environment; at most ${fmtBytes(p.capacity.peak)} of the ${fmtBytes(p.capacity.budget)} budget while the new release starts.`));
    parts.push(diffView(p.diff));
    if (p.mode === "local-commit") {
      const apply = h("button", { class: "btn primary", disabled: !p.validation.ok || (p.capacity && !p.capacity.fits) || null }, icon("rocket"), "Apply and deploy");
      apply.addEventListener("click", async () => {
        apply.disabled = true; apply.textContent = "Committing…";
        try {
          const r = await api("/api/app/settings/apply", { method: "POST", body: JSON.stringify({ app: a.app, env: a.env, changes: changes(), base: p.base }) });
          close(); toast("ok", "Settings committed", `${short(r.commit)} · reconcile deploys it now`); followSettings(r);
        } catch (e) { apply.disabled = false; apply.textContent = "Apply and deploy"; out.prepend(h("div", { class: "igerr" }, icon("alert"), e.hint || e.message)); }
      });
      parts.push(h("div", { class: "actions" }, apply));
    } else {
      const copy = h("button", { class: "btn" }, icon("copy"), `Copy paas.toml`);
      copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(p.content); toast("ok", "Copied", p.file); } catch { toast("bad", "Copy failed", "Select the text in the diff instead"); } });
      parts.push(h("div", { class: "aside" }, icon("shield"), h("div", null, h("b", null, "This server does not sign changes itself"),
        h("p", null, "Replace ", h("code", null, p.file), " in your state repository with this version and sign the commit", p.mode === "pull-request" ? " (a pull request you review)" : "", ". Reconcile verifies the signature and deploys it."), copy)));
    }
    out.replaceChildren(...parts);
    out.scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
}
// ------------------------------------------------------------------ clone an environment (a new [env.<name>])
async function cloneEditor(a) {
  const name = h("input", { class: "input mono", id: "cl-name", value: a.env === "staging" ? "qa" : "staging", maxlength: "16", spellcheck: "false", autocapitalize: "off" });
  const hosts = h("textarea", { class: "input", id: "cl-hosts", rows: "2", spellcheck: "false", placeholder: "leave empty for the default name" });
  const priv = h("input", { type: "checkbox", id: "cl-priv", checked: true });
  const data = h("input", { type: "checkbox", id: "cl-data" });
  const secrets = h("input", { type: "checkbox", id: "cl-sec" });
  const out = h("div", { class: "settings-review", "aria-live": "polite" });
  const review = h("button", { class: "btn primary" }, "Review clone");
  const field = (id, label, hint, el) => h("div", { class: "field" }, h("label", { for: id }, label), el, hint ? h("small", { class: "why" }, hint) : null);
  const check = (el, title, hint) => h("label", { class: "check" }, el, h("span", null, h("b", null, title), h("small", { class: "muted" }, ` · ${hint}`)));
  const close = overlay(h("div", { class: "modal wide settings-modal", role: "dialog", "aria-label": `Clone ${a.app} · ${a.env}` },
    h("h3", null, "Clone ", h("span", { class: "mono" }, `${a.app} · ${a.env}`)),
    h("p", null, "A new environment with the same settings, limits and services. Its databases and roles are its own; nothing in ", h("b", null, a.env), " changes."),
    field("cl-name", "Name of the new environment", "lowercase letters and digits, such as staging or qa", name),
    field("cl-hosts", "Host names", "one per line; empty: <app>-<name> under the platform domain", hosts),
    check(priv, "Private", "only a browser opened from Bridge reaches it"),
    check(data, "Copy the data", `databases and volumes start as copies of ${a.env}'s; database schedules in the copy stay off`),
    check(secrets, "Copy the secrets", `the same sealed values as ${a.env}: keys act on the same accounts`),
    out, h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), review)));
  const body = () => ({ app: a.app, from: a.env, env: name.value.trim().toLowerCase(), private: priv.checked, data: data.checked,
    secrets: secrets.checked ? "copy" : "none", ...(hosts.value.trim() ? { hosts: hosts.value.split(/[\s,]+/).filter(Boolean) } : {}) });
  for (const el of [name, hosts, priv, data, secrets]) el.addEventListener("input", () => out.replaceChildren());
  review.addEventListener("click", async () => {
    review.disabled = true; out.replaceChildren(h("div", { class: "skeleton" }));
    let p;
    try { p = await api("/api/env/clone/propose", { method: "POST", body: JSON.stringify(body()) }); }
    catch (e) { out.replaceChildren(h("div", { class: "igerr" }, icon("alert"), e.hint || e.message)); review.disabled = false; return; }
    review.disabled = false;
    const sev = { high: "bad", medium: "warn", info: "info" };
    const parts = [h("h4", null, `The new environment: ${p.env}`), h("p", { class: "muted" }, (p.hosts.length ? p.hosts.join(", ") : "no host name") + (p.private ? " · private" : " · public"))];
    if (!p.validation.ok) parts.push(h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, "The validator refuses this"), h("ul", null, p.validation.errors.map((e) => h("li", null, e))))));
    for (const r of p.risks) parts.push(h("div", { class: `riskline ${sev[r.level] || ""}` }, icon(r.level === "info" ? "info" : "alert"), r.text));
    const moved = [...Object.entries(p.sizes.volumes).map(([k, v]) => `volume ${k} ${fmtBytes(v)}`), ...Object.entries(p.sizes.databases).map(([k, v]) => `${k} ${fmtBytes(v)}`)];
    if (moved.length) parts.push(h("p", { class: "muted" }, `Copied on its first release: ${moved.join(" · ")}`));
    if (p.capacity) parts.push(h("p", { class: "muted" }, `Memory: ${fmtBytes(p.capacity.after)} more, ${fmtBytes(p.capacity.peak)} of the ${fmtBytes(p.capacity.budget)} budget in use after it starts.`));
    parts.push(diffView(p.diff));
    if (p.mode === "local-commit") {
      const apply = h("button", { class: "btn primary", disabled: !p.validation.ok || (p.capacity && !p.capacity.fits) || null }, icon("rocket"), "Create and deploy");
      apply.addEventListener("click", async () => {
        apply.disabled = true; apply.textContent = "Committing…";
        try {
          const r = await api("/api/env/clone/apply", { method: "POST", body: JSON.stringify({ ...body(), base: p.base }) });
          close(); toast("ok", `${r.app} · ${r.env} created`, `${short(r.commit)} · reconcile deploys it now`); followSettings(r);
        } catch (e) { apply.disabled = false; apply.textContent = "Create and deploy"; out.prepend(h("div", { class: "igerr" }, icon("alert"), e.hint || e.message)); }
      });
      parts.push(h("div", { class: "actions" }, apply));
    } else {
      parts.push(h("div", { class: "aside" }, icon("shield"), h("div", null, h("b", null, "This server does not sign changes itself"),
        h("p", null, "Commit ", p.files.map((x, i) => [i ? ", " : "", h("code", null, x)]), " to your state repository and sign the commit. ",
          h("code", null, `pctl env clone ${p.app} ${p.from} ${p.env}${p.data ? " --data" : ""}${p.secrets === "copy" ? " --secrets copy" : ""}`), " prints the same change."))));
    }
    out.replaceChildren(...parts);
    out.scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
}
function diffView(text) {
  const lines = text.split("\n").filter((l) => l && !l.startsWith("---") && !l.startsWith("+++"));
  return h("pre", { class: "diffview", tabindex: "0", "aria-label": "Changes to paas.toml" }, lines.map((l) =>
    h("span", { class: l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : l.startsWith("@@") ? "hunk" : "" }, l + "\n")));
}
async function followSettings(r) {
  const until = Date.now() + 10 * 60 * 1000;
  while (Date.now() < until) {
    await new Promise((ok) => setTimeout(ok, 2000));
    let pr;
    try { pr = await api(`/api/onboarding/progress?${new URLSearchParams({ app: r.app, env: r.env, commit: r.commit, unit: r.unit, since: r.since })}`); }
    catch { continue; }
    if (pr.pending) { toast("info", `${r.app} · ${r.env} waits for approval`, "Open the app page to approve the new release"); refresh(); return; }
    if (pr.done) { toast(pr.diagnosis ? "bad" : "ok", pr.diagnosis ? "The change did not go live" : "Settings are live", pr.diagnosis ? pr.diagnosis.title : `${r.app} · ${r.env} serves the new release`); refresh(); return; }
  }
}

function viewApp() {
  const [, app, env] = S.route, a = S.app;
  const crumbs = crumb(h("a", { href: "#/apps" }, "Applications"), h("b", null, app), h("span", null, env));
  if (!a || a.app !== app || a.env !== env) {
    return { crumbs, body: [viewHeading(app, env), snapshotMessage(S.pageError ? "This environment could not be loaded." : "Loading environment…", !!S.pageError)] };
  }

  const rels = releaseList(a);
  if (!S.sel.length && a.active) S.sel = [a.active.release];
  const selected = rels.find((r) => r.rid === S.sel.at(-1));
  const memoryLimit = a.active && a.releases[a.active.release]?.env_config?.memory;
  const st = a.status ? { ...a.status, limit: memoryLimit ? parseSize(memoryLimit) : null } : null;
  const environments = S.data?.apps.find((x) => x.name === app)?.envs || [];
  const envTabs = h("div", { class: "row environment-switch" }, environments.map((e) =>
    h("a", { class: "env-chip", href: appHref(app, e.env, S.tab), "aria-current": e.env === env ? "page" : null },
      h("i", { class: `dot ${envState(e)}`, "aria-hidden": "true" }), e.env)));
  const hosts = st?.hosts || [];

  const tabBar = h("div", { class: "tabs", role: "tablist", "aria-label": "Environment views" },
    APP_TABS.map((tab, i) => h("button", { id: `tab-${tab}`, role: "tab", tabindex: S.tab === tab ? "0" : "-1",
      "aria-controls": "environment-view", "aria-selected": String(S.tab === tab), onclick: () => go(appHref(app, env, tab)),
      onkeydown: (e) => {
        if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
        e.preventDefault();
        const next = e.key === "Home" ? 0 : e.key === "End" ? APP_TABS.length - 1
          : (i + APP_TABS.length + (e.key === "ArrowRight" ? 1 : -1)) % APP_TABS.length;
        go(appHref(app, env, APP_TABS[next]));
      } }, TAB_LABEL[tab] || cap(tab))));

  let tabBody;
  const compare = S.tab === "history" && S.sel.length === 2 ? [h("h2", null, "Comparison"), h("div", null)] : null;
  if (S.tab === "signals") tabBody = signalsPanel(a);
  else if (S.tab === "logs") tabBody = logsPanel(a);
  else if (S.tab === "history") tabBody = h("div", null, h("div", { class: "panel" }, rail(rels)),
    h("div", { class: "release-details" }, releaseDetails(selected, a)), compare,
    h("h2", null, "Every deploy and rollback"), h("div", { class: "panel" }, attempts(a.history)));
  else if (S.tab === "jobs") tabBody = jobsPanel(a);
  else if (S.tab === "settings") tabBody = settingsPanel(a);
  else tabBody = h("div", null, canaryCard(a), appPulse(a), liveCard(a) || h("div", { class: "panel empty" }, "Nothing is deployed to this environment yet."),
    resourcePanel(`${app}/${env}`, "Resources"), h("h2", null, "Containers"), containersTable(st));

  const website = hosts.length ? safeWebHref("https://" + hosts[0]) : null;
  // a private environment (private = true) is served only to a browser holding its pass: Open asks for the link
  const privateEnv = !!(a.active && a.releases[a.active.release]?.env_config?.private);
  const action = website && privateEnv
    ? h("button", { class: "btn", title: "Private: only browsers opened from here can reach it",
      onclick: (ev) => openPreview({ app }, { env }, ev.currentTarget) }, icon("lock"), "Open private app", icon("chev"))
    : website ? h("a", { class: "btn", href: website, target: "_blank", rel: "noopener noreferrer" }, "Open app", icon("chev")) : null;
  const here = environments.find((e) => e.env === env);
  const meta = h("p", { class: "environment-meta" },
    a.active ? h("span", { class: "live-now" }, h("i", { class: `dot ${here ? envState(here) : "ok"}`, "aria-hidden": "true" }),
      "Live ", h("code", null, short(a.active.release)), " since ", timeTag(a.active.since)) : h("span", { class: "live-now" }, "Not deployed"),
    hosts.length ? hosts.map((x) => h("span", null, x)) : h("span", null, "Private environment"));
  const body = [viewHeading(app, null, action), h("div", { class: "app-mast" }, envTabs, meta),
    S.pageError ? h("p", { class: "banner bad", role: "alert" }, "Environment refresh failed. " + errText(S.pageError)) : null,
    tabBar,
    h("section", { id: "environment-view", class: "environment-view", role: "tabpanel", "aria-labelledby": `tab-${S.tab}` }, tabBody)];
  if (compare) diffPanel(a, S.sel[0], S.sel[1]).then((panel) => compare[1].replaceWith(panel));
  return { crumbs, body };
}
const serious = (f) => ["critical", "high", "medium"].includes(f.severity);
const parseSize = (s) => { const m = /^([\d.]+)\s*([kmg]?)/i.exec(String(s)); if (!m) return null; return parseFloat(m[1]) * ({ "": 1, k: 1024, m: 1048576, g: 1073741824 })[m[2].toLowerCase()]; };

// ------------------------------------------------------------------ activity / doctor / platform
const ACTIVITY_GROUPS = {
  all: ["All", () => true],
  deploys: ["Deployments", (e) => /^(?:deploy|autodeploy|build)\./.test(e.event)],
  failures: ["Failures", (e) => /fail|violation|giveup|rejected/.test(e.event)],
  rollbacks: ["Rollbacks", (e) => e.event.startsWith("rollback") || (e.reason || "").startsWith("rollback")],
  security: ["Security", (e) => e.event.startsWith("audit")],
  backups: ["Backups", (e) => e.event.startsWith("backup")],
  access: ["Access", (e) => /^(?:console|action)\./.test(e.event)],
};

// the last 24 hours as one strip of hourly columns, each split by what happened, so a busy or a bad hour stands out
const DENSITY = [["failures", "Failures", "bad"], ["rollbacks", "Rollbacks", "warn"], ["deploys", "Deployments", "ok"], ["other", "Other", "idle"]];
function activityDensity(entries) {
  const now = Date.now(), hour = 3600e3, start = now - 24 * hour;
  const kind = (e) => ACTIVITY_GROUPS.failures[1](e) ? "failures" : ACTIVITY_GROUPS.rollbacks[1](e) ? "rollbacks"
    : ACTIVITY_GROUPS.deploys[1](e) ? "deploys" : "other";
  const cols = Array.from({ length: 24 }, () => ({ failures: 0, rollbacks: 0, deploys: 0, other: 0 }));
  const totals = { failures: 0, rollbacks: 0, deploys: 0, other: 0 };
  for (const e of entries) {
    const t = Date.parse(e.ts);
    if (!(t >= start) || ACCESS.has(e.event)) continue;
    const k = kind(e), i = Math.min(23, Math.floor((t - start) / hour));
    cols[i][k]++; totals[k]++;
  }
  const max = Math.max(1, ...cols.map((c) => c.failures + c.rollbacks + c.deploys + c.other));
  if (!Object.values(totals).some(Boolean)) return null;
  return h("section", { class: "panel density", "aria-label": "Events in the last 24 hours" },
    h("div", { class: "density-head" }, h("b", null, "Last 24 hours"),
      h("div", { class: "density-key" }, DENSITY.map(([k, label, tone]) => h("span", { class: totals[k] ? "" : "zero" },
        h("i", { class: `dk ${tone}`, "aria-hidden": "true" }), `${label} `, h("b", null, totals[k]))))),
    h("div", { class: "density-cols" }, cols.map((c, i) => {
      const at = new Date(start + i * hour), sum = c.failures + c.rollbacks + c.deploys + c.other;
      return h("div", { class: "dcol", title: `${String(at.getHours()).padStart(2, "0")}:00 · ${plural(sum, "event")}` },
        DENSITY.map(([k, , tone]) => c[k] ? h("i", { class: tone, style: `height:${(100 * c[k] / max).toFixed(1)}%` }) : null));
    })),
    h("div", { class: "density-axis", "aria-hidden": "true" }, h("span", null, "24 h ago"), h("span", null, "12 h ago"), h("span", null, "now")));
}
function viewActivity() {
  const d = S.activity || S.data;
  if (!d) return [viewHeading("Activity"), snapshotMessage(S.pageError ? "Activity could not be loaded." : "Loading activity…", !!S.pageError)];
  const entries = d.events || [];
  const group = S.filter;
  const list = h("div", { class: "panel activity-results" });
  const result = h("output", { class: "results-count", "aria-live": "polite" });
  const search = h("input", { type: "search", class: "input", value: S.activityQuery, placeholder: "App, environment or event",
    "aria-label": "Search activity", oninput: () => { S.activityQuery = search.value; draw(); } });
  function draw() {
    const needle = S.activityQuery.trim().toLowerCase();
    const matches = entries.filter(ACTIVITY_GROUPS[group][1])
      .filter((e) => !needle || [e.event, e.app, e.env, e.reason, evText(e)].join(" ").toLowerCase().includes(needle));
    result.textContent = plural(matches.filter((e) => group === "access" || !ACCESS.has(e.event)).length, "event");
    list.replaceChildren(timeline(matches, 200, group === "access"));
  }
  draw();
  const chips = h("div", { class: "chips", role: "group", "aria-label": "Filter activity" },
    Object.entries(ACTIVITY_GROUPS).map(([key, [label]]) => h("button", { "aria-pressed": String(group === key),
      onclick: () => go(key === "all" ? "#/activity" : `#/activity/${key}`) }, label)));
  return [viewHeading("Activity", "Latest deployment, backup and access events"), activityDensity(entries), chips,
    h("div", { class: "filter-bar" }, h("div", { class: "filter-search" }, icon("search"), search), result),
    S.pageError ? h("p", { class: "banner bad", role: "status" }, "Showing previously loaded events. " + errText(S.pageError)) : null,
    list];
}
// ------------------------------------------------------------------ deployments (push-to-deploy)
const DSTATE = {
  "waiting-for-build": ["Waiting for build", "idle", "Waiting for a build artifact"], "waiting-for-ci": ["Waiting for CI", "run", "The image is here; CI has to pass first"],
  building: ["Building", "run", "Building this commit on this server, in a throwaway VM"],
  "building-container": ["Building", "run", "Building this commit on this server, in a throwaway hardened container"],
  "build-failed": ["Build failed", "bad", "The build did not finish: read its log, then push a fix or retry"],
  "ci-failed": ["CI failed", "bad", "CI did not pass on this commit: re-run it or push a fix"],
  deploying: ["Deploying", "run", "Rolling out, environment by environment"], "awaiting-approval": ["Needs approval", "warn", "Production waits for your approval"],
  live: ["Delivered", "ok", "Delivery completed"], failed: ["Failed", "bad", "Stopped at a failing step"],
  queued: ["Queued", "idle", ""], error: ["Error", "bad", ""], "config-error": ["Config error", "bad", ""],
};
const dstate = (s, a) => s === "waiting-for-build" && a && a.source === "server"
  ? ["Queued", "run", "Queued for a build on this server"]
  : s === "building" && a && a.build_isolation === "container" ? DSTATE["building-container"]
  : DSTATE[s] || [s || "Unknown", "idle", ""];
// An app that never delivered an image (CI builds) is waiting for its first build, not building: no pulse until one
// arrives. A server build is queued by the host itself, so it is always on its way.
const firstBuild = (a) => a.state === "waiting-for-build" && a.source !== "server" && !a.last_upload &&
  !Object.values(a.envs || {}).some((env) => env.active);
// config_only: the live release runs the delivered image with other configuration (a secret, a variable or resources
// changed in the state repository): the code delivered is what serves, so this is not drift to act on
const matchesRelease = (env) => env.active !== null &&
  (!env.release || env.active === undefined || env.active.release === env.release || !!env.config_only);
const configOnlyEnv = (a) => (a.envs_order || Object.keys(a.envs || {})).find((env) => a.envs?.[env]?.config_only && a.envs[env].active);
const liveChanged = (a) => a.state === "live" &&
  Object.values(a.envs || {}).some((env) => env.state === "live" && !matchesRelease(env));
function pill(state, a) {
  const [label, kind] = a.error ? ["Check failed", "bad"]
    : a.warning ? [state === "waiting-for-ci" ? "Checks delayed" : "Build delayed", "warn"]
      : state === "live" && Object.values(a.envs || {}).some((env) => env.pending) ? ["Needs approval", "warn"]
        : liveChanged(a) ? ["Environment changed", "warn"]
          : firstBuild(a) ? ["Waiting for first build", "idle"] : dstate(state, a);
  return h("span", { class: `dpill ${kind}` }, h("i", { class: `dot ${kind === "run" ? "pulse" : ""}` }), label);
}
const deployHref = (app) => `#/deployments${app ? "/" + encodeURIComponent(app) : ""}`;

function deployCategory(app) {
  if (app.error || app.warning || liveChanged(app) || ["build-failed", "ci-failed", "failed", "error", "config-error", "awaiting-approval"].includes(app.state) ||
      Object.values(app.envs || {}).some((env) => env.pending || ["failed", "awaiting-approval"].includes(env.state))) return "attention";
  if (app.state === "live") return "live";
  return firstBuild(app) ? "queued" : ["building", "deploying", "waiting-for-build", "waiting-for-ci"].includes(app.state) ? "progress" : "queued";
}
function deployPriority(a) {
  return ["attention", "progress", "queued", "live"].indexOf(deployCategory(a));
}

function safeWebHref(value) {
  try {
    const url = new URL(value);
    return ["https:", "http:"].includes(url.protocol) && !url.username && !url.password ? url.href : null;
  } catch { return null; }
}

// a commit or a branch on the repository's own host: GitHub, GitLab, Gitea/Forgejo and Bitbucket name them differently
const FORGE_PATH = { gitlab: (p) => "/-" + p, gitea: (p) => p.replace(/^\/tree\//, "/src/branch/"),
  bitbucket: (p) => p.replace(/^\/commit\//, "/commits/").replace(/^\/tree\//, "/src/") };
function ghLink(row, path, text, cls) {
  const web = row?.web || (/^[\w.-]+\/[\w.-]+$/.test(row?.repo || "") ? `https://github.com/${row.repo}` : "");
  const href = safeWebHref(web) && web + (FORGE_PATH[row?.forge] || ((x) => x))(path);
  if (!href || row?.forge === "git") return h("span", { class: cls }, text);
  return h("a", { href, target: "_blank", rel: "noopener noreferrer", class: cls || "" }, text);
}

function pipeline(a) {
  const st = a.state, order = a.envs_order || Object.keys(a.envs || {});
  const built = ["waiting-for-ci", "ci-failed", "deploying", "awaiting-approval", "live", "failed"].includes(st);
  const ciOk = built && st !== "waiting-for-ci" && st !== "ci-failed";
  const where = a.source === "server" ? (a.build_isolation === "container" ? "VPS builder, container" : "VPS builder") : "External build";
  const steps = [{ name: "Build", sub: built ? (a.digest ? short(a.digest.replace("sha256:", "")) : "Image verified") : st === "build-failed" ? "Failed" : where,
    state: built ? "done" : ["waiting-for-build", "building"].includes(st) && !firstBuild(a) ? "active" : st === "build-failed" ? "fail" : "idle" }];
  if (a.require_ci) steps.push({ name: "GitHub checks", sub: ciOk ? "Passed" : st === "ci-failed" ? "Failed" : built ? "Waiting" : "Pending build",
    state: ciOk ? "done" : st === "ci-failed" ? "fail" : built ? "active" : "idle" });
  for (const env of order) {
    const row = (a.envs || {})[env] || {}, state = row.state || "queued";
    const candidateLive = state === "live" && ciOk && !row.pending && matchesRelease(row);
    const url = candidateLive ? safeWebHref(row.url) : null;
    const label = row.pending ? "Needs approval" : candidateLive ? url ? new URL(url).hostname : "Live"
      : state === "live" ? row.active === null ? "No active release" : "Different release serving" : dstate(state, a)[0];
    const serving = !candidateLive && row.active?.release ? `${short(row.active.release)} serving` : "";
    steps.push({ name: env, sub: label, url, serving,
      state: row.pending || state === "awaiting-approval" ? "wait" : candidateLive ? "done" : state === "deploying" ? "active" : state === "failed" ? "fail" : "idle" });
  }
  return h("ol", { class: "pipe", "aria-label": `Pipeline of ${a.app}` }, steps.map((step) => h("li", { class: `step ${step.state}` },
    h("span", { class: "node", "aria-hidden": "true" }, step.state === "done" ? icon("check") : step.state === "fail" ? icon("x") : step.state === "wait" ? icon("alert") : null),
    h("b", null, step.name), step.url ? h("a", { href: step.url, target: "_blank", rel: "noopener noreferrer", class: "muted" }, step.sub)
      : h("small", { class: "muted" }, step.sub), step.serving ? h("small", { class: "serving" }, step.serving) : null)));
}

function approvalBox(a, env, e) {
  const canApprove = S.role === "admin" || S.role === "deploy";
  const target = a.app + "/" + env;
  const release = e.pending.release;
  const details = (e.pending.reasons || []).join(" · ") || "Held by the deployment risk gate.";
  const approve = h("button", { class: "btn primary", onclick: () =>
    confirmTyped("Approve release", `Release ${short(release)} for ${target}. ${details}`, target, "Approve release", async () => {
      const current = S.deploys?.apps.find((app) => app.app === a.app)?.envs?.[env]?.pending?.release;
      if (current !== release) { toast("bad", "The pending release changed", "Refresh deployments and review the current release."); return; }
      approve.disabled = true;
      try {
        await api("/api/approve", { method: "POST", body: JSON.stringify({ app: a.app, env, release }) });
        toast("ok", `Approved ${target}`, "The delivery job will continue on its next run.");
        S.deploysAt = 0;
        refresh();
      } catch (error) {
        approve.disabled = false;
        toast("bad", "Approval failed", error.hint || error.message);
      }
    }) }, icon("check"), "Review approval");
  return h("div", { class: "approve" }, icon("shield"),
    h("div", { class: "grow" }, h("b", null, `${env} needs approval`), h("p", null, details), h("small", { class: "muted mono" }, `Release ${short(release)}`)),
    canApprove ? approve : h("span", { class: "muted" }, "Deploy or admin access required"));
}

function deployHistory(a) {
  const rows = [];
  for (const env of a.envs_order || Object.keys(a.envs || {})) for (const x of a.envs?.[env]?.history || []) rows.push({ env, ...x });
  rows.sort((p, q) => (q.ts || "").localeCompare(p.ts || ""));
  if (!rows.length) return h("p", { class: "muted" }, "No deploys yet.");
  return h("table", { class: "dtable" }, h("thead", null, h("tr", null, ["When", "Env", "Result", "Source", "Time", "Risk"].map((c) => h("th", null, c)))),
    h("tbody", null, rows.slice(0, 10).map((x) => {
      const src = (x.source || "").startsWith("git:") ? x.source.slice(4) : null, sha = appCommit(x.source);
      const k = x.result === "active" ? "ok" : x.result === "failed" ? "bad" : x.result === "blocked" ? "warn" : "idle";
      return h("tr", null, h("td", { title: x.ts }, ago(x.ts)), h("td", null, x.env), h("td", null, h("span", { class: `dpill ${k}` }, x.result === "active" ? "live" : x.result || "–")),
        h("td", { class: "mono" }, sha ? ghLink(a, `/commit/${sha}`, `${a.branch || "commit"} ${short(sha)}`)
          : src ? h("span", null, "state ", short(src)) : (x.source || "").startsWith("rollback:") ? "rollback" : x.source || "–"), h("td", null, x.seconds != null ? secs(x.seconds) : "–"), h("td", null, x.risk || "–"));
    })));
}
// The log of the app's latest build on this server, fetched when opened and followed while the build runs.
const buildLogViews = new Map();

function buildLog(app) {
  const existing = buildLogViews.get(app.app);
  if (existing) { existing.update(app); return existing.details; }

  let state = app, timer, reading = false;
  const box = h("pre", { class: "code blog", tabindex: "0", "aria-label": "Build log" }, "Waiting for log…");
  const meta = h("p", { class: "muted build-meta", role: "status" });
  const queued = (a) => ["building", "waiting-for-build", "queued"].includes(a.state);
  const identity = (a) => [a.state, a.commit, a.last_build?.sha].join("/");
  async function load() {
    clearTimeout(timer);
    if (!details.isConnected || !details.open || reading) return;
    if (document.visibilityState !== "visible") { timer = setTimeout(load, 3000); return; }
    reading = true;
    const snapshot = state;
    const sha = queued(snapshot) ? "" : snapshot.last_build?.sha || "";
    let keepFollowing = queued(snapshot);
    try {
      const res = await api(`/api/build-log?app=${encodeURIComponent(snapshot.app)}${sha ? "&sha=" + encodeURIComponent(sha) : ""}`);
      if (!details.isConnected || !details.open || !S.token) return;
      const build = res.build;
      keepFollowing ||= !!res.running;
      meta.textContent = res.running ? "Build running · following log" : build
        ? `${queued(state) ? "Latest available log · " : ""}${short(build.sha)} · ${build.state}${build.seconds == null ? "" : " · " + secs(build.seconds)}${build.isolation === "container" ? " · in a container" : ""}${build.recipe ? ` · ${build.recipe.label} recipe` : ""}`
        : queued(state) ? "Waiting for the build to start" : "No build recorded";
      const log = res.log || "No log lines available.";
      if (box.textContent !== log) {
        const scroll = box.scrollTop;
        const stick = scroll + box.clientHeight >= box.scrollHeight - 24;
        box.textContent = log;
        box.scrollTop = stick ? box.scrollHeight : scroll;
      }
    } catch (error) {
      if (details.open && details.isConnected) meta.textContent = "Log unavailable · " + (error.hint || error.message);
    } finally {
      reading = false;
      if (details.open && details.isConnected && S.token && (keepFollowing || identity(snapshot) !== identity(state))) timer = setTimeout(load, 3000);
    }
  }
  const details = h("details", { class: "dmore", ontoggle: () => { if (details.open) load(); else clearTimeout(timer); } },
    h("summary", null, "Build log"), meta, box);
  if (app.state === "build-failed") details.open = true;
  buildLogViews.set(app.app, { details, update(next) {
    const changed = identity(state) !== identity(next);
    const attached = details.isConnected;
    const scroll = box.scrollTop;
    state = next;
    if (!details.open) return;
    // Moving the open log to the refreshed card can reset its scroll position.
    queueMicrotask(() => {
      if (attached) box.scrollTop = scroll;
      if (changed || !attached) load();
    });
  } });
  return details;
}

// Pull request previews: each open pull request's own private copy of the app, which the edge serves only to a browser
// holding that preview's pass. Open asks the server for the preview's link (deploy access), then loads it in a new
// tab that cannot reach back into Bridge (no opener).
const PSTATE = {
  live: ["Live", "ok"], deploying: ["Deploying", "run"], building: ["Building", "run"], "waiting-for-build": ["Queued", "run"],
  new: ["Queued", "run"], "build-failed": ["Build failed", "bad"], failed: ["Failed", "bad"], error: ["Error", "bad"],
  expired: ["Expired", "idle"], waiting: ["Waiting", "idle"], removing: ["Removing", "warn"],
};
async function openPreview(a, p, button) {
  const tab = window.open("", "_blank");               // opened in the click itself, so no pop-up blocker stops it
  if (tab) tab.opener = null;
  button.disabled = true;
  try {
    const { link } = await api("/api/preview-link", { method: "POST", body: JSON.stringify({ app: a.app, env: p.env }) });
    const href = safeWebHref(link);
    if (!href || !href.startsWith("https://")) throw new Error("The server returned no usable link.");
    if (tab) tab.location.replace(href);
    else toast("info", "Pop-up blocked", "Allow pop-ups for Bridge, then press Open again.");
  } catch (error) {
    if (tab) tab.close();
    toast("bad", "Not opened", error.hint || error.message);
  } finally { button.disabled = false; }
}
function previewList(a) {
  const list = a.previews || [];
  if (!a.previews_on && !list.length) return null;
  const live = list.filter((p) => p.state === "live").length;
  const rows = list.map((p) => {
    const [label, kind] = PSTATE[p.state] || [p.state || "Unknown", "idle"];
    const pr = safeWebHref(p.url);
    return h("li", { class: "preview-row" },
      h("div", { class: "grow" },
        h("div", { class: "preview-title" },
          pr ? h("a", { href: pr, target: "_blank", rel: "noopener noreferrer", class: "mono" }, "#" + p.pr) : h("span", { class: "mono" }, "#" + p.pr),
          h("span", { class: "subject" }, p.subject || "Pull request")),
        h("div", { class: "muted preview-meta" },
          h("span", { class: `dpill ${kind}` }, h("i", { class: `dot ${kind === "run" ? "pulse" : ""}` }), label),
          p.commit ? ghLink(a, `/commit/${encodeURIComponent(p.commit)}`, short(p.commit), "mono sha") : null,
          p.state === "live" && Number.isFinite(Date.parse(p.expires))
            ? h("time", { datetime: p.expires, title: fullTime(p.expires) }, "ends " + until(p.expires)) : null),
        p.state !== "live" && p.detail ? h("p", { class: "muted dwhy" }, p.detail) : null),
      p.state === "live" ? (canDeploy()
        ? h("button", { class: "btn", "aria-label": `Open preview of pull request ${p.pr}`, onclick: (ev) => openPreview(a, p, ev.currentTarget) }, "Open")
        : h("span", { class: "muted" }, "Deploy access required")) : null);
  });
  return h("details", { class: "dmore previews", "data-disclosure": "previews-" + a.app, open: live > 0 },
    h("summary", null, "Previews", list.length ? ` · ${live} live of ${list.length}` : ""),
    list.length ? h("ul", { class: "preview-list" }, rows)
      : h("p", { class: "muted dwhy" }, "No open pull requests. Each pull request from a branch of this repository gets its own private preview, with its own copy of the data."));
}

// A failed build or delivery can be tried again from here (deploy access): the request is a file the next delivery
// run takes, within a minute, so the console never runs a build itself.
const RETRYABLE = { "build-failed": "Retry build", failed: "Retry delivery", error: "Retry delivery" };
async function retryDelivery(a, button) {
  button.disabled = true;
  try {
    await api("/api/autodeploy/retry", { method: "POST", body: JSON.stringify({ app: a.app }) });
    button.replaceChildren(icon("check"), "Retry requested");
    toast("ok", `Retry of ${a.app} requested`, "The next delivery run starts it, within a minute. Follow it here.");
    S.deploysAt = 0;
    setTimeout(() => refresh(true), 1500);
  } catch (e) {
    button.disabled = false;
    toast("bad", "Retry not requested", e.hint || e.message);
  }
}
function retryBox(a) {
  const label = RETRYABLE[a.state];
  if (!label) return null;
  if (!canDeploy()) return h("p", { class: "muted dwhy" }, "Deploy access is needed to retry.");
  return h("div", { class: "row retry-row" },
    h("button", { class: "btn primary", onclick: (ev) => retryDelivery(a, ev.currentTarget) }, icon("refresh"), label),
    h("span", { class: "muted" }, `The same commit${a.commit ? ` (${short(a.commit)})` : ""} again, on the next run within a minute.`));
}

function deploymentCard(a) {
  const [, , reason] = dstate(a.state, a);
  const waits = (a.envs_order || Object.keys(a.envs || {})).filter((env) => a.envs?.[env]?.pending);
  const target = (a.envs_order || Object.keys(a.envs || {}))[0];
  const run = safeWebHref(a.run_url);
  const source = a.source === "server" ? "VPS builder" : a.source === "intake" ? "Artifact intake" : "Registry image";
  return h("section", { class: "panel dcard", "aria-label": a.app },
    h("div", { class: "dhead" },
      h("div", { class: "grow" }, h("h2", null, target ? h("a", { href: appHref(a.app, target) }, a.app) : a.app),
        h("div", { class: "muted deploy-source" }, icon("git"), ghLink(a, `/tree/${encodeURIComponent(a.branch || "")}`, [a.repo, a.branch].filter(Boolean).join(" · ")),
          h("span", { class: "source-name" }, source))),
      pill(a.state, a)),
    a.commit ? h("div", { class: "dcommit" },
      ghLink(a, `/commit/${encodeURIComponent(a.commit)}`, short(a.commit), "mono sha"),
      h("span", { class: "grow subject" }, a.subject || "Commit received"),
      a.since ? h("span", { class: "muted" }, timeTag(a.since)) : null,
      run ? h("a", { href: run, target: "_blank", rel: "noopener noreferrer", class: "btn ghost" }, "View run") : null) : null,
    pipeline(a),
    configOnlyEnv(a) ? h("p", { class: "muted dwhy" }, `Live on ${configOnlyEnv(a)}. Its configuration changed `, timeTag(a.envs[configOnlyEnv(a)].active.since),
      ` (release ${short(a.envs[configOnlyEnv(a)].active.release)}); the code is the same as this delivery.`) :
      liveChanged(a) ? h("p", { class: "muted dwhy" }, "Another release serves than the one this delivery made: a rollback or a change by hand. The next change merged replaces it.") :
      a.detail || reason ? h("p", { class: "muted dwhy" }, a.detail || reason) : null,
    retryBox(a),
    a.warning ? h("p", { class: "panel-note delivery-warning" }, icon("alert"), a.warning) : null,
    ...waits.map((env) => approvalBox(a, env, a.envs[env])),
    a.error ? h("div", { class: "banner bad" }, icon("alert"), h("span", null, a.error)) : null,
    a.source === "server" ? buildLog(a) : null,
    previewList(a),
    h("details", { class: "dmore", "data-disclosure": "deploy-history-" + a.app }, h("summary", null, "Recent deploys"), deployHistory(a)));
}

function viewDeployments() {
  const d = S.deploys, focused = S.route[1];
  const head = viewHeading("Deployments", focused || "Builds, approvals and releases from Git",
    focused ? h("a", { class: "btn", href: "#/deployments" }, "All deployments") : null);
  if (!d) return [head, snapshotMessage(S.pageError?.status === 404 ? "This installation has no deployment feed." :
    S.pageError ? "Deployments could not be loaded." : "Loading deployment status…", !!S.pageError && S.pageError.status !== 404)];

  const all = (d.apps || []).filter((a) => !focused || a.app === focused);
  const facts = h("div", { class: "dfacts" },
    d.paused ? h("span", { class: "dpill warn" }, "Automatic delivery paused") : null,
    d.apps.some((a) => a.source === "server") ? h("span", null, icon("shield"), "Isolated builds on the VPS") : null,
    d.apps.some((a) => a.source === "intake") ? h("span", null, icon("git"), d.intake_ready ? "Artifact intake ready" : "Artifact intake unavailable") : null,
    typeof d.last_run === "string" ? h("span", { title: fullTime(d.last_run) }, "Checked " + ago(d.last_run)) : null);
  if (!all.length) return [head, facts, focused ? snapshotMessage("No deployment source for this app.")
    : h("div", { class: "panel empty" }, icon("git", "glyph"), h("h3", null, "Nothing deploys by itself yet"),
      h("p", null, "Connect an app to a Git repository and every push to its branch is built, checked and deployed, with a way back."),
      S.role === "admin" ? h("a", { class: "btn primary", href: "#/launch" }, icon("plus"), "Launch from a repository") : null)];

  const groups = [["all", "All states"], ["attention", "Needs attention"], ["progress", "In progress"], ["live", "Live"], ["queued", "Waiting"]];
  const list = h("div", { class: "deployment-list" });
  const matches = h("output", { class: "results-count", "aria-live": "polite" });
  const search = focused ? null : h("input", { type: "search", class: "input", value: S.deployQuery, placeholder: "App, repository or branch",
    "aria-label": "Search deployments", oninput: () => { S.deployQuery = search.value; draw(); } });
  const states = focused ? null : filterField("Deployment state", S.deployFilter,
    groups.map(([key, title]) => [key, `${title} (${key === "all" ? all.length : all.filter((a) => deployCategory(a) === key).length})`]),
    (value) => { S.deployFilter = value; draw(); });
  function draw() {
    const needle = focused ? "" : S.deployQuery.trim().toLowerCase();
    const rows = all.filter((a) => focused || S.deployFilter === "all" || deployCategory(a) === S.deployFilter)
      .filter((a) => !needle || [a.app, a.repo, a.branch, a.commit, a.subject].join(" ").toLowerCase().includes(needle))
      .sort((a, b) => deployPriority(a) - deployPriority(b) || (b.since || "").localeCompare(a.since || "") || a.app.localeCompare(b.app));
    matches.textContent = rows.length + " of " + plural(all.length, "app");
    const opened = new Set([...list.querySelectorAll("details[open][data-disclosure]")].map((node) => node.dataset.disclosure));
    list.replaceChildren(...(rows.length ? rows.map(deploymentCard) : [snapshotMessage("No deployments match these filters.")]));
    for (const node of list.querySelectorAll("details[data-disclosure]")) if (opened.has(node.dataset.disclosure)) node.open = true;
  }
  draw();
  const toolbar = focused ? null : h("div", { class: "filter-bar" }, h("div", { class: "filter-search" }, icon("search"), search), states, matches);
  return [head, facts, toolbar, S.pageError ? h("p", { class: "banner bad", role: "status" }, "Showing previously loaded deployments. " + S.pageError.message) : null, list];
}

const SEV = ["critical", "high", "medium", "low", "info"];
const sevTone = (s) => s === "medium" ? "warn" : serious({ severity: s }) ? "bad" : "";
// Findings grouped by what they are about: the server first, then each app environment, worst first inside each.
function viewDoctor() {
  const d = S.data; if (!d) return [h("h1", null, "Doctor")];
  const groups = new Map();
  for (const f of d.findings.slice().sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity))) {
    if (!groups.has(f.subject)) groups.set(f.subject, []); groups.get(f.subject).push(f);
  }
  const order = [...groups.keys()].sort((a, b) => (b === "platform") - (a === "platform") || a.localeCompare(b));
  let n = 0;
  return [viewHeading("Doctor", "Each finding comes from a check, never a guess: what was observed, the likely cause, and the next steps."),
    doctorTriage(d, order, groups),
    d.findings.length ? order.map((k) => h("section", { class: "doc-group" },
      h("h2", null, k === "platform" ? "This server" : d.apps.some((a) => a.envs.some((e) => a.name + "/" + e.env === k)) ? h("a", { href: "#/apps/" + k }, k) : k, h("small", null, plural(groups.get(k).length, "finding"))),
      h("div", { class: "list" }, groups.get(k).map((f) => { const row = findingRow(f, true); row.dataset.finding = n++; return row; }))))
      : null];
}
// Opens a finding in the list below and brings it into view.
function openFinding(i) {
  const row = document.querySelector(`[data-finding="${i}"]`); if (!row) return;
  row.setAttribute("open", ""); const b = row.querySelector("button"); b?.setAttribute("aria-expanded", "true");
  row.scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  b?.focus({ preventScroll: true });
}
// The page opens on what to do: one sentence, every finding as a mark on one tape (by subject, worst first,
// the same order as the list), and the first step of the most pressing finding.
function doctorTriage(d, order, groups) {
  const all = order.flatMap((k) => groups.get(k));
  const urgent = all.filter((f) => ["critical", "high"].includes(f.severity)).length;
  const server = groups.get("platform")?.length || 0, envs = order.filter((k) => k !== "platform").length;
  const where = [server ? `${server} on this server` : null, all.length - server ? `${all.length - server} in ${plural(envs, "app environment")}` : null].filter(Boolean).join(" and ");
  const rerun = h("button", { class: "btn", onclick: () => { refresh(); toast("info", "Re-running checks"); } }, icon("refresh"), "Run checks again");
  const foot = h("div", { class: "triage-foot" }, h("span", { class: "muted" }, "Checked ", timeTag(d.ts)), rerun);
  if (!all.length) return h("section", { class: "panel triage clear edge" }, h("div", { class: "triage-main" },
    h("div", { class: "triage-ok" }, icon("check")), h("h2", null, "Every check passed"),
    h("p", { class: "muted" }, "Nothing on this server or in its apps needs work right now."), foot));
  const top = all.reduce((a, f) => SEV.indexOf(f.severity) < SEV.indexOf(a.severity) ? f : a, all[0]), ti = all.indexOf(top);
  const tape = h("div", { class: "tape", role: "list", "aria-label": "Findings by subject, worst first" }, order.map((k, gi) => {
    const start = order.slice(0, gi).reduce((m, x) => m + groups.get(x).length, 0);
    return h("div", { class: "tape-group", role: "listitem", style: `flex-grow: ${groups.get(k).length}` },
      h("div", { class: "tape-marks" }, groups.get(k).map((f, j) => h("button", { class: `tape-mark ${f.severity}`, title: `${f.title} (${f.severity})`,
        "aria-label": `${cap(f.severity)}: ${f.title}`, onclick: () => openFinding(start + j) }))),
      h("small", { title: k === "platform" ? "This server" : k }, k === "platform" ? "This server" : k));
  }));
  const counts = SEV.map((s) => [s, all.filter((f) => f.severity === s).length]).filter(([, c]) => c);
  const act = top.actions[0];
  const copy = (c) => h("button", { class: "btn ghost icon-btn", "aria-label": "Copy command", onclick: () => { navigator.clipboard && navigator.clipboard.writeText(c); toast("ok", "Copied", c); } }, icon("copy"));
  return h("section", { class: "panel triage edge", "aria-label": "Summary" },
    h("div", { class: "triage-main" },
      h("h2", null, urgent ? `${plural(urgent, "finding")} ${urgent === 1 ? "needs" : "need"} attention now` : "Nothing urgent"),
      h("p", { class: "muted" }, `${plural(all.length, "finding")}: ${where}.`),
      tape,
      h("div", { class: "tape-key" }, counts.map(([s, c]) => h("span", null, h("i", { class: `tape-dot ${s}`, "aria-hidden": "true" }), `${c} ${s}`))),
      foot),
    h("div", { class: "triage-next" }, h("span", { class: "triage-label" }, "Start here"),
      h("b", null, top.title), h("p", null, top.observations[0] || ""),
      act ? h("div", { class: "cmd" }, h("code", null, act.command), copy(act.command)) : null,
      h("button", { class: "btn ghost", onclick: () => openFinding(ti) }, "Show evidence", icon("chev"))));
}
function svgEl(tag, attrs, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) { if (k === "style") setStyle(el, v); else el.setAttribute(k, v); }
  for (const k of kids) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return el;
}
// ------------------------------------------------------------------ request path + stories
const HOP_WHY = {
  tunnel: "The tunnel connector is an outbound-only service run by systemd (not a container), so restarting Docker cannot drop public connections. It reaches the console through a socket only it may open.",
  front: "systemd holds 127.0.0.1:8080 itself and relays bytes to the proxy's unix socket. Docker's port publishing is not used, so the front door stays open while dockerd restarts.",
  proxy: "The proxy listens on no Docker network (apps cannot reach it) and dials each app by its address, so it needs no Docker DNS on the request path. It writes its access log itself.",
  watcher: "Docker does not always keep an address when it restarts a container. The watcher follows Docker's events and re-addresses the release being served within about a second; the watchdog checks again every minute.",
};
function pathLens(d) {
  const p = d.path;
  if (!p) return null;
  const tone = (st) => st === "active" ? "ok" : st === "not set up" ? "" : "bad";
  // one step open at a time, its reasons in a band under the row (inside a narrow card they left the others
  // standing above an empty column); on phones the row is a column and the text stays in the card
  const band = h("div", { class: "hop-band", hidden: true, "aria-live": "polite" });
  const hop = (x) => {
    const d = h("details", { class: `hop ${tone(x.state)}`, "data-disclosure": `hop-${x.id}` },
      h("summary", null, h("i", { class: `dot ${tone(x.state)}` }), h("b", null, x.label), h("small", null, x.state)),
      h("div", { class: "hop-text" }, h("p", null, x.detail), h("p", { class: "why" }, HOP_WHY[x.id] || ""),
        x.docker ? h("span", { class: "pill" }, icon("check"), "keeps serving while Docker restarts") : null));
    d.addEventListener("toggle", () => {
      if (d.open) for (const o of stations.querySelectorAll("details[open]")) if (o !== d) o.open = false;
      const open = stations.querySelector("details[open]");
      band.hidden = !open;
      band.replaceChildren(...(open ? [h("b", null, open.querySelector("summary b").textContent), open.querySelector(".hop-text").cloneNode(true)] : []));
    });
    return d;
  };
  const stations = h("div", { class: "conduit", role: "list", "aria-label": "Request path, hop by hop" },
    h("div", { class: "hop endpoint", role: "listitem" }, h("b", null, "Visitors"), h("small", null, "internet")),
    p.hops.map((x) => h("div", { role: "listitem" }, hop(x))));
  const lanes = h("div", { class: "route-lanes", role: "list", "aria-label": "Routes" }, p.routes.length ? p.routes.map((r) => h("div", { class: `route-lane ${r.current ? "" : "stale"}`, role: "listitem" },
    h("a", { href: `#/apps/${r.key}`, title: r.key }, r.key), h("span", { class: "hosts", title: (r.hosts || []).join(", ") }, (r.hosts || []).join(" · ") || "no public host"),
    h("code", { title: r.by === "address" ? "dialed by address: no DNS on the request path" : "dialed by name (no address yet)" }, r.upstream || "-"),
    h("code", { title: r.release }, short(r.release)),
    h("span", { class: `state ${r.current ? "ok-text" : "warn-text"}` }, h("i", { class: `dot ${r.current ? "ok" : "warn"}`, "aria-hidden": "true" }),
      r.current ? "current" : "stale; the watcher corrects it"))) :
    h("div", { class: "muted" }, "No routes yet."));
  const m = p.maintenance;
  const proof = h("div", { class: `proof-strip ${m ? (m.ok ? "ok" : "bad") : ""}` }, icon(m && m.ok ? "check" : "info"),
    m ? h("span", null, h("b", null, m.ok ? "Last maintenance window passed" : "Last maintenance window failed"), ` · ${ago(m.ts)} · ${m.detail}`)
      : h("span", null, h("b", null, "Not yet measured on this host."), " The next Docker maintenance window probes every route while Docker upgrades and records the result here."));
  return h("section", { class: "panel pathlens", "aria-labelledby": "pl-h" },
    h("div", { class: "pl-head" }, h("h2", { id: "pl-h" }, "How a request reaches your apps"), h("span", { class: "muted" }, "Open a step to see why it is built this way")),
    stations, band, lanes, proof);
}
function storiesPanel(d, limit) {
  const list = (d.stories || []).slice(0, limit || undefined);
  if (!list.length) return h("div", { class: "panel", style: "padding:14px 16px" }, h("span", { class: "muted" }, "Nothing has happened yet."));
  const glyph = { ok: "check", bad: "x", warn: "alert" };
  return h("ul", { class: "stories", "aria-label": "Recent activity" }, list.map((st) => h("li", { class: `story ${st.tone}` },
    h("span", { class: "story-ic", "aria-hidden": "true" }, icon(glyph[st.tone] || "info")),
    h("div", { class: "story-body" },
      h("div", { class: "story-title" }, h("b", null, st.title), st.count > 1 ? h("span", { class: "pill" }, `×${st.count}`) : null,
        h("time", { class: "when", datetime: st.ts, title: fullTime(st.ts) }, ago(st.ts))),
      h("p", null, st.text),
      h("details", { class: "story-ev" }, h("summary", null, "evidence"), h("ul", null, st.evidence.slice(0, 8).map((e) => h("li", null, h("code", null, e.event), " ", timeTag(e.ts)))))))));
}

function topology(d) {
  const W = 760, envs = d.apps.flatMap((a) => a.envs.map((e) => ({ ...e, app: a.name }))), STEP = 56, H = Math.max(180, 40 + envs.length * STEP);
  const node = (x, y, w, label, sub, cls) => svgEl("g", { class: `node ${cls}` }, svgEl("rect", { x, y, width: w, height: 42, rx: 7 }),
    svgEl("text", { x: x + 12, y: y + 18 }, label), svgEl("text", { x: x + 12, y: y + 33, style: "fill:var(--text-3);font-size:11px" }, sub));
  const edge = (d_, cls = "") => svgEl("path", { class: `edge ${cls}`, d: d_ });
  const cy = H / 2 - 21, tunnel = ((d.path && d.path.hops) || []).find((x) => x.id === "tunnel")?.state;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Traffic topology: internet, Cloudflare edge, proxy, app environments" },
    node(10, cy, 120, "Internet", "visitors", ""), node(160, cy, 150, "Cloudflare", tunnel === "active" ? "edge · tunnel up" : tunnel === "not set up" ? "edge · not linked yet" : `tunnel · ${tunnel || "unknown"}`, tunnel === "active" ? "on" : "off"),
    node(340, cy, 120, "Proxy", d.proxy ? "Caddy · healthy" : "Caddy · DOWN", d.proxy ? "on" : "off"),
    edge(`M130 ${H / 2} H160`), edge(`M310 ${H / 2} H340`));
  envs.forEach((e, i) => {
    const y = (H - envs.length * STEP + (STEP - 42)) / 2 + i * STEP, ok = envState(e) === "ok";
    svg.append(edge(`M460 ${H / 2} C515 ${H / 2} 515 ${y + 21} 570 ${y + 21}`, ok ? "flow" : ""),
      node(570, y, 180, `${e.app} · ${e.env}`, `${short(e.release)} · ${ok ? "healthy" : "attention"}`, ok ? "on" : ""));
  });
  return svg;
}
const JOBS = { reconcile: ["Reconcile", "Applies signed Git changes", "every 60 s"], watchdog: ["Watchdog", "Restarts unhealthy apps (rate-limited)", "every 30 s"],
  metrics: ["Metrics", "Samples usage, refreshes the static dashboard", "every minute"], backup: ["Backup", "Encrypted backup, then verify", "daily 03:15"],
  audit: ["Security audit", "Exposure, privileges, plaintext secrets", "hourly"],
  maintenance: ["Maintenance window", "Docker upgrade with verification", "Sun 04:30 UTC"],
  vault: ["Vault copy", "Encrypted copy to your Telegram channel (experimental)", "after each backup, 05:40/17:40"],
  autodeploy: ["Automatic deploys", "Builds and ships new commits of connected repositories", "every 60 s"] };
function automationPanel(au) {
  if (!au || !au.jobs || !au.jobs.length) return h("div", { class: "panel empty" }, "Background job state is unavailable on this host.");
  const state = (j) => j.failed ? ["bad", "failed"] : j.running ? ["accent", "running"] : j.paused ? ["warn", "paused"] : j.active ? ["ok", "on"] : ["warn", "off"];
  return h("div", { class: "panel" }, h("table", { class: "table" },
    h("thead", null, h("tr", null, ["Job", "Schedule", "Last run", "Next run", "State"].map((t) => h("th", null, t)))),
    h("tbody", null, au.jobs.map((j) => { const [k, label] = state(j), meta = JOBS[j.name] || [j.name, "", ""];
      return h("tr", null, h("td", null, h("b", null, meta[0]), h("div", { class: "muted" }, meta[1]),
          j.paused ? h("div", { class: "pausenote" }, `Paused by ${j.paused.by || "owner"} ${ago(j.paused.since)}: ${j.paused.reason}`) : null), h("td", null, meta[2]),
        h("td", null, j.last_run ? timeTag(j.last_run) : "never"), h("td", null, j.active ? until(j.next_run) : "–"),
        h("td", null, h("span", { class: `pill ${k}` }, label))); }))),
    h("p", { class: "muted", style: "margin:0;padding:10px 14px 12px;border-top:1px solid var(--line)" }, "Console: ", au.console && au.console.listening ? "socket-activated on 127.0.0.1:7070, reachable only through an SSH tunnel" : "off",
      au.mode !== "on" ? " · jobs that are off need a manual pctl run" : ""));
}
// Code only some pages need loads on first use, so the Overview does not carry it: machine.js (Platform's machine
// and network, Data's proof levels) and pages.js (Integrations, Launch, Situation, Recovery, Data). versioned()
// names each by content in its meta tag, like every other asset.
const LAZY = {};
function lazy(file, ready) {
  if (ready()) return true;
  LAZY[file] ||= new Promise((resolve) => {
    const s = document.createElement("script");
    s.src = [...document.querySelectorAll('meta[name="paas-lazy"]')].map((m) => m.content).find((c) => c.split("?")[0] === "/" + file) || "/" + file;
    s.dataset.lazy = file;
    s.onload = () => { resolve(); render(); };
    s.onerror = () => { delete LAZY[file]; s.remove(); resolve(); toast("bad", "Part of the console did not load", "Check the connection, then open the page again."); };
    document.head.append(s);
  });
  return false;
}
const machineReady = () => lazy("machine.js", () => typeof machineSections === "function");
const pagesReady = () => lazy("pages.js", () => typeof viewLaunch === "function");
// accounts: the invitation page, People and your own account (people.js)
const peopleReady = () => lazy("people.js", () => typeof teamPanels === "function");
// Ask Bridge's panel (ask.js) loads on the first question
function openAsk() { if (lazy("ask.js", () => typeof askDrawer === "function")) askDrawer(); else LAZY["ask.js"].then(() => typeof askDrawer === "function" && askDrawer()); }
// a page from pages.js: its heading and a placeholder until the file is in, then the page itself
const later = (title, view) => () => pagesReady() ? view() : [viewHeading(title), h("div", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:60%" }))];
function viewPlatform() {
  const d = S.data; if (!d) return [h("h1", null, "Platform")];
  const lr = d.last_reconcile;
  return [h("h1", null, "Platform"), h("p", { class: "lede" }, "How traffic reaches your apps, the machine and network they run on, and the guarantees the platform enforces."),
    h("div", { class: "panel topo", style: "padding:12px", tabindex: "0" }, topology(d)),
    pathLens(d),
    ...(machineReady() ? machineSections() : [h("div", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:60%" }))]),
    h("h2", null, "Guarantees"), h("div", { class: "panel" }, h("dl", { class: "kv" },
      h("dt", null, "Deploys"), h("dd", null, "From signed Git commits only", d.platform.signed_commits ? h("span", { class: "pill ok", style: "margin-left:8px" }, "enforced") : h("span", { class: "pill warn", style: "margin-left:8px" }, "off")),
      h("dt", null, "Release gate"), h("dd", null, "Docker health check + proxy verification before traffic switches"),
      h("dt", null, "Switching"), h("dd", null, d.switching === "live" ? "Atomic route swap: the proxy is never reloaded and open connections are untouched" : "Proxy configuration reload (upgrade the edge to switch without reloads)",
        h("span", { class: `pill ${d.switching === "live" ? "ok" : "warn"}`, style: "margin-left:8px" }, d.switching === "live" ? "live" : "reload")),
      h("dt", null, "Isolation"), h("dd", null, "One network per app environment · no published ports · userns-remapped containers"),
      h("dt", null, "Secrets"), h("dd", null, "age-encrypted in Git, plaintext only on tmpfs, never in env or logs"),
      h("dt", null, "Last reconcile"), h("dd", null, lr ? `${ago(lr.ts)} · ${lr.deployed.length} deployed · ${lr.failed.length} failed` : "never"),
      h("dt", null, "Instance"), h("dd", null, h("b", null, INST()), d.platform.instance && d.platform.instance.organization ? ` · ${d.platform.instance.organization}` : "",
        h("span", { class: "muted" }, ` · id ${(d.platform.instance || {}).id || "?"}${(d.platform.instance || {}).domain ? ` · ${d.platform.instance.domain}` : ""}`)),
      h("dt", null, "Software"), h("dd", null, `${PN()} ${d.platform.version}`, h("span", { class: "muted" }, ` · ${CONSOLE()} · ${PROD().cli || "pctl"}${PROD().vendor ? ` · ${PROD().vendor}` : ""}${PROD().license ? ` · ${PROD().license}` : ""}`),
        /^https:\/\//.test(PROD().repository || "") ? h("a", { href: PROD().repository, target: "_blank", rel: "noopener noreferrer", style: "margin-left:8px" }, "Source") : null))),
    h("h2", null, "Server settings"), serverSettingsPanel(),
    h("h2", null, "Background jobs"), automationPanel(d.automation),
    h("h2", null, "Keyboard"), h("p", { class: "muted" }, "Press ", h("span", { class: "kbd" }, "?"), " anywhere for shortcuts, ", h("span", { class: "kbd" }, MOD + " K"), " to search and act.")];
}

// ------------------------------------------------------------------ server settings (platform.toml, allow-listed)
const PSET = { data: null, at: 0, error: null };
const PSET_GROUPS = [["Capacity", ["memory_budget", "max_memory", "max_cpus"]], ["Releases", ["keep_releases", "auto_rollback_window", "auto_apply_max_risk"]],
  ["Builds on this server", ["build_isolation", "build_timeout_min", "build_cache_keep_gb", "build_memory_reserve_mb"]], ["Identity", ["instance_name", "organization"]]];
function loadServerSettings(force) {
  if (!force && Date.now() - PSET.at < 30000) return;
  PSET.at = Date.now();
  api("/api/platform/settings").then((r) => { PSET.data = r; PSET.error = null; if (S.route[0] === "platform") render(); })
    .catch((e) => { PSET.error = e.hint || e.message; if (S.route[0] === "platform") render(); });
}
// the list shows values in their own units, so its labels drop the unit the editor asks for ("(seconds)", "(MB)")
const SET_UNIT = { memory_budget: (v) => fmtBytes(parseSize(v)), max_memory: (v) => fmtBytes(parseSize(v)), auto_rollback_window: (v) => (!v ? "off" : v % 60 ? `${v} s` : `${v / 60} min`), build_timeout_min: (v) => `${v} min`,
  build_cache_keep_gb: (v) => `${v} GB`, build_memory_reserve_mb: (v) => fmtBytes(v * 1048576),
  build_isolation: (v) => (v === "vm" ? "Build VM" : "Hardened container") };
const showSetting = (x) => x.value === "" || x.value == null ? h("span", { class: "muted" }, "not set") : (SET_UNIT[x.key] || String)(x.value);
const setLabel = (x) => x.label.replace(/\s*\((?:seconds|minutes|GB|MB)\)$/, "");
function serverSettingsPanel() {
  loadServerSettings();
  if (PSET.error && !PSET.data) return h("div", { class: "panel pad muted" }, `Server settings unavailable: ${PSET.error}`);
  if (!PSET.data) return h("div", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:50%" }));
  const by = Object.fromEntries(PSET.data.settings.map((x) => [x.key, x]));
  return h("div", { class: "panel sset" },
    h("div", { class: "sset-grid" }, PSET_GROUPS.map(([g, keys]) => h("section", null, h("h3", null, g),
      h("dl", null, keys.filter((k) => by[k]).map((k) => [h("dt", { title: by[k].help }, setLabel(by[k])), h("dd", { class: by[k].set_in_file ? "set" : "dflt", title: by[k].set_in_file ? "Set in platform.toml" : "Default" }, showSetting(by[k]))]))))),
    h("div", { class: "sset-foot" }, h("p", { class: "muted" }, "Values in bold are set in platform.toml, the others are defaults. Trust settings (signed commits, signers, domain, public ports, certificates) are changed only on the server: ",
      PSET.data.elsewhere.map((t, i) => [i ? " · " : "", h("code", null, t.split(":")[0])])),
      h("button", { class: "btn primary", disabled: !isAdmin() || null, title: isAdmin() ? null : needAdmin, onclick: () => serverSettingsEditor() }, icon("pencil"), "Change settings")));
}
function serverSettingsEditor() {
  const by = Object.fromEntries(PSET.data.settings.map((x) => [x.key, x]));
  const inputs = {};
  const control = (x) => {
    const id = `ps-${x.key}`;
    let el;
    if (x.kind === "choice") el = h("select", { class: "input", id }, x.choices.map((c) => h("option", { value: c, selected: c === x.value || null }, c === "vm" ? "Build VM (needs KVM)" : c === "container" ? "Hardened container (no KVM needed, weaker)" : c)));
    else el = h("input", { class: "input", id, value: x.value == null ? "" : String(x.value), inputmode: ["int", "float"].includes(x.kind) ? "decimal" : null, spellcheck: "false",
      placeholder: x.kind === "size" ? "e.g. 4g" : "" });
    inputs[x.key] = el;
    const range = x.min != null ? `${x.min} to ${x.max ?? "?"}` : x.max_length ? `up to ${x.max_length} characters` : "";
    return h("div", { class: "field" }, h("label", { for: id }, x.label, range ? h("small", null, ` · ${range}`) : null), el, h("small", { class: "why" }, x.help, ` Takes effect ${x.effect}.`));
  };
  const out = h("div", { class: "settings-review", "aria-live": "polite" });
  const review = h("button", { class: "btn primary" }, "Review changes");
  const close = overlay(h("div", { class: "modal wide settings-modal", role: "dialog", "aria-label": "Server settings" },
    h("h3", null, "Server settings"), h("p", null, `Saved to ${PSET.data.file}. Only the settings you change are written; comments and every other line stay as they are.`),
    PSET_GROUPS.map(([g, keys]) => h("fieldset", { class: "sset-fs" }, h("legend", null, g), h("div", { class: "set-grid" }, keys.filter((k) => by[k]).map((k) => control(by[k]))))),
    out, h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), review)));
  const changes = () => Object.fromEntries(Object.entries(inputs).filter(([k, el]) => el.value !== String(by[k].value ?? "")).map(([k, el]) => [k, el.value]));
  for (const el of Object.values(inputs)) el.addEventListener("input", () => out.replaceChildren());
  review.addEventListener("click", async () => {
    const ch = changes();
    if (!Object.keys(ch).length) { out.replaceChildren(h("div", { class: "okline" }, icon("check"), "Nothing changed.")); return; }
    review.disabled = true;
    let p;
    try { p = await api("/api/platform/settings/propose", { method: "POST", body: JSON.stringify({ changes: ch }) }); }
    catch (e) { out.replaceChildren(h("div", { class: "igerr" }, icon("alert"), e.hint || e.message)); review.disabled = false; return; }
    review.disabled = false;
    if (p.nothing) { out.replaceChildren(h("div", { class: "okline" }, icon("check"), "These are the current values.")); return; }
    const save = h("button", { class: "btn primary" }, icon("check"), "Save");
    save.addEventListener("click", async () => {
      save.disabled = true; save.textContent = "Saving…";
      try {
        const r = await api("/api/platform/settings/apply", { method: "POST", body: JSON.stringify({ changes: ch }) });
        close(); toast("ok", "Server settings saved", (r.changed || []).map((x) => x.label).join(", ") + (r.setup_unit ? " · builds are being prepared" : ""));
        loadServerSettings(true); refresh();
      } catch (e) { save.disabled = false; save.textContent = "Save"; out.prepend(h("div", { class: "igerr" }, icon("alert"), e.hint || e.message)); }
    });
    out.replaceChildren(h("h4", null, "What changes"),
      h("table", { class: "table compact" }, h("thead", null, h("tr", null, ["Setting", "Now", "New", "Takes effect"].map((t) => h("th", null, t)))),
        h("tbody", null, p.changes.map((x) => h("tr", null, h("td", null, x.label), h("td", { class: "diff-before" }, String(x.old ?? "–")), h("td", { class: "diff-after" }, String(x.new)), h("td", { class: "muted" }, x.effect))))),
      ...p.notes.map((n) => h("div", { class: "riskline warn" }, icon("alert"), n)),
      h("div", { class: "actions" }, save));
  });
}

// ------------------------------------------------------------------ access: sessions and sign-ins
const ROLE_NAME = { admin: "Admin", deploy: "Deploy", read: "Read-only" };
const VIA_NAME = { web: "Web sign-in", ssh: "Link made over SSH", wireguard: "WireGuard device", access: "Cloudflare Access" };
const isoOf = (sec) => new Date(sec * 1000).toISOString();
async function endSessions(id, label) {
  try {
    const res = await api("/api/sessions/revoke", { method: "POST", body: JSON.stringify({ id }) });
    toast("ok", res.ended ? `Ended ${plural(res.ended, "session")}` : "Nothing to end", label);
  } catch (e) { toast("bad", "Could not end the session", e.hint || e.message); }
  refresh();
}
function confirmPlain(title, text, label, onOk) {
  const ok = h("button", { class: "btn primary" }, label);
  const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": title }, h("h3", null, title), h("p", null, text),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), ok)));
  ok.focus();
  ok.addEventListener("click", () => { close(); onOk(); });
}
function viewAccess() {
  const head = viewHeading("Access", "Who can use this console now, and how sign-in is protected");
  const mine = h("section", { class: "panel pad session-card", "aria-label": "This session" },
    h("div", { class: "row" }, icon("key"), h("b", null, `${ROLE_NAME[S.role] || "Read-only"} session`),
      h("span", { class: "muted" }, VIA_NAME[S.session?.via] || ""), h("span", { class: "grow" }),
      sessionClock(), S.web ? h("button", { class: "btn", onclick: signOut }, "Sign out") : null),
    h("p", { class: "muted" }, "This browser keeps the session only in this tab, never on disk. ",
      S.role === "admin" ? "An admin session can change integrations and launch apps; deploy sessions can roll back and approve; read-only sessions only look."
        : "Only an admin session can see and end other sessions."));
  const team = peopleReady() ? teamPanels() : [h("div", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:60%" }))];
  if (S.role !== "admin") return [head, mine, ...team, agentsPanel()];
  const d = S.sessions;
  if (!d) return [head, mine, snapshotMessage(S.pageError ? "Sessions could not be loaded." : "Loading sessions…", !!S.pageError)];
  const others = d.sessions.filter((s) => !s.current);
  const who = (s) => s.via === "wireguard" ? `${VIA_NAME.wireguard} · ${s.device}` : s.via === "access" ? `${VIA_NAME.access} · ${s.email}`
    : s.via === "web" && s.person ? `${s.person} · ${VIA_NAME.web}` : VIA_NAME[s.via] || s.via;
  const table = h("section", { class: "panel" },
    h("div", { class: "row panel-head" }, h("b", null, "Open sessions"), h("span", { class: "muted" }, plural(d.sessions.length, "session")), h("span", { class: "grow" }),
      h("button", { class: "btn", disabled: !others.length, onclick: () => confirmPlain("End all other sessions?",
        `${plural(others.length, "other session")} will stop working at their next request. This session stays signed in.`, "End other sessions",
        () => endSessions("others", "Every other session must sign in again.")) }, "End all other sessions")),
    h("div", { class: "table-scroll", role: "region", tabindex: "0", "aria-label": "Open sessions" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["Role", "How", "Started", "Ends", ""].map((c) => h("th", null, c)))),
      h("tbody", null, d.sessions.map((s) => h("tr", null,
        h("td", null, h("b", null, ROLE_NAME[s.role] || s.role), s.current ? h("span", { class: "pill accent", style: "margin-left:8px" }, "this session") : null),
        h("td", null, who(s)),
        h("td", null, s.created ? timeTag(isoOf(s.created)) : h("span", { class: "muted" }, "–")),
        h("td", null, h("time", { datetime: isoOf(s.expires), title: fullTime(s.expires * 1000) }, until(isoOf(s.expires)))),
        h("td", { class: "cell-action" }, s.current ? null : h("button", { class: "btn ghost", "aria-label": `End the ${ROLE_NAME[s.role] || s.role} session opened by ${who(s)}`,
          onclick: () => endSessions(s.id, "It stops working at its next request.") }, "End")))))))) ;
  const w = d.web || {};
  const closed = w.closed_for_seconds > 0;
  const protection = h("section", { class: "panel" }, h("div", { class: "row panel-head" }, h("b", null, "How sign-in is protected")),
    h("dl", { class: "kv" },
      h("dt", null, "Web sign-in"), h("dd", null, w.on ? [`On at ${w.host}, as ${(ROLE_NAME[w.role] || w.role || "admin").toLowerCase()}`] : "Off: the console opens only with a link made over SSH or from a WireGuard device"),
      w.on ? [h("dt", null, "Ways in"), h("dd", null, "A passkey (the device checks a PIN, fingerprint or face), or a password with a 6-digit code from an authenticator app, both on every sign-in, each code once",
        S.people?.sso?.enabled ? `, or ${S.people.sso.label} single sign-on` : "")] : null,
      w.on ? [h("dt", null, "Session length"), h("dd", null, `${w.session_minutes} minutes, then sign in again`)] : null,
      w.on ? [h("dt", null, "Lockout"), h("dd", null, "5 failures from one address in 15 minutes block that address for an hour; 20 failures in an hour close web sign-in for an hour. SSH is never locked out.")] : null,
      w.on ? [h("dt", null, "Right now"), h("dd", null,
        h("span", { class: `pill ${closed ? "bad" : w.failures_last_hour ? "warn" : "ok"}` }, closed ? `closed for ${Math.ceil(w.closed_for_seconds / 60)} min` : "open"),
        ` ${plural(w.failures_last_hour || 0, "failed sign-in")} in the last hour · ${w.blocked_addresses || 0} ${w.blocked_addresses === 1 ? "address" : "addresses"} blocked`)] : null,
      h("dt", null, "The server side"), h("dd", null, "Sessions live in server memory only and are checked on every request; the API answers nothing without one. Ending a session here takes effect at once.")));
  const recent = h("section", { class: "panel" }, h("div", { class: "row panel-head" }, h("b", null, "Recent sign-ins"),
    h("span", { class: "muted" }, "and refused attempts")), timeline((d.events || []).slice().reverse(), 30, true));
  return [head, mine, ...team, agentsPanel(), table, protection, recent];
}

// ------------------------------------------------------------------ AI clients over remote MCP (docs/mcp.md)
const SCOPE_TEXT = { read: "Look at everything Bridge shows, with secrets removed", deploy: "Also prepare a rollback, which waits for you to confirm" };
function agentsPanel() {
  const m = S.mcp;
  const headRow = h("div", { class: "row panel-head" }, h("b", null, "AI clients"),
    h("span", { class: "muted" }, m?.enabled ? plural(m.grants.length, "connected client") : "Claude, ChatGPT, Cursor and others, over MCP"),
    h("span", { class: "grow" }),
    m?.enabled && S.role === "admin" ? h("button", { class: "btn", onclick: newMcpKey }, icon("key"), "Connection key") : null,
    m?.enabled && S.role === "admin" ? h("button", { class: "btn ghost", onclick: () => confirmPlain("Turn off AI clients?",
      `Every connected client is disconnected at once and ${m.host} stops answering.`, "Turn off", () => mcpRemote({ enabled: false })) }, "Turn off") : null);
  if (!m) return h("section", { class: "panel" }, headRow, h("p", { class: "muted pad-x" }, "Loading…"));
  if (!m.enabled) return h("section", { class: "panel agents" }, headRow,
    h("div", { class: "agents-off" },
      h("p", null, "AI clients can read this server and prepare rollbacks for you to confirm, after you approve each one here. It is off."),
      S.role === "admin" ? agentsOn(m) : h("p", { class: "muted" }, "An admin turns it on here, or over SSH with sudo pctl mcp remote on.")));
  const urlBox = h("div", { class: "agents-url" }, h("span", { class: "muted" }, "Server address"), h("code", null, m.url),
    h("button", { class: "btn ghost icon-only", "aria-label": "Copy the server address", onclick: () => navigator.clipboard?.writeText(m.url).then(() => toast("ok", "Copied", m.url)) }, icon("copy")));
  const rows = m.grants.map((g) => h("li", { class: "agent" },
    h("span", { class: `agent-mark ${g.role}` }, icon(g.kind === "key" ? "key" : "spark")),
    h("div", { class: "agent-main" }, h("b", null, g.client),
      h("span", { class: "muted" }, `${g.role === "deploy" ? "Reads and proposes" : "Reads only"} · ${g.kind === "key" ? "connection key" : "signed in through Bridge"}`)),
    h("div", { class: "agent-when" }, h("span", null, g.last_used ? ["Used ", timeTag(isoOf(g.last_used))] : "Not used yet"),
      h("span", { class: "muted" }, g.calls ? plural(g.calls, "call") : "")),
    S.role === "read" ? null : h("button", { class: "btn ghost", "aria-label": `Disconnect ${g.client}`,
      onclick: () => confirmPlain(`Disconnect ${g.client}?`, "Its tokens stop working at once. It can connect again only after someone approves it here.", "Disconnect",
        () => mcpRevoke(g.id)) }, "Disconnect")));
  return h("section", { class: "panel agents" }, headRow, urlBox,
    rows.length ? h("ul", { class: "agent-list" }, rows)
      : h("p", { class: "muted pad-x" }, "No client is connected. Add the address above in your AI client; it opens this console to ask you."));
}
// Turning it on needs a name of its own; people sign in on the Bridge address this page was opened on.
function agentsOn(m) {
  const parts = location.hostname.split(".");
  const guess = /^[\d.]+$|^localhost$/.test(location.hostname) ? "" : "mcp." + (parts.length > 2 ? parts.slice(1) : parts).join(".");
  const host = h("input", { class: "input", type: "text", value: m.host || guess, placeholder: "mcp.example.org", spellcheck: "false", "aria-label": "Its host name" });
  const role = h("select", { class: "input", "aria-label": "The most a client may do" }, h("option", { value: "deploy" }, "Read and propose rollbacks"),
    h("option", { value: "read", selected: m.role === "read" ? "" : null }, "Read only"));
  const go = h("button", { class: "btn primary" }, "Turn on");
  go.addEventListener("click", async () => { go.disabled = true; await mcpRemote({ enabled: true, host: host.value.trim(), role: role.value }); go.disabled = false; });
  return h("div", { class: "agents-on" },
    h("label", { class: "field grow" }, h("span", null, "Host name"), host),
    h("label", { class: "field" }, h("span", null, "At most"), role), go,
    h("p", { class: "muted agents-note" }, "When Cloudflare is connected, the name is added to your tunnel for you. Sign-in happens here, on ",
      h("code", null, location.host), "."));
}
async function mcpRemote(body) {
  try {
    const r = await api("/api/mcp/remote", { method: "POST", body: JSON.stringify({ ...body, bridge: location.origin }) });
    if (!body.enabled) toast("ok", "AI clients are off", "Every client was disconnected.");
    else if (r.route?.ok) toast("ok", `On at ${r.url}`, "Added to your tunnel. It answers within a minute.");
    else toast("warn", `On at ${r.url}`, (r.route?.error ? r.route.error + ". " : "") + (r.manual ? cap(r.manual) + "." : ""));
  } catch (e) { toast("bad", body.enabled ? "Could not turn it on" : "Could not turn it off", e.hint || e.message); }
  refresh();
}
async function mcpRevoke(id) {
  try { await api("/api/mcp/revoke", { method: "POST", body: JSON.stringify({ id }) }); toast("ok", "Disconnected", "Its tokens no longer work."); }
  catch (e) { toast("bad", "Could not disconnect", e.hint || e.message); }
  refresh();
}
function newMcpKey() {
  const name = h("input", { class: "input", type: "text", maxlength: "80", placeholder: "for example Claude Code on my laptop", "aria-label": "Name" });
  const role = h("select", { class: "input", "aria-label": "What it may do" }, h("option", { value: "read" }, "Read only"),
    (S.mcp?.role || "deploy") === "deploy" ? h("option", { value: "deploy" }, "Read and propose rollbacks") : null);
  const days = h("select", { class: "input", "aria-label": "Works for" }, [30, 90, 365].map((d) => h("option", { value: d, selected: d === 90 ? "" : null }, `${d} days`)));
  const body = h("div", { class: "stack" },
    h("p", { class: "muted" }, "For clients that take a header instead of signing in. The key is shown once."),
    h("label", { class: "field" }, h("span", null, "Name"), name),
    h("div", { class: "row gap" }, h("label", { class: "field grow" }, h("span", null, "May"), role), h("label", { class: "field" }, h("span", null, "Works for"), days)));
  const make = h("button", { class: "btn primary" }, "Create key");
  const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": "New connection key" }, h("h3", null, "New connection key"), body,
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), make)));
  name.focus();
  make.addEventListener("click", async () => {
    make.disabled = true;
    try {
      const r = await api("/api/mcp/key", { method: "POST", body: JSON.stringify({ name: name.value, role: role.value, days: Number(days.value) }) });
      body.replaceChildren(h("p", null, "Copy it now. It will not be shown again."),
        h("pre", { class: "agents-cmd secret" }, r.key),
        h("p", { class: "muted" }, `Send it as Authorization: Bearer <key> to ${r.url}. It works for ${r.expires_in_days} days.`));
      make.replaceWith(h("button", { class: "btn primary", onclick: () => navigator.clipboard?.writeText(r.key).then(() => toast("ok", "Key copied", "Store it in your client now.")) }, icon("copy"), "Copy key"));
      refresh();
    } catch (e) { make.disabled = false; toast("bad", "Could not create the key", e.hint || e.message); }
  });
}

// the screen an AI client sends you to: who asks, what it may do, where it goes back to
function viewAuthorize() {
  const r = S.mcpReq;
  const head = h("h1", { class: "sr-only" }, "Connect an AI client");
  if (S.mcpDone) return [head, h("section", { class: "panel pad consent done" }, icon(S.mcpDone === "allow" ? "check" : "x"),
    h("h2", null, S.mcpDone === "allow" ? "Connected. You can return to your AI client." : "Declined. Nothing was shared."))];
  if (!r) return [head, snapshotMessage(S.mcpReqError ? errText(S.mcpReqError) : "Loading the request…", false)];
  const pick = { role: r.may.includes("deploy") && r.scope.includes("propose") ? "deploy" : "read" };
  const choice = (role) => h("label", { class: "consent-choice" },
    h("input", { type: "radio", name: "consent-role", value: role, checked: pick.role === role ? "" : null, onchange: () => { pick.role = role; } }),
    h("span", null, h("b", null, role === "deploy" ? "Read and propose" : "Read only"), h("small", null, SCOPE_TEXT[role])));
  const decide = async (allow) => {
    for (const b of document.querySelectorAll(".consent button")) b.disabled = true;
    try {
      const res = await api("/api/mcp/decide", { method: "POST", body: JSON.stringify({ id: r.id, allow, role: pick.role }) });
      S.mcpDone = allow ? "allow" : "deny";
      render();
      location.assign(res.redirect);
    } catch (e) {
      for (const b of document.querySelectorAll(".consent button")) b.disabled = false;
      toast("bad", "Could not finish", e.hint || e.message);
    }
  };
  return [head, h("section", { class: "panel consent", "aria-label": "Sign-in request" },
    h("div", { class: "consent-who" }, h("span", { class: "consent-mark" }, icon("spark")),
      h("div", null, h("span", { class: "consent-kicker" }, "Sign-in request"), h("h2", null, r.client), h("p", { class: "muted" },
        r.verified_host ? ["Identity published by ", h("b", null, r.verified_host)] : "Named itself; this name is not verified"))),
    h("p", { class: "consent-ask" }, `wants to use this server through `, h("code", null, r.server)),
    r.needs ? h("p", { class: "note warn" }, icon("alert"), `Approving needs ${r.needs}. This session is read-only.`)
      : h("fieldset", { class: "consent-choices" }, h("legend", null, "It may"), r.may.map(choice)),
    h("ul", { class: "consent-facts" },
      h("li", null, icon("shield"), h("span", null, "Never changes anything by itself. Rollbacks it prepares wait for you here.")),
      h("li", null, icon("lock"), h("span", null, "Never sees secrets. You can disconnect it any time under Access.")),
      h("li", null, icon("undo"), h("span", null, "Afterwards your browser returns to ", h("b", null, r.redirect_host), "."))),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => decide(false) }, "Decline"),
      r.needs ? null : h("button", { class: "btn primary", onclick: () => decide(true) }, "Allow")),
    h("p", { class: "muted small" }, `This request expires in ${Math.max(1, Math.round(r.expires_in / 60))} min.`))];
}

// ------------------------------------------------------------------ connect + render
// the screens before a session: a night-ink side that says where you are, a paper side that says how to get in
const APPNAME = () => (document.querySelector('meta[name="application-name"]')?.content || "Console").split(" ");
function gateSide(facts) {
  const [product, console_ = ""] = APPNAME();
  return h("aside", { class: "gate-side" },
    h("div", { class: "gate-brand" }, brandMark(), h("div", null, h("b", null, product), console_ ? h("small", null, console_) : null)),
    h("div", { class: "gate-station" }, h("span", { class: "gate-lamp", "aria-hidden": "true" }), h("span", null, "This server"),
      h("code", null, location.host)),
    h("ul", { class: "gate-facts" }, facts.map(([i, t]) => h("li", null, icon(i), h("span", null, t)))));
}
function gate(facts, ...main) {
  return h("div", { class: "gate" }, gateSide(facts), h("main", { class: "gate-main" }, ...main));
}
function viewConnect() {
  const roles = [["Read-only", "See everything, change nothing.", "sudo pctl console"],
    ["Deploy", "Also roll back and approve releases.", "sudo pctl console --role deploy"],
    ["Admin", "Also connect integrations and launch apps.", "sudo pctl console --role admin"]];
  const copy = (c) => h("button", { class: "btn ghost", type: "button", "aria-label": `Copy: ${c}`, onclick: () => {
    if (navigator.clipboard) navigator.clipboard.writeText(c).then(() => toast("ok", "Copied", c), () => toast("bad", "Copy failed", "Select the command and copy it by hand."));
    else toast("bad", "Copy is not available here", "Select the command and copy it by hand.");
  } }, icon("copy"));
  return gate([["lock", "No password to steal: every session starts on the server, over SSH."],
    ["undo", "Links work once and end on their own within 12 hours."],
    ["shield", "Nothing is stored on disk in this browser."]],
  h("h1", null, "Open a session"),
    h("p", { class: "lede" }, "Bridge only accepts short-lived links made on the server. Run one of these over SSH; it prints a link that opens Bridge in this browser."),
    S.notice ? h("p", { class: "notice", role: "status" }, icon("info"), S.notice) : null,
    h("ol", { class: "gate-roles", "aria-label": "Session roles" }, roles.map(([name, what, cmd]) => h("li", null,
      h("div", { class: "gate-role" }, h("b", null, name), h("span", null, what)),
      h("div", { class: "gate-cmd" }, h("code", null, cmd), copy(cmd))))),
    h("p", { class: "muted" }, "Pick the smallest role that does the job. Any session can be ended early from the Access page."),
    S.accessError ? h("p", { class: "igerr" }, icon("alert"), `Signed in through Cloudflare Access, but no console session: ${S.accessError}`) : null);
}
// passkeys: WebAuthn options travel as JSON with binary fields in base64url (webauthn.py)
const b64uBytes = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const bytesB64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const passkeysWork = () => !!(window.PublicKeyCredential && navigator.credentials);
async function passkeyGet(o) {
  const c = await navigator.credentials.get({ publicKey: { ...o, challenge: b64uBytes(o.challenge),
    allowCredentials: (o.allowCredentials || []).map((x) => ({ ...x, id: b64uBytes(x.id) })) } });
  const r = c.response;
  return { id: c.id, type: c.type, response: { clientDataJSON: bytesB64u(r.clientDataJSON), authenticatorData: bytesB64u(r.authenticatorData),
    signature: bytesB64u(r.signature), userHandle: r.userHandle ? bytesB64u(r.userHandle) : null } };
}
async function passkeyCreate(o) {
  const c = await navigator.credentials.create({ publicKey: { ...o, challenge: b64uBytes(o.challenge), user: { ...o.user, id: b64uBytes(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: b64uBytes(x.id) })) } });
  const r = c.response;
  return { id: c.id, type: c.type, response: { clientDataJSON: bytesB64u(r.clientDataJSON), attestationObject: bytesB64u(r.attestationObject),
    transports: r.getTransports ? r.getTransports() : [] } };
}
// what a browser says when a person closes the passkey sheet, in words a person uses
const passkeyError = (x) => x?.name === "NotAllowedError" ? "The passkey request was cancelled or timed out." : x?.name === "InvalidStateError"
  ? "This device already has a passkey for this account." : x?.message || String(x);
async function post(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  const b = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(b.error || `HTTP ${r.status}`); e.status = r.status; throw e; }
  return b;
}
function startSession(b) {
  S.token = b.token; S.role = b.role; S.web = true; S.login = true; S.loginError = null; S.notice = null; S.warned = false;
  S.session = { role: b.role, via: "web", web: true, expires: Math.floor(Date.now() / 1000) + (b.expires_in || 3600) };
  sessionStorage.setItem("paas.token", b.token);
  if (location.pathname !== "/") history.replaceState(null, "", "/#/");
  else if (location.hash.startsWith("#/invite/")) history.replaceState(null, "", "/#/");
  S.route = parse(); render(); route();
}
async function ssoBegin(invite) {
  const b = await post("/api/session/sso/begin", invite ? { invite } : {});
  location.assign(b.url);
}
// web sign-in (docs/team.md): a passkey, a password with a code from an authenticator app, or single sign-on
function viewLogin() {
  const m = S.methods || { password: true };
  const err = h("p", { class: "igerr", role: "alert", hidden: !S.loginError }, S.loginError || "");
  const fail = (x) => { S.loginError = x.message; err.textContent = S.loginError; err.hidden = false; };
  const keyBtn = m.passkey && passkeysWork() ? h("button", { class: "btn primary wide", type: "button", onclick: async () => {
    keyBtn.disabled = true; err.hidden = true;
    try {
      const beg = await post("/api/session/passkey/begin");
      startSession(await post("/api/session/passkey/finish", { id: beg.id, credential: await passkeyGet(beg.options) })); return;
    } catch (x) { fail({ message: x.status ? x.message : passkeyError(x) }); }
    keyBtn.disabled = false;
  } }, icon("key"), "Sign in with a passkey") : null;
  const ssoBtn = m.sso ? h("button", { class: `btn ${keyBtn ? "" : "primary "}wide`, type: "button", onclick: async () => {
    ssoBtn.disabled = true; try { await ssoBegin(); } catch (x) { fail(x); ssoBtn.disabled = false; }
  } }, icon("shield"), `Continue with ${m.sso.label}`) : null;
  let form = null;
  if (m.password) {
    const email = h("input", { class: "input", id: "login-email", type: "email", autocomplete: "username webauthn", maxlength: "320", spellcheck: "false" });
    const pw = h("input", { class: "input", id: "login-pw", type: "password", autocomplete: "current-password", required: true, maxlength: "1024" });
    const code = h("input", { class: "input", id: "login-code", type: "text", inputmode: "numeric", autocomplete: "one-time-code", pattern: "[0-9]{6}", maxlength: "6", required: true });
    const btn = h("button", { class: `btn ${keyBtn || ssoBtn ? "" : "primary"}`, type: "submit" }, "Sign in");
    form = h("form", { class: "login", onsubmit: async (e) => {
      e.preventDefault(); btn.disabled = true; err.hidden = true;
      try {
        const b = await post("/api/session/login", { email: email.value.trim(), password: pw.value, code: code.value.replace(/\s/g, "") });
        pw.value = ""; startSession(b); return;
      } catch (x) { fail(x); }
      code.value = ""; btn.disabled = false; code.focus();
    } },
      h("div", { class: "field" }, h("label", { for: "login-email" }, "Email ", m.owner ? h("small", null, "leave it empty for the owner set up over SSH") : null), email),
      h("div", { class: "field" }, h("label", { for: "login-pw" }, "Password"), pw),
      h("div", { class: "field" }, h("label", { for: "login-code" }, "Code ", h("small", null, "from your authenticator app")), code),
      btn);
    setTimeout(() => (keyBtn || email).focus(), 0);
  } else setTimeout(() => (keyBtn || ssoBtn)?.focus(), 0);
  const quick = [keyBtn, ssoBtn].filter(Boolean);
  return gate([["key", "Passkeys stay on your device; this server keeps only their public half."],
    ["undo", "Sessions end after an hour or when you sign out."],
    ["shield", "Repeated failures close sign-in for a while; SSH always works."]],
  h("h1", null, "Sign in"), h("p", { class: "lede" }, "Use the way you set up when you were invited."),
    S.notice ? h("p", { class: "notice", role: "status" }, icon("info"), S.notice) : null,
    quick.length ? h("div", { class: "login-quick" }, quick) : null,
    quick.length && form ? h("div", { class: "login-or", role: "separator" }, h("span", null, "or with a password")) : null,
    form, err,
    h("p", { class: "muted" }, "No account yet? An admin sends you an invitation link."));
}
async function signOut() {
  try { await api("/api/session/logout", { method: "POST", body: "{}" }); } catch { /* the session may already be gone */ }
  S.notice = "You signed out. The session is ended on the server too.";
  clearSession();
}
const PAGES = {
  "": ["Overview", viewOverview], apps: ["Applications", viewFleet], deployments: ["Deployments", viewDeployments],
  activity: ["Activity", viewActivity], platform: ["Platform", viewPlatform], data: ["Data", later("Data", () => viewData())],
  doctor: ["Doctor", viewDoctor], recovery: ["Recovery", later("Recovery", () => viewRecovery())], situation: ["Situation", later("Situation", () => viewSituation())],
  integrations: ["Integrations", later("Integrations", () => viewIntegrations())], launch: ["Launch", later("Launch an app", () => viewLaunch())], access: ["Access", viewAccess],
  authorize: ["Connect an AI client", viewAuthorize],
};

function render() {
  const root = $("#app");
  $(".skip-link").hidden = !S.token;
  if (!S.token) {
    delete root.dataset.view;
    root.replaceChildren(S.invite ? (peopleReady() ? viewInvite(S.invite) : gate([], h("div", { class: "skeleton", style: "width:60%" })))
      : S.login ? viewLogin() : viewConnect());
    document.title = APPNAME().join(" ");
    return;
  }
  const current = JSON.stringify(S.route);
  const sameView = root.dataset.view === current;
  const focused = root.contains(document.activeElement) ? document.activeElement : null;
  const label = focused?.getAttribute("aria-label");
  const href = focused?.getAttribute("href");
  const selection = Number.isInteger(focused?.selectionStart) ? [focused.selectionStart, focused.selectionEnd, focused.selectionDirection] : null;
  const disclosures = sameView ? new Set([...root.querySelectorAll("[data-disclosure][open]")].map((node) => node.dataset.disclosure)) : new Set();
  const key = S.route[0] || "";
  const [title, view] = Object.hasOwn(PAGES, key) ? PAGES[key] : ["Not found", () =>
    [viewHeading("Not found"), h("a", { class: "btn", href: "#/" }, "Back to overview")]];
  const page = appTarget(S.route) ? viewApp() : { crumbs: crumb(h("b", null, title)), body: view() };
  const layout = shell(page.crumbs, page.body);
  root.replaceChildren(layout);
  root.dataset.view = current;
  if (!appTarget(S.route)) sectionJump(root.querySelector(".page"), key);
  document.title = S.data ? `${title} · ${INST()} · ${CONSOLE()}` : title;
  for (const node of root.querySelectorAll("[data-disclosure]")) {
    if (!disclosures.has(node.dataset.disclosure)) continue;
    node.setAttribute("open", "");
    if (node.classList.contains("finding")) node.querySelector("button")?.setAttribute("aria-expanded", "true");
  }
  if (!focused) return;
  let next = null;
  if (focused.matches("[role='tab']")) next = root.querySelector("[role='tab'][aria-selected='true']");
  else if (sameView) {
    if (focused.isConnected) next = focused;
    else if (focused.id) next = root.querySelector("#" + CSS.escape(focused.id));
    else if (label) next = root.querySelector(`[aria-label="${CSS.escape(label)}"]`);
    else if (focused.closest("[data-disclosure]")) {
      const key = focused.closest("[data-disclosure]").dataset.disclosure;
      next = root.querySelector(`[data-disclosure="${CSS.escape(key)}"] > ${focused.localName}`);
    }
    else if (href) next = root.querySelector(`a[href="${CSS.escape(href)}"]`);
  }
  if (!next || !next.getClientRects().length) {
    next = root.querySelector("h1") || root.querySelector("main");
    next.tabIndex = -1;
  }
  next.focus({ preventScroll: true });
  if (selection && (next === focused || (label && next.getAttribute("aria-label") === label) || (focused.id && focused.id === next.id))) next.setSelectionRange(...selection);
}

// Long pages: a row of their sections under the heading. It stays under the top bar, jumps on a click and marks
// the section being read (the last heading above the top third of the window).
const JUMP = new Set(["platform", "situation", "recovery", "integrations"]);
let jumpBar = null;
function sectionJump(page, key) {
  jumpBar = null;
  if (!page || !JUMP.has(key)) return;
  const heads = [...page.querySelectorAll("h2")].filter((x) => !x.closest("details, .scrim"));
  if (heads.length < 4) return;
  const name = (x) => (x.firstChild?.textContent || x.textContent).split(" · ")[0].trim();
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const chips = heads.map((x) => {
    x.dataset.jump = "";
    return h("button", { type: "button", "aria-label": name(x), onclick: () => x.scrollIntoView({ block: "start", behavior: reduce ? "auto" : "smooth" }) }, name(x));
  });
  // right under the heading and its introduction
  let at = page.firstElementChild;
  while (at && at.matches("h1, header.view-heading, p.lede, .banner")) at = at.nextElementSibling;
  jumpBar = { heads, chips, el: h("nav", { class: "jump", "aria-label": "Sections on this page" }, chips) };
  page.insertBefore(jumpBar.el, at);
  markSection();
}
function markSection() {
  if (!jumpBar?.el.isConnected) return;
  const line = innerHeight / 3;
  let i = 0;
  jumpBar.heads.forEach((x, j) => { if (x.getBoundingClientRect().top < line) i = j; });
  if (innerHeight + scrollY >= document.documentElement.scrollHeight - 4) i = jumpBar.heads.length - 1;
  jumpBar.chips.forEach((c, j) => c.setAttribute("aria-current", String(j === i)));
}
let jumpFrame = 0;
document.addEventListener("scroll", () => { if (!jumpFrame) jumpFrame = requestAnimationFrame(() => { jumpFrame = 0; markSection(); }); }, { capture: true, passive: true });

// ------------------------------------------------------------------ keyboard
let pending = "";
document.addEventListener("keydown", (e) => {
  const typing = /INPUT|TEXTAREA|SELECT/.test((e.target || {}).tagName || "");
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); if (S.token && !$(".scrim")) palette(); return; }
  if (e.key === "Escape" && S.menuOpen) {
    $(".mobile-menu")?.click();
    return;
  }
  if (!S.token || typing || $(".scrim") || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "/") { e.preventDefault(); palette(); return; }
  if (e.key === "?") return shortcuts();
  if (e.key === "t") return toggleTheme();
  if (e.key === "a") return openAsk();
  if (pending === "g") { pending = ""; const m = { o: "#/", f: "#/apps", b: "#/deployments", w: "#/situation", a: "#/activity", d: "#/doctor", p: "#/platform", i: "#/integrations", l: "#/launch", r: "#/recovery", s: "#/data", k: "#/access" }[e.key]; if (m) go(m); return; }
  if (e.key === "n") return go("#/launch");
  if (e.key === "g") { pending = "g"; setTimeout(() => (pending = ""), 900); return; }
  if (appTarget(S.route) && S.app) {
    const rels = releaseList(S.app), i = rels.findIndex((r) => r.rid === S.sel[S.sel.length - 1]);
    const show = () => (S.tab === "history" ? render() : go(appHref(S.app.app, S.app.env, "history")));
    if (e.key === "[" && i > 0) { S.sel = [rels[i - 1].rid]; show(); }
    if (e.key === "]" && i < rels.length - 1) { S.sel = [rels[i + 1].rid]; show(); }
    if (e.key === "c" && S.app.active && S.sel[0] && S.sel[0] !== S.app.active.release) { S.sel = [S.app.active.release, S.sel[0]]; show(); }
    if (e.key === "l") go(appHref(S.app.app, S.app.env, "logs"));
  }
});
$(".skip-link").addEventListener("click", (e) => {
  e.preventDefault();
  $("#main")?.focus();
});
window.addEventListener("hashchange", route);
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible" && S.token) refresh(true); });
(async function boot() {
  const invite = location.hash.match(/^#\/invite\/([\w-]{20,})$/);
  if (invite) { S.invite = invite[1]; S.token = null; render(); return; }      // an invitation opens without a session
  if (location.pathname === "/sso/callback") {                                    // back from the single sign-on provider
    const q = new URLSearchParams(location.search);
    history.replaceState(null, "", "/#/");
    S.login = true;
    try {
      if (q.get("error")) throw new Error(q.get("error_description") || q.get("error"));
      startSession(await post("/api/session/sso/finish", { code: q.get("code") || "", state: q.get("state") || "" })); return;
    } catch (e) { S.loginError = `Single sign-on did not complete: ${e.message}`; }
  }
  if (!S.token && !loopback) {   // behind Cloudflare Access
    try {
      const r = await fetch("/api/session/access", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const b = await r.json().catch(() => ({}));
      if (r.ok && b.token) { S.token = b.token; S.role = b.role; sessionStorage.setItem("paas.token", b.token); }
      else if (b.login) { S.login = true; S.methods = b.methods; }
      else S.accessError = b.error || `HTTP ${r.status}`;
    } catch (e) { S.accessError = e.message; }
  }
  if (location.pathname === "/github-callback" && S.token) { pagesReady(); await LAZY["pages.js"]; await githubCallback(); }
  if (!S.token) { render(); return; }
  S.data = recall("overview"); S.deploys = recall("deploys");
  SI.data = recall("situation");   // Data and Recovery recall theirs when pages.js loads
  try {
    const me = await api("/api/session");
    S.role = me.role;
    S.web = !!me.web;
    S.session = me;
    S.notice = null;
    if (S.web) S.login = true;
  } catch { /* refresh can recover after a temporary connection failure */ }
  route();
})();
