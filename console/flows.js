/* What the Overview and every page need from the flows: roles, getting started, production readiness, the
 * situation briefing, the typed confirmation. The pages themselves (Integrations, Launch, Situation, Recovery, Data)
 * are in pages.js, loaded on first use. Shares app.js helpers (h, icon, api, S, toast, overlay, timeTag). */
"use strict";

const isAdmin = () => S.role === "admin";
const needAdmin = "Needs an admin session: sudo pctl console --role admin";
// ================================================================== production readiness
const RD = { data: null, at: 0, open: null };
function readinessPanel() {
  if (Date.now() - RD.at > 60000) {
    RD.at = Date.now();
    const token = S.token;
    api("/api/readiness").then((r) => {
      if (S.token !== token) return;
      RD.data = r;
      if (!S.route.length) render();
    }).catch(() => {});
  }
  const r = RD.data; if (!r) return null;
  const open = RD.open == null ? false : RD.open;
  const gaps = r.items.filter((i) => !i.ok);
  return h("section", { class: "ready" }, h("button", { class: "ready-h", "aria-expanded": String(open), onclick: () => { RD.open = !open; render(); } },
      h("span", null, h("b", null, "Production readiness"), h("small", null, ` ${r.ready} of ${r.total} verified`)),
      h("span", { class: "segs", role: "img", "aria-label": `${r.ready} of ${r.total} readiness checks verified` }, r.items.map((i) => h("i", { class: i.ok ? "on" : "", title: i.label }))),
      icon("chev", open ? "rot" : "")),
    open ? h("ul", { class: "ready-l" }, r.items.map((i) => h("li", { class: i.ok ? "ok" : "" }, icon(i.ok ? "check" : "box"),
      h("div", null, h("span", null, i.label), h("small", null, i.detail), i.action ? h("small", { class: "next" }, "Next: ", i.action) : null)))) : null,
    !open && gaps.length ? h("div", { class: "ready-next muted" }, "Next: ", gaps[0].action) : null);
}

// ================================================================== getting started
// The same list as `pctl guide`, until a new installation has what it needs: each step says what is true now, and the one
// next step says how to do it. Steps that only root on the server can do show the command; the rest open the page for it.
const GD = { data: null, at: 0, open: null };
// [page, label, admin only, the page is the step's alternative (shown in place of its "or" line)]
const GUIDE_PAGES = { visitors: ["#/integrations", "Use a Cloudflare Tunnel instead", false, true], app: ["#/launch", "Launch an app", true],
  signin: ["#/access", "Open Access"], backups: ["#/recovery", "Open Recovery"],
  notify: ["#/integrations", "Connect it in Integrations", true] };
function copyCommand(c) {
  return h("button", { class: "btn ghost", "aria-label": "Copy command", title: "Copy",
    onclick: () => { navigator.clipboard && navigator.clipboard.writeText(c); toast("ok", "Copied", c); } }, icon("copy"));
}
function guideNext(s) {
  const page = GUIDE_PAGES[s.id];
  const canOpen = page && (!page[2] || isAdmin());
  // reaching the console is what the app step's commands are for: here it is already open
  const cmds = s.id === "app" && canOpen ? [] : s.next.filter((c) => !c.startsWith("#"));
  const alt = canOpen && page[3];
  const link = canOpen ? h("a", { class: alt ? "btn" : "btn primary", href: page[0] }, page[1], icon("chev")) : null;
  return h("div", { class: "guide-next" },
    alt ? null : link,
    cmds.map((c) => { const [cmd, note] = c.split(/\s{2,}#\s*/); return h("div", { class: "cmd" }, h("code", { title: note || null }, cmd), copyCommand(cmd)); }),
    cmds.length ? h("small", { class: "muted" }, "On the server, as root.") : null,
    alt ? link : s.or ? h("small", { class: "muted" }, "Or: ", s.or) : null);
}
function guidePanel() {
  if (Date.now() - GD.at > 60000) {
    GD.at = Date.now();
    const token = S.token;
    api("/api/guide").then((g) => {
      if (S.token !== token) return;
      GD.data = g;
      if (!S.route.length) render();
    }).catch(() => {});
  }
  const g = GD.data; if (!g || g.ready) return null;
  const open = GD.open == null ? g.done <= 2 : GD.open;   // open on a fresh server; later one line with the next step
  const title = (id) => (g.steps.find((x) => x.id === id) || {}).title;
  return h("section", { class: "ready guide", "aria-label": "Getting started" },
    h("button", { class: "ready-h", "aria-expanded": String(open), onclick: () => { GD.open = !open; render(); } },
      h("span", null, h("b", null, "Getting started"), h("small", null, ` ${g.done} of ${g.total} in place`)),
      h("span", { class: "segs", role: "img", "aria-label": `${g.done} of ${g.total} steps in place` }, g.steps.map((s) => h("i", { class: s.done ? "on" : "", title: s.title }))),
      icon("chev", open ? "rot" : "")),
    open ? h("ol", { class: "guide-l" }, g.steps.map((s) => h("li", { class: [s.done ? "ok" : "", s.id === g.next ? "now" : "", s.waiting ? "wait" : ""].join(" ").trim() },
      icon(s.done ? "check" : "box"),
      h("div", null, h("span", null, s.title, s.optional && !s.done ? h("small", { class: "tag" }, " optional") : null),
        h("small", null, s.waiting ? `${s.detail} · after: ${title(s.needs)}` : s.detail),
        s.id === g.next ? guideNext(s) : null)))) : null,
    !open && g.next ? h("div", { class: "ready-next muted" }, "Next: ", title(g.next)) : null);
}

function confirmTyped(title, text, word, label, onOk) {   // one pattern for every consequential action
  const input = h("input", { class: "input", style: "width:100%", "aria-label": `Type ${word} to confirm`, autocomplete: "off", spellcheck: "false" });
  const ok = h("button", { class: "btn primary", disabled: true }, label);
  input.addEventListener("input", () => { ok.disabled = input.value !== word; });
  const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": title }, h("h3", null, title), h("p", null, text),
    h("label", { class: "muted" }, "Type ", h("code", null, word), " to confirm"), input,
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), ok)));
  input.focus();
  ok.addEventListener("click", () => { close(); onOk(); });
}

// ================================================================== situation
// The six questions, answered from the engine in pctl/situation.py. Sentence first, evidence on demand.
const SI = { data: null, at: 0 };
function loadSituation(force) {
  if (!force && Date.now() - SI.at < 30000) return;
  const token = S.token;
  SI.at = Date.now();
  api("/api/situation").then((d) => {
    if (S.token !== token) return;
    SI.data = d; remember("situation", d);
    if (["situation", undefined].includes(S.route[0])) render();
  }).catch(() => { /* the overview stays usable */ });
}
// sentence case for a server's lower-case reason, but never for a host name or a command
const sentence = (t) => (!t || /^[\w-]+\.[a-z]/i.test(t) || /^(?:pctl|sudo) /.test(t) ? t : cap(t));
const ENGINE = { postgres: ["PostgreSQL", "P"], mariadb: ["MariaDB", "M"], valkey: ["Valkey", "V"], s3: ["S3 buckets", "B"], supabase: ["Supabase plane", "S"] };
const engine = (k) => ENGINE[k] || [k, String(k || "?")[0].toUpperCase()];   // a kind this console predates still renders
