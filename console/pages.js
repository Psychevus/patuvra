/* The pages that load on first use: Integrations, Launch (repository, Docker Compose, ready-made apps), the domain,
 * Situation, Recovery, Data. Shares the globals of app.js and flows.js. Text nodes only. */
"use strict";

const STATE_ICON = { granted: ["check", "ok", "verified"], untested: ["info", "accent", "read works"], missing: ["x", "bad", "missing"],
  error: ["alert", "bad", "error"], unknown: ["info", "", "unknown"] };

// ================================================================== integration center
const IG = { data: null, loading: false, busy: {} };
async function loadIntegrations(force) {
  if (IG.loading || (IG.data && !force)) return;
  IG.loading = true;
  try { IG.data = await api("/api/integrations"); } catch (e) { if (e.message !== "unauthorized") toast("bad", "Could not load integrations", e.message); }
  IG.loading = false; render();
}
function capRow(label, st) {
  const [ic, cls, word] = STATE_ICON[(st && st.state) || "unknown"] || STATE_ICON.unknown;
  return h("li", { class: `cap ${cls}` }, icon(ic), h("div", null, h("span", null, label), st && st.detail ? h("small", null, st.detail) : null),
    h("span", { class: `pill ${cls}` }, st ? word : "not checked"));
}
function providerStatus(p) {
  if (!p.connected) return h("span", { class: "pill" }, "not connected");
  const s = (p.status && p.status.status) || "unknown";
  return h("span", { class: `pill ${s === "connected" ? "ok" : s === "needs attention" ? "warn" : "bad"}` }, s);
}
function providerCard(p) {
  const st = p.status || {}, caps = st.caps || {};
  const busy = IG.busy[p.id];
  const act = (label, fn, cls = "btn", extra = {}) => h("button", { class: cls, disabled: !isAdmin() || busy, title: isAdmin() ? null : needAdmin, onclick: fn, ...extra }, label);
  const actions = p.connected
    ? [act("Check now", () => igAction(p, "check")), p.id === "r2" ? act("Verify deletion protection", () => igAction(p, "verify-lock"), "btn primary") : null,
       act("Disconnect", () => igDisconnect(p), "btn ghost danger")]
    : [act(p.setup === "manifest" ? "Create GitHub App" : "Connect", () => (p.setup === "manifest" ? githubStart() : connectFlow(p)), "btn primary")];
  return h("article", { class: "provider", id: `ig-${p.id}` },
    h("header", null, h("div", null, h("span", { class: "eyebrow" }, p.group), h("h3", null, p.name), h("small", null, p.credential)), providerStatus(p)),
    st.identity ? h("div", { class: "identity" }, icon("shield"), h("span", null, st.identity), st.checked_at ? h("small", null, " · checked ", timeTag(st.checked_at)) : null) : null,
    st.error ? h("div", { class: "igerr" }, icon("alert"), st.error) : null,
    h("ul", { class: "caps" }, Object.entries(p.caps).map(([k, label]) => capRow(label, p.connected ? caps[k] : null))),
    (st.actions || []).length ? h("div", { class: "todo" }, (st.actions || []).map((a) => h("div", null, icon("chev"), a.link ? h("a", { href: a.link, target: "_blank", rel: "noopener noreferrer" }, a.text) : a.text))) : null,
    (st.notes || []).length ? h("div", { class: "notes muted" }, st.notes.map((n) => h("div", null, n))) : null,
    h("details", { class: "never" }, h("summary", null, `What ${PN()} can never do with it`), h("ul", null, p.never.map((n) => h("li", null, n)))),
    h("footer", null, actions, isAdmin() ? null : h("small", { class: "muted" }, "Admin session needed")));
}
async function igAction(p, what) {
  IG.busy[p.id] = true; render();
  try {
    const res = await api(`/api/integrations/${what}`, { method: "POST", body: JSON.stringify({ provider: p.id }) });
    const lock = res.caps && res.caps.lock;
    if (what === "verify-lock") toast(lock && lock.state === "granted" ? "ok" : "bad", lock && lock.state === "granted" ? "Deletion protection verified" : "Backups are not protected", lock && lock.detail);
    else toast(res.status === "connected" ? "ok" : "info", `${p.name}: ${res.status}`, res.error || null);
  } catch (e) { toast("bad", `${p.name}`, e.hint || e.message); }
  IG.busy[p.id] = false; await loadIntegrations(true);
}
function igDisconnect(p) {
  const input = h("input", { class: "input", style: "width:100%", "aria-label": `Type ${p.id} to confirm`, autocomplete: "off", spellcheck: "false" });
  const ok = h("button", { class: "btn danger", disabled: true }, "Disconnect");
  input.addEventListener("input", () => { ok.disabled = input.value !== p.id; });
  const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": `Disconnect ${p.name}` }, h("h3", null, `Disconnect ${p.name}?`),
    h("p", null, "The stored credential is deleted from this host. Revoke it at the provider as well."),
    h("label", { class: "muted" }, "Type ", h("code", null, p.id), " to confirm"), input,
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), ok)));
  input.focus();
  ok.addEventListener("click", async () => {
    try { await api("/api/integrations/disconnect", { method: "POST", body: JSON.stringify({ provider: p.id, confirm: p.id }) }); toast("ok", `${p.name} disconnected`, "Revoke the credential at the provider too."); }
    catch (e) { toast("bad", "Disconnect failed", e.message); }
    close(); loadIntegrations(true);
  });
}
function connectFlow(p) {
  const inputs = {};
  const fields = p.fields.map((f) => {
    const id = `f-${p.id}-${f.key}`;
    const el = f.choices ? h("select", { class: "input", id, onchange: () => shown() }, f.choices.map(([v, label]) => h("option", { value: v }, label)))
      : f.multiline ? h("textarea", { class: "input", id, rows: "5", spellcheck: "false", autocomplete: "off" })
      : h("input", { class: "input", id, type: f.secret ? "password" : "text", spellcheck: "false", autocomplete: f.secret ? "new-password" : "off", placeholder: f.placeholder });
    inputs[f.key] = el;
    return h("div", { class: "field", "data-key": f.key }, h("label", { for: id }, f.label, f.optional && !f.only ? h("small", null, " optional") : null, f.secret ? h("small", null, " · stored encrypted, never shown again") : null), el);
  });
  // a field that applies to one choice only (the endpoint of "Other") is shown for it alone
  const shown = () => p.fields.forEach((f, i) => { if (f.only) fields[i].hidden = !Object.entries(f.only).every(([k, v]) => inputs[k]?.value === v); });
  shown();
  const out = h("div", { class: "probe", "aria-live": "polite" });
  const save = h("button", { class: "btn primary" }, "Test & save");
  const close = overlay(h("div", { class: "modal wide", role: "dialog", "aria-label": `Connect ${p.name}` },
    h("h3", null, `Connect ${p.name}`), h("p", null, `${p.credential}. ${PN()} ${p.check || "tests it with read-only calls"} before storing anything.`),
    p.steps.length ? h("ol", { class: "steps" }, p.steps.map((s) => h("li", null, s))) : null,
    p.link ? h("p", null, h("a", { class: "btn", href: p.link, target: "_blank", rel: "noopener noreferrer" }, icon("chev"), "Open the provider page")) : null,
    fields, out, h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), save)));
  (inputs[p.fields[0].key] || {}).focus && inputs[p.fields[0].key].focus();
  save.addEventListener("click", async () => {
    save.disabled = true; save.textContent = "Testing…"; out.replaceChildren(h("div", { class: "skeleton" }));
    const values = Object.fromEntries(Object.entries(inputs).map(([k, el]) => [k, el.value]));
    try {
      const res = await api("/api/integrations/connect", { method: "POST", body: JSON.stringify({ provider: p.id, fields: values }) });
      for (const el of Object.values(inputs)) if (el.type === "password" || el.tagName === "TEXTAREA") el.value = "";
      if (!res.saved) { out.replaceChildren(h("div", { class: "igerr" }, icon("alert"), res.error || "Rejected"), h("p", { class: "muted" }, "Nothing was stored.")); save.disabled = false; save.textContent = "Test & save"; return; }
      close(); toast(res.status === "connected" ? "ok" : "info", `${p.name} connected`, res.identity); loadIntegrations(true);
    } catch (e) { out.replaceChildren(h("div", { class: "igerr" }, icon("alert"), e.hint || e.message)); save.disabled = false; save.textContent = "Test & save"; }
  });
}
async function githubStart() {
  const org = h("input", { class: "input", placeholder: "leave empty for your personal account", "aria-label": "GitHub organization", autocomplete: "off" });
  const goBtn = h("button", { class: "btn primary" }, "Continue on GitHub");
  const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": "Create GitHub App" }, h("h3", null, "Create a read-only GitHub App"),
    h("p", null, "GitHub shows you the app with these permissions: Contents read, Actions read, Metadata. You click Create, then pick the repositories. The platform receives the app key once, encrypts it, and can never push, merge or read secrets."),
    h("div", { class: "field" }, h("label", null, "Organization (optional)"), org),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), goBtn)));
  goBtn.addEventListener("click", async () => {
    goBtn.disabled = true;
    try {
      const r = await api("/api/integrations/github/start", { method: "POST", body: JSON.stringify({ origin: location.origin, org: org.value.trim() }) });
      const form = h("form", { method: "post", action: r.action }, h("input", { type: "hidden", name: "manifest", value: r.manifest }));
      document.body.append(form); form.submit();
    } catch (e) { goBtn.disabled = false; toast("bad", "Could not start", e.hint || e.message); }
  });
}
async function githubCallback() {  // GitHub redirects the browser here after "Create" (code) and after "Install" (installation_id)
  const q = new URLSearchParams(location.search);
  history.replaceState(null, "", "/#/integrations");
  try {
    if (q.get("code")) {
      const res = await api("/api/integrations/github/finish", { method: "POST", body: JSON.stringify({ code: q.get("code"), state: q.get("state") }) });
      toast(res.saved ? "ok" : "bad", res.saved ? "GitHub App created" : "GitHub connection failed", res.identity || res.error);
    } else if (q.get("installation_id")) {
      const res = await api("/api/integrations/check", { method: "POST", body: JSON.stringify({ provider: "github" }) });
      toast("ok", "GitHub installation updated", (res.caps && res.caps["repo.read"] && res.caps["repo.read"].detail) || res.status);
    }
  } catch (e) { toast("bad", "GitHub", e.hint || e.message); }
  IG.data = null;
}
function viewIntegrations() {
  loadIntegrations();
  const d = IG.data;
  const head = [h("h1", null, "Integrations"), h("p", { class: "lede" }, `What ${PN()} can do right now, and which connection unlocks the rest. Every credential is narrowly scoped, tested with read-only calls, encrypted on this host and never shown again.`)];
  if (!isAdmin()) head.push(h("div", { class: "hint" }, icon("info"), h("span", null, "You can look around. Connecting needs an admin session: ", h("code", null, "sudo pctl console --role admin"))));
  if (!d) return [...head, h("div", { class: "panel", style: "padding:16px" }, h("div", { class: "skeleton" }))];
  const ready = d.features.filter((f) => f.ready).length;
  const jump = (pid) => (e) => { e.preventDefault(); const c = document.getElementById(`ig-${pid}`);
    if (c) { c.scrollIntoView({ behavior: "smooth", block: "center" }); c.classList.add("flash"); setTimeout(() => c.classList.remove("flash"), 1200); } };
  const needs = (f) => {   // one link per connection, its exact permissions in the tooltip
    const by = new Map();
    for (const m of f.missing) by.set(m.provider, [...(by.get(m.provider) || [m.provider_name]), m.label]);
    return h("div", { class: "needs" }, "Needs", [...by].map(([pid, [name, ...labels]]) =>
      h("a", { class: "need", href: "#/integrations", title: labels.join("; "), onclick: jump(pid) }, name)));
  };
  const order = [...d.features].sort((a, b) => Number(b.ready) - Number(a.ready));
  const feats = h("div", { class: "features" }, order.map((f) => h("div", { class: `feature ${f.ready ? "ready" : ""}` },
    icon(f.ready ? "check" : "box", "fi"), h("div", { class: "fb" }, h("div", { class: "ft" }, h("b", null, f.name),
      f.ready ? h("span", { class: "pill ok" }, "ready") : null), h("p", null, f.benefit), f.ready ? null : needs(f)))));
  const conn = d.providers.filter((p) => p.connected).length;
  return [...head,
    h("h2", null, `Capabilities · ${ready} of ${d.features.length} ready`), feats,
    h("h2", null, "Platform domain"), domainPanel(d.providers.find((p) => p.id === "cloudflare" && p.connected)),
    h("h2", null, `Connections · ${conn} of ${d.providers.length}`), h("div", { class: "providers" }, d.providers.map(providerCard))];
}

// ================================================================== launch wizard
const W = { step: 0, url: "", ref: "", subdir: "", analysis: null, opts: {}, proposal: null, busy: false, error: null };
const STAGES = { repo: ["Source", "Understand", "Configure", "Review", "Launch"], compose: ["File", "Understand", "Configure", "Review", "Import"] };
function wizardRail() {
  const live = W.progress && W.progress.done && W.progress.probe && W.progress.probe.status;
  return h("ol", { class: "rail-steps", tabindex: "0", "aria-label": "Launch steps" }, (STAGES[W.kind] || STAGES.repo).map((s, i) => { const done = i < W.step || (live && i === W.step);
    return h("li", { class: done ? "done" : i === W.step ? "now" : "", "aria-current": i === W.step ? "step" : null },
      h("span", { class: "n" }, done ? icon("check") : String(i + 1)), s); }));
}
const LEDE = {
  repo: () => `Point ${PN()} at a repository. It reads the code (never runs it), explains what it found with evidence, proposes a deployment that passes the platform policy, and shows exactly what will happen.`,
  compose: () => `Bring an app that already runs with Docker Compose. ${PN()} reads the file without running it, shows every change it makes to fit the platform, copies the images here pinned by digest, and keeps the secrets encrypted.`,
  catalog: () => "Reviewed open-source apps, pinned by digest. They run from this server's own registry, private until you publish them.",
};
function viewLaunch() {
  W.kind = W.kind || "repo";
  const steps = W.kind === "compose" ? [stageSource, cxUnderstand, cxConfigure, cxReview, cxLaunch] : [stageSource, stageUnderstand, stageConfigure, stageReview, stageLaunch];
  const body = steps[W.step]();
  return [h("h1", null, "Launch an app"), h("p", { class: "lede" }, (LEDE[W.kind] || LEDE.repo)()),
    h("div", { class: "launch" }, wizardRail(), h("section", { class: "stage", "aria-live": "polite" }, W.error ? h("div", { class: "igerr" }, icon("alert"), W.error) : null, body))];
}
const SOURCES = [["repo", "git", "Git repository", "Reads the code, never runs it, and proposes how to deploy it"],
  ["compose", "stack", "Docker Compose file", "Paste or upload one; its images are copied here and pinned"],
  ["catalog", "box", "Ready-made app", "Reviewed images, one click from running"]];
function sourcePicker() {
  const pick = (k) => { W.kind = k; W.error = null; render(); setTimeout(() => { const b = document.querySelector(".src.on"); if (b) b.focus(); }, 0); };
  return h("div", { class: "srcpick", role: "radiogroup", "aria-label": "What to launch" }, SOURCES.map(([k, ic, t, d], i) =>
    h("button", { class: `src ${W.kind === k ? "on" : ""}`, role: "radio", "aria-checked": String(W.kind === k), tabindex: W.kind === k ? "0" : "-1",
      onclick: () => pick(k), onkeydown: (e) => { const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (step) { e.preventDefault(); pick(SOURCES[(i + step + SOURCES.length) % SOURCES.length][0]); } } },
      icon(ic), h("span", null, h("b", null, t), h("small", null, d)))));
}
function stageSource() {
  if (W.kind === "compose") return [sourcePicker(), cxSource()];
  if (W.kind === "catalog") return [sourcePicker(), catalogSection() || h("p", { class: "muted" }, "No ready-made apps on this server.")];
  return [sourcePicker(), repoSource()];
}
// ready-made apps: reviewed images pinned by digest, copied into this server's registry before they run (pctl catalog)
const CAT = { data: null, at: 0, timer: null };
function loadCatalog(force) {
  if (!force && Date.now() - CAT.at < 15000) return;
  CAT.at = Date.now();
  api("/api/catalog").then((r) => {
    CAT.data = r;
    if (S.route[0] === "launch" && W.step === 0) render();
    clearTimeout(CAT.timer);
    if (r.apps.some((a) => a.state === "fetching")) CAT.timer = setTimeout(() => loadCatalog(true), 2000);
  }).catch(() => { CAT.data = CAT.data || { apps: [] }; });
}
async function catalogFetch(a, btn) {
  btn.disabled = true;
  try {
    const r = await api("/api/catalog/fetch", { method: "POST", body: JSON.stringify({ id: a.id }) });
    a.state = r.state; render(); loadCatalog(true);
  } catch (e) { btn.disabled = false; toast("bad", `Could not fetch ${a.title}`, e.hint || e.message); }
}
async function catalogLaunch(a, btn) {
  btn.disabled = true; W.error = null;
  try {
    W.analysis = await api("/api/onboarding/analyze", { method: "POST", body: JSON.stringify({ source: { type: "catalog", id: a.id } }) });
    W.opts = { name: a.id.replace(/[^a-z0-9-]/g, "-").slice(0, 31), environments: ["production"], memory: W.analysis.sizing.memory, private: true };
    W.url = ""; W.subdir = ""; W.step = 1;
  } catch (e) { W.error = e.hint || e.message; }
  render();
}
function catalogCard(a) {
  const st = { ready: ["ok", "on this server"], fetching: ["accent", a.progress && a.progress !== "starting" ? `fetching ${a.progress}` : "fetching…"], failed: ["bad", "fetch failed"], "not fetched": ["idle", "not fetched yet"] }[a.state] || ["idle", a.state];
  const act = a.state === "ready"
    ? h("button", { class: "btn primary", disabled: !isAdmin() || null, title: isAdmin() ? null : needAdmin, onclick: (e) => catalogLaunch(a, e.currentTarget) }, icon("rocket"), "Launch")
    : h("button", { class: "btn", disabled: !isAdmin() || a.state === "fetching" || null, title: isAdmin() ? "Copy the pinned image into this server's registry, checking every part" : needAdmin,
        onclick: (e) => catalogFetch(a, e.currentTarget) }, icon("download"), a.state === "failed" ? "Try again" : "Fetch");
  return h("div", { class: `catapp ${a.state === "ready" ? "here" : ""}`, id: `cat-${a.id}` },
    h("div", { class: "ft" }, icon("box"), h("b", null, a.title), h("small", { class: "mono" }, a.version)),
    h("p", null, a.about),
    h("div", { class: "meta" }, h("span", { class: `pill ${st[0]}` }, st[1]), h("small", null, `${a.license} · ${sizeText(a.memory)}`),
      h("a", { href: a.homepage, target: "_blank", rel: "noopener noreferrer" }, "Project site")),
    a.error ? h("small", { class: "caterr" }, a.error) : null,
    h("div", { class: "actions" }, act));
}
function catalogSection() {
  loadCatalog();
  const d = CAT.data;
  if (d && !d.apps.length) return null;
  return [h("h2", null, "Ready-made apps"),
    h("p", { class: "muted" }, "Reviewed images, pinned by digest. Fetch copies one into this server's registry and checks every part; it then runs from here, private until you publish it."),
    d ? h("div", { class: "catalog" }, d.apps.map(catalogCard)) : h("div", { class: "panel", style: "padding:16px" }, h("div", { class: "skeleton" }))];
}
const isSsh = (u) => /^(ssh:\/\/|[A-Za-z0-9_][A-Za-z0-9._-]*@[^:/\s]+:)/.test(u);
function repoSource() {
  const url = h("input", { class: "input", value: W.url, placeholder: "https://gitlab.com/group/app  or  git@github.com:owner/app.git", "aria-label": "Repository address", spellcheck: "false", autocomplete: "off" });
  const ref = h("input", { class: "input", value: W.ref, placeholder: "default branch", "aria-label": "Branch or tag", spellcheck: "false" });
  const sub = h("input", { class: "input", value: W.subdir, placeholder: "repository root", "aria-label": "Sub-directory", spellcheck: "false" });
  const app = h("input", { class: "input", value: W.app || "", placeholder: "shop", "aria-label": "App name", spellcheck: "false", autocomplete: "off" });
  const ssh = isSsh(W.url);
  const appField = h("div", { class: "field", hidden: !ssh || null }, h("label", null, "App name ", h("small", null, "its deploy key is made for this name")), app);
  // the name follows the address until a person types one of their own
  let named = !!W.app;
  app.addEventListener("input", () => { named = !!app.value.trim(); });
  url.addEventListener("input", () => { appField.hidden = !isSsh(url.value.trim()); if (!named) app.value = suggestName(url.value.trim(), sub.value.trim()); });
  const run = h("button", { class: W.conn ? "btn" : "btn primary", disabled: W.busy || !isAdmin(), title: isAdmin() ? null : needAdmin }, W.busy ? "Reading the repository…" : "Analyse");
  const go = async (fingerprint) => {
    W.url = url.value.trim(); W.ref = ref.value.trim(); W.subdir = sub.value.trim(); W.app = app.value.trim();
    W.busy = true; W.error = null; render();
    try {
      if (isSsh(W.url)) {          // a private repository: the app's deploy key, and a host key this server trusts
        W.conn = await api("/api/repo/connect", { method: "POST", body: JSON.stringify({ app: W.app, url: W.url, ...(fingerprint ? { fingerprint } : {}) }) });
        if (W.conn.state !== "ok") { W.busy = false; render(); return; }
      } else W.conn = null;
      const source = W.url.startsWith("/") ? { type: "path", path: W.url } : { type: "url", url: W.url, ref: W.ref, subdir: W.subdir, ...(isSsh(W.url) ? { app: W.app } : {}) };   // paths: test VM only
      W.analysis = await api("/api/onboarding/analyze", { method: "POST", body: JSON.stringify({ source }) });
      W.opts = { name: isSsh(W.url) ? W.app : suggestName(W.url, W.subdir), environments: ["production"], memory: W.analysis.sizing.memory };
      W.step = 1; W.conn = null;
    } catch (e) { W.error = e.hint || e.message; }
    W.busy = false; render();
  };
  run.addEventListener("click", () => go());
  url.addEventListener("keydown", (e) => { if (e.key === "Enter") run.click(); });
  setTimeout(() => url.focus(), 0);
  return [h("div", { class: "panel pad" },
    h("div", { class: "field" }, h("label", null, "Repository address ", h("small", null, "GitHub, GitLab, Gitea, Forgejo, Codeberg, Bitbucket or your own Git server")), url),
    appField,
    h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "Branch or tag ", h("small", null, "optional")), ref),
      h("div", { class: "field" }, h("label", null, "Sub-directory ", h("small", null, "for monorepos")), sub)),
    W.conn ? connectPanel(W.conn, go) : null,
    h("div", { class: "actions" }, run)),
    h("div", { class: "aside" }, icon("shield"), h("div", null, h("b", null, "Private repositories"),
      h("p", null, "Give the SSH address (git@host:owner/app.git). This server makes a deploy key for the app; you add it to the repository with read access only. The private half never leaves this server.")))];
}
function connectPanel(c, go) {
  if (c.state === "host") return h("div", { class: "aside warn" }, icon("alert"), h("div", null,
    h("b", null, `This server does not know ${c.host_key} yet`),
    h("p", null, "Compare its key with the fingerprint its admin publishes (for your own server: ssh-keygen -lf on its host key). Trust it only if they match."),
    h("ul", { class: "fps" }, c.keys.map((k) => h("li", null, h("code", null, k.fingerprint), h("small", null, ` ${k.type}`),
      h("button", { class: "btn", onclick: () => go(k.fingerprint) }, "It matches: trust it"))))));
  if (c.state === "key") return h("div", { class: "aside" }, icon("key"), h("div", null,
    h("b", null, `Add ${W.app}'s deploy key to ${c.repo.name}`),
    h("p", null, c.key.how),
    h("pre", { class: "code keyline" }, c.key.public_key),
    h("div", { class: "actions" },
      h("button", { class: "btn ghost", onclick: () => navigator.clipboard && navigator.clipboard.writeText(c.key.public_key).then(() => toast("ok", "Copied", "the public key")) }, icon("copy"), "Copy"),
      c.key.add_url ? h("a", { class: "btn", href: c.key.add_url, target: "_blank", rel: "noopener noreferrer" }, "Open deploy keys") : null,
      h("button", { class: "btn primary", onclick: () => go() }, "Check again")),
    h("small", { class: "muted" }, `Fingerprint ${c.key.fingerprint}. Not readable yet: ${c.error}`)));
  return null;
}
const suggestName = (url, sub) => ((sub || "").split("/").filter(Boolean).pop() || (url.split("/").pop() || "app").replace(/\.git$/, "")).toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^[^a-z]+/, "").slice(0, 31) || "app";
const KIND = { secret: ["Secrets", "bad", "Encrypted, delivered as files in /run/secrets"], config: ["Configuration", "", "Plain values"],
  "build-public": ["Build-time public", "warn", "Inlined into the bundle at build time"], platform: ["Provided by the platform", "ok", "Set automatically"] };
function stageUnderstand() {
  const a = W.analysis;
  const claims = h("ul", { class: "claims" }, a.claims.map((c) => h("li", null, h("span", { class: `tag ${c.kind}` }, c.kind), h("div", null, h("b", null, c.text),
    c.detail ? h("p", null, c.detail) : null, c.evidence.length ? h("div", { class: "proof" }, c.evidence.slice(0, 4).map((e) => h("code", null, e))) : null))));
  const groups = {};
  for (const e of a.env) (groups[e.kind] = groups[e.kind] || []).push(e);
  const env = Object.keys(KIND).filter((k) => groups[k]).map((k) => h("div", { class: `envgroup ${KIND[k][1]}` }, h("div", { class: "eg-h" }, h("b", null, KIND[k][0]), h("small", null, ` ${groups[k].length} · ${KIND[k][2]}`)),
    h("ul", null, groups[k].map((e) => h("li", null, h("code", null, e.name), e.default != null ? h("small", null, ` default ${e.default}`) : null,
      e.where[0] ? h("small", { class: "where" }, e.where[0]) : null, e.hint ? h("div", { class: "hint2" }, e.hint) : null)))));
  const cands = a.candidates && a.candidates.length ? h("div", { class: "aside" }, icon("box"), h("div", null, h("b", null, "This looks like a monorepo"), h("p", null, "Pick the app to launch:"),
    h("div", { class: "chips" }, a.candidates.map((c) => h("button", { class: "btn", onclick: () => { W.subdir = c; W.step = 0; render(); } }, c))))) : null;
  return [cands, h("div", { class: "split2" }, h("div", null, h("h2", null, `What ${PN()} found`), claims),
    h("div", null, h("h2", null, `Environment variables · ${a.env.length}`), a.env.length ? env : h("p", { class: "muted" }, "No environment variables referenced."))),
    portabilityPanel(a.db_portability),
    contractPanel(a.platform_contract),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 0; render(); } }, "Back"), h("button", { class: "btn primary", onclick: () => { W.step = 2; render(); } }, "Configure"))];
}
function stageConfigure() {
  const a = W.analysis, o = W.opts;
  const name = h("input", { class: "input", value: o.name, "aria-label": "App name", spellcheck: "false" });
  const cat = a.catalog;
  const envBoxes = (cat ? ["production", "staging"] : ["production", "staging", "preview"]).map((e) => { const cb = h("input", { type: "checkbox", checked: o.environments.includes(e) || null, "aria-label": e });
    cb.addEventListener("change", () => { o.environments = cb.checked ? [...new Set([...o.environments, e])] : o.environments.filter((x) => x !== e); });
    return h("label", { class: "check" }, cb, h("span", null, e === "preview" ? "previews (per pull request)" : e)); });
  const mem = h("select", { class: "input", "aria-label": "Memory" }, ["128m", "192m", "256m", "384m", "512m", "608m", "768m", "1g", "1536m", "2g"].concat(a.sizing.memory).filter((v, i, s) => s.indexOf(v) === i)
    .sort((x, y) => parseSize(x) - parseSize(y)).map((v) => h("option", { value: v, selected: v === o.memory || null }, v === a.sizing.memory ? `${sizeText(v)} (recommended)` : sizeText(v))));
  const port = h("input", { class: "input", value: o.port || a.port, "aria-label": "Port", inputmode: "numeric" });
  const hp = h("input", { class: "input", value: o.health_path || a.health_path, "aria-label": "Health path" });
  const owner = h("input", { class: "input", value: o.owner || "", placeholder: "your GitHub user or org (for ghcr.io)", "aria-label": "Image owner" });
  const image = h("input", { class: "input", value: o.image || "", placeholder: "filled in by CI (registry/name@sha256:…)", "aria-label": "Container image", spellcheck: "false" });
  const cfgVars = a.env.filter((e) => e.kind === "config");
  o.env = o.env || {};
  const envInputs = cfgVars.map((e) => { const el = h("input", { class: "input", value: o.env[e.name] != null ? o.env[e.name] : e.default || "", placeholder: e.default == null ? "not set" : "", "aria-label": e.name, spellcheck: "false" });
    el.addEventListener("input", () => { o.env[e.name] = el.value; });
    return h("div", { class: "envrow" }, h("code", null, e.name), el, h("small", null, e.where[0] || "")); });
  const priv = h("input", { type: "checkbox", checked: o.private !== false || null, "aria-label": "Private until I publish it" });
  priv.addEventListener("change", () => { o.private = priv.checked; });
  const next = h("button", { class: "btn primary" }, "Review");
  next.addEventListener("click", async () => {
    Object.assign(o, { name: name.value.trim(), memory: mem.value });
    if (!cat) Object.assign(o, { port: parseInt(port.value, 10) || a.port, health_path: hp.value.trim() || a.health_path, owner: owner.value.trim(), image: image.value.trim() || undefined });
    next.disabled = true; next.textContent = "Validating…"; W.error = null;
    try { W.proposal = await api("/api/onboarding/propose", { method: "POST", body: JSON.stringify({ id: a.id, options: o }) }); W.step = 3; }
    catch (e) { W.error = e.hint || e.message; }
    render();
  });
  if (cat) return [h("div", { class: "panel pad" },
    h("div", { class: "field" }, h("label", null, "App name"), name),
    h("div", { class: "field" }, h("label", null, "Environments"), h("div", { class: "checks" }, envBoxes)),
    h("div", { class: "field" }, h("label", null, "Memory per instance"), mem, h("small", { class: "why" }, a.sizing.why.join(" · "))),
    h("div", { class: "field" }, h("label", null, "Who can open it"), h("label", { class: "check" }, priv,
      h("span", null, "Private until I publish it: only a browser opened from Bridge reaches it, so nobody else can claim its first admin account"))),
    h("div", { class: "aside" }, icon("info"), h("div", null, h("b", null, "After launch"), h("p", null, cat.first_step)))),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 1; render(); } }, "Back"), next)];
  // a public GitHub repository with a Dockerfile can be built here on every push (no CI), when the host can run the build VM
  const bs = a.build_source, sb = a.server_builds || { ok: false, why: "" };
  if (bs && o.build == null) o.build = sb.ok ? "server" : "ci";
  const radio = (v, text, off) => { const r = h("input", { type: "radio", name: "build", value: v, checked: o.build === v || null, disabled: off || null, "aria-label": text });
    r.addEventListener("change", () => { o.build = v; o.name = name.value.trim(); render(); });
    return h("label", { class: "check" }, r, h("span", null, text)); };
  const how = bs ? h("div", { class: "field" }, h("label", null, "How it is built"),
    h("div", { class: "checks" }, radio("server", `On this server, from every push to ${bs.branch}`, !sb.ok), radio("ci", "By GitHub Actions")),
    h("small", { class: "why" }, sb.ok ? `No CI and no keys: ${sb.why}. Each push to ${bs.branch} is built and deployed by itself.` : `Not on this server: ${sb.why}.`),
    bs.builder === "recipe" && a.recipe && !a.recipe.error ? h("details", { class: "file" },
      h("summary", null, `No Dockerfile needed: built with the ${a.recipe.label} recipe`),
      h("p", { class: "muted" }, `Read from ${a.recipe.evidence.join(", ")}. Every base image is pinned by digest; the app runs as an ordinary user with files it cannot change.`),
      h("pre", null, a.recipe.dockerfile)) : null) : null;
  const ownerField = !bs || o.build === "ci" ? h("div", { class: "field" }, h("label", null, "Image owner"), owner) : h("div");
  return [h("div", { class: "panel pad" },
    h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "App name"), name), ownerField),
    how,
    h("div", { class: "field" }, h("label", null, "Environments"), h("div", { class: "checks" }, envBoxes)),
    h("div", { class: "field" }, h("label", null, "Memory per instance"), mem, h("small", { class: "why" }, a.sizing.why.join(" · "))),
    envInputs.length ? h("div", { class: "field" }, h("label", null, `Configuration · ${envInputs.length} `, h("small", null, "plain values; secrets are set at launch")), h("div", { class: "envrows" }, envInputs)) : null,
    h("details", { class: "adv", open: o.image ? true : null }, h("summary", null, "Advanced"), h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "Port"), port), h("div", { class: "field" }, h("label", null, "Health path"), hp)),
      h("div", { class: "field" }, h("label", null, "Container image ", h("small", null, "an already built image, pinned by digest")), image))),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 1; render(); } }, "Back"), next)];
}
function capacityBar(c) {
  const used = c.budget - c.free, pct = (v) => `${Math.min(100, (100 * v) / c.budget).toFixed(1)}%`;
  return h("div", { class: "capbar", role: "img", "aria-label": `Memory budget: ${fmtBytes(used)} in use, this app needs ${fmtBytes(c.need)}, budget ${fmtBytes(c.budget)}` },
    h("div", { class: "bar" }, h("i", { class: "used", style: `width:${pct(used)}` }), h("i", { class: `need ${c.fits ? "" : "over"}`, style: `left:${pct(used)};width:${pct(Math.min(c.need, c.budget - used + c.need))}` })),
    h("div", { class: "legend" }, h("span", null, h("i", { class: "used" }), `in use ${fmtBytes(used)}`), h("span", null, h("i", { class: `need ${c.fits ? "" : "over"}` }), `this app ${fmtBytes(c.need)}${c.copies === 1 ? " (one copy: stopped, then started)" : " (old + new during a switch)"}`), h("span", null, `budget ${fmtBytes(c.budget)}`)));
}
function stageReview() {
  const p = W.proposal;
  const v = p.validation.ok ? h("div", { class: "okline" }, icon("check"), "Passes the platform policy (the same validator reconcile uses)")
    : h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, "Policy findings"), h("ul", null, p.validation.errors.map((e) => h("li", null, e)))));
  const risk = h("div", { class: `lrisk ${p.risk.level}` }, h("div", { class: "rh" }, h("b", null, `Launch risk: ${p.risk.level}`)),
    h("ul", null, p.risk.items.map((r) => h("li", { class: r.level }, r.text))));
  const files = Object.entries(p.files).map(([f, c]) => h("details", { class: "file" }, h("summary", null, h("code", null, f),
    h("button", { class: "btn ghost", onclick: (e) => { e.preventDefault(); navigator.clipboard && navigator.clipboard.writeText(c).then(() => toast("ok", "Copied", f)); } }, icon("copy"), "Copy")), h("pre", null, c)));
  return [h("div", { class: "split2" }, h("div", null, h("h2", null, "Checks"), v, h("h2", null, "Capacity"), capacityBar(p.capacity), h("h2", null, "Risk"), risk),
    h("div", null, h("h2", null, "Hosts"), h("dl", { class: "kv tight" }, Object.entries(p.hosts).flatMap(([e, hs]) => [h("dt", null, e), h("dd", null, hs.length ? hs.join(", ") : "pr-<n>--" + p.name + " (per pull request)")])),
      h("h2", null, "Files"), files)),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 2; render(); } }, "Back"), h("button", { class: "btn primary", onclick: () => { W.step = 4; render(); } }, "Continue"))];
}
function stageLaunch() {
  const p = W.proposal;
  if (W.launch) return launchProgress();
  if (p.path.mode === "local-commit") return launchNow(p);
  return [h("div", { class: "panel pad" }, h("h2", { style: "margin-top:0" }, "The path to production"),
    h("ol", { class: "flight" }, p.path.steps.map((s) => h("li", null, s))),
    p.secrets_required.length ? h("div", { class: "aside", style: "margin-top:14px" }, icon("shield"), h("div", null, h("b", null, `${plural(p.secrets_required.length, "secret")} to set`),
      h("p", null, "Encrypt them for this app and environment; plaintext never touches Git or the browser storage."),
      h("pre", null, `pctl secrets encrypt --scope ${p.name}/production --recipients keys/recipients.txt \\\n  --out apps/${p.name}/secrets.production.env.age < secrets.env    # ${p.secrets_required.join(", ")}`))) : null,
    h("p", { class: "muted" }, p.workflow_hint)),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 3; render(); } }, "Back"),
      h("button", { class: "btn", onclick: () => { resetLaunch(); render(); } }, "Launch another"))];
}

function launchNow(p) {
  const fields = {};
  const secretInputs = p.secrets_required.map((k) => { const el = h("input", { class: "input", type: "password", autocomplete: "new-password", "aria-label": k, spellcheck: "false" }); fields[k] = el;
    return h("div", { class: "field" }, h("label", null, h("code", null, k), h("small", null, " · encrypted for this app, never stored in the browser")), el); });
  const go_ = h("button", { class: "btn primary", disabled: !isAdmin() || !p.validation.ok, title: !p.validation.ok ? "Fix the policy findings first" : isAdmin() ? null : needAdmin }, icon("rocket"), `Launch ${p.name}`);
  go_.addEventListener("click", async () => {
    go_.disabled = true; go_.textContent = "Committing…"; W.error = null;
    const secrets = Object.fromEntries(Object.entries(fields).map(([k, el]) => [k, el.value]));
    try {
      W.launch = await api("/api/onboarding/apply", { method: "POST", body: JSON.stringify({ id: W.analysis.id, options: W.opts, secrets }) });
      for (const el of Object.values(fields)) el.value = "";
      W.progress = null; render(); pollLaunch();
    } catch (e) { W.error = e.hint || e.message; render(); }
  });
  return [h("div", { class: "panel pad" }, h("h2", { style: "margin-top:0" }, "Ready to launch"),
    h("ol", { class: "flight" }, p.path.steps.map((s) => h("li", null, s))),
    secretInputs.length ? [h("h2", null, `Secrets · ${secretInputs.length}`), secretInputs] : null),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 3; render(); } }, "Back"), go_)];
}
async function pollLaunch() {
  const L = W.launch; if (!L) return;
  try {
    W.progress = await api(`/api/onboarding/progress?${new URLSearchParams({ app: L.app, env: L.env, commit: L.commit, unit: L.unit, since: L.since })}`);
  } catch (e) { W.error = e.message; }
  if (S.route[0] === "launch") render();
  if (W.progress && W.progress.done) { L.doneAt = L.doneAt || Date.now(); if (S.route[0] === "launch") render(); if (W.progress.probe && W.progress.probe.status && S.route[0] !== "launch") toast("ok", `${L.app} is live`, `HTTP ${W.progress.probe.status} in ${W.progress.probe.ms} ms`); return; }
  const building = W.progress && (W.progress.stages || []).some((s) => s.id === "build");   // a first build takes longer
  if ((Date.now() - Date.parse(L.since)) < (building ? 45 : 15) * 60 * 1000) setTimeout(pollLaunch, building ? 3000 : 1000);
}
function launchProgress() {
  const L = W.launch, pr = W.progress;
  const stages = (pr && pr.stages) || [];
  const t = Math.max(0, Math.round(((L.doneAt || Date.now()) - Date.parse(L.since)) / 1000));
  const okAll = pr && pr.done && pr.probe && pr.probe.status;
  return [h("div", { class: "panel pad" }, h("div", { class: "lp-h" }, h("h3", { class: "lp-t" }, okAll ? `${L.app} is live` : pr && pr.done ? `${L.app} did not go live` : `Launching ${L.app}…`), h("span", { class: "muted mono" }, `${t}\u00a0s`)),
    h("ol", { class: "lstages" }, stages.map((s) => h("li", { class: s.state }, h("span", { class: "dotx" }, s.state === "done" ? icon("check") : s.state === "failed" ? icon("x") : null),
      h("div", null, h("span", null, s.label), s.detail ? h("small", null, s.detail) : null)))),
    pr && pr.pending ? h("div", { class: "aside", style: "margin-top:14px" }, icon("shield"), h("div", null, h("b", null, `This release waits for your approval (launch risk ${pr.pending.risk.level})`),
      h("p", null, "The risk gate holds new releases it considers risky until a person agrees. Reasons: ", (pr.pending.risk.reasons || []).join("; "), "."),
      h("button", { class: "btn primary", onclick: async (e) => { e.target.disabled = true;
        try { await api("/api/onboarding/approve", { method: "POST", body: JSON.stringify({ app: L.app, env: L.env, release: pr.pending.release }) }); toast("ok", "Approved", "Reconcile continues the launch"); }
        catch (err) { e.target.disabled = false; toast("bad", "Approval failed", err.hint || err.message); } } }, icon("check"), "Approve and continue"))) : null,
    pr && pr.diagnosis ? h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, pr.diagnosis.title), h("p", null, pr.diagnosis.explanation),
      h("div", { class: "proof" }, (pr.diagnosis.actions || []).map((a) => h("code", null, a))))) : null,
    okAll ? h("div", { class: "okline" }, icon("check"), `Serving release ${short(pr.release)} on ${pr.probe.host} · rollback is one click from the app page`) : null),
    h("div", { class: "actions" }, okAll ? h("a", { class: "btn primary", href: `#/apps/${L.app}/${L.env}` }, "Open the app") : null,
      pr && pr.done ? h("button", { class: "btn", onclick: () => { resetLaunch(); render(); } }, "Launch another") : null)];
}

// ================================================================== Docker Compose import (pctl import compose)
// Paste or upload a compose file. The server reads it with `docker compose config` in its sandbox, shows what it would
// change, then copies each image into this server's registry (pinned by digest, a non-root user), encrypts the
// secrets, commits the app signed, and reconcile deploys it. The same five steps as a repository launch.
const IM = { text: "", file: "", proposal: null, opts: null, job: null, timer: null };
const CX_SAMPLE = "services:\n  web:\n    image: ghost:5-alpine\n    ports: [\"2368:2368\"]\n    environment:\n      database__client: mysql\n      database__connection__host: db\n      database__connection__password: ${DB_PASSWORD}\n    depends_on: [db]\n  db:\n    image: mysql:8.0\n    environment:\n      MYSQL_ROOT_PASSWORD: ${DB_PASSWORD}\n    volumes: [\"db:/var/lib/mysql\"]\nvolumes:\n  db: {}\n";
const LEVEL = { block: ["Must be resolved", "bad", "alert"], warn: ["Worth knowing", "warn", "info"], info: ["Changed for you", "", "check"] };
function resetLaunch() {
  clearTimeout(IM.timer);
  Object.assign(W, { step: 0, analysis: null, proposal: null, launch: null, progress: null, error: null, busy: false });
  Object.assign(IM, { proposal: null, opts: null, job: null });
  CAT.at = 0;
}
async function cxPropose(btn, label, next) {
  if (btn) { btn.disabled = true; btn.textContent = label; }
  W.error = null;
  try {
    const p = await api("/api/import/propose", { method: "POST", body: JSON.stringify({ text: IM.text, options: cxOptions() }) });
    IM.proposal = p;
    const o = IM.opts || {};
    IM.opts = { values: {}, kinds: {}, set: {}, ...o, name: p.name, environments: p.environments, hosts: p.hosts, route: p.route, port: p.port,
      health_path: p.health_path, memory: p.memory, private: p.private };
    W.step = next;
  } catch (e) { W.error = e.hint || e.message; }
  render();
}
function cxOptions() {   // only what the person chose; the server fills in the rest (hosts and port follow the name and service)
  const o = IM.opts;
  if (!o) return IM.name ? { name: IM.name } : {};
  const set = o.set || {};
  const values = Object.fromEntries(Object.entries(o.values).filter(([, v]) => v !== ""));
  const hosts = Object.fromEntries(Object.entries(o.hosts).filter(([e]) => set[`host.${e}`]));
  return { name: o.name, environments: o.environments, route: o.route, memory: o.memory, private: o.private, kinds: o.kinds, values,
    ...(Object.keys(hosts).length ? { hosts } : {}), ...(set.port ? { port: o.port } : {}), ...(set.health_path ? { health_path: o.health_path } : {}) };
}
function cxSource() {
  const ta = h("textarea", { class: "input cx-text", id: "cx-text", rows: "16", spellcheck: "false", autocomplete: "off",
    placeholder: "Paste a compose.yaml here, or upload the file" });
  ta.value = IM.text;
  const count = h("small", { class: "cx-count" });
  const sample = h("button", { class: "btn ghost", type: "button", onclick: () => { ta.value = CX_SAMPLE; IM.file = ""; sync(); ta.focus(); } }, "Show an example");
  const name = h("input", { class: "input", value: IM.name || "", placeholder: "from the file name or the first service", "aria-label": "App name", spellcheck: "false", autocomplete: "off" });
  const run = h("button", { class: W.conn ? "btn" : "btn primary", disabled: !isAdmin() || !IM.text.trim() || null, title: isAdmin() ? null : needAdmin }, "Read the file");
  const sync = () => { IM.text = ta.value; const n = new Blob([IM.text]).size; count.textContent = n ? `${fmtBytes(n)} of 64 KB` : "";
    count.className = `cx-count ${n > 65536 ? "over" : ""}`; run.disabled = !isAdmin() || !IM.text.trim() || n > 65536; sample.hidden = !!IM.text; };
  ta.addEventListener("input", sync);
  name.addEventListener("input", () => { IM.name = name.value.trim().toLowerCase(); });
  const file = h("input", { type: "file", accept: ".yml,.yaml,text/yaml,application/yaml", class: "sr-only", tabindex: "-1", "aria-hidden": "true" });
  file.addEventListener("change", async () => {
    const f = file.files && file.files[0]; if (!f) return;
    if (f.size > 65536) { toast("bad", "That file is too large", "A Compose file can be up to 64 KB."); return; }
    ta.value = await f.text(); IM.file = f.name; sync();
    const stem = f.name.replace(/\.(ya?ml)$/i, "").replace(/^(docker-)?compose[._-]?/i, "");
    if (!IM.name && stem) { IM.name = suggestName(stem, ""); name.value = IM.name; }
  });
  run.addEventListener("click", () => { IM.opts = null; cxPropose(run, "Reading the file…", 1); });
  setTimeout(() => { sync(); if (!IM.text) ta.focus(); }, 0);
  return [h("div", { class: "panel pad" },
    h("div", { class: "field" }, h("div", { class: "cx-bar" }, h("label", { for: "cx-text" }, "Docker Compose file", IM.file ? h("small", null, ` · ${IM.file}`) : null),
      h("span", { class: "cx-tools" }, count, h("button", { class: "btn ghost", type: "button", onclick: () => file.click() }, icon("upload"), "Upload a file"), sample)), file, ta),
    h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "App name ", h("small", null, "optional")), name), h("div")),
    h("div", { class: "actions" }, run)),
    h("div", { class: "aside" }, icon("shield"), h("div", null, h("b", null, "Nothing runs until you agree"),
      h("p", null, "The file is read in a sandbox, never executed. The review shows every change: services renamed, ports, volumes, users, which settings become encrypted secrets, and anything that cannot run here, such as host folders or the Docker socket.")))];
}
function cxServices(p) {
  return h("ul", { class: "cx-svcs" }, p.services.map((s) => h("li", { class: s.route ? "route" : "" },
    h("div", { class: "cx-svc-h" }, icon(s.route ? "launch" : "box"), h("b", null, s.service), s.was !== s.service ? h("small", null, `was ${s.was}`) : null,
      s.route ? h("span", { class: "pill accent" }, `serves the web · ${p.port}`) : null),
    h("code", { class: "cx-img" }, s.image),
    h("dl", { class: "cx-facts" },
      [h("dt", null, "runs as"), s.local ? h("dd", null, s.user, s.user_why ? h("small", null, ` · ${s.user_why}`) : null)
        : h("dd", null, "its own account, read from the image when it is copied", h("small", null, " · never root"))],
      s.ports.length ? [h("dt", null, "ports"), h("dd", null, s.ports.join(", "))] : null,
      s.volumes.length ? [h("dt", null, "data"), h("dd", null, s.volumes.map((v) => h("code", null, v)))] : null))));
}
function cxFindings(p) {
  const by = {}; for (const f of p.findings) (by[f.level] = by[f.level] || []).push(f);
  return ["block", "warn", "info"].filter((l) => by[l]).map((l) => h("div", { class: `envgroup ${LEVEL[l][1]}` },
    h("div", { class: "eg-h" }, h("b", null, LEVEL[l][0]), h("small", null, ` ${by[l].length}`)),
    h("ul", { class: "cx-find" }, by[l].map((f) => h("li", null, icon(LEVEL[l][2]), h("span", null, f.service ? h("code", null, f.service) : null, f.service ? " " : null, f.text))))));
}
function cxUnderstand() {
  const p = IM.proposal;
  return [p.blocked ? h("div", { class: "igerr" }, icon("alert"), h("span", null, "Some parts cannot run on this platform as written. They are listed first; most can be fixed in the next step or in the file.")) : null,
    h("div", { class: "split2" }, h("div", null, h("h2", null, `Services · ${p.services.length}`), cxServices(p)),
      h("div", null, h("h2", null, "What changes"), p.findings.length ? cxFindings(p) : h("p", { class: "muted" }, "Nothing: the file runs as it is."))),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 0; render(); } }, "Back"), h("button", { class: "btn primary", onclick: () => { W.step = 2; render(); } }, "Configure"))];
}
function cxVarRow(v) {
  const o = IM.opts, kind = o.kinds[v.name] || v.kind, secret = kind === "secret";
  const el = h("input", { class: "input", type: secret ? "password" : "text", autocomplete: secret ? "new-password" : "off", spellcheck: "false", "aria-label": v.name,
    placeholder: secret ? "leave empty: a strong random value is generated" : v.required ? "required" : v.default != null ? `file default: ${v.default}` : "empty" });
  el.value = o.values[v.name] != null ? o.values[v.name] : (!secret && v.value != null ? v.value : "");
  el.addEventListener("input", () => { o.values[v.name] = el.value; });
  const tog = h("input", { type: "checkbox", checked: secret || null, "aria-label": `${v.name} is a secret` });
  tog.addEventListener("change", () => { o.kinds[v.name] = tog.checked ? "secret" : "config"; o.values[v.name] = el.value; render(); });
  return h("div", { class: `cx-var ${secret ? "secret" : ""}` }, h("div", { class: "cx-var-n" }, h("code", null, v.name), v.required ? h("small", { class: "req" }, "required") : null,
      h("small", null, v.used_by.length ? `used by ${v.used_by.slice(0, 3).join(", ")}` : "not used")), el,
    h("label", { class: "check" }, tog, h("span", null, secret ? icon("lock") : null, "secret")));
}
function cxConfigure() {
  const p = IM.proposal, o = IM.opts, set = o.set;
  const bind = (el, key, read = (x) => x.value.trim()) => { el.addEventListener(el.tagName === "SELECT" ? "change" : "input", () => { o[key] = read(el); set[key] = true; }); return el; };
  const name = bind(h("input", { class: "input", value: o.name, "aria-label": "App name", spellcheck: "false", autocomplete: "off" }), "name", (x) => x.value.trim().toLowerCase());
  const envBoxes = ["production", "staging"].map((e) => { const cb = h("input", { type: "checkbox", checked: o.environments.includes(e) || null, "aria-label": e });
    cb.addEventListener("change", () => { o.environments = cb.checked ? [...new Set([...o.environments, e])] : o.environments.filter((x) => x !== e); render(); });
    return h("label", { class: "check" }, cb, h("span", null, e)); });
  const route = bind(h("select", { class: "input", "aria-label": "Service that serves the web" }, p.services.map((s) => h("option", { value: s.service, selected: s.service === o.route || null }, s.service))), "route");
  route.addEventListener("change", () => { set.port = false; set.health_path = false; });   // the new service's own port and check
  const port = bind(h("input", { class: "input", value: o.port, inputmode: "numeric", "aria-label": "Port" }), "port", (x) => parseInt(x.value, 10) || p.port);
  const hp = bind(h("input", { class: "input", value: o.health_path, "aria-label": "Health path", spellcheck: "false" }), "health_path", (x) => x.value.trim() || "/");
  const mem = bind(h("select", { class: "input", "aria-label": "Memory per service" }, ["128m", "192m", "256m", "384m", "512m", "768m", "1g", "1536m", "2g"].concat(o.memory)
    .filter((v, i, s) => s.indexOf(v) === i).sort((x, y) => parseSize(x) - parseSize(y)).map((v) => h("option", { value: v, selected: v === o.memory || null }, sizeText(v)))), "memory");
  const hosts = o.environments.map((e) => { const el = h("input", { class: "input", value: (o.hosts[e] || []).join(", "), placeholder: "the default address", "aria-label": `Address for ${e}`, spellcheck: "false", autocomplete: "off" });
    el.addEventListener("input", () => { o.hosts[e] = el.value.split(/[\s,]+/).filter(Boolean); set[`host.${e}`] = !!el.value.trim(); });
    return h("div", { class: "field" }, h("label", null, `Address for ${e} `, h("small", null, "one or more hostnames, comma separated")), el); });
  const priv = h("input", { type: "checkbox", checked: o.private !== false || null, "aria-label": "Private until I publish it" });
  priv.addEventListener("change", () => { o.private = priv.checked; });
  const vars = p.variables.filter((v) => v.used_by.length || v.required);
  const next = h("button", { class: "btn primary" }, "Review");
  next.addEventListener("click", () => {
    if (!o.environments.length) { W.error = "Pick at least one environment."; render(); return; }
    cxPropose(next, "Checking…", 3);
  });
  return [h("div", { class: "panel pad" },
    h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "App name"), name),
      h("div", { class: "field" }, h("label", null, "Environments"), h("div", { class: "checks" }, envBoxes))),
    hosts,
    h("div", { class: "row3" }, h("div", { class: "field" }, h("label", null, "Serves the web"), route),
      h("div", { class: "field" }, h("label", null, "Port"), port), h("div", { class: "field" }, h("label", null, "Health path"), hp)),
    h("div", { class: "field" }, h("label", null, "Memory for each service"), mem, h("small", { class: "why" }, `${plural(p.services.length, "service")} × ${plural(o.environments.length, "environment")}${p.stateful ? ", one copy at a time because data lives in volumes" : ", old and new side by side during a switch"}`)),
    h("div", { class: "field" }, h("label", null, "Who can open it"), h("label", { class: "check" }, priv,
      h("span", null, "Private until I publish it: only a browser opened from Bridge reaches it, so nobody else can claim its first admin account")))),
    vars.length ? [h("h2", null, `Settings from the file · ${vars.length}`),
      h("p", { class: "muted" }, "Secrets are encrypted for this app on this server and reach the containers as files or environment variables. They never enter Git as plain text and are not kept in the browser."),
      h("div", { class: "panel pad cx-vars" }, vars.map(cxVarRow))] : null,
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 1; render(); } }, "Back"), next)];
}
function cxReview() {
  const p = IM.proposal;
  const blocks = p.findings.filter((f) => f.level === "block");
  const v = p.validation.ok ? h("div", { class: "okline" }, icon("check"), "Passes the platform policy (the same validator reconcile uses)")
    : h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, "Policy findings"), h("ul", null, p.validation.errors.map((e) => h("li", null, e)))));
  const secrets = p.secrets.length ? h("ul", { class: "cx-secrets" }, p.secrets.map((s) => h("li", null, icon("lock"), h("code", null, s.key),
    h("small", null, s.generated ? `generated now${s.vars.length ? ` for ${s.unset.join(", ")}` : ""}` : `from ${s.vars.join(", ") || "the file"}`, s.env.length ? ` · as ${s.env.join(", ")}` : " · as a file")))) : h("p", { class: "muted" }, "None.");
  const files = Object.entries(p.files).map(([f, c]) => h("details", { class: "file" }, h("summary", null, h("code", null, f),
    h("button", { class: "btn ghost", onclick: (e) => { e.preventDefault(); navigator.clipboard && navigator.clipboard.writeText(c).then(() => toast("ok", "Copied", f)); } }, icon("copy"), "Copy")), h("pre", null, c)));
  const ok = !p.blocked && p.validation.ok;
  return [blocks.length ? h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, "Resolve these first"), h("ul", null, blocks.map((f) => h("li", null, f.service ? `${f.service}: ` : "", f.text))))) : null,
    h("div", { class: "split2" }, h("div", null, h("h2", null, "Checks"), v, h("h2", null, "Capacity"), capacityBar(p.capacity),
      h("h2", null, `Secrets · ${p.secrets.length}`), secrets),
    h("div", null, h("h2", null, "Hosts"), h("dl", { class: "kv tight" }, Object.entries(p.hosts).flatMap(([e, hs]) => [h("dt", null, e), h("dd", null, hs.join(", "))])),
      h("h2", null, "Files"), files)),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 2; render(); } }, "Back"),
      h("button", { class: "btn primary", disabled: !ok || null, title: ok ? null : "Resolve the findings first", onclick: () => { W.step = 4; render(); } }, "Continue"))];
}
const IMG_STATE = { waiting: "", resolving: "accent", ready: "ok", stopped: "bad" };
function cxImages(job) {
  const stopped = job.state === "failed";
  return h("ul", { class: "cx-imgs" }, (job.images || []).map((r) => { const st = stopped && r.state !== "ready" ? "stopped" : String(r.state || "waiting"), pct = /(\d+)%/.exec(st);
    return h("li", { class: st === "ready" ? "done" : "" }, h("b", null, r.service), h("code", null, r.image),
      h("span", { class: `pill ${IMG_STATE[st] || (pct ? "accent" : "")}` }, st === "ready" ? (r.digest ? `pinned ${r.digest.slice(7, 19)}` : "ready") : st),
      pct ? h("span", { class: "cx-meter", role: "progressbar", "aria-valuenow": pct[1], "aria-valuemin": "0", "aria-valuemax": "100", "aria-label": `${r.service} copy` }, h("i", { style: `width:${pct[1]}%` })) : null,
      r.user ? h("small", null, `runs as ${r.user}`) : null); }));
}
async function cxPoll() {
  const j = IM.job; if (!j) return;
  try { IM.job = { ...j, ...(await api(`/api/import/status?${new URLSearchParams({ app: j.app })}`)) }; } catch (e) { if (e.message === "unauthorized") return; }
  const s = IM.job;
  if (s.state === "deploying" && s.commit && !W.launch) {
    W.launch = { app: s.app, env: s.env, commit: s.commit, unit: s.unit, since: s.since }; W.progress = null; pollLaunch();
  }
  if (S.route[0] === "launch") render();
  if (s.state === "fetching" || s.state === "committing") IM.timer = setTimeout(cxPoll, 1500);
}
function cxLaunch() {
  const p = IM.proposal, j = IM.job;
  if (j && W.launch) return [h("div", { class: "panel pad cx-done" }, h("h3", { class: "lp-t" }, "Images copied and pinned"), cxImages(j)), ...launchProgress()];
  if (j) {
    const failed = j.state === "failed";
    return [h("div", { class: "panel pad" }, h("div", { class: "lp-h" }, h("h3", { class: "lp-t" }, failed ? `Importing ${j.app} failed` : j.state === "committing" ? `Committing ${j.app}…` : `Copying images for ${j.app}…`),
        h("span", { class: "muted mono" }, `${Math.max(0, Math.round((Date.now() - Date.parse(j.since)) / 1000))}\u00a0s`)),
      cxImages(j),
      failed ? h("div", { class: "igerr", style: "margin-top:12px" }, icon("alert"), h("div", null, h("b", null, "Nothing was committed"), h("p", null, j.error || "the import stopped"))) : null),
      h("div", { class: "actions" }, failed ? h("button", { class: "btn", onclick: () => { IM.job = null; W.step = 3; render(); } }, "Back to the review") : null)];
  }
  if (p.mode !== "local-commit") {
    const cmd = `sudo pctl import compose compose.yaml --name ${p.name} --out ./import-${p.name}`;
    return [h("div", { class: "panel pad" }, h("h2", { style: "margin-top:0" }, "Import from the command line"),
      h("p", null, p.mode === "pull-request" ? "This server's desired state lives in a remote repository, so the files go there through a pull request you review." : "This server has no signer for Bridge commits, so the files are written for you to commit."),
      h("div", { class: "cmd" }, h("code", null, cmd), h("button", { class: "btn ghost", "aria-label": "Copy the command", onclick: () => navigator.clipboard && navigator.clipboard.writeText(cmd).then(() => toast("ok", "Copied")) }, icon("copy"))), h("p", { class: "muted" }, "It writes compose.yaml, paas.toml and the encrypted secrets file. Commit the folder to apps/" + p.name + "/ in the state repository; reconcile deploys it.")),
      h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 3; render(); } }, "Back"))];
  }
  const go_ = h("button", { class: "btn primary", disabled: !isAdmin() || null, title: isAdmin() ? null : needAdmin }, icon("rocket"), `Import ${p.name}`);
  go_.addEventListener("click", async () => {
    go_.disabled = true; go_.textContent = "Starting…"; W.error = null;
    try {
      IM.job = await api("/api/import/apply", { method: "POST", body: JSON.stringify({ text: IM.text, options: cxOptions() }) });
      IM.opts.values = {};   // secret values leave the browser here; the server keeps them only encrypted
      render(); IM.timer = setTimeout(cxPoll, 800);
    } catch (e) { W.error = e.hint || e.message; render(); }
  });
  const n = p.services.length, gen = p.secrets.filter((s) => s.generated).length;
  return [h("div", { class: "panel pad" }, h("h2", { style: "margin-top:0" }, "Ready to import"),
    h("ol", { class: "flight" },
      h("li", null, `Copy ${n} image${n === 1 ? "" : "s"} into this server's registry, checking every digest`),
      h("li", null, "Pin each image by digest and run it as a non-root user"),
      p.secrets.length ? h("li", null, `Encrypt ${p.secrets.length} secret${p.secrets.length === 1 ? "" : "s"} for this app${gen ? ` (${gen} generated)` : ""}`) : null,
      h("li", null, "Commit the app, signed, to the state repository"),
      h("li", null, `Deploy it${p.private ? ", private until you publish it" : ""}`))),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 3; render(); } }, "Back"), go_)];
}

// ================================================================== platform domain (Cloudflare first)
const DM = { status: null, plan: null, busy: false, verify: null };
async function loadDomain() { try { DM.status = await api("/api/domain"); } catch { /* shown as unknown */ } render(); }
function domainPanel(cf) {
  if (DM.status == null) { DM.status = {}; loadDomain(); }
  const st = DM.status || {}, pl = DM.plan, admin = isAdmin();
  const domain = h("input", { class: "input", value: st.domain || DM.domain || "", placeholder: "example.com", "aria-label": "Platform domain", spellcheck: "false" });
  const emails = h("input", { class: "input", value: (st.emails || DM.emails || []).join(", "), placeholder: "you@example.com", "aria-label": "Login emails", spellcheck: "false" });
  const act = async (action, extra = {}) => {
    DM.domain = domain.value.trim(); DM.emails = emails.value.split(",").map((x) => x.trim()).filter(Boolean); DM.busy = action; render();
    try {
      const r = await api("/api/domain", { method: "POST", body: JSON.stringify({ action, domain: DM.domain, emails: DM.emails, ...extra }) });
      if (action === "plan") DM.plan = r; else if (action === "verify") DM.verify = r; else { toast("ok", `${DM.domain} applied`, r.done.join(" · ")); DM.plan = null; }
      await loadDomain();
    } catch (e) { toast("bad", `Domain ${action}`, e.hint || e.message); }
    DM.busy = false; render();
  };
  const ver = DM.verify || st.verify;
  const head = h("div", { class: "dm-head" }, h("div", null, h("h3", null, st.domain || "Not set up"),
      h("small", null, st.applied ? `applied ${ago(st.applied)} · tunnel ${st.tunnel_service || "?"}` : "One tunnel, no open ports. Bridge, status and docs stay behind your login.")),
    ver ? h("span", { class: `pill ${ver.ok ? "ok" : "warn"}` }, ver.ok ? "verified" : "check failed") : null);
  const form = h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "Domain"), domain), h("div", { class: "field" }, h("label", null, "Who may log in ", h("small", null, "comma separated")), emails));
  const buttons = h("div", { class: "actions-row" },
    h("button", { class: "btn", disabled: !admin || !cf || DM.busy, title: !cf ? "Connect Cloudflare first" : admin ? null : needAdmin, onclick: () => act("plan") }, DM.busy === "plan" ? "Planning…" : "Plan"),
    pl ? h("button", { class: "btn primary", disabled: !admin || !pl.ready || pl.collisions.length || DM.busy, onclick: () =>
      confirmTyped(`Apply ${pl.domain}?`, `Creates or updates the tunnel, ${plural(pl.dns.filter((d) => d.action !== "keep").length, "DNS record")} and ${plural(pl.access.filter((a) => a.action !== "keep").length, "Access app")} in this zone only. Records ${PN()} did not create are never touched.`,
        pl.domain, "Apply", () => act("apply", { confirm: pl.domain })) }, DM.busy === "apply" ? "Applying…" : "Apply") : null,
    h("button", { class: "btn", disabled: !admin || !st.domain || DM.busy, onclick: () => act("verify") }, DM.busy === "verify" ? "Checking from outside…" : "Verify"));
  const plan = pl ? h("div", { class: "dm-plan" },
    !pl.ready ? h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, `Zone status: ${pl.zone.status}`), h("p", null, "Change the nameservers at your registrar to: ", h("code", null, (pl.zone.name_servers || []).join("  "))))) : null,
    pl.collisions.length ? h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, `Existing records ${PN()} will not touch`), h("ul", null, pl.collisions.map((c) => h("li", null, `${c.name} ${c.type} ${c.content}`))))) : null,
    h("table", { class: "table" }, h("thead", null, h("tr", null, ["Host", "Goes to", "Login", "DNS"].map((t) => h("th", null, t)))),
      h("tbody", null, pl.ingress.map((r) => { const d = pl.dns.find((x) => x.name === r.hostname) || {};
        return h("tr", null, h("td", null, h("code", null, r.hostname)), h("td", null, r.service.includes(":7070") ? "Bridge console" : "platform proxy (apps)"),
          h("td", null, r.access ? h("span", { class: "pill ok" }, "Access") : h("span", { class: "pill" }, "app decides")), h("td", null, d.action || "collision")); }))),
    h("p", { class: "muted" }, `Tunnel ${pl.tunnel.name}: ${pl.tunnel.action}. ${pl.cost}. Reserved, not routed: ${pl.reserved.join(", ")}.`)) : null;
  const checks = ver ? h("ul", { class: "caps" }, ver.checks.map((c) => capRow(`${c.host}: ${c.want}`, { state: c.ok ? "granted" : "missing", detail: c.seen }))) : null;
  return h("article", { class: "panel pad domainpanel", id: "ig-domain" }, head, form, buttons, plan, checks);
}

// the trigger as a short label; its parenthetical detail stays in the tooltip
const TRIG = (raw) => { const t = raw.replace(/\s*\([^)]*\)\s*$/, "");
  return t === "reboot" ? "on the next reboot" : t === "a restore" ? "on a restore"
    : /^loss of /.test(t) ? t.replace(/^loss of /, "if we lose ") : /^(in|on|if) /.test(t) ? t : `if ${t}`; };
// an action that is a command reads as one: "pctl recovery-kit --to KEY, store it off the server"
const doText = (t) => { const m = /^((?:sudo )?pctl [^,;]+)(.*)$/.exec(t); return m ? [h("code", null, m[1]), m[2]] : sentence(t); };
function proofLine(r, now) {
  // a proof decays: the line runs from the proof to now, each change since is a tick
  const t0 = r.proven_at ? Date.parse(r.proven_at) : null, span = t0 ? Math.max(1, now - t0) : 1;
  const ticks = t0 ? (r.debt_ts || []).map((ts, i) => h("i", { class: "tick", style: `left:${(100 * (Date.parse(ts) - t0) / span).toFixed(1)}%`, title: `${fullTime(ts)} · ${r.debt_items[i]}` })) : [];
  const state = !t0 ? "none" : r.ok === false ? "gap" : r.debt ? "debt" : "fresh";
  return h("li", { class: `proof ${state}` },
    h("div", { class: "q" }, h("b", null, r.question), h("small", null, sentence(r.verdict))),
    h("div", { class: "line", role: "img", "aria-label": t0 ? `proven ${r.proof_age} ago by ${r.proof}; ${plural(r.debt, "change")} since` : `not proven: ${r.proof}` },
      h("span", { class: "from" }, t0 ? r.proof_age : "never"), h("span", { class: "track" }, h("i", { class: "start" }), ticks, h("i", { class: "end" })), h("span", { class: "to" }, "now")),
    r.debt_items && r.debt_items.length ? h("ul", { class: "since" }, r.debt_items.map((x) => h("li", null, x))) : null);
}
// own outage: bad; own degradation, a watched site down, an unread fact or a high tripwire: warn
function situationTone(d) {
  const own = (d.affected || []).filter((a) => a.kind !== "site");
  if (own.some((a) => a.state === "down")) return "bad";
  return own.length || (d.affected || []).length || (d.caveats || []).length || (d.next || []).some((t) => ["critical", "high"].includes(t.severity)) ? "warn" : "ok";
}
function viewSituation() {
  loadSituation();
  const d = SI.data, now = Date.now();
  const head = [h("h1", null, "Situation"), h("p", { class: "lede" }, "What changed, what it touches, what could fail next and whether you can recover. Every line comes from a recorded fact, never a guess.")];
  if (!d) return [...head, h("div", { class: "panel pad" }, h("div", { class: "skeleton" }))];
  if (d.pending) return [...head, h("div", { class: "verdict" }, icon("info"), h("div", null, h("b", null, d.headline)))];
  const tone = situationTone(d);
  const verdict = h("div", { class: `verdict ${tone}` },
    icon(tone === "ok" ? "compass" : "alert"), h("div", null, h("b", null, d.headline), h("p", null, `Computed ${ago(d.ts)} from ${plural(d.changed_total, "change")} in the last 24 h, ${d.graph.nodes.length} components and ${d.graph.edges.length} dependencies.` +
      ((d.caveats || []).length ? ` Could not read: ${d.caveats.join(", ")}.` : ""))));
  const affected = d.affected.length ? [h("h2", null, "What is affected, and why"), h("div", { class: "list" }, d.affected.map((a) => h("div", { class: "item affected" },
    h("i", { class: `dot ${a.state === "down" ? "bad" : "warn"}` }),
    h("div", null, h("div", { class: "title" }, `${a.label} is ${a.state}`, a.since ? h("span", { class: "muted" }, ` (began ${ago(a.since)})`) : null),
      a.kind !== "site" && a.detail && a.state === "degraded" ? h("div", { class: "sub" }, a.detail) : null,
      a.takes_down.length ? h("div", { class: "sub" }, `Takes down: ${a.takes_down.join(", ")}`) : null,
      a.blocks_later.length ? h("div", { class: "sub" }, `Blocks later: ${a.blocks_later.join(", ")}`) : null,
      (a.at_risk || []).length ? h("div", { class: "sub" }, `Still working; if it fails: ${a.at_risk.join(", ")}`) : null,
      h("div", { class: "sub" }, a.kind === "site" ? (a.detail || "not answering")
        : a.suspects.length ? `${a.suspects[0].confidence === "low" ? "Possible" : "Most likely"} (${a.suspects[0].confidence} confidence): ${a.suspects[0].title}, ${a.suspects[0].before} before${a.onset_known === false ? " (onset unknown: measured from now)" : ""}` : "No recorded change upstream: look outside (provider, network, dependency)"),
      a.cleared && a.cleared.count ? h("div", { class: "sub" }, `Cleared: ${plural(a.cleared.count, "other change")}, not upstream of it`) : null))))] : [];
  const changed = h("ol", { class: "ledger" }, d.changed.length ? d.changed.map((c) => h("li", null, timeTag(c.ts), h("span", { class: `kind k-${c.kind}` }, c.kind.replace(/_/g, " ")), h("span", { class: "t" }, c.title)))
    : h("li", { class: "muted" }, "Nothing recorded in the last 24 hours."));
  const trips = d.next.length ? h("ol", { class: "trips" }, d.next.map((t) => h("li", { class: `trip ${t.severity}` },
    h("span", { class: "when", title: t.trigger }, cap(TRIG(t.trigger))),
    h("div", null, h("b", null, t.title), h("small", null, sentence(t.why)), t.consequence.length ? h("small", null, `Touches: ${t.consequence.join(", ")}`) : null),
    h("span", { class: `pill ${t.severity === "high" || t.severity === "critical" ? "bad" : t.severity === "medium" ? "warn" : ""}` }, t.severity))))
    : h("div", { class: "list" }, h("div", { class: "empty" }, icon("check", "glyph"), h("h3", null, "Nothing is armed")));
  const acts = d.actions.length ? h("ol", { class: "acts" }, d.actions.map((a) => h("li", null, h("b", null, doText(a.do)), h("small", null, sentence(a.because)),
    a.owner ? h("span", { class: "pill accent" }, "owner") : null, a.runbook ? h("code", null, a.runbook) : null))) : h("p", { class: "muted" }, "Nothing to do.");
  const recover = h("ol", { class: "proofs" }, d.recover.map((r) => proofLine(r, now)));
  const whatif = h("div", { class: "table-wrap" }, h("table", { class: "table whatif" },
    h("thead", null, h("tr", null, h("th", { scope: "col" }, "If"), h("th", { scope: "col" }, "Stops now"), h("th", { scope: "col" }, "Waits for it"), h("th", { scope: "col" }, "Keeps serving"))),
    h("tbody", null, d.what_if.map((w) => h("tr", null, h("th", { scope: "row" }, w.if, w.unreachable.length ? h("small", null, `unreachable: ${w.unreachable.join(", ")}`) : null),
      h("td", { class: w.stops_now.length ? "bad" : "", "data-label": "Stops now" }, w.stops_now.join(", ") || "nothing"),
      h("td", { "data-label": "Waits for it" }, w.waits.join(", ") || "–"), h("td", { class: "ok", "data-label": "Keeps serving" }, w.keeps_serving.join(", ") || "–"))))));
  return [...head, verdict, ...affected,
    h("h2", null, "What could fail next"), h("p", { class: "muted" }, "Conditions that are harmless now and turn an ordinary event into an incident. Each names its trigger."), trips,
    h("h2", null, "What to do"), acts,
    h("h2", null, "Can I recover?"), h("p", { class: "muted" }, "A proof is only as good as what changed since. Each tick is a change after the proof that touches what it proved."), recover,
    h("h2", null, "What changed"), changed,
    h("h2", null, "What if a part stops"), whatif];
}

// ================================================================== recovery
const RC = { data: null, at: 0, busy: null };
function loadRecovery(force) {
  if (!force && RC.at && Date.now() - RC.at < 30000) return;
  RC.at = Date.now();
  api("/api/recovery").then((d) => { RC.data = d; remember("recovery", d); if (S.route[0] === "recovery") render(); }).catch((e) => toast("bad", "Recovery", e.message));
}
function viewRecovery() {
  loadRecovery();
  const d = RC.data;
  const head = [h("h1", null, "Recovery"), h("p", { class: "lede" }, "If this server disappeared right now, what could you get back, from where, and what is missing? Every answer below comes from a verified fact, not a setting.")];
  if (!d) return [...head, h("div", { class: "panel pad" }, h("div", { class: "skeleton" }))];
  const bk = d.backup, kit = bk.recovery_kit, drill = bk.last_drill, tgt = bk.target || {};
  const [said, ...why] = String(d.verdict).split(": "), copy = bk.offsite_copy;
  const gaps = (tgt.does_not_protect_against || []).filter((x) => !(copy && /disk failure|loss of this host/.test(x)));
  const verdict = h("div", { class: `verdict ${d.survives_host_loss ? "ok" : "warn"}` }, icon(d.survives_host_loss ? "check" : "alert"),
    h("div", null, h("b", null, said), why.length ? h("p", null, why.join(": ").replace(/^./, (c) => c.toUpperCase())) : null,
      h("p", { class: "muted" }, `Snapshots go to ${tgt.provider || "?"} at ${tgt.endpoint || "?"} (${tgt.where || "unknown"}). ` +
        (copy ? `A ${fmtBytes(copy.bytes)} encrypted copy went to ${copy.where} ${ago(copy.at)}. ` : "") +
        gaps.map((x) => `Not protected against ${x}.`).join(" "))));
  const levels = h("ol", { class: "levels" }, d.levels.map((l, i) => h("li", { class: l.ok ? (l.proven ? "proven" : "ok") : "gap" },
    h("span", { class: "lv" }, String(i + 1)),
    h("div", null, h("b", null, l.name), h("small", null, l.what), h("small", null, `From: ${l.from}`), l.missing ? h("small", { class: "next" }, `${l.ok ? "Still needed for a lost server" : "Missing"}: ${l.missing}`) : null),
    // covered with something still missing is recoverable only while this server lives: say that, not "covered"
    h("span", { class: `pill ${l.ok ? (l.proven ? "ok" : l.missing ? "warn" : "accent") : "warn"}` },
      l.ok ? (l.proven ? "proven by drill" : l.missing ? "this server only" : "covered") : "gap"))));
  const ticks = h("div", { class: "snaps", role: "list", tabindex: "0", "aria-label": "Recent snapshots" }, (d.snapshots || []).map((s) => h("span", { role: "listitem", title: `${s.id} · ${fullTime(s.time)}` }, h("i"), h("small", null, ago(s.time)))));
  const act = (label, action) => h("button", { class: "btn", disabled: !isAdmin() || RC.busy, title: isAdmin() ? null : needAdmin, onclick: async () => {
    RC.busy = action; render();
    try { const r = await api("/api/backup", { method: "POST", body: JSON.stringify({ action }) });
      toast(r.ok === false ? "bad" : "ok", action === "run" ? "Backup done" : r.ok ? "Repository verified" : "Verification failed", r.snapshot ? `snapshot ${r.snapshot.slice(0, 8)} · ${secs(r.seconds)}` : null); }
    catch (e) { toast("bad", label, e.hint || e.message); }
    RC.busy = null; loadRecovery(true); } }, RC.busy === action ? `${label}…` : label);
  const facts = h("dl", { class: "kv" },
    h("dt", null, "Last backup"), h("dd", null, bk.last_run ? `${ago(bk.last_run.ts)} · ${fmtBytes(bk.last_run.bytes)} · ${secs(bk.last_run.seconds)}` : "never"),
    h("dt", null, "Last verify"), h("dd", null, bk.last_verify ? `${ago(bk.last_verify.ts)} · ${bk.last_verify.ok ? "ok" : "failed"}` : "never"),
    h("dt", null, "Clean-machine drill"), h("dd", null, drill ? `${ago(drill.ts)} · ${drill.ok ? "restored and checked" : "failed"} · ${drill.restored_files} files, ${drill.state_repo_commits} state commits` : "never"),
    h("dt", null, "Recovery kit"), h("dd", null, kit ? `${ago(kit.ts)} · encrypted to ${kit.encrypted_to}` : "none", bk.keys_changed_since_kit ? h("span", { class: "pill bad", style: "margin-left:8px" }, "keys changed since") : bk.keys_escrowed ? h("span", { class: "pill ok", style: "margin-left:8px" }, "current") : null));
  return [...head, verdict, h("h2", null, `${d.levels.length} levels of recovery`), levels,
    h("h2", null, `Snapshots · ${(d.snapshots || []).length} recent`), h("div", { class: "panel pad" }, ticks, h("div", { class: "actions-row", style: "margin-top:12px" }, act("Back up now", "run"), act("Verify", "verify"))),
    h("h2", null, "Evidence"), h("div", { class: "panel" }, facts),
    ...vaultCard(d.vault),
    h("p", { class: "muted" }, "Restore steps for each level: docs/runbooks/backup-restore.md and disaster-recovery.md (installed with the platform documentation).")];
}

/* The vault: an experimental extra copy in the owner's private Telegram channel (docs/vault.md).
   Shown as facts read from local state; nothing here reaches Telegram until a button is pressed. */
function vaultCard(v) {
  if (!v) return [];
  const call = async (action, extra, label) => {
    RC.busy = `vault-${action}`; render();
    try { const r = await api("/api/vault", { method: "POST", body: JSON.stringify({ action, ...extra }) });
      toast(r.bad && r.bad.length ? "bad" : "ok", label, action === "push" ? `${plural(r.uploaded_volumes, "new volume")}, ${fmtBytes(r.uploaded_bytes)}` :
        action === "check" ? `${plural(r.checked, "volume")} read back, ${r.bad.length} bad, index: ${r.index || "?"}` : action === "proof" ? `generation ${r.gen}, ${r.files} files, restic check ${r.check}` :
        action === "challenge_verify" ? `your key opens this vault (${r.mode})` :
        action === "cleanup_delete" ? `${r.deleted_by_bot} deleted by the bot, ${r.to_delete_by_hand} to delete by hand` : null);
      if (action === "proof") RC.proof = ""; if (action === "challenge_verify") RC.code = ""; }
    catch (e) { toast("bad", label, e.hint || e.message); }
    RC.busy = null; loadRecovery(true); };
  const btn = (label, action, extra, always) => h("button", { class: "btn", disabled: !isAdmin() || !!RC.busy || (!always && !v.configured), title: isAdmin() ? null : needAdmin,
    onclick: () => call(action, extra, label) }, RC.busy === `vault-${action}` ? `${label}…` : label);
  const lp = v.last_push || {}, ck = v.last_check, pf = v.last_proof, ch = v.challenge, fc = v.forecast || {}, pk = v.last_package;
  const pq = v.mode === "post-quantum hybrid";
  const mode = v.mode ? h("span", { class: `pill ${pq ? "ok" : "warn"}`, style: "margin-left:8px",
    title: pq ? "age ML-KEM-768 + X25519: these files stay confidential even against a future quantum computer. It says nothing about the rest of the platform: see pctl crypto."
              : "age X25519: secure today; files copied now could be decrypted by a future quantum computer. Use an age1pq1 key." }, pq ? "post-quantum hybrid" : "classical") : null;
  const facts = h("dl", { class: "kv" },
    h("dt", null, "Status"), h("dd", null, v.configured ? (v.fresh ? "fresh" : lp.ok === false ? `last push failed at ${lp.stage}: ${lp.error}` : "not fresh") : "not connected to Telegram yet",
      h("span", { class: "pill warn", style: "margin-left:8px" }, "experimental")),
    h("dt", null, "Encryption"), h("dd", null, v.mode || "no key yet", mode, v.age ? h("small", { class: "muted", style: "margin-left:8px" }, `age ${v.age}`) : null),
    h("dt", null, "Encrypted to"), h("dd", null, v.recipients.length ? v.recipients.map((r) => h("div", null, h("b", null, r.label), ` · ${r.kind || r.type} · ${r.chars || "?"} characters · `,
      h("code", { title: "fingerprint: SHA-256 of the full key" }, r.fingerprint))) : "nobody yet: pctl vault recipient add --file key.pub (over SSH)"),
    h("dt", null, "Your key proven"), h("dd", null, ch ? (ch.verified ? `yes, ${ago(new Date(ch.verified.ts * 1000).toISOString())}${ch.verified.current ? "" : " (for an earlier key set)"}` : `waiting for the code from ${ch.file}`) : "not yet: pctl vault challenge"),
    h("dt", null, "Copy"), h("dd", null, v.generation ? `generation ${v.generation} · ${v.files} files in ${v.volumes} volumes · ${fmtBytes(v.bytes)}` : "none yet"),
    h("dt", null, "Newest snapshot in it"), h("dd", null, v.latest_snapshot ? `${ago(v.latest_snapshot)}` : "–"),
    h("dt", null, "Read back from Telegram"), h("dd", null, ck ? `${ago(new Date(ck.ts * 1000).toISOString())} · ${plural(ck.checked, "volume")}${ck.full ? " (all)" : ""} · ${ck.bad.length} bad · index ${ck.index || "?"}` : "never"),
    h("dt", null, "Recovery proven"), h("dd", null, pf ? `${pf.at} · ${pf.files} files · restic check ${pf.check}` : "not yet: restore once from your computer with vault_restore.py"),
    h("dt", null, "Channel holds"), h("dd", null, fc.held_bytes ? `${fmtBytes(fc.held_bytes)} in ${fc.messages} messages${fc.per_day_bytes ? ` · about ${fmtBytes(fc.per_day_bytes)}/day · ${fmtBytes(fc.in_365d_bytes)} in a year` : ""} · nothing is deleted automatically` : "–"),
    h("dt", null, "Offline package"), h("dd", null, pk ? [`${ago(new Date(pk.ts * 1000).toISOString())} · ${fmtBytes(pk.bytes)} · ${pk.mode}`,
      pk.sha256 ? h("div", null, h("small", { class: "muted" }, "SHA-256 (compare with Get-FileHash): "), h("code", null, pk.sha256)) : null] : "none yet: pctl vault package (needs no Telegram)"),
    h("dt", null, "Manifest signer"), h("dd", null, v.signer ? h("code", null, v.signer) : "–"));
  const proof = h("div", { class: "actions-row", style: "margin-top:12px" },
    h("input", { class: "input", type: "text", placeholder: "PVPROOF1 …, the line vault_restore.py prints", value: RC.proof || "", "aria-label": "Recovery proof line",
      style: "flex:1;min-width:16em", oninput: (e) => { RC.proof = e.target.value; } }),
    btn("Record proof", "proof", { proof: RC.proof || "" }));
  const code = ch && !ch.verified ? h("div", { class: "actions-row", style: "margin-top:8px" },
    h("input", { type: "text", placeholder: "XXXX-XXXX-XXXX-XXXX (from the key-check file)", value: RC.code || "", "aria-label": "Key-check confirmation code",
      autocomplete: "off", style: "flex:1;min-width:16em", oninput: (e) => { RC.code = e.target.value; } }),
    btn("Confirm my key", "challenge_verify", { code: RC.code || "" }, true)) : null;
  const retired = (v.retired || []).length ? h("div", { class: "panel pad" }, h("b", null, "Older generations, kept as older recovery points"),
    h("p", { class: "muted" }, "Nothing is deleted unless you decide. The bot can delete its own messages for 48 hours; older ones you delete by hand in Telegram."),
    h("ul", null, v.retired.map((r) => h("li", null, `generation ${r.gen}: ${plural(r.count, "message")}, ${fmtBytes(r.bytes)} (search "${r.search}") `,
      btn(`Delete generation ${r.gen}`, "cleanup_delete", { gen: `g${r.gen}` }, true))))) : null;
  const clean = (v.cleanup || []).length ? h("div", { class: "panel pad" }, h("b", null, "To delete by hand in Telegram"),
    h("ul", null, v.cleanup.map((c) => h("li", null, `${c.what}: ${plural(c.count, "message")}, #${c.first}–#${c.last}${c.search ? ` (search "${c.search}")` : ""}`))),
    btn("I deleted them", "cleanup_done", { gen: "all" }, true)) : null;
  return [h("h2", null, "Vault copy · Telegram"), h("div", { class: "panel pad" }, facts,
    h("div", { class: "actions-row", style: "margin-top:12px" }, btn("Push now", "push"), btn("Read back", "check")), code, proof,
    (v.next || []).length ? h("ul", { class: "muted" }, v.next.map((n) => h("li", null, n))) : null), retired, clean];
}

/* ------------------------------------------------------------------ data: stateful services
   Each service is told as a proof chain - running, backed up, restore proven - because a database is
   only as good as the last restore that worked. Nothing here is decorative: every mark is a fact. */
const DT = { data: null, at: 0, busy: {}, form: null };
function loadData(force) {
  if (!force && DT.at && Date.now() - DT.at < 20000) return;
  DT.at = Date.now();
  api("/api/services").then((d) => { DT.data = d; remember("services", d); if (S.route[0] === "data") render(); }).catch((e) => toast("bad", "Data", e.message));
}
const SB_PARTS = { db: "Postgres", auth: "Auth", rest: "Data API", gw: "Gateway", tls: "TLS" };
function proofStep(state, label, detail, action) {
  return h("li", { class: `proof-step ${state}` }, h("i", { class: "proof-node", "aria-hidden": "true" }),
    h("div", null, h("b", null, label), h("small", null, detail), action || null));
}
async function svcAction(name, kind) {
  DT.busy[name] = kind; render();
  try {
    const r = await api(`/api/services/${kind}`, { method: "POST", body: JSON.stringify({ name }) });
    if (kind === "drill") toast(r.ok ? "ok" : "bad", r.ok ? `Restore proven in ${secs(r.seconds)}` : "Restore drill failed",
      (r.checks || []).filter((c) => c.database || c.error).map((c) => c.database ? `${c.database}: ${c.rows_restored ?? c.keys_restored}/${c.rows ?? c.keys_expected}${c.proof === "content" ? (c.content_identical ? ", content identical" : ", CONTENT DIFFERS") : ""}` : c.error).join("; ")
        + (r.proved && r.proved.length ? ` · proved: ${r.proved.join(", ")}` : ""));
    else toast("ok", `Backed up ${name}`, `${plural(r.databases, "database")} in ${secs(r.seconds)}`);
  } catch (e) { toast("bad", `${kind} ${name}`, e.message); }
  DT.busy[name] = null; loadData(true);
}
function failedWhat(dr) {    // name what failed: the table, the schema section, the role - never just "failed"
  const out = [];
  for (const c of dr.checks || []) {
    if (c.error) out.push(c.error);
    if (c.check === "dump integrity") out.push(`${c.database}: restored bytes differ from the backup`);
    if (c.different_tables && c.different_tables.length) out.push(`content differs in ${c.different_tables.join(", ")}`);
    if (c.missing_tables && c.missing_tables.length) out.push(`missing ${c.missing_tables.join(", ")}`);
    if (c.not_comparable_sections && c.not_comparable_sections.length) out.push(`measured differently since this backup (${c.not_comparable_sections.join(", ")}): take a new backup`);
    if (c.different_schema_sections && c.different_schema_sections.length) out.push(`schema differs: ${c.different_schema_sections.join(", ")}`);
    if (c.inventory && c.inventory.roles_equal === false) out.push(`roles differ: ${[...(c.inventory.missing_roles || []), ...(c.inventory.different_roles || [])].join(", ") || "memberships or settings"}`);
    if (c.sequences_behind && c.sequences_behind.length) out.push(`sequences behind their data: ${c.sequences_behind.join(", ")}`);
    if (c.check === "roles" && !c.ok) out.push(`roles differ: ${[...(c.missing_roles || []), ...(c.different_roles || [])].join(", ") || c.different.join(", ")}`);
    if (c.app && !c.app.ok) out.push(c.app.login ? `app ${c.app.role}: ${(c.app.checks || []).filter((x) => !x.ok).map((x) => x.sql).join("; ") || "cannot read every table"}` : `app ${c.app.role} cannot log in`);
  }
  return out.slice(0, 3).join("; ") || "see pctl service drill";
}
function serviceCard(s) {
  const hl = s.health || {}, [eng, glyph] = engine(s.kind), running = hl.health === "healthy", pg = s.kind !== "valkey";
  const b = s.backup, dr = s.drill, busy = DT.busy[s.name], stopped = !running && (hl.stopped || s.stopped);
  const btn = (kind, label) => h("button", { class: "btn small", disabled: !!busy || !!stopped || null, title: stopped ? `start it first: pctl service start ${s.name}` : null,
    onclick: () => svcAction(s.name, kind) }, busy === kind ? "Working…" : label);
  const rows = dr && dr.checks ? dr.checks.reduce((n, c) => n + (c.rows_restored || c.keys_restored || 0), 0) : 0;
  const chain = h("ol", { class: "proof-chain", "aria-label": `Recovery readiness of ${s.name}` },
    stopped ? proofStep("open", "Stopped on purpose", `${ago(stopped.ts)} · its ${sizeText(s.memory)} is free for others · data and backups kept · start: pctl service start ${s.name}`)
      : proofStep(running ? "done" : "broken", "Running", running ? `${hl.version || s.version} · ${s.ip}` : `${hl.state || "missing"} · ${hl.health || ""}`),
    proofStep(b && b.ok ? "done" : "open", "Backed up", b ? `${ago(b.ts)} · ${fmtBytes(b.bytes)} · ${plural(b.databases.length, pg ? "database" : "dataset")}` : "never", btn("backup", "Back up now")),
    proofStep(dr && dr.ok ? "done" : dr ? "broken" : "open", "Restore proven",
      dr ? (dr.ok ? `${ago(dr.ts)} · ${rows.toLocaleString()} ${pg ? "rows" : "keys"} ${(dr.proved || []).includes("content") ? "identical in content" : "matched"} in ${secs(dr.seconds)}`
        : `Failed ${ago(dr.ts)}: ${failedWhat(dr)}`)
        : b ? "not yet: a backup that was never restored is a hope" : "needs a backup first", b ? btn("drill", "Prove restore") : null),
    s.kind === "postgres" ? proofStep(hl.pitr?.window?.from ? "done" : "open", "Any second recoverable",
      hl.pitr?.window?.from ? `${hl.pitr.window.from.slice(0, 16).replace("T", " ")} → ${hl.pitr.window.to ? hl.pitr.window.to.slice(0, 16).replace("T", " ") : "now"} UTC · ${hl.pitr.keep_days} days kept · restore: pctl service pitr ${s.name} restore --to TIME`
        : `off: nightly backups only · pctl service pitr ${s.name} on (restarts the engine once)`) : null);
  const c = hl.connections || {}, memLimit = hl.memory_limit || 0;
  const vit = h("div", { class: "svc-vitals" },
    h("div", null, h("small", null, "Memory"), h("b", null, Number.isFinite(parseSize(hl.memory_used)) ? fmtBytes(parseSize(hl.memory_used)) : (hl.memory_used || "–")), h("span", { class: "muted" }, ` of ${fmtBytes(memLimit)}`)),
    pg ? h("div", null, h("small", null, "Connections"), h("b", null, c.max ? `${c.used}/${c.max}` : "–"),
      h("i", { class: "meter" }, h("i", { style: `width:${c.max ? Math.min(100, 100 * c.used / c.max) : 0}%` })))
      : h("div", null, h("small", null, "Keys"), h("b", null, (hl.keys ?? "–").toLocaleString())),
    pg ? h("div", null, h("small", null, "Cache hit"), h("b", null, hl.cache_hit != null ? `${(100 * hl.cache_hit).toFixed(1)}%` : "–"))
      : h("div", null, h("small", null, "Clients"), h("b", null, hl.clients ?? "–")),
    pg ? h("div", null, h("small", null, "Size"), h("b", null, hl.databases ? fmtBytes(hl.databases.reduce((n, d) => n + d.bytes, 0)) : "–"))
      : h("div", null, h("small", null, "Persistence"), h("b", null, hl.aof_last_write_status === "ok" ? "AOF + RDB" : (hl.aof_last_write_status || "–"))));
  const jobs = hl.jobs, comps = Object.entries(hl.components || {});
  const parts = comps.length ? h("div", { class: "svc-parts", "aria-label": `Parts of ${s.name}` },
    h("span", { class: "pill" }, h("i", { class: "dot ok" }), SB_PARTS.db),
    comps.map(([c, v]) => h("span", { class: `pill ${v.health === "healthy" ? "" : "bad"}`, title: `${v.version} · ${v.state}${v.restarts ? ` · ${v.restarts} restarts` : ""}` },
      h("i", { class: `dot ${v.health === "healthy" ? "ok" : "bad"}` }), SB_PARTS[c] || c)),
    jobs ? h("span", { class: `pill ${jobs.held ? "warn" : ""}`, title: jobs.held ? "cron.launch_active_jobs = off: an imported copy does not run its source's jobs until the cutover" : "pg_cron runs active jobs" },
      h("i", { class: `dot ${jobs.held ? "warn" : "ok"}` }), jobs.held ? `${plural(jobs.active_jobs, "job")} held` : `${plural(jobs.active_jobs, "job")} running`) : null) : null;
  const bound = h("div", { class: "svc-bound" }, h("small", null, "Used by"),
    (hl.bound_by || []).length ? hl.bound_by.map((k) => h("a", { class: "env-chip", href: `#/apps/${k}` }, k))
      : hl.bound_to ? h("span", { class: "env-chip" }, hl.bound_to)
      : h("span", { class: "muted" }, stopped ? "nothing while it is stopped" : "no app yet; bind it in paas.toml"));
  const finds = (hl.findings || []).map((f) => h("div", { class: `svc-finding ${f.severity}` }, h("b", null, f.title),
    h("p", null, f.observations.join("; ")), h("p", { class: "why" }, f.why), h("p", { class: "act" }, "→ ", f.action)));
  const tq = Object.entries(hl.top_queries || {}).flatMap(([db, qs]) => qs.map((q) => ({ db, ...q })));
  const queries = tq.length ? h("details", { class: "svc-queries" }, h("summary", null, `Top queries by total time (${tq.length})`),
    h("table", { class: "table" }, h("thead", null, h("tr", null, ["database", "query", "calls", "mean ms", "total ms"].map((x) => h("th", null, x)))),
      h("tbody", null, tq.map((q) => h("tr", null, h("td", null, q.db), h("td", null, h("code", null, q.query)), h("td", null, q.calls.toLocaleString()), h("td", null, q.mean_ms), h("td", null, q.total_ms)))))) : null;
  return h("article", { class: `svc ${running || stopped ? "" : "down"}`, "aria-label": `${eng} ${s.name}` },
    h("header", null, h("span", { class: `sigil ${s.kind}`, "aria-hidden": "true" }, glyph),
      h("div", null, h("h3", null, s.name), h("small", null, `${eng} ${s.version} · ${sizeText(s.memory)} · ${s.mode === "cache" ? "cache" : "durable"}`)),
      stopped ? h("span", { class: "pill" }, h("i", { class: "dot" }), "stopped")
        : h("span", { class: `pill ${running ? "" : "bad"}` }, h("i", { class: `dot ${running ? "ok" : "bad"}` }), running ? "healthy" : (hl.state || "down"))),
    chain, machineReady() ? proofLevels(s) : null, parts, vit, bound, finds.length ? h("div", { class: "svc-findings" }, finds) : null, queries);
}
function createForm(d) {
  const f = DT.form || (DT.form = { kind: "postgres", name: "", memory: "" });
  const cat = d.catalog[f.kind], mem = f.memory || cat.default_memory;
  const parse = (x) => { const m = /^(\d+)([mg])$/i.exec(x || ""); return m ? +m[1] * (m[2].toLowerCase() === "g" ? 1024 : 1) * 1048576 : 0; };
  const after = d.memory.committed + parse(mem), fits = after <= d.memory.budget;
  return h("details", { class: "panel svc-create" }, h("summary", null, h("b", null, "New database or cache")),
    h("div", { class: "seg", role: "radiogroup" }, Object.keys(d.catalog).map((k) => h("button", { class: `seg-b ${f.kind === k ? "on" : ""}`, role: "radio",
      "aria-checked": String(f.kind === k), onclick: () => { f.kind = k; f.memory = ""; render(); } }, `${engine(k)[0]} ${d.catalog[k].version}`))),
    h("label", null, "Name", h("input", { class: "input", value: f.name, "aria-label": "Service name", placeholder: { postgres: "main", valkey: "cache", supabase: "app-staging" }[f.kind] || "name",
      oninput: (e) => { f.name = e.target.value.toLowerCase(); } })),
    h("label", null, "Memory", h("input", { class: "input", value: mem, "aria-label": "Service memory", oninput: (e) => { f.memory = e.target.value; render(); } })),
    h("p", { class: fits ? "muted" : "warn-text" }, fits ? `Fits: ${fmtBytes(after)} of ${fmtBytes(d.memory.budget)} memory budget would be committed.`
      : `Does not fit: ${fmtBytes(after)} would exceed the ${fmtBytes(d.memory.budget)} budget.`),
    h("p", { class: "muted" }, "Its own container, volume and private network; no port is published. Apps get a database and role of their own when they bind it."),
    h("button", { class: "btn primary", disabled: !fits || !/^[a-z][a-z0-9-]{0,30}$/.test(f.name) || null, onclick: async () => {
      try { await api("/api/services/create", { method: "POST", body: JSON.stringify({ kind: f.kind, name: f.name, memory: mem }) });
        toast("ok", `${f.name} is running`); DT.form = null; loadData(true); } catch (e) { toast("bad", "Create", e.message); } } }, "Create"));
}
function parkedList(list) {
  const since = (s) => ((s.health || {}).stopped || s.stopped || {}).ts;
  return h("details", { class: "panel svc-parked", "data-disclosure": "svc-parked" },
    h("summary", null, h("i", { class: "dot stopped", "aria-hidden": "true" }),
      h("span", null, h("b", null, `Stopped on purpose · ${list.length}`), h("small", null, " · used by no app; data and last backup kept, memory returned to the budget")),
      icon("chev", "chev")),
    h("ul", { class: "parked-list" }, list.map((s) => {
      const [eng, glyph] = engine(s.kind), b = s.backup;
      return h("li", null, h("span", { class: `sigil ${s.kind}`, "aria-hidden": "true" }, glyph),
        h("div", null, h("b", null, s.name), h("small", null, `${eng} ${s.version || ""} · stopped ${ago(since(s))} · last backup ${b ? ago(b.ts) : "never"}`)),
        h("code", { title: "start it again" }, `pctl service start ${s.name}`));
    })));
}
function viewData() {
  loadData();
  const d = DT.data;
  const head = [h("h1", null, "Data"), h("p", { class: "lede" }, "Databases and caches that outlive every release. Each one shows whether it runs, when it was last backed up and whether a restore was proven.")];
  if (!d) return [...head, h("div", { class: "panel pad" }, h("div", { class: "skeleton" }))];
  // stopped on purpose and used by nothing: kept (data, last backup) but out of the way of the live ones
  const parked = (s) => { const hl = s.health || {}; return hl.health !== "healthy" && (hl.stopped || s.stopped) && !(hl.bound_by || []).length; };
  const live = d.services.filter((s) => !parked(s)), rest = d.services.filter(parked);
  const list = live.length ? h("div", { class: "svc-list" }, live.map(serviceCard))
    : h("div", { class: "list" }, h("div", { class: "empty" }, h("h3", null, "No databases yet"), h("div", null, "Create one below, then bind an app to it in its paas.toml.")));
  return [...head, list, rest.length ? parkedList(rest) : null, createForm(d)];
}

/* what silently changes off the old platform: variables, APIs, and lines that gate on "production" */
function contractPanel(c) {
  if (!c || (!c.signals.length && !c.production_gates.length)) return null;
  return h("section", { class: "panel portability", "aria-label": "Platform contract" },
    h("h2", null, "What the code expects from its old platform"),
    c.production_gates.length ? h("div", { class: "proof-strip warn" }, h("span", null, h("b", null, plural(c.production_gates.length, "production gate")),
      " · these lines behave differently unless the platform says “production”; read each one, they are often security checks")) : null,
    h("ul", { class: "port-caps" }, c.advice.map((a) => h("li", null, a))),
    c.production_gates.length ? h("p", null, h("small", null, c.production_gates.join("  "))) : null,
    c.signals.length ? h("ul", { class: "port-caps" }, c.signals.map((x) => h("li", null, h("b", null, x.signal), h("small", null, x.evidence.join("  "))))) : null,
    h("p", { class: "muted" }, `${c.scanned_files} files read; tests are not counted; nothing was executed.`));
}

/* where the data can live: evidence-based, so "move the database too?" is a decision, not a guess */
function portabilityPanel(p) {
  if (!p) return null;
  const tone = { "keep-external": "warn", "portable-with-changes": "warn", "supabase-plane": "ok", portable: "ok", "no-database": "" }[p.verdict] || "";
  const label = { "keep-external": "Keep the database where it is", "portable-with-changes": "Portable after code changes",
    "supabase-plane": "Moves with a Supabase-compatible plane",
    portable: "Portable to a native database", "no-database": "No database" }[p.verdict] || p.verdict;
  return h("section", { class: "panel portability", "aria-label": "Database portability" },
    h("h2", null, "Where can the data live?"), h("div", { class: `proof-strip ${tone}` }, h("span", null, h("b", null, label), " · ", p.explanation)),
    p.capabilities.length ? h("ul", { class: "port-caps" }, p.capabilities.map((c) => h("li", null, h("b", null, c.capability), ": ", c.why,
      h("small", null, c.evidence.join("  "))))) : null,
    h("p", { class: "muted" }, `${p.scanned_files} files read; nothing was executed.`));
}

// the last snapshots of these pages, from before a reload: shown at once while they refresh
DT.data ??= recall("services"); RC.data ??= recall("recovery");
