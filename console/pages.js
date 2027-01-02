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
  // root's own (R2 since 0.24): the key is in backup.env on the server and Bridge keeps none; Bridge asks root to
  // verify, and removes a key it kept before
  const actions = p.setup === "root"
    ? [p.meta && p.meta.bucket ? act("Verify deletion protection", () => igAction(p, "verify-lock"), "btn primary")
         : h("small", { class: "muted" }, "Set in /etc/paas/backup.env on the server (see the steps)"),
       p.legacy_key ? act("Remove the old key", () => igDisconnect(p), "btn ghost danger") : null]
    : p.setup === "retired" ? [act("Disconnect", () => igDisconnect(p), "btn ghost danger")]
    : p.connected
    ? [act("Check now", () => igAction(p, "check")), act("Disconnect", () => igDisconnect(p), "btn ghost danger")]
    : [act(p.setup === "manifest" ? "Create GitHub App" : "Connect", () => (p.setup === "manifest" ? githubStart() : connectFlow(p)), "btn primary")];
  return h("article", { class: "provider", id: `ig-${p.id}` },
    h("header", null, h("div", null, h("span", { class: "eyebrow" }, p.group), h("h3", null, p.name), h("small", null, p.credential)), providerStatus(p)),
    st.identity ? h("div", { class: "identity" }, icon("shield"), h("span", null, st.identity), st.checked_at ? h("small", null, " · checked ", timeTag(st.checked_at)) : null) : null,
    st.error ? h("div", { class: "igerr" }, icon("alert"), st.error) : null,
    h("ul", { class: "caps" }, Object.entries(p.caps).map(([k, label]) => capRow(label, p.connected ? caps[k] : null))),
    (st.actions || []).length ? h("div", { class: "todo" }, (st.actions || []).map((a) => h("div", null, icon("chev"), a.link ? h("a", { href: a.link, target: "_blank", rel: "noopener noreferrer" }, a.text) : a.text))) : null,
    (st.notes || []).length ? h("div", { class: "notes muted" }, st.notes.map((n) => h("div", null, n))) : null,
    p.setup === "root" && (p.steps || []).length ? h("details", { class: "never" }, h("summary", null, "How to set it up"),
      h("ol", { class: "steps" }, p.steps.map((n) => h("li", null, n)))) : null,
    p.never.length ? h("details", { class: "never" }, h("summary", null, `What ${PN()} can never do with it`), h("ul", null, p.never.map((n) => h("li", null, n)))) : null,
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
  const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": "Create GitHub App" }, h("h3", null, "Create a GitHub App for deploy statuses"),
    h("p", null, "GitHub shows you the app with one permission, Deployments. You click Create, then pick the repositories. The platform receives the app key once and encrypts it. With it, it can say on GitHub what is deployed, and it can never read your code or your secrets, push or merge."),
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
      toast("ok", "GitHub installation updated", (res.caps && res.caps["deployments.write"] && res.caps["deployments.write"].detail) || res.status);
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
const KIND = { secret: ["Secrets", "bad", "Encrypted; the app gets each as its variable, and as a file in /run/secrets"], config: ["Configuration", "", "Plain values"],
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
  const migrates = (a.migrations || []).find((m) => !m.itself);
  // what the server writes by itself where a recipe builds the app here; an owner's own words, also none at all, are sent as they are
  const ownRelease = () => ((a.imported && a.imported.release) || (o.build === "server" && a.build_source && a.build_source.builder === "recipe") ? a.release || "" : "");
  const release = h("input", { class: "input", value: o.release != null ? o.release : ownRelease(), placeholder: "nothing", "aria-label": "Release command", spellcheck: "false" });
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
    if (!cat) Object.assign(o, { port: parseInt(port.value, 10) || a.port, health_path: hp.value.trim() || a.health_path, owner: owner.value.trim(), image: image.value.trim() || undefined,
      release: release.value.trim() === ownRelease() ? undefined : release.value.trim() });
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
    envInputs.length ? h("div", { class: "field" }, h("label", null, `Configuration · ${envInputs.length} `, h("small", null, "visible in Git; secrets are set at launch")), h("div", { class: "envrows" }, envInputs)) : null,
    h("details", { class: "adv", open: o.image || o.release != null ? true : null }, h("summary", null, "Advanced"), h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "Port"), port), h("div", { class: "field" }, h("label", null, "Health path"), hp)),
      h("div", { class: "field" }, h("label", null, "Container image ", h("small", null, "an already built image, pinned by digest")), image),
      h("div", { class: "field" }, h("label", null, "Release command ", h("small", null, "runs once for each new release, before it starts: database migrations")), release,
        migrates && migrates.command && !ownRelease() ? h("small", { class: "why" }, `This project uses \`${migrates.command}\`; the image has to bring that program.`) : null))),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 1; render(); } }, "Back"), next)];
}
function capacityBar(c) {
  const used = c.budget - c.free, pct = (v) => `${Math.min(100, (100 * v) / c.budget).toFixed(1)}%`;
  return h("div", { class: "capbar", role: "img", "aria-label": `Memory budget: ${fmtBytes(used)} in use, this app needs ${fmtBytes(c.need)}, budget ${fmtBytes(c.budget)}` },
    h("div", { class: "bar" }, h("i", { class: "used", style: `width:${pct(used)}` }), h("i", { class: `need ${c.fits ? "" : "over"}`, style: `left:${pct(used)};width:${pct(Math.min(c.need, c.budget - used + c.need))}` })),
    h("div", { class: "legend" }, h("span", null, h("i", { class: "used" }), `in use ${fmtBytes(used)}`), h("span", null, h("i", { class: `need ${c.fits ? "" : "over"}` }), `this app ${fmtBytes(c.need)}${c.copies === 1 ? " (one copy: stopped, then started)" : " (old + new during a switch)"}`), h("span", null, `budget ${fmtBytes(c.budget)}`)));
}
const proposedFiles = (p) => Object.entries(p.files).map(([f, c]) => h("details", { class: "file" }, h("summary", null, h("code", null, f),
  h("button", { class: "btn ghost", onclick: (e) => { e.preventDefault(); navigator.clipboard && navigator.clipboard.writeText(c).then(() => toast("ok", "Copied", f)); } }, icon("copy"), "Copy")), h("pre", null, c)));
function stageReview() {
  const p = W.proposal;
  const v = p.validation.ok ? h("div", { class: "okline" }, icon("check"), "Passes the platform policy (the same validator reconcile uses)")
    : h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, "Policy findings"), h("ul", null, p.validation.errors.map((e) => h("li", null, e)))));
  const risk = h("div", { class: `lrisk ${p.risk.level}` }, h("div", { class: "rh" }, h("b", null, `Launch risk: ${p.risk.level}`)),
    h("ul", null, p.risk.items.map((r) => h("li", { class: r.level }, r.text))));
  return [h("div", { class: "split2" }, h("div", null, h("h2", null, "Checks"), v, h("h2", null, "Capacity"), capacityBar(p.capacity), h("h2", null, "Risk"), risk),
    h("div", null, h("h2", null, "Hosts"), h("dl", { class: "kv tight" }, Object.entries(p.hosts).flatMap(([e, hs]) => [h("dt", null, e), h("dd", null, hs.length ? hs.join(", ") : "pr-<n>--" + p.name + " (per pull request)")])),
      h("h2", null, "Files"), proposedFiles(p))),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 2; render(); } }, "Back"), h("button", { class: "btn primary", onclick: () => { W.step = 4; render(); } }, "Continue"))];
}
function stageLaunch() {
  const p = W.proposal;
  if (W.launch) return launchProgress();
  if (p.path.mode === "local-commit") return launchNow(p);
  return [h("div", { class: "panel pad" }, h("h2", { style: "margin-top:0" }, "The path to production"),
    h("ol", { class: "flight" }, p.path.steps.map((s) => h("li", null, s))),
    secretsToCommit(p), h("h2", null, "Files"), proposedFiles(p), h("p", { class: "muted" }, p.workflow_hint)),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 3; render(); } }, "Back"),
      h("button", { class: "btn", onclick: () => { resetLaunch(); render(); } }, "Launch another"))];
}
// What is chosen on the last page changes the two files, so they are asked for again. What was typed there stays.
async function proposeAgain(change) {
  const options = { ...W.opts, ...change };
  W.error = null;
  try { W.proposal = await api("/api/onboarding/propose", { method: "POST", body: JSON.stringify({ id: W.analysis.id, options }) }); W.opts = options; }
  catch (e) { W.error = e.hint || e.message; }
  const secrets = () => document.querySelectorAll("#app main input[type=password]"), typed = new Map([...secrets()].map((el) => [el.ariaLabel, el.value]));
  render();
  for (const el of secrets()) el.value = typed.get(el.ariaLabel) || "";
}
/* The address of a database or a cache that this server can run: one that is there already is chosen here, and paas.toml binds the app to it. */
function databasesHere(p) {
  const bind = W.opts.bind || {}, all = p.can_run_here || [];
  if (!all.length) return null;
  return [h("h2", null, "Databases"), all.map((v) => {
    if (!v.services.length) return h("div", { class: "field" }, h("label", null, h("code", null, v.name)),
      h("small", { class: "why" }, `This server can run ${v.label} for it. Create it under `, h("a", { href: "#/data" }, "Data"), " and come back."),
      h("div", null, h("button", { class: "btn", onclick: (e) => { e.target.disabled = true; proposeAgain({}); } }, "Look again")));
    const sel = h("select", { class: "input", "aria-label": `Where ${v.name} leads` }, h("option", { value: "", selected: !v.chosen || null }, "somewhere else: an address of my own, or none yet"),
      v.services.map((s) => h("option", { value: s, selected: s === v.chosen || null }, `${s}, ${v.label} on this server`)));
    sel.addEventListener("change", () => { sel.disabled = true; proposeAgain({ bind: { ...bind, [v.name]: sel.value } }); });
    return h("div", { class: "field" }, h("label", null, h("code", null, v.name)), sel,
      v.chosen ? h("small", { class: "why" }, "The app gets an account of its own there, and nobody has to know the address.") : null);
  })];
}
/* Where the owner commits: an environment's secrets file is made on the server and committed beside the two files. A name that
   the app does without is left out of paas.toml too. */
function secretsToCommit(p) {
  const bound = (p.can_run_here || []).filter((v) => v.chosen).map((v) => v.name);
  const without = (W.opts.without || []).filter((k) => !bound.includes(k)), need = p.secrets_required, all = [...need, ...without].sort();
  if (!all.length) return databasesHere(p);
  const boxes = all.map((k) => { const cb = h("input", { type: "checkbox", checked: need.includes(k) || null, "aria-label": k });
    cb.addEventListener("change", () => { cb.disabled = true; proposeAgain({ without: cb.checked ? without.filter((x) => x !== k) : [...without, k] }); });
    return h("label", { class: "check" }, cb, h("code", null, k)); });
  const envs = p.environments.filter((e) => e !== "preview");
  return [databasesHere(p), h("h2", null, `Secrets · ${need.length}`), h("div", { class: "checks" }, boxes),
    h("p", { class: "muted" }, "Untick what the app starts without: the files below follow."),
    need.length ? h("div", { class: "aside" }, icon("shield"), h("div", null, h("b", null, "On the server, in a terminal"),
      h("p", null, `It asks for each value without showing it and writes ${envs.length > 1 ? "the encrypted files. Put them" : "an encrypted file. Put it"} beside the two files below: apps/${p.name}/ in your state repository.`),
      h("pre", null, envs.map((e) => `sudo pctl secrets encrypt ${need.join(" ")} \\\n  --scope ${p.name}/${e} --out secrets.${e}.env.age`).join("\n")))) : null];
}

function launchNow(p) {
  const fields = {};
  const ready = () => [icon("rocket"), `Launch ${p.name}`];
  const note = h("div", { class: "aside warn", role: "status", hidden: true });
  const secretInputs = p.secrets_required.map((k) => { const el = h("input", { class: "input", type: "password", autocomplete: "new-password", "aria-label": k, spellcheck: "false" }); fields[k] = el;
    el.addEventListener("input", () => { if (!note.hidden) { note.hidden = true; go_.replaceChildren(...ready()); } });
    return h("div", { class: "field" }, h("label", null, h("code", null, k), h("small", null, " · encrypted for this app, never stored in the browser")), el); });
  const go_ = h("button", { class: "btn primary", disabled: !isAdmin() || !p.validation.ok, title: !p.validation.ok ? "Fix the policy findings first" : isAdmin() ? null : needAdmin }, ...ready());
  go_.addEventListener("click", async () => {
    const without = Object.keys(fields).filter((k) => !fields[k].value.trim());
    if (without.length && note.hidden) {         // code often reads more than one server needs: a person says which
      const needs = p.release_needs || [], db = needs.length && needs.every((k) => without.includes(k)) ? needs[0] : null;
      const here = without.filter((k) => (p.can_run_here || []).some((v) => v.name === k));
      note.replaceChildren(icon("alert"), h("div", null, h("b", null, `${without.join(", ")}: empty`),
        h("p", null, `The app starts without ${without.length === 1 ? "it" : "them"}. Set ${without.length === 1 ? "it" : "them"} later with `, h("code", null, `pctl secrets set ${p.name} production ${without[0]}`), ".",
          here.length ? ` This server can run what is behind ${here.join(" and ")} itself (Data): the lines for it are in apps/${p.name}/paas.toml, to be switched on when it is there${db ? ", with those that run the migrations" : ""}.`
            : db ? ` Without ${db} nothing runs its migrations: switch on [release] in apps/${p.name}/paas.toml when it has its database.` : null)));
      note.hidden = false; go_.replaceChildren(icon("rocket"), `Launch without ${without.length === 1 ? without[0] : plural(without.length, "secret")}`);
      return;
    }
    go_.disabled = true; go_.textContent = "Committing…"; W.error = null;
    const secrets = Object.fromEntries(Object.entries(fields).filter(([k]) => !without.includes(k)).map(([k, el]) => [k, el.value]));
    try {
      W.launch = await api("/api/onboarding/apply", { method: "POST", body: JSON.stringify({ id: W.analysis.id, options: { ...W.opts, without }, secrets }) });
      for (const el of Object.values(fields)) el.value = "";
      W.progress = null; render(); pollLaunch();
    } catch (e) { W.error = e.hint || e.message; render(); }
  });
  return [h("div", { class: "panel pad" }, h("h2", { style: "margin-top:0" }, "Ready to launch"),
    h("ol", { class: "flight" }, p.path.steps.map((s) => h("li", null, s))),
    databasesHere(p), secretInputs.length ? [h("h2", null, `Secrets · ${secretInputs.length}`), secretInputs, note] : null),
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
const IM = { text: "", file: "", env: "", envFile: "", proposal: null, opts: null, job: null, timer: null };
const CX_MAX = 65536, CX_BODY = 140000;          // one file, and both together as the request carries them (console.py)
const cxBody = (options) => JSON.stringify({ text: IM.text, ...(IM.env.trim() ? { env: IM.env } : {}), options });
const CX_SAMPLE = "services:\n  web:\n    image: ghost:5-alpine\n    ports: [\"2368:2368\"]\n    environment:\n      database__client: mysql\n      database__connection__host: db\n      database__connection__password: ${DB_PASSWORD}\n    depends_on: [db]\n  db:\n    image: mysql:8.0\n    environment:\n      MYSQL_ROOT_PASSWORD: ${DB_PASSWORD}\n    volumes: [\"db:/var/lib/mysql\"]\nvolumes:\n  db: {}\n";
const LEVEL = { block: ["Must be resolved", "bad", "alert"], warn: ["Worth knowing", "warn", "info"], info: ["Changed for you", "", "check"] };
function resetLaunch() {
  clearTimeout(IM.timer);
  Object.assign(W, { step: 0, analysis: null, proposal: null, launch: null, progress: null, error: null, busy: false });
  Object.assign(IM, { env: "", envFile: "", proposal: null, opts: null, job: null });
  CAT.at = 0;
}
async function cxPropose(btn, label, next) {
  if (btn) { btn.disabled = true; btn.textContent = label; }
  W.error = null;
  try {
    const p = await api("/api/import/propose", { method: "POST", body: cxBody(cxOptions()) });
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
  const env = h("textarea", { class: "input cx-text cx-env", id: "cx-env", rows: "5", spellcheck: "false", autocomplete: "off", placeholder: "DB_PASSWORD=…\nAPP_URL=https://app.example.com" });
  env.value = IM.env;
  const count = h("small", { class: "cx-count" }), envCount = h("small", { class: "cx-count" });
  const sample = h("button", { class: "btn ghost", type: "button", onclick: () => { ta.value = CX_SAMPLE; IM.file = ""; sync(); ta.focus(); } }, "Show an example");
  const name = h("input", { class: "input", value: IM.name || "", placeholder: "from the file name or the first service", "aria-label": "App name", spellcheck: "false", autocomplete: "off" });
  const run = h("button", { class: W.conn ? "btn" : "btn primary", disabled: !isAdmin() || !IM.text.trim() || null, title: isAdmin() ? null : needAdmin }, "Read the file");
  const sync = () => {
    IM.text = ta.value; IM.env = env.value;
    const size = (s) => new Blob([s]).size, both = IM.env.trim() ? size(cxBody({})) : 0;
    const said = (el, n, more) => { el.textContent = n ? `${fmtBytes(n)} of 64 KB${more || ""}` : ""; el.className = `cx-count ${n > CX_MAX || more ? "over" : ""}`; return n > CX_MAX || !!more; };
    const over = [said(count, size(IM.text)), said(envCount, size(IM.env), both > CX_BODY ? " · too much together: leave out comments, or import on the server with pctl import compose" : "")];
    run.disabled = !isAdmin() || !IM.text.trim() || over.includes(true); sample.hidden = !!IM.text;
  };
  ta.addEventListener("input", sync); env.addEventListener("input", sync);
  name.addEventListener("input", () => { IM.name = name.value.trim().toLowerCase(); });
  const picked = (accept, what, done) => {
    const el = h("input", { type: "file", ...(accept ? { accept } : {}), class: "sr-only", tabindex: "-1", "aria-hidden": "true" });
    el.addEventListener("change", async () => {
      const f = el.files && el.files[0]; if (!f) return;
      if (f.size > CX_MAX) toast("bad", "That file is too large", `${what} can be up to 64 KB.`); else { done(await f.text(), f.name); sync(); }
      el.value = "";                                            // the same file again, after a change
    });
    return el;
  };
  const file = picked(".yml,.yaml,text/yaml,application/yaml", "A Compose file", (text, called) => {
    ta.value = text; IM.file = called;
    const stem = called.replace(/\.(ya?ml)$/i, "").replace(/^(docker-)?compose[._-]?/i, "");
    if (!IM.name && stem) { IM.name = suggestName(stem, ""); name.value = IM.name; }
  });
  const envFile = picked("", "The file with the values", (text, called) => { env.value = text; IM.envFile = called; });      // `.env` has no type a browser knows
  run.addEventListener("click", () => { IM.opts = null; cxPropose(run, "Reading the file…", 1); });
  setTimeout(() => { sync(); if (!IM.text) ta.focus(); }, 0);
  return [h("div", { class: "panel pad" },
    h("div", { class: "field" }, h("div", { class: "cx-bar" }, h("label", { for: "cx-text" }, "Docker Compose file", IM.file ? h("small", null, ` · ${IM.file}`) : null),
      h("span", { class: "cx-tools" }, count, h("button", { class: "btn ghost", type: "button", onclick: () => file.click() }, icon("upload"), "Upload a file"), sample)), file, ta),
    h("div", { class: "field" }, h("div", { class: "cx-bar" }, h("label", { for: "cx-env" }, "Its .env file ", h("small", null, "optional: the values of its variables")),
      h("span", { class: "cx-tools" }, envCount, h("button", { class: "btn ghost", type: "button", "aria-label": "Upload the .env file", onclick: () => envFile.click() }, icon("upload"), "Upload"))), envFile, env),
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
function cxEmptyMeans(v, secret) {   // what happens with a variable that nobody types a value for
  if (v.origin === "given" && !(v.name in IM.opts.values)) return "set in the .env file";
  if (v.required) return secret && v.origin === "made" ? "required: a strong random value is made when empty" : "required";
  if (v.origin === "made") return "leave empty: a strong random value is made";
  return v.default ? `leave empty: the file's own value${secret ? "" : ` ${v.default}`}` : "empty: only you know this value";
}
function cxVarRow(v) {
  const o = IM.opts, kind = o.kinds[v.name] || v.kind, secret = kind === "secret";
  const el = h("input", { class: "input", type: secret ? "password" : "text", autocomplete: secret ? "new-password" : "off", spellcheck: "false", "aria-label": v.name,
    placeholder: cxEmptyMeans(v, secret) });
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
    h("small", null, s.generated ? `made now${s.vars.length ? ` for ${s.unset.join(", ")}` : ""}` : `from ${s.vars.join(", ") || "the file"}`, s.env.length ? ` · as ${s.env.join(", ")}` : " · as a file")))) : h("p", { class: "muted" }, "None.");
  const ok = !p.blocked && p.validation.ok;
  return [blocks.length ? h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, "Resolve these first"), h("ul", null, blocks.map((f) => h("li", null, f.service ? `${f.service}: ` : "", f.text))))) : null,
    h("div", { class: "split2" }, h("div", null, h("h2", null, "Checks"), v, h("h2", null, "Capacity"), capacityBar(p.capacity),
      h("h2", null, `Secrets · ${p.secrets.length}`), secrets),
    h("div", null, h("h2", null, "Hosts"), h("dl", { class: "kv tight" }, Object.entries(p.hosts).flatMap(([e, hs]) => [h("dt", null, e), h("dd", null, hs.join(", "))])),
      h("h2", null, "Files"), proposedFiles(p))),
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
  if (["deploying", "live", "not-live"].includes(s.state) && s.commit && !W.launch) {
    IM.env = ""; if (IM.opts) IM.opts.values = {};       // secret values leave the page here: until now an import that failed is started again with them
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
      failed ? h("div", { class: "igerr", style: "margin-top:12px" }, icon("alert"), h("div", null, h("b", null, j.commit ? "Committed, but not deployed" : "Nothing was committed"), h("p", null, j.error || "the import stopped"))) : null),
      h("div", { class: "actions" }, failed ? h("button", { class: "btn", onclick: () => { IM.job = null; W.step = 3; render(); } }, "Back to the review") : null)];
  }
  if (p.mode !== "local-commit") {
    const cmd = `sudo pctl import compose compose.yaml${IM.env.trim() ? " --env-file .env" : ""} --name ${p.name} --out ./import-${p.name}`;
    return [h("div", { class: "panel pad" }, h("h2", { style: "margin-top:0" }, "Import from the command line"),
      h("p", null, p.mode === "pull-request" ? "This server's desired state lives in a remote repository, so the files go there through a pull request you review." : "This server has no signer for Bridge commits, so the files are written for you to commit."),
      h("div", { class: "cmd" }, h("code", null, cmd), h("button", { class: "btn ghost", "aria-label": "Copy the command", onclick: () => navigator.clipboard && navigator.clipboard.writeText(cmd).then(() => toast("ok", "Copied")) }, icon("copy"))), h("p", { class: "muted" }, "It writes compose.yaml, paas.toml and the encrypted secrets file. Commit the folder to apps/" + p.name + "/ in the state repository; reconcile deploys it.")),
      h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => { W.step = 3; render(); } }, "Back"))];
  }
  const go_ = h("button", { class: "btn primary", disabled: !isAdmin() || null, title: isAdmin() ? null : needAdmin }, icon("rocket"), `Import ${p.name}`);
  go_.addEventListener("click", async () => {
    go_.disabled = true; go_.textContent = "Starting…"; W.error = null;
    try {
      IM.job = await api("/api/import/apply", { method: "POST", body: cxBody(cxOptions()) });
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
    pl.collisions.length ? h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, `Existing records ${PN()} will not touch`), h("ul", null, pl.collisions.map((c) => h("li", null, `${c.name} ${c.type} ${c.content}: ${c.why}`))))) : null,
    pl.loses_sign_in?.length ? h("div", { class: "igerr" }, icon("alert"), h("div", null, h("b", null, "These can no longer log in after it"), h("p", null, pl.loses_sign_in.join(", ")))) : null,
    h("table", { class: "table" }, h("thead", null, h("tr", null, ["Host", "Goes to", "Login", "DNS"].map((t) => h("th", null, t)))),
      h("tbody", null, pl.ingress.map((r) => { const d = pl.dns.find((x) => x.name === r.hostname) || {};
        return h("tr", null, h("td", null, h("code", null, r.hostname)), h("td", null, /:7070|paas-console-public/.test(r.service) ? "Bridge console" : "platform proxy (apps)"),
          h("td", null, r.access ? h("span", { class: "pill ok" }, "Access") : h("span", { class: "pill" }, "app decides")), h("td", null, d.action || "collision")); }))),
    pl.kept?.length ? h("p", { class: "muted" }, `Already in this tunnel, and kept: ${pl.kept.map((r) => r.hostname || r.path).join(", ")}.`) : null,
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
      a.kind !== "site" && a.detail && a.state !== "down" ? h("div", { class: "sub" }, a.detail) : null,
      a.takes_down.length ? h("div", { class: "sub" }, `Takes down: ${a.takes_down.join(", ")}`) : null,
      a.blocks_later.length ? h("div", { class: "sub" }, `Blocks later: ${a.blocks_later.join(", ")}`) : null,
      (a.at_risk || []).length ? h("div", { class: "sub" }, `Still working; if it fails: ${a.at_risk.join(", ")}`) : null,
      a.state === "not live" ? null : h("div", { class: "sub" }, a.kind === "site" ? (a.detail || "not answering")
        : a.suspects.length ? `${a.suspects[0].confidence === "high" ? "Changed just before, look there first" : "Nearest change before it"} (${a.suspects[0].confidence} confidence): ${a.suspects[0].title}, ${a.suspects[0].before} before${a.onset_known === false ? " (onset unknown: measured from now)" : ""}` : "No recorded change upstream: look outside (provider, network, dependency)"),
      a.state !== "not live" && a.cleared && a.cleared.count ? h("div", { class: "sub" }, `Cleared: ${plural(a.cleared.count, "other change")}, not upstream of it`) : null))))] : [];
  const changed = h("ol", { class: "ledger" }, d.changed.length ? d.changed.map((c) => h("li", null, timeTag(c.ts), h("span", { class: `kind k-${c.kind}` }, c.kind.replace(/_/g, " ")), h("span", { class: "t" }, c.title)))
    : h("li", { class: "muted" }, "Nothing recorded in the last 24 hours."));
  const trips = d.next.length ? h("ol", { class: "trips" }, d.next.map((t) => h("li", { class: `trip ${t.severity}` },
    h("span", { class: "when", title: t.trigger }, cap(TRIG(t.trigger))),
    h("div", null, h("b", null, t.title), h("small", null, sentence(t.why)), t.consequence.length ? h("small", null, `Touches: ${t.consequence.join(", ")}`) : null),
    h("span", { class: `pill ${t.severity === "high" || t.severity === "critical" ? "bad" : t.severity === "medium" ? "warn" : ""}` }, t.severity))))
    : h("div", { class: "list" }, h("div", { class: "empty" }, icon("check", "glyph"), h("h2", null, "Nothing is armed")));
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
const known = (...parts) => parts.filter(Boolean).join(" · ");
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
      h("p", { class: "muted" }, (tgt.provider ? `Snapshots go to ${tgt.provider} at ${tgt.endpoint || "?"} (${tgt.where || "unknown"}). ` : "") +
        (copy ? `A ${fmtBytes(copy.bytes)} encrypted copy went to ${copy.where} ${ago(copy.at)}. ` : "") +
        gaps.map((x) => `Not protected against ${x}.`).join(" "))));
  const levels = h("ol", { class: "levels" }, d.levels.map((l, i) => h("li", { class: l.ok ? (l.proven ? "proven" : l.missing ? "partial" : "ok") : "gap" },
    h("span", { class: "lv" }, String(i + 1)),
    h("div", null, h("b", null, l.name), h("small", null, (l.what || "").replace(/ -> /g, " → ")), l.from ? h("small", null, `From: ${l.from}`) : null, l.missing ? h("small", { class: "next" }, `${l.ok ? "Still needed for a lost server" : "Missing"}: ${l.missing}`) : null),
    // covered with something still missing is recoverable only while this server lives: say that, not "covered"
    h("span", { class: `pill ${l.ok ? (l.proven ? "ok" : l.missing ? "warn" : "accent") : "warn"}` },
      l.ok ? (l.proven ? "Proven by drill" : l.missing ? "This server only" : "Covered") : "Gap"))));
  const ticks = h("div", { class: "snaps", role: "list", tabindex: "0", "aria-label": "Recent snapshots" }, (d.snapshots || []).map((s) => h("span", { role: "listitem", title: `${s.id} · ${fullTime(s.time)}` }, h("i"), h("small", null, ago(s.time)))));
  const act = (label, action) => h("button", { class: "btn", disabled: !isAdmin() || RC.busy, title: isAdmin() ? null : needAdmin, onclick: async () => {
    RC.busy = action; render();
    try { const r = await api("/api/backup", { method: "POST", body: JSON.stringify({ action }) });
      toast(r.ok === false ? "bad" : "ok", action === "run" ? "Backup done" : r.ok ? "Repository verified" : "Verification failed", r.snapshot ? `snapshot ${r.snapshot.slice(0, 8)} · ${secs(r.seconds)}` : null); }
    catch (e) { toast("bad", label, e.hint || e.message); }
    RC.busy = null; loadRecovery(true); } }, RC.busy === action ? `${label}…` : label);
  const facts = h("dl", { class: "kv" },
    h("dt", null, "Last backup"), h("dd", null, bk.last_run ? known(ago(bk.last_run.ts), bk.last_run.bytes && fmtBytes(bk.last_run.bytes), bk.last_run.seconds && secs(bk.last_run.seconds)) : bk.inherited ? "none of this server's own yet" : "never",
      bk.last_run && bk.last_run.ok === false ? h("span", { class: "pill bad", style: "margin-left:8px", title: (bk.last_run.failed || []).map((f) => `${f.part}: ${f.error}`).join("\n") }, bk.last_run.status === "partial" ? `incomplete: ${(bk.last_run.failed || []).map((f) => f.part).join(", ")}` : "failed") : null),
    ...(bk.inherited ? [h("dt", null, "Before it took over"), h("dd", null, `${bk.inherited.run ? `last backup ${ago(bk.inherited.run.ts)}` : "no backup known"}, made by ${bk.inherited.from}`)] : []),
    h("dt", null, "Protection"), h("dd", { title: bk.protection ? bk.protection.levels.map((l) => `${l.label}: ${l.met === true ? "yes" : l.met === false ? "no" : "not verified"}, ${l.evidence}`).join("\n") : null },
      bk.protection ? `${bk.protection.label} · ${bk.protection.restore.verified ? "restore proven" : "no restore proven in 35 days"}` : "unknown"),
    h("dt", null, "Last verify"), h("dd", null, bk.last_verify ? `${ago(bk.last_verify.ts)} · ${bk.last_verify.ok ? "ok" : "failed"}` : "never"),
    h("dt", null, "Clean-machine drill"), h("dd", null, drill ? known(ago(drill.ts), drill.ok ? "restored and checked" : "failed", drill.restored_files && `${drill.restored_files} files`,
      drill.state_repo_commits && `${drill.state_repo_commits} state commits`, drill.seconds && `in ${secs(drill.seconds)}`) : "never"),
    h("dt", null, "Recovery kit"), h("dd", null, kit ? known(ago(kit.made || kit.ts), kit.encrypted_to && `encrypted to ${kit.encrypted_to}`, kit.restored_with && "this server was restored with it") : "none", bk.keys_changed_since_kit ? h("span", { class: "pill bad", style: "margin-left:8px" }, "keys changed since") : bk.keys_escrowed ? h("span", { class: "pill ok", style: "margin-left:8px" }, "current") : bk.kit_unconfirmed ?
      h("span", { class: "pill warn", style: "margin-left:8px", title: "Open it where you keep it, and type the code inside on the server: sudo pctl recovery-kit --confirm CODE" }, "not confirmed") : null));
  return [...head, verdict, h("h2", null, `${d.levels.length} levels of recovery`), levels,
    h("h2", null, d.snapshots ? `Snapshots · ${d.snapshots.length} recent` : "Snapshots"), h("div", { class: "panel pad" },
      d.snapshots ? ticks : h("p", { class: "muted" }, bk.configured ? "The backup repository did not answer when it was asked for its snapshots. Verify asks again." : "No backups are configured yet."), h("div", { class: "actions-row", style: "margin-top:12px" }, act("Back up now", "run"), act("Verify", "verify"))),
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
  const hl = s.health || {}, [eng, glyph] = engine(s.kind), running = hl.health === "healthy", store = s.kind === "s3", pg = s.kind !== "valkey" && !store;
  const b = s.backup, dr = s.drill, busy = DT.busy[s.name], stopped = !running && (hl.stopped || s.stopped);
  const btn = (kind, label) => h("button", { class: "btn small", disabled: !!busy || !!stopped || null, title: stopped ? `start it first: pctl service start ${s.name}` : null,
    onclick: () => svcAction(s.name, kind) }, busy === kind ? "Working…" : label);
  const rows = dr && dr.checks ? dr.checks.reduce((n, c) => n + (c.rows_restored || c.keys_restored || c.objects || 0), 0) : 0;
  const buckets = hl.buckets || [], files = buckets.reduce((n, x) => n + (x.objects || 0), 0);
  const chain = h("ol", { class: "proof-chain", "aria-label": `Recovery readiness of ${s.name}` },
    stopped ? proofStep("open", "Stopped on purpose", `${ago(stopped.ts)} · its ${sizeText(s.memory)} is free for others · data and backups kept · start: pctl service start ${s.name}`)
      : proofStep(running ? "done" : "broken", "Running", running ? `${hl.version || s.version} · ${s.ip}` : `${hl.state || "missing"} · ${hl.health || ""}`),
    proofStep(b && b.ok ? "done" : "open", "Backed up", b ? `${ago(b.ts)} · ${fmtBytes(b.bytes)} · ${store ? `${files.toLocaleString()} file${files === 1 ? "" : "s"}` : plural(b.databases.length, pg ? "database" : "dataset")}` : "never", btn("backup", "Back up now")),
    proofStep(dr && dr.ok ? "done" : dr ? "broken" : "open", "Restore proven",
      dr ? (dr.ok ? `${ago(dr.ts)} · ${rows.toLocaleString()} ${pg ? "rows" : store ? "files" : "keys"} ${(dr.proved || []).includes("content") ? "identical in content" : (dr.proved || []).includes("files") ? "identical" : "matched"} in ${secs(dr.seconds)}`
        : `Failed ${ago(dr.ts)}: ${failedWhat(dr)}`)
        : b ? "not yet: a backup that was never restored is a hope" : "needs a backup first", b ? btn("drill", "Prove restore") : null),
    s.kind !== "supabase" && !store && s.mode !== "cache" ? proofStep(hl.pitr?.window?.from ? "done" : "open", "Any second recoverable",
      hl.pitr?.window?.from ? `${hl.pitr.window.from.slice(0, 16).replace("T", " ")} → ${hl.pitr.window.to ? hl.pitr.window.to.slice(0, 16).replace("T", " ") : "now"} UTC · ${hl.pitr.keep_days} days kept · restore: pctl service pitr ${s.name} restore --to TIME`
        : !s.archives ? `off: nightly backups only · pctl service pitr ${s.name} on (restarts the engine once)`
          : hl.pitr && !hl.pitr.unread ? `on, but no base backup is finished yet · pctl service pitr ${s.name} base`
            : `on · what it reaches is not known now · pctl service pitr ${s.name}`) : null);
  const c = hl.connections || {}, memLimit = hl.memory_limit || 0;
  const vit = h("div", { class: "svc-vitals" },
    h("div", null, h("small", null, "Memory"), h("b", null, Number.isFinite(parseSize(hl.memory_used)) ? fmtBytes(parseSize(hl.memory_used)) : (hl.memory_used || "–")), h("span", { class: "muted" }, ` of ${fmtBytes(memLimit)}`)),
    ...(store ? [["Buckets", buckets.length], ["Files at the last backup", hl.counted ? files.toLocaleString() : "–"], ["Public name", hl.public || "none"]].map(([k, v]) =>
      h("div", null, h("small", null, k), h("b", { title: String(v) }, v))) : [
    pg ? h("div", null, h("small", null, "Connections"), h("b", null, c.max ? `${c.used}/${c.max}` : "–"),
      h("i", { class: "meter" }, h("i", { style: `width:${c.max ? Math.min(100, 100 * c.used / c.max) : 0}%` })))
      : h("div", null, h("small", null, "Keys"), h("b", null, (hl.keys ?? "–").toLocaleString())),
    pg ? h("div", null, h("small", null, "Cache hit"), h("b", null, hl.cache_hit != null ? `${(100 * hl.cache_hit).toFixed(1)}%` : "–"))
      : h("div", null, h("small", null, "Clients"), h("b", null, hl.clients ?? "–")),
    pg ? h("div", null, h("small", null, "Size"), h("b", null, hl.databases ? fmtBytes(hl.databases.reduce((n, d) => n + d.bytes, 0)) : "–"))
      : h("div", null, h("small", null, "Persistence"), h("b", null, hl.aof_last_write_status === "ok" ? "AOF + RDB" : (hl.aof_last_write_status || "–")))]));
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
      h("div", null, h("h2", null, s.name), h("small", null, `${eng} ${s.version} · ${sizeText(s.memory)} · ${s.mode === "cache" ? "cache" : "durable"}`)),
      stopped ? h("span", { class: "pill" }, h("i", { class: "dot" }), "stopped")
        : h("span", { class: `pill ${running ? "" : "bad"}` }, h("i", { class: `dot ${running ? "ok" : "bad"}` }), running ? "healthy" : (hl.state || "down"))),
    chain, machineReady() ? proofLevels(s) : null, parts, vit, bound, finds.length ? h("div", { class: "svc-findings" }, finds) : null, queries);
}
function createForm(d) {
  const f = DT.form || (DT.form = { kind: "postgres", name: "", memory: "" });
  const cat = d.catalog[f.kind], mem = f.memory || cat.default_memory;
  const parse = (x) => { const m = /^(\d+)([mg])$/i.exec(x || ""); return m ? +m[1] * (m[2].toLowerCase() === "g" ? 1024 : 1) * 1048576 : 0; };
  const after = d.memory.committed + parse(mem), fits = after <= d.memory.budget;
  return h("details", { class: "panel svc-create" }, h("summary", null, h("b", null, "New database, cache or bucket store")),
    h("div", { class: "seg", role: "radiogroup" }, Object.keys(d.catalog).map((k) => h("button", { class: `seg-b ${f.kind === k ? "on" : ""}`, role: "radio",
      "aria-checked": String(f.kind === k), onclick: () => { f.kind = k; f.memory = ""; render(); } }, `${engine(k)[0]} ${d.catalog[k].version}`))),
    h("label", null, "Name", h("input", { class: "input", value: f.name, "aria-label": "Service name", placeholder: { postgres: "main", mariadb: "main", valkey: "cache", s3: "files", supabase: "app-staging" }[f.kind] || "name",
      oninput: (e) => { f.name = e.target.value.toLowerCase(); } })),
    h("label", null, "Memory", h("input", { class: "input", value: mem, "aria-label": "Service memory", oninput: (e) => { f.memory = e.target.value; render(); } })),
    h("p", { class: fits ? "muted" : "warn-text" }, fits ? `Fits: ${fmtBytes(after)} of ${fmtBytes(d.memory.budget)} memory budget would be committed.`
      : `Does not fit: ${fmtBytes(after)} would exceed the ${fmtBytes(d.memory.budget)} budget.`),
    h("p", { class: "muted" }, "Its own container, volume and private network; no port is published. ", f.kind === "s3" ? "Apps get a bucket and a key of their own when they bind it."
      : "Apps get a database and role of their own when they bind it."),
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
  const head = [h("h1", null, "Data"), h("p", { class: "lede" }, "Databases, caches and buckets that outlive every release. Each one shows whether it runs, when it was last backed up and whether a restore was proven.")];
  if (!d) return [...head, h("div", { class: "panel pad" }, h("div", { class: "skeleton" }))];
  // stopped on purpose and used by nothing: kept (data, last backup) but out of the way of the live ones
  const parked = (s) => { const hl = s.health || {}; return hl.health !== "healthy" && (hl.stopped || s.stopped) && !(hl.bound_by || []).length; };
  const live = d.services.filter((s) => !parked(s)), rest = d.services.filter(parked);
  const list = live.length ? h("div", { class: "svc-list" }, live.map(serviceCard))
    : h("div", { class: "list" }, h("div", { class: "empty" }, h("h2", null, "No databases yet"), h("div", null, "Create one below, then bind an app to it in its paas.toml.")));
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
    h("p", { class: "muted" }, `${plural(c.scanned_files, "file")} read; tests are not counted; nothing was executed.`));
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
    h("p", { class: "muted" }, `${plural(p.scanned_files, "file")} read; nothing was executed.`));
}

// ------------------------------------------------------------------ a server that waits to take over from another one
// In place of the pages about apps, data and backups: it has none of its own, and what is made on it would be replaced (docs/standby.md).
function viewStandby(title) {
  const d = S.data, s = d.standby, first = !S.route.length;
  const cmd = (c, what) => h("li", null, icon("info"), h("div", null, h("span", null, what), h("div", { class: "cmd" }, h("code", null, c), copyCommand(c))));
  return [h("div", { class: "ov" }, h("div", { class: "ov-main" },
    h("header", { class: "ov-head" }, h("div", null, h("h1", null, title), h("p", { class: "ov-sub" }, s.headline))),
    first ? needsYou(d) : null,
    h("section", { class: "ready guide", "aria-label": "Standby" },
      s.ended ? null : h("p", { class: "muted pad-x" }, "Apps, databases, backups and settings are made on the other server and come here by themselves. Nothing is set up on this one."),
      h("ol", { class: "guide-l" }, s.steps.map((x) => h("li", { class: x.done ? "ok" : "now" }, icon(x.done ? "check" : "box"),
        h("div", null, h("span", null, x.title), h("small", null, x.detail), x.done ? null : guideNext(x)))),
        s.not_covered.length ? h("li", null, icon("alert"), h("div", null, h("span", null, "What stays behind"), s.not_covered.map((x) => h("small", null, x)))) : null,
        cmd("pctl standby status", "Everything about the pair"), cmd("pctl standby promote --plan", "What a takeover would do, and what blocks it"),
        cmd("sudo pctl standby unpair", "Use this server for itself"))),
    first ? healthTiles(d) : null), first ? activityPanel(d) : null)];
}

// the last snapshots of these pages, from before a reload: shown at once while they refresh
DT.data ??= recall("services"); RC.data ??= recall("recovery");

// ------------------------------------------------------------------ pages the overview never shows (from app.js):
// Deployments, Activity, Doctor, Access and Connect an AI client, with what only they use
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
const configOnlyEnv = (a) => (a.envs_order || Object.keys(a.envs || {})).find((env) => a.envs?.[env]?.config_only && a.envs[env].active);
function pipeline(a) {
  const st = a.state, order = a.envs_order || Object.keys(a.envs || {});
  const built = ["waiting-for-ci", "ci-failed", "deploying", "awaiting-approval", "live", "failed"].includes(st);
  const ciOk = built && st !== "waiting-for-ci" && st !== "ci-failed";
  const where = a.source === "server" ? a.build_on ? `Built on ${a.build_on}` : (a.build_isolation === "container" ? "VPS builder, container" : "VPS builder") : "External build";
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
  const details = cap((e.pending.reasons || []).join(", ")) || "Held by the deployment risk gate.";
  const approve = h("button", { class: "btn primary", onclick: () =>
    confirmTyped("Approve release", `Release ${short(release)} for ${target}. ${details}`, target, "Approve release", async () => {
      approve.disabled = true;
      try {
        await api("/api/approve", { method: "POST", body: JSON.stringify({ app: a.app, env, release }) });
        toast("ok", `Approved ${target}`, "It is deployed on the next pass, within a minute.");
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
        ? `${queued(state) ? "Latest available log · " : ""}${short(build.sha)} · ${build.state}${build.seconds == null ? "" : " · " + secs(build.seconds)}${build.isolation === "container" ? " · in a container" : ""}${build.on ? ` · on ${build.on}` : ""}${build.recipe ? ` · ${build.recipe.label} recipe` : ""}`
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
    : h("div", { class: "panel empty" }, icon("git", "glyph"), h("h2", null, "Nothing deploys by itself yet"),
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
      act ? h("div", { class: "cmd" }, h("code", { tabindex: "0" }, act.command), copy(act.command)) : null,
      h("button", { class: "btn ghost", onclick: () => openFinding(ti) }, "Show evidence", icon("chev"))));
}
const VIA_NAME = { web: "Web sign-in", ssh: "Link made over SSH", wireguard: "WireGuard device", access: "Cloudflare Access" };
async function endSessions(id, label) {
  try {
    const res = await api("/api/sessions/revoke", { method: "POST", body: JSON.stringify({ id }) });
    toast("ok", res.ended ? `Ended ${plural(res.ended, "session")}` : "Nothing to end", label);
  } catch (e) { toast("bad", "Could not end the session", e.hint || e.message); }
  refresh();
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
  const team = peopleReady() ? teamPanels() : S.failed?.people ? [loadFailed("People", S.failed.people)] : [h("div", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:60%" }))];
  if (S.role !== "admin") return [head, mine, ...team, laptopsPanel(), agentsPanel()];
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
      h("thead", null, h("tr", null, ["Role", "How", "Started", "Ends"].map((c) => h("th", null, c)), h("th", null, h("span", { class: "sr-only" }, "Action")))),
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
      w.on ? [h("dt", null, "Lockout"), h("dd", null, "5 failures from one address in 15 minutes block that address for an hour. 20 wrong passwords in an hour close passwords for an hour, except from an address somebody signed in from before. Passkeys, single sign-on and SSH stay open.")] : null,
      w.on ? [h("dt", null, "Right now"), h("dd", null,
        h("span", { class: `pill ${closed ? "bad" : w.failures_last_hour ? "warn" : "ok"}` }, closed ? `passwords closed for ${Math.ceil(w.closed_for_seconds / 60)} min` : "open"),
        ` ${plural(w.failures_last_hour || 0, "failed sign-in")} in the last hour · ${w.blocked_addresses || 0} ${w.blocked_addresses === 1 ? "address" : "addresses"} blocked`)] : null,
      h("dt", null, "The server side"), h("dd", null, "Sessions live in server memory only and are checked on every request; the API answers nothing without one. Ending a session here takes effect at once.")));
  const recent = h("section", { class: "panel" }, h("div", { class: "row panel-head" }, h("b", null, "Recent sign-ins"),
    h("span", { class: "muted" }, "and refused attempts")), timeline((d.events || []).slice().reverse(), 30, true));
  return [head, mine, ...team, laptopsPanel(), agentsPanel(), table, protection, recent];
}
// ------------------------------------------------------------------ laptops that signed in with `pctl login` (docs/laptop.md)
function laptopsPanel() {
  const rows = S.laptops?.laptops;
  const line = `curl -fsSO ${location.origin}/pctl.py && python3 pctl.py login ${location.origin}`;
  const copy = h("button", { class: "btn ghost icon-only", "aria-label": "Copy the command", onclick: () => navigator.clipboard?.writeText(line).then(() => toast("ok", "Copied", "Run it on the laptop.")) }, icon("copy"));
  const headRow = h("div", { class: "row panel-head" }, h("b", null, "Laptops"), h("span", { class: "muted" }, "Logs as they are written, health and rollbacks from a terminal"),
    h("span", { class: "grow" }), h("a", { class: "btn", href: "#/laptop", onclick: () => { S.letIn = null; } }, "Let one in"));
  if (!rows) return S.failed?.laptops ? loadFailed("Laptops", S.failed.laptops) : h("section", { class: "panel" }, headRow, h("p", { class: "muted pad-x" }, "Loading…"));
  const end = async (l) => {
    try { await api("/api/laptop/end", { method: "POST", body: JSON.stringify({ id: l.id }) }); toast("ok", "Ended", "Its key no longer works."); }
    catch (e) { toast("bad", "Could not end it", e.hint || e.message); }
    refresh();
  };
  return h("section", { class: "panel agents", "aria-label": "Laptops" }, headRow,
    h("div", { class: "agents-url" }, h("span", { class: "muted" }, "On the laptop"), h("code", null, line), copy),
    rows.length ? h("ul", { class: "agent-list" }, rows.map((l) => h("li", { class: "agent" },
      h("span", { class: `agent-mark ${l.role}` }, icon("key")),
      h("div", { class: "agent-main" }, h("b", null, l.name), h("span", { class: "muted" }, `${l.role === "deploy" ? "Reads, rolls back and approves" : "Reads only"} · let in by ${l.by}`,
        l.stopped ? h("b", null, " · stopped: that account may not sign in now") : null)),
      h("div", { class: "agent-when" }, h("span", null, l.last_used ? ["Used ", timeTag(isoOf(l.last_used))] : "Not used yet"), h("span", { class: "muted" }, `ends ${until(isoOf(l.exp))}`)),
      h("button", { class: "btn ghost", "aria-label": `End ${l.name}`, onclick: () => confirmPlain(`End ${l.name}?`, "Its key stops working at once. It can sign in again only with a new code.", "End", () => end(l)) }, "End"))))
      : h("p", { class: "muted pad-x" }, S.role === "admin" ? "No laptop is signed in." : "None of yours is signed in."));
}
const LAPTOP_MAY = { read: ["Read only", "Health, logs, releases and what the doctor finds"], deploy: ["Read, roll back and approve", "The same, and it can take an app back or let a held release go on"] };
function viewLaptop() {
  const L = S.letIn ||= { code: S.route[1] || "" }, head = h("h1", { class: "sr-only" }, "Let a laptop in");
  const kicker = (title, sub) => h("div", { class: "consent-who" }, h("span", { class: "consent-mark" }, icon("key")), h("div", null, h("span", { class: "consent-kicker" }, "Laptop"), h("h2", null, title), h("p", { class: "muted" }, sub)));
  const again = () => { S.letIn = null; location.hash = "#/access"; };
  if (L.done) return [head, h("section", { class: "panel pad consent done" }, icon(L.done === "allow" ? "check" : "x"),
    h("h2", null, L.done === "allow" ? `${L.req.name} is signed in. Go on in its terminal.` : "Declined. It got nothing."), h("button", { class: "btn", onclick: again }, "Back to Access"))];
  if (!L.req) {
    const input = h("input", { class: "input", id: "laptop-code", value: L.code, placeholder: "BCDF-GHJK", maxlength: "12", autocomplete: "off", autocapitalize: "characters", spellcheck: "false", required: true,
      oninput: (e) => { L.code = e.target.value; } });
    const err = h("p", { class: "igerr", role: "alert", hidden: !L.error }, L.error || "");
    return [head, h("form", { class: "panel consent", onsubmit: async (e) => {
      e.preventDefault();
      try { L.req = await api(`/api/laptop/request?code=${encodeURIComponent(input.value)}`); L.error = null; render(); }
      catch (x) { L.error = x.hint || x.message; err.textContent = L.error; err.hidden = false; }
    } }, kicker("Let a laptop in", "pctl login shows a code there"),
      h("div", { class: "field" }, h("label", { for: "laptop-code" }, "The code in your own terminal"), input), err,
      h("p", { class: "note warn" }, icon("alert"), "Type only a code that you see on a laptop of yours. If somebody sent you one, they want to get in as you."),
      h("div", { class: "actions" }, h("button", { class: "btn primary", type: "submit" }, "Go on")))];
  }
  const r = L.req, role = L.role ||= r.role;
  const days = h("select", { class: "input", id: "laptop-days", onchange: (e) => { L.days = Number(e.target.value); } }, [1, 7, 30, 90].map((d) => h("option", { value: d, selected: d === (L.days || 30) ? "" : null }, plural(d, "day"))));
  const decide = async (allow) => {
    for (const b of document.querySelectorAll(".consent button")) b.disabled = true;
    try { await api("/api/laptop/decide", { method: "POST", body: JSON.stringify({ code: r.code, allow, role: L.role, days: L.days || 30 }) }); L.done = allow ? "allow" : "deny"; render(); }
    catch (e) { for (const b of document.querySelectorAll(".consent button")) b.disabled = false; toast("bad", "Could not finish", e.hint || e.message); }
  };
  return [head, h("section", { class: "panel consent", "aria-label": "A laptop asks to be let in" }, kicker(r.name, "Named itself; this name is not verified"),
    r.same_place === false ? h("p", { class: "note warn" }, icon("alert"), `It asks from ${r.from}, and this browser is somewhere else. That is so for a laptop in another network or behind a VPN, and for a stranger. Is it yours?`)
      : h("p", { class: "consent-ask" }, `asked ${r.minutes ? plural(r.minutes, "minute") : "less than a minute"} ago from ${r.from}${r.same_place ? ", where this browser is too" : ""}.`),
    h("fieldset", { class: "consent-choices" }, h("legend", null, "It may"), r.may.map((k) => h("label", { class: "consent-choice" },
      h("input", { type: "radio", name: "laptop-role", value: k, checked: k === role ? "" : null, onchange: () => { L.role = k; } }), h("span", null, h("b", null, LAPTOP_MAY[k][0]), h("small", null, LAPTOP_MAY[k][1]))))),
    r.apps.length ? h("p", { class: "muted" }, `Only on ${r.apps.join(", ")}, like you.`) : null,
    h("div", { class: "field" }, h("label", { for: "laptop-days" }, "For"), days),
    h("ul", { class: "consent-facts" }, h("li", null, icon("shield"), h("span", null, "Never more than you may yourself, also later. It cannot change settings, secrets or people.")),
      h("li", null, icon("lock"), h("span", null, "You can end it any time under Access."))),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => decide(false) }, "Decline"), h("button", { class: "btn primary", onclick: () => decide(true) }, "Let it in")))];
}
const SCOPE_TEXT = { read: "Look at everything Bridge shows, with secrets removed", deploy: "Also prepare a rollback, which waits for you to confirm" };
function agentsPanel() {
  const m = S.mcp;
  const headRow = h("div", { class: "row panel-head" }, h("b", null, "AI clients"),
    h("span", { class: "muted" }, m?.enabled ? plural(m.grants.length, "connected client") : "Claude, ChatGPT, Cursor and others, over MCP"),
    h("span", { class: "grow" }),
    m?.enabled && S.role === "admin" ? h("button", { class: "btn", onclick: newMcpKey }, icon("key"), "Connection key") : null,
    m?.enabled && S.role === "admin" ? h("button", { class: "btn ghost", onclick: () => confirmPlain("Turn off AI clients?",
      `Every connected client is disconnected at once and ${m.host} stops answering.`, "Turn off", () => mcpRemote({ enabled: false })) }, "Turn off") : null);
  if (!m) return S.failed?.mcp ? loadFailed("AI clients", S.failed.mcp) : h("section", { class: "panel" }, headRow, h("p", { class: "muted pad-x" }, "Loading…"));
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

// Promote now or retreat: what it does in one sentence, then the environment typed to confirm (from the app page,
// the overview and the command menu)
function canaryAct(c, action) {
  const a = c;
  const input = h("input", { class: "input", style: "width:100%", spellcheck: "false", autocomplete: "off", "aria-label": `Type ${a.env} to confirm` });
  const ok = h("button", { class: `btn ${action === "abort" ? "danger" : "primary"}`, disabled: true }, action === "abort" ? "Retreat" : "Promote now");
  const schemaBox = action === "abort" && c.held ? h("input", { type: "checkbox" }) : null;
  input.addEventListener("input", () => { ok.disabled = input.value !== a.env; });
  const close = overlay(h("div", { class: "modal", role: "dialog", "aria-label": action === "abort" ? "Retreat the canary" : "Promote the canary" },
    h("h3", null, action === "abort" ? `Send all of ${a.app}/${a.env} back to ${short(c.previous)}?` : `Give ${short(c.release)} all of ${a.app}/${a.env}'s traffic now?`),
    h("p", null, action === "abort" ? "The canary is removed and marked failed; the previous release keeps serving everyone."
      : "The remaining steps are skipped. The previous release is drained and stopped, as in a normal switch."),
    schemaBox ? h("label", { class: "muted" }, schemaBox, ` The database changed since ${short(c.previous)} ran (${(c.held.changes || []).slice(0, 2).join("; ")}). It still reads this schema: retreat anyway.`) : null,
    h("label", { class: "muted" }, "Type ", h("code", null, a.env), " to confirm"), input,
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Cancel"), ok)));
  input.focus();
  ok.addEventListener("click", async () => {
    ok.disabled = true;
    try { await api("/api/canary", { method: "POST", body: JSON.stringify({ app: a.app, env: a.env, action, confirm: a.env, ...(schemaBox && schemaBox.checked ? { schema_changed_ok: true } : {}) }) });
      close(); OV.canAt = 0;
      toast("ok", action === "abort" ? "Canary retreated" : "Canary promoted", `${a.app} · ${a.env}`,
        action === "promote" ? { label: "Open releases", run: () => go(appHref(a.app, a.env, "history")) } : null);
      refresh();
    } catch (e) { close(); toast("bad", "That did not work", e.hint || e.message); }
  });
}

// ================================================================== canary (app page)
function canaryCard(a) {
  const box = h("div");
  api(`/api/canary?app=${a.app}`).then((d) => {
    const c = (d.canaries || []).find((x) => x.env === a.env);
    if (!c) return;
    const now = c.now || {};
    const tone = now.verdict === "regression" ? "bad" : now.verdict === "ok" ? "ok" : "";
    const act = (action) => canaryAct(c, action);
    // the canary beside the release it may replace, measure by measure, so the verdict can be checked at a glance
    const cn = now.canary || {}, st = now.stable || {};
    const pct = (x) => x && x.requests ? `${((x.error_rate || 0) * 100).toFixed(2)}%` : "–";
    const ms = (x, k) => x && x.requests && x[k] != null ? `${Math.round(x[k])}\u00a0ms` : "–";
    const row = (label, a_, b_) => [h("dt", null, label), h("dd", null, a_), h("dd", null, b_)];
    const stepsLine = [...c.steps, 100].filter((w, i, all) => all.indexOf(w) === i), passed = (c.evidence || []).filter((e) => e.decision !== "held");
    const goal = c.objective || {}, seg = c.segment, goals = [goal.error_rate != null && `at most ${+(goal.error_rate * 100).toFixed(2)}% server errors`, goal.p95_ms != null && `p95 within ${goal.p95_ms}\u00a0ms`].filter(Boolean);
    box.replaceChildren(h("section", { class: "panel canary-card", "aria-labelledby": "canary-title" },
      h("div", { class: "canary-head" },
        h("div", { class: "canary-title" }, h("h2", { id: "canary-title" }, "Canary"), h("code", null, short(c.release)),
          h("span", { class: "muted" }, `${c.weight}% of traffic · step ${c.step + 1} of ${c.steps.length} · ${leftText(c.step_left)} to the next step`)),
        h("span", { role: "status" }, verdictPill(now.verdict || "measuring", now.reason)),
        canDeploy() ? h("div", { class: "canary-actions" },
          h("button", { class: "btn ghost", onclick: () => act("abort") }, icon("undo"), "Retreat"),
          h("button", { class: "btn primary", onclick: () => act("promote") }, "Promote now")) : null),
      h("ol", { class: "canary-steps", "aria-label": "Traffic steps" }, stepsLine.map((w) => h("li", {
        class: w < c.weight || passed.some((e) => e.weight === w) ? "done" : w === c.weight ? "now" : "", "aria-current": w === c.weight ? "step" : null },
        h("i", { "aria-hidden": "true" }), `${w}%`))),
      c.held ? h("p", { class: "callout bad", style: "margin:0 16px 12px" }, `Held at ${c.weight}%: ${c.held.why}. ${c.held.kind === "record" ? "What was decided about it last is not known." : `Not retreated because the database changed since ${short(c.previous)} ran.`} Promote it, retreat it${c.held.kind === "record" ? "" : " anyway"}, or deploy a fix.`) : null,
      h("dl", { class: "canary-compare" },
        h("dt", { class: "head" }, h("span", { class: "sr-only" }, "Measure")), h("dd", { class: "head" }, "Canary ", h("code", null, short(c.release))),
        h("dd", { class: "head" }, "Live ", h("code", null, short(c.previous))),
        row("Requests", cn.requests ? countText(cn.requests) : "none yet", st.requests ? countText(st.requests) : "none yet"),
        row("Server errors", pct(cn), pct(st)), row("Slowest 5% (p95)", ms(cn, "p95_ms"), ms(st, "p95_ms")), row("Slowest 1% (p99)", ms(cn, "p99_ms"), ms(st, "p99_ms"))),
      h("p", { class: "muted canary-why" }, now.reason ? `${cap(now.reason)}.` : "Waiting for enough requests to judge.",
        goals.length ? ` This step's objective: ${goals.join(", ")}.` : "", seg ? ` Always on the canary: whoever sends ${seg.header ? `the header ${seg.header}: ${seg.value}` : `the cookie ${seg.cookie}=${seg.value}`}.` : "",
        passed.length ? ` Steps passed: ${passed.map((e) => `${e.weight}%${e.thin ? " (thin evidence)" : ""}`).join(", ")}.` : "")));
  }).catch(() => {});
  return box;
}

// ================================================================== app page: jobs and settings tabs (moved from app.js: the overview does not need them)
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
    if (!mine.length) return box.replaceChildren(h("div", { class: "panel empty" }, h("h2", null, "No scheduled jobs"),
      h("p", null, "Declare one in paas.toml, for example ", h("code", null, '[jobs.cleanup] schedule = "*/15 * * * *" command = ["node", "cleanup.js"]'),
        ". It ships with the next release and runs on its image.")));
    const rows = mine.map((j) => h("tr", null,
      h("td", null, h("button", { class: "job-name", type: "button", title: "Show its recent runs", onclick: () => showHistory(j) }, j.job)),
      h("td", null, h("code", null, j.schedule), j.timezone && j.timezone !== "UTC" ? h("div", { class: "muted" }, j.timezone) : null),
      h("td", null, h("code", { title: j.command.join(" ") }, j.command.join(" ").slice(0, 48))),
      h("td", null, j.next_run ? h("time", { datetime: j.next_run, title: fullTime(j.next_run) }, until(j.next_run)) : "–"),
      h("td", null, j.last ? [h("span", { class: `pill ${JOB_TONE[j.last.result] || ""}` }, j.last.result), " ", timeTag(j.last.ts)] : h("span", { class: "muted" }, "never ran"),
        j.open?.length ? h("div", { class: "muted" }, j.open[0].unknown ? "Docker does not say whether a run has ended: none is started beside it" : ["one is going since ", timeTag(j.open[0].ts)]) : null),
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
// what the app promises its visitors, and how much of it is used up (docs/objectives.md)
function objectivePanel(o) {
  if (!o) return null;
  const said = (name, g) => name === "errors" ? `At most ${+(g.goal * 100).toPrecision(4)} % of the answers are errors` : `95 % of the answers come within ${g.goal} ms`;
  const state = (g) => !o.current ? ["", "Not looked at"] : g.breached ? ["bad", "Broken"] : g.of ? ["ok", "Kept"] : ["", "No requests"];
  return h("div", { class: "panel" }, h("table", { class: "table stack" }, h("thead", null, h("tr", null, ["Objective", "Last day", "Of what is allowed", "State"].map((t) => h("th", null, t)))),
    h("tbody", null, Object.entries(o.goals).map(([name, g]) => h("tr", null, h("td", { "data-label": "Objective" }, said(name, g)),
      h("td", { "data-label": "Last day" }, g.of ? `${countText(g.bad)} of ${countText(g.of)} missed it` : "–"),
      h("td", { "data-label": "Of what is allowed" }, g.of ? g.used < 2 ? `${Math.round(g.used * 100)} %` : `${Math.round(g.used)} times` : "–"),
      h("td", { "data-label": "State" }, h("span", null, h("span", { class: `pill ${state(g)[0]}` }, state(g)[1]), g.breached ? h("div", { class: "muted" }, g.why) : null)))))));
}
function signalsPanel(a) {
  const box = h("div", { class: "panel" }, h("div", { style: "padding:16px" }, h("div", { class: "skeleton", style: "width:40%" })));
  api(`/api/signals?app=${a.app}&env=${a.env}&minutes=120`).then((d) => {
    const rels = Object.entries(d.releases);
    if (!rels.length) return box.replaceChildren(h("div", { class: "empty" }, h("h2", null, "No traffic observed"), h("div", null, "Signals come from the proxy's access log, per release. Send some requests and check back.")));
    const prev = d.previous && d.releases[d.previous];
    // change against the previous release, with its unit; the verdict pill says whether it matters, not the arrow's colour
    const delta = (cur, old, fmt) => (old == null || cur == null || fmt(Math.abs(cur - old)) === fmt(0)) ? null
      : h("span", { class: "delta", title: "Compared with the previous release" }, ` ${cur > old ? "+" : "−"}${fmt(Math.abs(cur - old))}`);
    const pp = (v) => `${(v * 100).toFixed(2)}\u00a0pp`, msx = (v) => `${Math.round(v)}\u00a0ms`;
    box.replaceChildren(h("div", { class: "row", style: "padding:12px 14px;border-bottom:1px solid var(--line)" }, h("b", null, "Golden signals by release"), h("span", { class: "muted" }, `last ${d.minutes} min`),
      h("span", { class: "grow" }), d.verdict ? verdictPill(d.verdict.verdict, d.verdict.reason) : null),
      h("table", { class: "table stack" }, h("thead", null, h("tr", null, ["Release", "Requests", "5xx rate", "p50", "p95", "p99"].map((t) => h("th", null, t)))),
        h("tbody", null, rels.map(([rid, s]) => h("tr", null, h("td", { "data-label": "Release" }, h("span", null, h("code", null, short(rid)), rid === d.current ? h("span", { class: "pill ok", style: "margin-left:6px" }, "Live") : null)),
          h("td", { "data-label": "Requests" }, countText(s.requests)), h("td", { "data-label": "5xx rate" }, h("span", null, `${((s.error_rate || 0) * 100).toFixed(2)}%`, rid === d.current && prev ? delta(s.error_rate, prev.error_rate, pp) : null)),
          h("td", { "data-label": "p50" }, `${s.p50_ms} ms`), h("td", { "data-label": "p95" }, h("span", null, `${s.p95_ms} ms`, rid === d.current && prev ? delta(s.p95_ms, prev.p95_ms, msx) : null)), h("td", { "data-label": "p99" }, `${s.p99_ms} ms`))))),
      d.verdict ? h("p", { class: "muted", style: "padding:10px 14px 12px;margin:0" }, cap(d.verdict.reason || "") + (d.verdict.reason ? "." : "")) : null);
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
    if (!shown.length) box.append(h("div", { class: "muted" }, S.logspan !== "live" ? (busy ? "Searching…" : "No line found.") : lines.length ? "No lines match these filters." : "No log lines yet."));
    if (S.follow) box.scrollTop = box.scrollHeight;
  };
  // back in time: root looks through what the journal has, so it is asked once the typing has stopped
  let busy = false, asked = 0, typed;
  const reach = h("p", { class: "muted log-reach", role: "status" });
  const WHY = { found: "There may be older ones.", size: "That is as much as one answer holds.", time: "It stopped after a few seconds.", lines: "It stopped after many lines." };
  const search = (until = null) => {
    const turn = ++asked; clearTimeout(typed); busy = true;
    if (!until) lines = [];
    reach.replaceChildren(until ? "Looking further back…" : "Searching…"); if (!until) draw();
    const q = new URLSearchParams({ app: a.app, env: a.env, n: 500, since: S.logspan === "all" ? "9999d" : S.logspan });
    if (from) q.set("service", from); if (S.logq.trim()) q.set("q", S.logq.trim()); if (until) q.set("until", until);
    api(`/api/logs?${q}`).then((d) => {
      if (turn !== asked || S.logspan === "live") return;
      busy = false;
      const twice = new Set(until ? d.lines : []);             // the oldest one is where the next search begins: it comes twice
      lines = [...d.lines, ...lines.filter((l) => !twice.has(l))]; draw();
      reach.replaceChildren(...(!d.looked_at && !lines.length ? ["Nothing was written in that time."]
        : [`${d.looked_at.toLocaleString("en")} ${d.looked_at === 1 ? "line" : "lines"} looked at, back to `, d.back_to ? timeTag(d.back_to) : "?", ". ", d.complete ? "" : `${WHY[d.why] || ""} `, d.lost ? `The journal dropped ${plural(d.lost, "line")} of all containers in that time. ` : ""]),
        d.complete || !d.back_to ? "" : h("button", { class: "btn", onclick: () => search(d.back_to) }, "Look further back"));
    }).catch((e) => { if (turn === asked) { busy = false; reach.replaceChildren(`The search failed: ${e.message}`); draw(); } });
  };
  const span = filterField("Look in", S.logspan, [["live", "Last lines"], ["1h", "Last hour"], ["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["all", "All that is kept"]], (v) => { S.logspan = v; again(); });
  const again = () => {
    lines = []; asked += 1; busy = false; reach.replaceChildren(); follow.disabled = S.logspan !== "live"; draw();
    return S.logspan === "live" ? load() : search();
  };
  filter.addEventListener("input", () => {
    S.logq = filter.value; clearTimeout(typed);
    if (S.logspan === "live") draw(); else typed = setTimeout(search, 700);
  });
  filter.addEventListener("keydown", (e) => { if (e.key === "Enter" && S.logspan !== "live") search(); });
  const spec = a.active && a.releases[a.active.release], first = spec?.meta.route_service;
  const all = Object.keys(spec?.compose.services || {}).sort((x, y) => (y === first) - (x === first));
  let from = first;
  const which = all.length > 1 ? filterField("Service", from, all.map((s) => [s, s]), (v) => { from = v; again(); }) : null;
  const load = (of = from) => api(`/api/logs?app=${a.app}&env=${a.env}&n=400${of ? `&service=${of}` : ""}`).then((d) => { if (of === from && S.logspan === "live") { lines = d.lines; draw(); } }).catch((e) => box.replaceChildren(h("div", { class: "e" }, `Logs unavailable: ${e.message}`)));
  again(); const t = setInterval(() => { if (!document.body.contains(box)) return clearInterval(t); if (S.follow && S.logspan === "live" && document.visibilityState === "visible") load(); }, 3000);
  return [h("div", { class: "row log-tools", style: "margin-bottom:10px" }, which, span, filter, level, follow, copy, save, count), box, reach,
    h("p", { class: "muted" }, "Known secret values and token patterns are redacted before logs leave the host.")];
}
// the tabs of an app that are not needed at once
const tabPanel = (a) => S.tab === "signals" ? [objectivePanel(a.objective), signalsPanel(a)] : ({ logs: logsPanel, jobs: jobsPanel, settings: settingsPanel })[S.tab](a);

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
      h("dt", null, "Outbound network"), h("dd", null, ec.egress === "none" ? "Sealed: no route out" : Array.isArray(ec.egress) ? `${ec.egress_try ? "Noted, not refused yet, but for" : "Only to"} ${ec.egress.join(", ")}` : "Open"),
      ec.ports ? [h("dt", null, "TCP ports"), h("dd", null, Object.entries(ec.ports).map(([n, x]) => h("div", null, h("code", null, x.port), ` → ${x.service || "the web service"}:${x.to || x.port} · `,
        h("span", { class: "muted" }, `${n}, ${x.from === "anyone" ? "for anyone" : `only from ${(x.from || []).join(", ")}`}`))))] : null,
      d ? [h("dt", null, "Source"), h("dd", null, ghLink(d, `/tree/${encodeURIComponent(d.branch || "")}`, [d.repo, d.branch].filter(Boolean).join(" · ")),
        h("span", { class: "muted" }, d.source === "server" ? " · built and tested on this server" : " · image from the registry",
          d.previews_on ? " · a private preview for each pull request" : ""))] : null));
  const editable = !ec.preview;
  const edit = editable ? h("div", { class: "settings-edit" },
    h("div", null, h("b", null, "Change these settings"),
      h("p", { class: "muted" }, "Memory, CPUs, host names, private and variables. Every change is a signed commit to ",
        h("code", null, `apps/${a.app}/paas.toml`), ", checked by the same validator as a deploy. Secrets stay in ",
        h("code", null, `secrets.${a.env}.env.age`), "; ", h("code", null, `sudo pctl secrets set ${a.app} ${a.env} KEY`), " changes one.")),
    h("div", { class: "row" },
      h("button", { class: "btn", disabled: !isAdmin() || null, title: isAdmin() ? null : needAdmin,
        onclick: () => cloneEditor(a) }, icon("copy"), "Clone environment"),
      h("button", { class: "btn primary", disabled: !isAdmin() || null, title: isAdmin() ? null : needAdmin,
        onclick: () => settingsEditor(a) }, icon("pencil"), "Edit settings"))) : null;
  return h("div", { class: "settings" }, edit, domains, config, runtime);
}

// ------------------------------------------------------------------ settings editor (paas.toml, via the validator)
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
          h("code", null, `sudo pctl env clone ${p.app} ${p.from} ${p.env}${p.data ? " --data" : ""}${p.secrets === "copy" ? " --secrets copy" : ""}${p.private ? "" : " --public"} --out DIR`), " writes them."))));
    }
    out.replaceChildren(...parts);
    out.scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
}

// ================================================================== quick look (overview): one environment in a side sheet
// What it serves, the canary deciding, its last 30 minutes and its recent releases, without leaving the overview.
function quickLook(key) {
  const [app, env] = key.split("/"), a = S.data?.apps.find((x) => x.name === app), e = a?.envs.find((x) => x.env === env);
  if (!e) return;
  const c = canaryOf(key), t = (TR.data?.apps || []).find((x) => x.key === key), w = t?.window || {};
  const state = c ? "canary" : e.pending ? "pending" : envState(e), [label, tone] = ROW_STATE[state];
  const cs = e.containers || [], up = cs.filter((x) => x.state === "running").length, restarts = cs.reduce((n, x) => n + (x.restarts || 0), 0);
  const mem = cs.reduce((n, x) => n + (x.memory || 0), 0), hosts = e.hosts || [];
  const site = hosts[0] && !hosts[0].startsWith("*.") ? safeWebHref("https://" + hosts[0]) : null;
  const rels = h("div", { class: "ql-rels" }, h("div", { class: "skeleton", style: "width:70%" }));
  const fig = (k, v) => [h("dt", null, k), h("dd", null, v)], fig2 = (k, v) => h("div", null, ...fig(k, v));
  const now = c?.now || {}, steps = c ? [...c.steps, 100].filter((x, i, all) => all.indexOf(x) === i) : [];
  const sheet = h("section", { class: "sheet", role: "dialog", "aria-labelledby": "ql-h" },
    h("header", { class: "ql-head" }, h("div", null, h("h2", { id: "ql-h" }, app, h("span", { class: `pill ${tone}` }, label)),
      h("p", { class: "muted" }, env, hosts[0] ? ", " + hosts[0] : ", private")),
      h("button", { class: "btn ghost icon-btn", "aria-label": "Close", onclick: () => close() }, icon("x"))),
    h("div", { class: "ql-body" },
      c ? h("section", { class: "ql-canary", "aria-labelledby": "ql-c" },
        h("div", { class: "ql-row" }, h("h3", { id: "ql-c" }, "Traffic split"), verdictPill(now.verdict || "measuring", now.reason)),
        h("span", { class: "cbar big", role: "img", "aria-label": `${c.weight}% of visitors on ${short(c.release)}, the rest on ${short(c.previous)}` }, h("i", { style: `width:${c.weight}%` })),
        h("p", null, `${c.weight}% of visitors use `, h("code", null, short(c.release)), `, ${100 - c.weight}% stay on `, h("code", null, short(c.previous)),
          `. Next step ${steps[c.step + 1] ? `(${steps[c.step + 1]}%)` : ""} in ${leftText(c.step_left)}; if errors or latency get worse, everyone goes back by itself.`),
        h("ol", { class: "canary-steps", "aria-label": "Traffic steps" }, steps.map((x) => h("li", { class: x < c.weight ? "done" : x === c.weight ? "now" : "",
          "aria-current": x === c.weight ? "step" : null }, h("i", { "aria-hidden": "true" }), `${x}%`))),
        canDeploy() ? h("div", { class: "ql-acts" }, h("button", { class: "btn primary", onclick: () => { close(); canaryAct(c, "promote"); } }, "Promote now"),
          h("button", { class: "btn", onclick: () => { close(); canaryAct(c, "abort"); } }, icon("undo"), "Retreat")) : null) : null,
      h("section", { "aria-labelledby": "ql-t" }, h("h3", { id: "ql-t" }, "Visitors, last 30 minutes"),
        t?.requests?.length ? tl(t.requests, `${key}: requests per minute, last 30 minutes`, { marks: storyAt(key)(S.data), cls: "big" })
          : h("p", { class: "muted" }, hosts.length ? "No requests in 30 minutes." : "Private environment: no public traffic."),
        h("dl", { class: "ql-figs" }, fig2("Now", t ? rateText(t.per_second) : "–"), fig2("Requests", w.requests ? countText(w.requests) : "–"),
          fig2("Slowest 5%", w.p95_ms != null ? Math.round(w.p95_ms) + " ms" : "–"), fig2("Server errors", w.requests ? countText(w.errors_5xx || 0) : "–"))),
      h("section", { "aria-labelledby": "ql-l" }, h("h3", { id: "ql-l" }, "Live release"),
        h("dl", { class: "kv" }, fig("Release", h("code", { title: e.release }, short(e.release))), fig("Deployed", timeTag(e.since)),
          fig("Containers", cs.length ? `${up} of ${cs.length} running${restarts ? `, ${plural(restarts, "restart")}` : ""}` : e.unknown ? "not known" : "none"),
          fig("Memory", mem ? fmtBytes(mem) : "–"))),
      h("section", { "aria-labelledby": "ql-r" }, h("h3", { id: "ql-r" }, "Recent releases"), rels)),
    h("footer", { class: "ql-foot" }, h("a", { class: "btn primary", href: appHref(app, env), onclick: () => close() }, "Open the app page"),
      h("a", { class: "btn", href: appHref(app, env, "logs"), onclick: () => close() }, icon("logs"), "Logs"),
      site ? h("a", { class: "btn", href: site, target: "_blank", rel: "noopener" }, "Visit", icon("chev")) : null));
  const close = overlay(sheet);
  sheet.parentElement.classList.add("side");
  api(`/api/app?app=${encodeURIComponent(app)}&env=${encodeURIComponent(env)}`).then((d) => {
    const list = releaseList(d).reverse().slice(0, 5);
    const word = { active: ["Live", "ok"], failed: ["Failed", "bad"], blocked: ["Blocked", "warn"], retired: ["Earlier", ""], canary: ["Canary only", ""] };
    rels.replaceChildren(list.length ? h("ol", null, list.map((r) => h("li", { class: word[r.status][1] }, h("i", { "aria-hidden": "true" }),
      h("code", null, short(r.rid)), h("span", { class: "muted" }, r.rec?.ts ? ago(r.rec.ts) : ""), h("span", { class: `ql-st ${word[r.status][1]}` }, word[r.status][0]))))
      : h("p", { class: "muted" }, "No releases yet."),
      h("a", { class: "text-link", href: appHref(app, env, "history"), onclick: () => close() }, "All releases and rollbacks", icon("chev")));
  }, (err) => rels.replaceChildren(h("p", { class: "muted" }, "Releases could not be loaded: ", errText(err))));
}

// ================================================================== the other servers of this Bridge (docs/servers.md)
// What they said last, as root kept it; every text of theirs is shown as text. A change is asked of them, and they decide.
const SRV_WORD = { deploy: ["Deploy", "Deploy what Git asks for now?", "That server reads its Git and deploys what it finds, with its own checks. Nothing changes for visitors if the new release is not healthy.", "Deployed"],
  approve: ["Approve", "Let this release go live?", "It waited because of what it changes. That server deploys it on its next pass, within a minute.", "Approved"],
  rollback: ["Go back", "Go back to the release before?", "That server starts it beside the live one, checks it, and then moves the traffic over.", "It went back"],
  restart: ["Restart", "Start this release again?", "New containers of the same release take over once they are healthy.", "Started again"] };
function viewServers() {
  const list = S.servers?.servers, err = S.failed?.servers;
  const head = viewHeading("Servers", "Each server runs by itself, with its own Git, accounts and records. This one shows them together.",
    list?.length && canDeploy() ? h("button", { class: "btn", onclick: serversLook }, icon("refresh"), "Ask them now") : null);
  if (!list) return [head, err ? loadFailed("The other servers", err) : h("div", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:50%" }))];
  return [head, thisServer(), ...list.map(serverPanel), list.length ? null : h("div", { class: "panel empty" }, h("p", null, "This Bridge shows one server. To add another one, run this here, as root, and do what it says:"),
    h("p", null, h("code", null, `sudo ${PROD().cli || "pctl"} servers add NAME ADDRESS`)))];
}
function thisServer() {
  const d = S.data; if (!d) return null;
  const n = d.apps.reduce((s, a) => s + a.envs.length, 0), bad = d.findings.filter((f) => ["critical", "high"].includes(f.severity));
  return h("section", { class: "panel server", "aria-label": INST() }, h("div", { class: "row panel-head" }, h("b", null, INST()), h("span", { class: "pill" }, "this server"), h("span", { class: "muted" }, d.platform.version), h("span", { class: "grow" }),
    h("a", { class: "btn ghost", href: "#/apps" }, "Applications")), serverFigures(n, d.host, bad, d.findings.length));
}
function serverFigures(envs, host, bad, all) {
  const part = (used, total) => total ? `${fmtBytes(used)} of ${fmtBytes(total)}` : "not known";
  return h("dl", { class: "kv" }, h("dt", null, "Environments"), h("dd", null, String(envs)),
    h("dt", null, "Memory in use"), h("dd", null, part(host.mem_total - host.mem_available, host.mem_total)), h("dt", null, "Disk in use"), h("dd", null, part(host.disk_total - host.disk_free, host.disk_total)),
    h("dt", null, "Doctor"), h("dd", null, bad.length ? h("ul", { class: "plain" }, bad.slice(0, 4).map((f) => h("li", null, h("span", { class: `pill ${f.severity === "critical" ? "bad" : "warn"}` }, f.severity), " ", f.title)))
      : all ? `${plural(all, "note")}, nothing urgent` : "nothing to do"));
}
function serverPanel(r) {
  const d = r.said, may = d?.role === "deploy" && canDeploy() && !r.failed;
  const state = !r.asked ? ["not asked yet", ""] : r.failed ? ["does not answer", "bad"] : ["answers", "ok"];
  const rows = (d?.apps || []).map((a) => h("tr", null,
    h("td", { "data-label": "Environment" }, h("div", null, a.hosts[0] && !a.private ? h("a", { href: `https://${a.hosts[0]}`, target: "_blank", rel: "noopener noreferrer" }, `${a.app}/${a.env}`) : h("b", null, `${a.app}/${a.env}`),
      a.note ? h("div", { class: "muted" }, a.note) : null, a.waits ? h("div", null, h("span", { class: "pill warn" }, "waits for a yes"), " ", h("span", { class: "muted" }, a.waits.reasons.join("; "))) : null)),
    h("td", { "data-label": "Release" }, h("div", null, h("code", { title: a.release }, short(a.release)), a.since ? h("div", { class: "muted" }, "live ", timeTag(a.since)) : null)),
    h("td", { "data-label": "Containers" }, h("div", null, h("span", { class: `pill ${a.of && a.healthy >= a.of ? "ok" : "bad"}` }, a.of ? `${a.healthy} of ${a.of} healthy` : "none"), a.restarts ? h("div", { class: "muted" }, plural(a.restarts, "restart")) : null)),
    may ? h("td", { class: "cell-action", "data-label": "Ask it to" }, h("div", null, a.waits ? serverButton(r, a, "approve") : null, serverButton(r, a, "deploy"), a.back ? serverButton(r, a, "rollback") : null, serverButton(r, a, "restart"))) : null));
  const off = (d?.not_serving || []).map((a) => h("li", null, h("b", null, `${a.app}/${a.env}`), ` ${a.said}`, a.next ? h("span", { class: "muted" }, ` ${a.next}`) : null));
  return h("section", { class: `panel server${r.failed ? " stale" : ""}`, "aria-label": r.name },
    h("div", { class: "row panel-head" }, h("b", null, r.name), h("span", { class: `pill ${state[1]}` }, state[0]), h("span", { class: "muted" }, [r.host, d?.version].filter(Boolean).join(" · ")),
      h("span", { class: "grow" }), r.at ? h("span", { class: "muted" }, "as of ", timeTag(r.at)) : null, d?.bridge ? h("a", { class: "btn ghost", href: `https://${d.bridge}`, target: "_blank", rel: "noopener noreferrer" }, "Its own Bridge") : null),
    r.failed ? h("div", { class: "callout warn", role: "status" }, h("b", null, "No answer since ", timeTag(r.since)), h("p", null, r.failed), d ? h("p", { class: "muted" }, "Below is what it said last. How it is now is not known here.") : null) : null,
    d?.waiting ? h("p", { class: "muted pad-x" }, d.waiting) : null,
    d ? serverFigures(d.apps.length, d.host, d.findings.filter((f) => ["critical", "high"].includes(f.severity)), d.findings_total) : null,
    off.length ? h("div", { class: "callout warn" }, h("b", null, "Asked for in its Git, and not serving"), h("ul", null, off)) : null,
    rows.length ? h("div", { class: "table-scroll", role: "region", tabindex: "0", "aria-label": `Environments of ${r.name}` }, h("table", { class: "table stack" },
      h("thead", null, h("tr", null, ["Environment", "Release", "Containers"].map((c) => h("th", null, c)), may ? h("th", null, h("span", { class: "sr-only" }, "Action")) : null)), h("tbody", null, rows)))
      : d ? h("p", { class: "muted pad-x" }, "No app is live there.") : null,
    d && d.role !== "deploy" ? h("p", { class: "muted pad-x" }, "That server lets this one look and not change anything.") : null);
}
const serverButton = (r, a, what) => h("button", { class: `btn ${what === "approve" ? "primary" : "ghost"}`, "aria-label": `${SRV_WORD[what][0]} ${a.app}/${a.env} on ${r.name}`, onclick: () => serverAct(r, a, what) }, SRV_WORD[what][0]);
async function serversLook(e) {
  e.currentTarget.disabled = true;
  try { await api("/api/servers/act", { method: "POST", body: JSON.stringify({ action: "look" }) }); } catch (x) { toast("bad", "They could not be asked", x.hint || x.message); }
  refresh();
}
function serverAct(r, a, what) {
  const [word, title, text, done] = SRV_WORD[what], want = `${r.name}/${a.app}/${a.env}`;
  const release = what === "approve" ? a.waits.release : what === "rollback" ? a.back : null;
  const input = h("input", { class: "input", style: "width:100%", spellcheck: "false", autocomplete: "off", "aria-label": `Type ${want} to confirm` });
  const ok = h("button", { class: "btn primary", type: "submit", disabled: true }, word), notes = h("div");
  let ack = null;
  const ready = () => { ok.disabled = input.value !== want || (ack && !ack.checked); };
  input.addEventListener("input", ready);
  const close = overlay(h("form", { class: "modal", role: "dialog", "aria-label": `${word} ${a.app}/${a.env} on ${r.name}`, onsubmit: async (e) => {
    e.preventDefault(); if (ok.disabled) return;
    ok.disabled = true; ok.textContent = "Asking it…";
    try {
      const res = await api("/api/servers/act", { method: "POST", body: JSON.stringify({ server: r.name, app: a.app, env: a.env, action: what, confirm: want, ...(release ? { release } : {}), ...(ack ? { schema_changed_ok: true } : {}) }) });
      close(); toast("ok", done, `${want}${typeof res.result?.detail === "string" ? `: ${res.result.detail}` : ""}`);
    } catch (x) {
      const sch = x.status === 409 && x.body?.schema;
      if (!sch) { close(); toast("bad", `${word}: it did not`, [x.message, x.hint].filter(Boolean).join(". ")); refresh(); return; }
      ack = h("input", { type: "checkbox", id: "srv-schema", onchange: ready });
      notes.replaceChildren(h("div", { class: "callout warn", role: "alert" }, h("b", null, "The database changed since that release ran"), h("ul", null, (Array.isArray(sch.changes) ? sch.changes : []).map((c) => h("li", null, String(c)))),
        h("label", { for: "srv-schema", class: "row" }, ack, "The older release works with the database as it is now")));
      ok.textContent = "Go back anyway"; return;
    }
    refresh();
  } }, h("h3", null, title), h("p", null, h("b", null, `${a.app}/${a.env}`), " on ", h("b", null, r.name), release ? [", release ", h("code", null, short(release))] : null, ". ", text),
  what === "approve" && a.waits.reasons.length ? h("ul", null, a.waits.reasons.map((x) => h("li", null, x))) : null, notes,
  h("label", { class: "muted" }, "Type ", h("code", null, want), " to confirm"), input,
  h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: () => close() }, "Cancel"), ok)));
  input.focus();
}
