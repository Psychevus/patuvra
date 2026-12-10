/* ------------------------------------------------------------------ Ask Bridge
   A side panel for questions about this server (pctl/ask.py). The model reads the platform's own data through
   read-only tools and can only prepare a rollback: the card it leaves is confirmed here by a person with a deploy
   session, through the same request an MCP agent files. Loaded on first use, so the Overview does not carry it.
   The answer arrives as it is written: GET /api/ask is polled while a question is open. */
const AK = { turns: [], status: null, busy: false, close: null, log: null, input: null, mark: null, fresh: null, tick: null };
ICONS.up = "M12 19V5M6 11l6-6 6 6";
const ASK_WAIT = { starting: "Starting", thinking: "Thinking", writing: "" };

// Questions worth asking now, from what Bridge already shows: the app on screen first, then open findings.
function askSuggest() {
  const d = S.data || {}, r = S.route || [], out = [];
  if (r[0] === "apps" && r[1] && r[2]) out.push(["box", `How is ${r[1]}/${r[2]} doing?`, "The app on this page"]);
  const open = (d.findings || []).filter(serious).length;
  out.push(["alert", "What needs my attention?", open ? `${open} open in the doctor` : "Doctor, deploys and signals"]);
  out.push(["activity", "What happened today?", "Deploys, rollbacks and sign-ins"]);
  out.push(["compass", "Which app is busiest right now?", "From the live traffic"]);
  out.push(["spark", "وضعیت سرور چطوره؟", "Persian works too"]);
  return out.slice(0, 4);
}

function askDrawer() {
  if (AK.close) { AK.input?.focus(); return; }
  AK.log = h("div", { class: "ask-log", role: "log", "aria-live": "polite", "aria-label": "Conversation" });
  AK.input = h("textarea", { class: "ask-input", rows: "1", dir: "auto", maxlength: "2000", placeholder: "Ask about your apps, deploys or this server",
    "aria-label": "Your question", onkeydown: (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); askSend(); } },
    oninput: () => { AK.input.style.height = "auto"; AK.input.style.height = Math.min(AK.input.scrollHeight, 160) + "px"; } });
  const send = h("button", { class: "ask-send", "aria-label": "Send", title: "Send (Enter)", onclick: () => askSend() }, icon("up"));
  const engine = h("div", { class: "ask-engine" }), sw = h("div", { class: "ask-switchbar" });
  AK.mark = h("span", { class: "ask-mark", "aria-hidden": "true" }, icon("spark"));
  AK.fresh = h("button", { class: "btn ghost icon-btn", "aria-label": "New conversation", title: "New conversation", hidden: true,
    onclick: () => { if (!AK.busy) { AK.turns = []; askDraw(); AK.input.focus(); } } }, icon("plus"));
  const panel = h("aside", { class: "ask", role: "dialog", "aria-label": "Ask Bridge" },
    h("header", { class: "ask-head" }, AK.mark, h("div", { class: "grow" }, h("b", null, "Ask Bridge"), engine), AK.fresh,
      h("button", { class: "btn ghost icon-btn", "aria-label": "Close", title: "Close (Esc)", onclick: () => AK.close?.() }, icon("x"))),
    sw, AK.log,
    h("footer", { class: "ask-foot" }, h("div", { class: "ask-compose" }, AK.input, send),
      h("p", { class: "ask-note" }, h("span", null, "Reads only. Changes wait for you."), h("span", { class: "ask-keys" }, h("kbd", null, "Enter"), " to send, ", h("kbd", null, "Shift"), " ", h("kbd", null, "Enter"), " for a new line"))));
  AK.close = overlay(panel, () => { AK.close = null; clearInterval(AK.tick); });
  panel.parentElement.classList.add("side");
  AK.tick = setInterval(askCountdown, 1000);
  askDraw();
  AK.input.focus();
  api("/api/ask/status").then((s) => { AK.status = s; askEngine(engine, sw); askDraw(); }).catch((e) => { engine.textContent = errText(e); });
}

function askEngine(box, bar) {
  const s = AK.status, cloud = s.cloud || {};
  const host = (cloud.endpoint || "").replace(/^https:\/\//, "").split("/")[0];
  // what a person needs to know about the engine right now
  const [state, word] = s.engine === "cloud" ? ["ok", `${cloud.model || "Your model"} at ${host || "your provider"}`]
    : cloud.connected ? ["idle", "Off"] : ["idle", "No model connected"];
  box.replaceChildren(h("span", { class: `dot ${state}` }), word);
  if (S.role !== "admin" || !cloud.connected) { bar.replaceChildren(); return; }   // nothing to switch yet
  const opts = [["cloud", "On", true, `${cloud.model} at ${host}`], ["off", "Off", true, "No questions"]];
  const pick = async (v) => {
    if (v === s.engine) return;
    try { AK.status = await api("/api/ask/engine", { method: "POST", body: JSON.stringify({ engine: v }) }); askEngine(box, bar); askDraw(); }
    catch (e) { toast("bad", "Ask Bridge", e.message); }
  };
  bar.replaceChildren(h("span", null, "Answering questions"), h("div", { class: "seg-control", role: "group", "aria-label": "Which model answers" },
    opts.map(([v, label, ok, tip]) => h("button", { "aria-pressed": String(v === s.engine), disabled: !ok, title: tip, onclick: () => pick(v) }, label))));
}

function askDraw() {
  if (!AK.log) return;
  const s = AK.status, d = S.data || {};
  AK.fresh.hidden = !AK.turns.length;
  AK.mark.classList.toggle("busy", AK.busy);
  const intro = [];
  if (s && s.engine === "off") {
    const ready = s.cloud?.connected;
    intro.push(h("div", { class: "ask-empty" }, h("h2", null, ready ? "Ask Bridge is off" : "Connect a model to ask questions"),
      ready ? h("p", null, "An admin can switch it on above.")
        : [h("p", null, "Paste an API key from Claude, Gemini or ChatGPT, and Bridge answers in a second or two. Your question and the data it reads go to that provider."),
          S.role === "admin" ? h("a", { class: "btn primary", href: "#/integrations", onclick: () => AK.close?.() }, icon("plug"), "Connect a provider") : h("p", { class: "muted" }, "An admin connects it in Integrations."),
          h("p", { class: "ask-meta ask-alt" }, "To keep everything on your own machines, connect a model server you run, such as Ollama, as Other.")]));
  } else if (!AK.turns.length) {
    const apps = (d.apps || []).length, open = (d.findings || []).filter(serious).length;
    intro.push(h("div", { class: "ask-empty" },
      h("h2", null, "What would you like to know?"),
      h("p", null, `Bridge answers from what it sees right now: ${apps} ${apps === 1 ? "app" : "apps"}, ${open} open ${open === 1 ? "finding" : "findings"}, recent activity and live traffic. It can prepare a rollback; you decide.`),
      h("p", { class: "ask-warn" }, icon("info"), `Your question and the data it needs go to ${(s?.cloud?.endpoint || "your provider").replace(/^https?:\/\//, "").split("/")[0]}.`),
      h("div", { class: "ask-suggest" }, askSuggest().map(([ic, q, hint]) =>
        h("button", { onclick: () => askSend(q) }, icon(ic), h("span", { class: "grow" }, h("b", { dir: "auto" }, q), h("small", null, hint)), icon("chev"))))));
  }
  const keep = AK.log.scrollHeight - AK.log.scrollTop - AK.log.clientHeight < 80;   // follow the answer unless the person scrolled up
  AK.log.replaceChildren(...intro, ...AK.turns.map(askTurn));
  if (keep) AK.log.scrollTop = AK.log.scrollHeight;
}

// app/env names become links to the app, release ids are set in mono: the answer points at real things
function askRich(text) {
  const envs = new Set(((S.data || {}).apps || []).flatMap((a) => (a.envs || []).map((e) => `${a.name}/${e.env}`)));
  const out = [];
  for (const part of text.split(/(\b[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9-]*\b|\b[0-9a-f]{7,64}\b)/)) {
    if (envs.has(part)) {
      const [a, e] = part.split("/");
      out.push(h("a", { class: "ask-ent", href: appHref(a, e), onclick: () => AK.close?.() }, part));
    } else if (/^[0-9a-f]{7,64}$/.test(part) && /[a-f]/.test(part) && /\d/.test(part)) out.push(h("code", null, part.slice(0, 12)));
    else if (part) out.push(part);
  }
  return out;
}

function askTurn(t) {
  const r = t.r || {}, done = ["done", "error"].includes(r.status);
  const wait = done ? null : (ASK_WAIT[r.status] ?? "Thinking");
  const steps = (r.steps || []).map((s) => h("li", null, icon("check"), s));
  if (wait != null && !r.text) steps.push(h("li", { class: "now" }, h("span", { class: "ask-pulse", "aria-hidden": "true" }), wait || "Writing"));
  const trail = !steps.length ? null : done
    ? h("details", { class: "ask-trail" }, h("summary", null, `Read ${r.steps.length} ${r.steps.length === 1 ? "source" : "sources"}`), h("ul", { class: "ask-steps" }, steps))
    : h("ul", { class: "ask-steps" }, steps);
  const copy = r.status === "done" && r.text ? h("button", { class: "ask-copy", title: "Copy the answer", "aria-label": "Copy the answer",
    onclick: (e) => { const b = e.currentTarget; navigator.clipboard?.writeText(r.text).then(() => b.replaceChildren(icon("check"))); } }, icon("copy")) : null;
  return h("div", { class: "ask-turn" },
    h("p", { class: "ask-q", dir: "auto" }, t.q),
    h("div", { class: "ask-a" },
      done && !r.steps?.length ? null : trail,
      r.text ? h("div", { class: "ask-text", dir: "auto" }, askRich(r.text), wait === "" ? h("span", { class: "ask-caret", "aria-hidden": "true" }) : null) : null,
      r.status === "error" ? h("p", { class: "ask-error", role: "alert" }, icon("alert"), r.error) : null,
      r.proposal ? askProposal(t, r.proposal) : null,
      r.status === "done" && r.seconds != null ? h("div", { class: "ask-meta row" },
        h("span", null, `${AK.status?.cloud?.model || "Answered"}, ${secs(r.seconds)}`), copy) : null));
}

function askProposal(t, p) {
  const st = t.action;
  t.until ??= Date.now() + (p.expires_in_minutes || 15) * 60000;
  const swap = p.from && p.to ? h("div", { class: "ask-swap" },
    h("div", null, h("small", null, "Live now"), h("code", null, p.from)), icon("chev"),
    h("div", null, h("small", null, "Goes back to"), h("code", null, p.to))) : null;
  const pill = st === "done" ? h("span", { class: "pill ok" }, "Done") : st === "dismissed" ? h("span", { class: "pill" }, "Dismissed")
    : h("span", { class: "pill ask-pill" }, "Waiting for you");
  const body = st === "done" ? [h("p", { class: "ask-done" }, icon("check"), "Rolled back. The previous release is serving.")]
    : st === "dismissed" ? [h("p", { class: "muted" }, "Nothing was changed.")]
    : canDeploy() ? [h("div", { class: "row" },
        h("button", { class: "btn primary", disabled: st === "busy", onclick: () => askConfirm(t, p) }, icon("undo"), st === "busy" ? "Rolling back" : "Roll back"),
        h("button", { class: "btn ghost", disabled: st === "busy", onclick: () => askDismiss(t, p) }, "Dismiss"),
        h("a", { class: "btn ghost", href: appHref(p.app, p.env, "history"), onclick: () => AK.close?.() }, "Releases")),
      h("p", { class: "ask-meta" }, "Nothing changes until you press Roll back. ", h("span", { class: "ask-count", "data-until": String(t.until) }, askLeft(t.until)))]
    : [h("p", { class: "ask-meta" }, "A deploy or admin session can confirm this, or on the server:"), h("code", { class: "ask-cmd" }, `sudo pctl confirm ${p.id}`)];
  return h("div", { class: `ask-card edge${st === "done" || st === "dismissed" ? " settled" : ""}` },
    h("div", { class: "ask-card-head" }, icon("undo"), h("b", { class: "grow" }, `Roll back ${p.app}/${p.env}`), pill),
    swap, p.reason ? h("p", { class: "ask-reason", dir: "auto" }, p.reason) : null, body);
}

function askLeft(until) {
  const s = Math.max(0, Math.round((until - Date.now()) / 1000));
  return s ? `Expires in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}.` : "Expired. Ask again to prepare a new one.";
}

function askCountdown() {
  for (const el of document.querySelectorAll(".ask-count[data-until]")) el.textContent = askLeft(Number(el.dataset.until));
}

async function askConfirm(t, p) {
  t.action = "busy"; askDraw();
  try {
    await api("/api/actions/confirm", { method: "POST", body: JSON.stringify({ id: p.id }) });
    t.action = "done"; toast("ok", `Rolled back ${p.app}/${p.env}`);
    refresh(true);
  } catch (e) { t.action = null; toast("bad", "Roll back", e.message); }
  askDraw();
}

async function askDismiss(t, p) {
  try { await api("/api/actions/dismiss", { method: "POST", body: JSON.stringify({ id: p.id }) }); } catch { /* it expires anyway */ }
  t.action = "dismissed"; askDraw();
}

async function askSend(text) {
  const q = (text ?? AK.input.value).trim();
  if (!q || AK.busy) return;
  AK.input.value = ""; AK.input.style.height = "auto";
  const history = AK.turns.filter((t) => t.r?.status === "done" && t.r.text).slice(-6).map((t) => ({ q: t.q, a: t.r.text }));
  const turn = { q, r: { status: "starting" } };
  AK.turns.push(turn); AK.busy = true; askDraw();
  AK.log.scrollTop = AK.log.scrollHeight;
  try {
    const { id } = await api("/api/ask", { method: "POST", body: JSON.stringify({ q, history }) });
    for (let i = 0; i < 1200; i++) {
      await new Promise((ok) => setTimeout(ok, turn.r.status === "writing" ? 250 : 400));
      turn.r = await api(`/api/ask?id=${encodeURIComponent(id)}`);
      askDraw();
      if (["done", "error"].includes(turn.r.status)) break;
    }
  } catch (e) { turn.r = { status: "error", error: e.message }; }
  AK.busy = false;
  askDraw();
  AK.input?.focus();
}
