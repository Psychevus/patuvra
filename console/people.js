/* Accounts (docs/team.md): the invitation page, People (admin), single sign-on and your own account. Loads on first
 * use, so the Overview does not carry it. Shares the globals of app.js. Text nodes only. */
"use strict";

const ROLE_WORDS = { read: "sees everything and changes nothing", deploy: "also rolls back and approves releases",
  admin: "also launches apps, changes settings and manages people" };
const WAY_NAME = { passkey: "Passkey", password: "Password + code", sso: "Single sign-on" };
const day = (sec) => new Date(sec * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
function copyButton(text, label) {
  return h("button", { class: "btn ghost", type: "button", "aria-label": label || "Copy", onclick: () => navigator.clipboard
    ? navigator.clipboard.writeText(text).then(() => toast("ok", "Copied", label || ""), () => toast("bad", "Copy failed", "Select the text and copy it by hand."))
    : toast("bad", "Copy is not available here", "Select the text and copy it by hand.") }, icon("copy"), "Copy");
}
function roleSeg(value, onPick) {
  const wrap = h("div", { class: "seg", role: "radiogroup", "aria-label": "Role" });
  const draw = (v) => wrap.replaceChildren(...["read", "deploy", "admin"].map((r) => h("button", { type: "button", class: `seg-b ${v === r ? "on" : ""}`,
    role: "radio", "aria-checked": String(v === r), onclick: () => { onPick(r); draw(r); } }, ROLE_NAME[r])));
  draw(value);
  return wrap;
}

// ================================================================== the invitation page (no session yet)
const IV = { token: null, data: null, error: null, busy: false, way: null, loading: false };
async function loadInvite(token) {
  if (IV.loading || (IV.token === token && (IV.data || IV.error))) return;
  IV.token = token; IV.loading = true;
  try { IV.data = await post("/api/session/invite", { token }); } catch (e) { IV.error = e.message; }
  IV.loading = false; render();
}
function viewInvite(token) {
  loadInvite(token);
  const d = IV.data;
  const facts = [["key", "A passkey is the simplest way in: your device unlocks it with a PIN, fingerprint or face."],
    ["undo", d ? `This link works once, until ${day(d.expires)}.` : "An invitation link works once, for a few days."],
    ["shield", "Repeated failures close sign-in for a while."]];
  if (IV.error) return gate(facts, h("h1", null, "This link does not work"), h("p", { class: "lede" }, IV.error),
    h("p", { class: "muted" }, "Ask the person who invited you for a new link. Links work once and end after a few days."));
  if (!d) return gate(facts, h("h1", null, "Opening your invitation…"), h("div", { class: "skeleton", style: "width:60%" }));
  const name = h("input", { class: "input", id: "iv-name", value: d.name || "", maxlength: "80", autocomplete: "name", placeholder: "Your name" });
  const err = h("p", { class: "igerr", role: "alert", hidden: true });
  const fail = (m) => { err.textContent = m; err.hidden = false; IV.busy = false; for (const b of document.querySelectorAll(".iv-go")) b.disabled = false; };
  const busy = () => { IV.busy = true; err.hidden = true; for (const b of document.querySelectorAll(".iv-go")) b.disabled = true; };
  const accept = async (body) => startSession(await post("/api/session/invite/accept", { token, name: name.value.trim(), ...body }));
  const passkey = async () => {
    busy();
    try { await accept({ method: "passkey", id: d.passkey.id, credential: await passkeyCreate(d.passkey.options), key_name: guessDevice() }); }
    catch (x) {
      // a passkey request works once: fetch a fresh one so the next try can go ahead
      if (!x.status) { IV.data = null; IV.error = null; IV.token = null; loadInvite(token); }
      fail(x.status ? x.message : passkeyError(x));
    }
  };
  const ways = h("div", { class: "iv-ways" },
    passkeysWork() ? h("button", { class: "btn primary wide iv-go", type: "button", onclick: passkey }, icon("key"), "Create a passkey")
      : h("p", { class: "muted" }, "This browser cannot create passkeys; use a password and an authenticator app below."),
    d.sso ? h("button", { class: "btn wide iv-go", type: "button", onclick: async () => { busy(); try { await ssoBegin(token); } catch (x) { fail(x.message); } } },
      icon("shield"), `Continue with ${d.sso.label}`) : null,
    IV.way === "password" ? null : h("button", { class: "btn ghost iv-go", type: "button", onclick: () => { IV.way = "password"; render(); } },
      "Use a password and an authenticator app instead"));
  let pwForm = null;
  if (IV.way === "password") {
    const pw = h("input", { class: "input", id: "iv-pw", type: "password", autocomplete: "new-password", minlength: "12", maxlength: "1024", required: true });
    const code = h("input", { class: "input", id: "iv-code", type: "text", inputmode: "numeric", autocomplete: "one-time-code", pattern: "[0-9]{6}", maxlength: "6", required: true });
    const key = d.totp.secret.match(/.{1,4}/g).join(" ");
    pwForm = h("form", { class: "iv-pw", onsubmit: async (e) => {
      e.preventDefault(); busy();
      try { await accept({ method: "password", password: pw.value, code: code.value.replace(/\s/g, "") }); }
      catch (x) { code.value = ""; fail(x.message); }
    } },
      h("div", { class: "iv-qr" }, h("img", { src: d.totp.qr, alt: "QR code for your authenticator app", width: "168", height: "168" }),
        h("div", null, h("b", null, "1. Add this server to your authenticator app"),
          h("p", { class: "muted" }, "Scan the code with Google Authenticator, Microsoft Authenticator, 2FAS, Aegis or your password manager. On this phone, ",
            h("a", { href: d.totp.uri }, "open it in the app"), " instead."),
          h("p", { class: "muted" }, "Or type this key: ", h("code", { class: "iv-key" }, key)))),
      h("div", { class: "field" }, h("label", { for: "iv-pw" }, "2. Choose a password ", h("small", null, "at least 12 characters")), pw),
      h("div", { class: "field" }, h("label", { for: "iv-code" }, "3. Type the code the app shows now"), code),
      h("button", { class: "btn primary iv-go", type: "submit" }, d.reset ? "Save and sign in" : "Join"));
  }
  return gate(facts,
    h("h1", null, d.reset ? "Set new ways to sign in" : `Join ${APPNAME()[0]}`),
    h("p", { class: "lede" }, d.reset ? "Your earlier passkeys and password no longer work. Choose how you sign in from now on."
      : ["You are invited as ", h("b", null, ROLE_NAME[d.role]), ` (${ROLE_WORDS[d.role]}).`]),
    h("dl", { class: "kv iv-who" }, h("dt", null, "Account"), h("dd", null, d.email), h("dt", null, "Server"), h("dd", null, d.host)),
    d.reset ? null : h("div", { class: "field" }, h("label", { for: "iv-name" }, "Your name ", h("small", null, "shown to the other people here")), name),
    ways, pwForm, err);
}
async function passkeyCreate(o) {
  const c = await navigator.credentials.create({ publicKey: { ...o, challenge: b64uBytes(o.challenge), user: { ...o.user, id: b64uBytes(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: b64uBytes(x.id) })) } });
  const r = c.response;
  return { id: c.id, type: c.type, response: { clientDataJSON: bytesB64u(r.clientDataJSON), attestationObject: bytesB64u(r.attestationObject),
    transports: r.getTransports ? r.getTransports() : [] } };
}
// a name for a new passkey that a person recognises later ("Windows", "iPhone"); they can tell them apart by date too
function guessDevice() {
  const ua = navigator.userAgent;
  const os = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "Mac"
    : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "This device";
  return `${os}, ${new Date().toLocaleDateString(undefined, { month: "short", year: "numeric" })}`;
}

// ================================================================== is it you?
// what outlives this session (a passkey, an invitation, an MCP key) or changes what the server is connected to asks the
// person once more (stepup.py): the passkey signs this very request, or the authenticator app gives its next code
function askAgain({ what, key, code, said }) {
  return new Promise((yes, no) => {
    let got = null, usable = key && passkeysWork();
    const err = h("p", { class: "igerr", role: "alert", hidden: !said }, said || "");
    const use = usable && h("button", { class: "btn primary", type: "button", onclick: async () => {
      use.disabled = err.hidden = true;
      try { got = { id: key.id, credential: await passkeyGet(key.options) }; close(); }
      catch (x) { err.textContent = passkeyError(x); err.hidden = use.disabled = false; }
    } }, icon("key"), "Use my passkey");
    const digits = code && h("input", { class: "input", id: "again-code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: "7", placeholder: "123 456" });
    const close = overlay(h("form", { class: "modal again", role: "dialog", "aria-label": "Confirm that it is you", onsubmit: (e) => {
      e.preventDefault(); if (digits?.value.trim()) { got = { code: digits.value.trim() }; close(); }
    } }, h("h3", null, "Is it you?"),
      h("p", null, "You are ", h("b", null, what), ". That has effect beyond this session, so it needs you and not only the session."),
      code ? h("div", { class: "field" }, h("label", { for: "again-code" }, `${usable ? "Or the" : "The"} next code of your authenticator app `, h("small", null, "each code works once")), digits)
        : usable ? null : h("p", { class: "igerr" }, "This browser cannot use your passkey: open Bridge where you signed in with it."), err,
      h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: () => close() }, "Not now"),
        code ? h("button", { class: `btn${usable ? "" : " primary"}`, type: "submit" }, usable ? "Use the code" : "Confirm") : null, use)),
    () => (got ? yes(got) : no(new Error("Nothing was changed: it was not confirmed."))));
    (use || digits)?.focus();
  });
}
// an account that signs in with single sign-on alone has neither: it needs a sign-in less than 10 minutes old; the page
// stays where it is, so it can be done again right after
function offerSignInAgain() {
  if (document.querySelector(".modal.sign-in-again")) return;
  const ok = h("button", { class: "btn primary" }, "Sign in again");
  const close = overlay(h("div", { class: "modal sign-in-again", role: "dialog", "aria-label": "Sign in again" },
    h("h3", null, "Sign in again to do this"),
    h("p", null, "It makes a way in that lasts after this session, so it needs a sign-in from the last 10 minutes. You come back to this page."),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => close() }, "Not now"), ok)));
  ok.focus();
  ok.addEventListener("click", () => { close(); signOut().then(() => { S.notice = "Sign in again, then repeat what you were doing."; render(); }); });
}

// ================================================================== Access page: your account, People, single sign-on
function teamPanels() {
  return [S.web ? accountPanel() : null, S.role === "admin" ? peoplePanel() : null, S.role === "admin" ? ssoPanel() : null].filter(Boolean);
}
async function teamCall(path, body, done) {
  try { const r = await api(path, { method: "POST", body: JSON.stringify(body || {}) }); if (done) done(r); refresh(); return r; }
  catch (e) { if (e.message !== "unauthorized") toast("bad", "That did not work", e.hint || e.message); return null; }
}

function accountPanel() {
  const u = S.account?.user;
  if (!S.account) return S.failed?.account ? loadFailed("Your account", S.failed.account) : h("section", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:40%" }));
  if (!u) return null;
  const keys = u.passkeys.map((k) => h("li", { class: "pk" }, icon("key"),
    h("div", { class: "pk-main" }, h("b", null, k.name), h("span", { class: "muted" }, `Added ${day(k.created)}`,
      k.last_used ? [" · last used ", timeTag(isoOf(k.last_used))] : " · not used yet", k.synced ? " · synced across your devices" : "")),
    h("button", { class: "btn ghost", "aria-label": `Remove the passkey ${k.name}`, onclick: () => confirmPlain(`Remove “${k.name}”?`,
      "That device can no longer sign in to this account. Your other ways in keep working.", "Remove",
      () => teamCall("/api/account/passkey/remove", { id: k.id }, (r) => toast("ok", "Passkey removed", k.name + endedNote(r.sessions_ended)))) }, "Remove")));
  return h("section", { class: "panel account", "aria-label": "Your account" },
    h("div", { class: "row panel-head" }, h("b", null, "Your account"), h("span", { class: "muted" }, u.email || "the owner account"),
      h("span", { class: "grow" }), h("span", { class: "pill accent" }, ROLE_NAME[u.role])),
    h("div", { class: "pad-x account-body" },
      h("p", { class: "muted" }, u.name ? `${u.name}. ` : "", "You sign in with ", u.ways.map((w) => WAY_NAME[w].toLowerCase()).join(", ") || "nothing yet", "."),
      keys.length ? h("ul", { class: "pk-list" }, keys) : h("p", { class: "muted" }, "No passkey yet. A passkey is quicker than a password and cannot be phished."),
      h("div", { class: "actions start" },
        passkeysWork() ? h("button", { class: "btn", onclick: addPasskey }, icon("plus"), "Add a passkey") : null,
        u.ways.includes("password") ? h("button", { class: "btn ghost", onclick: changePassword }, "Change password") : null,
        h("button", { class: "btn ghost", onclick: () => confirmPlain("Sign out your other sessions?",
          "Every other browser signed in to this account must sign in again. This one stays signed in.", "Sign out others",
          () => teamCall("/api/account/sessions/end-others", {}, (r) => toast("ok", "Other sessions ended", plural(r.ended, "session")))) },
          "Sign out other sessions"))));
}
// removing a passkey or changing the password ends the account's other sessions (R11-38)
const endedNote = (n) => n ? ` · ${plural(n, "other session")} ended` : "";
async function addPasskey() {
  try {
    const beg = await api("/api/account/passkey/begin", { method: "POST", body: "{}" });
    const credential = await passkeyCreate(beg.options);
    await teamCall("/api/account/passkey/finish", { id: beg.id, credential, name: guessDevice() }, (r) => toast("ok", "Passkey added", r.passkey.name));
  } catch (x) { if (x.message !== "unauthorized") toast("bad", "No passkey was added", x.status ? x.message : passkeyError(x)); }
}
function changePassword() {
  const cur = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": "Current password" });
  const next = h("input", { class: "input", type: "password", autocomplete: "new-password", minlength: "12", "aria-label": "New password" });
  const ok = h("button", { class: "btn primary", type: "submit" }, "Change password");
  const close = overlay(h("form", { class: "modal", role: "dialog", "aria-label": "Change password", onsubmit: async (e) => {
    e.preventDefault(); ok.disabled = true;
    const r = await teamCall("/api/account/password", { current: cur.value, password: next.value });
    if (r) { close(); toast("ok", "Password changed", "Your authenticator code stays the same." + endedNote(r.sessions_ended)); }
    else ok.disabled = false;
  } }, h("h3", null, "Change password"),
    h("div", { class: "field" }, h("label", null, "Current password"), cur),
    h("div", { class: "field" }, h("label", null, "New password ", h("small", null, "at least 12 characters")), next),
    h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: () => close() }, "Cancel"), ok)));
  cur.focus();
}

function peoplePanel() {
  const d = S.people;
  if (!d) return S.failed?.people ? loadFailed("People", S.failed.people) : h("section", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:50%" }));
  const web = d.web || {};
  const head = h("div", { class: "row panel-head" }, h("b", null, "People"),
    h("span", { class: "muted" }, plural(d.users.filter((u) => u.status === "active").length, "active account")), h("span", { class: "grow" }),
    h("button", { class: "btn primary", disabled: !web.on, title: web.on ? null : "Turn on web sign-in first", onclick: inviteDialog }, icon("plus"), "Invite someone"));
  if (!web.on) return h("section", { class: "panel" }, head, h("div", { class: "pad-x" },
    h("p", { class: "muted" }, "People sign in on the web sign-in address, which is off. Turn it on over SSH, then invite people here: ",
      h("code", null, "sudo pctl access web host --host panel.example.com"))));
  const rows = d.users.map((u) => {
    const mine = u.id === d.me;
    return h("tr", { class: u.status !== "active" ? "dim" : "" },
      h("td", null, h("div", { class: "person" }, h("b", null, u.name || u.email || "Owner"), u.name && u.email ? h("span", { class: "muted" }, u.email) : null,
        mine ? h("span", { class: "pill accent" }, "you") : null)),
      h("td", null, h("span", { class: `pill ${u.role === "admin" ? "warn" : u.role === "deploy" ? "accent" : ""}` }, ROLE_NAME[u.role]),
        appsNote(u.apps)),
      h("td", null, u.status !== "active" ? h("span", { class: "pill idle" }, "turned off") : u.reset_pending ? h("span", { class: "pill warn" }, "waiting for new sign-in")
        : h("span", { class: "ways" }, u.ways.map((w) => h("span", { class: "way" }, w === "passkey" && u.passkeys.length > 1 ? `${u.passkeys.length} passkeys` : WAY_NAME[w])))),
      h("td", null, u.last_sign_in ? timeTag(isoOf(u.last_sign_in.at)) : h("span", { class: "muted" }, "never")),
      h("td", { class: "cell-action" }, mine ? null : personMenu(u)));
  });
  const invites = d.invites.length ? h("div", { class: "invites" }, h("b", null, "Waiting for an answer"),
    h("ul", null, d.invites.map((i) => h("li", null, h("span", null, i.email), h("span", { class: "muted" },
      i.reset ? "new sign-in" : ROLE_NAME[i.role], " · link ends ", h("time", { datetime: isoOf(i.expires), title: fullTime(i.expires * 1000) }, until(isoOf(i.expires)))),
      h("button", { class: "btn ghost", "aria-label": `Withdraw the invitation to ${i.email}`, onclick: () => teamCall("/api/people/revoke-invite", { id: i.id },
        () => toast("ok", "Invitation withdrawn", `The link sent to ${i.email} no longer works.`)) }, "Withdraw"))))) : null;
  return h("section", { class: "panel people" }, head,
    h("div", { class: "table-scroll", role: "region", tabindex: "0", "aria-label": "People" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["Person", "Role", "Signs in with", "Last sign-in", ""].map((c) => h("th", null, c)))), h("tbody", null, rows))),
    invites,
    web.role !== "admin" ? h("p", { class: "muted pad-x" }, `Web sign-in is capped at ${ROLE_NAME[web.role].toLowerCase()}: nobody gets more than that on ${web.host}.`) : null);
}
// an account limited to some apps (docs/team.md): "2 apps", with the list and the role on each as the tooltip
function appsNote(apps) {
  const names = Object.keys(apps || {});
  if (!names.length) return null;
  return h("span", { class: "muted apps-note", title: names.map((a) => `${a}: ${ROLE_NAME[apps[a]].toLowerCase()}`).join("\n") },
    names.length === 1 ? ` only ${names[0]}` : ` ${names.length} apps`);
}
function appsDialog(u) {
  const who = u.email || u.name || "this account";
  const known = [...new Set([...(S.data?.apps || []).map((a) => a.name), ...Object.keys(u.apps || {})])].sort();
  const pick = { ...(u.apps || {}) };
  const roles = u.role === "deploy" ? ["read", "deploy"] : ["read"];
  const rows = known.map((name) => {
    const box = h("input", { type: "checkbox", id: `scope-${name}`, checked: name in pick, onchange: () => {
      if (box.checked) pick[name] = roles[roles.length - 1]; else delete pick[name];
      seg.hidden = !box.checked; } });
    const seg = h("div", { class: "seg", role: "radiogroup", "aria-label": `Role on ${name}`, hidden: !(name in pick) });
    const draw = (v) => seg.replaceChildren(...roles.map((r) => h("button", { type: "button", class: `seg-b ${v === r ? "on" : ""}`, role: "radio",
      "aria-checked": String(v === r), onclick: () => { pick[name] = r; draw(r); } }, ROLE_NAME[r])));
    draw(pick[name] || roles[roles.length - 1]);
    return h("li", { class: "scope-row" }, h("label", { for: `scope-${name}` }, box, h("span", null, name)), seg);
  });
  const close = overlay(h("form", { class: "modal", role: "dialog", "aria-label": `Apps for ${who}`, onsubmit: async (e) => {
    e.preventDefault();
    const r = await teamCall("/api/people/update", { id: u.id, apps: pick });
    if (r) { close(); toast("ok", Object.keys(pick).length ? `${who} now sees ${plural(Object.keys(pick).length, "app")}` : `${who} sees every app`,
      "Their open sessions ended; the next sign-in has the new access."); }
  } }, h("h3", null, `Which apps can ${who} use?`),
    h("p", { class: "muted" }, "Leave every box empty for all apps. A limited account sees only these apps: no server, data or doctor pages, no other app's name. ",
      `On each app it can do at most what its role (${ROLE_NAME[u.role].toLowerCase()}) allows.`),
    known.length ? h("ul", { class: "scope-list" }, rows) : h("p", { class: "muted" }, "No apps yet."),
    h("div", { class: "actions" }, h("button", { class: "btn ghost", type: "button", onclick: () => close() }, "Cancel"),
      h("button", { class: "btn primary", type: "submit" }, "Save"))));
}
function personMenu(u) {
  const act = (label, run) => h("button", { class: "btn ghost", type: "button", onclick: (e) => { e.target.closest("details").open = false; run(); } }, label);
  const who = u.email || u.name || "this account";
  return h("details", { class: "menu", "data-disclosure": `person-${u.id}` }, h("summary", { class: "btn ghost", "aria-label": `Change ${who}` }, "Change"),
    h("div", { class: "menu-pop" },
      ...["read", "deploy", "admin"].filter((r) => r !== u.role).map((r) => act(`Make ${ROLE_NAME[r].toLowerCase()}`, () =>
        teamCall("/api/people/update", { id: u.id, role: r }, () => toast("ok", `${who} is now ${ROLE_NAME[r].toLowerCase()}`, "It applies at their next click.")))),
      u.role !== "admin" ? act(Object.keys(u.apps || {}).length ? "Change apps" : "Limit to some apps", () => appsDialog(u)) : null,
      act("Reset sign-in", () => confirmPlain(`Reset how ${who} signs in?`,
        "Their passkeys, password and single sign-on link stop working now and their sessions end. You get a new link to send them.", "Reset",
        () => teamCall("/api/people/reset", { id: u.id }, (r) => linkDialog("Send the new sign-in link", u.email, r.link, r.invite.expires)))),
      u.status === "active"
        ? act("Turn off", () => confirmPlain(`Turn off ${who}?`, "They cannot sign in and their open sessions end now. You can turn the account on again later.", "Turn off",
          () => teamCall("/api/people/update", { id: u.id, active: false }, () => toast("ok", "Account turned off", who))))
        : act("Turn on", () => teamCall("/api/people/update", { id: u.id, active: true }, () => toast("ok", "Account turned on", who))),
      act("Remove", () => confirmPlain(`Remove ${who}?`, "The account and its ways to sign in are deleted and its sessions end. To let them back in, invite them again.", "Remove",
        () => teamCall("/api/people/remove", { id: u.id }, () => toast("ok", "Account removed", who))))));
}
function inviteDialog() {
  const f = { role: "read", days: 3 };
  const email = h("input", { class: "input", type: "email", required: true, maxlength: "320", autocomplete: "off", "aria-label": "Email address" });
  const name = h("input", { class: "input", maxlength: "80", autocomplete: "off", "aria-label": "Name (optional)" });
  const words = h("p", { class: "muted role-words" }, `${ROLE_NAME.read} ${ROLE_WORDS.read}.`);
  const days = h("select", { class: "input", "aria-label": "Link works for" }, [1, 3, 7, 14].map((n) => h("option", { value: String(n), selected: n === 3 || null }, plural(n, "day"))));
  const ok = h("button", { class: "btn primary", type: "submit" }, "Create link");
  const close = overlay(h("form", { class: "modal", role: "dialog", "aria-label": "Invite someone", onsubmit: async (e) => {
    e.preventDefault(); ok.disabled = true;
    const r = await teamCall("/api/people/invite", { email: email.value.trim(), role: f.role, days: Number(days.value), name: name.value.trim() || null });
    if (r) { close(); linkDialog("Send this invitation", r.invite.email, r.link, r.invite.expires); } else ok.disabled = false;
  } }, h("h3", null, "Invite someone"),
    h("p", null, "They get a link that works once. When they open it, they choose a passkey, a password with an authenticator app, or single sign-on."),
    h("div", { class: "field" }, h("label", null, "Email address"), email),
    h("div", { class: "field" }, h("label", null, "Name ", h("small", null, "optional")), name),
    h("div", { class: "field" }, h("label", null, "Role"), roleSeg("read", (r) => { f.role = r; words.textContent = `${ROLE_NAME[r]} ${ROLE_WORDS[r]}.`; }), words),
    h("div", { class: "field" }, h("label", null, "The link works for"), days),
    h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: () => close() }, "Cancel"), ok)));
  email.focus();
}
function linkDialog(title, email, link, expires) {
  const close = overlay(h("div", { class: "modal wide", role: "dialog", "aria-label": title }, h("h3", null, title),
    h("p", null, `Send it to ${email} privately, for example in a direct message. It is shown only now, works once, and ends ${day(expires)}.`),
    h("div", { class: "linkbox" }, h("code", null, link), copyButton(link, "the invitation link")),
    h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: () => close() }, "Done"))));
}

const SSO_PRESETS = [["Google Workspace", "https://accounts.google.com"], ["Microsoft Entra ID", "https://login.microsoftonline.com/TENANT-ID/v2.0"],
  ["Okta", "https://YOUR-ORG.okta.com"], ["Keycloak", "https://sso.example.com/realms/REALM"], ["GitLab", "https://gitlab.com"], ["Other OpenID Connect", ""]];
function ssoPanel() {
  const d = S.people;
  if (!d || !d.web?.on) return null;
  const s = d.sso || {};
  const head = h("div", { class: "row panel-head" }, h("b", null, "Single sign-on"),
    h("span", { class: "muted" }, s.enabled ? `${s.label}, OpenID Connect` : "Google Workspace, Microsoft Entra ID, Okta, Keycloak and others"),
    h("span", { class: "grow" }),
    s.enabled ? h("button", { class: "btn ghost", onclick: () => confirmPlain("Turn off single sign-on?", "People who only sign in that way cannot sign in until you turn it on again or reset their sign-in. Open sessions keep working until they end.",
      "Turn off", () => teamCall("/api/people/sso-off", {}, () => toast("ok", "Single sign-on is off", ""))) }, "Turn off") : null,
    h("button", { class: `btn ${s.enabled ? "" : "primary"}`, onclick: () => ssoDialog(s, d.callback) }, s.enabled ? "Change" : "Set up"));
  if (!s.enabled) return h("section", { class: "panel" }, head, h("p", { class: "muted pad-x" },
    "Let people sign in with the account your organisation already manages. Their role still comes from here: an invitation, or the domain rule you set."));
  return h("section", { class: "panel" }, head, h("dl", { class: "kv" },
    h("dt", null, "Provider"), h("dd", null, h("code", null, s.issuer)),
    h("dt", null, "Client"), h("dd", null, h("code", null, s.client_id), s.secret ? " with a client secret" : " (public client, PKCE)"),
    h("dt", null, "Who gets in"), h("dd", null, s.join_role ? `Invited people, and anyone with a verified address at ${s.domains.join(", ")} as ${ROLE_NAME[s.join_role].toLowerCase()}` : "Invited people only"),
    h("dt", null, "Redirect URI"), h("dd", null, h("code", null, d.callback))));
}
function ssoDialog(s, callback) {
  const issuer = h("input", { class: "input", value: s.issuer || "", required: true, placeholder: "https://accounts.google.com", spellcheck: "false", "aria-label": "Issuer URL" });
  const preset = h("select", { class: "input", "aria-label": "Provider", onchange: () => { if (preset.value) issuer.value = preset.value; issuer.focus(); } },
    h("option", { value: "" }, "Pick a provider to fill in its address"), SSO_PRESETS.map(([n, u]) => h("option", { value: u }, n)));
  const cid = h("input", { class: "input", value: s.client_id || "", required: true, spellcheck: "false", autocomplete: "off", "aria-label": "Client ID" });
  const secret = h("input", { class: "input", type: "password", autocomplete: "off", placeholder: s.secret ? "unchanged" : "", "aria-label": "Client secret" });
  const doms = h("input", { class: "input", value: (s.domains || []).join(", "), placeholder: "example.com", spellcheck: "false", "aria-label": "Domains" });
  const f = { join: s.join_role || "" };
  const join = h("select", { class: "input", "aria-label": "People at these domains without an invitation",
    onchange: () => { f.join = join.value; } }, [["", "need an invitation"], ["read", "join as read-only"], ["deploy", "join as deploy"], ["admin", "join as admin"]]
    .map(([v, t]) => h("option", { value: v, selected: v === f.join || null }, t)));
  const ok = h("button", { class: "btn primary", type: "submit" }, "Check and turn on");
  const close = overlay(h("form", { class: "modal wide", role: "dialog", "aria-label": "Single sign-on", onsubmit: async (e) => {
    e.preventDefault(); ok.disabled = true; ok.textContent = "Checking the provider…";
    const body = { issuer: issuer.value.trim(), client_id: cid.value.trim(), client_secret: secret.value || null,
      domains: doms.value.split(/[\s,]+/).filter(Boolean), join_role: f.join || null };
    if (await teamCall("/api/people/sso", body, (r) => toast("ok", `${r.sso.label} sign-in is on`, "The sign-in page shows its button now."))) close();
    else { ok.disabled = false; ok.textContent = "Check and turn on"; }
  } }, h("h3", null, "Single sign-on"),
    h("p", null, "Register an app at your provider (a web application, authorization code flow) with this redirect URI, then fill in what it gives you."),
    h("div", { class: "linkbox" }, h("code", null, callback), copyButton(callback, "the redirect URI")),
    h("div", { class: "field" }, h("label", null, "Provider"), preset),
    h("div", { class: "field" }, h("label", null, "Issuer URL"), issuer),
    h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "Client ID"), cid),
      h("div", { class: "field" }, h("label", null, "Client secret ", h("small", null, "kept on this server only")), secret)),
    h("div", { class: "row2" }, h("div", { class: "field" }, h("label", null, "Your organisation's email domains"), doms),
      h("div", { class: "field" }, h("label", null, "People at those domains"), join)),
    h("p", { class: "muted" }, "Without an invitation nobody gets in unless you let a domain join. Addresses must be verified by the provider."),
    h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: () => close() }, "Cancel"), ok)));
  issuer.focus();
}
