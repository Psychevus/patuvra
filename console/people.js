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
  return [S.web ? accountPanel() : null, S.role === "admin" ? peoplePanel() : null, orgsPanel(), usagePanel(), S.role === "admin" ? ssoPanel() : null].filter(Boolean);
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
        appsNote(u.apps), (u.orgs || []).map((o) => h("span", { class: "muted apps-note" }, ` ${o.name}${o.role === "manager" ? " (manager)" : ""}`))),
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
      h("thead", null, h("tr", null, ["Person", "Role", "Signs in with", "Last sign-in"].map((c) => h("th", null, c)), h("th", null, h("span", { class: "sr-only" }, "Action")))), h("tbody", null, rows))),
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

// ================================================================== organizations (docs/organizations.md): some of the apps and the people who work on them
const ORG_ROLE = { read: "Read-only", deploy: "Deploy", manager: "Manager" };
const ORG_WORDS = { read: "Sees the organization's apps and changes nothing.", deploy: "Also rolls back and approves releases of these apps.",
  manager: "Also invites, changes and removes the organization's people." };
const peopleOf = (n) => n === 1 ? "1\u00a0person" : `${n}\u00a0people`;
function orgsPanel() {
  const d = S.orgs, admin = !!d?.admin;
  if (!d) return S.role !== "admin" ? null : S.failed?.orgs ? loadFailed("Organizations", S.failed.orgs) : h("section", { class: "panel pad" }, h("div", { class: "skeleton", style: "width:40%" }));
  if (!d.orgs.length && !admin) return null;
  return h("section", { class: "panel orgs", "aria-label": "Organizations" },
    h("div", { class: "row panel-head" }, h("b", null, admin || d.orgs.length > 1 ? "Organizations" : "Your organization"), admin ? h("span", { class: "muted" }, plural(d.orgs.length, "organization")) : null, h("span", { class: "grow" }),
      admin ? h("button", { class: "btn", onclick: () => orgDialog(null) }, icon("plus"), "New organization") : null),
    d.orgs.length ? d.orgs.map((o) => orgBlock(o, admin, d.me)) : h("p", { class: "muted pad-x" }, "An organization is some of the apps and the people who work on them: they see those apps and nothing else of this server, and a manager looks after the people."));
}
function orgBlock(o, admin, me) {
  const apps = o.apps.length ? h("span", { class: "org-apps" }, o.apps.map((a) => h("span", { class: "pill" }, a))) : h("span", { class: "muted" }, "no apps yet");
  if (!o.people) return h("div", { class: "org" }, h("div", { class: "row pad-x" }, h("b", null, o.name), apps, h("span", { class: "muted" }, peopleOf(o.size))));
  const rows = o.people.map((x) => h("tr", { class: x.status !== "active" ? "dim" : "" },
    h("td", null, h("div", { class: "person" }, h("b", null, x.name || x.email || x.id), x.name && x.email ? h("span", { class: "muted" }, x.email) : null, x.id === me ? h("span", { class: "pill accent" }, "you") : null)),
    h("td", null, h("span", { class: `pill ${x.role === "manager" ? "warn" : x.role === "deploy" ? "accent" : ""}` }, ORG_ROLE[x.role]),
      Object.entries(x.apps).map(([a, r]) => h("span", { class: "muted apps-note" }, ` ${a}: ${r === "none" ? "hidden" : ROLE_NAME[r].toLowerCase()}`))),
    h("td", null, x.last_sign_in ? timeTag(isoOf(x.last_sign_in.at)) : h("span", { class: "muted" }, "never")),
    h("td", { class: "cell-action" }, x.id === me && !admin ? null : [
      h("button", { class: "btn ghost", "aria-label": `Change ${x.email || x.id} in ${o.name}`, onclick: () => orgPersonDialog(o, x, admin) }, "Change"),
      h("button", { class: "btn ghost", "aria-label": `Take ${x.email || x.id} out of ${o.name}`, onclick: () => confirmPlain(`Take ${x.email || x.id} out of ${o.name}?`,
        "They no longer see its apps from their next click on. The account stays, with what it was given besides.", "Take out",
        () => teamCall("/api/org/leave", { org: o.id, id: x.id }, () => toast("ok", "Taken out", x.email || x.id))) }, "Take out")])));
  return h("details", { class: "org", "data-disclosure": `org-${o.id}`, open: !admin || null },
    h("summary", { class: "row pad-x" }, h("b", null, o.name), apps, h("span", { class: "grow" }), h("span", { class: "muted" }, peopleOf(o.people.length), o.customer ? ` · billed as ${o.customer}` : ""), icon("chev")),
    rows.length ? h("div", { class: "table-scroll", role: "region", tabindex: "0", "aria-label": `People of ${o.name}` }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["Person", "Role here", "Last sign-in"].map((c) => h("th", null, c)), h("th", null, h("span", { class: "sr-only" }, "Action")))), h("tbody", null, rows))) : h("p", { class: "muted pad-x" }, "Nobody is in it yet."),
    o.invites.length ? h("div", { class: "invites" }, h("b", null, "Waiting for an answer"), h("ul", null, o.invites.map((i) => h("li", null, h("span", null, i.email),
      h("span", { class: "muted" }, ORG_ROLE[i.role], " · link ends ", h("time", { datetime: isoOf(i.exp), title: fullTime(i.exp * 1000) }, until(isoOf(i.exp)))),
      h("button", { class: "btn ghost", "aria-label": `Withdraw the invitation to ${i.email}`, onclick: () => teamCall("/api/org/withdraw", { org: o.id, id: i.id },
        () => toast("ok", "Invitation withdrawn", `The link sent to ${i.email} no longer works.`)) }, "Withdraw"))))) : null,
    h("div", { class: "actions start pad-x" },
      h("button", { class: "btn primary", onclick: () => orgPersonDialog(o, null, admin) }, icon("plus"), "Invite someone"),
      admin ? h("button", { class: "btn", onclick: () => orgAddDialog(o) }, "Add an account") : null,
      admin ? h("button", { class: "btn", onclick: () => orgDialog(o) }, "Name and apps") : null,
      admin ? h("button", { class: "btn ghost", onclick: () => confirmPlain(`Remove ${o.name}?`, "Its apps go on running. Its people keep their accounts and see only what they were given besides. Its open invitations end.", "Remove",
        () => teamCall("/api/org/remove", { org: o.id }, () => toast("ok", "Organization removed", o.name))) }, "Remove") : null));
}
const fieldOf = (label, input, more) => h("div", { class: "field" }, h("label", null, label), input, more ? h("p", { class: "muted" }, more) : null);
function orgForm(title, fields, button, send) {
  const ok = h("button", { class: "btn primary", type: "submit" }, button);
  const close = overlay(h("form", { class: "modal", role: "dialog", "aria-label": title, onsubmit: async (e) => { e.preventDefault(); ok.disabled = true; if (await send()) close(); else ok.disabled = false; } },
    h("h3", null, title), fields, h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: () => close() }, "Cancel"), ok)));
}
function orgDialog(o) {
  const taken = new Map((S.orgs?.orgs || []).filter((x) => x.id !== o?.id).flatMap((x) => x.apps.map((a) => [a, x.name])));
  const pick = new Set(o?.apps || []), known = [...new Set([...(S.data?.apps || []).map((a) => a.name), ...pick])].sort();
  const name = h("input", { class: "input", required: true, maxlength: "80", value: o?.name || "", "aria-label": "Name" });
  const id = h("input", { class: "input", required: true, maxlength: "31", pattern: "[a-z][a-z0-9\\-]*", value: o?.id || "", disabled: !!o, "aria-label": "Short id", autocapitalize: "none", spellcheck: "false" });
  const customer = h("input", { class: "input", maxlength: "100", value: o?.customer || "", "aria-label": "Customer in your billing", autocomplete: "off" });
  if (!o) name.addEventListener("input", () => { if (!id.dataset.own) id.value = name.value.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^[^a-z]+|-+$/g, "").slice(0, 31); });
  id.addEventListener("input", () => { id.dataset.own = "1"; });
  orgForm(o ? `Change ${o.name}` : "New organization", [fieldOf("Name", name), fieldOf("Short id", id, o ? null : "Small letters, digits and hyphens. It stays as it is."),
    fieldOf(["Customer in your billing ", h("small", null, "optional")], customer, "What the usage events call it, for example a customer id."),
    h("div", { class: "field" }, h("b", null, "Its apps"), known.length ? h("ul", { class: "scope-list" }, known.map((a) => h("li", { class: "scope-row" }, h("label", { for: `org-${a}` },
      h("input", { type: "checkbox", id: `org-${a}`, checked: pick.has(a), disabled: taken.has(a), onchange: (e) => { if (e.target.checked) pick.add(a); else pick.delete(a); } }),
      h("span", null, a, taken.has(a) ? h("span", { class: "muted" }, ` belongs to ${taken.get(a)}`) : null))))) : h("p", { class: "muted" }, "No apps yet."))], o ? "Save" : "Make it",
  () => teamCall(o ? "/api/org/change" : "/api/org/make", { org: id.value.trim(), name: name.value.trim(), customer: customer.value.trim(), apps: [...pick] }, () => toast("ok", o ? "Saved" : "Organization made", name.value.trim())));
  if (!o) name.focus();
}
function orgRole(o, x, admin) {
  const f = { role: x?.role || "read", apps: { ...(x?.apps || {}) } };
  const words = h("p", { class: "muted role-words" }), list = h("div", { class: "field" }), seg = h("div", { class: "seg", role: "radiogroup", "aria-label": `Role in ${o.name}` });
  const draw = () => {
    words.textContent = ORG_WORDS[f.role];
    seg.replaceChildren(...Object.keys(ORG_ROLE).map((r) => h("button", { type: "button", class: `seg-b ${f.role === r ? "on" : ""}`, role: "radio", "aria-checked": String(f.role === r),
      onclick: () => { f.role = r; if (r === "manager") f.apps = {}; draw(); } }, ORG_ROLE[r])));
    list.replaceChildren(...(f.role === "manager" || !o.apps.length ? [] : [h("b", null, "On single apps ", h("small", { class: "muted" }, "optional")), h("ul", { class: "scope-list" }, o.apps.map((a) => h("li", { class: "scope-row" }, h("label", { for: `role-${a}` }, a),
      h("select", { class: "input", id: `role-${a}`, onchange: (e) => { if (e.target.value) f.apps[a] = e.target.value; else delete f.apps[a]; } },
        [["", `As above (${ORG_ROLE[f.role].toLowerCase()})`], ["none", "Hidden"], ["read", "Read-only"], ["deploy", "Deploy"]].map(([v, t]) => h("option", { value: v, selected: (f.apps[a] || "") === v || null }, t))))))]));
  };
  draw();
  return [f, [h("div", { class: "field" }, h("b", null, "Role"), seg, words), list]];
}
function orgPersonDialog(o, x, admin) {
  const [f, parts] = orgRole(o, x, admin);
  if (x) return orgForm(`${x.email || x.id} in ${o.name}`, parts, "Save",
    () => teamCall("/api/org/person", { org: o.id, id: x.id, role: f.role, apps: f.apps }, () => toast("ok", "Saved", "It applies at their next click.")));
  const email = h("input", { class: "input", type: "email", required: true, maxlength: "320", autocomplete: "off", "aria-label": "Email address" });
  let link = null;
  orgForm(`Invite someone to ${o.name}`, [h("p", null, "They get a link that works once, and an account that sees this organization's apps only."), fieldOf("Email address", email), ...parts], "Create link", async () => {
    link = await teamCall("/api/org/invite", { org: o.id, email: email.value.trim(), role: f.role, apps: f.apps });
    if (link) linkDialog("Send this invitation", link.invite.email, link.link, link.invite.expires);
    return link;
  });
  email.focus();
}
function orgAddDialog(o) {
  const free = (S.people?.users || []).filter((u) => u.role !== "admin" && !o.people.some((x) => x.id === u.id));
  if (!free.length) return toast("bad", "Nobody to add", "Every other account is in it already or is an admin of the server, who has every organization. Invite someone instead.");
  const who = h("select", { class: "input", "aria-label": "Account" }, free.map((u) => h("option", { value: u.id }, u.email || u.name || u.id)));
  const note = h("p", { class: "muted" }), [f, parts] = orgRole(o, null, true);
  const say = () => { const u = free.find((x) => x.id === who.value); note.textContent = u.limited || (u.orgs || []).length ? "They keep what they see now and get this besides." : "Until now they see every app of this server. From then on they see this organization's only."; };
  who.addEventListener("change", say); say();
  orgForm(`Add an account to ${o.name}`, [fieldOf("Account", who), note, ...parts], "Add", () => teamCall("/api/org/person", { org: o.id, id: who.value, role: f.role, apps: f.apps }, () => toast("ok", "Added", o.name)));
}

// what the apps used, hour by hour (docs/usage.md)
const amount = (v, digits = 1) => v == null ? "not measured" : v.toLocaleString(undefined, { maximumFractionDigits: v < 10 ? 2 : digits });
function monthsBack(n) {
  const t = new Date();
  return Array.from({ length: n }, (_, i) => new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() - i, 1)).toISOString().slice(0, 7));
}
function usagePanel() {
  const d = S.usage;
  if (!d || (!d.on && !d.rows.length)) return S.role === "admin" && d ? h("section", { class: "panel pad" }, h("div", { class: "row" }, h("b", null, "Usage"), h("span", { class: "muted" }, "is not counted. To count what each app uses, by the hour, for a bill or to know: "), h("code", null, "sudo pctl usage --on"))) : null;
  const months = h("select", { class: "input month", "aria-label": "Month", onchange: (e) => { S.month = e.target.value; refresh(); } },
    monthsBack(14).map((m) => h("option", { value: m, selected: m === (S.month || monthsBack(1)[0]) || null }, new Date(`${m}-01T00:00:00Z`).toLocaleDateString(undefined, { month: "long", year: "numeric", timeZone: "UTC" }))));
  const orgs = new Map((S.orgs?.orgs || []).map((o) => [o.id, o.name]));
  const rows = d.rows.map((r) => h("tr", null, h("td", null, h("b", null, r.app), h("span", { class: "muted" }, ` ${r.env}`)), h("td", null, r.org ? orgs.get(r.org) || r.org : h("span", { class: "muted" }, "none")),
    ...[amount(r.cpu_seconds / 3600), amount(r.memory_gib_hours), amount(r.storage_gib_hours), r.requests.toLocaleString(), amount(r.response_bytes / 1e9)].map((v) => h("td", { class: "num" }, v)),
    h("td", { class: "num" }, amount(r.minutes / 60))));
  return h("section", { class: "panel usage", "aria-label": "Usage" },
    h("div", { class: "row panel-head" }, h("b", null, "Usage"), h("span", { class: "muted" }, d.counted_to ? ["counted to ", h("time", { datetime: d.counted_to, title: fullTime(Date.parse(d.counted_to)) }, new Date(d.counted_to).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }))] : "no finished hour yet"),
      h("span", { class: "grow" }), months),
    d.failing ? h("p", { class: "igerr", role: "alert" }, `Your billing has not taken it since ${fullTime(Date.parse(d.failing.since))}: ${d.failing.why}. Nothing is lost: it is sent until it is taken.`) : null,
    rows.length ? h("div", { class: "table-scroll", role: "region", tabindex: "0", "aria-label": "Usage by app" }, h("table", { class: "table" },
      h("thead", null, h("tr", null, ["App", "Organization"].map((c) => h("th", null, c)), ["CPU hours", "Memory GiB-h", "Storage GiB-h", "Requests", "Sent GB", "Hours seen"].map((c) => h("th", { class: "num" }, c)))), h("tbody", null, rows)))
      : h("p", { class: "muted pad-x" }, "Nothing was counted in that month."));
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
