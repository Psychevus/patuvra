/* ------------------------------------------------------------------ the machine
   What the platform learned about the computer it runs on, what it does with that knowledge, and the
   network it reaches the world through - one lane per address family. Every mark is a measurement or a
   fact read from the kernel by the root timers (the console itself measures nothing); missing data is
   shown as missing, never estimated. */
const MC = { data: null, at: 0 };
function loadMachine(force) {
  if (!force && MC.data && Date.now() - MC.at < 30000) return;
  MC.at = Date.now();
  api("/api/machine").then((d) => { MC.data = d; if (S.route[0] === "platform") render(); }).catch((e) => toast("bad", "Machine", e.message));
}
const ms = (v) => v == null ? "–" : v < 1 ? `${Math.round(v * 1000)} µs` : `${v.toFixed(v < 10 ? 2 : 1)} ms`;
const MB = (n) => fmtBytes((n || 0) * 1048576);

/* latency ruler: log scale 10 µs .. 100 ms; each row is a p50 dot with its p99 whisker and its reading in a column of
   its own, so a slow disk can never put its text over its marks. HTML, not SVG: the text keeps its size at any width. */
function latencyRuler(p, history) {
  const pos = (v) => `${((Math.log10(Math.min(Math.max(v, 0.01), 100)) + 2) / 4 * 100).toFixed(2)}%`;
  const rows = [
    ["Read, one at a time", p.read_qd1, `${p.read_qd1.iops.toLocaleString()} IOPS`],
    ["Read, 16 in parallel", p.read_parallel, `${p.read_parallel.iops.toLocaleString()} IOPS`],
    ["Durable commit (flush)", p.flush, `≤ ${p.character.commit_ceiling_per_writer.toLocaleString()} commits/s per writer`]];
  const samples = (history || []).filter((s) => s.flush_p99_ms);
  const ticks = [[0.01, "10 µs"], [0.1, "100 µs"], [1, "1 ms"], [10, "10 ms"], [100, "100 ms"]];
  const track = (marks, cls = "") => h("div", { class: "lr-track " + cls, "aria-hidden": "true" }, ticks.map(([v]) => h("i", { class: "lr-grid", style: `left:${pos(v)}` })), marks);
  const line = (label, marks, note) => h("div", { class: "lr-row" }, h("span", { class: "lr-lab" }, label), track(marks), h("span", { class: "lr-note" }, note));
  return h("div", { class: "lruler", role: "img", "aria-label": "Measured storage latency on a logarithmic scale: " +
      rows.map(([label, m]) => `${label} ${ms(m.p50_ms)} typical, ${ms(m.p99_ms)} at worst`).join("; ") },
    rows.map(([label, m, note]) => line(label, [
      h("i", { class: "lr-whisker", style: `left:${pos(m.p50_ms)};width:calc(${pos(m.p99_ms)} - ${pos(m.p50_ms)})` }),
      h("i", { class: "lr-p50", style: `left:${pos(m.p50_ms)}`, title: `${label}: p50 ${ms(m.p50_ms)}, p99 ${ms(m.p99_ms)}` })],
      `${ms(m.p50_ms)}, ${note}`)),
    // the 6-hourly drift samples of the flush on a row of their own: is this still the machine we measured?
    samples.length ? line("Flush p99, rechecked", samples.map((s) => h("i", { class: "lr-sample", style: `left:${pos(s.flush_p99_ms)}`, title: `${s.ts}: flush p99 ${ms(s.flush_p99_ms)}` })),
      `${samples.length} sample${samples.length === 1 ? "" : "s"}, last ${ms(samples.at(-1).flush_p99_ms)}`) : null,
    h("div", { class: "lr-row lr-axis" }, h("span"), h("div", { class: "lr-track" }, ticks.map(([v, t], i) =>
      h("span", { class: i === 0 ? "first" : i === ticks.length - 1 ? "last" : "", style: `left:${pos(v)}` }, t))), h("span")));
}

/* memory: where the machine's RAM goes, and how much the platform may promise to apps and databases */
function memoryBar(mem, budget) {
  const total = mem.total_mb, seg = [["platform", "Platform itself", mem.platform_mb], ["cache", "Page-cache floor", mem.page_cache_floor_mb],
    ["jobs", "Builds, backups", mem.jobs_headroom_mb], ["kernel", "Kernel margin", mem.kernel_margin_mb]];
  const used = seg.reduce((n, s) => n + s[2], 0), safe = Math.max(0, total - used), budgetMb = budget / 1048576;
  const pct = (v) => `${(100 * v / total).toFixed(2)}%`;
  const bar = h("div", { class: "membar", role: "img", "aria-label": `Of ${MB(total)}, ${MB(mem.safe_budget_mb)} can safely be promised; the configured budget is ${MB(budgetMb)}` },
    seg.map(([k, label, v]) => h("i", { class: k, style: `width:${pct(v)}`, title: `${label}: ${MB(v)}` })),
    h("i", { class: "safe", style: `width:${pct(safe)}`, title: `Safe to promise: ${MB(mem.safe_budget_mb)}` }),
    h("b", { class: "budget-mark", style: `left:${pct(Math.min(total, used + budgetMb))}`, title: `Configured budget ${MB(budgetMb)}` }));
  const over = budgetMb > mem.safe_budget_mb;
  return h("div", null, bar, h("div", { class: "memlegend" },
    seg.map(([k, label, v]) => h("span", null, h("i", { class: k }), `${label} ${MB(v)}`)),
    h("span", null, h("i", { class: "safe" }), `Safe to promise ${MB(mem.safe_budget_mb)}`),
    h("span", { class: over ? "warn-text" : null }, h("i", { class: "budget" }), `Configured budget ${MB(budgetMb)}${over ? ", more than is safe" : ` · ${MB(mem.safe_budget_mb - budgetMb)} unused headroom`}`)));
}

function machinePanel(d) {
  const p = d.profile;
  if (!p) return h("div", { class: "panel pad muted" }, "Not measured yet. The hourly audit measures the machine after every boot (or run: pctl host --measure).");
  const f = p.facts, c = p.character, disk = f.disk || {};
  const vulns = Object.entries(f.cpu_vulnerabilities_reported || {}).filter(([, v]) => /^Vulnerable/.test(v));
  const drift = (d.drift && d.drift.findings) || [];
  const hints = Object.entries(p.pg_hints || {});
  return h("section", { class: "panel machine", "aria-label": "The machine" },
    h("header", { class: "machine-id" },
      h("div", null, h("b", null, `${f.vcpus} vCPU · ${MB(f.memory_mb)} · ${disk.size_gib || "?"}\u00a0GB ${disk.driver || "disk"}`),
        h("small", null, `${f.cpu_model}${f.virtualized ? " (virtual CPU model)" : ""} · ${disk.queues ? plural(disk.queues, "I/O queue") : "? I/O queues"}, scheduler ${disk.scheduler || "?"}, write cache ${disk.write_cache || "?"} · kernel ${f.kernel}`)),
      h("span", { class: `pill ${drift.length ? "warn" : "ok"}` }, drift.length ? plural(drift.length, "drift finding") : "holding steady"),
      h("small", { class: "muted measured" }, `measured ${ago(p.ts)} in ${secs(p.seconds)} · re-measured after every boot (last boot ${ago(new Date(d.booted * 1000).toISOString())})`)),
    h("div", { class: "machine-grid" },
      h("div", null, h("h3", null, "Storage"), h("p", { class: "char" }, cap(c.storage), ": ", h("b", null, `${c.queue_scaling}×`), " more reads when 16 run at once."),
        latencyRuler(p, d.history),
        h("p", { class: "char" }, cap(c.durable_commit), "."),
        drift.map((x) => h("div", { class: `svc-finding ${x.severity}` }, h("b", null, x.title), h("p", null, x.detail), h("p", { class: "act" }, "→ ", x.next)))),
      h("div", null, h("h3", null, "Compute"), h("p", { class: "char" }, c.cpu, "."),
        h("div", { class: "svc-vitals three" },
          h("div", null, h("small", null, "SHA-256, 1 core"), h("b", null, `${Math.round(p.cpu.sha256_mb_s_1).toLocaleString()} MB/s`)),
          h("div", null, h("small", null, `All ${f.vcpus} cores`), h("b", null, `${p.cpu.scaling}×`)),
          h("div", null, h("small", null, "Steal"), h("b", null, `${p.steal_pct}%`))),
        vulns.length ? h("details", { class: "muted small cpu-notes" }, h("summary", null, `${vulns.length} CPU issue${vulns.length === 1 ? "" : "s"} reported by the kernel; mitigations stay on`),
          h("p", null, "Reported by this guest's kernel for its virtual CPU model: ",
            vulns.map(([k, v], i) => [i ? "; " : "", h("code", null, k), ` ${v.replace(/^Vulnerable: ?/, "")}`]),
            ". The platform never turns mitigations off for speed.")) : null,
        h("h3", null, "Memory"), memoryBar(c.memory, d.memory_budget))),
    h("div", { class: "adapts" }, h("h3", null, "What the platform does with this"),
      h("ul", null,
        h("li", null, h("b", null, "New PostgreSQL services "), hints.length ? ["are tuned to this storage: ", hints.map(([k, v], i) => [i ? ", " : "", h("code", null, `${k} = ${v}`)]),
          ". Only planner settings: durability (fsync, synchronous commit, full-page writes) is never changed."] : "keep PostgreSQL's defaults: this storage gives no reason to change them."),
        h("li", null, h("b", null, "Admission "), `promises apps and databases at most the configured budget; doctor warns if that ever exceeds the ${MB(c.memory.safe_budget_mb)} this machine can safely hold.`),
        h("li", null, h("b", null, "Drift watch "), `takes a 4-second sample every 6 hours (${(d.history || []).length} so far) and alarms only after two slow samples in a row; a re-measure after every boot catches provider migrations and resizes.`))));
}

/* one lane per address family: address -> gateway -> firewall -> exposure -> what works outbound */
function familyLane(fam, snap, probe, findings) {
  const F = (snap.families || {})[fam], pr = ((probe || {}).families || {})[fam], fw = snap.firewall || {};
  const name = `IPv${fam}`;
  if (!F || !(F.addresses || []).length) return h("div", { class: "lane off" }, h("b", { class: "fam" }, name),
    h("p", { class: "muted" }, fam === "6" ? "Not configured. IPv4-only machines are fully supported; nothing here depends on IPv6." : "Not configured."));
  const a = F.addresses[0], g = F.gateway || {}, dr = F.default_route;
  const open = (snap.exposure || []).filter((x) => (x.reachable || []).includes(fam));
  const filtered = fam === "4" ? fw.ufw_active : fw.ufw_active && fw.ipv6_filtered;
  const dns = pr ? pr.dns || [] : [];
  const dnsOk = !dns.length || dns.some((x) => x.ok);     // no resolver of this family: the other family's resolvers answer for it
  const step = (ok, title, main, sub) => h("li", { class: ok == null ? "unk" : ok ? "ok" : "bad" }, h("i", { "aria-hidden": "true" }),
    h("small", null, title), h("b", null, main), sub ? h("span", null, sub) : null);
  return h("div", { class: "lane" }, h("b", { class: "fam" }, name),
    h("ol", { class: "hops", "aria-label": `${name} path` },
      step(true, "Address", h("code", null, `${a.addr}/${a.prefixlen}`), a.global === false ? "private: the provider translates it (NAT)"
        : a.prefixlen === 128 || a.prefixlen === 32 ? "a single address: no neighbours on-link" : `on ${F.uplink}`),
      step(dr ? (pr ? !!(pr.gateway_ping || {}).ok : null) : false, "Gateway", dr ? h("code", null, dr.via || "direct") : "no default route",
        dr ? [g.host_route ? "host route" : g.inside_prefix ? "inside the prefix" : "on-link", g.state ? ` · ${g.state.toLowerCase()}` : ""] : null),
      step(!!filtered, "Firewall", filtered ? "filtered" : "UNFILTERED", fam === "6" ? (fw.ip6tables_input || "").replace("-P INPUT ", "inbound policy ").toLowerCase() : "ufw"),
      step(!(findings || []).some((x) => x.kind === "exposed_listener" && x.title.includes(name)), "Open to the internet", open.length ? open.map((x) => `${x.port}/${x.proto}`).join(" ") : "nothing", open.length ? open.map((x) => x.process).join(", ") : null),
      step(pr ? !!((pr.https || {}).ok && dnsOk && (pr.full_size_packets || {}).ok) : null, "Outbound",
        pr ? `HTTPS ${(pr.https || {}).ok ? `${pr.https.tls_ms} ms` : "fails"}` : "not probed yet",
        pr ? `${dns.length ? `DNS ${dns.filter((x) => x.ok).length}/${dns.length}` : "no resolver of its own"} · 1500\u2011byte packets ${(pr.full_size_packets || {}).ok ? "pass" : "lost"} · MTU ${F.mtu}` : null)));
}
function networkPanel(net) {
  if (!net) return h("div", { class: "panel pad muted" }, "No network snapshot yet (the metrics timer takes one every 10 minutes; or run: pctl net --probe).");
  const snap = net.snapshot, pr = net.probe, deps = (pr || {}).dependencies || [], dk = snap.docker || {};
  const v4only = deps.filter((x) => !(x.families || []).includes("6"));
  const web = (snap.exposure || []).filter((x) => x.port === 80 || x.port === 443);
  const fams = ["4", "6"];
  return h("section", { class: "panel network", "aria-label": "Network" },
    h("div", { class: "lanes" }, fams.map((f) => familyLane(f, snap, pr, net.findings))),
    h("p", { class: "posture" }, icon("shield"), " ", web.length
      ? `Apps are served directly: the platform's proxy answers on ${[...new Set(web.map((x) => x.port))].join(" and ")}, nothing else on the web ports. `
      : "Public traffic reaches apps only through the outbound tunnel: this machine publishes no web ports on either family. ",
      dk.ipv6_networks && dk.ipv6_networks.length ? h("span", { class: "warn-text" }, `${plural(dk.ipv6_networks.length, "container network")} ${dk.ipv6_networks.length === 1 ? "has" : "have"} IPv6.`) : "Containers have no IPv6."),
    deps.length ? h("div", { class: "deps" }, h("h3", null, "What the platform depends on, per family"),
      h("table", { class: "table" }, h("thead", null, h("tr", null, h("th", null, "Service"), h("th", null, "Why"), h("th", null, "IPv4"), h("th", null, "IPv6"))),
        h("tbody", null, deps.map((x) => h("tr", null, h("td", null, h("code", null, x.host)), h("td", { class: "muted" }, x.why),
          ["4", "6"].map((f) => h("td", null, (x.families || []).includes(f) ? h("i", { class: "dot ok", title: "has an address" }) : h("i", { class: "dot off", title: "no address in this family" }))))))),
      v4only.length ? h("p", { class: "muted small" }, h("b", null, "IPv4 stays required: "), `${v4only.map((x) => x.host).join(", ")} publish no IPv6 address. `,
        "Dual-stack adds a path; it cannot replace IPv4 here.") : null) : null,
    (net.findings || []).map((x) => h("div", { class: `svc-finding ${x.severity}` }, h("b", null, x.title), h("p", null, x.detail), h("p", { class: "act" }, "→ ", x.next))),
    h("p", { class: "muted small" }, `Snapshot ${ago(net.ts)}${net.probe_ts ? ` · outbound probes ${ago(net.probe_ts)} (hourly, or at once when the addressing changes)` : ""}.`));
}
function noticedPanel(events) {
  if (!events || !events.length) return null;
  const say = (e) => e.msg === "host.changed" ? `The machine changed: ${(e.changes || []).join("; ")}`
    : e.msg === "host.profiled" ? "Measured the machine" : e.msg === "host.degraded" ? `Drift: ${e.detail || e.kind}`
      : e.msg === "network.changed" ? `The network changed: ${(e.changes || []).join("; ")}` : e.msg === "network.degraded" ? `Network: ${e.title}`
        : e.msg === "network.recovered" ? (e.title ? `Over: ${e.title}` : "Network recovered") : e.msg;
  return [h("h2", null, "What the platform noticed"), h("ol", { class: "noticed" }, events.slice().reverse().map((e) =>
    h("li", null, h("time", { datetime: e.ts, title: e.ts }, ago(e.ts)), h("span", null, say(e)))))];
}
function machineSections() {
  loadMachine();
  const d = MC.data;
  if (!d) return [h("h2", null, "The machine"), h("div", { class: "panel pad" }, h("div", { class: "skeleton" }))];
  return [h("h2", null, "The machine"), machinePanel(d), h("h2", null, "Network"), networkPanel(d.network), noticedPanel(d.events)];
}

/* the evidence a restore drill produced, strongest last; a level that was not proven is shown as such */
const PROOF = [
  ["restored", "Restored", "The backup restored into an isolated, network-less instance of the same engine image."],
  ["bytes", "Bytes", "What was restored is byte-for-byte what was backed up (SHA-256)."],
  ["content", "Content", "Every table's rows hash to the fingerprint taken inside the backup's own snapshot, not just the same row count."],
  ["files", "Files", "Every file came back with the name, size, checksum, type, tags and owner the store had for it, and an engine served a sample of each bucket.", "s3"],
  ["schema", "Schema", "Columns, constraints, indexes, views, functions, triggers, types, extensions, policies and privileges are identical."],
  ["sequences", "Sequences", "No sequence is behind the data it numbers: new rows cannot collide with restored ones."],
  ["roles", "Roles", "Every role, attribute, membership and password verifier is identical."],
  ["auth-users-and-jobs", "Auth & jobs", "Auth users, MFA factors, identities and every pg_cron job (schedule and command) came back identical.", "supabase"],
  ["app-login", "App login", "The bound app's own role logged in with its own password and read every table it is granted."],
  ["app-checks", "App checks", "The app's declared restore checks passed, run as the app, read-only."]];
function proofLevels(s) {
  const dr = s.drill; if (!dr || !dr.ok) return null;
  const got = new Set(dr.proved || []);
  if (got.has("counts")) return h("p", { class: "proof-levels-note warn-text" }, s.kind === "s3"
    ? "Proven by the number of files only: more than 2,000 came or went while the backup ran." : s.kind !== "valkey"
    ? "Proven by row counts only: this backup predates content proofs. The next backup records fingerprints." : "Proven by key count (Valkey keeps no schema or roles).");
  // an app reaches a Supabase plane through its API with JWT keys, not with a database role: no app login to prove there
  const plane = s.kind === "supabase", bound = s.health && (s.health.bound_by || []).length;
  const tables = new Set(["content", "schema", "sequences", "roles", "app-checks"]);          // what a store of files has none of
  const want = PROOF.filter(([k, , , only]) => got.has(k) || ((!only || only === s.kind) && !(s.kind === "s3" && tables.has(k)) && (!k.startsWith("app-") || (bound && !plane))));
  const app = ((dr.checks || []).find((c) => c.app) || {}).app || {};
  const seqNote = ((dr.checks || []).find((c) => c.sequences_note) || {}).sequences_note;
  return h("div", null, h("ol", { class: "proof-levels", "aria-label": "What the last drill proved" }, want.map(([k, label, why]) =>
    h("li", { class: got.has(k) ? "ok" : "no", title: plane && k === "roles"
      ? "Every custom role, its attributes, memberships and settings are identical. Passwords are not carried (as with the Supabase CLI): a custom login role needs one set after a move." : why }, got.has(k) ? icon("check") : h("i", { class: "dash" }), label))),
    app.credentials_resynced ? h("p", { class: "proof-levels-note" }, app.note) : null,
    seqNote ? h("p", { class: "proof-levels-note muted" }, `Sequences: ${seqNote}.`) : null);
}
