"use strict";
// Live view of one engagement. Everything scraped is rendered with textContent, never as HTML.
const TOKEN = new URLSearchParams(location.search).get("t") || "";
const SHAPES = {
  Person: "ellipse", Email: "round-rectangle", Phone: "diamond", Username: "tag", Account: "rectangle",
  Address: "hexagon", Domain: "triangle", URL: "round-tag", Organization: "barrel", Image: "round-octagon",
  Breach: "star", Query: "vee",
};
const state = { data: null, hidden: new Set(), types: new Set(), selected: null, tab: "detail",
                overview: null, first: true, cy: null };

// ---- helpers --------------------------------------------------------------
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return n;
}
async function api(path) {
  const r = await fetch(path, { headers: { "X-Token": TOKEN }, cache: "no-store" });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
  return r.json();
}
const cat = (k) => (state.data && state.data.categories[k]) || { label: k, color: "#94a3b8" };
const short = (s, n = 28) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
const pct = (x) => `${Math.round(x * 100)}%`;
function safeLink(url) {
  if (!/^https?:\/\//i.test(url || "")) return el("span", { class: "mono", text: url || "" });
  return el("a", { href: url, target: "_blank", rel: "noopener noreferrer nofollow", class: "mono",
                   title: "Opens an untrusted page in a new tab", text: url });
}
function chip(k) {
  return el("span", { class: "chip" }, el("span", { class: "sw" }), cat(k).label);
}
function bar(x) {
  const i = el("i");
  i.style.width = pct(x);  // CSSOM, allowed by the page's CSP (inline style attributes are not)
  return el("div", { class: "bar" }, i);
}
function colorChip(k) {
  const n = chip(k);
  n.firstChild.style.background = cat(k).color;
  return n;
}

// ---- graph ------------------------------------------------------------------
function initGraph() {
  if (typeof cytoscape === "undefined") { document.getElementById("cdn-error").hidden = false; return; }
  const dark = matchMedia("(prefers-color-scheme: dark)").matches;
  state.cy = cytoscape({
    container: document.getElementById("graph"), wheelSensitivity: 0.25, minZoom: 0.05, maxZoom: 4,
    style: [
      { selector: "node", style: {
        "background-color": "data(color)", shape: "data(shape)",
        width: "mapData(confidence, 0, 1, 12, 42)", height: "mapData(confidence, 0, 1, 12, 42)",
        label: "data(short)", "font-size": 9, color: dark ? "#c9d4e0" : "#334155", "text-valign": "bottom",
        "text-margin-y": 3, "min-zoomed-font-size": 7, "border-width": 1.5,
        "border-color": dark ? "#0f141b" : "#ffffff", "text-max-width": 120, "text-wrap": "ellipsis" } },
      { selector: "node[?seed]", style: { "border-width": 4, "border-style": "double",
        "border-color": dark ? "#e6edf3" : "#0f172a", width: 46, height: 46, "font-weight": 700 } },
      { selector: "node[label = 'confirmed']", style: { "border-width": 4, "border-color": "#16a34a" } },
      { selector: "node[?third_party]", style: { "border-style": "dashed", "border-width": 2,
        "border-color": "#9333ea", "background-opacity": 0.55 } },
      { selector: "node[?unverified]", style: { "border-style": "dotted", "border-width": 2.5, "border-color": "#d97706" } },
      { selector: "node[label = 'rejected'], node[label = 'namesake']", style: { opacity: 0.3 } },
      { selector: "node.new", style: { "overlay-color": "#facc15", "overlay-opacity": 0.45, "overlay-padding": 6 } },
      { selector: "node.match", style: { "overlay-color": "#2563eb", "overlay-opacity": 0.35, "overlay-padding": 5 } },
      { selector: "node:selected", style: { "overlay-color": "#2563eb", "overlay-opacity": 0.25, "overlay-padding": 8 } },
      { selector: "edge", style: { width: "mapData(confidence, 0, 1, 0.6, 2.6)", "line-color": "data(color)",
        opacity: 0.45, "curve-style": "haystack" } },
      { selector: "edge.hl", style: { opacity: 1, label: "data(rel)", "font-size": 8, "curve-style": "bezier",
        "target-arrow-shape": "triangle", "target-arrow-color": "data(color)", color: dark ? "#c9d4e0" : "#334155",
        "text-background-color": dark ? "#0f141b" : "#ffffff", "text-background-opacity": 0.8 } },
      { selector: ".faded", style: { opacity: 0.12 } },
    ],
  });
  state.cy.on("tap", "node", (ev) => select(ev.target.id()));
  state.cy.on("tap", (ev) => { if (ev.target === state.cy) select(null); });
}

function nodeData(n) {
  return { ...n, color: cat(n.category).color, shape: SHAPES[n.type] || "ellipse",
           short: short(n.type === "Account" ? n.value.replace(/^https?:\/\/(www\.)?/, "") : n.value) };
}

function sync(data) {
  const cy = state.cy;
  if (!cy) return;
  const incoming = new Map(data.nodes.map((n) => [n.id, n]));
  const fresh = [];
  cy.batch(() => {
    cy.nodes().forEach((n) => { if (!incoming.has(n.id())) n.remove(); });
    for (const n of data.nodes) {
      const existing = cy.getElementById(n.id);
      if (existing.nonempty()) existing.data(nodeData(n));
      else fresh.push(n);
    }
    const added = cy.add(fresh.map((n) => ({ group: "nodes", data: nodeData(n) })));
    const liveEdges = new Set();
    for (const e of data.edges) {
      liveEdges.add(e.id);
      if (cy.getElementById(e.id).empty()) {
        cy.add({ group: "edges", data: { ...e, color: cat(e.category).color } });
      }
    }
    cy.edges().forEach((e) => { if (!liveEdges.has(e.id())) e.remove(); });
    if (!state.first) {
      added.forEach((n) => {  // place new nodes beside a neighbour instead of re-laying out everything
        const nb = n.neighborhood("node").filter((m) => !added.contains(m)).first();
        const p = nb.nonempty() ? nb.position() : { x: 0, y: 0 };
        n.position({ x: p.x + (Math.random() - 0.5) * 120, y: p.y + (Math.random() - 0.5) * 120 });
        n.addClass("new");
        setTimeout(() => n.removeClass("new"), 4000);
      });
    }
  });
  applyFilters();
  if (state.first && data.nodes.length) { state.first = false; layout(); }
  document.getElementById("empty").hidden = data.nodes.length > 0;
}

function layout() {
  const cy = state.cy;
  if (!cy) return;
  const name = document.getElementById("layout").value;
  const visible = cy.elements(":visible");
  const opts = { name, animate: false, fit: true, padding: 30 };
  if (name === "cose") Object.assign(opts, { nodeRepulsion: 9000, idealEdgeLength: 70, numIter: 1500, randomize: true });
  if (name === "concentric") Object.assign(opts, { concentric: (n) => 20 - n.data("hop"), levelWidth: () => 1, minNodeSpacing: 12 });
  if (name === "breadthfirst") Object.assign(opts, { roots: cy.nodes("[?seed]"), spacingFactor: 0.9 });
  visible.layout(opts).run();
}

function visibleNode(n) {
  const d = n.data();
  if (state.hidden.has(d.category)) return false;
  if (state.types.has(d.type)) return false;
  if (!document.getElementById("f-plumbing").checked &&
      (d.type === "Query" || (d.type === "Image" && /^(sha256|dhash):/.test(d.value)))) return false;
  if (!document.getElementById("f-third").checked && d.third_party) return false;
  if (document.getElementById("f-attributed").checked && !d.attributed) return false;
  if (!d.seed && d.confidence < Number(document.getElementById("f-min").value)) return false;
  return true;
}

function applyFilters() {
  const cy = state.cy;
  if (!cy) return;
  const q = document.getElementById("search").value.trim().toLowerCase();
  cy.batch(() => {
    cy.nodes().forEach((n) => {
      n.style("display", visibleNode(n) ? "element" : "none");
      n.toggleClass("match", !!q && n.data("value").toLowerCase().includes(q));
    });
  });
  renderLegend();
}

function select(id) {
  state.selected = id;
  const cy = state.cy;
  if (cy) {
    cy.elements().removeClass("faded hl");
    if (id) {
      const n = cy.getElementById(id);
      const hood = n.closedNeighborhood();
      cy.elements().not(hood).addClass("faded");
      hood.edges().addClass("hl");
    }
  }
  showTab("detail");
}

// ---- side panels ------------------------------------------------------------
function renderLegend() {
  const counts = {};
  const types = {};
  for (const n of (state.data ? state.data.nodes : [])) {
    counts[n.category] = (counts[n.category] || 0) + 1;
    types[n.type] = (types[n.type] || 0) + 1;
  }
  const ul = document.getElementById("legend");
  ul.replaceChildren(...Object.entries(state.data ? state.data.categories : {}).map(([k, c]) => {
    const li = el("li", { class: state.hidden.has(k) ? "off" : "", title: "Show or hide",
      onclick: () => { state.hidden.has(k) ? state.hidden.delete(k) : state.hidden.add(k); applyFilters(); } },
      el("span", { class: "sw" }), c.label, el("span", { class: "n", text: counts[k] || 0 }));
    li.firstChild.style.background = c.color;
    return li;
  }));
  const tl = document.getElementById("types");
  tl.replaceChildren(...Object.keys(types).sort().map((t) => el("li", {}, el("label", {},
    el("input", { type: "checkbox", checked: !state.types.has(t),
      onchange: (e) => { e.target.checked ? state.types.delete(t) : state.types.add(t); applyFilters(); } }),
    `${t} (${types[t]})`))));
}

function renderHeader(d, running) {
  document.getElementById("principal").textContent = d.engagement ? d.engagement.principal : "No engagement";
  document.title = d.engagement ? `${d.engagement.principal} · SHEPARD-OSINT Live View` : "SHEPARD-OSINT Live View";
  const attributed = d.nodes.filter((n) => n.attributed && !n.seed).length;
  const assoc = new Set(d.nodes.filter((n) => n.associate).map((n) => n.associate.name)).size;
  const t = d.tasks || {};
  const stat = (v, l) => el("div", { class: "stat" }, el("b", { text: v }), el("span", { text: l }));
  document.getElementById("stats").replaceChildren(
    stat(d.nodes.length, "entities"), stat(attributed, "attributed findings"), stat(assoc, "associates"),
    stat(t.queued || 0, "queued"), stat((t.error || 0) + (t.partial || 0), "incomplete tasks"),
    stat(`$${d.spend.toFixed(2)}`, "spent"));
}

function showTab(name) {
  state.tab = name;
  for (const b of document.querySelectorAll(".tabs button")) b.setAttribute("aria-selected", b.dataset.tab === name);
  const body = document.getElementById("tab-body");
  if (name === "detail") return renderDetail(body);
  if (!state.overview) { body.replaceChildren(el("p", { class: "small", text: "Loading…" })); refreshOverview(); return; }
  ({ risks: renderRisks, associates: renderAssociates, activity: renderActivity, review: renderReview,
     coverage: renderCoverage })[name](body, state.overview);
}

async function renderDetail(body) {
  if (!state.selected) {
    body.replaceChildren(el("p", { class: "small",
      text: "Click an item in the graph to see what it is, where it was found, how it connects to the principal, and why it has its score." }));
    return;
  }
  let d;
  try { d = await api(`/api/entity?id=${encodeURIComponent(state.selected)}`); }
  catch (e) { body.replaceChildren(el("p", { class: "small", text: `Could not load: ${e.message}` })); return; }
  if (state.selected !== d.id) return;
  const flags = [];
  if (d.seed) flags.push("seed");
  if (d.label) flags.push(`analyst: ${d.label}`);
  if (d.third_party) flags.push("third party, not investigated");
  if (d.unverified) flags.push("seen only in page content");
  const node = state.data.nodes.find((n) => n.id === d.id);
  const contrib = Object.entries(d.contributions).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  body.replaceChildren(
    el("h2", { text: d.type }),
    el("div", { class: "value", text: d.value }),
    el("div", {}, ...(node ? node.categories.map(colorChip) : [])),
    el("dl", { class: "kv" },
      el("dt", { text: "Belongs to principal" }),
      el("dd", {}, bar(d.confidence), ` ${pct(d.confidence)}`),
      el("dt", { text: "Hops from seed" }), el("dd", { text: d.hop }),
      el("dt", { text: "Status" }), el("dd", { text: flags.join(" · ") || (d.pivot || "").replaceAll("_", " ") }),
      d.associate && el("dt", { text: "Associate" }),
      d.associate && el("dd", { text: `${d.associate.name} (${d.associate.relationship.replaceAll("_", " ")}, set by ${d.associate.set_by})` }),
      el("dt", { text: "First seen" }), el("dd", { text: (d.first_seen || "").slice(0, 19).replace("T", " ") })),
    contrib.length ? el("h3", { text: "Why this score" }) : null,
    contrib.length ? el("ul", { class: "list" }, contrib.map(([k, v]) =>
      el("li", {}, el("b", { text: `${v > 0 ? "+" : ""}${v.toFixed(2)} ` }), k.replaceAll("_", " ")))) : null,
    el("h3", { text: "How it connects to a seed" }),
    el("ol", { class: "list" }, d.chain.map((c) => el("li", {}, el("span", { class: "small", text: c.via ? `${c.via} → ` : "seed: " }),
      `${c.type} `, el("span", { class: "mono", text: c.value })))),
    el("h3", { text: `Where it was found (${d.observations.length})` }),
    el("ul", { class: "list" }, d.observations.map((o) => el("li", {},
      colorChip(o.category), el("span", { class: "small", text: ` ${o.collector} · ${o.at.replace("T", " ")}` }),
      o.url ? el("div", {}, safeLink(o.url)) : null,
      o.raw ? el("details", {}, el("summary", { class: "small", text: "raw (untrusted)" }), el("div", { class: "mono", text: o.raw })) : null))),
    d.found_on_it.length ? el("h3", { text: `Found on it (${d.found_on_it.length})` }) : null,
    d.found_on_it.length ? el("ul", { class: "list" }, d.found_on_it.map((n) => el("li", { class: "click", onclick: () => focusNode(n.id) },
      el("span", { class: "small", text: `${n.rel} · ${n.type} ` }), el("span", { class: "mono", text: n.value })))) : null,
    assessments(d.assessments),
    d.tasks.length ? el("h3", { text: "Sources run on it" }) : null,
    d.tasks.length ? el("p", { class: "small", text: d.tasks.map((t) => `${t.source}: ${t.status}`).join(" · ") }) : null,
    el("p", { class: "small", text: `id ${d.id.slice(0, 8)} · label from the CLI: label ${d.id.slice(0, 8)} --verdict confirmed|rejected|namesake` }),
  );
}

function assessments(a) {
  const out = [];
  for (const role of ["resolver", "skeptic"]) {
    const x = a[role];
    if (!x) continue;
    out.push(el("li", {}, el("b", { text: `${role}: ${x.verdict}` }),
      el("div", { class: "small", text: x.reason || (x.alternative_explanations || []).join("; ") || "" })));
  }
  return out.length ? [el("h3", { text: "Assessments" }), el("ul", { class: "list" }, out)] : null;
}

function focusNode(id) {
  const cy = state.cy;
  if (cy) { const n = cy.getElementById(id); if (n.nonempty()) { cy.animate({ center: { eles: n }, zoom: 1.4 }, { duration: 300 }); n.select(); } }
  select(id);
}

function renderRisks(body, o) {
  if (!o.risks.length) return body.replaceChildren(el("p", { class: "small", text: "No risk rules triggered on attributed findings yet." }));
  body.replaceChildren(el("ul", { class: "list" }, o.risks.map((r) => el("li", {},
    el("span", { class: `sev ${r.severity}`, text: r.severity }), " ", el("b", { text: r.title }),
    el("p", { class: "small", text: r.detail }),
    el("div", {}, r.entities.map((e) => el("span", { class: "chip click", onclick: () => focusNode(e.id) }, `${e.type}: ${short(e.value, 40)}`))),
    el("details", {}, el("summary", { class: "small", text: "Remediation" }),
      el("ul", {}, r.remediation.map((s) => el("li", { class: "small", text: s }))))))));
}

function renderAssociates(body, o) {
  body.replaceChildren(
    el("p", { class: "small", text: "Third parties linked to the principal. Recorded with their relationship and selectors; nothing further is collected about them." }),
    o.associates.length ? el("ul", { class: "list" }, o.associates.map((a) => el("li", {},
      el("b", { text: a.name }), el("span", { class: "small", text: ` · ${a.relationship.replaceAll("_", " ")} · ${a.selectors} selectors · set by ${a.set_by}` }),
      el("div", { class: "small mono", text: a.basis || "" }))))
      : el("p", { class: "small", text: "No associates recorded." }));
}

function renderActivity(body, o) {
  body.replaceChildren(el("p", { class: "small", text: "Latest observations, newest first. Updates live." }),
    el("ul", { class: "list" }, o.activity.map((a) => el("li", { class: "click", onclick: () => focusNode(a.id) },
      colorChip(a.category), el("span", { class: "small", text: ` ${a.at.slice(11)} · ${a.collector}` }),
      el("div", {}, `${a.type} `, el("span", { class: "mono", text: a.value }))))));
}

function renderReview(body, o) {
  body.replaceChildren(el("p", { class: "small", text: "Closest to the attribution threshold: a label here changes the most. Label from the CLI." }),
    el("ul", { class: "list" }, o.review.map((e) => el("li", { class: "click", onclick: () => focusNode(e.id) },
      el("b", { text: `${pct(e.confidence)} ` }), `${e.type} `, el("span", { class: "mono", text: e.value }),
      el("div", { class: "small", text: `${e.id.slice(0, 8)} · ${e.why}` })))));
}

function renderCoverage(body, o) {
  const c = o.coverage;
  const cols = ["done", "partial", "error", "skipped_budget", "skipped_policy", "queued", "running"];
  const parts = [];
  if (c.last_run) parts.push(el("p", { class: "small", text: `Last run (${c.last_run.mode}) ${c.last_run.started.replace("T", " ")} → ${(c.last_run.finished || "running").replace("T", " ")}` }));
  const notRun = Object.entries(c.not_run);
  if (notRun.length) parts.push(el("div", { class: "warnbox" }, el("b", { text: "Sources that did not run" }),
    el("ul", {}, notRun.map(([k, v]) => el("li", { class: "small", text: `${k}: ${v}` })))));
  for (const [k, v] of Object.entries(c.limitations)) parts.push(el("div", { class: "warnbox", text: `${k}: ${v}` }));
  parts.push(el("table", { class: "cov" }, el("thead", {}, el("tr", {}, el("th", { text: "Source" }), cols.map((x) => el("th", { text: x.replace("skipped_", "skip ") })))),
    el("tbody", {}, Object.entries(c.by_source).sort().map(([k, v]) => el("tr", {}, el("td", { text: k }), cols.map((x) => el("td", { text: v[x] || "" })))))));
  body.replaceChildren(...parts);
}

async function refreshOverview() {
  try { state.overview = await api("/api/overview"); } catch (e) { return; }
  if (state.tab !== "detail") showTab(state.tab);
}

// ---- live updates -------------------------------------------------------------
let pending = null;
async function refresh(running) {
  try {
    const d = await api("/api/graph");
    state.data = d;
    renderHeader(d, running);
    sync(d);
    if (!state.cy) renderLegend();
    refreshOverview();
    if (state.tab === "detail" && state.selected) renderDetail(document.getElementById("tab-body"));
  } catch (e) {
    setLive("off", `Error: ${e.message}`);
  }
}
function setLive(cls, text) {
  const live = document.getElementById("live");
  live.className = `live ${cls}`;
  document.getElementById("live-text").textContent = text;
}
function connect() {
  const es = new EventSource(`/events?t=${encodeURIComponent(TOKEN)}`);
  es.addEventListener("change", (ev) => {
    const running = JSON.parse(ev.data || "{}").running;
    setLive(running ? "on running" : "on", running ? "Live · run in progress" : "Live");
    clearTimeout(pending);
    pending = setTimeout(() => refresh(running), 600);  // coalesce bursts of commits
  });
  es.onerror = () => setLive("", "Reconnecting…");
}

// ---- wiring -------------------------------------------------------------------
document.addEventListener("DOMContentLoaded", () => {
  initGraph();
  for (const b of document.querySelectorAll(".tabs button")) b.addEventListener("click", () => showTab(b.dataset.tab));
  for (const id of ["f-attributed", "f-third", "f-plumbing"]) document.getElementById(id).addEventListener("change", applyFilters);
  const min = document.getElementById("f-min");
  min.addEventListener("input", () => { document.getElementById("f-min-out").textContent = Number(min.value).toFixed(2); applyFilters(); });
  document.getElementById("search").addEventListener("input", applyFilters);
  document.getElementById("relayout").addEventListener("click", layout);
  document.getElementById("layout").addEventListener("change", layout);
  document.getElementById("fit").addEventListener("click", () => state.cy && state.cy.fit(state.cy.elements(":visible"), 30));
  showTab("detail");
  refresh(false);
  connect();
});
