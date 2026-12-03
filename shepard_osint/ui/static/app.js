"use strict";
// Live view of one engagement. Everything scraped is rendered with textContent, never as HTML.
const TOKEN = new URLSearchParams(location.search).get("t") || "";
const CELL_W = 132, CELL_H = 116, CLUSTER_CAP = 12;
const ORDER = ["social", "news", "web", "broker", "breach", "registration", "phone", "photo", "investigator",
               "search", "archive", "infrastructure", "derived", "associate"];
const state = { data: null, overview: null, icons: {}, cy: null, selected: null, tab: "detail", first: true,
                hidden: new Set(), types: new Set(), expanded: new Set(), busy: false };
const PRINCIPAL = "__principal";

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
async function post(path, body) {
  const r = await fetch(path, { method: "POST", cache: "no-store",
    headers: { "X-Token": TOKEN, "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const out = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(out.error || r.statusText);
  return out;
}
const cat = (k) => (state.data && state.data.categories[k]) || { label: k, color: "#94a3b8" };
const short = (s, n = 24) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
const pct = (x) => `${Math.round(x * 100)}%`;
const flagged = (n) => n.label === "rejected" || n.label === "namesake";
function safeLink(url) {
  if (!/^https?:\/\//i.test(url || "")) return el("span", { class: "mono", text: url || "" });
  return el("a", { href: url, target: "_blank", rel: "noopener noreferrer nofollow", class: "mono",
                   title: "Opens an untrusted page in a new tab", text: url });
}
function colorChip(k) {
  const n = el("span", { class: "chip" }, el("span", { class: "sw" }), cat(k).label);
  n.firstChild.style.background = cat(k).color;
  return n;
}
function bar(x) {
  const i = el("i");
  i.style.width = pct(x);  // CSSOM, allowed by the page's CSP (inline style attributes are not)
  return el("div", { class: "bar" }, i);
}
let toastTimer = null;
function toast(msg, bad = false) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = `toast show${bad ? " bad" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = "toast"; }, 3200);
}

// ---- icons ------------------------------------------------------------------
// Generic glyphs (24x24) drawn for items with no platform logo. Original simple shapes.
const GLYPH = {
  person: '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-7 8-7s8 2.6 8 7z"/>',
  email: '<path d="M3 5h18v14H3z" fill="none" stroke="C" stroke-width="2"/><path d="M3 6l9 7 9-7" fill="none" stroke="C" stroke-width="2"/>',
  phone: '<rect x="7" y="2" width="10" height="20" rx="2" fill="none" stroke="C" stroke-width="2"/><circle cx="12" cy="18" r="1.3"/>',
  pin: '<path d="M12 2a7 7 0 0 0-7 7c0 5 7 13 7 13s7-8 7-13a7 7 0 0 0-7-7zm0 9.5a2.5 2.5 0 1 1 0-5 2.5 2.5 0 0 1 0 5z"/>',
  shield: '<path d="M12 2 4 5v6c0 5 3.4 9.6 8 11 4.6-1.4 8-6 8-11V5z"/><path d="M11 7h2v6h-2zm0 8h2v2h-2z" fill="#fff"/>',
  building: '<path d="M4 21V5l8-3v19zm10 0V9l6 2v10z"/><path d="M6.5 8h3v2h-3zm0 4h3v2h-3zm0 4h3v2h-3zm10-2h2v2h-2z" fill="#fff"/>',
  database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 7v4c0 1.7 3.6 3 8 3s8-1.3 8-3V7c0 1.7-3.6 3-8 3S4 8.7 4 7zm0 6v4c0 1.7 3.6 3 8 3s8-1.3 8-3v-4c0 1.7-3.6 3-8 3s-8-1.3-8-3z"/>',
  key: '<circle cx="8" cy="12" r="5" fill="none" stroke="C" stroke-width="2.4"/><path d="M12.5 11h9v3h-2v3h-3v-3h-4z"/>',
  news: '<path d="M3 4h14v16H5a2 2 0 0 1-2-2z"/><path d="M17 8h4v10a2 2 0 0 1-4 0z"/><path d="M6 7h8v3H6zm0 5h8v1.6H6zm0 3h8v1.6H6z" fill="#fff"/>',
  globe: '<circle cx="12" cy="12" r="9" fill="none" stroke="C" stroke-width="2"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" fill="none" stroke="C" stroke-width="1.6"/>',
  search: '<circle cx="10" cy="10" r="6" fill="none" stroke="C" stroke-width="2.4"/><path d="m14.5 14.5 6 6" stroke="C" stroke-width="2.6" stroke-linecap="round"/>',
  camera: '<path d="M4 7h3l2-3h6l2 3h3v13H4z"/><circle cx="12" cy="13" r="3.6" fill="#fff"/>',
  server: '<rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><circle cx="7" cy="6.5" r="1.2" fill="#fff"/><circle cx="7" cy="17.5" r="1.2" fill="#fff"/>',
  clock: '<circle cx="12" cy="12" r="9" fill="none" stroke="C" stroke-width="2.2"/><path d="M12 7v5l3.5 2.5" fill="none" stroke="C" stroke-width="2.2" stroke-linecap="round"/>',
  at: '<circle cx="12" cy="12" r="3.6" fill="none" stroke="C" stroke-width="2.2"/><path d="M15.6 12v1.4a2.6 2.6 0 0 0 5.2 0V12a8.8 8.8 0 1 0-3.4 7" fill="none" stroke="C" stroke-width="2.2" stroke-linecap="round"/>',
  people: '<circle cx="8.5" cy="8" r="3.2"/><circle cx="16.5" cy="9" r="2.6"/><path d="M2 20c0-3.6 2.9-6 6.5-6S15 16.4 15 20zm13.5 0c0-2-.6-3.7-1.7-5 .6-.2 1.2-.3 1.9-.3 3 0 5.3 2 5.3 5.3z"/>',
  link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1" fill="none" stroke="C" stroke-width="2.2" stroke-linecap="round"/>',
};
const TYPE_GLYPH = { Person: "person", Email: "email", Phone: "phone", Address: "pin", Breach: "shield",
  Organization: "building", Username: "at", Domain: "server", URL: "globe", Account: "link", Image: "camera", Query: "search" };
const CAT_GLYPH = { breach: "shield", broker: "database", registration: "key", news: "news", web: "globe", search: "search",
  photo: "camera", infrastructure: "server", archive: "clock", phone: "phone", associate: "people" };
const iconCache = new Map();
const svgUri = (inner, vb = "0 0 24 24") =>
  "data:image/svg+xml;utf8," + encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="${vb}">${inner}</svg>`);
function lum(hex) {
  const v = [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
}
// Tiles are filled like app icons: the platform's brand colour (or the category colour for generic items)
// fills the square and the logo or symbol sits on it in white (dark on very pale brand colours).
const LOW_FILL = "#a3acb9";  // low-confidence hits are greyed out, whatever the platform
function fillFor(n) {
  if (n.low) return LOW_FILL;
  const brand = n.icon && state.icons[n.icon];
  return brand ? `#${brand.hex}` : cat(n.category).color;
}
function inkOn(bg) { return lum(bg.replace("#", "")) > 0.6 ? "#111827" : "#ffffff"; }
function iconFor(n) {
  const key = (n.low ? "low|" : "") +
    (n.icon ? `i:${n.icon}` : n.badge ? `b:${n.badge}:${n.category}` : `g:${n.type}:${n.category}`);
  if (iconCache.has(key)) return iconCache.get(key);
  let uri;
  const bg = fillFor(n), fg = inkOn(bg);
  const brand = n.icon && state.icons[n.icon];
  if (brand) {
    uri = svgUri(`<path fill="${fg}" d="${brand.path}"/>`);
  } else if (n.badge) {
    uri = svgUri(`<text x="12" y="17" font-family="Segoe UI,Arial" font-size="14" font-weight="700" fill="${fg}" text-anchor="middle">${n.badge.replace(/[^a-z0-9]/gi, "")}</text>`);
  } else {
    const g = (n.type === "Account" || n.type === "URL") && CAT_GLYPH[n.category] ? CAT_GLYPH[n.category]
      : TYPE_GLYPH[n.type] || CAT_GLYPH[n.category] || "globe";
    // Cut-outs inside a glyph were drawn white; on a filled tile they take the tile colour instead.
    uri = svgUri(`<g fill="${fg}">${GLYPH[g].replaceAll('"#fff"', `"${bg}"`).replaceAll('"C"', `"${fg}"`)}</g>`);
  }
  iconCache.set(key, uri);
  return uri;
}
const BADGE = {
  confirmed: svgUri('<circle cx="12" cy="12" r="11" fill="#16a34a"/><path d="m6.5 12.5 3.5 3.5 7.5-8" fill="none" stroke="#fff" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>'),
  flagged: svgUri('<path d="M4 4l16 16M20 4 4 20" stroke="#ef4444" stroke-width="4.2" stroke-linecap="round"/>'),
};
function initials(name) {
  return (name || "?").split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("");
}

// ---- graph ------------------------------------------------------------------
function initGraph() {
  if (typeof cytoscape === "undefined") { document.getElementById("cdn-error").hidden = false; return; }
  const dark = matchMedia("(prefers-color-scheme: dark)").matches;
  const ink = dark ? "#c9d4e0" : "#1f2937";
  state.cy = cytoscape({
    container: document.getElementById("graph"), wheelSensitivity: 0.25, minZoom: 0.08, maxZoom: 3,
    boxSelectionEnabled: false,
    style: [
      { selector: "node[kind = 'item']", style: {
        shape: "round-rectangle", width: 54, height: 54, "background-color": "data(fill)",
        "background-image": "data(bg)", "background-fit": "none", "background-clip": "none",
        "background-width": "data(bgw)", "background-height": "data(bgw)",
        "background-position-x": "data(bgx)", "background-position-y": "data(bgy)",
        "background-image-containment": "over", "bounds-expansion": 10,
        "border-width": 0, "border-color": dark ? "#e6edf3" : "#0f172a",
        label: "data(text)", "text-wrap": "wrap", "text-max-width": 118, "text-valign": "bottom", "text-margin-y": 6,
        "font-size": 10.5, "line-height": 1.25, color: ink, "min-zoomed-font-size": 6 } },
      { selector: "node[kind = 'item'][?seed]", style: { "border-width": 3.5, "border-color": dark ? "#e6edf3" : "#0f172a" } },
      { selector: "node[kind = 'item'][?third_party]", style: { "border-width": 2.5, "border-style": "dashed", "border-color": "#9333ea" } },
      { selector: "node[kind = 'item'][?unverified]", style: { "border-width": 2.5, "border-style": "dotted", "border-color": "#d97706" } },
      // Low confidence: grey tile (see fillFor), grey dashed outline, grey text.
      { selector: "node[kind = 'item'][?low]", style: { opacity: 0.8, "border-width": 2, "border-style": "dashed",
        "border-color": dark ? "#6b7280" : "#9ca3af", color: dark ? "#7b8794" : "#9ca3af" } },
      // Flagged false positive: thick red outline with a red glow and red text, at full strength.
      { selector: "node[kind = 'item'][?flagged]", style: { opacity: 1, "border-width": 4, "border-style": "solid",
        "border-color": "#ef4444", "underlay-color": "#ef4444", "underlay-opacity": 0.28, "underlay-padding": 7,
        "underlay-shape": "round-rectangle", color: "#dc2626", "font-weight": 600 } },
      { selector: "node[kind = 'principal']", style: {
        shape: "ellipse", width: 86, height: 86, "background-color": dark ? "#1c232d" : "#ffffff",
        "background-image": "data(bg)", "background-fit": "contain", "background-width": "62%", "background-height": "62%",
        "border-width": 4, "border-color": "#22c55e", label: "data(text)", "text-wrap": "wrap", "text-valign": "bottom",
        "text-margin-y": 8, "font-size": 15, "font-weight": 700, color: ink } },
      { selector: "node[kind = 'hub']", style: {
        shape: "round-rectangle", width: "label", height: 24, padding: 6, "background-color": dark ? "#e6edf3" : "#1f2937",
        label: "data(text)", color: dark ? "#0f172a" : "#ffffff", "font-size": 11.5, "font-weight": 600,
        "text-valign": "center", "text-halign": "center", "border-width": 0, "underlay-color": "data(color)",
        "underlay-opacity": 1, "underlay-padding": 2, "underlay-shape": "round-rectangle" } },
      { selector: "node[kind = 'more']", style: {
        shape: "round-rectangle", width: 52, height: 52, "background-color": dark ? "#1c232d" : "#f1f3f6",
        "border-width": 1.5, "border-style": "dashed", "border-color": "data(color)", label: "data(text)",
        "text-valign": "center", "text-halign": "center", "font-size": 12, "font-weight": 700, color: ink } },
      { selector: "edge", style: { "curve-style": "unbundled-bezier", "control-point-distances": 18,
        width: 1.4, "line-color": dark ? "#7b8794" : "#4b5563", opacity: 0.75,
        "target-arrow-shape": "triangle", "target-arrow-color": dark ? "#7b8794" : "#4b5563", "arrow-scale": 0.8 } },
      { selector: "edge[kind = 'spoke']", style: { "target-arrow-shape": "none", width: 1.8, opacity: 0.9,
        "curve-style": "straight" } },
      { selector: "edge[kind = 'rel']", style: { "line-color": "data(color)", "target-arrow-color": "data(color)",
        opacity: 0.55, width: "mapData(confidence, 0, 1, 0.8, 2.4)", "curve-style": "bezier" } },
      { selector: "edge.hl", style: { opacity: 1, width: 2.6, label: "data(rel)", "font-size": 9, color: ink,
        "text-background-color": dark ? "#0f141b" : "#ffffff", "text-background-opacity": 0.85, "text-rotation": "autorotate" } },
      { selector: "node.new", style: { "overlay-color": "#facc15", "overlay-opacity": 0.45, "overlay-padding": 8 } },
      { selector: "node.match", style: { "overlay-color": "#2563eb", "overlay-opacity": 0.3, "overlay-padding": 6 } },
      { selector: "node:selected", style: { "overlay-color": "#2563eb", "overlay-opacity": 0.22, "overlay-padding": 9 } },
      { selector: ".faded", style: { opacity: 0.15 } },
    ],
  });
  state.cy.on("tap", "node", (ev) => {
    const d = ev.target.data();
    if (d.kind === "more") { state.expanded.add(d.cat); return render(); }
    if (d.kind === "hub") {
      state.expanded.has(d.cat) ? state.expanded.delete(d.cat) : state.expanded.add(d.cat);
      return render();
    }
    if (d.kind === "item") select(ev.target.id());
  });
  state.cy.on("tap", (ev) => { if (ev.target === state.cy) select(null); });
  let rt = null;
  window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => fit(false), 150); });
}

function itemText(n) {
  let s = n.value;
  if (n.type === "Account" || n.type === "URL") {
    try {
      const u = new URL(n.value);
      s = (u.pathname.replace(/\/+$/, "").split("/").filter(Boolean).pop() || u.hostname.replace(/^www\./, ""));
      if (n.type === "URL" && s.length > 18) s = u.hostname.replace(/^www\./, "");
    } catch (e) { s = n.value.replace(/\s*\(registered:.*\)$/, ""); }
  }
  const tag = n.seed ? "seed" : n.label === "confirmed" ? "confirmed" : flagged(n) ? "✗ false positive"
    : n.low ? `low · ${pct(n.confidence)}` : pct(n.confidence);
  return `${short(s, 22)}\n${tag}`;
}

function itemData(n) {
  const bg = [iconFor(n)], bgw = ["60%"], bgx = ["50%"], bgy = ["50%"];
  const badge = n.label === "confirmed" ? BADGE.confirmed : flagged(n) ? BADGE.flagged : null;
  if (badge) { bg.push(badge); bgw.push(flagged(n) ? "52%" : "40%"); bgx.push(flagged(n) ? "-22%" : "122%"); bgy.push("-22%"); }
  return { ...n, kind: "item", color: cat(n.category).color, fill: fillFor(n), text: itemText(n), bg, bgw, bgx, bgy,
           flagged: flagged(n) };
}

function isPlumbing(n) { return n.type === "Query" || (n.type === "Image" && /^(sha256|dhash):/.test(n.value)); }
function visibleItem(n) {
  if (n.seed) return true;
  if (state.hidden.has(n.category) || state.types.has(n.type)) return false;
  if (isPlumbing(n)) return document.getElementById("f-plumbing").checked;
  if (flagged(n)) return document.getElementById("f-flagged").checked;
  if (n.third_party) return document.getElementById("f-third").checked;
  if (n.low) return document.getElementById("f-low").checked;
  return true;
}
const mode = () => document.getElementById("layout").value;

// Arrange: principal in the centre, its seeds around it, then one cluster per source category on a ring,
// each behind a labelled hub. Clusters are capped (expand with "+N more" or the hub) so none crowds the map.
function mapModel(items) {
  const seeds = items.filter((n) => n.seed);
  const groups = new Map();
  for (const n of items.filter((n) => !n.seed)) {
    const c = n.category || "derived";
    if (!groups.has(c)) groups.set(c, []);
    groups.get(c).push(n);
  }
  const rank = (n) => (n.label === "confirmed" ? 2 : 0) + (flagged(n) ? -2 : 0) + n.confidence;
  const cats = [...groups.keys()].sort((a, b) => (ORDER.indexOf(a) + 99) % 99 - (ORDER.indexOf(b) + 99) % 99);
  const clusters = cats.map((c) => {
    const all = groups.get(c).sort((a, b) => rank(b) - rank(a));
    const cap = state.expanded.has(c) ? all.length : CLUSTER_CAP;
    const shown = all.slice(0, cap);
    const more = all.length - shown.length;
    const m = shown.length + (more ? 1 : 0);
    const cols = Math.max(1, Math.ceil(Math.sqrt(m * 1.6)));
    const rows = Math.ceil(m / cols);
    const W = cols * CELL_W, H = rows * CELL_H;
    return { cat: c, all, shown, more, cols, W, H, r: 0.5 * Math.hypot(W, H) };
  });
  const rs = Math.max(130, (seeds.length * 120) / (2 * Math.PI));
  const gap = 70;
  const maxR = clusters.reduce((a, c) => Math.max(a, c.r), 0);
  const ring = clusters.reduce((a, c) => a + 2 * c.r + gap, 0);
  const R = Math.max(rs + maxR + 230, ring / (2 * Math.PI));
  const pos = { [PRINCIPAL]: { x: 0, y: 0 } };
  seeds.forEach((n, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(1, seeds.length) + Math.PI / Math.max(1, seeds.length);
    pos[n.id] = { x: rs * Math.cos(a), y: rs * Math.sin(a) };
  });
  let cursor = -Math.PI / 2 - (clusters.length ? (2 * clusters[0].r + gap) / R / 2 : 0);
  for (const c of clusters) {
    const span = (2 * c.r + gap) / R;
    const a = cursor + span / 2;
    cursor += span;
    const cx = R * Math.cos(a), cy = R * Math.sin(a);
    const hubD = Math.max(rs + 120, R - c.r - 100);  // clear of the group's nearest corner
    pos[`__hub_${c.cat}`] = { x: hubD * Math.cos(a), y: hubD * Math.sin(a) };
    const cells = [...c.shown.map((n) => n.id), ...(c.more ? [`__more_${c.cat}`] : [])];
    cells.forEach((id, i) => {
      const col = i % c.cols, row = Math.floor(i / c.cols);
      pos[id] = { x: cx - c.W / 2 + CELL_W / 2 + col * CELL_W, y: cy - c.H / 2 + CELL_H / 2 - 10 + row * CELL_H };
    });
  }
  return { clusters, seeds, pos };
}

function render() {
  const cy = state.cy, d = state.data;
  if (!cy || !d) return;
  const items = d.nodes.filter(visibleItem);
  const isMap = mode() === "map";
  const model = isMap ? mapModel(items) : null;
  const shownIds = new Set(isMap ? [...model.seeds.map((n) => n.id), ...model.clusters.flatMap((c) => c.shown.map((n) => n.id))]
                                 : items.map((n) => n.id));
  const want = new Map();
  if (isMap) {
    want.set(PRINCIPAL, { group: "nodes", data: { id: PRINCIPAL, kind: "principal",
      text: `${d.engagement ? d.engagement.principal : "Principal"}\nPrincipal`,
      bg: svgUri(`<text x="12" y="16" font-family="Segoe UI,Arial" font-size="10" font-weight="700" fill="#16a34a" text-anchor="middle">${initials(d.engagement && d.engagement.principal).replace(/[^A-Z]/g, "")}</text>`) } });
    for (const c of model.clusters) {
      const hub = `__hub_${c.cat}`;
      want.set(hub, { group: "nodes", data: { id: hub, kind: "hub", cat: c.cat, color: cat(c.cat).color,
        text: `${cat(c.cat).label} · ${c.all.length}${state.expanded.has(c.cat) && c.all.length > CLUSTER_CAP ? "  −" : ""}` } });
      want.set(`__sp_${c.cat}`, { group: "edges", data: { id: `__sp_${c.cat}`, kind: "spoke", source: PRINCIPAL, target: hub } });
      for (const n of c.shown) want.set(`__he_${n.id}`, { group: "edges", data: { id: `__he_${n.id}`, kind: "hubedge", source: hub, target: n.id } });
      if (c.more) {
        const id = `__more_${c.cat}`;
        want.set(id, { group: "nodes", data: { id, kind: "more", cat: c.cat, color: cat(c.cat).color, text: `+${c.more}` } });
        want.set(`__he_${id}`, { group: "edges", data: { id: `__he_${id}`, kind: "hubedge", source: hub, target: id } });
      }
    }
    for (const n of model.seeds) want.set(`__se_${n.id}`, { group: "edges", data: { id: `__se_${n.id}`, kind: "spoke", source: PRINCIPAL, target: n.id } });
  }
  for (const n of d.nodes) if (shownIds.has(n.id)) want.set(n.id, { group: "nodes", data: itemData(n) });
  // Real relationships: always in the relationship views; in the map only for the selected item.
  for (const e of d.edges) {
    if (!shownIds.has(e.source) || !shownIds.has(e.target)) continue;
    if (isMap && state.selected !== e.source && state.selected !== e.target) continue;
    want.set(e.id, { group: "edges", data: { ...e, kind: "rel", color: cat(e.category).color } });
  }
  const fresh = [];
  cy.batch(() => {
    cy.elements().forEach((x) => { if (!want.has(x.id())) x.remove(); });
    for (const [id, spec] of want) {
      const ex = cy.getElementById(id);
      if (ex.nonempty()) ex.data(spec.data);
      else fresh.push(spec);
    }
    const added = cy.add(fresh.filter((s) => s.group === "nodes"));
    cy.add(fresh.filter((s) => s.group === "edges"));
    if (!state.first) added.filter("[kind = 'item']").forEach((n) => { n.addClass("new"); setTimeout(() => n.removeClass("new"), 4000); });
  });
  highlight();
  arrange(model);
  document.getElementById("empty").hidden = d.nodes.length > 0;
  renderLegend();
}

function arrange(model) {
  const cy = state.cy;
  const animate = !state.first;
  if (model) {
    cy.layout({ name: "preset", positions: (n) => model.pos[n.id()] || n.position(), fit: false,
                animate, animationDuration: 350 }).run();
  } else if (state.first || state.relayout) {
    const name = mode();
    const opts = { name, animate: false, fit: false, padding: 40 };
    if (name === "cose") Object.assign(opts, { nodeRepulsion: 12000, idealEdgeLength: 90, numIter: 1500, randomize: true });
    if (name === "concentric") Object.assign(opts, { concentric: (n) => 20 - (n.data("hop") || 0), levelWidth: () => 1, minNodeSpacing: 30 });
    if (name === "breadthfirst") Object.assign(opts, { roots: cy.nodes("[?seed]"), spacingFactor: 1.2 });
    cy.elements().layout(opts).run();
  }
  if (state.first || state.relayout) fit(false);
  state.relayout = false;
  state.first = false;
}

function fit(animate = true) {
  const cy = state.cy;
  if (!cy) return;
  cy.resize();
  if (animate) cy.animate({ fit: { eles: cy.elements(), padding: 40 } }, { duration: 300 });
  else cy.fit(cy.elements(), 40);
}

function highlight() {
  const cy = state.cy;
  const q = document.getElementById("search").value.trim().toLowerCase();
  cy.nodes("[kind = 'item']").forEach((n) => n.toggleClass("match", !!q && n.data("value").toLowerCase().includes(q)));
  cy.elements().removeClass("faded hl");
  if (state.selected) {
    const n = cy.getElementById(state.selected);
    if (n.nonempty()) {
      const hood = n.closedNeighborhood();
      cy.elements().not(hood).addClass("faded");
      hood.edges("[kind = 'rel']").addClass("hl");
      n.select();
    }
  }
}

function select(id) {
  const was = state.selected;
  state.selected = id;
  if (mode() === "map" && was !== id) render();  // bring in or drop the selected item's real links
  else if (state.cy) highlight();
  showTab("detail");
}

// ---- side panels ------------------------------------------------------------
function renderLegend() {
  const counts = {}, types = {};
  for (const n of (state.data ? state.data.nodes : [])) {
    if (!visibleItem(n) && !state.hidden.has(n.category)) continue;
    counts[n.category] = (counts[n.category] || 0) + 1;
    types[n.type] = (types[n.type] || 0) + 1;
  }
  const ul = document.getElementById("legend");
  ul.replaceChildren(...Object.entries(state.data ? state.data.categories : {}).filter(([k]) => counts[k] || state.hidden.has(k))
    .map(([k, c]) => {
      const li = el("li", { class: state.hidden.has(k) ? "off" : "", title: "Show or hide",
        onclick: () => { state.hidden.has(k) ? state.hidden.delete(k) : state.hidden.add(k); state.relayout = true; render(); } },
        el("span", { class: "sw" }), c.label, el("span", { class: "n", text: counts[k] || 0 }));
      li.firstChild.style.background = c.color;
      return li;
    }));
  const tl = document.getElementById("types");
  tl.replaceChildren(...Object.keys(types).sort().map((t) => el("li", {}, el("label", {},
    el("input", { type: "checkbox", checked: !state.types.has(t),
      onchange: (e) => { e.target.checked ? state.types.delete(t) : state.types.add(t); state.relayout = true; render(); } }),
    `${t} (${types[t]})`))));
  const d = state.data;
  if (d) {
    const low = d.nodes.filter((n) => n.low && !isPlumbing(n)).length;
    const fl = d.nodes.filter(flagged).length;
    document.getElementById("n-low").textContent = low;
    document.getElementById("n-flagged").textContent = fl;
  }
}

function renderHeader(d) {
  document.getElementById("principal").textContent = d.engagement ? d.engagement.principal : "No engagement";
  document.title = d.engagement ? `${d.engagement.principal} · SHEPARD-OSINT Live View` : "SHEPARD-OSINT Live View";
  const attributed = d.nodes.filter((n) => n.attributed && !n.seed).length;
  const low = d.nodes.filter((n) => n.low && !isPlumbing(n)).length;
  const fl = d.nodes.filter(flagged).length;
  const t = d.tasks || {};
  const stat = (v, l) => el("div", { class: "stat" }, el("b", { text: v }), el("span", { text: l }));
  document.getElementById("stats").replaceChildren(
    stat(attributed, "confident findings"), stat(low, "low-confidence"), stat(fl, "flagged false"),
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
     training: renderTraining, coverage: renderCoverage })[name](body, state.overview);
}

// ---- labelling (training) --------------------------------------------------------
async function label(id, verdict, what) {
  if (state.busy) return;
  state.busy = true;
  try {
    const r = await post("/api/label", { id, verdict });
    if (state.overview) state.overview.training = r.training;
    toast({ confirmed: "Confirmed as the principal's", rejected: "Flagged as a false positive",
            namesake: "Marked as someone else (namesake)", unsure: "Label cleared" }[verdict]
          + ` · score now ${pct(r.confidence)} · ${r.training.usable} training labels`);
    await refresh();
  } catch (e) {
    toast(`Could not label ${what || "item"}: ${e.message}`, true);
  } finally {
    state.busy = false;
  }
}
function labelButtons(n, compact = false) {
  if (n.seed) return el("p", { class: "small", text: "Seed: provided by the principal, so it needs no label." });
  const stop = (f) => (ev) => { ev.stopPropagation(); f(); };
  const b = (cls, text, title, verdict) => el("button", { type: "button", class: `act ${cls}${n.label === verdict ? " on" : ""}`,
    title, onclick: stop(() => label(n.id, verdict, short(n.value, 30))) }, text);
  const row = el("div", { class: compact ? "acts compact" : "acts" },
    b("ok", compact ? "✓" : "✓ Confirm", "It is the principal's (shortcut C)", "confirmed"),
    b("no", compact ? "✗" : "✗ False positive", "Not the principal's: wrong or unrelated (shortcut X)", "rejected"),
    compact ? null : b("ns", "Someone else", "Belongs to a different person with a similar name; never expanded (shortcut N)", "namesake"),
    n.label && n.label !== "unsure" ? b("undo", compact ? "↺" : "↺ Undo", "Clear the label (shortcut U)", "unsure") : null);
  return row;
}

async function renderDetail(body) {
  if (!state.selected) {
    body.replaceChildren(el("p", { class: "small",
      text: "Click an item on the map to see what it is, where it was found and why it has its score, and to confirm it or flag it as a false positive." }),
      el("p", { class: "small", text: "Shortcuts with an item selected: C confirm · X false positive · N someone else · U undo." }));
    return;
  }
  let d;
  try { d = await api(`/api/entity?id=${encodeURIComponent(state.selected)}`); }
  catch (e) { body.replaceChildren(el("p", { class: "small", text: `Could not load: ${e.message}` })); return; }
  if (state.selected !== d.id) return;
  const node = state.data.nodes.find((n) => n.id === d.id) || d;
  const flags = [];
  if (d.seed) flags.push("seed");
  if (d.label) flags.push(`analyst: ${d.label === "rejected" ? "false positive" : d.label}`);
  if (d.third_party) flags.push("third party, not investigated");
  if (d.unverified) flags.push("seen only in page content");
  if (node.low) flags.push("low confidence");
  const contrib = Object.entries(d.contributions).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  const icon = el("img", { class: "dicon", alt: "", src: iconFor(node) });
  icon.style.background = fillFor(node);
  body.replaceChildren(
    el("div", { class: "dhead" }, icon, el("div", {}, el("h2", { text: d.type }),
      node.host ? el("div", { class: "small", text: `found on ${node.host}` }) : null)),
    el("div", { class: "value", text: d.value }),
    labelButtons({ ...node, label: d.label, seed: d.seed }),
    el("div", {}, ...(node.categories ? node.categories.map(colorChip) : [])),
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
    d.face ? el("h3", { text: "Face match" }) : null,
    d.face ? el("p", { class: d.face.match ? "small ok-text" : "small", text: d.face.match
      ? `A face in its photo ${d.face.strong ? "matches" : "probably matches"} the principal's reference photo (face score ${d.face.similarity.toFixed(2)}; match at ${d.face.threshold.toFixed(2)}${d.face.faces > 1 ? `; photo shows ${d.face.faces} faces` : ""}).`
      : `Compared with the principal's reference photo: no match (face score ${d.face.similarity.toFixed(2)}). A non-match does not lower the score.` }) : null,
    d.tasks.length ? el("h3", { text: "Sources run on it" }) : null,
    d.tasks.length ? el("p", { class: "small", text: d.tasks.map((t) => `${t.source}: ${t.status}`).join(" · ") }) : null,
    el("p", { class: "small", text: `ref ${d.id.slice(0, 8)}` }),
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
  const n0 = state.data && state.data.nodes.find((n) => n.id === id);
  if (n0 && !visibleItem(n0)) {  // reveal it if a filter hides it
    if (n0.low) document.getElementById("f-low").checked = true;
    if (flagged(n0)) document.getElementById("f-flagged").checked = true;
    if (n0.third_party && !flagged(n0)) document.getElementById("f-third").checked = true;
    state.hidden.delete(n0.category);
  }
  if (n0) state.expanded.add(n0.category);
  select(id);
  const cy = state.cy;
  if (cy) { const n = cy.getElementById(id); if (n.nonempty()) cy.animate({ center: { eles: n }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 300 }); }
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
  const nodes = new Map((state.data ? state.data.nodes : []).map((n) => [n.id, n]));
  body.replaceChildren(
    el("p", { class: "small", text: "Closest to the attribution threshold, so a label here changes the most. Each label also trains the scoring (see Training)." }),
    o.review.length ? el("ul", { class: "list" }, o.review.map((e) => {
      const n = nodes.get(e.id) || { ...e, seed: false, label: null };
      const ricon = el("img", { class: "ricon", alt: "", src: iconFor(n) });
      ricon.style.background = fillFor(n);
      return el("li", { class: "click review", onclick: () => focusNode(e.id) },
        ricon,
        el("div", { class: "rbody" }, el("b", { text: `${pct(e.confidence)} ` }), `${e.type} `, el("span", { class: "mono", text: short(e.value, 70) }),
          el("div", { class: "small", text: e.why })),
        labelButtons(n, true));
    })) : el("p", { class: "small", text: "Nothing waiting for review." }));
}

function renderTraining(body, o) {
  const t = o.training || { labels: {}, usable: 0, needed: 20 };
  const prog = Math.min(1, t.usable / t.needed);
  const last = t.last_tune;
  const btn = el("button", { type: "button", class: "act ok big", onclick: async () => {
    btn.disabled = true; btn.textContent = "Retraining…";
    try {
      const r = await post("/api/retrain", {});
      state.overview.training = r.training;
      toast(r.accepted ? `New scoring weights accepted (trained on ${r.labels} labels); scores updated`
                       : `Weights unchanged: ${r.reason}`, !r.accepted);
      await refresh();
    } catch (e) { toast(`Retraining failed: ${e.message}`, true); }
    finally { showTab("training"); }
  } }, "Retrain scoring now");
  body.replaceChildren(
    el("p", { class: "small", text: "Every Confirm and False positive is ground truth. Retraining refits how much each kind of evidence counts (name match, shared avatar, rare handle, unreliable site…) and keeps the new weights only if they predict your labels better under cross-validation." }),
    el("dl", { class: "kv" },
      el("dt", { text: "Confirmed" }), el("dd", { text: t.labels.confirmed || 0 }),
      el("dt", { text: "False positives" }), el("dd", { text: t.labels.rejected || 0 }),
      el("dt", { text: "Someone else" }), el("dd", { text: t.labels.namesake || 0 }),
      el("dt", { text: "Training labels" }), el("dd", {}, bar(prog), ` ${t.usable} of ${t.needed} needed`)),
    t.usable < t.needed ? el("p", { class: "small", text: `Label ${t.needed - t.usable} more (with at least one confirmed and one false positive) to retrain. The Review tab lists the items whose labels matter most.` }) : null,
    btn,
    el("h3", { text: "Current weights" }),
    el("p", { class: "small", text: t.weights_trained_on ? `Learned from ${t.weights_trained_on} labels · ${String(t.weights_updated || "").replace("T", " ").slice(0, 16)}` : "Defaults (not retrained yet)." }),
    last ? el("p", { class: "small", text: `Last retrain ${String(last.at || "").replace("T", " ").slice(0, 16)}: ${last.accepted ? "accepted" : "not accepted"} (${last.labels} labels).` }) : null,
  );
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
async function refresh() {
  try {
    const d = await api("/api/graph");
    state.data = d;
    renderHeader(d);
    render();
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
    pending = setTimeout(refresh, 600);  // coalesce bursts of commits
  });
  es.onerror = () => setLive("", "Reconnecting…");
}

// ---- wiring -------------------------------------------------------------------
document.addEventListener("DOMContentLoaded", async () => {
  initGraph();
  try { state.icons = (await api("/brand-icons.json")).icons || {}; } catch (e) { state.icons = {}; }
  for (const b of document.querySelectorAll(".tabs button")) b.addEventListener("click", () => showTab(b.dataset.tab));
  for (const id of ["f-low", "f-flagged", "f-third", "f-plumbing"]) {
    document.getElementById(id).addEventListener("change", () => { state.relayout = true; render(); });
  }
  document.getElementById("search").addEventListener("input", () => state.cy && highlight());
  document.getElementById("layout").addEventListener("change", () => { state.relayout = true; render(); });
  document.getElementById("relayout").addEventListener("click", () => { state.relayout = true; render(); });
  document.getElementById("fit").addEventListener("click", () => fit(true));
  document.getElementById("collapse").addEventListener("click", () => { state.expanded.clear(); state.relayout = true; render(); });
  document.addEventListener("keydown", (ev) => {
    if (!state.selected || ev.ctrlKey || ev.metaKey || ev.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.tagName)) return;
    const v = { c: "confirmed", x: "rejected", n: "namesake", u: "unsure" }[ev.key.toLowerCase()];
    const n = state.data && state.data.nodes.find((m) => m.id === state.selected);
    if (v && n && !n.seed) { ev.preventDefault(); label(n.id, v, short(n.value, 30)); }
  });
  showTab("detail");
  refresh();
  connect();
});
