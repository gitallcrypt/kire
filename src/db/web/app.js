// kire project viewer. Plain DOM: all data from the project is inserted
// as text (never as HTML), because strings come from untrusted binaries.
"use strict";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const SVGNS = "http://www.w3.org/2000/svg";

function build(el, attrs, kids) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "class") el.setAttribute("class", v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const h = (tag, attrs, ...kids) => build(document.createElement(tag), attrs, kids);
const s = (tag, attrs, ...kids) => build(document.createElementNS(SVGNS, tag), attrs, kids);

async function api(path) {
  const r = await fetch("/api/" + path, { headers: { Accept: "application/json" } });
  let body;
  try { body = await r.json(); } catch { throw new Error(`The server answered ${r.status} ${r.statusText}.`); }
  if (!r.ok) throw new Error(body.error || `The server answered ${r.status}.`);
  return body;
}

// A change: JSON in, JSON out.
async function send(method, path, body) {
  const r = await fetch("/api/" + path, {
    method, headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: body === undefined ? "" : JSON.stringify(body),
  });
  let out;
  try { out = await r.json(); } catch { throw new Error(`The server answered ${r.status} ${r.statusText}.`); }
  if (!r.ok) throw new Error(out.error || `The server answered ${r.status}.`);
  return out;
}

const writable = () => Boolean(state.project && state.project.writable);

// The project, its binaries and the graph again (after adding or removing).
async function reloadProject() {
  [state.project, state.binaries, state.graph] = await Promise.all([api("project"), api("binaries"), api("graph")]);
  state.byId = new Map(state.binaries.map((b) => [b.id, b]));
  state.detail.clear();
  document.getElementById("brand").textContent = baseName(state.project.meta.file || "Project");
  renderSidebar();
}

// The project the server works on: one for the whole server, switched
// from here or by an AI over /mcp (change 624). A switch made elsewhere
// is noticed (every few seconds) and the page follows it.
const projects = { current: null, timer: null };
async function projectSwitched(to) {
  projects.current = to;
  await reloadProject();
  analysisChanged();
  location.hash = "#/";
  await route();
}
async function watchProject() {
  clearTimeout(projects.timer);
  try {
    const r = await api("projects");
    if (projects.current === null) projects.current = r.current;
    else if (r.current !== projects.current) {
      await projectSwitched(r.current);
      notice(`The server now works on ${baseName(r.current)} (switched elsewhere: another tab or an AI over MCP).`);
    }
  } catch { /* the server is busy or gone: try again later */ }
  projects.timer = setTimeout(watchProject, 4000);
}
function notice(text) {
  document.querySelector(".switch-notice")?.remove();
  const n = h("p", { class: "switch-notice", role: "status" }, text, " ",
    h("button", { type: "button", onclick: () => n.remove() }, "OK"));
  document.body.prepend(n);
}

async function renderProjects(page) {
  title("Projects");
  page.append(h("h1", {}, "Projects"));
  const r = await api("projects");
  const status = h("p", { class: "note", role: "status" });
  page.append(h("p", { class: "note" }, "The projects in ", h("code", {}, r.folder),
    ". Switching changes the project for the whole server: this page, other tabs, and AI assistants connected over MCP."));
  const open = async (name) => {
    status.textContent = `Opening ${name}…`;
    try {
      const x = await send("POST", "projects/open", { name });
      await projectSwitched(x.current);
    } catch (err) {
      status.textContent = err.message;
    }
  };
  page.append(table(["Project", "Size", ""], r.projects.map((p) => h("tr", {},
    h("td", { class: "code" }, p.name, p.current ? h("span", { class: "note" }, " (open now)") : null),
    h("td", { class: "num" }, p.size != null ? size(p.size) : ""),
    h("td", {}, p.current || p.elsewhere ? null : h("button", { type: "button", onclick: () => open(p.name) }, "Open"))))));
  if (!r.read_only) {
    const name = h("input", { type: "text", spellcheck: "false", placeholder: "name, e.g. lua (.db is added)", "aria-label": "New project's name" });
    const make = h("button", { type: "submit" }, "Make and open");
    const form = h("form", { class: "add-form" }, h("h2", {}, "New project"),
      h("p", { class: "note" }, "An empty project in the same folder, opened at once; then add binaries to it."), name, " ", make);
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (!name.value.trim()) return;
      make.disabled = true;
      status.textContent = "Making it…";
      try {
        const x = await send("POST", "projects/new", { name: name.value.trim() });
        await projectSwitched(x.current);
        location.hash = "#/add";
      } catch (err) {
        status.textContent = err.message;
        make.disabled = false;
      }
    });
    page.append(form);
  }
  page.append(status);
}

// An inline editor: a text field (or area) with Save and Cancel. `save`
// gets the text; the editor goes when it resolves.
function editor(value, { multiline = false, label, placeholder = "", save, done }) {
  const input = multiline
    ? h("textarea", { rows: 4, "aria-label": label, placeholder })
    : h("input", { type: "text", "aria-label": label, placeholder, spellcheck: "false" });
  input.value = value || "";
  const msg = h("span", { class: "note" });
  const ok = h("button", { type: "submit" }, "Save");
  const cancel = h("button", { type: "button" }, "Cancel");
  const form = h("form", { class: "inline-edit" + (multiline ? " multi" : "") }, input, h("span", { class: "btns" }, ok, cancel, msg));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    ok.disabled = true;
    msg.textContent = "Saving…";
    try {
      await save(input.value);
      done(true, input.value);
    } catch (err) {
      msg.textContent = err.message;
      ok.disabled = false;
    }
  });
  cancel.onclick = () => done(false);
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") { ev.preventDefault(); done(false); }
    if (multiline && ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); form.requestSubmit(); }
  });
  setTimeout(() => { input.focus(); if (!multiline) input.select(); }, 0);
  return form;
}

const nf = new Intl.NumberFormat("en");
const num = (n) => nf.format(n ?? 0);
function size(n) {
  if (n == null) return "";
  if (n < 1024) return `${n} bytes`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}
const hex = (a) => (a == null ? "" : "0x" + a);
const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : (many || one + "s")}`;
const kindName = (k) => ({ executable: "program", "shared-library": "library", object: "object file", core: "core dump", dex: "Dalvik DEX" }[k] || k);
const baseName = (p) => String(p).split(/[\\/]/).pop();
const enc = encodeURIComponent;

function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// Update the address bar without re-rendering (replaceState fires no hashchange).
function setHashQuiet(hash) {
  if (location.hash !== hash) history.replaceState(null, "", hash);
}

// The current hash with some parameters changed: [value, default] pairs;
// a parameter at its default (or null) is left out.
function hashWith(changes) {
  const raw = location.hash.replace(/^#/, "") || "/";
  const [path, query] = raw.split("?");
  const p = new URLSearchParams(query || "");
  for (const [k, [v, def]] of Object.entries(changes)) {
    if (v == null || v === "" || v === def) p.delete(k); else p.set(k, String(v));
  }
  const q = String(p);
  return "#" + path + (q ? "?" + q : "");
}

// Keep the view's state in the address bar, so a link opens the same view:
// `push` makes a history entry (Back returns to the previous view),
// otherwise the current entry is updated. Neither re-renders the page.
function setParams(changes, push = false) {
  const hash = hashWith(changes);
  if (location.hash === hash) return;
  if (push) history.pushState(null, "", hash); else history.replaceState(null, "", hash);
}

// UTF-8 text as base64url (optionally deflate-raw compressed with `z:` prefix
// for shorter share links) and back, for state in links.
function b64urlEncode(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(text) {
  try {
    const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
    return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  } catch { return null; }
}
async function b64urlCompress(text) {
  if (typeof CompressionStream === "undefined" || text.length < 180) return b64urlEncode(text);
  try {
    const cs = new CompressionStream("deflate-raw");
    const w = cs.writable.getWriter();
    w.write(new TextEncoder().encode(text));
    w.close();
    const buf = new Uint8Array(await new Response(cs.readable).arrayBuffer());
    let bin = "";
    for (const b of buf) bin += String.fromCharCode(b);
    const z = "z:" + btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const raw = b64urlEncode(text);
    return z.length < raw.length ? z : raw;
  } catch { return b64urlEncode(text); }
}
async function b64urlDecompress(text) {
  if (!text) return null;
  if (!text.startsWith("z:")) return b64urlDecode(text);
  if (typeof DecompressionStream === "undefined") return null;
  try {
    const bin = atob(text.slice(2).replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const ds = new DecompressionStream("deflate-raw");
    const w = ds.writable.getWriter();
    w.write(bytes);
    w.close();
    return await new Response(ds.readable).text();
  } catch { return null; }
}

function errorBox(err) {
  return h("p", { class: "error", role: "alert" }, err && err.message ? err.message : String(err));
}

function table(headers, rows) {
  const head = h("tr", {}, headers.map((c) => h("th", { class: c.num ? "num" : null, scope: "col" }, c.label ?? c)));
  return h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, head), h("tbody", {}, rows)));
}

// The whole-program analysis's last run, in a line.
function lastRun(r) {
  if (!r) return null;
  const what = r.changed != null ? `an update of ${num(r.changed)} of ${num(r.functions)} functions` : `full, ${num(r.functions)} functions`;
  const because = r.full_because ? `; full because ${r.full_because}` : "";
  return `${r.at}: ${what} in ${Number(r.seconds).toFixed(2)}s (${r.why}${because}; kire ${r.rsobjdump})`;
}

function binLink(id, name) {
  return id == null ? h("span", {}, name ?? "") : h("a", { href: `#/b/${id}` }, name);
}

function pager(total, offset, limit, go) {
  const end = Math.min(total, offset + limit);
  return h("div", { class: "pager" },
    h("span", {}, total ? `${num(offset + 1)}–${num(end)} of ${num(total)}` : "No matches"),
    h("button", { type: "button", disabled: offset === 0, onclick: () => go(Math.max(0, offset - limit)) }, "Previous"),
    h("button", { type: "button", disabled: end >= total, onclick: () => go(offset + limit) }, "Next"));
}

// ---------------------------------------------------------------------------
// State and routing
// ---------------------------------------------------------------------------

const state = { project: null, binaries: [], byId: new Map(), graph: null, detail: new Map() };
const main = document.getElementById("main");
let renderSeq = 0;

function parseHash() {
  const raw = location.hash.replace(/^#/, "") || "/";
  const [path, query] = raw.split("?");
  return { parts: path.split("/").filter(Boolean), params: new URLSearchParams(query || "") };
}

async function route() {
  const seq = ++renderSeq;
  const { parts, params } = parseHash();
  const view = parts[0] || "overview";
  for (const a of document.querySelectorAll(".views a")) {
    const on = a.dataset.view === (view === "b" || view === "f" || view === "t" ? "" : view);
    if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  markSidebar(view === "b" ? Number(parts[1]) : null);
  closeSide();
  const page = h("div");
  try {
    if (view === "overview") await renderOverview(page);
    else if (view === "b" && parts[2] === "f") {
      // A function by its binary and address: `#/b/23/f/119a`.
      const r = await api(`binary/${Number(parts[1])}/function/${encodeURIComponent(parts[3] || "")}`);
      // An address inside it: the function, at that instruction.
      const asked = (parts[3] || "").toLowerCase().replace(/^0x/, "").replace(/^0+(?=.)/, "");
      if (asked !== r.address) {
        if (!params.has("at")) params.set("at", asked);
        history.replaceState(null, "", `#/b/${Number(parts[1])}/f/${r.address}?${params}`);
      }
      await renderFunction(page, r.id, params, seq);
    }
    else if (view === "b" && parts[2] === "t" && parts[3]) {
      // A type by its binary and name: `#/b/3/t/cfg` (a link that stays
      // when the project is made again, where ids change).
      const d = await api(`binary/${Number(parts[1])}/type/${parts.slice(3).join("/")}`);
      await renderType(page, d.type.id, d);
    }
    else if (view === "b") await renderBinary(page, Number(parts[1]), parts[2] || "overview", params, seq);
    else if (view === "f") await renderFunction(page, Number(parts[1]), params, seq);
    else if (view === "t") await renderType(page, Number(parts[1]));
    else if (view === "types") await renderTypes(page, params);
    else if (view === "declarations") await renderDeclarations(page, params);
    else if (view === "headers") await renderHeaders(page, params);
    else if (view === "symbols") await renderSymbols(page, params);
    else if (view === "functions") await renderFunctions(page, params);
    else if (view === "strings") await renderStrings(page, params);
    else if (view === "unresolved") await renderUnresolved(page);
    else if (view === "compare") await renderCompare(page, params);
    else if (view === "versus") await renderVersus(page, params);
    else if (view === "sql") await renderSql(page, params);
    else if (view === "compile") await renderCompiler(page, params);
    else if (view === "emulate") await renderEmulate(page, params);
    else if (view === "debug") await renderDebug(page, params);
    else if (view === "bookmarks") await renderBookmarks(page);
    else if (view === "add") await renderAdd(page);
    else if (view === "projects") await renderProjects(page);
    else page.append(h("h1", {}, "Page not found"), h("p", {}, h("a", { href: "#/" }, "Go to the overview")));
  } catch (err) {
    page.append(errorBox(err));
  }
  if (seq !== renderSeq) return; // a newer navigation won
  main.replaceChildren(page);
  main.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

function title(t) {
  const name = state.project ? baseName(state.project.meta.file || "project") : "project";
  document.title = t ? `${t} – ${name}` : `${name} – kire`;
}

// ---------------------------------------------------------------------------
// Sidebar
// ---------------------------------------------------------------------------

const side = document.getElementById("side");
const menuBtn = document.getElementById("menu");

function jarNameFromPath(path) {
  if (!path) return null;
  for (const seg of path.replace(/\\/g, "/").split("/")) {
    if (seg.endsWith(".jar.extracted") || seg.endsWith(".apk.extracted")) {
      return seg.slice(0, -".extracted".length);
    }
  }
  return null;
}

function jarPackageFromPath(path) {
  if (!path) return [];
  const segs = path.replace(/\\/g, "/").split("/");
  const idx = segs.findIndex((s) => s.endsWith(".jar.extracted") || s.endsWith(".apk.extracted"));
  if (idx < 0 || idx + 2 >= segs.length) return [];
  return segs.slice(idx + 1, segs.length - 1).filter(Boolean);
}

function isApkName(name) {
  return Boolean(name && /\.apk$/i.test(name));
}

const sideOpen = new Map();

function buildPackageTree(items) {
  const root = { name: "", dirs: new Map(), files: [], count: 0 };
  for (const b of items) {
    let node = root;
    for (const seg of jarPackageFromPath(b.path)) {
      if (!node.dirs.has(seg)) node.dirs.set(seg, { name: seg, dirs: new Map(), files: [], count: 0 });
      node = node.dirs.get(seg);
    }
    node.files.push(b);
  }
  const compact = (node, isRoot) => {
    const compacted = new Map();
    for (const [, child] of node.dirs) {
      let cur = child;
      let label = cur.name;
      while (cur.files.length === 0 && cur.dirs.size === 1) {
        const [next] = cur.dirs.values();
        label += "/" + next.name;
        cur = next;
      }
      cur.name = label;
      compact(cur, false);
      compacted.set(label, cur);
    }
    node.dirs = new Map([...compacted.entries()].sort((a, b) => a[0].localeCompare(b[0])));
    node.files.sort((a, b) => a.name.localeCompare(b.name));
    let total = node.files.length;
    for (const child of node.dirs.values()) total += child.count;
    node.count = total;
    if (isRoot) return node;
  };
  compact(root, true);
  return root;
}

function renderSidebar() {
  const q = document.getElementById("filter").value.trim().toLowerCase();
  const list = document.getElementById("bin-list");
  const match = (b) => !q || b.name.toLowerCase().includes(q) || (b.path || "").toLowerCase().includes(q);
  const binItem = (b) => {
    const missing = b.deps - b.deps_linked;
    const note = missing > 0
      ? h("span", { class: "bin-note missing", title: `${missing} of its libraries are not in the project` }, `${missing} missing`)
      : h("span", { class: "bin-note" },
          b.format === "jvm-class" ? "class"
            : String(b.format || "").startsWith("dalvik-dex") ? "dex"
            : kindName(b.kind));
    return h("li", {}, h("a", { href: `#/b/${b.id}`, "data-id": b.id, title: b.path },
      h("span", { class: "bin-name" }, b.name), note));
  };
  const group = (label, items, extraHeading = null) => {
    if (!items.length) return null;
    const h2 = h("h2", {}, `${label} (${items.length})`);
    if (extraHeading) h2.append(" ", extraHeading);
    return [h2, h("ul", {}, items.map(binItem))];
  };
  const renderPkgNode = (node, keyPrefix, defaultOpen) => {
    const out = [];
    for (const [dirName, child] of node.dirs) {
      const key = `${keyPrefix}/${dirName}`;
      const open = q ? true : (sideOpen.has(key) ? sideOpen.get(key) : defaultOpen);
      const det = h("details", { class: "pkg-group", "data-key": key, open: open ? "" : null },
        h("summary", { title: dirName },
          h("span", { class: "pkg-name" }, dirName),
          h("span", { class: "bin-note" }, String(child.count))),
        ...renderPkgNode(child, key, defaultOpen));
      det.addEventListener("toggle", () => { if (!q) sideOpen.set(key, det.open); });
      out.push(det);
    }
    if (node.files.length) {
      out.push(h("ul", {}, node.files.map(binItem)));
    }
    return out;
  };
  const shown = state.binaries.filter(match);
  const added = shown.filter((b) => b.explicit);
  const byJar = new Map();
  const plainAdded = [];
  for (const b of added) {
    const jar = jarNameFromPath(b.path);
    if (jar) {
      if (!byJar.has(jar)) byJar.set(jar, []);
      byJar.get(jar).push(b);
    } else {
      plainAdded.push(b);
    }
  }
  const jarGroups = [];
  for (const [jar, items] of byJar) {
    const dl = h("a", {
      href: `/api/export-java?jar=${enc(jar)}`,
      download: `${jar.replace(/\.(jar|apk)$/i, "")}-src.zip`,
      class: "bin-note",
      title: `Download all decompiled Java sources from ${jar} as a .zip`,
    }, "↓ .zip");
    dl.addEventListener("click", (e) => e.stopPropagation());
    const key = `jar:${jar}`;
    const small = items.length <= 15;
    const open = q ? true : (sideOpen.has(key) ? sideOpen.get(key) : small);
    const tree = buildPackageTree(items);
    const det = h("details", { class: "jar-group", "data-key": key, open: open ? "" : null },
      h("summary", { title: jar },
        h("span", { class: "jar-label" }, `${jar} (${items.length})`),
        dl),
      ...renderPkgNode(tree, key, small));
    det.addEventListener("toggle", () => { if (!q) sideOpen.set(key, det.open); });
    jarGroups.push(det);
  }
  list.replaceChildren(...[
    writable() ? h("p", { class: "side-add" }, h("a", { href: "#/add", class: "button" }, "Add binaries…")) : null,
    ...jarGroups,
    group("Added", plainAdded),
    group("Dependencies", shown.filter((b) => !b.explicit)),
    shown.length ? null : h("p", { class: "empty" }, q ? "No binary matches the filter." : "The project is empty."),
  ].flat().filter(Boolean));
  markSidebar(currentBinary());
}

function currentBinary() {
  const { parts } = parseHash();
  return parts[0] === "b" ? Number(parts[1]) : null;
}

function markSidebar(id) {
  for (const a of document.querySelectorAll("#bin-list a")) {
    if (Number(a.dataset.id) === id) {
      a.setAttribute("aria-current", "page");
      let p = a.parentElement;
      while (p && p.id !== "bin-list") {
        if (p.tagName === "DETAILS") {
          p.open = true;
          if (p.dataset.key) sideOpen.set(p.dataset.key, true);
        }
        p = p.parentElement;
      }
    } else {
      a.removeAttribute("aria-current");
    }
  }
}

function closeSide() {
  side.classList.remove("open");
  menuBtn.setAttribute("aria-expanded", "false");
}

// ---------------------------------------------------------------------------
// Overview and the dependency graph
// ---------------------------------------------------------------------------

async function renderOverview(page) {
  const p = state.project, c = p.counts;
  title(null);
  const file = p.meta.file || "";
  page.append(h("h1", {}, baseName(file) || "Project"), h("p", { class: "path" }, file));
  if (!c.binaries) {
    page.append(h("p", { class: "lede" }, "This project has no binaries yet. Add some with ",
      h("code", {}, "kire db PROJECT add FILE"), ", then reload this page."));
    return;
  }
  const lede = h("p", { class: "lede" },
    h("strong", {}, plural(c.added, "binary", "binaries")), " added, and ",
    h("strong", {}, num(c.binaries - c.added)), " pulled in as dependencies. ",
    `${num(c.deps_linked)} of ${num(c.deps)} library links point to a binary in the project, and `,
    `${num(c.imports_resolved)} of ${num(c.imports)} imported symbols are resolved.`);
  if (c.deps_missing || c.imports_unresolved_strong) {
    lede.append(" ", h("a", { href: "#/unresolved" },
      [c.deps_missing ? plural(c.deps_missing, "missing library", "missing libraries") : null,
       c.imports_unresolved_strong ? plural(c.imports_unresolved_strong, "unresolved import") : null]
        .filter(Boolean).join(" and ")), ".");
  }
  if (c.functions) {
    lede.append(" ", h("a", { href: "#/functions" }, plural(c.functions, "function")), ` found, with ${plural(c.calls, "call")} between them.`);
  }
  if (c.types) {
    lede.append(" ", h("a", { href: "#/types" }, plural(c.types, "type")), " (classes, structs, enums) described by debug information or C++ run-time type information.");
  }
  page.append(lede, h("h2", {}, "How the binaries load each other"));
  page.append(drawGraph(state.graph));
  page.append(h("p", { class: "graph-legend" },
    h("span", { class: "lg-link" }, "Links to a library in the project"),
    h("span", { class: "lg-miss" }, "Library not found"),
    h("span", { class: "lg-interp" }, "Program interpreter")),
  h("p", { class: "note" }, "Each column is one step further from the binaries you added. Point at a binary to see its links; select it to open it."));
  const decBox = h("section", {});
  page.append(h("h2", {}, "Decompile status"), decBox);
  api("status").then((st) => {
    if (!page.isConnected) return;
    decBox.replaceChildren(...decompileStatusNodes(st));
  }).catch(() => {});
}

function drawGraph(g) {
  const W = 210, H = 40, GAPX = 76, GAPY = 10, PAD = 20, TOP = 40;
  const nodes = new Map();
  const binMeta = new Map((state.binaries || []).map((b) => [b.id, b]));
  for (const n of g.nodes) {
    const m = binMeta.get(n.id);
    nodes.set("b" + n.id, {
      key: "b" + n.id, id: n.id, name: n.name, kind: n.kind,
      path: m ? m.path : "", format: m ? m.format : "",
      root: !!n.explicit, missing: false,
    });
  }
  const edges = [];
  const seen = new Set();
  for (const e of g.edges) {
    if (e.lookup === "api-set") continue;
    const from = "b" + e.source;
    let to;
    if (e.target != null) to = "b" + e.target;
    else {
      to = "m:" + e.library.toLowerCase();
      if (!nodes.has(to)) nodes.set(to, { key: to, name: baseName(e.library), full: e.library, kind: "missing", root: false, missing: true });
    }
    if (from === to || !nodes.has(from)) continue;
    const k = from + ">" + to;
    if (seen.has(k)) continue;
    seen.add(k);
    edges.push({ from, to, interp: e.kind === "interpreter", missing: e.target == null });
  }
  // Layers: longest path from the binaries the user added.
  const incoming = new Map([...nodes.keys()].map((k) => [k, 0]));
  for (const e of edges) incoming.set(e.to, incoming.get(e.to) + 1);
  const layer = new Map([...nodes.keys()].map((k) => [k, 0]));
  for (let pass = 0; pass < nodes.size; pass++) {
    let changed = false;
    for (const e of edges) {
      const want = layer.get(e.from) + 1;
      if (want > layer.get(e.to) && want < nodes.size) { layer.set(e.to, want); changed = true; }
    }
    if (!changed) break;
  }
  const cols = [];
  for (const [k, l] of layer) (cols[l] ||= []).push(k);
  for (const col of cols) col && col.sort((a, b) => nodes.get(a).name.localeCompare(nodes.get(b).name));
  const pos = new Map();
  const index = () => cols.forEach((col, ci) => col && col.forEach((k, i) => pos.set(k, { col: ci, row: i })));
  index();
  // Barycenter ordering, a few sweeps each way, to reduce crossings.
  const parents = new Map(), children = new Map();
  for (const e of edges) {
    (parents.get(e.to) || parents.set(e.to, []).get(e.to)).push(e.from);
    (children.get(e.from) || children.set(e.from, []).get(e.from)).push(e.to);
  }
  const bary = (k, rel) => {
    const r = (rel.get(k) || []).map((x) => pos.get(x).row);
    return r.length ? r.reduce((a, b) => a + b, 0) / r.length : pos.get(k).row;
  };
  for (let sweep = 0; sweep < 6; sweep++) {
    const down = sweep % 2 === 0;
    const order = down ? cols.map((_, i) => i) : cols.map((_, i) => cols.length - 1 - i);
    for (const ci of order) {
      const col = cols[ci];
      if (!col) continue;
      const key = new Map(col.map((k) => [k, bary(k, down ? parents : children)]));
      col.sort((a, b) => key.get(a) - key.get(b) || nodes.get(a).name.localeCompare(nodes.get(b).name));
      index();
    }
  }
  const rows = Math.max(...cols.map((c) => (c ? c.length : 0)));
  const width = PAD * 2 + cols.length * W + (cols.length - 1) * GAPX;
  const height = TOP + rows * (H + GAPY) + PAD;
  const xy = (k) => {
    const p = pos.get(k), col = cols[p.col];
    const offset = ((rows - col.length) * (H + GAPY)) / 2;
    return { x: PAD + p.col * (W + GAPX), y: TOP + offset + p.row * (H + GAPY) };
  };
  const svg = s("svg", { class: "graph", width, height, viewBox: `0 0 ${width} ${height}`, role: "group", "aria-label": "Dependency graph" });
  cols.forEach((col, ci) => {
    if (!col) return;
    svg.append(s("text", { class: "col-label", x: PAD + ci * (W + GAPX), y: 24 }, ci === 0 ? "Added" : `Step ${ci}`));
  });
  const edgeEls = [];
  for (const e of edges) {
    const a = xy(e.from), b = xy(e.to);
    const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2;
    const dx = Math.max(30, (x2 - x1) / 2);
    const el = s("path", {
      class: "edge" + (e.interp ? " interp" : "") + (e.missing ? " missing" : ""),
      d: `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`,
    });
    el.dataset.from = e.from; el.dataset.to = e.to;
    edgeEls.push(el);
    svg.append(el);
  }
  const nodeEls = new Map();
  for (const [k, n] of nodes) {
    const { x, y } = xy(k);
    const maxChars = 27;
    const label = n.name.length > maxChars ? n.name.slice(0, maxChars - 1) + "…" : n.name;
    const apkSub = !n.missing && n.path ? jarPackageFromPath(n.path).join("/") : "";
    const baseSub = n.missing ? "not found"
      : String(n.format || "").startsWith("dalvik-dex") ? "dex"
      : kindName(n.kind);
    const sub = apkSub && /^lib\//.test(apkSub) ? `${baseSub} · ${apkSub.slice(4)}` : baseSub;
    const g2 = s("g", {
      class: "node" + (n.root ? " root" : "") + (n.missing ? " missing" : ""),
      transform: `translate(${x},${y})`, tabindex: 0, role: "link",
      "aria-label": n.missing ? `${n.full}, not found` : `${n.name}, ${sub}`,
    },
    s("title", {}, n.missing ? `${n.full} (not found)` : n.name),
    s("rect", { width: W, height: H, rx: 7 }),
    s("text", { x: 10, y: 17 }, label),
    s("text", { class: "sub", x: 10, y: 32 }, sub));
    const open = () => { location.hash = n.missing ? "#/unresolved" : `#/b/${n.id}`; };
    g2.addEventListener("click", open);
    g2.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } });
    const on = () => focusNode(k), off = () => svg.classList.remove("focusing");
    g2.addEventListener("mouseenter", on); g2.addEventListener("focus", on);
    g2.addEventListener("mouseleave", off); g2.addEventListener("blur", off);
    nodeEls.set(k, g2);
    svg.append(g2);
  }
  function focusNode(k) {
    svg.classList.add("focusing");
    for (const el of nodeEls.values()) el.classList.remove("hot");
    nodeEls.get(k).classList.add("hot");
    for (const el of edgeEls) {
      const hot = el.dataset.from === k || el.dataset.to === k;
      el.classList.toggle("hot", hot);
      if (hot) {
        nodeEls.get(el.dataset.from).classList.add("hot");
        nodeEls.get(el.dataset.to).classList.add("hot");
      }
    }
  }
  return h("div", { class: "graph-wrap" }, svg);
}

// ---------------------------------------------------------------------------
// One binary
// ---------------------------------------------------------------------------

const TABS = [
  ["overview", "Overview"], ["deps", "Dependencies"], ["imports", "Imports"],
  ["exports", "Exports"], ["functions", "Functions"], ["callgraph", "Call graph"],
  ["types", "Types"], ["structs", "Recovered structs"],
  ["sections", "Sections"], ["data", "Data"], ["strings", "Strings"], ["run", "Run"],
];

async function binaryDetail(id) {
  if (!state.detail.has(id)) state.detail.set(id, await api(`binary/${id}`));
  return state.detail.get(id);
}

async function renderBinary(page, id, tab, params, seq) {
  const d = await binaryDetail(id);
  const b = d.binary, c = d.counts;
  title(b.name);
  const facts = [];
  const archive = jarNameFromPath(b.path);
  const subParts = jarPackageFromPath(b.path);
  if (archive) {
    facts.push([isApkName(archive) ? "APK" : "JAR", archive]);
    if (subParts.length) {
      facts.push([isApkName(archive) ? "In APK" : "Package", isApkName(archive) ? subParts.join("/") : subParts.join(".")]);
    }
  }
  facts.push(
    ["Kind", kindName(b.kind)], ["Format", b.format], ["Architecture", `${b.arch}, ${b.bits}-bit, ${b.endian}-endian`],
    ["Size", size(b.size)], ["Added", b.explicit ? "By you" : "As a dependency"],
    ["Bytes", b.bytes_kept ? `Kept in project (${size(b.bytes_kept_size)} compressed)` : "On disk only"],
  );
  if (b.soname && b.soname !== b.name) facts.push([b.format.startsWith("pe") ? "Export name" : "Soname", b.soname]);
  const head = h("div", { class: "title-row" }, h("h1", {}, b.name));
  if (writable() && b.explicit) {
    const msg = h("span", { class: "note" });
    const rm = h("button", { type: "button", class: "quiet" }, "Remove from the project");
    rm.onclick = async () => {
      if (!confirm(`Remove ${b.name} from the project? Libraries only it needs go too. Names, comments and bookmarks stay, and come back if it is added again.`)) return;
      rm.disabled = true;
      msg.textContent = "Removing…";
      try {
        await send("DELETE", `binary/${id}`);
        await reloadProject();
        location.hash = "#/";
      } catch (err) {
        msg.textContent = err.message;
        rm.disabled = false;
      }
    };
    head.append(h("span", { class: "title-tools" }, rm, msg));
  }
  // Keep bytes in the project, or download the raw binary.
  if (writable() && !b.bytes_kept) {
    const keepMsg = h("span", { class: "note" });
    const keepBtn = h("button", { type: "button", class: "quiet",
      title: "Store a compressed copy of this binary's bytes inside the project database so it travels without the original file" }, "Keep bytes");
    keepBtn.onclick = async () => {
      keepBtn.disabled = true;
      keepMsg.textContent = "Keeping…";
      try {
        await send("POST", `binary/${id}/keep`);
        state.detail.delete(id);
        await route();
      } catch (err) {
        keepMsg.textContent = err.message;
        keepBtn.disabled = false;
      }
    };
    head.append(keepBtn, keepMsg);
  }
  head.append(h("a", { class: "button quiet", href: `/api/binary/${id}/download`, download: b.name,
    title: "Download the raw binary file (from the copy kept in the project, or from disk)" }, "Download binary"));
  // Export source: Java `.zip` tree for JVM classes & Dalvik DEX, or compilable C for native binaries.
  if (b.format === "jvm-class" || String(b.format || "").startsWith("dalvik-dex")) {
    const jar = jarNameFromPath(b.path);
    const href = jar ? `/api/export-java?jar=${enc(jar)}` : "/api/export-java";
    const fname = jar ? `${jar.replace(/\.(jar|apk)$/i, "")}-src.zip` : "java-src.zip";
    head.append(h("a", { class: "button quiet", href, download: fname,
      title: jar ? `Download all decompiled Java sources from ${jar} as a .zip` : "Download all decompiled Java sources in the project as a .zip" }, "Download Java (.zip)"));
  } else {
    head.append(h("a", { class: "button quiet", href: `/api/binary/${id}/compilable`, download: `${b.name}.c`,
      title: "Every function decompiled, as one C file that compiles (gcc or clang, -std=gnu17 -fno-strict-aliasing -fwrapv) with the types, globals and prototypes they use: to search, or to give to tools that read source code. A big program takes a while." }, "Download as C"));
  }
  head.append(gotoBox(id));
  page.append(head, h("p", { class: "path" }, b.path),
    h("dl", { class: "facts" }, facts.map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v)))));
  const counts = { deps: d.deps.length, imports: c.imports, exports: c.exports, sections: c.sections, strings: c.strings,
    functions: c.functions_scanned ? c.functions : null, types: c.types_scanned ? c.types : null };
  page.append(h("nav", { class: "tabs", "aria-label": "Binary details" }, TABS.map(([key, label]) =>
    h("a", { href: `#/b/${id}/${key}`, "aria-current": key === tab ? "page" : null },
      label, counts[key] != null ? h("span", { class: "count" }, num(counts[key])) : null))));
  const body = h("section");
  page.append(body);
  if (tab === "overview") binaryOverview(body, d);
  else if (tab === "deps") depsTab(body, id);
  else if (tab === "imports") await importsTab(body, id, params);
  else if (tab === "exports") await exportsTab(body, id, params, seq);
  else if (tab === "functions") await functionsTab(body, d, params);
  else if (tab === "callgraph") await binaryCallGraphTab(body, id, params);
  else if (tab === "types") await typesTab(body, d, params);
  else if (tab === "structs") await structsTab(body, id, params);
  else if (tab === "sections") await sectionsTab(body, id);
  else if (tab === "strings") await stringsTab(body, id, params, seq);
  else if (tab === "data") await dataTab(body, id, params);
  else if (tab === "run") await runTab(body, id, params);
  else body.append(h("p", { class: "note" }, "There is no such tab."));
}

async function binaryCallGraphTab(body, id, params) {
  let down = Math.min(6, Math.max(1, parseInt(params.get("down") ?? "3", 10) || 3));
  let limit = Math.min(400, Math.max(10, parseInt(params.get("limit") ?? "120", 10) || 120));
  const downSel = h("select", { "aria-label": "Call depth" },
    [1, 2, 3, 4, 5, 6].map((i) => h("option", { value: i, selected: i === down }, String(i))));
  const limSel = h("select", { "aria-label": "Max nodes" },
    [60, 120, 200, 300, 400].map((i) => h("option", { value: i, selected: i === limit }, String(i))));
  const status = h("span", { class: "note" });
  const box = h("div");
  body.append(
    h("p", { class: "lede" }, "Call graph seeded from this binary's entry point and exports."),
    h("div", { class: "toolbar" }, h("label", {}, "Depth ", downSel), h("label", {}, "Max nodes ", limSel), h("span", { class: "grow" }), status),
    box,
  );
  async function load() {
    status.textContent = "Building call graph…";
    try {
      const g = await api(`binary/${id}/callgraph?down=${down}&limit=${limit}`);
      status.textContent = g.truncated ? `Showing first ${g.nodes.length} nodes (capped at ${limit}).` : `${plural(g.nodes.length, "function")}, ${plural(g.edges.length, "edge")}`;
      if (!g.nodes.length) {
        box.replaceChildren(h("p", { class: "note" }, "No functions found for this binary."));
      } else {
        box.replaceChildren(callGraphView(g, id));
      }
    } catch (err) {
      status.textContent = "";
      box.replaceChildren(h("p", { class: "note" }, err.message));
    }
  }
  downSel.onchange = () => { down = Number(downSel.value); load(); };
  limSel.onchange = () => { limit = Number(limSel.value); load(); };
  await load();
}

// The emulator: a function of the binary run with the arguments given,
// to its end or step by step. A run is the same each time, so a step is
// the run done again to instruction N (`pause`): nothing is kept between
// requests. The form is in the address, so a state can be linked to.
let runPrev = null; // the state before, for marking what changed
async function runTab(body, id, params) {
  const p = new URLSearchParams(params);
  p.set("binary", String(id));
  p.set("embedded", "1");
  await renderEmulate(body, p);
}

// Go to an address as a crash report gives it: the function, at that
// instruction, or the data there.
function gotoBox(id) {
  const input = h("input", { type: "search", class: "goto-q", spellcheck: "false", autocomplete: "off",
    placeholder: "Go to address: 0x4012a3, main+0x1a, ./prog(+0x12a3)",
    title: "An address as a crash report gives it: 0x4012a3; a backtrace line such as ./prog(+0x12a3) [0x55d4c00012a3] or ./prog(main+0x1a); prog.exe+0x12a3 or prog!main+0x1a; or the address minus where the program was loaded, 0x55d4c00012a3-0x55d4c0000000",
    "aria-label": "Go to an address" });
  const msg = h("span", { class: "note goto-msg", role: "status" });
  const form = h("form", { class: "goto", role: "search" }, input, h("button", { type: "submit" }, "Go"), msg);
  form.onsubmit = async (ev) => {
    ev.preventDefault();
    const q = input.value.trim();
    if (!q) return;
    msg.textContent = "";
    try {
      const r = await api(`binary/${id}/goto?q=${enc(q)}`);
      if (!r.href) { msg.textContent = `0x${r.address} is in no loaded section of this binary.`; return; }
      location.hash = r.call_before ? `${r.href}&call=${r.call_before}` : r.href;
    } catch (err) {
      msg.textContent = err.message;
    }
  };
  return form;
}

function depLine(dep) {
  const tags = [];
  if (dep.kind !== "needed") tags.push(h("span", { class: "tag" }, dep.kind));
  let where;
  if (dep.resolved_id != null) {
    where = h("span", { class: "where" }, binLink(dep.resolved_id, dep.resolved_path));
  } else if (dep.lookup === "api-set") {
    tags.push(h("span", { class: "tag", title: "Windows maps API sets to real DLLs when the program loads" }, "API set"));
  } else if (dep.lookup === "not-searched") {
    tags.push(h("span", { class: "tag" }, "not searched"));
  } else if (dep.resolved_path) {
    tags.push(h("span", { class: "tag" }, "found, not added"));
    where = h("span", { class: "where" }, dep.resolved_path);
  } else {
    tags.push(h("span", { class: "tag miss" }, "not found"));
  }
  return h("li", {}, h("span", { class: "lib" }, dep.library), h("span", {}, tags), where);
}

function binaryOverview(body, d) {
  const b = d.binary;
  // (A library added with its exports only, a system library: analysed
  // for functions on request, its own libraries not followed. Change 644.)
  if (!d.counts.functions_scanned && writable() && b.kind !== "executable") {
    const go = h("button", { type: "button" }, "Analyse its functions");
    const msg = h("span", { class: "note", role: "status" });
    go.addEventListener("click", async () => {
      go.disabled = true;
      msg.textContent = " Analysing… (a big library takes a while)";
      try {
        await send("POST", "binaries", { paths: [b.path], again: true, deps: false, embed: false });
        msg.textContent = " Done.";
        await reloadProject();
      } catch (err) {
        msg.textContent = " " + err.message;
        go.disabled = false;
      }
    });
    body.append(h("p", { class: "note" }, "Added with its exports only (a system library): no functions, strings or types were looked for. ", go, msg));
  }
  if ((d.capabilities || []).length) {
    body.append(h("h2", {}, "What it does"),
      h("p", { class: "note" }, "From the APIs its functions call, directly or through other functions (in any binary of the project)."),
      h("ul", { class: "caps" }, d.capabilities.map((c) => h("li", {},
        h("a", { href: `#/b/${b.id}/functions?tag=${enc(c.tag)}`, class: "tag strong", title: tagTitle(c.tag) }, c.tag),
        h("span", { class: "cap-text" }, tagTitle(c.tag)),
        h("span", { class: "cap-n" }, c.direct ? `${plural(c.direct, "function")} call ${c.apis.slice(0, 6).join(", ")}${c.apis.length > 6 ? ", …" : ""}`
          : c.apis_here ? `has ${plural(c.apis_here, "such API")}: ${c.apis.slice(0, 6).join(", ")}${c.apis.length > 6 ? ", …" : ""}`
          : `through other binaries (${c.apis.slice(0, 4).join(", ")})`)))));
  }
  const lang = d.lang && d.lang.languages ? d.lang : null;
  if (lang || (d.built_with || []).length || d.counts.functions_matched) {
    const facts = lang ? lang.facts.map(([k, v]) => [k, v]) : [];
    body.append(...[h("h2", {}, "Built with"),
      lang ? h("p", { class: "lede" }, lang.languages.join(", ")) : null,
      facts.length ? h("dl", { class: "meta" }, facts.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])) : null,
      d.counts.functions_matched ? h("p", { class: "note" }, `${plural(d.counts.functions_matched, "function")} without a symbol named after functions with the same code in other binaries of the project.`) : null,
    ].filter(Boolean));
    if ((d.built_with || []).length) {
      const list = h("ul", { class: "built" }, d.built_with.map((x) => h("li", {}, h("code", {}, x.name), " ", h("span", { class: "note" }, x.version))));
      body.append(d.built_with.length > 12
        ? h("details", {}, h("summary", {}, `${d.built_with.length} libraries (modules, crates)`), list)
        : list);
    }
  }
  // How it was built: what the binary records, then what is inferred.
  if ((d.build || []).length) {
    const rows = [...d.build].sort((x, y) => Number(y.certain) - Number(x.certain));
    body.append(h("h2", {}, "How it was built"),
      h("p", { class: "note" }, "Recorded: written in the binary or its debug information by the compiler or linker. Probable: inferred from the code and what it uses."),
      h("div", { class: "scroll" }, h("table", { class: "build" },
        h("thead", {}, h("tr", {}, h("th", {}, "What"), h("th", {}, ""), h("th", {}, "Value"), h("th", {}, "From"))),
        h("tbody", {}, rows.map((f) => h("tr", {},
          h("td", { class: "nowrap" }, f.what),
          h("td", {}, h("span", { class: "tag " + (f.certain ? "ok" : "miss"), title: f.certain ? "Recorded in the binary or its debug information" : "Inferred: probable, not certain" }, f.certain ? "recorded" : "probable")),
          h("td", { class: "build-v" }, f.value),
          h("td", { class: "note" }, f.source)))))));
  }
  const needs = h("div", {}, h("h2", {}, "Needs"),
    d.deps.length ? h("ul", { class: "deplist" }, d.deps.map(depLine)) : h("p", { class: "note" }, "No libraries."));
  const used = h("div", {}, h("h2", {}, "Used by"),
    d.used_by.length
      ? h("ul", { class: "deplist" }, d.used_by.map((u) => h("li", {},
          h("span", {}, binLink(u.id, u.name)), h("span", {}, u.dep_kind !== "needed" ? h("span", { class: "tag" }, u.dep_kind) : null))))
      : h("p", { class: "note" }, b.explicit ? "Nothing in the project loads this binary." : "Nothing in the project loads it any more."));
  body.append(h("div", { class: "cols" }, needs, used));

  if (d.import_sources.length) {
    const max = Math.max(...d.import_sources.map((x) => x.imports));
    body.append(h("h2", {}, "Imports by library"), h("ul", { class: "bars" }, d.import_sources.map((x) => {
      const ok = h("i"), bad = h("i", { class: "unres" });
      ok.style.width = `${(100 * x.resolved) / max}%`;
      bad.style.width = `${(100 * (x.imports - x.resolved)) / max}%`;
      const name = x.id != null ? binLink(x.id, x.name) : h("span", {}, x.name || "Not resolved");
      return h("li", { title: `${num(x.resolved)} of ${num(x.imports)} resolved` },
        h("span", { class: "bar-name" }, name), h("span", { class: "bar" }, ok, bad),
        h("span", { class: "bar-n" }, x.resolved === x.imports ? num(x.imports) : `${num(x.resolved)}/${num(x.imports)}`));
    })));
  }

  const meta = [
    ["SHA-256", b.sha256], ["Build ID", b.build_id], ["PDB", b.pdb_path], ["Interpreter", b.interpreter],
    ["Debug file", b.debug_file ? `${b.debug_file} (${b.debug_kind === "pdb" ? "PDB" : "DWARF"})` : b.debug_note],
    ["RPATH", b.rpath], ["RUNPATH", b.runpath], ["Entry point", hex(b.entry)], ["Image base", b.image_base ? hex(b.image_base) : null],
    ["Analysed", b.added_at],
    ["Analysis", lastRun((d.analysis_runs || [])[0])],
  ].filter(([, v]) => v);
  body.append(h("h2", {}, "Details"), h("dl", { class: "meta" }, meta.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])));
  // Its code signature: shown when it has one (or something about one).
  const sig = h("div", {});
  body.append(sig);
  api(`binary/${b.id}/signature`).then((r) => {
    const notes = (r.notes || []).filter((n) => n !== "not signed");
    if (!(r.signatures || []).length && !notes.length) return;
    const yes = (v, y, n) => v === true ? h("span", { class: "tag" }, y) : v === false ? h("span", { class: "tag miss" }, n) : h("span", { class: "tag" }, "not known");
    sig.append(h("h2", {}, "Code signature"),
      h("p", { class: "note" }, "Whether the bytes are the ones signed and the signer's signature holds, and who signed it, as embedded. Whether to trust the signer isn't decided here: check the certificate where the binary is meant to run."),
      ...(r.signatures || []).map((s) => {
        const c = s.signer;
        const rows = [
          ["Bytes", yes(s.intact, "unmodified", "modified since signed")],
          ["Signature", c || s.signature_valid != null ? yes(s.signature_valid, "valid", "invalid") : "none"],
          s.digest ? ["Digest", s.digest] : null,
          ...(s.facts || []).map(([k, v]) => [k.charAt(0).toUpperCase() + k.slice(1), v]),
          c ? ["Signed by", c.subject] : null,
          c ? ["Issuer", c.issuer] : null,
          c ? ["Valid", `${c.not_before} to ${c.not_after}`] : null,
          c ? ["Serial", h("code", {}, c.serial)] : null,
          c ? ["SHA-256", h("code", {}, c.sha256)] : null,
          s.timestamp ? ["Timestamp", s.timestamp] : s.signing_time ? ["Signed at", `${s.signing_time} (the signer's clock)`] : null,
          ...(s.chain || []).map((x) => ["Chain", x.subject]),
        ].filter(Boolean);
        return h("div", {}, h("h3", {}, s.kind),
          h("dl", { class: "meta" }, rows.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
          (s.notes || []).length ? h("ul", { class: "note" }, s.notes.map((n) => h("li", {}, n))) : null);
      }),
      ...notes.map((n) => h("p", { class: "note" }, n)));
  }).catch(() => {});
}

// Dependency tree, built from the project graph.
function depsTab(body, id) {
  const g = state.graph;
  const byBin = new Map();
  for (const e of g.edges) (byBin.get(e.source) || byBin.set(e.source, []).get(e.source)).push(e);
  const name = (bid) => state.byId.get(bid)?.name ?? `#${bid}`;
  let mode = "tree";

  function node(e, ancestors) {
    const li = h("li");
    const kind = e.kind !== "needed" ? h("span", { class: "kind" }, e.kind) : null;
    if (e.target == null) {
      const why = e.lookup === "api-set" ? "API set" : e.lookup === "not-searched" ? "not searched" : "not found";
      li.append(h("span", { class: "leaf" }, h("span", { class: "lib" }, e.library), kind, " ",
        h("span", { class: why === "not found" ? "tag miss" : "tag" }, why)));
      return li;
    }
    const kids = byBin.get(e.target) || [];
    const link = h("a", { href: `#/b/${e.target}`, class: "lib" }, e.library);
    if (ancestors.has(e.target)) {
      li.append(h("span", { class: "leaf" }, link, kind, h("span", { class: "cycle" }, "(loop back to an earlier library)")));
    } else if (!kids.length) {
      li.append(h("span", { class: "leaf" }, link, kind));
    } else {
      const det = h("details", {}, h("summary", {}, link, kind, h("span", { class: "kind" }, plural(kids.length, "dependency", "dependencies"))));
      let filled = false;
      det.addEventListener("toggle", () => {
        if (det.open && !filled) {
          filled = true;
          const next = new Set(ancestors); next.add(e.target);
          det.append(h("ul", {}, kids.map((k) => node(k, next))));
        }
      });
      li.append(det);
    }
    return li;
  }

  function loadOrder() {
    // Breadth-first, as the loader searches.
    const seenBins = new Set([id]), seenLibs = new Set(), out = [];
    const queue = [id];
    while (queue.length) {
      const cur = queue.shift();
      for (const e of byBin.get(cur) || []) {
        if (e.target != null) {
          if (!seenBins.has(e.target)) { seenBins.add(e.target); queue.push(e.target); out.push(e); }
        } else if (!seenLibs.has(e.library.toLowerCase())) { seenLibs.add(e.library.toLowerCase()); out.push(e); }
      }
    }
    return table(["Library", "Resolved to", "Needed by"], out.map((e) => h("tr", { class: e.target == null && e.lookup === "not-found" ? "unres" : null },
      h("td", { class: "code" }, e.library),
      h("td", { class: "prov" }, e.target != null ? binLink(e.target, name(e.target)) : e.lookup === "api-set" ? "API set" : "Not found"),
      h("td", {}, binLink(e.source, name(e.source))))));
  }

  const view = h("div");
  const roots = byBin.get(id) || [];
  function draw() {
    if (mode === "tree") {
      const tree = h("ul", { class: "tree" }, roots.map((e) => node(e, new Set([id]))));
      view.replaceChildren(roots.length ? tree : h("p", { class: "note" }, "This binary doesn't load any libraries."));
      for (const d of tree.querySelectorAll(":scope > li > details")) d.open = true;
    } else view.replaceChildren(loadOrder());
  }
  const treeBtn = h("button", { type: "button", "aria-pressed": "true" }, "Tree");
  const flatBtn = h("button", { type: "button", "aria-pressed": "false" }, "Load order");
  const expand = h("button", { type: "button" }, "Expand all");
  treeBtn.onclick = () => { mode = "tree"; treeBtn.setAttribute("aria-pressed", "true"); flatBtn.setAttribute("aria-pressed", "false"); expand.disabled = false; draw(); };
  flatBtn.onclick = () => { mode = "flat"; flatBtn.setAttribute("aria-pressed", "true"); treeBtn.setAttribute("aria-pressed", "false"); expand.disabled = true; draw(); };
  expand.onclick = () => {
    // Open level by level; each level is filled when it opens.
    for (let depth = 0; depth < 30; depth++) {
      const closed = [...view.querySelectorAll("details:not([open])")];
      if (!closed.length || view.querySelectorAll("li").length > 3000) break;
      closed.forEach((d) => { d.open = true; d.dispatchEvent(new Event("toggle")); });
    }
  };
  body.append(h("div", { class: "toolbar" }, treeBtn, flatBtn, expand), view);
  draw();
}

async function importsTab(body, id, params) {
  const list = await api(`binary/${id}/imports`);
  const pe = (state.byId.get(id)?.format || "").startsWith("pe");
  const apiSet = (i) => pe && /^(api|ext)-ms-/i.test(i.library || "");
  const q = h("input", { type: "search", placeholder: "Filter by symbol or library", value: params.get("q") || "", "aria-label": "Filter imports" });
  const only = h("input", { type: "checkbox", checked: params.get("unresolved") === "1" });
  const info = h("span", { class: "note" });
  const wrap = h("div");
  const draw = () => {
    const needle = q.value.trim().toLowerCase();
    const rows = list.filter((i) => (!only.checked || (i.symbol_id == null && !apiSet(i))) &&
      (!needle || [i.name, i.library, i.provider, i.demangled].some((v) => v && v.toLowerCase().includes(needle))));
    setHashQuiet(`#/b/${id}/imports` + (needle || only.checked ? "?" + new URLSearchParams({ ...(needle && { q: q.value.trim() }), ...(only.checked && { unresolved: "1" }) }) : ""));
    const shown = rows.slice(0, 2000);
    info.textContent = rows.length === list.length ? plural(list.length, "import") : `${num(rows.length)} of ${plural(list.length, "import")}`;
    if (rows.length > shown.length) info.textContent += `, showing the first ${num(shown.length)}`;
    wrap.replaceChildren(rows.length ? table(["Library", "Symbol", "Provided by", { label: "Address", num: true }, { label: "Calls", num: true }], shown.map((i) => {
      const flags = [i.weak ? h("span", { class: "tag" }, "weak") : null, i.delay ? h("span", { class: "tag" }, "delay-load") : null];
      const prov = i.symbol_id != null
        ? [binLink(i.provider_id, i.provider), i.forwarder ? h("span", { class: "sub" }, `forwarded: ${i.forwarder}`) : null,
           i.symbol !== i.name ? h("span", { class: "sub" }, `as ${i.symbol}`) : null]
        : apiSet(i) ? h("span", { class: "note", title: "Windows maps API sets to real DLLs when the program loads" }, "Windows, at load time (API set)")
        : i.weak ? "Not resolved (optional)" : "Not resolved";
      return h("tr", { class: i.symbol_id == null && !i.weak && !apiSet(i) ? "unres" : null },
        h("td", { class: "code" }, i.library || "–"),
        h("td", { class: "code" }, i.function_id != null && i.name ? fnLink(i.function_id, i.name) : i.name, i.version ? h("span", { class: "sub" }, `version ${i.version}`) : null,
          i.demangled ? h("span", { class: "sub" }, i.demangled) : null, " ", flags),
        h("td", { class: "prov" }, prov),
        h("td", { class: "addr num" }, i.address ? fnLink(i.function_id, i.address) : ""),
        h("td", { class: "num" }, callersButton(i.uses, 5, id, i)));
    })) : h("p", { class: "note" }, list.length ? "No import matches the filter." : "This binary imports nothing."));
  };
  q.addEventListener("input", debounce(draw, 120));
  only.addEventListener("change", draw);
  body.append(h("div", { class: "toolbar" }, q, h("label", {}, only, "Only unresolved"), h("span", { class: "grow" }), info), wrap);
  draw();
}

// Where a binary calls one of its imports (found in the binary itself,
// whether or not the library is in the project): each calling function
// with its call sites.
function callersRow(cols, binaryId, imp) {
  const cell = h("td", { colspan: cols }, h("span", { class: "note" }, "Loading…"));
  api(`import_callers?name=${enc(imp.name)}&binary=${binaryId}`).then((r) => {
    const mine = (r.imports || []).filter((x) => x.import === imp.name &&
      (!x.library || !imp.library || x.library.toLowerCase() === imp.library.toLowerCase()));
    const callers = mine.flatMap((x) => x.callers);
    cell.replaceChildren(callers.length
      ? h("span", {}, "Called from ", callers.map((c, k) => [k ? ", " : "", fnLink(c.function_id, c.function),
          h("span", { class: "note" }, ` (${c.sites.length === 1 ? "at " + c.sites[0] : plural(c.sites.length, "call site")}${c.tail_jump ? ", a jump" : ""})`)]),
          r.truncated ? h("span", { class: "note" }, " (only the first 5,000 call sites)") : null)
      : h("span", { class: "note" }, "No call to it was found in this binary's code."));
  }).catch((err) => cell.replaceChildren(errorBox(err)));
  return h("tr", { class: "detail" }, cell);
}

function callersButton(n, cols, binaryId, imp) {
  if (!n) return h("span", { class: "note" }, "0");
  const btn = h("button", { type: "button", class: "linkish", "aria-expanded": "false", title: "Where this binary calls it" }, num(n));
  btn.addEventListener("click", () => {
    const tr = btn.closest("tr");
    if (btn.getAttribute("aria-expanded") === "true") {
      tr.nextElementSibling?.remove();
      btn.setAttribute("aria-expanded", "false");
    } else {
      tr.after(callersRow(cols, binaryId, imp));
      btn.setAttribute("aria-expanded", "true");
    }
  });
  return btn;
}

function usersRow(cols, symbolId) {
  const cell = h("td", { colspan: cols }, h("span", { class: "note" }, "Loading…"));
  api(`users/${symbolId}`).then((r) => {
    cell.replaceChildren(r.users.length
      ? h("span", {}, "Imported by ", r.users.map((u, i) => [i ? ", " : "", binLink(u.binary_id, u.binary),
          u.version ? h("span", { class: "note" }, ` (${u.version})`) : null]))
      : h("span", { class: "note" }, "Nothing in the project imports it."));
  }).catch((err) => cell.replaceChildren(errorBox(err)));
  return h("tr", { class: "detail" }, cell);
}

function usersButton(n, cols, symbolId) {
  if (!n) return h("span", { class: "note" }, "0");
  const btn = h("button", { type: "button", class: "linkish", "aria-expanded": "false" }, num(n));
  btn.addEventListener("click", () => {
    const tr = btn.closest("tr");
    if (btn.getAttribute("aria-expanded") === "true") {
      tr.nextElementSibling?.remove();
      btn.setAttribute("aria-expanded", "false");
    } else {
      tr.after(usersRow(cols, symbolId));
      btn.setAttribute("aria-expanded", "true");
    }
  });
  return btn;
}

async function pagedSearch(body, opts) {
  // opts: { placeholder, initial, offset, fetch(q, offset), header(rows), row(r), empty, hash(q, offset),
  //         controls: extra elements for the toolbar (selects and checkboxes reload the list) }
  const LIMIT = 200;
  const q = h("input", { type: "search", placeholder: opts.placeholder, value: opts.initial || "", "aria-label": opts.placeholder });
  const pagerSlot = h("div");
  const wrap = h("div");
  let seq = 0;
  async function load(offset) {
    const mine = ++seq;
    const text = q.value.trim();
    setHashQuiet(opts.hash(text, offset));
    let res;
    try { res = await opts.fetch(text, offset, LIMIT); } catch (err) { wrap.replaceChildren(errorBox(err)); return; }
    if (mine !== seq) return;
    pagerSlot.replaceChildren(pager(res.total, res.offset, LIMIT, load));
    wrap.replaceChildren(res.rows.length ? table(opts.header(res.rows), res.rows.map(opts.row)) : h("p", { class: "note" }, opts.empty(text)));
  }
  q.addEventListener("input", debounce(() => load(0), 250));
  for (const c of opts.controls || []) {
    for (const el of c.matches("select, input") ? [c] : c.querySelectorAll("select, input")) el.addEventListener("change", () => load(0));
  }
  body.append(h("div", { class: "toolbar" }, q, opts.controls || [], h("span", { class: "grow" }), pagerSlot), wrap);
  await load(opts.offset || 0);
}

async function exportsTab(body, id, params) {
  await pagedSearch(body, {
    placeholder: "Search exports (substring, or * and ? wildcards)",
    initial: params.get("q"), offset: Number(params.get("offset")) || 0,
    fetch: (q, offset, limit) => api(`binary/${id}/exports?q=${enc(q)}&offset=${offset}&limit=${limit}`),
    hash: (q, offset) => `#/b/${id}/exports` + (q || offset ? "?" + new URLSearchParams({ ...(q && { q }), ...(offset && { offset }) }) : ""),
    header: (rows) => [{ label: "Address", num: true }, ...(rows.some((r) => r.ordinal != null) ? [{ label: "Ordinal", num: true }] : []),
      "Symbol", "Kind", { label: "Used by", num: true }],
    row: (r) => {
      const cols = r.ordinal != null ? 5 : 4;
      return h("tr", {},
        h("td", { class: "addr num" }, r.forwarder ? "" : r.address),
        r.ordinal != null ? h("td", { class: "num" }, r.ordinal) : null,
        h("td", { class: "code" }, fnLink(r.function_id, r.name), r.version ? h("span", { class: "sub" }, `version ${r.version}`) : null,
          r.demangled ? h("span", { class: "sub" }, r.demangled) : null,
          r.forwarder ? h("span", { class: "sub" }, `forwarded to ${r.forwarder}`) : null),
        h("td", {}, r.kind, r.binding !== "global" ? h("span", { class: "sub" }, r.binding) : null),
        h("td", { class: "num" }, usersButton(r.users, cols, r.id)));
    },
    empty: (q) => (q ? "No export matches." : "This binary exports nothing."),
  });
}

async function sectionsTab(body, id) {
  const rows = await api(`binary/${id}/sections`);
  body.append(rows.length ? table([{ label: "#", num: true }, "Name", { label: "Address", num: true }, { label: "Size", num: true }, { label: "File offset", num: true }, "Flags"],
    rows.map((r) => h("tr", {},
      h("td", { class: "num" }, r.idx),
      h("td", { class: "code" }, r.flags.includes("ALLOC") ? h("a", { href: `#/b/${id}/data?at=${r.vma}`, title: "Show its data" }, r.name) : r.name),
      h("td", { class: "addr num" }, r.vma),
      h("td", { class: "num", title: `${num(r.size)} bytes` }, size(r.size)), h("td", { class: "addr num" }, r.file_offset),
      h("td", {}, r.flags))))
    : h("p", { class: "note" }, "No sections."));
}

function stringRow(r, withBinary) {
  return h("tr", {},
    withBinary ? h("td", {}, binLink(r.binary_id, r.binary)) : null,
    h("td", { class: "addr num" },
      r.address != null && r.origin !== "built by code" && r.binary_id != null
        ? h("a", { href: `#/b/${r.binary_id}/data?at=${r.address}`, title: "Show it in the data" }, r.address)
        : (r.address ?? "–"),
      h("span", { class: "sub" }, r.file_offset != null ? `file ${r.file_offset}` : "")),
    h("td", {}, r.encoding, h("span", { class: "sub" }, r.origin)),
    h("td", {}, h("span", { class: "str" }, r.text), stringRefs(r)));
}

// Where a string is used (or, for one the code builds, the instructions
// that write it): links to the instruction in its function.
function stringRefs(r) {
  const refs = r.refs || [];
  const what = r.origin === "built by code" ? "Written by" : "Used by";
  if (!refs.length) return r.xrefs ? h("span", { class: "sub" }, `${what} ${r.xrefs}`) : null;
  return h("span", { class: "sub refs" }, `${what} `, refs.map((x, i) => [i ? ", " : "",
    x.function != null
      ? h("a", { href: `#/f/${x.function}?at=${x.address}`, title: `0x${x.address}` }, x.label + (x.offset ? `+0x${x.offset.toString(16)}` : ""))
      : h("span", { title: x.data ? "a pointer in data" : "" }, `0x${x.address}` + (x.data ? " (data)" : ""))]));
}

// ---------------------------------------------------------------------------
// Data: the loaded sections, raw and parsed
// ---------------------------------------------------------------------------

// Where a target or a reference goes: the function, or the data.
function dataHref(id, x, addrKey) {
  if (x.function_id != null) return `#/f/${x.function_id}?at=${x[addrKey]}`;
  return `#/b/${id}/data?at=${x[addrKey]}`;
}

function dataRow(id, r, at) {
  const out = [];
  for (const l of r.labels || []) {
    out.push(h("tr", { class: "data-label" }, h("td", { colspan: 4 }, l)));
  }
  const inside = at != null && BigInt(`0x${r.address}`) <= at && at < BigInt(`0x${r.address}`) + BigInt(r.size);
  const what = [];
  if (r.kind === "raw") what.push(h("span", { class: "str" }, r.text));
  else {
    what.push(h("span", { class: "data-kind" }, r.kind));
    if (r.value) what.push(" ", h("span", { class: r.kind === "string" ? "str" : null }, r.value));
  }
  for (const t of r.targets || []) {
    what.push(h("span", { class: "sub" }, "→ ", h("a", { href: dataHref(id, t, "address"), title: `0x${t.address} (${t.kind})` }, t.label)));
  }
  const refs = (r.refs || []).map((x, i) => [i ? ", " : "",
    h("a", { href: dataHref(id, x, "from"), title: `0x${x.from}` + (x.kind !== "code" ? ` (${x.kind})` : "") },
      x.label ?? `0x${x.from}`)]);
  if (r.more_refs) refs.push(` and ${num(r.more_refs)} more`);
  out.push(h("tr", { class: inside ? "data-at" : null, "data-addr": r.address },
    h("td", { class: "addr num" }, r.address, r.size > 16 ? h("span", { class: "sub" }, `${num(r.size)} bytes`) : null),
    h("td", { class: "code data-bytes" }, r.bytes ?? ""),
    h("td", {}, what),
    h("td", {}, refs.length ? h("span", { class: "sub refs" }, refs) : null)));
  return out;
}

async function dataTab(body, id, params) {
  const at = params.get("at"), section = params.get("section");
  const overlayType = params.get("type") || "", overlayCount = params.get("count") || "";
  const info = await api(`binary/${id}/data`);
  const sections = info.sections;
  // Go to an address, or to a section, with optional manual struct overlay.
  const go = h("form", { class: "data-go" });
  const input = h("input", { type: "search", placeholder: "Address (hexadecimal)", "aria-label": "Address", value: at || "" });
  const tyInput = h("input", { type: "search", placeholder: "Struct type (optional, e.g. Foo or Foo[4])", "aria-label": "Overlay struct type", value: overlayType });
  const pick = h("select", { "aria-label": "Section" },
    h("option", { value: "" }, "Section…"),
    sections.map((s) => h("option", { value: s.address }, `${s.name}  (${s.address}, ${size(s.size)})`)));
  pick.onchange = () => { if (pick.value) location.hash = `#/b/${id}/data?at=${pick.value}`; };
  go.onsubmit = (ev) => {
    ev.preventDefault();
    const v = input.value.trim().replace(/^0x/i, "");
    const t = tyInput.value.trim();
    if (v) {
      const qs = new URLSearchParams({ at: v, ...(t && { type: t }) });
      location.hash = `#/b/${id}/data?${qs}`;
    }
  };
  go.append(input, tyInput, h("button", { type: "submit" }, "Go"), pick);
  body.append(go);
  if (!at && !section) {
    body.append(h("p", { class: "note" }, "The sections loaded into memory. Pick one, or go to an address: each row is a pointer, an import slot, a string, an entry of a table the format defines, or bytes, with the names that start there and what refers to it."),
      table(["Section", { label: "Address", num: true }, { label: "Size", num: true }, "Flags"],
        sections.map((s) => h("tr", {},
          h("td", { class: "code" }, h("a", { href: `#/b/${id}/data?at=${s.address}` }, s.name)),
          h("td", { class: "addr num" }, s.address),
          h("td", { class: "num", title: `${num(s.size)} bytes` }, size(s.size)),
          h("td", {}, s.flags, s.contents ? null : h("span", { class: "sub" }, "not in the file: zero when loaded"))))));
    return;
  }
  const q = at ? `at=${enc(at)}` : `section=${enc(section)}`;
  let d;
  try {
    d = await api(`binary/${id}/data?${q}&rows=200`);
  } catch (err) {
    body.append(errorBox(err));
    return;
  }
  const target = at ? BigInt(`0x${at.replace(/^0x/i, "")}`) : null;
  // A global whose debug information gives it a struct type (or a struct type
  // chosen by hand): the type laid over its bytes, field by field.
  if (at) {
    let g = null;
    let gErr = null;
    try {
      const gq = new URLSearchParams({ at, ...(overlayType && { type: overlayType }), ...(overlayCount && { count: overlayCount }) });
      g = await api(`binary/${id}/global?${gq}`);
    } catch (err) {
      if (overlayType) gErr = err.message;
    }
    if (gErr) {
      body.append(h("p", { class: "note" }, `Overlay ${overlayType}: ${gErr}`));
    } else if (g && g.fields && g.fields.length) {
      const baseType = g.type.replace(/\[.*\]$/, "").replace(/^(const |volatile |struct |union |class )+/, "");
      body.append(h("h2", {}, h("code", {}, g.name), " as ",
          h("a", { href: `#/b/${id}/t/${encodeURIComponent(baseType)}` }, g.type)),
        g.in_file ? "" : h("p", { class: "note" }, "Its bytes aren't in the file (zero when loaded)."),
        table([{ label: "Offset", num: true }, "Field", "Type", "Value", "Bytes"], g.fields.map((f) => h("tr", {},
          h("td", { class: "num" }, f.bit_size == null ? String(f.offset) : `${f.offset}:${f.bit_offset}`),
          h("td", { class: "code" }, h("a", { href: `#/b/${id}/data?at=${f.address}` }, f.name)),
          h("td", { class: "code" }, f.type),
          h("td", { class: "code" }, f.value ?? ""),
          h("td", { class: "code sub" }, f.bytes ?? "")))));
    }
  }
  const tbody = h("tbody", {});
  for (const r of d.rows) tbody.append(...dataRow(id, r, target));
  const head = h("tr", {}, ["Address", "Bytes", "What", "Used by"].map((c) => h("th", { scope: "col" }, c)));
  // Hexcopy export helpers: copy visible bytes as C array, Python bytes, Rust slice, or YARA hex.
  const copyBar = h("span", { style: "margin-left:10px;display:inline-flex;gap:4px;align-items:center;" });
  const collectBytes = () => {
    const out = [];
    for (const r of d.rows) {
      if (!r.bytes) continue;
      for (const tok of String(r.bytes).trim().split(/\s+/)) {
        if (/^[0-9a-fA-F]{2}$/.test(tok)) out.push(tok.toLowerCase());
      }
      if (out.length >= 256) break;
    }
    return out;
  };
  const makeCopyBtn = (label, fmt) => {
    const btn = h("button", { type: "button", class: "button", style: "padding:1px 6px;font-size:11px;" }, label);
    btn.onclick = async () => {
      const bs = collectBytes();
      if (!bs.length) return;
      const text = fmt(bs);
      try { await navigator.clipboard.writeText(text); btn.textContent = "Copied!"; setTimeout(() => { btn.textContent = label; }, 1200); } catch {}
    };
    return btn;
  };
  copyBar.append(
    makeCopyBtn("Copy C", (bs) => `const uint8_t data[${bs.length}] = { ${bs.map((b) => "0x" + b).join(", ")} };`),
    makeCopyBtn("Copy Py", (bs) => `data = b"${bs.map((b) => "\\x" + b).join("")}"`),
    makeCopyBtn("Copy Rust", (bs) => `const DATA: &[u8] = &[${bs.map((b) => "0x" + b).join(", ")}];`),
    makeCopyBtn("Copy YARA", (bs) => `{ ${bs.join(" ")} }`),
  );
  body.append(h("p", { class: "note" },
      `Section ${d.section} (${d.section_address}, ${size(d.section_size)})`,
      d.code ? ": code; its functions are easier to read in their own view." : "",
      " ", h("a", { href: `#/b/${id}/data?at=${d.section_address}` }, "Its start"),
      copyBar),
    h("div", { class: "table-wrap" }, h("table", { class: "data" }, h("thead", {}, head), tbody)));
  let next = d.next;
  const more = h("button", { type: "button" }, "More");
  more.hidden = !next;
  more.onclick = async () => {
    more.disabled = true;
    try {
      const m = await api(`binary/${id}/data?at=${next}&rows=200`);
      for (const r of m.rows) tbody.append(...dataRow(id, r, target));
      next = m.next;
      more.hidden = !next;
    } catch (err) {
      body.append(errorBox(err));
    }
    more.disabled = false;
  };
  body.append(h("div", { class: "pager" }, more));
  const hit = tbody.querySelector("tr.data-at");
  if (hit) hit.scrollIntoView({ block: "center" });
}

// Text a scan of a code section found inside a function's code (its bytes
// read as text): left out unless ticked.
function stringControls(params) {
  const code = h("input", { type: "checkbox", checked: params.get("in_code") === "1" });
  const query = () => (code.checked ? { in_code: "1" } : {});
  return { query, controls: [h("label", { title: "Text found inside functions' machine code (its bytes read as text, such as WVSUAVAWATAUH for a row of pushes)" }, code, "Inside code")] };
}

async function stringsTab(body, id, params) {
  const c = stringControls(params);
  await pagedSearch(body, {
    placeholder: "Search strings (substring, or * and ? wildcards)",
    initial: params.get("q"), offset: Number(params.get("offset")) || 0, controls: c.controls,
    fetch: (q, offset, limit) => api(`binary/${id}/strings?` + new URLSearchParams({ q, offset, limit, ...c.query() })),
    hash: (q, offset) => `#/b/${id}/strings` + (q || offset ? "?" + new URLSearchParams({ ...(q && { q }), ...(offset && { offset }) }) : ""),
    header: () => [{ label: "Address", num: true }, "Encoding", "Text"],
    row: (r) => stringRow(r, false),
    empty: (q) => (q ? "No string matches." : "No strings were stored for this binary."),
  });
}

// ---------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------

function fnLink(id, text) {
  return id == null ? text : h("a", { href: `#/f/${id}` }, text);
}

const SOURCE_LABELS = {
  symbol: "symbol", debug: "debug file", export: "export", entry: "entry point", unwind: "unwind data",
  "function-starts": "function starts", call: "call target", stub: "import stub", vtable: "vtable",
  metadata: "language metadata",
};

// What functions do: behaviour tags, from the APIs they call.
const TAGS = {
  network: "Opens network connections, sends and receives data",
  "network-server": "Accepts network connections",
  dns: "Looks up host names",
  http: "Makes HTTP requests",
  tls: "Uses TLS (SSL)",
  "file-read": "Opens and reads files",
  "file-write": "Writes, creates, moves or changes files and folders",
  "file-delete": "Deletes files and folders",
  "file-enumerate": "Lists folders and drives",
  "registry-read": "Reads the Windows registry",
  "registry-write": "Changes the Windows registry",
  "process-create": "Starts programs",
  shell: "Runs shell commands",
  "process-inject": "Writes into other processes or starts threads in them",
  "process-enumerate": "Lists or opens other processes",
  "process-kill": "Ends processes",
  thread: "Starts threads",
  "dynamic-load": "Loads libraries and looks up functions at run time",
  "memory-exec": "Allocates or changes the protection of memory pages",
  crypto: "Encrypts, hashes or makes random numbers",
  checksum: "Computes checksums (CRC)",
  encoding: "Encodes or decodes data (base64)",
  compression: "Compresses or decompresses data",
  "anti-debug": "Checks for or hinders a debugger",
  privileges: "Changes privileges or the user it runs as",
  service: "Manages services or runs as one",
  "input-capture": "Reads the keyboard or hooks input",
  "screen-capture": "Copies what is on the screen",
  clipboard: "Uses the clipboard",
  environment: "Reads or changes environment variables",
  "system-info": "Reads the computer's and user's names and system version",
  ipc: "Talks to other processes (pipes, shared memory)",
  gui: "Shows windows and dialogs",
  com: "Uses COM objects",
};
const tagTitle = (t) => TAGS[t] || t;
const sourceText = (s) => String(s || "").split(",").filter(Boolean).map((x) => SOURCE_LABELS[x] || x).join(", ");
const importText = (lib, name) => (name ? (lib ? `${lib}!${name}` : name) : null);

function sizeCell(r) {
  return r.size_known === 1 ? h("td", { class: "num", title: `${num(r.size)} bytes` }, num(r.size))
    : r.size_known === 2 ? h("td", { class: "num", title: `${num(r.size)} bytes, measured by following the code` }, num(r.size))
    : h("td", { class: "num est", title: "Estimated: up to the next function, without padding" }, `≈ ${num(r.size)}`);
}

function functionRow(r, withBinary) {
  const imp = importText(r.import_library, r.import_name);
  return h("tr", {},
    withBinary ? h("td", {}, binLink(r.binary_id, r.binary)) : null,
    h("td", { class: "addr num" }, r.address),
    h("td", { class: "code" }, h("a", { href: `#/f/${r.id}` }, r.demangled || r.label),
      r.exported ? [" ", h("span", { class: "tag" }, "exported")] : null,
      r.demangled ? h("span", { class: "sub mono" }, r.label) : null,
      r.user_name ? h("span", { class: "sub mono", title: "The name given in this project" }, `renamed; symbol: ${r.symbol_demangled || r.name || "none"}`) : null,
      r.matched_name && !r.user_name ? h("span", { class: "sub", title: "No symbol: named after a function with the same code" }, r.matched_binary ? `same code as in ${r.matched_binary}` : "library code") : null,
      r.tags_direct ? h("span", { class: "sub tags" }, r.tags_direct.split(",").map((t) => h("span", { class: "tag", title: tagTitle(t) }, t))) : null,
      imp ? h("span", { class: "sub" }, `Import stub for ${imp}`) : null,
      r.source_file ? h("span", { class: "sub", title: r.source_file }, `${baseName(r.source_file)}:${r.source_line}`) : null),
    sizeCell(r),
    h("td", { class: "found" }, sourceText(r.sources)),
    h("td", { class: "num" }, r.calls ? num(r.calls) : h("span", { class: "note" }, "0")),
    h("td", { class: "num" }, r.callers ? num(r.callers) : h("span", { class: "note" }, "0")));
}

const FUNCTION_HEADER = (withBinary) => [...(withBinary ? ["Binary"] : []), { label: "Address", num: true }, "Function",
  { label: "Size", num: true }, "Found by", { label: "Calls", num: true }, { label: "Called by", num: true }];

function functionControls(params) {
  let savedSort = "address";
  try { savedSort = localStorage.getItem("rsobjdump-fn-sort") || "address"; } catch { /* storage unavailable */ }
  const curSort = params.get("sort") || savedSort;
  const sort = h("select", { "aria-label": "Sort functions" },
    [["address", "By address"], ["name", "By name"], ["size", "Largest first"], ["callers", "Most called first"], ["calls", "Most calls first"]]
      .map(([v, t]) => h("option", { value: v, selected: curSort === v }, t)));
  sort.addEventListener("change", () => {
    try { localStorage.setItem("rsobjdump-fn-sort", sort.value); } catch { /* storage unavailable */ }
  });
  const stubs = h("input", { type: "checkbox", checked: params.get("stubs") !== "0" });
  const tag = h("select", { "aria-label": "Only functions that do this" },
    h("option", { value: "" }, "Doing anything"),
    Object.keys(TAGS).map((t) => h("option", { value: t, selected: params.get("tag") === t, title: TAGS[t] }, t)));
  const query = () => ({ ...(sort.value !== "address" && { sort: sort.value }), ...(!stubs.checked && { stubs: "0" }),
    ...(tag.value && { tag: tag.value }) });
  return { sort, stubs, tag, query, controls: [sort, tag, h("label", {}, stubs, "Import stubs")] };
}

const hashFor = (base, q, offset, extra) => {
  const p = new URLSearchParams({ ...(q && { q }), ...(offset && { offset }), ...extra });
  return base + (String(p) ? "?" + p : "");
};

async function functionsTab(body, d, params) {
  const id = d.binary.id;
  if (!d.counts.functions_scanned) {
    body.append(h("p", { class: "note" }, "Functions weren't looked for when this binary was added. Add it again with ",
      h("code", {}, "kire db PROJECT add FILE"), " to find them (unchanged files are quick to add)."));
    return;
  }
  const c = functionControls(params);
  await pagedSearch(body, {
    placeholder: "Search functions by name or address",
    initial: params.get("q"), offset: Number(params.get("offset")) || 0, controls: c.controls,
    fetch: (q, offset, limit) => api(`binary/${id}/functions?` + new URLSearchParams({ q, offset, limit, ...c.query() })),
    hash: (q, offset) => hashFor(`#/b/${id}/functions`, q, offset, c.query()),
    header: () => FUNCTION_HEADER(false),
    row: (r) => functionRow(r, false),
    empty: (q) => (q ? "No function matches." : "No functions were found in this binary."),
  });
}

async function renderFunctions(page, params) {
  title("Functions");
  const c = state.project.counts;
  page.append(h("h1", {}, "Functions"),
    h("p", { class: "lede" }, "Functions found in every binary of the project: from symbols and exports, the entry point, unwind data, import stubs, and the targets of calls. Search by name or address."));
  if (c.functions_missing) {
    page.append(h("p", { class: "note" }, `${plural(c.functions_missing, "binary", "binaries")} were added before functions were stored, so their functions are missing. Add them again to find them.`));
  }
  const fc = functionControls(params);
  await pagedSearch(page, {
    placeholder: "Search all functions (substring, or * and ? wildcards)",
    initial: params.get("q"), offset: Number(params.get("offset")) || 0, controls: fc.controls,
    fetch: (q, offset, limit) => api("functions?" + new URLSearchParams({ q, offset, limit, ...fc.query() })),
    hash: (q, offset) => hashFor("#/functions", q, offset, fc.query()),
    header: () => FUNCTION_HEADER(true),
    row: (r) => functionRow(r, true),
    empty: (q) => (q ? "No function matches." : "No functions are stored. Functions are skipped when binaries are added with --no-functions."),
  });
}

function fnRefLink(f, here, call = false) {
  let binLabel = f.binary;
  if (f.binary_id !== here && state.binaries) {
    const dup = state.binaries.filter((b) => b.name === f.binary).length > 1;
    if (dup) {
      const meta = state.binaries.find((b) => b.id === f.binary_id);
      if (meta && meta.arch) binLabel = `${f.binary} (${meta.arch})`;
    }
  }
  const text = f.binary_id === here ? f.label : `${binLabel}!${f.label}`;
  return h("a", { href: `#/f/${f.id}`, title: `${binLabel} at 0x${f.address}`, "data-call": call ? f.label : null }, text);
}

// What calls take: each `[data-call]` name in `root` gets its prototype
// (the project's headers, declarations, debug information or the library
// table) shown on pointing at it.
const protoCache = new Map(); // binary -> Map(name -> prototype or null)
function protoTips(root, binary) {
  const els = [...root.querySelectorAll("[data-call]:not([data-tip])")];
  if (!els.length) return;
  if (!protoCache.has(binary)) protoCache.set(binary, new Map());
  const cache = protoCache.get(binary);
  const apply = () => {
    for (const e of els) {
      const p = cache.get(e.dataset.call);
      if (p === undefined) continue;
      e.dataset.tip = p ? "1" : "0";
      if (!p) continue;
      e.classList.add("has-proto");
      const where = p.file ? `${p.file}:${p.line}` : p.from === "library" ? "the C library's (built in)" : p.from === "dwarf" || p.from === "pdb" ? "debug information" : "the project's declarations";
      e.title = `${p.decl}\n${where}`;
    }
  };
  const want = [...new Set(els.map((e) => e.dataset.call))].filter((n) => !cache.has(n)).slice(0, 300);
  if (!want.length) { apply(); return; }
  api(`binary/${binary}/protos?names=${enc(want.join(","))}`).then((r) => {
    for (const n of want) cache.set(n, r[n] || null);
    apply();
  }).catch(() => {});
}

function partial(shown, total) {
  return shown < total ? h("p", { class: "note" }, `Showing the first ${num(shown)} call sites. Use the SQL view (the calls table) for all of them.`) : null;
}

// Group call sites by what they reach, so a callee called five times is one row.
function groupBy(list, key) {
  const m = new Map();
  for (const x of list) {
    const k = key(x);
    if (!m.has(k)) m.set(k, { first: x, sites: [], tail: true });
    const g = m.get(k);
    g.sites.push(x.site);
    g.tail = g.tail && x.tail;
  }
  return [...m.values()];
}

function sitesCell(g) {
  const shown = g.sites.slice(0, 3).map((s) => "0x" + s).join(", ") + (g.sites.length > 3 ? ", …" : "");
  return h("td", { class: "addr", title: g.sites.map((s) => "0x" + s).join("\n") }, shown);
}

function callsTable(calls, here) {
  const groups = groupBy(calls, (c) => (c.function ? "f" + c.function.id : c.import ? ("i" + c.import + (c.remote ? ":" + c.remote.id : "")) : "t" + c.target));
  return table(["Calls", { label: "Times", num: true }, "Resolves to", "At"], groups.map((g) => {
    const c = g.first;
    const what = c.function ? fnRefLink(c.function, here)
      : c.import ? h("span", {}, c.import)
      : h("span", { class: "note" }, `0x${c.target} (not a known function)`);
    let where = null, unres = false;
    if (c.import) {
      if (c.remote) where = fnRefLink(c.remote, here);
      else if (c.provider) where = [binLink(c.provider.id, c.provider.name), h("span", { class: "sub" }, "Its functions are not stored")];
      else { where = "Not resolved"; unres = true; }
    }
    return h("tr", { class: unres ? "unres" : null },
      h("td", { class: "code" }, what, g.tail ? [" ", h("span", { class: "tag", title: "A jump to the function at the end of this one" }, "tail call")] : null),
      h("td", { class: "num" }, num(g.sites.length)),
      h("td", { class: "code prov" }, where),
      sitesCell(g));
  }));
}

function callersTable(callers, here) {
  const groups = groupBy(callers, (c) => c.function.id);
  const via = callers.some((c) => c.via);
  return table(["Called by", { label: "Times", num: true }, ...(via ? ["Through"] : []), "At"], groups.map((g) => {
    const c = g.first;
    return h("tr", {},
      h("td", { class: "code" }, fnRefLink(c.function, here), g.tail ? [" ", h("span", { class: "tag" }, "tail call")] : null),
      h("td", { class: "num" }, num(g.sites.length)),
      via ? h("td", { class: "code" }, c.via ? `import of ${c.via}` : h("span", { class: "note" }, "direct call")) : null,
      sitesCell(g));
  }));
}

// Where a function's address is taken (or the addresses a function takes).
function refsTable(refs, here, head) {
  const groups = groupBy(refs, (r) => (r.function ? "f" + r.function.id : "d"));
  return table([head, { label: "Times", num: true }, "At"], groups.map((g) => h("tr", {},
    h("td", { class: "code" }, g.first.function ? fnRefLink(g.first.function, here) : h("span", { class: "note" }, "stored in data")),
    h("td", { class: "num" }, num(g.sites.length)),
    sitesCell(g))));
}

function vcallsTable(vcalls, here, head) {
  const groups = groupBy(vcalls, (v) => `${v.function.id}:${v.via || ""}`);
  return table([head, { label: "Times", num: true }, "Via", "At"], groups.map((g) => {
    const v = g.first;
    return h("tr", {},
      h("td", { class: "code" }, fnRefLink(v.function, here), g.tail ? [" ", h("span", { class: "tag" }, "tail call")] : null),
      h("td", { class: "num" }, num(g.sites.length)),
      h("td", { class: "code" }, v.via || h("span", { class: "note" }, "virtual")),
      sitesCell(g));
  }));
}

function syntaxPref(format) {
  let saved = null;
  try { saved = localStorage.getItem("rsobjdump-syntax"); } catch { /* storage unavailable */ }
  return saved === "intel" || saved === "att" ? saved : String(format).startsWith("pe") ? "intel" : "att";
}

async function renderFunction(page, fid, params, seq) {
  const d = await api(`function/${fid}`);
  const f = d.function;
  title(`${f.label} · ${f.binary}`);
  // The link says which binary and where: `#/b/23/f/119a` (the
  // project-wide `#/f/ID` still works, and becomes this).
  if (location.hash.startsWith("#/f/") && seq === renderSeq) {
    const q = location.hash.indexOf("?");
    history.replaceState(null, "", `#/b/${f.binary_id}/f/${f.address}` + (q >= 0 ? location.hash.slice(q) : ""));
  }
  markSidebar(f.binary_id);
  const h1 = h("h1", { class: "fn-name" }, f.demangled || f.label);
  const titleRow = h("div", { class: "title-row" }, h1);
  const fnJar = jarNameFromPath(f.path);
  const fnSubParts = jarPackageFromPath(f.path);
  const fnPkg = isApkName(fnJar) ? fnSubParts.join("/") : fnSubParts.join(".");
  const crumbParts = [];
  if (fnJar) crumbParts.push(fnJar, " › ");
  if (fnPkg) crumbParts.push(fnPkg, " › ");
  crumbParts.push(binLink(f.binary_id, f.binary), " › ", h("a", { href: `#/b/${f.binary_id}/functions` }, "Functions"));
  page.append(h("p", { class: "crumbs" }, ...crumbParts), titleRow);
  if (f.demangled) page.append(h("p", { class: "path" }, f.label));
  if (f.user_name) {
    const sym = f.symbol_demangled || f.name;
    page.append(h("p", { class: "path" }, ...(sym ? ["Renamed in this project; the symbol is ", h("code", {}, sym), "."] : ["Named in this project (it has no symbol)."])));
  }
  if (d.prototype) page.append(h("p", { class: "path" }, "Prototype given in this project: ", h("code", {}, d.prototype)));
  titleRow.append(functionTools(d, fid, h1, titleRow));
  if (f.matched_name && !f.user_name) {
    page.append(f.matched_from
      ? h("p", { class: "path" }, "No symbol: named after the function with the same code in ",
        binLink(f.matched_from, f.matched_binary), ".")
      : h("p", { class: "path" }, "No symbol: named after library code with the same code (the signature sets that come with Kire)."));
  }
  const imp = importText(f.import_library, f.import_name);
  const facts = [];
  if (fnJar) facts.push([isApkName(fnJar) ? "APK" : "JAR", fnJar]);
  if (fnPkg) facts.push([isApkName(fnJar) ? "In APK" : "Package", fnPkg]);
  facts.push(
    ["Address", "0x" + f.address], ["Size", f.size_known ? `${num(f.size)} bytes` : `About ${num(f.size)} bytes`],
    ["Section", f.section], ["Found by", sourceText(f.sources)],
    ["Calls", num(d.calls_total)], ["Called by", num(d.callers_total)],
  );
  if (f.source_file) facts.splice(3, 0, ["Source", h("span", { title: f.source_file }, `${baseName(f.source_file)}:${f.source_line}`)]);
  // (What ran of it, from the coverage kept: `db coverage`.)
  if (d.coverage && d.coverage.size > 0) {
    const pct = Math.round(1000 * d.coverage.covered / d.coverage.size) / 10;
    facts.push(["Ran", h("span", { class: "cov-fact", title: "The share of its bytes in blocks that ran, by the coverage kept (db coverage); they are marked in the disassembly and the code beside it" }, `${pct}% of it`)]);
  }
  page.append(h("dl", { class: "facts" }, facts.map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v)))));
  const notes = [];
  if (imp) notes.push(h("p", { class: "lede" }, `A stub that jumps to the imported ${imp}.`));
  if (d.exported_as.length) {
    const users = d.exported_as.reduce((a, x) => a + x.users, 0);
    notes.push(h("p", { class: "lede" }, "Exported as ",
      d.exported_as.map((x, i) => [i ? ", " : "", h("code", {}, x.name), x.ordinal != null ? ` (ordinal ${x.ordinal})` : ""]),
      users ? `, and imported ${plural(users, "time")} by binaries in the project.` : ", and nothing in the project imports it."));
  }
  if (d.vtables && d.vtables.length) {
    notes.push(h("p", { class: "lede" }, "Virtual function: ", d.vtables.map((v, i) => [i ? "; " : "",
      `slot ${v.slot} in the vtable of `, h("a", { href: `#/t/${v.type_id}` }, h("code", {}, v.type)),
      v.object_offset ? ` (for the base at offset ${v.object_offset})` : ""]), "."));
  }
  if (f.size_known === 2) notes.push(h("p", { class: "note" }, "The file doesn't say how long this function is, so its size was measured by following its code from the start, through every branch."));
  if (!f.size_known) notes.push(h("p", { class: "note" }, "The file doesn't say how long this function is, and its code couldn't be followed to the end (an indirect jump, perhaps a jump table), so it is taken to run up to the next function."));
  // Known constants it uses (AES's tables, SHA-2's numbers): what
  // algorithm it is likely part of.
  const known = new Set((d.consts || []).map((c) => c.what));
  if ((d.consts || []).length) {
    const by = {};
    for (const c of d.consts) (by[c.algo] = by[c.algo] || []).includes(c.what) || by[c.algo].push(c.what);
    notes.push(h("p", { class: "lede does" }, "Uses known constants of ",
      Object.entries(by).map(([a, ws], i) => [i ? ", " : "", h("span", { class: "tag strong", title: ws.join(", ") }, a), ` (${ws.join(", ")})`]),
      ": likely part of that algorithm."));
  }
  if ((d.tags || []).length) {
    const fromApis = (t) => t.apis.split(",").some((x) => x && !known.has(x));
    const is = d.tags.filter((t) => t.direct === 2), direct = d.tags.filter((t) => t.direct === 1 && fromApis(t)), via = d.tags.filter((t) => !t.direct);
    const chip = (t) => h("span", { class: "tag" + (t.direct ? " strong" : ""), title: `${tagTitle(t.tag)}: ${t.apis.split(",").join(", ")}` }, t.tag);
    const apis = (list) => list.flatMap((t) => t.apis.split(",")).filter((x, i, a) => x && !known.has(x) && a.indexOf(x) === i).slice(0, 8).join(", ");
    const parts = [];
    if (is.length) parts.push(["An API for ", is.map(chip)]);
    if (direct.length) parts.push(["Calls APIs for ", direct.map(chip), ` (${apis(direct)})`]);
    if (via.length) parts.push(["Through what it calls: ", via.map(chip)]);
    if (parts.length) notes.push(h("p", { class: "lede does" }, parts.map((p, i) => [i ? " · " : "", p])));
  }
  page.append(...notes);
  page.append(functionComment(d, fid));
  // YARA rule generator toggle
  {
    const toolBox = h("div", { style: "margin: 8px 0;" });
    const btnRow = h("div", { style: "display:flex;gap:6px;flex-wrap:wrap;" });
    const yaraBtn = h("button", { type: "button", class: "button" }, "YARA rule");
    const xrefBtn = h("button", { type: "button", class: "button" }, "Xref snippets");
    const irBtn = h("button", { type: "button", class: "button" }, "Inspect IR");
    const sliceBtn = h("button", { type: "button", class: "button" }, "Slice var");
    const graphBtn = h("button", { type: "button", class: "button" }, "JSON graph");
    const panelOut = h("div");
    const preStyle = "overflow:auto;padding:10px;border:1px solid var(--rule);border-radius:8px;background:var(--surface);margin-top:6px;max-height:420px;";
    yaraBtn.onclick = async () => {
      yaraBtn.disabled = true;
      try {
        const res = await api(`function/${fid}/yara`);
        panelOut.replaceChildren(h("pre", { class: "code", style: preStyle }, res.rule));
      } catch (err) {
        panelOut.replaceChildren(h("p", { class: "note" }, err.message));
      } finally { yaraBtn.disabled = false; }
    };
    xrefBtn.onclick = async () => {
      xrefBtn.disabled = true;
      try {
        const res = await api(`function/${fid}/xref-snippets`);
        if (!res.snippets || !res.snippets.length) {
          panelOut.replaceChildren(h("p", { class: "note" }, "No cached caller decompilation snippets found."));
        } else {
          const wrap = h("div", { style: "margin-top:6px;" });
          for (const s of res.snippets) {
            wrap.append(
              h("div", { style: "margin:6px 0;" },
                h("a", { href: `#/f/${s.caller_id}`, class: "code" }, `${s.caller} (${s.caller_address}:${s.line})`),
                h("pre", { class: "code", style: preStyle }, s.snippet)),
            );
          }
          panelOut.replaceChildren(wrap);
        }
      } catch (err) {
        panelOut.replaceChildren(h("p", { class: "note" }, err.message));
      } finally { xrefBtn.disabled = false; }
    };
    irBtn.onclick = async () => {
      irBtn.disabled = true;
      try {
        const res = await api(`function/${fid}/ir`);
        panelOut.replaceChildren(h("pre", { class: "code", style: preStyle }, res.ir));
      } catch (err) {
        panelOut.replaceChildren(h("p", { class: "note" }, err.message));
      } finally { irBtn.disabled = false; }
    };
    sliceBtn.onclick = async () => {
      const vname = window.prompt("Variable or parameter name to slice (e.g. a1, var_10):");
      if (!vname) return;
      const dir = window.confirm("OK = backward slice (where did it come from?)\nCancel = forward slice (where does it go?)") ? "backward" : "forward";
      sliceBtn.disabled = true;
      try {
        const res = await api(`function/${fid}/slice?var=${encodeURIComponent(vname)}&dir=${dir}`);
        const text = `// ${res.direction} slice of '${res.variable}' (vars: ${(res.dependent_vars || []).join(", ")})\n` +
          (res.lines || []).map((l) => `${String(l.line).padStart(4)}: ${l.text}`).join("\n");
        panelOut.replaceChildren(h("pre", { class: "code", style: preStyle }, text));
      } catch (err) {
        panelOut.replaceChildren(h("p", { class: "note" }, err.message));
      } finally { sliceBtn.disabled = false; }
    };
    graphBtn.onclick = async () => {
      graphBtn.disabled = true;
      try {
        const res = await api(`function/${fid}/decompile-graph?mode=thorough`);
        panelOut.replaceChildren(h("pre", { class: "code", style: preStyle }, JSON.stringify(res, null, 2)));
      } catch (err) {
        panelOut.replaceChildren(h("p", { class: "note" }, err.message));
      } finally { graphBtn.disabled = false; }
    };
    btnRow.append(yaraBtn, xrefBtn, irBtn, sliceBtn, graphBtn);
    toolBox.append(btnRow, panelOut);
    page.append(toolBox);
  }
  // The disassembly first, then calls and callers, then exception
  // handling (filled in when the tables have been read).
  const disasmBox = h("section", { class: "disasm-box" });
  page.append(disasmBox);
  const ehBox = h("section", { class: "eh-box", hidden: true });

  const vcalls = d.vcalls || [];
  const vcallers = d.vcallers || [];
  const callTables = h("div", { class: "cols fn-cols" },
    h("div", {}, h("h2", {}, `Calls (${num(d.calls_total)}${vcalls.length ? ` + ${num(vcalls.length)} virtual` : ""})`),
      partial(d.calls.length, d.calls_total),
      d.calls.length ? callsTable(d.calls, f.binary_id) : (vcalls.length ? null : h("p", { class: "note" }, imp ? "Import stubs only jump to the import." : "No calls found.")),
      vcalls.length ? [h("h3", {}, `Virtual / interface calls (${num(vcalls.length)})`), vcallsTable(vcalls, f.binary_id, "Calls")] : null,
      d.refs_from && d.refs_from.length ? [h("h3", {}, `Takes the address of (${num(d.refs_from.length)})`), refsTable(d.refs_from, f.binary_id, "Function")] : null),
    h("div", {}, h("h2", {}, `Called by (${num(d.callers_total)}${vcallers.length ? ` + ${num(vcallers.length)} virtual` : ""})`),
      partial(d.callers.length, d.callers_total),
      d.callers.length ? callersTable(d.callers, f.binary_id) : (vcallers.length ? null : h("p", { class: "note" }, f.exported
        ? "Nothing in the project calls it directly. It is exported, so programs or the runtime outside the project may."
        : d.refs_to && d.refs_to.length ? "No direct calls to it were found: it is called through a pointer (below)."
        : "No direct calls to it were found. It may be called through a pointer or the runtime.")),
      vcallers.length ? [h("h3", {}, `Called virtually by (${num(vcallers.length)})`), vcallsTable(vcallers, f.binary_id, "Called by")] : null,
      d.refs_to && d.refs_to.length ? [h("h3", {}, `Its address is taken by (${num(d.refs_to.length)})`), refsTable(d.refs_to, f.binary_id, "Function")] : null));
  page.append(callsSection(fid, f, params, callTables));
  page.append(ehBox);

  // Disassembly, read from the file on disk.
  disasmBox.append(h("h2", {}, "Disassembly"));
  // The view: from the link first, then this browser's preferences.
  const pick1 = (k, ok) => (ok.includes(params.get(k)) ? params.get(k) : null);
  let syntax = pick1("syntax", ["intel", "att"]) || syntaxPref(f.format);
  const intel = h("button", { type: "button" }, "Intel");
  const att = h("button", { type: "button" }, "AT&T");
  const bytes = h("input", { type: "checkbox", checked: params.get("bytes") !== "0" });
  const source = h("input", { type: "checkbox", checked: params.get("srclines") !== "0" });
  // Listing or graph; basic blocks marked in the listing.
  const asList = h("button", { type: "button" }, "Listing");
  const asGraph = h("button", { type: "button" }, "Graph");
  let view = pick1("view", ["listing", "graph"]) || viewPref();
  const blocksBox = h("input", { type: "checkbox", checked: params.has("blocks") ? params.get("blocks") !== "0" : blocksPref() });
  let besideWanted = pick1("beside", ["source", "decompiled", "decompiled-only", "compare", "recompiled", "off"]);
  // The address bar always says what is shown.
  const remember = (push) => setParams({
    view: [view, null], syntax: [syntax, null], beside: [view === "graph" ? null : beside.value, null],
    bytes: [bytes.checked ? null : "0", null], srclines: [source.checked ? null : "0", null],
    blocks: [blocksBox.checked ? "1" : "0", null], at: [at, null],
  }, push);
  let graph = null; // the API's answer, an Error, or null (not yet)
  // An instruction to show (from a string's references: #/f/ID?at=ADDR).
  let at = (params.get("at") || "").replace(/^0x/, "").replace(/^0+(?=.)/, "") || null;
  // Beside the disassembly: the original source, the decompiled code, or
  // nothing; or the source and the decompiled code compared.
  const beside = h("select", { "aria-label": "Show beside the disassembly" },
    h("option", { value: "source" }, "Original source"), h("option", { value: "decompiled" }, "Decompiled"),
    h("option", { value: "decompiled-only" }, "Decompiled only"),
    h("option", { value: "compare" }, "Source vs decompiled"),
    h("option", { value: "recompiled", title: "The decompiled code compiled as the binary was, its machine code next to the binary's" }, "Recompiled vs binary"),
    h("option", { value: "off" }, "Nothing"));
  const status = h("span", { class: "note" });
  const out = h("div");
  wordMarks(out, status);
  // Pointing at a call shows what it takes (its prototype).
  let tipping = false;
  new MutationObserver(() => {
    if (tipping) return;
    tipping = true;
    requestAnimationFrame(() => { tipping = false; protoTips(out, f.binary_id); });
  }).observe(out, { childList: true, subtree: true });
  const bySite = new Map(d.calls.map((c) => [c.site, c]));
  let last = null;
  let ehMarkers = [];
  let decompiled = null; // the API's answer, or an Error
  let compared = null; // the scores, or an Error
  let recompiledPane = null; // the decompiled code recompiled, compared
  const hasSource = (r) => (r.sources || []).some((x) => x.found) && r.map && r.map.length;
  async function show() {
    const r = last;
    asList.setAttribute("aria-pressed", String(view === "listing"));
    asGraph.setAttribute("aria-pressed", String(view === "graph"));
    besideLabel.hidden = false;
    blocksLabel.hidden = view === "graph";
    if (view === "graph") {
      sourceLabel.hidden = true;
      if (!graph) {
        out.replaceChildren(h("p", { class: "note" }, "Finding the basic blocks…"));
        await loadGraph();
        if (seq !== renderSeq || last !== r || view !== "graph") return;
      }
      if (graph instanceof Error) {
        out.replaceChildren(h("p", { class: "note" }, graph.message));
        return;
      }
      const gv = graphView(r, graph, at, bySite, f.binary_id);
      const mode = besideWanted || besidePref(hasSource(r));
      if (mode === "decompiled" || mode === "decompiled-only") {
        if (!decompiled) {
          out.replaceChildren(gv);
          status.textContent = "Decompiling…";
          try { decompiled = await api(`function/${fid}/decompile`); } catch (err) { decompiled = err; }
          status.textContent = "";
          if (seq !== renderSeq || last !== r || view !== "graph") return;
        }
        if (!(decompiled instanceof Error)) {
          const lines = decompiled.text.replace(/\n$/, "").split("\n");
          const norm = (a) => String(a).replace(/^0x/, "").replace(/^0+(?=.)/, "");
          const addrToLine = new Map();
          const lineToAddrs = new Map();
          for (const [a, l] of decompiled.map || []) {
            const k = norm(a);
            addrToLine.set(k, l);
            if (!lineToAddrs.has(l)) lineToAddrs.set(l, []);
            lineToAddrs.get(l).push(k);
          }
          const decPre = h("pre", { class: "src" }, lines.map((txt, idx) =>
            h("span", { class: "sline", "data-line": idx + 1 }, h("span", { class: "lno" }, String(idx + 1)), txt + "\n")));
          const decBox = h("div", { class: "srcbox kind-decompiled" },
            h("div", { class: "src-head" }, kindBadge("decompiled"), h("span", { class: "note" }, "Click a block instruction or C line to sync")),
            decPre);
          const clearHi = () => {
            for (const el of gv.querySelectorAll(".g-line.hit")) el.classList.remove("hit");
            for (const el of decPre.querySelectorAll(".sline.hi")) el.classList.remove("hi");
          };
          gv.addEventListener("click", (ev) => {
            const gl = ev.target.closest(".g-line");
            if (!gl || ev.target.closest("a, button")) return;
            const a = norm(gl.querySelector(".a")?.textContent || "");
            const ln = addrToLine.get(a);
            clearHi();
            gl.classList.add("hit");
            if (ln != null) {
              const sl = decPre.querySelector(`.sline[data-line="${ln}"]`);
              if (sl) { sl.classList.add("hi"); sl.scrollIntoView({ block: "center", behavior: "smooth" }); }
            }
          });
          decPre.addEventListener("click", (ev) => {
            const sl = ev.target.closest(".sline");
            if (!sl) return;
            const ln = Number(sl.dataset.line);
            const addrs = new Set(lineToAddrs.get(ln) || []);
            clearHi();
            sl.classList.add("hi");
            let first = null;
            for (const gl of gv.querySelectorAll(".g-line")) {
              const a = norm(gl.querySelector(".a")?.textContent || "");
              if (addrs.has(a)) {
                gl.classList.add("hit");
                if (!first) first = gl;
              }
            }
            if (first) first.scrollIntoView({ block: "center", behavior: "smooth" });
          });
          out.replaceChildren(h("div", { class: "split" }, gv, decBox));
          remember(false);
          return;
        }
      }
      out.replaceChildren(gv);
      remember(false);
      return;
    }
    const blocks = blocksBox.checked && graph && !(graph instanceof Error) ? graph : null;
    const dis = listing(r, bySite, f.binary_id, bytes.checked, source.checked, ehMarkers,
      writable() ? { binary: f.binary_id, changed: () => { decompiled = null; compared = null; show(); } } : null, blocks);
    markCoverage(dis, d.coverage);
    // Selecting an instruction's address marks it, and puts it in the link.
    dis.addEventListener("click", (ev) => {
      if (ev.shiftKey) return;
      const a = ev.target.closest(".ln .a");
      if (!a || ev.target.closest("a, button")) return;
      const addr = a.textContent.trim().replace(/:$/, "").replace(/^0+(?=.)/, "");
      for (const x of dis.querySelectorAll(".ln.hit")) x.classList.remove("hit");
      if (at === addr) { at = null; } else { at = addr; a.closest(".ln").classList.add("hit"); }
      remember(false);
    });
    if (at) {
      // Mark the instruction asked for (the one it is inside), and bring it
      // into view once shown.
      const lineAddr = (el) => (el.querySelector(".a")?.textContent || "").trim().replace(/:$/, "").replace(/^0+(?=.)/, "");
      const lines = [...dis.querySelectorAll(".ln")].filter((el) => el.querySelector(".a"));
      const want = BigInt("0x" + at);
      let hit = lines.find((el) => lineAddr(el) === at);
      if (!hit) for (const el of lines) { if (BigInt("0x" + lineAddr(el)) <= want) hit = el; }
      // An address a call returns to (from a backtrace): the call too.
      const call = (params.get("call") || "").replace(/^0x/, "").replace(/^0+(?=.)/, "");
      const callLine = call && lines.find((el) => lineAddr(el) === call);
      if (callLine) {
        callLine.classList.add("hit-call");
        callLine.title = "The call before the return address: where this function was when it called on";
      }
      if (hit) {
        hit.classList.add("hit");
        requestAnimationFrame(() => {
          hit.scrollIntoView({ block: "center" });
          dis.closest(".split")?.scrollIntoView({ block: "nearest" });
        });
      }
    }
    let mode = besideWanted || besidePref(hasSource(r));
    if ((mode === "source" || mode === "compare") && !hasSource(r)) mode = "decompiled";
    beside.value = mode;
    beside.querySelector('option[value="source"]').disabled = !hasSource(r);
    beside.querySelector('option[value="compare"]').disabled = !hasSource(r);
    remember(false);
    sourceLabel.hidden = mode !== "off" || !dis.querySelector(".src, .loc");
    if (mode === "off") {
      out.replaceChildren(dis);
      return;
    }
    if (mode === "source") {
      out.replaceChildren(sideBySide(r, dis, { kind: "source" }));
      return;
    }
    if (mode === "recompiled") {
      if (!recompiledPane) recompiledPane = recompiledView(fid);
      out.replaceChildren(recompiledPane);
      return;
    }
    if (!decompiled) {
      out.replaceChildren(dis);
      status.textContent = "Decompiling…";
      try {
        decompiled = await api(`function/${fid}/decompile`);
      } catch (err) {
        decompiled = err;
      }
      status.textContent = "";
      if (seq !== renderSeq || last !== r) return;
    }
    if (decompiled instanceof Error) {
      const box = h("div", { class: "srcbox kind-decompiled" }, h("div", { class: "src-head" }, kindBadge("decompiled")),
        h("p", { class: "note pad" }, decompiled.message));
      out.replaceChildren(mode === "decompiled-only" ? box : h("div", { class: "split" }, dis, box));
      return;
    }
    if (mode === "compare") {
      if (!compared) {
        status.textContent = "Comparing…";
        try {
          compared = await api(`function/${fid}/compare`);
        } catch (err) {
          compared = err;
        }
        status.textContent = "";
        if (seq !== renderSeq || last !== r || beside.value !== "compare") return;
      }
      out.replaceChildren(compareView(r, decompiled, compared));
      return;
    }
    // The decompiled code as a source file of its own, with every
    // instruction mapped to its line.
    const lines = decompiled.text.replace(/\n$/, "").split("\n");
    const rd = {
      sources: [{ file: "decompiled", found: "pseudo-C generated from the machine code, not the original source", first: 1, lines }],
      map: decompiled.map.map(([a, l]) => [a, 0, l]),
    };
    const vars = new Map();
    for (const v of decompiled.vars || []) for (const n of v.names) vars.set(n, v);
    const pane = sideBySide(rd, dis, { kind: "decompiled", links: decompiled.links || {}, vars,
      data: { map: decompiled.data || {}, binary: decompiled.binary_id } });
    if (mode === "decompiled-only") pane.classList.add("decompiled-only");
    pane.addEventListener("click", (ev) => {
      if (ev.shiftKey) return;
      const el = ev.target.closest(".c-var");
      if (!el) return;
      const v = (decompiled.vars || []).find((x) => x.key === el.dataset.var);
      if (v) varPopup(el, v, d, fid, () => { decompiled = null; compared = null; show(); });
    });
    out.replaceChildren(pane);
    if ((decompiled.tables || []).length) out.append(jumpTables(decompiled.tables, fid, () => { decompiled = null; compared = null; show(); }));
    if (decompiled.reanalyzing) watchAnalysis();
  }
  // While the binary's analysis runs again (after a change), look now and
  // then; when it is done, decompile again.
  let watching = false;
  async function watchAnalysis() {
    if (watching) return;
    watching = true;
    status.textContent = "Updating the analysis of the binary…";
    try {
      for (let i = 0; i < 150; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        if (seq !== renderSeq) return;
        const x = await api(`function/${fid}`);
        if (!x.reanalyzing) break;
      }
    } catch { /* stop watching */ }
    watching = false;
    if (seq !== renderSeq) return;
    status.textContent = "";
    decompiled = null;
    compared = null;
    if (last) show();
  }
  async function loadGraph() {
    try {
      graph = await api(`function/${fid}/graph`);
    } catch (err) {
      graph = err;
    }
  }
  async function load() {
    intel.setAttribute("aria-pressed", String(syntax === "intel"));
    att.setAttribute("aria-pressed", String(syntax === "att"));
    status.textContent = "Disassembling…";
    try {
      const r = await api(`function/${fid}/disasm?syntax=${syntax}`);
      if (seq !== renderSeq) return;
      status.textContent = r.truncated ? "Only the first 64 KB are shown." : "";
      last = r;
      graph = null;
      await show();
      // The basic blocks, to mark them in the listing.
      if (view === "listing" && blocksBox.checked && !graph) {
        await loadGraph();
        if (seq === renderSeq && last === r && view === "listing" && !(graph instanceof Error)) await show();
      }
      if ((r.sources || []).length && !r.sources.some((x) => x.found) && beside.value === "source") {
        status.textContent = "The source files aren't on this computer. Start the server with -I DIR to say where they are.";
      }
    } catch (err) {
      status.textContent = "";
      out.replaceChildren(h("p", { class: "note" }, err.message));
    }
  }
  const pick = (v) => () => {
    syntax = v;
    try { localStorage.setItem("rsobjdump-syntax", v); } catch { /* storage unavailable */ }
    remember(true);
    load();
  };
  intel.onclick = pick("intel");
  att.onclick = pick("att");
  bytes.addEventListener("change", () => { out.querySelector(".disasm")?.classList.toggle("no-bytes", !bytes.checked); remember(false); });
  source.addEventListener("change", () => { out.querySelector(".disasm")?.classList.toggle("no-source", !source.checked); remember(false); });
  beside.addEventListener("change", () => {
    try { localStorage.setItem("rsobjdump-beside", beside.value); } catch { /* storage unavailable */ }
    besideWanted = beside.value;
    remember(true);
    if (last) show();
  });
  const sourceLabel = h("label", { hidden: true }, source, "Source lines");
  const blocksLabel = h("label", { title: "Mark where each basic block starts, and where it is reached from" }, blocksBox, "Basic blocks");
  const setView = (v) => () => {
    view = v;
    try { localStorage.setItem("rsobjdump-view", v); } catch { /* storage unavailable */ }
    remember(true);
    if (last) show();
  };
  asList.onclick = setView("listing");
  asGraph.onclick = setView("graph");
  blocksBox.addEventListener("change", async () => {
    try { localStorage.setItem("rsobjdump-blocks", blocksBox.checked ? "1" : "0"); } catch { /* storage unavailable */ }
    remember(false);
    if (blocksBox.checked && !graph) await loadGraph();
    if (last) show();
  });
  const besideLabel = h("label", { title: "A second pane that follows the disassembly as it scrolls. Original source comes from the debug information; decompiled code is generated from the machine code." }, "Beside it", beside);
  disasmBox.append(h("div", { class: "toolbar" }, h("span", { class: "seg" }, asList, asGraph), intel, att,
    h("label", {}, bytes, "Instruction bytes"), blocksLabel, sourceLabel, besideLabel, h("span", { class: "grow" }), status), out);
  api(`function/${fid}/exceptions`).then((x) => {
    if (seq !== renderSeq) return;
    const box = ehSection(x, fid);
    if (box) { ehBox.replaceChildren(...box); ehBox.hidden = false; }
    ehMarkers = x.markers || [];
    if (ehMarkers.length && last) show();
  }).catch(() => { /* the binary isn't on this computer: nothing to add */ });
  await load();
}

// What a function calls and what calls it: as two tables, or as a call
// graph some levels up and down (`calls=graph&up=N&down=N` in the link).
function callsSection(fid, f, params, tables) {
  const levels = (k) => {
    const v = parseInt(params.get(k) ?? "2", 10);
    return Number.isFinite(v) ? Math.min(6, Math.max(0, v)) : 2;
  };
  let mode = params.get("calls") === "graph" ? "graph" : "tables";
  let up = levels("up"), down = levels("down");
  const asTables = h("button", { type: "button" }, "Tables");
  const asGraph = h("button", { type: "button" }, "Call graph");
  const pickLevels = (value, label) => h("select", { "aria-label": label },
    [0, 1, 2, 3, 4, 5, 6].map((i) => h("option", { value: i, selected: i === value }, String(i))));
  const upSel = pickLevels(up, "Levels of callers");
  const downSel = pickLevels(down, "Levels of callees");
  const depth = h("span", { class: "cg-depth" }, h("label", {}, "Callers ", upSel), h("label", {}, "Callees ", downSel));
  const status = h("span", { class: "note" });
  const body = h("div");
  const box = h("section", { class: "calls-box" },
    h("div", { class: "toolbar" }, h("span", { class: "seg" }, asTables, asGraph), depth, h("span", { class: "grow" }), status), body);
  const remember = (push) => setParams({
    calls: [mode, "tables"], up: [mode === "graph" ? String(up) : null, "2"], down: [mode === "graph" ? String(down) : null, "2"],
  }, push);
  let loaded = null;
  async function show() {
    asTables.setAttribute("aria-pressed", String(mode === "tables"));
    asGraph.setAttribute("aria-pressed", String(mode === "graph"));
    depth.hidden = mode !== "graph";
    if (mode === "tables") { body.replaceChildren(tables); status.textContent = ""; return; }
    const key = `${up},${down}`;
    if (!loaded || loaded.key !== key) {
      status.textContent = "Following the calls…";
      body.replaceChildren(h("div", { class: "g-box" }));
      try {
        loaded = { key, g: await api(`function/${fid}/callgraph?up=${up}&down=${down}`) };
      } catch (err) {
        status.textContent = "";
        body.replaceChildren(h("p", { class: "note" }, err.message));
        return;
      }
      status.textContent = "";
      if (mode !== "graph" || key !== `${up},${down}`) return;
    }
    body.replaceChildren(callGraphView(loaded.g, f.binary_id));
  }
  asTables.onclick = () => { mode = "tables"; remember(true); show(); };
  asGraph.onclick = () => { mode = "graph"; remember(true); show(); };
  upSel.onchange = () => { up = Number(upSel.value); remember(false); show(); };
  downSel.onchange = () => { down = Number(downSel.value); remember(false); show(); };
  show();
  return box;
}

// A call graph from the API (`function/ID/callgraph`): a box per function,
// callers above, callees below; a box opens that function's call graph.
function callGraphView(g, here) {
  const wrap = h("div", { class: "graph-box" });
  const nodes = g.nodes;
  if (nodes.length === 1 && !g.edges.length) {
    wrap.append(h("p", { class: "note pad" }, "It calls nothing and nothing calls it (that the analysis found)."));
    return wrap;
  }
  const params = new URLSearchParams({ calls: "graph", ...(g.up !== 2 && { up: g.up }), ...(g.down !== 2 && { down: g.down }) });
  const els = nodes.map((nd, i) => {
    const other = nd.binary_id != null && nd.binary_id !== here && !nd.import;
    const name = nd.id != null && i !== 0 ? h("a", { href: `#/f/${nd.id}?${params}` }, nd.label) : h("span", {}, nd.label);
    const more = [];
    if (nd.more_callers) more.push(`${plural(nd.more_callers, "more caller")} not shown`);
    if (nd.more_callees) more.push(`${plural(nd.more_callees, "more call")} not shown`);
    if (nd.indirect) more.push(`${plural(nd.indirect, "call")} through pointers`);
    return h("div", { class: "g-node cg-node" + (i === 0 ? " center" : "") + (nd.import ? " import" : ""), "data-i": i },
      h("div", { class: "g-head" },
        nd.address ? h("span", { class: "g-addr" }, "0x" + nd.address) : null,
        nd.import ? h("span", { class: "g-kind" }, "import, not in the project") : null,
        other ? h("span", {}, nd.binary) : null),
      h("div", { class: "cg-name" }, name),
      more.length ? h("div", { class: "cg-more" }, more.join(" · ")) : null);
  });
  const succ = nodes.map(() => []);
  const into = new Set();
  for (const e of g.edges) {
    const kind = !e.calls && e.vcalls ? "ref" : !e.calls && e.refs ? (e.callback_for ? "reg" : "ref") : e.via ? "import" : e.tail ? "tail" : "call";
    const title = e.vcall_via ? `virtual: ${e.vcall_via}` : e.callback_for ? `callback for ${e.callback_for}` : null;
    succ[e.from].push({ to: e.to, kind, title });
    into.add(e.to);
  }
  // Start at the callers nothing calls (the top), highest first.
  const roots = nodes.map((nd, i) => i).filter((i) => !into.has(i)).sort((a, b) => nodes[a].depth - nodes[b].depth);
  roots.push(0);
  const calls = g.edges.reduce((a, e) => a + e.calls, 0);
  layeredGraph(wrap, els, succ, roots, {
    info: () => `${plural(nodes.length, "function")}, ${plural(calls, "call")}`,
    legend: [["call", "call"], ["tail", "tail call (jump)"], ["import", "through an import"], ["reg", "callback given to a library"], ["ref", "address taken"]],
    back: "back (recursion)",
    label: "Call graph",
    focus: els[0],
    fitHeight: true,
  });
  return wrap;
}

// Copy text that is still being fetched: the clipboard is asked inside
// the click (browsers only let a page write it while a click is fresh, and
// fetching can take longer than that, so `text` is a promise). Resolves to
// true when copied, false when the browser wouldn't.
async function copyLater(text, ready) {
  // Already here (fetched when the pointer came over the button): copied
  // in the click, the old way too (pages not served from localhost have
  // no clipboard API).
  if (ready !== undefined) {
    if (copyNow(ready)) return true;
  }
  // Chromium, Safari: a clipboard item whose content comes later.
  if (navigator.clipboard && navigator.clipboard.write && window.ClipboardItem) {
    try {
      const item = new ClipboardItem({ "text/plain": text.then((t) => new Blob([t], { type: "text/plain" })) });
      await navigator.clipboard.write([item]);
      return true;
    } catch { /* refused: try the other ways */ }
  }
  const t = await text;
  try {
    await navigator.clipboard.writeText(t);
    return true;
  } catch { /* not allowed here: the old way */ }
  return copyNow(t);
}

// Copy with a selected text area (`execCommand`): works without the
// clipboard API, but only within a click.
function copyNow(text) {
  const area = h("textarea", { style: "position:fixed;top:-1000px;opacity:0" });
  area.value = text;
  document.body.append(area);
  area.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { /* refused */ }
  area.remove();
  return ok;
}

// Text the browser wouldn't copy: shown selected, to copy by hand, and as a
// file to download.
function showForCopy(title, text, file) {
  const area = h("textarea", { class: "copy-text", readonly: "", spellcheck: "false" });
  area.value = text;
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const close = h("button", { type: "button" }, "Close");
  const dlg = h("dialog", { class: "copy-dialog" },
    h("h2", {}, title),
    h("p", { class: "note" }, "The browser didn't let the page copy it: it is selected below, press Ctrl+C (\u2318C on a Mac)."),
    area,
    h("div", { class: "copy-actions" }, h("a", { href: url, download: file }, `Download ${file}`), close));
  close.onclick = () => dlg.close();
  dlg.addEventListener("close", () => { URL.revokeObjectURL(url); dlg.remove(); });
  document.body.append(dlg);
  dlg.showModal();
  area.focus();
  area.select();
  area.scrollTop = 0;
}

// Rename and bookmark buttons for a function page.
function functionTools(d, fid, h1, titleRow) {
  const f = d.function;
  const rename = h("button", { type: "button", class: "quiet" }, "Rename");
  rename.onclick = () => {
    const form = editor(f.user_name || f.demangled || f.label, {
      label: "New name", placeholder: "A name (empty for the symbol's)",
      save: (name) => send("PUT", `function/${fid}/name`, { name }),
      done: (saved) => { if (saved) route(); else { form.replaceWith(h1); tools.hidden = false; } },
    });
    h1.replaceWith(form);
    tools.hidden = true;
  };
  let bm = d.bookmark;
  const mark = h("button", { type: "button", class: "quiet", "aria-pressed": String(Boolean(bm)) });
  const label = () => { mark.textContent = bm ? "★ Bookmarked" : "☆ Bookmark"; mark.setAttribute("aria-pressed", String(Boolean(bm))); };
  label();
  mark.onclick = async () => {
    mark.disabled = true;
    try {
      if (bm) { await send("DELETE", `bookmark/${bm.id}`); bm = null; }
      else { const r = await send("POST", "bookmarks", { function_id: Number(fid), note: "" }); bm = { id: r.id, note: "" }; }
      label();
    } catch (err) {
      mark.title = err.message;
    }
    mark.disabled = false;
  };
  const proto = h("button", { type: "button", class: "quiet", title: "Give the function its C prototype: the decompiler uses its parameters' names and types and what it returns, here and at calls to it" }, "Prototype");
  proto.onclick = () => editPrototype(d, fid, h1, tools);
  // The decompiled code as C that compiles, for Compiler Explorer.
  const copyC = h("button", { type: "button", class: "quiet", title: "Copy the decompiled code as C that compiles alone (gcc or clang, -std=gnu17 -fno-strict-aliasing -fwrapv): the types, globals and prototypes it uses are declared first. Paste it into Compiler Explorer to compare what it compiles to with the disassembly." }, "Copy as C");
  // Fetched as the pointer (or the keyboard) comes to the button, so it is
  // usually here by the click.
  let pending = null, ready;
  const fetchC = () => {
    if (!pending) {
      pending = api(`function/${fid}/compilable`).then((r) => r.text);
      pending.then((t) => { ready = t; }, () => { pending = null; });
    }
    return pending;
  };
  copyC.addEventListener("pointerenter", fetchC);
  copyC.addEventListener("focus", fetchC);
  copyC.onclick = async () => {
    copyC.disabled = true;
    const was = copyC.textContent;
    copyC.textContent = "Copying\u2026";
    // Asked for now, while the click counts (see copyLater).
    const text = fetchC();
    try {
      if (await copyLater(text, ready)) {
        copyC.textContent = "Copied";
      } else {
        copyC.textContent = was;
        const name = (f.user_name || f.label || `sub_${f.address}`).replace(/[^A-Za-z0-9_]+/g, "_");
        showForCopy("C that compiles", await text, `${name}.c`);
      }
    } catch (err) {
      copyC.textContent = "Couldn't copy";
      copyC.title = err.message;
    }
    setTimeout(() => { copyC.textContent = was; copyC.disabled = false; }, 1500);
  };
  // Run it in the emulator (Emulate view), step by step.
  const runIt = h("a", { class: "button quiet", href: `#/emulate?binary=${f.binary_id}&fn=${f.address}`,
    title: "Run the function in Kire's emulator with arguments you give, step by step: the registers, the stack and memory at each instruction" }, "Run");
  // (Read-only: only what doesn't change the project.)
  const tools = writable()
    ? h("span", { class: "title-tools" }, rename, proto, copyC, runIt, mark)
    : h("span", { class: "title-tools" }, copyC, runIt);
  return tools;
}

// A function's jump tables (its switches): how many entries each has and
// how that was found; the number can be given (`db switch`) where the
// decompiler got it wrong or had to guess.
function jumpTables(tables, fid, changed) {
  const how = {
    bound: "from the range check before it",
    given: "as given in the project",
    guessed: "guessed: no range check found, read until an entry led outside the function",
  };
  const box = h("div", { class: "jump-tables pad" }, h("h4", {}, "Jump tables"));
  for (const t of tables) {
    const n = h("input", { type: "number", min: "1", max: "4096", value: String(t.entries), style: "width:6em" });
    const set = h("button", { type: "button", title: "The table has this many entries" }, "Set");
    const row = h("p", { class: t.size === "guessed" ? "warn" : "note" },
      `0x${t.jump}: ${t.entries} entries, ${how[t.size] || t.size} `, n, " ", set);
    set.addEventListener("click", async () => {
      await send("PUT", `function/${fid}/switch`, { jump: t.jump, count: Number(n.value) });
      changed();
    });
    if (t.size === "given") {
      const back = h("button", { type: "button", title: "Remove what was given: the decompiler's own again" }, "Use the decompiler's");
      back.addEventListener("click", async () => {
        await send("PUT", `function/${fid}/switch`, { jump: t.jump, remove: true });
        changed();
      });
      row.append(" ", back);
    }
    box.append(row);
  }
  return box;
}

// A variable of the decompiled code clicked: its type, and (if the project
// can be changed) a name and type to give it.
function varPopup(el, v, d, fid, changed) {
  document.querySelector(".var-pop")?.remove();
  const kinds = { param: "parameter", stack: "stack variable", reg: "register" };
  const given = (d.variables || []).find((x) => x.var === v.key) || {};
  const pop = h("div", { class: "var-pop", role: "dialog", "aria-label": `Variable ${v.key}` });
  const close = () => { pop.remove(); document.removeEventListener("keydown", onKey); document.removeEventListener("mousedown", onOut); };
  const onKey = (ev) => { if (ev.key === "Escape") close(); };
  const onOut = (ev) => { if (!pop.contains(ev.target) && ev.target !== el) close(); };
  pop.append(h("div", { class: "var-head" }, h("code", {}, v.names[0]), " ", h("span", { class: "note" },
    kinds[v.kind] || v.kind, v.names[0] !== v.key ? ` (${v.key})` : "", v.type ? ` · ${v.type}` : "")));
  if (v.kind === "param") {
    pop.append(h("p", { class: "note" }, "Parameters are named and typed by the function's prototype."));
    if (writable()) {
      const b = h("button", { type: "button" }, "Edit the prototype");
      b.onclick = () => {
        close();
        const h1 = document.querySelector(".fn-name"), tools = document.querySelector(".title-tools");
        if (h1 && tools) { window.scrollTo(0, 0); editPrototype(d, fid, h1, tools); }
      };
      pop.append(b);
      // A type given to the parameter itself (by "Make a struct from its
      // use"): it overrides the prototype's, and can be taken back.
      if (given.type || given.name) {
        const msg = h("p", { class: "note" });
        const clear = h("button", { type: "button" }, "Remove the type given here");
        clear.onclick = async () => {
          clear.disabled = true;
          try {
            await send("PUT", `function/${fid}/variable`, { var: v.key, name: "", type: "" });
            analysisChanged();
            d.variables = (d.variables || []).filter((x) => x.var !== v.key);
            close();
            changed();
          } catch (err) {
            msg.textContent = err.message;
            clear.disabled = false;
          }
        };
        pop.append(h("p", { class: "note" }, "Given here: ", h("code", {}, [given.type, given.name].filter(Boolean).join(" ")),
          ". The struct it made stays on the ", h("a", { href: "#/declarations" }, "Declarations"), " page."), clear, msg);
      }
    }
  } else if (writable()) {
    const name = h("input", { type: "text", spellcheck: "false", placeholder: v.key, value: given.name || "", "aria-label": "Name" });
    const type = h("input", { type: "text", spellcheck: "false", placeholder: v.kind === "reg" ? "struct node*" : "struct cfg", value: given.type || "", "aria-label": "Type" });
    const msg = h("p", { class: "note" });
    const save = h("button", { type: "submit" }, "Save");
    const clear = h("button", { type: "button", disabled: !given.name && !given.type }, "Clear");
    const put = async (n, t) => {
      save.disabled = clear.disabled = true;
      msg.textContent = "Saving…";
      try {
        await send("PUT", `function/${fid}/variable`, { var: v.key, name: n, type: t });
        analysisChanged();
        d.variables = (d.variables || []).filter((x) => x.var !== v.key);
        if (n || t) d.variables.push({ var: v.key, name: n || null, type: t || null });
        close();
        changed();
      } catch (err) {
        msg.textContent = err.message;
        save.disabled = clear.disabled = false;
      }
    };
    const form = h("form", { class: "var-form" },
      h("label", {}, "Name", name), h("label", {}, "Type", type),
      h("span", { class: "btns" }, save, clear), msg);
    form.addEventListener("submit", (ev) => { ev.preventDefault(); put(name.value.trim(), type.value.trim()); });
    clear.onclick = () => put("", "");
    pop.append(form, h("p", { class: "note" }, v.kind === "reg"
      ? "One of the values the register holds along the function (each is a variable of its own: rax, rax_2)."
      : "A struct type makes the slot that struct: its members are shown by name."));
    setTimeout(() => name.focus(), 0);
  }
  if (writable()) {
    // A struct from the offsets the function reads and writes through it.
    const msg = h("p", { class: "note" });
    const b = h("button", { type: "button", title: "Declare a struct with a field at each offset the function uses through this pointer, and make this variable a pointer to it" }, "Make a struct from its use");
    b.onclick = async () => {
      b.disabled = true;
      msg.textContent = "Working…";
      try {
        const r = await send("POST", `function/${fid}/struct`, { var: v.key, apply: true });
        analysisChanged();
        d.variables = (d.variables || []).filter((x) => x.var !== v.key);
        d.variables.push({ var: v.key, name: given.name || null, type: `struct ${r.name}*` });
        close();
        changed();
      } catch (err) {
        msg.textContent = err.message;
        b.disabled = false;
      }
    };
    pop.append(h("div", { class: "var-struct" }, b, msg));
  }
  document.body.append(pop);
  const r = el.getBoundingClientRect();
  pop.style.left = `${Math.max(8, Math.min(window.innerWidth - pop.offsetWidth - 8, r.left + window.scrollX))}px`;
  pop.style.top = `${r.bottom + window.scrollY + 4}px`;
  document.addEventListener("keydown", onKey);
  setTimeout(() => document.addEventListener("mousedown", onOut), 0);
}

// Header files: directories of them, read as a compiler would (how is
// recorded), whose prototypes and types the decompiler uses; and looking
// a name up (what does fchown take again?).
async function renderHeaders(page, params) {
  title("Headers");
  const d = await api("headers");
  page.append(h("h1", {}, "Headers"),
    h("p", { class: "lede" }, "Header files the project's binaries were built with: their prototypes and types are used by the decompiler ",
      "(the binaries' debug information and the declarations win), and every declaration can be looked up here. ",
      "Each directory is preprocessed as a compiler would, with its target's predefined macros and the -D, -U and -I you give, and that is recorded."));
  // Look a name up.
  const q = h("input", { type: "search", placeholder: "Look a name up: fchown, struct stat, O_RDONLY…", value: params.get("q") || "", "aria-label": "Name to look up", spellcheck: "false", autocomplete: "off" });
  const kind = h("select", { "aria-label": "Kind" },
    [["", "Any kind"], ["function", "Functions"], ["struct", "Structs"], ["union", "Unions"], ["typedef", "Typedefs"], ["enum", "Enums"], ["macro", "Macros"]]
      .map(([v, t]) => h("option", { value: v, selected: (params.get("kind") || "") === v }, t)));
  const results = h("div", { class: "hdr-results" });
  let seq = 0;
  async function look() {
    const my = ++seq;
    const u = new URLSearchParams();
    if (q.value.trim()) u.set("q", q.value.trim());
    if (kind.value) u.set("kind", kind.value);
    history.replaceState(null, "", `#/headers${u.toString() ? "?" + u : ""}`);
    if (!q.value.trim()) { results.replaceChildren(); return; }
    try {
      const r = await api(`headers/lookup?${new URLSearchParams({ q: q.value.trim(), kind: kind.value, limit: 30 })}`);
      if (my !== seq) return;
      results.replaceChildren(...[
        r.rows.length ? null : h("p", { class: "note" }, d.sets.length ? "Nothing declared by that name." : "No headers in the project yet."),
        ...r.rows.map((x) => h("section", { class: "hdr-decl" },
          h("div", { class: "hdr-head" }, h("span", { class: "tag" }, x.kind), " ", h("code", { class: "hdr-name" }, x.name),
            h("span", { class: "path" }, ` ${x.file || ""}${x.line ? ":" + x.line : ""}`)),
          h("pre", { class: "code" }, highlightC(x.source || x.decl)),
          x.source && x.source !== x.decl && x.kind !== "macro"
            ? h("details", {}, h("summary", {}, x.kind === "function" ? "As the decompiler reads it" : "As laid out"), h("pre", { class: "code" }, highlightC(x.decl)))
            : null)),
        r.total > r.rows.length ? h("p", { class: "note" }, `${num(r.rows.length)} of ${num(r.total)}: be more precise.`) : null].filter(Boolean));
    } catch (err) {
      results.replaceChildren(errorBox(err));
    }
  }
  let timer = null;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(look, 200); });
  kind.addEventListener("change", look);
  page.append(h("div", { class: "controls" }, q, kind), results);
  if (q.value.trim()) look();
  // The directories.
  page.append(h("h2", {}, "Directories"));
  if (!d.sets.length) page.append(h("p", { class: "note" }, "None yet. ", writable() ? "Add one below, or " : "", "use ", h("code", {}, "kire db PROJECT headers add DIR -I DIR -D NAME=VALUE"), "."));
  for (const s of d.sets) {
    const sum = s.summary || {};
    const msg = h("span", { class: "note" });
    const tools = h("span", { class: "title-tools" });
    if (writable()) {
      const again = h("button", { type: "button", class: "quiet", title: "Read the files again (they changed); the analysis runs again" }, "Read again");
      again.onclick = async () => {
        again.disabled = true; msg.textContent = "Reading…";
        try { await send("POST", `headers/${s.id}/parse`, {}); route(); } catch (err) { msg.textContent = err.message; again.disabled = false; }
      };
      const rm = h("button", { type: "button", class: "quiet" }, "Remove");
      rm.onclick = async () => {
        if (!confirm(`Remove the headers of ${s.config.dir} from the project? The analysis runs again.`)) return;
        rm.disabled = true; msg.textContent = "Removing…";
        try { await send("DELETE", `headers/${s.id}`); route(); } catch (err) { msg.textContent = err.message; rm.disabled = false; }
      };
      tools.append(again, rm, msg);
    }
    const details = h("details", {}, h("summary", {}, `Files read and problems (${num(s.files_read)} files, ${num(sum.problem_count || 0)} problems)`));
    details.addEventListener("toggle", async () => {
      if (!details.open || details.dataset.loaded) return;
      details.dataset.loaded = "1";
      try {
        const r = (await api(`headers/${s.id}`)).report || {};
        details.append(
          h("h4", {}, "Predefined by the preset"), h("pre", { class: "code small" }, (r.predefined || []).join("\n") || "(none)"),
          h("h4", {}, "Problems"),
          (r.problems || []).length ? h("ul", { class: "hdr-problems" }, r.problems.map((p) => h("li", {}, h("code", {}, `${p.file || "(predefined)"}:${p.line}`), " ", p.message))) : h("p", { class: "note" }, "None."),
          h("h4", {}, "Files"),
          h("div", { class: "table-wrap" }, table(["File", { label: "Lines", num: true }, "SHA-256"], (r.files || []).map((f) => h("tr", {},
            h("td", { class: "code" }, f.path), h("td", { class: "num" }, num(f.lines)), h("td", { class: "code sub" }, f.sha256.slice(0, 16) + "…"))))));
      } catch (err) { details.append(errorBox(err)); }
    });
    page.append(h("section", { class: "hdr-set" },
      h("div", { class: "title-row" }, h("h3", {}, h("code", {}, s.config.dir)), tools),
      h("p", {}, h("code", { class: "hdr-cmd" }, sum.command_line || "")),
      h("p", { class: "note" }, `${num(sum.headers || 0)} headers, ${num(s.files_read)} files; ${num(sum.functions || 0)} functions, ${num(sum.structs || 0)} structs and unions, `,
        `${num(sum.typedefs || 0)} typedefs, ${num(sum.enums || 0)} enums, ${num(sum.macros || 0)} macros. Read ${s.parsed || ""} in ${sum.seconds}s.`),
      details));
  }
  if (!writable()) return;
  // Adding one.
  const dir = h("input", { type: "text", placeholder: "/usr/include or C:\\Program Files (x86)\\Windows Kits\\10\\Include\\10.0.22621.0\\um", "aria-label": "Directory", spellcheck: "false" });
  const preset = h("select", { "aria-label": "Compiler and target" }, h("option", { value: "" }, "The project's (from its first binary)"),
    d.presets.map((p) => h("option", { value: p.name }, `${p.name}: ${p.what}`)));
  const defines = h("textarea", { rows: 3, placeholder: "One per line: _GNU_SOURCE, WINVER=0x0A00", spellcheck: "false", "aria-label": "Defines (-D)" });
  const undefines = h("textarea", { rows: 1, placeholder: "One per line", spellcheck: "false", "aria-label": "Undefines (-U)" });
  const includes = h("textarea", { rows: 3, placeholder: "One per line: /usr/include/x86_64-linux-gnu", spellcheck: "false", "aria-label": "Include directories (-I)" });
  const files = h("textarea", { rows: 2, placeholder: "Only these headers (relative to the directory), one per line; empty: all", spellcheck: "false", "aria-label": "Only these headers" });
  const recursive = h("input", { type: "checkbox" });
  const msg = h("p", { class: "note", role: "status" });
  const lines = (t) => t.value.split("\n").map((x) => x.trim()).filter(Boolean);
  const form = h("form", { class: "hdr-add" },
    h("label", {}, "Directory", dir), h("label", {}, "Compiler and target (predefined macros)", preset),
    h("label", {}, "Defines (-D)", defines), h("label", {}, "Undefines (-U)", undefines),
    h("label", {}, "More include directories (-I, after the directory)", includes), h("label", {}, "Only these headers", files),
    h("label", { class: "check" }, recursive, " Also the headers in its subdirectories (usually they are included by those at the top)"),
    h("div", {}, h("button", { type: "submit" }, "Add and read")), msg);
  form.onsubmit = async (ev) => {
    ev.preventDefault();
    msg.textContent = "Reading the headers, then running the analysis again…";
    try {
      const r = await send("POST", "headers", { dir: dir.value.trim(), preset: preset.value, defines: lines(defines), undefines: lines(undefines),
        include_dirs: lines(includes), files: lines(files), recursive: recursive.checked });
      msg.textContent = `Read: ${num(r.report.functions)} functions, ${num(r.report.problem_count)} problems.`;
      route();
    } catch (err) {
      msg.textContent = err.message;
    }
  };
  page.append(h("h2", {}, "Add a directory"), form);
}

// The project's C declarations: structs, unions, enums, typedefs and
// prototypes of functions by name, for the decompiler.
async function renderDeclarations(page, params) {
  title("Declarations");
  const binary = params.get("binary") || "";
  const d = await api(`declarations${binary ? "?binary=" + enc(binary) : ""}`);
  page.append(h("h1", {}, "Declarations"),
    h("p", { class: "lede" }, "C declarations the decompiler uses in every binary of the project: structs, unions, enums and typedefs ",
      "(laid out for each binary's architecture), and prototypes of functions by name, for imports and for functions with that name. ",
      "A pointer to a declared struct shows its members (", h("code", {}, "p->next->value"), "). ",
      "Give a function without a name its prototype on its page, and a variable its type by selecting it in the decompiled code."));
  const ta = h("textarea", { class: "decl-text", spellcheck: "false", rows: 22, "aria-label": "Declarations", readonly: !writable(),
    placeholder: "struct node {\n    int value;\n    struct node *next;\n};\n\ntypedef struct node node_t;\n\nint list_sum(struct node *head);" });
  ta.value = d.text || "";
  const msg = h("span", { class: "note" });
  const save = h("button", { type: "button" }, "Save");
  const problems = h("div");
  const understood = h("div");
  const pick = h("select", { "aria-label": "Lay out for" }, h("option", { value: "" }, "64-bit (no binary)"),
    state.binaries.map((b) => h("option", { value: b.id, selected: String(b.id) === binary }, b.name)));
  pick.onchange = () => { setParams({ binary: [pick.value, ""] }, false); route(); };
  const showResult = (x) => {
    problems.replaceChildren(...(x.errors || []).length
      ? [h("h2", {}, "Problems"), h("p", { class: "note" }, "These declarations are left out until they are fixed."),
        h("ul", { class: "decl-errors" }, x.errors.map((e) => h("li", {}, h("button", { type: "button", class: "linkish" }, `line ${e.line}`), `: ${e.message}`)))]
      : []);
    for (const [i, b] of [...problems.querySelectorAll("button")].entries()) b.onclick = () => goLine(x.errors[i].line);
    understood.replaceChildren(...(x.declared || []).length
      ? [h("h2", {}, "As understood"), h("p", { class: "note" }, "Offsets and sizes in bytes. ", pick),
        h("pre", { class: "code decl-out" }, highlightC(x.declared.join("\n\n")))]
      : [h("p", { class: "note" }, "Nothing declared yet.")]);
  };
  const goLine = (n) => {
    const lines = ta.value.split("\n");
    const at = lines.slice(0, n - 1).reduce((a, l) => a + l.length + 1, 0);
    ta.focus();
    ta.setSelectionRange(at, at + (lines[n - 1] || "").length);
  };
  save.onclick = async () => {
    save.disabled = true;
    msg.textContent = "Saving…";
    try {
      const r = await send("PUT", "declarations", { text: ta.value });
      analysisChanged();
      msg.textContent = r.reanalyzing ? "Saved. The analysis works out again what the change reaches, in the background."
        : analysis.status && analysis.status.hold ? "Saved. The analysis is held: the change waits." : "Saved.";
      showResult({ ...(await api(`declarations${binary ? "?binary=" + enc(binary) : ""}`)) });
    } catch (err) {
      msg.textContent = err.message;
    }
    save.disabled = false;
  };
  ta.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); save.click(); }
    if (ev.key === "Tab" && !ev.shiftKey) { ev.preventDefault(); ta.setRangeText("    ", ta.selectionStart, ta.selectionEnd, "end"); }
  });
  page.append(ta, writable() ? h("div", { class: "toolbar" }, save, h("span", { class: "note" }, "Ctrl+Enter"), msg)
    : h("p", { class: "note" }, "The project is served read-only."), problems, understood);
  showResult(d);
}

// Edit a function's prototype (in place of its name): the one given, or
// the decompiler's signature to start from.
async function editPrototype(d, fid, h1, tools) {
  let start = d.prototype || "";
  if (!start) {
    try {
      const dec = await api(`function/${fid}/decompile`);
      start = (dec.text.split("\n").find((l) => l && !l.startsWith("//")) || "").trim();
    } catch { /* not on this computer: start empty */ }
  }
  const form = editor(start, {
    label: "Prototype", placeholder: "int parse(const char *s, struct cfg *c)  (empty: none)",
    save: async (decl) => { await send("PUT", `function/${fid}/prototype`, { decl }); analysisChanged(); },
    done: (saved) => { if (saved) route(); else { form.replaceWith(h1); tools.hidden = false; } },
  });
  form.classList.add("proto-edit");
  form.append(h("p", { class: "note" }, "As C writes it. Structs it uses are declared on the ",
    h("a", { href: "#/declarations" }, "Declarations"), " page. The name names the function too."));
  h1.replaceWith(form);
  tools.hidden = true;
}

// The function's comment: shown, and editable when the project is.
function functionComment(d, fid) {
  const box = h("section", { class: "fn-comment" });
  let text = d.comment || "";
  const draw = () => {
    box.replaceChildren();
    if (text) box.append(h("div", { class: "comment-text" }, text));
    if (writable()) {
      const b = h("button", { type: "button", class: "quiet" }, text ? "Edit the comment" : "Add a comment");
      b.onclick = () => {
        box.replaceChildren(editor(text, {
          multiline: true, label: "Comment on this function", placeholder: "What it does, what to look at… (Ctrl+Enter saves)",
          save: (t) => send("PUT", `function/${fid}/comment`, { text: t }),
          done: (saved, t) => { if (saved) text = t.trim(); draw(); },
        }));
      };
      box.append(h("p", {}, b));
    }
  };
  draw();
  return box;
}

async function renderBookmarks(page) {
  title("Bookmarks");
  const d = await api("bookmarks");
  page.append(h("h1", {}, "Bookmarks"));
  if (!d.rows.length) {
    page.append(h("p", { class: "note" }, writable()
      ? "No bookmarks yet. Bookmark a function from its page (☆ Bookmark)."
      : "No bookmarks."));
    return;
  }
  page.append(table(["Where", "Note", "Added", ""], d.rows.map((r) => {
    const where = r.function_id != null ? fnLink(r.function_id, r.function)
      : r.address ? h("code", {}, "0x" + r.address) : h("span", {}, "the binary");
    const note = h("td", {}, r.note || h("span", { class: "note" }, "—"));
    const tools = h("td", { class: "tools" });
    if (writable()) {
      const edit = h("button", { type: "button", class: "quiet" }, "Edit note");
      edit.onclick = () => {
        note.replaceChildren(editor(r.note, {
          label: "Note", placeholder: "A note",
          save: (t) => send("PUT", `bookmark/${r.id}`, { note: t }),
          done: (saved, t) => { if (saved) r.note = t.trim(); note.replaceChildren(r.note || h("span", { class: "note" }, "—")); },
        }));
      };
      const rm = h("button", { type: "button", class: "quiet" }, "Remove");
      rm.onclick = async () => {
        rm.disabled = true;
        try { await send("DELETE", `bookmark/${r.id}`); route(); } catch (err) { rm.disabled = false; rm.title = err.message; }
      };
      tools.append(edit, " ", rm);
    }
    return h("tr", {}, h("td", { class: "code" }, r.binary_id != null ? [binLink(r.binary_id, r.binary), " › "] : h("span", { class: "note" }, "(binary not in the project) "), where),
      note, h("td", { class: "nowrap" }, r.created), tools);
  })));
}

// Adding binaries: paths on the server's computer, or files from this one.
async function renderAdd(page) {
  title("Add binaries");
  page.append(h("h1", {}, "Add binaries"));
  if (!writable()) {
    page.append(h("p", { class: "note" }, "The project is served read-only (--read-only), so nothing can be added from here."));
    return;
  }
  const out = h("pre", { class: "output", hidden: true });
  const status = h("p", { class: "note", role: "status" });
  const deps = h("input", { type: "checkbox", checked: true });
  // (The system libraries they need directly analysed for functions, not
  // theirs followed: change 644.)
  const sysFns = h("input", { type: "checkbox" });
  // (Each file then unpacked in the emulator, change 646.)
  const unpackToo = h("input", { type: "checkbox" });
  // (Into a new project instead, made first; the server then works on it.
  // Change 624.)
  const newProject = h("input", { type: "text", spellcheck: "false", placeholder: "new project's name (empty: this project)", "aria-label": "Add to a new project" });
  const takeNew = () => { const n = newProject.value.trim(); newProject.value = ""; return n; };
  const followNew = async (r) => {
    if (r.project && r.project.current) {
      projects.current = r.project.current;
      notice(`Made ${baseName(r.project.current)} and opened it.`);
    }
  };
  const done = async (r) => {
    out.hidden = false;
    out.textContent += r.output || "";
    await reloadProject();
  };

  const paths = h("textarea", { rows: 4, spellcheck: "false", placeholder: "/usr/bin/ls\nC:\\Windows\\System32\\notepad.exe", "aria-label": "Paths, one per line" });
  const addPaths = h("button", { type: "submit" }, "Add");
  const byPath = h("form", { class: "add-form" },
    h("h2", {}, "From the server's computer"),
    h("p", { class: "note" }, "Full paths of executables, libraries, objects or archives, one per line, as the computer running ", h("code", {}, "db serve"), " sees them."),
    paths, h("p", {}, addPaths));
  byPath.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const list = paths.value.split("\n").map((x) => x.trim()).filter(Boolean);
    if (!list.length) return;
    addPaths.disabled = true;
    status.textContent = "Adding… (large binaries take a while)";
    try {
      const r = await send("POST", "binaries", { paths: list, deps: deps.checked, system_functions: deps.checked && sysFns.checked, unpack: unpackToo.checked, new_project: takeNew() });
      status.textContent = `Added ${plural(r.added.length, "binary", "binaries")}.`;
      paths.value = "";
      await followNew(r);
      await done(r);
    } catch (err) {
      status.textContent = err.message;
    }
    addPaths.disabled = false;
  });

  const files = h("input", { type: "file", multiple: true, "aria-label": "Files to upload" });
  const drop = h("div", { class: "drop" }, h("p", {}, "Drop files here, or ", files));
  const uploadAll = async (list) => {
    for (const file of list) {
      status.textContent = `Uploading ${file.name}…`;
      try {
        const np = takeNew();
        const r = await fetch(`/api/upload?name=${enc(file.name)}&deps=${deps.checked ? 1 : 0}${deps.checked && sysFns.checked ? "&system_functions=1" : ""}${unpackToo.checked ? "&unpack=1" : ""}${np ? "&new_project=" + enc(np) : ""}`, {
          method: "POST", headers: { "Content-Type": "application/octet-stream", Accept: "application/json" }, body: file,
        });
        const body = await r.json();
        if (!r.ok) throw new Error(body.error || `The server answered ${r.status}.`);
        status.textContent = `Added ${file.name} (kept as ${body.path}).`;
        await followNew(body);
        await done(body);
      } catch (err) {
        status.textContent = `${file.name}: ${err.message}`;
        return;
      }
    }
  };
  files.addEventListener("change", () => uploadAll([...files.files]));
  drop.addEventListener("dragover", (ev) => { ev.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (ev) => { ev.preventDefault(); drop.classList.remove("over"); uploadAll([...ev.dataTransfer.files]); });
  const upload = h("div", { class: "add-form" }, h("h2", {}, "From this computer"),
    h("p", { class: "note" }, "The files are copied next to the project (", h("code", {}, baseName(state.project.meta.file || "project") + ".files"), "), then added."),
    drop);

  page.append(h("p", {}, h("label", {}, deps, " Also add the libraries they need (searched on the server's computer)")),
    h("p", {}, h("label", { title: "By default a system library (the Windows directory, /usr/lib) is added with its exports only" }, sysFns,
      " Analyse the system libraries they need for functions too (their own libraries not followed)")),
    h("p", {}, h("label", { title: "Each file's start is run in Kire's emulator (not on this computer) until it jumps into code it wrote; a file that unpacks nothing stays as it is" }, unpackToo,
      " Then unpack them (a packed program's code, an installer's files)")),
    h("p", {}, h("label", {}, "Into a new project: ", newProject)),
    h("div", { class: "cols" }, byPath, upload), status, out);
}

// A function's exception handling: its handler and the protected ranges
// of its code, or the function it is a funclet of.
function ehSection(x, here) {
  const all = [...(x.functions || []), ...(x.funclets || [])];
  if (!all.length) return null;
  const ref = (a) => (a.id != null && a.id !== Number(here)
    ? h("a", { href: `#/f/${a.id}` }, h("code", {}, a.name || "0x" + a.address))
    : h("code", {}, a.name && a.id !== Number(here) ? a.name : "0x" + a.address));
  const kids = [h("h2", {}, "Exception handling")];
  for (const e of x.functions || []) {
    if (e.parent) {
      kids.push(h("p", { class: "lede" }, "A funclet of ", ref(e.parent),
        e.role ? [": the code of ", h("code", {}, e.role), ", compiled as a function of its own and run by the exception handler."] : "."));
    }
    if (e.handler || e.handler_name) {
      kids.push(h("p", { class: "lede" }, e.handler ? "Handler " : "Personality routine ",
        e.handler ? ref(e.handler) : h("code", {}, e.handler_name),
        ` — ${e.scheme}`, e.data ? [`; ${e.data_kind} at `, h("code", {}, "0x" + e.data)] : "", "."));
    }
    for (const n of e.notes || []) kids.push(h("p", { class: "note" }, n));
    if (e.regions.length) {
      const outlineLines = [];
      for (const r of e.regions) {
        outlineLines.push(`try [0x${r.begin}..0x${r.end}] {`);
        for (const a of r.actions) {
          const tgt = a.target.name || `0x${a.target.address}`;
          const flt = a.filter ? ` (filter ${a.filter.name || "0x" + a.filter.address})` : "";
          outlineLines.push(`  ${a.text} -> ${tgt}${flt}`);
        }
        outlineLines.push("}");
      }
      kids.push(h("pre", { class: "code", style: "overflow:auto;padding:8px 10px;border:1px solid var(--rule);border-radius:8px;background:var(--surface);margin:6px 0;" }, outlineLines.join("\n")));
      kids.push(table(["Protected code", "When an exception arrives there"], e.regions.map((r) => h("tr", {},
        h("td", { class: "code" }, `0x${r.begin} – 0x${r.end}`),
        h("td", {}, r.actions.map((a, i) => h("div", {}, h("code", {}, a.text), " → ",
          a.target.id != null && a.target.id !== Number(here) ? ref(a.target) : h("span", {}, "code at ", h("code", {}, "0x" + a.target.address)),
          a.filter ? [" (filter ", ref(a.filter), ")"] : "")))))));
    } else if (e.scheme && !e.parent && e.handler) {
      kids.push(h("p", { class: "note" }, "No protected ranges: the handler only runs while the stack is unwound through this function."));
    }
  }
  if ((x.funclets || []).length) {
    kids.push(h("h3", {}, "Funclets"),
      h("p", { class: "note" }, "Catch blocks, cleanups, filters and __finally blocks of this function, compiled as functions of their own."),
      table(["Funclet", "What it is"], x.funclets.map((e) => h("tr", {}, h("td", {}, ref(e.start)), h("td", {}, h("code", {}, e.role || ""))))));
  }
  return kids;
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

const TYPE_SOURCES = { dwarf: "DWARF", pdb: "PDB", rtti: "RTTI", dotnet: ".NET", jvm: "JVM" };
const typeSources = (s) => String(s || "").split(",").filter(Boolean).map((x) => TYPE_SOURCES[x] || x).join(", ");
const TYPE_SOURCE_HELP = "DWARF and PDB are debug information; RTTI is C++ run-time type information; .NET and JVM come from managed class metadata";

function typeLink(id, text) {
  return id == null ? h("span", {}, text) : h("a", { href: `#/t/${id}` }, text);
}

function typeControls(params) {
  const kind = h("select", { "aria-label": "Kind of type" },
    [["", "All kinds"], ["class", "Classes"], ["struct", "Structs"], ["union", "Unions"], ["enum", "Enums"], ["typedef", "Typedefs"]]
      .map(([v, t]) => h("option", { value: v, selected: (params.get("kind") || "") === v }, t)));
  const sort = h("select", { "aria-label": "Sort types" },
    [["name", "By name"], ["size", "Largest first"], ["members", "Most members first"], ["derived", "Most derived first"]]
      .map(([v, t]) => h("option", { value: v, selected: (params.get("sort") || "name") === v }, t)));
  const all = h("input", { type: "checkbox", checked: params.get("all") === "1" });
  const query = () => ({ ...(kind.value && { kind: kind.value }), ...(sort.value !== "name" && { sort: sort.value }), ...(all.checked && { all: "1" }) });
  return { query, controls: [kind, sort, h("label", { title: "Types of the C and C++ standard libraries and the compiler's run time" }, all, "Standard library")] };
}

function typeRow(r, withBinary) {
  const bases = r.kind === "typedef" && r.underlying ? "= " + r.underlying
    : r.header.includes(" : ") ? ": " + r.header.slice(r.header.indexOf(" : ") + 3) : null;
  return h("tr", {},
    withBinary ? h("td", {}, binLink(r.binary_id, r.binary)) : null,
    h("td", { class: "code" }, h("a", { href: `#/t/${r.id}` }, r.name),
      bases ? h("span", { class: "sub mono" }, bases) : null,
      r.source_file ? h("span", { class: "sub", title: r.source_file }, `${baseName(r.source_file)}:${r.source_line}`) : null),
    h("td", {}, r.kind),
    h("td", { class: "num" }, r.size != null ? num(r.size) : h("span", { class: "note" }, "?")),
    h("td", { class: "num" }, r.members ? num(r.members) : h("span", { class: "note" }, "0")),
    h("td", { class: "num" }, r.derived ? num(r.derived) : h("span", { class: "note" }, "0")),
    h("td", { class: "found", title: TYPE_SOURCE_HELP }, typeSources(r.sources)));
}

const TYPE_HEADER = (withBinary) => [...(withBinary ? ["Binary"] : []), "Type", "Kind", { label: "Size", num: true },
  { label: "Members", num: true }, { label: "Derived", num: true }, "Found in"];

async function typesTab(body, d, params) {
  const id = d.binary.id;
  if (!d.counts.types_scanned) {
    body.append(h("p", { class: "note" }, "Types weren't looked for when this binary was added. Add it again with ",
      h("code", {}, "kire db PROJECT add FILE"), " to find them (unchanged files are quick to add)."));
    return;
  }
  if (!d.counts.types_all) {
    body.append(h("p", { class: "note" }, "No types were found. They come from debug information (DWARF, or a PDB file) and from C++ run-time type information, and this binary has neither."));
    return;
  }
  const c = typeControls(params);
  await pagedSearch(body, {
    placeholder: "Search types (substring, or * and ? wildcards)",
    initial: params.get("q"), offset: Number(params.get("offset")) || 0, controls: c.controls,
    fetch: (q, offset, limit) => api(`binary/${id}/types?` + new URLSearchParams({ q, offset, limit, ...c.query() })),
    hash: (q, offset) => hashFor(`#/b/${id}/types`, q, offset, c.query()),
    header: () => TYPE_HEADER(false),
    row: (r) => typeRow(r, false),
    empty: (q) => (q ? "No type matches." : "No types outside the standard library. Tick Standard library to see those."),
  });
}

// Structs from how the whole program uses its pointers: each with the
// functions whose parameters point to one; renamed here, edited by copying
// into the declarations (whose structs win).
async function structsTab(body, id, params) {
  // (A page at a time, filtered by the server: libcef.dll has 576,000.)
  const page = (q) => api(`binary/${id}/structs?` + new URLSearchParams({ q, offset: 0, limit: 300 }));
  let d = await page(params.get("q") || "");
  const all = params.get("q") ? (await page("")).total : d.total;
  if (!all) {
    body.append(h("p", { class: "note" }, "No structs were recovered. They come from the whole-program analysis: pointers read and written at fixed offsets, joined where they are passed, returned and stored. Projects made before it existed need ",
      h("code", {}, "kire db PROJECT analyze"), "."));
    return;
  }
  body.append(h("p", { class: "note" },
    `${plural(all, "struct")} from how the program uses its pointers: a field at each offset read or written through them, `,
    "joined where pointers are passed to functions, returned and stored in fields. Debug information's types and the declarations win. ",
    "Names and fields are made up: rename a struct here, or copy it into the declarations to name its fields."));
  const filter = h("input", { type: "search", placeholder: "Filter by struct or function", value: params.get("q") || "", "aria-label": "Filter structs" });
  const list = h("div", { class: "rstructs" });
  body.append(h("div", { class: "controls" }, filter), list);
  function show() {
    const shown = d.structs;
    list.replaceChildren(...shown.map((s) => structCard(id, s)),
      d.total > shown.length ? h("p", { class: "note" }, `And ${num(d.total - shown.length)} more: filter to find them.`) : "");
    if (!shown.length) list.append(h("p", { class: "note" }, "No struct matches."));
  }
  let timer = null, asked = 0;
  filter.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const q = filter.value.trim();
      const me = ++asked;
      const got = await page(q);
      if (me !== asked) return;
      d = got;
      show();
      const u = new URLSearchParams(); if (q) u.set("q", q);
      history.replaceState(null, "", `#/b/${id}/structs${u.toString() ? "?" + u : ""}`);
    }, 250);
  });
  show();
}

function structCard(id, s) {
  const users = s.used_by.map((u, i) => [i ? ", " : "", fnLink(u.function_id, u.function),
    h("span", { class: "sub" }, u.result ? " (result)" : ` (a${u.param + 1})`)]);
  const more = s.used_by_total > s.used_by.length ? ` and ${num(s.used_by_total - s.used_by.length)} more` : "";
  const tools = h("span", { class: "title-tools" });
  if (writable()) {
    const msg = h("span", { class: "note" });
    const rename = h("button", { type: "button", class: "quiet" }, "Rename");
    rename.onclick = async () => {
      const name = prompt(`New name for struct ${s.name} (empty: the name made up)`, s.name);
      if (name == null || name.trim() === s.name) return;
      try {
        await send("PUT", `binary/${id}/struct/${enc(s.name)}`, { name: name.trim() });
        route();
      } catch (err) { msg.textContent = err.message; }
    };
    const copy = h("button", { type: "button", class: "quiet", title: "Add this declaration to the project's declarations, to name its fields and change their types there" }, "Edit in the declarations");
    copy.onclick = async () => {
      try {
        const cur = await api("declarations");
        const text = cur.text || "";
        if (!text.includes(`struct ${s.name} {`)) {
          await send("PUT", "declarations", { text: (text.trim() ? text.trimEnd() + "\n\n" : "") + s.decl });
        }
        location.hash = "#/declarations";
      } catch (err) { msg.textContent = err.message; }
    };
    tools.append(rename, copy, msg);
  }
  return h("section", { class: "rstruct" },
    h("div", { class: "title-row" }, h("h3", { id: `s-${s.name}` }, s.name), tools),
    h("pre", { class: "code" }, highlightC(s.decl.trimEnd())),
    users.length ? h("p", { class: "sub" }, "Pointed to by ", users, more, ".") : null);
}

async function renderTypes(page, params) {
  title("Types");
  page.append(h("h1", {}, "Types"),
    h("p", { class: "lede" }, "Classes, structs, unions, enums and typedefs in every binary of the project. They come from debug information (DWARF, or PDB files) and, for C++ classes with virtual functions, from run-time type information, which is there even in stripped binaries."));
  const tc = typeControls(params);
  await pagedSearch(page, {
    placeholder: "Search all types (substring, or * and ? wildcards)",
    initial: params.get("q"), offset: Number(params.get("offset")) || 0, controls: tc.controls,
    fetch: (q, offset, limit) => api("types?" + new URLSearchParams({ q, offset, limit, ...tc.query() })),
    hash: (q, offset) => hashFor("#/types", q, offset, tc.query()),
    header: () => TYPE_HEADER(true),
    row: (r) => typeRow(r, true),
    empty: (q) => (q ? "No type matches." : "No types are stored. Binaries added with --no-types, or before types were looked for, have none."),
  });
}

// `{virtual override thunk({offset(-32)}, zoo::Dog::name() const)}` reads
// better as the function it adjusts `this` for.
function thunkText(name) {
  if (String(name).startsWith("[thunk]:")) {
    // MSVC: `[thunk]:public: virtual int __cdecl C::f`vtordisp{-4,0}'(void) const`.
    return { name: name.slice(8).replace(/`vtordisp(ex)?\{[^}]*\}'/, ""), note: "thunk: vtordisp" };
  }
  const m = /^\{virtual override thunk\(\{(virtual )?offset\(([^)]*)\)\}, (.*)\)\}$/.exec(name || "");
  if (!m) return { name, note: null };
  if (m[1]) return { name: m[3], note: "thunk: this from the vtable" };
  const n = Number(m[2]);
  return { name: m[3], note: `thunk: this ${n < 0 ? "−" : "+"} ${Math.abs(n)}` };
}

// The qualified name in a demangled function name, without return type,
// calling convention and arguments (like the server's).
function qualifiedName(d) {
  d = String(d || "");
  let depth = 0, open = -1;
  for (let i = d.length - 1; i >= 0; i--) {
    if (d[i] === ")") depth++;
    else if (d[i] === "(" && --depth === 0) { open = i; break; }
  }
  const head = open < 0 ? d : d.slice(0, open);
  let angle = 0, quoted = false, start = 0;
  for (let i = 0; i < head.length; i++) {
    const c = head[i];
    if (c === "`") quoted = true;
    else if (c === "'") quoted = false;
    else if (c === "<") angle++;
    else if (c === ">") angle--;
    else if (c === " " && !angle && !quoted) start = i + 1;
  }
  return head.slice(start).trim();
}

function classOf(d) {
  const q = qualifiedName(d);
  let angle = 0, quoted = false, last = -1;
  for (let i = 0; i < q.length - 1; i++) {
    const c = q[i];
    if (c === "`") quoted = true;
    else if (c === "'") quoted = false;
    else if (c === "<") angle++;
    else if (c === ">") angle--;
    else if (c === ":" && q[i + 1] === ":" && !angle && !quoted) last = i;
  }
  return last < 0 ? null : q.slice(0, last);
}

const isLayout = (m) => ["base", "virtual base", "vptr", "field"].includes(m.kind);

function layoutTable(t, members) {
  const fields = members.filter((m) => isLayout(m) && m.offset != null)
    .sort((a, b) => a.offset - b.offset || (a.bit_offset ?? 0) - (b.bit_offset ?? 0));
  const rows = [];
  let end = 0; // the first byte after what's laid out so far
  const pad = (from, to) => rows.push(h("tr", { class: "pad" }, h("td", { class: "num addr" }, num(from)),
    h("td", { class: "num" }, num(to - from)), h("td", { colspan: 2 }, "padding")));
  for (const m of fields) {
    if (m.offset > end && m.bit_size == null) pad(end, m.offset);
    const what = m.kind === "base" || m.kind === "virtual base"
      ? [typeLink(m.type_id, m.name), " ", h("span", { class: "tag" }, m.kind === "base" ? "base class" : "virtual base")]
      : m.kind === "vptr" ? [h("span", {}, m.name || "vptr"), " ", m.name === "__vbptr"
        ? h("span", { class: "tag", title: "Pointer to the table of where the virtual bases are" }, "virtual base pointer")
        : h("span", { class: "tag", title: "Pointer to the vtable" }, "vtable pointer")]
      : h("span", {}, m.name);
    const typ = m.kind === "field" ? typeLink(m.type_id, m.type) : h("span", { class: "note" }, m.kind === "vptr" ? m.type : "");
    rows.push(h("tr", { class: m.kind === "field" ? null : "basecls" },
      h("td", { class: "num addr" }, m.bit_size != null ? `${num(m.offset)}:${m.bit_offset}` : num(m.offset)),
      h("td", { class: "num" }, m.bit_size != null ? `${m.bit_size} bit${m.bit_size === 1 ? "" : "s"}` : m.size != null ? num(m.size) : "?"),
      h("td", { class: "code" }, what, m.flags.length ? h("span", { class: "sub" }, m.flags.join(", ")) : null),
      h("td", { class: "code" }, typ)));
    const size = m.bit_size != null ? Math.ceil((m.bit_offset + m.bit_size) / 8) : (m.size ?? 0);
    end = Math.max(end, m.offset + size);
  }
  // Virtual bases go where the complete object puts them, so the type
  // alone may not say where.
  const floating = members.filter((m) => m.kind === "virtual base" && m.offset == null);
  for (const m of floating) {
    rows.push(h("tr", { class: "basecls" }, h("td", { class: "num addr", title: "Placed by the complete object" }, "?"),
      h("td", { class: "num" }, m.size != null ? num(m.size) : "?"),
      h("td", { class: "code" }, typeLink(m.type_id, m.name), " ", h("span", { class: "tag" }, "virtual base"),
        h("span", { class: "sub" }, "Where it goes depends on the complete object. In an object of exactly this type it comes after the members above.")),
      h("td", {})));
  }
  if (t.size != null && t.kind !== "union" && fields.length && end < t.size) {
    if (floating.length) {
      rows.push(h("tr", { class: "pad" }, h("td", { class: "num addr" }, num(end)), h("td", { class: "num" }, num(t.size - end)),
        h("td", { colspan: 2 }, "virtual bases and padding")));
    } else pad(end, t.size);
  }
  return rows.length ? table([{ label: "Offset", num: true }, { label: "Size", num: true }, "Member", "Type"], rows) : null;
}

function methodFunctions(functions) {
  // By the method's name in the class: `speak`, `~Dog`.
  const by = new Map();
  for (const f of functions) {
    if (!by.has(f.method)) by.set(f.method, []);
    by.get(f.method).push(f);
  }
  return by;
}

async function renderType(page, id, given = null) {
  const d = given || await api(`type/${id}?users=0`);
  const t = d.type;
  title(`${t.name} · ${t.binary}`);
  markSidebar(t.binary_id);
  page.append(h("p", { class: "crumbs" }, binLink(t.binary_id, t.binary), " › ", h("a", { href: `#/b/${t.binary_id}/types` }, "Types")),
    h("h1", { class: "fn-name" }, t.name));
  if (t.header !== `${t.kind} ${t.name}`) page.append(h("p", { class: "path" }, t.header));
  const facts = [["Kind", t.kind], ["Size", t.size != null ? `${num(t.size)} bytes` : "Not known"]];
  if (t.underlying) facts.push([t.kind === "enum" ? "Stored as" : "Same as", t.underlying]);
  if (t.source_file) facts.push(["Source", h("span", { title: t.source_file }, `${baseName(t.source_file)}:${t.source_line}`)]);
  facts.push(["Found in", h("span", { title: TYPE_SOURCE_HELP }, typeSources(t.sources))]);
  if (d.vtables.length) facts.push(["Vtables", num(d.vtables.length)]);
  page.append(h("dl", { class: "facts" }, facts.map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v)))));
  if (t.sources === "rtti") {
    page.append(h("p", { class: "note" }, "Only run-time type information describes this class, so its base classes and virtual functions are known but not its fields."));
  }
  if (t.system) page.append(h("p", { class: "note" }, "A type of the standard library or the compiler's run time."));

  if ((t.sources || "").includes("dotnet") || (t.sources || "").includes("jvm")) {
    const langLabel = (t.sources || "").includes("jvm") ? "Java" : "C#";
    const csBox = h("div", { style: "margin: 12px 0;" });
    const csBtn = h("button", { type: "button", class: "button" }, `Decompile class (${langLabel})`);
    const csOut = h("div");
    csBtn.onclick = async () => {
      csBtn.disabled = true;
      csBtn.textContent = "Decompiling…";
      try {
        const res = await api(`type/${t.id}/decompile`);
        csOut.replaceChildren(h("pre", { class: "code", style: "overflow:auto;padding:12px;border:1px solid var(--rule);border-radius:8px;background:var(--surface);max-height:70vh;" }, res.text));
        csBtn.textContent = "Hide decompiled class";
        csBtn.disabled = false;
        csBtn.onclick = () => {
          csOut.hidden = !csOut.hidden;
          csBtn.textContent = csOut.hidden ? "Show decompiled class" : "Hide decompiled class";
        };
      } catch (err) {
        csOut.replaceChildren(h("p", { class: "note" }, err.message));
        csBtn.textContent = `Decompile class (${langLabel})`;
        csBtn.disabled = false;
      }
    };
    csBox.append(csBtn, csOut);
    page.append(csBox);
  }

  const layout = layoutTable(t, d.members);
  if (layout) page.append(h("h2", {}, t.kind === "union" ? "Members" : "Layout"), layout);

  const statics = d.members.filter((m) => m.kind === "static");
  if (statics.length) {
    page.append(h("h2", {}, "Static members"), table(["Member", "Type"], statics.map((m) =>
      h("tr", {}, h("td", { class: "code" }, m.name), h("td", { class: "code" }, typeLink(m.type_id, m.type))))));
  }

  const enums = d.members.filter((m) => m.kind === "enumerator");
  if (enums.length) {
    page.append(h("h2", {}, "Values"), table(["Name", { label: "Value", num: true }, { label: "Hex", num: true }], enums.map((m) =>
      h("tr", {}, h("td", { class: "code" }, m.name), h("td", { class: "num" }, String(m.value)),
        h("td", { class: "num addr" }, m.value < 0 ? "" : "0x" + Number(m.value).toString(16))))));
  }

  // Methods, linked to their code: through the primary vtable for virtual
  // ones, and by name for the rest.
  const methods = d.members.filter((m) => m.kind === "method");
  const primary = d.vtables.find((v) => v.object_offset === 0);
  const named = methodFunctions(d.functions);
  const linked = new Set();
  if (methods.length) {
    page.append(h("h2", {}, "Methods"), table(["Declaration", "Code"], methods.map((m) => {
      let code = [];
      const entry = m.slot != null && primary ? primary.entries.find((e) => e.slot === m.slot) : null;
      if (entry && entry.function_id != null) {
        code = [fnLink(entry.function_id, "0x" + entry.address)];
        linked.add(entry.function_id);
      } else {
        code = (named.get(m.name) || []).map((f, i) => { linked.add(f.id); return [i ? ", " : "", fnLink(f.id, "0x" + f.address)]; });
      }
      const flags = m.flags.filter((x) => x !== "virtual" && x !== "pure");
      return h("tr", {},
        h("td", { class: "code" }, m.flags.includes("virtual") ? h("span", { class: "kw" }, "virtual ") : null, m.decl,
          m.flags.includes("pure") ? " = 0" : null,
          m.slot != null ? h("span", { class: "sub" }, `vtable slot ${m.slot}`) : null,
          flags.length ? h("span", { class: "sub" }, flags.join(", ")) : null),
        h("td", { class: "code" }, code.length ? code : h("span", { class: "note" }, m.flags.includes("pure") ? "none (pure)" : "not in the binary")));
    })));
  }
  // Functions named as methods that the type information doesn't list
  // (stripped binaries, or methods only RTTI or symbols know about).
  const others = d.functions.filter((f) => !linked.has(f.id));
  if (others.length) {
    page.append(h("h2", {}, methods.length ? "Other functions of the class" : "Functions of the class"),
      table([{ label: "Address", num: true }, "Function", { label: "Size", num: true }], others.map((f) =>
        h("tr", {}, h("td", { class: "addr num" }, f.address), h("td", { class: "code" }, fnLink(f.id, f.demangled || f.label)),
          h("td", { class: "num" }, num(f.size))))));
  }

  for (const v of d.vtables) {
    page.append(h("h2", {}, v.object_offset ? `Vtable for the base at offset ${v.object_offset}` : "Vtable"),
      h("p", { class: "note" }, `At 0x${v.address}, ${plural(v.slots, "slot")}.`),
      table([{ label: "Slot", num: true }, "Function", { label: "Address", num: true }], v.entries.map((e) => {
        if (e.address === "0") return h("tr", {}, h("td", { class: "num" }, e.slot), h("td", { class: "note" }, "empty"), h("td", {}));
        const th = thunkText(e.demangled || e.label);
        const cls = classOf(th.name);
        const inherited = cls && cls !== t.name ? cls : null;
        return h("tr", {},
          h("td", { class: "num" }, e.slot),
          h("td", { class: "code" }, e.function_id != null ? fnLink(e.function_id, th.name || e.label) : h("span", { class: "note" }, "not a known function"),
            th.note ? [" ", h("span", { class: "tag", title: "Adjusts the this pointer, then jumps to the function" }, th.note)] : null,
            inherited ? h("span", { class: "sub" }, `inherited from ${inherited}`) : null),
          h("td", { class: "addr num" }, e.address));
      })));
  }

  const cols = [];
  if (d.derived.length) {
    cols.push(h("div", {}, h("h2", {}, `Derived classes (${num(d.derived.length)})`),
      h("ul", { class: "deplist" }, d.derived.map((x) => h("li", {}, h("span", { class: "lib" }, typeLink(x.id, x.name)),
        h("span", {}, x.how === "virtual base" ? h("span", { class: "tag" }, "virtual") : null))))));
  }
  if (d.elsewhere.length) {
    cols.push(h("div", {}, h("h2", {}, "In other binaries"),
      h("ul", { class: "deplist" }, d.elsewhere.map((x) => h("li", {}, h("span", {}, h("a", { href: `#/t/${x.id}`, title: x.path }, x.binary),
          d.elsewhere.filter((y) => y.binary === x.binary).length > 1 || x.binary === t.binary ? h("span", { class: "where" }, x.path) : null),
        h("span", { class: "note" }, [x.size != null ? `${num(x.size)} bytes` : null, typeSources(x.sources)].filter(Boolean).join(", ")))))));
  }
  if (cols.length) page.append(h("div", { class: "cols" }, cols));

  if (d.used_by !== null && d.used_by !== undefined) {
    usedBy(page, d.used_by, t.binary_id);
  } else {
    const usedBox = h("div", {}, h("h2", { id: "used-by" }, "Used by"), h("p", { class: "note" }, "Finding references…"));
    page.append(usedBox);
    api(`type/${t.id}/users`).then((u) => {
      if (!usedBox.isConnected) return;
      usedBox.replaceChildren();
      if (u) usedBy(usedBox, u, t.binary_id);
      else usedBox.remove();
    }).catch(() => {
      if (usedBox.isConnected) usedBox.replaceChildren(h("h2", { id: "used-by" }, "Used by"), h("p", { class: "note" }, "Could not load references."));
    });
  }

  const asLabel = (t.sources || "").includes("jvm") ? "As Java" : (t.sources || "").includes("dotnet") ? "As C#" : "As C++";
  page.append(h("details", { class: "as-text" }, h("summary", {}, asLabel), h("pre", {}, d.text)));
}

// Where a type is used in its binary: the types with a member of it,
// the globals of it, the functions taking or returning it, and the fields
// read and written through its pointers.
function usedBy(page, u, bid = null) {
  if (!u) return;
  const empty = !u.members.length && !u.globals.length && !u.functions.length && !u.fields.length;
  page.append(h("h2", { id: "used-by" }, "Used by"));
  if (empty) {
    page.append(h("p", { class: "note" }, "Nothing the debug information, the analysis or the project shows."));
    return;
  }
  // A long list folded (its heading says how many).
  const part = (title, n, content) => page.append(n > 30
    ? h("details", { class: "used-by" }, h("summary", {}, `${title} (${num(n)})`), content)
    : h("div", {}, h("h3", {}, `${title} (${num(n)})`), content));
  if (u.names && u.names.length > 1) {
    page.append(h("p", { class: "note" }, `As ${u.names.join(" and ")} (a typedef and what it names count as one).`));
  }
  if (u.members.length) {
    part("Members of other types", u.members.length,
      table(["Type", "Member", { label: "Offset", num: true }], u.members.map((m) =>
        h("tr", {}, h("td", { class: "code" }, typeLink(m.type_id, m.type)),
          h("td", { class: "code" }, `${m.member_type} ${m.member}`, m.member_kind === "static" ? h("span", { class: "sub" }, "static") : null),
          h("td", { class: "num" }, m.offset == null ? "" : num(m.offset))))));
  }
  if (u.globals.length) {
    part("Globals", u.globals.length,
      table([{ label: "Address", num: true }, "Global"], u.globals.map((g) =>
        // (Its address: the data there, the type laid over it.)
        h("tr", {}, h("td", { class: "addr num" }, bid == null ? g.address : h("a", { href: `#/b/${bid}/data?at=0x${g.address}` }, g.address)),
          h("td", { class: "code" }, `${g.type} ${g.name}`)))));
  }
  if (u.functions.length) {
    part("Functions taking or returning it", u.functions.length,
      table([{ label: "Address", num: true }, "Function", "How"], u.functions.map((f) =>
        h("tr", {}, h("td", { class: "addr num" }, f.address), h("td", { class: "code" }, fnLink(f.function_id, f.function)),
          h("td", { class: "code" }, f.how.join(", "))))));
  }
  if (u.fields.length) {
    part("Fields read and written through its pointers", u.fields.length,
      table([{ label: "Offset", num: true }, "Field", { label: "Functions", num: true }, { label: "Writes", num: true }, "Where"], u.fields.map((f) =>
        h("tr", {}, h("td", { class: "num addr" }, "0x" + f.offset), h("td", { class: "code" }, f.field || h("span", { class: "note" }, "none at this offset")),
          h("td", { class: "num" }, num(f.functions)), h("td", { class: "num" }, num(f.writes)),
          h("td", {}, h("details", {}, h("summary", {}, plural(f.refs.length, "access", "accesses")),
            h("ul", { class: "deplist" }, f.refs.map((r) => h("li", {}, fnLink(r.function_id, r.function),
              h("span", { class: "note" }, ` ${r.access}, through ${r.through}`))))))))));
  }
  if (u.truncated) page.append(h("p", { class: "note" }, "Not all shown: there are more."));
}

// The disassembly as a listing or as a graph of basic blocks.
function viewPref() {
  try { return localStorage.getItem("rsobjdump-view") === "graph" ? "graph" : "listing"; } catch { return "listing"; }
}
function blocksPref() {
  try { return localStorage.getItem("rsobjdump-blocks") !== "0"; } catch { return true; }
}

// What to show beside the disassembly: "source", "decompiled", "compare"
// or "off".
function besidePref(hasSource) {
  let saved = null;
  try { saved = localStorage.getItem("rsobjdump-beside"); } catch { /* storage unavailable */ }
  if (saved === "1") saved = "source";
  if (saved === "0") saved = "off";
  if (saved === "off") return "off";
  if (!window.matchMedia("(min-width: 1000px)").matches && !saved) return "off";
  if (saved === "decompiled") return "decompiled";
  if (saved === "decompiled-only") return "decompiled-only";
  if (saved === "recompiled") return "recompiled";
  if (saved === "compare") return hasSource ? "compare" : "decompiled";
  return hasSource ? "source" : "decompiled";
}

// The decompiled code compiled with the compiler and options the binary
// was built with, here or on a compile server, and the machine code it
// makes next to the binary's: aligned, the differences marked, a score.
function recompiledView(fid) {
  const wrap = h("div", { class: "recomp" });
  const serverSel = h("select", { "aria-label": "Where to compile" }, h("option", { value: "" }, "this machine"));
  const go = h("button", { type: "button" }, "Recompile");
  const status = h("span", { class: "note" });
  const body = h("div");
  wrap.append(h("div", { class: "toolbar" },
    h("label", { title: "gcc and clang run on the machine the viewer runs on; MSVC needs a compile server (see the Compiler tab)" }, "Compile on ", serverSel),
    go, status), body);
  api("compile/servers").then((r) => {
    for (const s of r.servers || []) serverSel.append(h("option", { value: s.name }, s.name));
    try {
      const saved = localStorage.getItem("rsobjdump-recompile-server");
      if (saved && [...serverSel.options].some((o) => o.value === saved)) serverSel.value = saved;
    } catch { /* storage unavailable */ }
  }).catch(() => { /* no servers */ }).finally(run);
  serverSel.addEventListener("change", () => {
    try { localStorage.setItem("rsobjdump-recompile-server", serverSel.value); } catch { /* storage unavailable */ }
  });
  go.onclick = run;
  const mnem = (t) => {
    const pre = new Set(["rep", "repz", "repnz", "repe", "repne", "lock", "bnd", "notrack", "data16", "addr32", "cs", "ds", "es", "fs", "gs", "ss"]);
    const out = [];
    for (const w of (t || "").trim().split(/\s+/)) { out.push(w); if (!pre.has(w)) break; }
    return out.join(" ");
  };
  async function run() {
    status.textContent = "Compiling…";
    go.disabled = true;
    let r;
    try {
      r = await api(`function/${fid}/recompile` + (serverSel.value ? `?server=${enc(serverSel.value)}` : ""));
    } catch (err) {
      status.textContent = "";
      go.disabled = false;
      body.replaceChildren(h("p", { class: "note" }, err.message));
      return;
    }
    go.disabled = false;
    status.textContent = `${r.command} · on ${r.via} · ${r.compile_seconds}s`;
    if (r.compiled === false) {
      body.replaceChildren(h("p", { class: "note" }, "The decompiled code doesn't compile:"), h("pre", { class: "recomp-errors" }, r.errors || ""),
        sourceBox(r.source));
      return;
    }
    const grade = (x) => (x == null ? "" : x >= 0.85 ? " good" : x >= 0.6 ? " fair" : " poor");
    const metric = (k, v, d, x, title) => h("div", { class: "cmp-metric" + grade(x), title },
      h("div", { class: "k" }, k), h("div", { class: "v" }, v), h("div", { class: "d" }, d));
    const [n0, n1] = r.instructions || [0, 0];
    const scores = h("div", { class: "cmp-scores" },
      metric("Score", pct(r.score), "the same instructions, in the same order", r.score,
        "1 - the edit distance between the two sequences of mnemonics / the longer's length"),
      metric("Exact", pct(r.exact), "the operands too (numbers masked)", r.exact,
        "The same, comparing whole instructions with their registers; numbers and addresses masked"),
      metric("In any order", pct(r.unordered), "the same instructions, wherever they are", r.unordered,
        "What the two have in common (by mnemonic), however the blocks are laid out, of the longer's length"),
      metric("Instructions", `${n0} / ${n1}`, "in the binary / recompiled", null, "Padding at the end left out"));
    const o = r.original || [], c = r.recompiled || [];
    const rows = r.rows || o.map((_, i) => [i, i < c.length ? i : null]).concat(c.slice(o.length).map((_, k) => [null, o.length + k]));
    const grid = h("div", { class: "recomp-grid" },
      h("div", { class: "rc-head" }, "The binary"), h("div", { class: "rc-head" }, "Recompiled"));
    let same = 0;
    for (const [i, j] of rows) {
      const a = i == null ? null : o[i], b = j == null ? null : c[j];
      const kind = a && b ? (mnem(a[1]) === mnem(b[1]) ? "same" : "diff") : a ? "only-a" : "only-b";
      if (kind === "same") same++;
      const cell = (x) => h("div", { class: "rc " + kind }, x ? h("span", { class: "a" }, x[0]) : "", x ? " " + x[1] : "");
      grid.append(cell(a), cell(b));
    }
    body.replaceChildren(scores, h("p", { class: "note" },
      `${same} instructions line up; marked: different (yellow), only in the binary (red), only recompiled (green).`), grid, sourceBox(r.source));
  }
  function sourceBox(src) {
    if (!src) return "";
    return h("details", { class: "recomp-src" }, h("summary", {}, "The C compiled"), h("pre", {}, src));
  }
  return wrap;
}

// Says where the code in a pane comes from: the original source (from the
// debug information) or the decompiler.
function kindBadge(kind) {
  return kind === "decompiled"
    ? h("span", { class: "kind-badge decompiled", title: "Generated by Kire from the machine code. Names, types and structure are reconstructed: this is not the original source." }, "Decompiled")
    : h("span", { class: "kind-badge source", title: "The program's own source file, found through the debug information (its line table ties each instruction to a line)." }, "Original source");
}

const pct = (x) => (x == null ? "–" : `${Math.round(x * 100)}%`);

// The original source and the decompiled code side by side, tied through
// the instructions each line became, with scores for how close they are.
function compareView(r, dec, cmp) {
  const wrap = h("div", { class: "compare" });
  // The scores.
  if (cmp instanceof Error) wrap.append(h("p", { class: "note" }, cmp.message));
  else if (!cmp.available) wrap.append(h("p", { class: "note" }, "There is no source to compare with: the debug information doesn't cover this function, or its source file isn't on this computer."));
  else if (cmp.error) wrap.append(h("p", { class: "note" }, `Not decompiled: ${cmp.error}`));
  else {
    const s = cmp.scores;
    const grade = (x) => (x == null ? "" : x >= 0.85 ? " good" : x >= 0.6 ? " fair" : " poor");
    const metric = (k, v, d, x, title) => h("div", { class: "cmp-metric" + grade(x), title },
      h("div", { class: "k" }, k), h("div", { class: "v" }, v), h("div", { class: "d" }, d));
    // (The source's count includes the code inlined from other functions.)
    const inl = (n) => (n ? `, ${n} of them inlined` : "");
    const flow = [`loops ${s.decompiled_loops} (source ${s.source_loops}${inl(s.inlined_loops)})`, `conditionals ${s.decompiled_branches} (source ${s.source_branches}${inl(s.inlined_branches)})`];
    if (s.gotos) flow.push(plural(s.gotos, "goto"));
    wrap.append(h("div", { class: "cmp-scores" },
      metric("Overall", pct(s.score), "how close the decompiled code is to the source", s.score, "The mean of the scores for calls, order, control flow, typed and the signature"),
      metric("Calls", s.calls ? `${s.calls_found}/${s.calls}` : "–", s.calls ? "named as in the source" + (s.wrong_args ? ` · ${s.wrong_args} with the wrong number of arguments` : "") : "no calls named in the source", s.call_score,
        "Of the calls whose callee the source line names, how many the decompiled line names too, with as many arguments as the callee's prototype takes (when the debug information gives it)"),
      metric("Order", pct(s.order_score), s.order_pairs ? `${s.order_agree} of ${s.order_pairs} steps in the same direction` : "nothing to compare", s.order_score,
        "Going through the instructions: where the source moves to another line, does the decompiled code move the same way (down or back up)?"),
      metric("Control flow", pct(s.flow_score), flow.join(" · "), s.flow_score,
        "Loops and conditionals in the decompiled code (first) and the source, with those of the functions inlined into it (from the lines of the same file its instructions are on); a goto costs points"),
      metric("Typed", pct(s.typed_score), s.raw ? `${plural(s.raw, "line")} on raw memory or bits` : "every line in the program's types", s.typed_score,
        "Lines that don't reinterpret memory (*(int64_t*)&x), reach into a variable's bytes by offset ((char*)&b + 36), view bits (__bits_) or write a float as its bit pattern"),
      metric("Size", `${s.decompiled_lines} lines`, `source ${plural(s.source_lines, "line")}` + (s.asm ? ` · ${s.asm} left as __asm` : ""), null,
        "Lines of decompiled code and of source (without blank lines, braces and comments)")));
  }
  // Instruction address -> source line (main file), decompiled line.
  const map = r.map.map(([a, fi, l]) => [BigInt("0x" + a), fi, l]);
  const srcAt = (a) => {
    let row = null;
    for (let lo = 0, hi = map.length - 1; lo <= hi;) {
      const mid = (lo + hi) >> 1;
      if (map[mid][0] <= a) { row = map[mid]; lo = mid + 1; } else hi = mid - 1;
    }
    return row;
  };
  const toDec = new Map(), toSrc = new Map();
  const add = (m, k, v) => { if (!m.has(k)) m.set(k, new Set()); m.get(k).add(v); };
  for (const [a, dl] of dec.map) {
    const row = srcAt(BigInt("0x" + a));
    if (!row || row[1] !== 0) continue;
    add(toDec, row[2], dl);
    add(toSrc, dl, row[2]);
  }
  const main = r.sources[0];
  const pane = (kind, lines, first, links, where, fnLinks = null, data = null) => {
    const els = new Map();
    const body = h("div", { class: "srcpane", role: "region", "aria-label": kind === "source" ? "Original source" : "Decompiled code", tabindex: 0 });
    lines.forEach((text, k) => {
      const n = first + k;
      const has = links.has(n);
      const el = h("div", { class: "sl" + (has ? " has" : "") },
        h("span", { class: "no" }, String(n)), h("span", { class: "t" }, text ? highlightC(text, fnLinks, null, data) : " "));
      if (has) { el.dataset.n = n; els.set(n, el); }
      body.append(el);
    });
    const box = h("div", { class: `srcbox kind-${kind}` },
      h("div", { class: "src-head" }, kindBadge(kind), h("span", { class: "src-path", title: where }, where)), body);
    return { box, body, els };
  };
  const src = pane("source", main.lines, main.first, toDec, main.found || main.file);
  const dl = dec.text.replace(/\n$/, "").split("\n");
  const de = pane("decompiled", dl, 1, toSrc, "pseudo-C generated from the machine code", dec.links || {},
    { map: dec.data || {}, binary: dec.binary_id });
  // Pointing at a line marks it and the lines it corresponds to.
  let marked = [];
  const center = (body, el) => {
    if (el.offsetTop < body.scrollTop + 20 || el.offsetTop + el.offsetHeight > body.scrollTop + body.clientHeight - 20) {
      body.scrollTop = Math.max(0, el.offsetTop - body.clientHeight / 2);
    }
  };
  const mark = (from, to, links, n) => {
    for (const el of marked) el.classList.remove("cur");
    marked = [];
    if (n == null) return;
    const here = from.els.get(n);
    const there = [...(links.get(n) || [])].sort((a, b) => a - b).map((m) => to.els.get(m)).filter(Boolean);
    marked = [here, ...there].filter(Boolean);
    for (const el of marked) el.classList.add("cur");
    if (there.length) center(to.body, there[0]);
  };
  const hook = (from, to, links) => {
    from.body.addEventListener("mouseover", (e) => {
      const el = e.target.closest(".sl[data-n]");
      if (el) mark(from, to, links, Number(el.dataset.n));
    });
    from.body.addEventListener("mouseleave", () => mark(from, to, links, null));
  };
  hook(src, de, toDec);
  hook(de, src, toSrc);
  wrap.append(h("div", { class: "split even" }, src.box, de.box));
  // Start at the function's first line of source (its own: in one big
  // file, code inlined from elsewhere in it has lines elsewhere), and dim
  // the lines outside it.
  const body = cmp && !(cmp instanceof Error) && cmp.scores && cmp.scores.body;
  if (body) {
    [...src.body.children].forEach((el, k) => {
      const n = main.first + k;
      if (n < body[0] || n > body[1]) el.classList.add("outside");
    });
  }
  requestAnimationFrame(() => {
    const firstLine = body ? body[0] : Math.min(...toDec.keys());
    const el = src.body.children[firstLine - main.first];
    if (el) src.body.scrollTop = Math.max(0, el.offsetTop - 40);
  });
  return wrap;
}

// Light C highlighting: comments, strings, numbers, keywords and types.
const C_WORDS = new Set(("if else while do for return switch case default break continue goto sizeof " +
  "struct union enum class typedef namespace public private protected virtual static const volatile " +
  "unsigned signed void char short int long float double bool true false nullptr template typename " +
  "inline extern auto register this operator new delete").split(" "));
// Marking a word: a middle click (or Shift+click) on a variable, register
// or label in the disassembly or the decompiled code marks every place it
// appears on the page, to follow it through the function. A register
// marks its other sizes too (eax: rax, ax, al). The same again, or Esc,
// clears the marks.
const REG_FAMILIES = (() => {
  const fam = new Map();
  const add = (names) => { for (const n of names) fam.set(n, names); };
  for (const [r, l, hh] of [["a", "al", "ah"], ["b", "bl", "bh"], ["c", "cl", "ch"], ["d", "dl", "dh"]]) {
    add([`r${r}x`, `e${r}x`, `${r}x`, l, hh]);
  }
  for (const r of ["si", "di", "bp", "sp"]) add([`r${r}`, `e${r}`, r, `${r}l`]);
  for (let i = 8; i < 16; i++) add([`r${i}`, `r${i}d`, `r${i}w`, `r${i}b`]);
  for (let i = 0; i < 31; i++) add([`x${i}`, `w${i}`]);
  for (let i = 0; i < 32; i++) add([`xmm${i}`, `ymm${i}`, `zmm${i}`]);
  for (let i = 0; i < 32; i++) add([`v${i}`, `q${i}`, `d${i}`, `s${i}`, `h${i}`, `b${i}`]);
  return fam;
})();

function wordMarks(root, status) {
  let word = null;
  const WORD = /[A-Za-z0-9_$@.~?]/;
  // The word at a point on the page.
  function wordAt(x, y) {
    let node, off;
    if (document.caretPositionFromPoint) {
      const p = document.caretPositionFromPoint(x, y);
      if (!p) return null;
      node = p.offsetNode; off = p.offset;
    } else if (document.caretRangeFromPoint) {
      const r = document.caretRangeFromPoint(x, y);
      if (!r) return null;
      node = r.startContainer; off = r.startOffset;
    } else return null;
    if (!node || node.nodeType !== Node.TEXT_NODE || !root.contains(node)) return null;
    const t = node.textContent;
    let a = off, b = off;
    while (a > 0 && WORD.test(t[a - 1])) a--;
    while (b < t.length && WORD.test(t[b])) b++;
    let w = t.slice(a, b).replace(/^[.]+|[.]+$/g, "");
    // A member access marks the variable (`l.count`: l).
    if (w.includes(".") && !/^[0-9]/.test(w)) w = w.split(".")[0];
    // A number on its own isn't worth following, unless an address.
    if (!w || (/^\d+$/.test(w) && w.length < 4)) return null;
    return w;
  }
  const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  function clear() {
    for (const m of root.querySelectorAll("mark.w-mark")) m.replaceWith(...m.childNodes);
    root.normalize();
  }
  function apply() {
    clear();
    if (!word) return;
    const names = REG_FAMILIES.get(word.toLowerCase()) || [word];
    const re = new RegExp(`(?<![A-Za-z0-9_$@~?])%?(?:${names.map(esc).join("|")})(?![A-Za-z0-9_$@~?])`, "g");
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      // Not in controls, line numbers, bytes or hidden lines.
      acceptNode: (n) => n.parentElement.closest("select, option, textarea, .no, .lno, .bytes")
        || !(n.parentElement.checkVisibility ? n.parentElement.checkVisibility() : n.parentElement.offsetParent)
        ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT,
    });
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    let count = 0;
    for (const n of nodes) {
      const t = n.textContent;
      const hits = [...t.matchAll(re)];
      if (!hits.length) continue;
      const parts = [];
      let last = 0;
      for (const m of hits) {
        if (m.index > last) parts.push(document.createTextNode(t.slice(last, m.index)));
        parts.push(h("mark", { class: "w-mark" }, m[0]));
        last = m.index + m[0].length;
        count++;
      }
      if (last < t.length) parts.push(document.createTextNode(t.slice(last)));
      n.replaceWith(...parts);
    }
    if (status) status.textContent = `${word}: ${plural(count, "place")} marked (Esc clears)`;
  }
  function toggle(w) {
    word = w && w !== word ? w : null;
    if (!word && status && / marked \(Esc clears\)$/.test(status.textContent)) status.textContent = "";
    apply();
  }
  // No autoscroll from the middle button over the code.
  root.addEventListener("mousedown", (ev) => { if (ev.button === 1) ev.preventDefault(); });
  root.addEventListener("auxclick", (ev) => {
    if (ev.button !== 1) return;
    ev.preventDefault();
    toggle(wordAt(ev.clientX, ev.clientY));
  });
  root.addEventListener("click", (ev) => {
    if (!ev.shiftKey || ev.target.closest("a, button, select, input")) return;
    ev.preventDefault();
    window.getSelection()?.removeAllRanges();
    toggle(wordAt(ev.clientX, ev.clientY));
  }, true);
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && word && root.isConnected) toggle(null);
  });
  // The panes are drawn again (another view, the decompiled code
  // arriving): mark them again.
  let pending = false;
  new MutationObserver((recs) => {
    if (!word || pending) return;
    if (recs.every((r) => [...r.addedNodes].every((n) => n.nodeType === 1 && n.matches?.("mark.w-mark") || n.nodeType === 3))) return;
    pending = true;
    requestAnimationFrame(() => { pending = false; apply(); });
  }).observe(root, { childList: true, subtree: true });
}

// `data`: {map: text -> address, binary: id}, the data the text names
// (`sink`, `"woof"`, `0x4014`), as links to the data view.
function highlightC(text, links = null, vars = null, data = null) {
  const out = [];
  const dataLink = (t, cls) => {
    const a = data && data.map && data.map[t];
    return a != null
      ? h("a", { class: cls + " c-data", href: `#/b/${data.binary}/data?at=${a}`, title: `Show it in the data (0x${a})` }, t)
      : null;
  };
  // A method called as the object's (links' `->name`: its id, whole name).
  const method = (m) => links && /^\s*[(<]/.test(text.slice(m.index + m[0].length)) && links["->" + m[4].split(".").pop()];
  const re = /(\/\/.*$|\/\*.*?\*\/)|(L?"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|\b(0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b|([A-Za-z_~][A-Za-z0-9_~.$@]*(?:::[A-Za-z_~][A-Za-z0-9_~.$@]*)*)/g;
  let last = 0;
  for (const m of text.matchAll(re)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    if (m[1]) out.push(h("span", { class: "c-cm" }, m[1]));
    else if (m[2]) out.push(dataLink(m[2], "c-st") || h("span", { class: "c-st" }, m[2]));
    else if (m[3]) out.push(dataLink(m[3], "c-nm") || h("span", { class: "c-nm" }, m[3]));
    else if (links && links[m[4]] != null) {
      const call = /^\s*\(/.test(text.slice(m.index + m[0].length));
      out.push(h("a", { class: "c-fn", href: `#/f/${links[m[4]]}`, title: "Go to this function", "data-call": call ? m[4] : null }, m[4]));
    }
    else if (method(m)) {
      // (`x.size()`, `p->size()`: the method, by its own name; what is
      // before it as it would be alone.)
      const [id, full] = method(m);
      const at = m[4].lastIndexOf(".") + 1;
      if (at) {
        const name = m[4].split(".")[0], v = vars && vars.get(name);
        out.push(v ? h("span", { class: "c-var" + (v.given ? " given" : ""), "data-var": v.key, title: `${v.type ? v.type + " " : ""}${name}` }, name) : name);
        out.push(m[4].slice(name.length, at));
      }
      out.push(h("a", { class: "c-fn", href: `#/f/${id}`, title: `Go to ${full}`, "data-call": full }, m[4].slice(at)));
    }
    else if (dataLink(m[4], "c-id")) out.push(dataLink(m[4], "c-id"));
    else if (vars && vars.has(m[4].split(".")[0])) {
      // A variable (and the members after it: `l.count`).
      const [name, ...rest] = m[4].split(".");
      const v = vars.get(name);
      out.push(h("span", { class: "c-var" + (v.given ? " given" : ""), "data-var": v.key, title: `${v.type ? v.type + " " : ""}${name}` }, name));
      if (rest.length) out.push("." + rest.join("."));
    }
    else if (C_WORDS.has(m[4])) out.push(h("span", { class: "c-kw" }, m[4]));
    else if (/^u?int\d+_t$|^__m128$/.test(m[4])) out.push(h("span", { class: "c-kw" }, m[4]));
    else if (/^\s*\(/.test(text.slice(m.index + m[0].length))) out.push(h("span", { class: "c-call", "data-call": m[4] }, m[4]));
    else out.push(m[4]);
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

// The disassembly with its source in a second pane. Each instruction is
// tied to a source line through the line table (`r.map`). Pointing at an
// instruction or a line marks the other side; scrolling the disassembly
// moves the source along, marking the line of the code at the top.
// What ran (`db coverage`): the instructions of the function in a block
// that ran, marked (and how often, on hover).
function markCoverage(dis, cov) {
  if (!cov || !cov.ranges || !cov.ranges.length) return;
  const ranges = cov.ranges.map(([a, n, k]) => [BigInt("0x" + a), BigInt(Math.max(n, 1)), k]);
  for (const el of dis.querySelectorAll(".ln")) {
    const a = el.querySelector(".a");
    if (!a) continue;
    const addr = BigInt("0x" + a.textContent.trim().replace(/:$/, ""));
    const hit = ranges.find(([s, n]) => s <= addr && addr < s + n);
    if (hit) {
      el.classList.add("cov");
      el.title = el.title || (hit[2] > 1 ? `Ran (its block ${hit[2]} times)` : "Ran");
    }
  }
}

function sideBySide(r, dis, opts = {}) {
  dis.classList.add("no-source", "paned");
  const files = r.sources;
  const map = r.map.map(([a, f, l]) => [BigInt("0x" + a), f, l]);
  const byKey = new Map(); // "file:line" -> instruction elements
  const insns = [];
  let prevKey = null;
  for (const el of dis.querySelectorAll(".ln")) {
    const a = el.querySelector(".a");
    if (!a) continue;
    const addr = BigInt("0x" + a.textContent.trim().replace(/:$/, ""));
    let row = null;
    for (let lo = 0, hi = map.length - 1; lo <= hi;) {
      const mid = (lo + hi) >> 1;
      if (map[mid][0] <= addr) { row = map[mid]; lo = mid + 1; } else hi = mid - 1;
    }
    const key = row ? `${row[1]}:${row[2]}` : null;
    const lno = h("span", { class: "lno" }, key && key !== prevKey ? String(row[2]) : "");
    el.prepend(lno);
    prevKey = key;
    if (!key) continue;
    el.dataset.key = key;
    if (!byKey.has(key)) byKey.set(key, []);
    byKey.get(key).push(el);
    insns.push(el);
  }

  // The source pane: one file at a time.
  const pick = h("select", { "aria-label": "Source file" });
  files.forEach((x, i) => {
    const n = new Set(r.map.filter((m) => m[1] === i).map((m) => m[2])).size;
    pick.append(h("option", { value: i }, `${baseName(x.file)} (${plural(n, "line")} of this code)`));
  });
  const where = h("span", { class: "src-path" });
  const kind = opts.kind || "source";
  const body = h("div", { class: "srcpane", role: "region", "aria-label": kind === "source" ? "Original source" : "Decompiled code", tabindex: 0 });
  let shown = -1;
  const lineEls = new Map(); // "file:line" -> line element of the shown file
  function showFile(i) {
    if (i === shown) return;
    shown = i;
    pick.value = String(i);
    const x = files[i];
    where.textContent = x.found || x.file;
    where.title = (x.found || x.file) + (x.found && x.found !== x.file ? `\nRecorded as ${x.file}` : "");
    lineEls.clear();
    body.replaceChildren();
    if (!x.found) {
      body.append(h("p", { class: "note pad" }, "This file isn't on this computer. Start the server with -I DIR to say where it is."));
      return;
    }
    x.lines.forEach((text, k) => {
      const n = x.first + k;
      const key = `${i}:${n}`;
      const has = byKey.has(key);
      // (A line whose instructions ran: marked as they are.)
      const ran = has && byKey.get(key).some((e) => e.classList.contains("cov"));
      const el = h("div", { class: "sl" + (has ? " has" : "") + (ran ? " cov" : "") },
        h("span", { class: "no" }, String(n)), h("span", { class: "t" }, text ? highlightC(text, opts.links, opts.vars, opts.data) : " "));
      if (has) {
        el.dataset.key = key;
        el.title = plural(byKey.get(key).length, "instruction");
        lineEls.set(key, el);
      }
      body.append(el);
    });
    mark("near", nearKey, false);
    mark("cur", curKey, false);
  }
  pick.addEventListener("change", () => showFile(Number(pick.value)));

  // Marks: "cur" follows the pointer, "near" the scroll position.
  let curKey = null, nearKey = null;
  const marked = { cur: [], near: [] };
  function mark(kind, key, scroll) {
    for (const el of marked[kind]) el.classList.remove(kind);
    marked[kind] = [];
    if (kind === "cur") curKey = key; else nearKey = key;
    if (!key) return;
    const file = Number(key.split(":")[0]);
    if (scroll && file !== shown) showFile(file);
    const els = [...(byKey.get(key) || []), lineEls.get(key)].filter(Boolean);
    for (const el of els) el.classList.add(kind);
    marked[kind] = els;
    const line = lineEls.get(key);
    if (scroll && line) center(body, line);
  }
  function center(pane, el) {
    const top = el.offsetTop - pane.clientHeight / 2 + el.offsetHeight / 2;
    if (el.offsetTop < pane.scrollTop + 20 || el.offsetTop + el.offsetHeight > pane.scrollTop + pane.clientHeight - 20) {
      pane.scrollTop = Math.max(0, top);
    }
  }

  dis.addEventListener("mouseover", (e) => {
    const el = e.target.closest(".ln[data-key]");
    if (el && el.dataset.key !== curKey) mark("cur", el.dataset.key, true);
  });
  dis.addEventListener("mouseleave", () => mark("cur", null, false));
  body.addEventListener("mouseover", (e) => {
    const el = e.target.closest(".sl[data-key]");
    if (el && el.dataset.key !== curKey) mark("cur", el.dataset.key, false);
  });
  body.addEventListener("mouseleave", () => mark("cur", null, false));
  // Selecting a line brings its first instruction into view.
  body.addEventListener("click", (e) => {
    if (e.shiftKey) return;
    const el = e.target.closest(".sl[data-key]");
    const first = el && byKey.get(el.dataset.key)[0];
    if (first) { center(dis, first); mark("near", el.dataset.key, false); }
  });

  // Follow the scrolling: the code a third of the way down the pane (at
  // the top before scrolling, so the function starts at its first line).
  let pending = false;
  function follow() {
    pending = false;
    const y = dis.scrollTop + Math.min(dis.clientHeight / 3, dis.scrollTop) + 1;
    let at = null;
    for (let lo = 0, hi = insns.length - 1; lo <= hi;) {
      const mid = (lo + hi) >> 1;
      if (insns[mid].offsetTop <= y) { at = insns[mid]; lo = mid + 1; } else hi = mid - 1;
    }
    at = at || insns[0];
    if (at && at.dataset.key !== nearKey) mark("near", at.dataset.key, true);
  }
  dis.addEventListener("scroll", () => { if (!pending) { pending = true; requestAnimationFrame(follow); } });

  const pane = h("div", { class: `srcbox kind-${kind}` },
    h("div", { class: "src-head" }, kindBadge(kind), files.length > 1 ? pick : null, where), body);
  const wrap = h("div", { class: "split" }, dis, pane);
  showFile(0);
  // The instruction asked for (`at`): its line stays marked.
  const hit = dis.querySelector(".ln.hit[data-key], .ln.hit-call[data-key]");
  if (hit) {
    const key = hit.dataset.key;
    const file = Number(key.split(":")[0]);
    if (file !== shown) showFile(file);
    const line = lineEls.get(key);
    if (line) {
      line.classList.add("pin");
      requestAnimationFrame(() => center(body, line));
    }
  } else {
    requestAnimationFrame(follow);
  }
  return wrap;
}

// objdump text as lines, with function names and calls linked.
function listing(r, bySite, here, showBytes, showSource, markers = [], edit = null, graph = null) {
  // Basic blocks: where each starts, and the instructions that lead there.
  const starts = new Map();
  if (graph) {
    const norm = (a) => a.replace(/^0+(?=.)/, "");
    const last = new Map(graph.blocks.map((b) => [b.start, b.addrs[b.addrs.length - 1] || b.start]));
    graph.blocks.forEach((b, i) => starts.set(norm(b.start), { n: i, from: [], reached: b.reached, end: b.end }));
    for (const b of graph.blocks) {
      for (const [t, kind] of b.succs) {
        const s = starts.get(norm(t));
        if (s && kind !== "next") s.from.push(norm(last.get(b.start)));
      }
    }
  }
  let blockNo = -1;
  const comments = new Map((r.comments || []).map(([a, t]) => [a.replace(/^0+(?=.)/, ""), t]));
  const pre = h("div", { class: "disasm" + (showBytes ? "" : " no-bytes") + (showSource ? "" : " no-source"),
    role: "region", "aria-label": "Disassembly", tabindex: 0 });
  const linkify = (text) => {
    const parts = [];
    let last = 0;
    for (const m of text.matchAll(/([0-9a-f]+) <([^>]+)>/g)) {
      const a = m[1].replace(/^0+(?=.)/, "");
      const fid = r.links[a];
      if (fid != null) {
        parts.push(text.slice(last, m.index), m[1] + " ", h("a", { href: `#/f/${fid}` }, `<${m[2]}>`));
      } else if (r.data && r.data[a] && r.binary_id != null) {
        // Data: to the data view, at that address.
        parts.push(text.slice(last, m.index), m[1] + " ",
          h("a", { class: "data-link", href: `#/b/${r.binary_id}/data?at=${a}`, title: "Show it in the data" }, `<${m[2]}>`));
      } else continue;
      last = m.index + m[0].length;
    }
    parts.push(text.slice(last));
    return parts;
  };
  const rows = [];
  for (const line of r.text.split("\n")) {
    const label = line.match(/^([0-9a-f]+) (<.*>):$/);
    if (label) { pre.append(h("div", { class: "lbl" }, `${label[1]} ${label[2]}:`)); continue; }
    const m = line.match(/^\s*([0-9a-f]+):\t([^\t]*)\t?(.*)$/);
    if (!m) {
      // Debug information: "function():", "file:line", or a source line.
      const cls = /^\t\t\t[0-9a-f]+: /.test(line) ? "ln reloc"
        : /^\S.*\(\):$/.test(line) ? "fn"
        : /^\S.*:\d+( \(discriminator \d+\))?$/.test(line) ? "loc" : "src";
      pre.append(h("div", { class: cls }, line));
      continue;
    }
    const call = bySite.get(m[1]);
    let xref = null;
    if (call) {
      const target = call.remote || (call.import ? null : call.function);
      xref = target ? h("span", { class: "xref" }, "→ ", fnRefLink(target, here, true))
        : call.import ? h("span", { class: "xref" }, "→ ", h("span", { "data-call": call.import }, call.import)) : null;
    }
    const key = m[1].replace(/^0+(?=.)/, "");
    const blk = starts.get(key);
    if (blk) {
      blockNo = blk.n;
      const from = blk.from.map((a, i) => [i ? ", " : "", h("a", { href: "#", class: "blk-from", "data-to": a, title: "Go to the jump" }, "0x" + a)]);
      pre.append(h("div", { class: "blk" + (blk.reached ? "" : " unreached") },
        `block ${blk.n}`, blk.n === 0 ? " · entry" : "", blk.reached ? "" : " · not reached from the entry",
        from.length ? [" · from ", from] : ""));
    }
    const note = comments.get(key);
    const bpBtn = h("button", { type: "button", class: "dbg-bp-btn", title: `Toggle debugger breakpoint at 0x${key}`, "aria-label": `Toggle breakpoint at 0x${key}` }, "●");
    bpBtn.onclick = async (ev) => {
      ev.stopPropagation();
      if (!dbg.status || !dbg.status.connected) {
        location.hash = "#/debug";
        return;
      }
      if (!writable()) return;
      const hasBp = (dbg.status.breakpoints || []).some((b) => dbgNormAddr(b.address) === key);
      try {
        const st = await send("POST", "debug/breakpoint", { address: key, remove: hasBp });
        dbgApply(st);
      } catch (err) {
        notice(`Breakpoint error: ${err.message}`);
      }
    };
    const row = h("div", { class: "ln" + (graph && blockNo % 2 === 1 ? " b-odd" : ""), "data-addr": key },
      bpBtn,
      h("span", { class: "a" }, m[1].padStart(8, " ") + ":"),
      h("span", { class: "bytes" }, m[2]),
      h("span", { class: "i" }, linkify(m[3])), xref);
    // A comment goes on a line of its own, before its instruction.
    const cmt = note ? h("div", { class: "cmt" }, note.split("\n").map((l) => "; " + l).join("\n")) : null;
    if (cmt) pre.append(cmt);
    if (edit) {
      const pen = h("button", { type: "button", class: "cmt-edit", title: note ? "Edit the comment" : "Add a comment", "aria-label": `Comment on ${key}` }, "✎");
      pen.onclick = (ev) => {
        ev.stopPropagation();
        if (row.nextSibling && row.nextSibling.classList && row.nextSibling.classList.contains("inline-edit")) return;
        const form = editor(note, {
          label: `Comment on ${key}`, placeholder: "A comment (empty to remove)",
          save: (text) => send("PUT", `binary/${edit.binary}/comment`, { address: key, text }),
          done: (saved, text) => {
            form.remove();
            if (saved) {
              r.comments = (r.comments || []).filter(([a]) => a.replace(/^0+(?=.)/, "") !== key);
              if (text.trim()) r.comments.push([key, text.trim()]);
              edit.changed();
            }
          },
        });
        row.after(form);
      };
      row.append(pen);
    }
    rows.push([BigInt("0x" + m[1]), cmt || row]);
    pre.append(row);
  }
  if (!r.text) pre.append(h("div", { class: "ln note" }, "(no code)"));
  paintDebugMarkers(pre);
  // "from 0x...": go to the jump.
  pre.addEventListener("click", (e) => {
    const a = e.target.closest("a.blk-from");
    if (!a) return;
    e.preventDefault();
    const el = [...pre.querySelectorAll(".ln")].find((x) => (x.querySelector(".a")?.textContent || "").trim().replace(/:$/, "").replace(/^0+(?=.)/, "") === a.dataset.to);
    if (el) {
      for (const o of pre.querySelectorAll(".ln.hit")) o.classList.remove("hit");
      el.classList.add("hit");
      el.scrollIntoView({ block: "center" });
    }
  });
  // Exception handling notes, before the instruction they fall in.
  const sign = { try: "▼ ", end: "▲ ", landing: "◆ " };
  for (const [a, kind, text] of markers) {
    if (!rows.length) break;
    const at = BigInt("0x" + a);
    let lo = 0, hi = rows.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (rows[mid][0] <= at) lo = mid; else hi = mid - 1;
    }
    if (rows[lo][0] > at && lo === 0 && kind === "end") continue;
    pre.insertBefore(h("div", { class: `eh eh-${kind}` }, (sign[kind] || "") + text), rows[lo][1]);
  }
  return pre;
}

// ---------------------------------------------------------------------------
// Project-wide views
// ---------------------------------------------------------------------------

async function renderSymbols(page, params) {
  title("Symbols");
  const initial = params.get("q") || "";
  page.append(h("h1", {}, "Symbols"),
    h("p", { class: "lede" }, "Where a symbol is defined, and which binaries import it. Type part of a name, or use * and ? as wildcards."));
  const q = h("input", { type: "search", value: initial, placeholder: "Symbol name", "aria-label": "Symbol name" });
  const out = h("div");
  page.append(h("div", { class: "toolbar" }, q), out);
  let seq = 0;
  async function search() {
    const text = q.value.trim();
    document.getElementById("search-q").value = text;
    setHashQuiet("#/symbols" + (text ? "?q=" + enc(text) : ""));
    if (!text) { out.replaceChildren(h("p", { class: "note" }, "Results appear as you type.")); return; }
    const mine = ++seq;
    let r;
    try { r = await api(`symbols?q=${enc(text)}`); } catch (err) { out.replaceChildren(errorBox(err)); return; }
    if (mine !== seq) return;
    const parts = [];
    parts.push(h("h2", {}, `Defined in (${r.defined.length === 300 ? "first 300" : num(r.defined.length)})`));
    parts.push(r.defined.length ? table(["Binary", { label: "Address", num: true }, "Symbol", "Kind", { label: "Used by", num: true }],
      r.defined.map((d) => h("tr", {},
        h("td", {}, binLink(d.binary_id, d.binary)),
        h("td", { class: "addr num" }, d.forwarder ? "" : fnLink(d.function_id, d.address)),
        h("td", { class: "code" }, fnLink(d.function_id, d.name), d.version ? h("span", { class: "sub" }, `version ${d.version}`) : null,
          d.demangled ? h("span", { class: "sub" }, d.demangled) : null,
          d.forwarder ? h("span", { class: "sub" }, `forwarded to ${d.forwarder}`) : null),
        h("td", {}, d.kind, h("span", { class: "sub" }, d.exported ? "exported" : `${d.binding}, not exported`)),
        h("td", { class: "num" }, usersButton(d.users, 5, d.id)))))
      : h("p", { class: "note" }, "No binary in the project defines a matching symbol."));
    parts.push(h("h2", {}, `Imported by (${r.imported.length === 300 ? "first 300" : num(r.imported.length)})`));
    parts.push(r.imported.length ? table(["Binary", "From", "Symbol", "Resolved to"],
      r.imported.map((i) => h("tr", { class: i.provider_id == null && !i.weak ? "unres" : null },
        h("td", {}, binLink(i.binary_id, i.binary)),
        h("td", { class: "code" }, i.library || "–"),
        h("td", { class: "code" }, i.name, i.version ? h("span", { class: "sub" }, `version ${i.version}`) : null),
        h("td", { class: "prov" }, i.provider_id != null ? [binLink(i.provider_id, i.provider), h("span", { class: "sub" }, hex(i.address))]
          : i.weak ? "Not resolved (optional)" : "Not resolved"))))
      : h("p", { class: "note" }, "No binary in the project imports a matching symbol."));
    out.replaceChildren(...parts);
  }
  q.addEventListener("input", debounce(search, 250));
  await search();
  setTimeout(() => q.focus(), 0);
}

async function renderStrings(page, params) {
  title("Strings");
  page.append(h("h1", {}, "Strings"),
    h("p", { class: "lede" }, "Text stored from every binary in the project: section contents, resources, imports and exports. The search is case-insensitive."));
  const sc = stringControls(params);
  await pagedSearch(page, {
    placeholder: "Search all strings (substring, or * and ? wildcards)",
    initial: params.get("q"), offset: Number(params.get("offset")) || 0, controls: sc.controls,
    fetch: (q, offset, limit) => api("strings?" + new URLSearchParams({ q, offset, limit, ...sc.query() })),
    hash: (q, offset) => "#/strings" + (q || offset ? "?" + new URLSearchParams({ ...(q && { q }), ...(offset && { offset }) }) : ""),
    header: () => ["Binary", { label: "Address", num: true }, "Encoding", "Text"],
    row: (r) => stringRow(r, true),
    empty: (q) => (q ? "No string matches." : "No strings were stored. Strings are skipped when binaries are added with --no-strings."),
  });
}

// ---------------------------------------------------------------------------
// Compare: two binaries function by function
// ---------------------------------------------------------------------------

async function renderCompare(page, params) {
  title("Compare");
  page.append(h("h1", {}, "Compare two binaries"),
    h("p", { class: "lede" }, "Which functions are identical in both, which changed and how much, and which are only in one: ",
      "two versions of a program, two compilers' builds, or a stripped copy against one with symbols. ",
      "Matched by name, by code, by the strings and constants they use, then outwards through calls."));
  const bins = state.binaries;
  const addr = (a) => "0x" + Number(a).toString(16);
  const pick = (name, label, value) => {
    const sel = h("select", { name, "aria-label": label }, bins.map((b) => h("option", { value: b.id }, `${b.name} (${b.id})`)));
    if (value) sel.value = value;
    return h("label", {}, label, " ", sel);
  };
  const a = params.get("a") || (bins[0] && bins[0].id), b = params.get("b") || (bins[1] && bins[1].id);
  const ignore = h("input", { type: "checkbox", name: "ignore_names" });
  ignore.checked = params.get("ignore_names") === "1";
  const all = h("input", { type: "checkbox", name: "all" });
  all.checked = params.get("all") === "1";
  const form = h("form", { class: "compare-form" },
    pick("a", "First", a), " ", pick("b", "Second", b), " ",
    h("label", { title: "Match without the names, to see what the code alone gives" }, ignore, " Ignore names"), " ",
    h("label", {}, all, " List identical pairs"), " ",
    h("button", { type: "submit" }, "Compare"));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const q = new URLSearchParams({ a: form.a.value, b: form.b.value });
    if (ignore.checked) q.set("ignore_names", "1");
    if (all.checked) q.set("all", "1");
    location.hash = `#/compare?${q}`;
  });
  page.append(form);
  if (!params.get("a") || !params.get("b")) return;
  const q = new URLSearchParams();
  if (ignore.checked) q.set("ignore_names", "1");
  if (all.checked) q.set("all", "1");
  const r = await api(`diff/${Number(params.get("a"))}/${Number(params.get("b"))}?${q}`);
  const stages = Object.entries(r.by_stage).map(([k, v]) => `${k} ${num(v)}`).join(", ");
  page.append(h("p", { class: "lede" },
    h("strong", {}, plural(r.matched, "function")), " matched (", h("strong", {}, num(r.sure)), " sure, ", num(r.possible), " possible): ",
    h("strong", {}, num(r.identical)), " identical, ", h("strong", {}, num(r.changed)), " changed; ",
    `${num(r.only_a.length)} only in ${r.a.name} (of ${num(r.a.functions)}), ${num(r.only_b.length)} only in ${r.b.name} (of ${num(r.b.functions)}).`),
    h("p", { class: "note" }, `Matched by: ${stages}. A sure match is identical, has the same name, or is alike enough, of similar size, `,
      `with its callers and callees matched to the other's and well ahead of the next candidate; between two compilers' builds about 99% of them are right, `,
      `between versions of one build all but certain. A possible match is a best guess (about 80% right between compilers).`));
  if (writable()) {
    const msg = h("span", { class: "note" });
    const possible = h("input", { type: "checkbox" });
    const btn = h("button", { type: "button", title: `Give ${r.b.name}'s functions without a name the names (and function comments) of the ones they matched surely in ${r.a.name}` },
      `Name ${r.b.name}'s functions after ${r.a.name}'s`);
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      msg.textContent = " Naming…";
      try {
        const c = await send("POST", `diff/${r.a.id}/${r.b.id}/carry`, { possible: possible.checked });
        msg.textContent = ` ${plural(c.names, "name")} and ${plural(c.comments, "comment")} carried over.`;
      } catch (err) {
        msg.textContent = " " + err.message;
        btn.disabled = false;
      }
    });
    page.append(h("p", {}, btn, " ", h("label", { title: "Each named with a comment that says the match isn't sure" }, possible, " the possible matches too"), msg));
  }
  const fn = (x) => h("a", { href: `#/f/${x.id}`, class: "code" }, x.name);
  // (Two binaries of one name: told apart by their ids.)
  const [na, nb] = r.a.name === r.b.name ? [`${r.a.name} (${r.a.id})`, `${r.b.name} (${r.b.id})`] : [r.a.name, r.b.name];
  const rowsOf = (pairs) => pairs.length ? table([{ label: "Alike", num: true }, na, nb, "Matched by"], pairs.map((p) => h("tr", {},
      h("td", { class: "num" }, `${(p.similarity * 100).toFixed(1)}%`),
      h("td", {}, fn(p.a), h("span", { class: "sub" }, `${addr(p.a.address)}, ${plural(p.a.size, "byte")}`)),
      h("td", {}, fn(p.b), h("span", { class: "sub" }, `${addr(p.b.address)}, ${plural(p.b.size, "byte")}`)),
      h("td", {}, p.how, " ", h("a", { href: `#/versus?a=${p.a.id}&b=${p.b.id}`, class: "sub", title: "The two functions' code side by side, the differences marked" }, "side by side"))))) : h("p", { class: "empty" }, "None.");
  const byLikeness = (pairs) => pairs.slice().sort((p, q) => p.similarity - q.similarity);
  const sure = byLikeness(r.pairs.filter((p) => p.sure)), maybe = byLikeness(r.pairs.filter((p) => !p.sure));
  page.append(h("h2", {}, all.checked ? `Sure (${num(sure.length)})` : `Changed, sure (${num(sure.length)}), least alike first`), rowsOf(sure),
    h("h2", {}, `Possible (${num(maybe.length)}), least alike first`),
    h("p", { class: "note" }, "Best guesses, not sure: names aren't carried over from these unless asked."), rowsOf(maybe));
  for (const [list, side] of [[r.only_a, na], [r.only_b, nb]]) {
    page.append(h("h2", {}, `Only in ${side} (${num(list.length)})`),
      list.length ? table(["Function", { label: "Address", num: true }, { label: "Size", num: true }], list.map((x) => h("tr", {},
        h("td", {}, fn(x)), h("td", { class: "num code" }, addr(x.address)), h("td", { class: "num" }, num(x.size))))) : h("p", { class: "empty" }, "None."));
  }
}

// Two functions side by side (one function in two builds): their
// decompiled code or disassembly aligned, the differences marked.
async function renderVersus(page, params) {
  const a = Number(params.get("a")), b = Number(params.get("b"));
  const code = params.get("code") === "disasm" ? "disasm" : "decompiled";
  title("Side by side");
  page.append(h("h1", {}, "Side by side"));
  const r = await api(`function/${a}/versus/${b}${code === "disasm" ? "?code=disasm" : ""}`);
  const side = (f) => h("a", { href: `#/f/${f.id}`, class: "code" }, f.label);
  const other = new URLSearchParams({ a, b });
  if (code !== "disasm") other.set("code", "disasm");
  page.append(h("p", { class: "lede" }, side(r.a), ` (${r.a.binary})`, " and ", side(r.b), ` (${r.b.binary}): `,
    `${plural(r.same, "line")} the same, ${num(r.changed)} changed, ${num(r.only_a)} only in the first, ${num(r.only_b)} only in the second.`),
    h("p", { class: "note" }, code === "disasm" ? "Their disassembly, compared by instruction, addresses aside. " : "Their decompiled code, compared line by line, addresses aside. ",
      h("a", { href: `#/versus?${other}` }, code === "disasm" ? "Show the decompiled code" : "Show the disassembly"), "."));
  const grid = h("div", { class: "recomp-grid" },
    h("div", { class: "rc-head" }, `${r.a.label} (${r.a.binary})`), h("div", { class: "rc-head" }, `${r.b.label} (${r.b.binary})`));
  const cls = { same: "", changed: " diff", "only-a": " only-a", "only-b": " only-b" };
  for (const row of r.rows) {
    grid.append(h("div", { class: "rc" + cls[row.kind] }, row.a ?? ""), h("div", { class: "rc" + cls[row.kind] }, row.b ?? ""));
  }
  page.append(h("section", { class: "recomp" }, h("p", { class: "note" }, "Marked: changed (yellow), only in the first (red), only in the second (green)."), grid));
}

async function renderUnresolved(page) {
  title("Unresolved");
  const r = await api("unresolved");
  page.append(h("h1", {}, "Unresolved"));
  const skipped = [];
  if (r.skipped.weak) skipped.push(`${plural(r.skipped.weak, "weak import")} with no definition, which is allowed`);
  if (r.skipped.api_set) skipped.push(`${plural(r.skipped.api_set, "import")} from Windows API sets, which Windows resolves when the program loads`);
  if (!r.libraries.length && !r.imports.length) {
    page.append(h("p", { class: "lede" }, "Every library is in the project and every import is resolved."));
    if (skipped.length) page.append(h("p", { class: "note" }, `Not counted: ${skipped.join("; ")}.`));
    return;
  }
  page.append(h("p", { class: "lede" }, "Libraries that weren't found, and imported symbols that no binary in the project provides. ",
    "To fill the gaps, add the missing files, or search more folders with ", h("code", {}, "add -L DIR"), "."));
  if (r.libraries.length) {
    const groups = new Map();
    for (const l of r.libraries) (groups.get(l.library.toLowerCase()) || groups.set(l.library.toLowerCase(), { library: l.library, by: [] }).get(l.library.toLowerCase())).by.push(l);
    page.append(h("h2", {}, `Missing libraries (${num(groups.size)})`),
      table(["Library", "Needed by"], [...groups.values()].map((g) => h("tr", { class: "unres" },
        h("td", { class: "code" }, g.library, g.by[0].lookup === "not-searched" ? h("span", { class: "sub" }, "not searched (added with --no-deps)") : null),
        h("td", {}, g.by.map((x, i) => [i ? ", " : "", binLink(x.binary_id, x.binary), x.kind !== "needed" ? ` (${x.kind})` : ""]))))));
  }
  const lone = r.imports.filter((i) => !i.library_missing);
  const fromMissing = new Map();
  for (const i of r.imports.filter((i) => i.library_missing)) {
    const key = `${i.binary_id}\u0000${i.library}`;
    (fromMissing.get(key) || fromMissing.set(key, { ...i, names: [] }).get(key)).names.push(i.name);
  }
  if (lone.length) {
    page.append(h("h2", {}, `Imports nothing provides (${num(lone.length)})`),
      h("p", { class: "note" }, "The library is in the project, but it doesn't export these symbols."),
      table(["Binary", "From", "Symbol"], lone.map((i) => h("tr", { class: "unres" },
        h("td", {}, binLink(i.binary_id, i.binary)),
        h("td", { class: "code" }, i.library || "–"),
        h("td", { class: "code" }, i.name, i.version ? h("span", { class: "sub" }, `version ${i.version}`) : null)))));
  }
  if (fromMissing.size) {
    page.append(h("h2", {}, `Imports from missing libraries (${num(r.imports.length - lone.length)})`),
      table(["Binary", "Library", { label: "Symbols", num: true }, "Names"], [...fromMissing.values()].map((g) => {
        const shown = g.names.slice(0, 12).join(", ") + (g.names.length > 12 ? `, and ${num(g.names.length - 12)} more` : "");
        return h("tr", {},
          h("td", {}, binLink(g.binary_id, g.binary)),
          h("td", { class: "code" }, g.library),
          h("td", { class: "num" }, num(g.names.length)),
          h("td", { class: "code", title: g.names.join("\n") }, shown));
      })));
  }
  if (r.imports.length === 5000) page.append(h("p", { class: "note" }, "Only the first 5,000 unresolved imports are shown. Use the SQL view for the rest."));
  if (skipped.length) page.append(h("p", { class: "note" }, `Not listed: ${skipped.join("; ")}.`));
}

const EXAMPLES = [
  ["Missing libraries", "SELECT binary, library, kind\nFROM links\nWHERE lookup = 'not-found'\nORDER BY library"],
  ["Most used exports", "SELECT provided_by, provider_symbol, COUNT(*) AS users\nFROM import_links\nWHERE provided_by IS NOT NULL\nGROUP BY 1, 2\nORDER BY users DESC\nLIMIT 50"],
  ["Largest binaries", "SELECT name, kind, size, path\nFROM binaries\nORDER BY size DESC\nLIMIT 20"],
  ["Tables and views", "SELECT type, name, sql\nFROM sqlite_master\nWHERE type IN ('table', 'view')\nORDER BY type, name"],
];

async function renderSql(page, params) {
  title("SQL");
  page.append(h("h1", {}, "SQL"),
    h("p", { class: "lede" }, "Query the project directly. The database is opened read-only, results stop at 5,000 rows, and a query is stopped after 10 seconds."));
  const ta = h("textarea", { spellcheck: "false", "aria-label": "SQL query", placeholder: "SELECT name, kind FROM binaries" });
  ta.value = params.get("q") || EXAMPLES[0][1];
  const run = h("button", { type: "button", class: "primary" }, "Run query");
  const status = h("span", { class: "note" });
  const out = h("div");
  async function go() {
    const text = ta.value.trim();
    if (!text) return;
    setHashQuiet("#/sql?q=" + enc(text));
    run.disabled = true;
    status.textContent = "Running…";
    try {
      const r = await api(`sql?q=${enc(text)}`);
      status.textContent = `${plural(r.rows.length, "row")}${r.truncated ? " (stopped at the limit)" : ""} in ${num(r.ms)} ms`;
      out.replaceChildren(r.columns.length
        ? table(r.columns, r.rows.map((row) => h("tr", {}, row.map((v) => h("td", { class: typeof v === "number" ? "num" : "code" },
            v === null ? h("span", { class: "note" }, "NULL") : String(v))))))
        : h("p", { class: "note" }, "The statement returned no columns."));
    } catch (err) {
      status.textContent = "";
      out.replaceChildren(errorBox(err));
    } finally {
      run.disabled = false;
    }
  }
  run.addEventListener("click", go);
  ta.addEventListener("keydown", (ev) => { if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); go(); } });
  page.append(h("div", { class: "sql-box" }, ta,
    h("div", { class: "toolbar" }, run, h("span", { class: "note" }, "or press Ctrl+Enter"), h("span", { class: "grow" }), status),
    h("div", { class: "examples" }, EXAMPLES.map(([label, q]) => h("button", { type: "button", onclick: () => { ta.value = q; go(); } }, label)))), out);
  if (params.get("q")) await go();
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

function initTheme() {
  const btn = document.getElementById("theme");
  const root = document.documentElement;
  let saved = null;
  try { saved = localStorage.getItem("rsobjdump-theme"); } catch { /* storage unavailable */ }
  if (saved === "light" || saved === "dark") root.dataset.theme = saved;
  const effective = () => root.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const label = () => { btn.textContent = effective() === "dark" ? "Light" : "Dark"; };
  btn.addEventListener("click", () => {
    root.dataset.theme = effective() === "dark" ? "light" : "dark";
    try { localStorage.setItem("rsobjdump-theme", root.dataset.theme); } catch { /* storage unavailable */ }
    label();
  });
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", label);
  label();
}

async function start() {
  initTheme();
  document.getElementById("search").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const q = document.getElementById("search-q").value.trim();
    if (q && /[+!(]/.test(q)) {
      try {
        const r = await api("goto?q=" + enc(q));
        if (r && r.href) {
          location.hash = r.call_before ? `${r.href}&call=${r.call_before}` : r.href;
          return;
        }
      } catch { /* not a module+offset expression; fall through to symbol search */ }
    }
    location.hash = "#/symbols" + (q ? "?q=" + enc(q) : "");
  });
  document.getElementById("filter").addEventListener("input", debounce(renderSidebar, 80));
  document.getElementById("side-close").addEventListener("click", () => { closeSide(); menuBtn.focus(); });
  menuBtn.addEventListener("click", () => {
    const open = !side.classList.contains("open");
    side.classList.toggle("open", open);
    menuBtn.setAttribute("aria-expanded", String(open));
    if (open) document.getElementById("filter").focus();
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") closeSide();
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const tag = document.activeElement?.tagName || "";
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag) || document.activeElement?.isContentEditable) return;
    if (ev.key === "/") {
      ev.preventDefault();
      document.getElementById("search-q").focus();
    } else if (ev.key === "g") {
      ev.preventDefault();
      (document.querySelector(".goto-q") || document.getElementById("search-q"))?.focus();
    } else if (ev.key === "n") {
      const btn = [...main.querySelectorAll(".title-tools button")].find((b) => b.textContent.trim() === "Rename");
      if (btn) { ev.preventDefault(); btn.click(); }
    } else if (ev.key === ";") {
      const btn = [...main.querySelectorAll(".fn-comment button, .title-tools button")].find((b) => /comment/i.test(b.textContent));
      if (btn) { ev.preventDefault(); btn.click(); }
    } else if (ev.key === "b") {
      const btn = [...main.querySelectorAll(".title-tools button")].find((b) => /bookmark/i.test(b.textContent));
      if (btn) { ev.preventDefault(); btn.click(); }
    } else if (ev.key === "d") {
      const sel = main.querySelector(".disasm-tools select");
      if (sel && [...sel.options].some((o) => o.value === "decompiled-only")) {
        ev.preventDefault();
        sel.value = sel.value === "decompiled-only" ? "decompiled" : "decompiled-only";
        sel.dispatchEvent(new Event("change"));
      }
    }
  });
  try {
    [state.project, state.binaries, state.graph] = await Promise.all([api("project"), api("binaries"), api("graph")]);
  } catch (err) {
    main.replaceChildren(h("h1", {}, "Can't load the project"), errorBox(err));
    return;
  }
  for (const b of state.binaries) state.byId.set(b.id, b);
  document.getElementById("brand").textContent = baseName(state.project.meta.file || "Project");
  renderSidebar();
  initAnalysis();
  watchProject();
  initDebugWatch();
  window.addEventListener("hashchange", route);
  await route();
}

// The analysis that runs again after changes to what the decompiler is
// told, plus live decompile cache & background job status (/api/status).
const analysis = { status: null, dec: null, timer: null };
function decompileStatusNodes(dec) {
  if (!dec) return [h("p", { class: "note" }, "Loading decompile status…")];
  const nodes = [];
  const running = dec.running || [];
  if (running.length) {
    nodes.push(h("ul", { class: "dec-jobs" }, running.map((j) => {
      const prog = j.of ? ` · ${num(j.done)} / ${num(j.of)} ${j.counting || ""}` : "";
      const said = j.said ? ` — ${j.said}` : "";
      return h("li", {}, `#${j.job} ${j.tool} (${j.seconds}s${prog})${said}`);
    })));
  }
  const bins = dec.binaries || [];
  const decRunning = running.some((j) => j.tool === "decompile_all");
  if (bins.length) {
    const canWrite = writable();
    const cols = ["Binary", { label: "Decompiled", num: true }, { label: "Out of date", num: true }, { label: "Not made", num: true }, "Progress"];
    if (canWrite) cols.push("");
    nodes.push(table(
      cols,
      bins.map((b) => {
        const pctVal = b.functions > 0 ? Math.round((b.current * 100) / b.functions) : 100;
        const bar = h("span", { class: "dec-bar" }, h("span", { style: `width:${pctVal}%` }));
        const cells = [
          h("td", { class: "code" }, h("a", { href: `#/b/${b.id}` }, b.name)),
          h("td", { class: "num" }, `${num(b.current)} / ${num(b.functions)}`),
          h("td", { class: "num" }, num(b.out_of_date)),
          h("td", { class: "num" }, num(b.missing)),
          h("td", {}, bar, `${pctVal}%`),
        ];
        if (canWrite) {
          const needs = b.missing > 0 || b.out_of_date > 0;
          const btn = needs
            ? h("button", { type: "button", class: "quiet", disabled: decRunning, title: "Decompile all remaining functions of this binary in the background" },
                decRunning ? "Running…" : "Decompile all")
            : h("span", { class: "note" }, "Done");
          if (needs) {
            btn.onclick = async () => {
              btn.disabled = true;
              btn.textContent = "Starting…";
              try {
                await send("POST", `binary/${b.id}/decompile_all`, {});
                analysisChanged();
              } catch (err) {
                btn.disabled = false;
                btn.textContent = "Decompile all";
                alert(err.message);
              }
            };
          }
          cells.push(h("td", {}, btn));
        }
        return h("tr", {}, ...cells);
      })
    ));
  } else if (dec.busy) {
    nodes.push(h("p", { class: "note" }, "Database busy writing — counts will appear when the current write commits."));
  } else {
    nodes.push(h("p", { class: "note" }, "No functions to decompile yet."));
  }
  return nodes;
}
function initAnalysis() {
  const chip = document.getElementById("analysis");
  chip.hidden = false;
  chip.addEventListener("click", () => analysisPopup(chip));
  analysisChanged();
}
async function analysisChanged() {
  clearTimeout(analysis.timer);
  try {
    const [an, dec] = await Promise.all([
      api("analysis").catch(() => analysis.status),
      api("status").catch(() => analysis.dec),
    ]);
    if (an) analysis.status = an;
    if (dec) analysis.dec = dec;
  } catch {
    return;
  }
  const st = analysis.status || { hold: false, waiting: 0 };
  const dec = analysis.dec;
  const chip = document.getElementById("analysis");
  const runningJobs = (dec && dec.running) || [];
  const anBusy = !st.hold && (st.running || st.waiting > 0);
  const busy = anBusy || runningJobs.length > 0;
  if (runningJobs.length) {
    const j = runningJobs[0];
    const prog = j.of ? ` ${num(j.done)}/${num(j.of)}` : ` ${j.seconds}s`;
    chip.textContent = `${j.tool}${prog}`;
    chip.title = j.said || `${j.tool} running (${j.seconds}s)`;
  } else {
    chip.textContent = st.hold
      ? `Analysis held · ${plural(st.waiting, "change")} waiting`
      : anBusy ? "Updating the analysis…" : "Analysis & Decompile";
    chip.title = st.hold
      ? "Changes to prototypes, variables and declarations wait: select to resume"
      : st.running ? `Working through changes in ${st.running}` : "Show analysis queue, decompile status and background jobs";
  }
  chip.dataset.state = st.hold ? "held" : busy ? "busy" : "idle";
  document.querySelector(".analysis-pop")?.dispatchEvent(new Event("refresh"));
  if (busy) analysis.timer = setTimeout(analysisChanged, 2000);
}
function analysisPopup(chip) {
  document.querySelector(".analysis-pop")?.remove();
  const pop = h("div", { class: "var-pop analysis-pop", role: "dialog", "aria-label": "Analysis and Decompile Status" });
  let pollTimer = null;
  const close = () => {
    clearInterval(pollTimer);
    pop.remove();
    document.removeEventListener("mousedown", onOut);
    document.removeEventListener("keydown", onKey);
  };
  const onOut = (ev) => { if (!pop.contains(ev.target) && ev.target !== chip) close(); };
  const onKey = (ev) => { if (ev.key === "Escape") close(); };
  const msg = h("p", { class: "note" });
  const act = async (fn) => {
    msg.textContent = "…";
    try {
      const r = await fn();
      msg.textContent = r && r.output ? r.output : "";
    } catch (err) {
      msg.textContent = err.message;
    }
    await analysisChanged();
  };
  const render = () => {
    const st = analysis.status || { hold: false, waiting: 0 };
    const body = [h("div", { class: "var-head" }, h("strong", {}, "Analysis & Decompile Status"))];
    if (writable()) {
      body.push(h("p", { class: "note" }, "After a prototype, a variable or the declarations change, the analysis works out again what the change reaches: ",
        "the function itself, its callers and what it passes its callees."));
      if (st.hold) {
        body.push(h("p", {}, `Held: ${plural(st.waiting, "change")} waiting.`));
        const resume = h("button", { type: "button" }, "Resume");
        resume.onclick = () => act(() => send("PUT", "analysis", { hold: false }));
        const now = h("button", { type: "button", disabled: !st.waiting, title: "Work through what waits now, and keep holding" }, "Run now");
        now.onclick = () => act(() => send("POST", "analysis/run", {}));
        body.push(h("span", { class: "btns" }, resume, now));
      } else {
        body.push(h("p", {}, st.running ? `Updating ${st.running}…` : st.waiting ? `${plural(st.waiting, "change")} waiting.` : "Whole-program analysis is up to date."));
        const hold = h("button", { type: "button", title: "For a batch of changes: they wait until you resume" }, "Hold");
        hold.onclick = () => act(() => send("PUT", "analysis", { hold: true }));
        body.push(h("span", { class: "btns" }, hold));
      }
      body.push(msg);
    }
    body.push(h("h3", { style: "margin:10px 0 4px;font-size:13px" }, "Decompiled Code & Background Jobs"), ...decompileStatusNodes(analysis.dec));
    pop.replaceChildren(...body);
  };
  pop.addEventListener("refresh", render);
  render();
  document.body.append(pop);
  const r = chip.getBoundingClientRect();
  pop.style.left = `${Math.max(8, Math.min(window.innerWidth - pop.offsetWidth - 8, r.right - pop.offsetWidth + window.scrollX))}px`;
  pop.style.top = `${r.bottom + window.scrollY + 6}px`;
  analysisChanged();
  pollTimer = setInterval(analysisChanged, 2000);
  setTimeout(() => document.addEventListener("mousedown", onOut), 0);
  document.addEventListener("keydown", onKey);
}

start();

// ---------------------------------------------------------------------------
// The control flow graph of a function
// ---------------------------------------------------------------------------

// The function's basic blocks as boxes of instructions, with arrows for
// where each goes: green when a condition holds, red when it doesn't,
// blue for jumps and falling through, purple for switch cases, dashed for
// loops back. Laid out top to bottom in layers (longest path from the
// entry), ordered to cross few arrows.
function graphView(r, g, at, bySite = new Map(), here = null) {
  const norm = (a) => a.replace(/^0+(?=.)/, "");
  // Instruction text by address, with links to called functions.
  const insns = new Map();
  for (const line of r.text.split("\n")) {
    const m = line.match(/^\s*([0-9a-f]+):\t([^\t]*)\t?(.*)$/);
    if (m) insns.set(norm(m[1]), m[3]);
  }
  const linkify = (text) => {
    const parts = [];
    let last = 0;
    for (const m of text.matchAll(/([0-9a-f]+) <([^>]+)>/g)) {
      const fid = r.links[norm(m[1])];
      if (fid == null) continue;
      parts.push(text.slice(last, m.index), h("a", { href: `#/f/${fid}` }, `<${m[2]}>`));
      last = m.index + m[0].length;
    }
    parts.push(text.slice(last));
    return parts;
  };
  const blocks = g.blocks;
  const n = blocks.length;
  const wrap = h("div", { class: "graph-box" });
  if (!n) {
    wrap.append(h("p", { class: "note pad" }, "No code."));
    return wrap;
  }
  if (n > 1500) {
    wrap.append(h("p", { class: "note pad" }, `${num(n)} basic blocks are too many to draw; use the listing.`));
    return wrap;
  }
  const index = new Map(blocks.map((b, i) => [norm(b.start), i]));
  const succ = blocks.map((b) => b.succs.filter(([t]) => index.has(norm(t))).map(([t, kind]) => ({ to: index.get(norm(t)), kind: kind === "next" ? "jump" : kind })));

  // The boxes (measured once they are in the page).
  const els = [];
  let target = null;
  blocks.forEach((b, i) => {
    const kind = i === 0 ? "entry" : b.end === "return" ? "return" : b.end === "noreturn" ? "doesn't return" : b.end === "indirect" ? "jumps through a pointer" : "";
    const el = h("div", { class: "g-node" + (b.reached ? "" : " unreached") + (i === 0 ? " entry" : ""), "data-i": i },
      h("div", { class: "g-head" }, h("span", {}, `block ${i}`), h("span", { class: "g-addr" }, "0x" + norm(b.start)), kind ? h("span", { class: "g-kind" }, kind) : null,
        b.reached ? null : h("span", { class: "g-kind" }, "not reached from the entry")),
      b.addrs.map((a) => {
        const k = norm(a);
        // What a call reaches (imports by name, in the library).
        const call = bySite.get(k) || bySite.get(k.padStart(8, "0")) || bySite.get(k.padStart(16, "0"));
        let xref = null;
        if (call) {
          const t = call.remote || (call.import ? null : call.function);
          xref = t ? h("span", { class: "xref" }, " → ", fnRefLink(t, here)) : call.import ? h("span", { class: "xref" }, ` → ${call.import}`) : null;
        }
        const line = h("div", { class: "g-line" + (k === at ? " hit" : "") }, h("span", { class: "a" }, k), linkify(insns.get(k) ?? ""), xref);
        if (k === at) target = line;
        return line;
      }));
    els.push(el);
  });
  layeredGraph(wrap, els, succ, [0], {
    info: (edges) => `${plural(n, "basic block")}, ${plural(edges, "edge")}`,
    legend: [["true", "condition holds"], ["false", "doesn't"], ["jump", "jump"], ["switch", "switch"]],
    back: "back (loop)",
    label: "Control flow graph",
    target,
  });
  return wrap;
}

// Draw a directed graph in layers (Sugiyama style), boxes `els` with
// edges `succ[i] = [{ to, kind }]`, into `wrap`, with zoom and pan.
// Edges that close a cycle go back up on the right. Depth-first order
// starts at `roots`. `opts`: `info(edges)` text, `legend` [[kind, text]]
// (edge kinds, as CSS classes k-KIND), `label`, `focus` (box to show
// first) or `target` (a line in a box).
function layeredGraph(wrap, els, succ, roots, opts) {
  const n = els.length;
  // Depth-first from the entry (then from blocks nothing reaches): the
  // order, and the edges that go back to a block still being visited.
  const seen = new Array(n).fill(0); // 0 new, 1 on the stack, 2 done
  const post = [];
  const pre = new Map(); // first visit order: the entry's blocks first
  const back = new Set();
  const dfs = (root) => {
    const stack = [[root, 0]];
    seen[root] = 1;
    pre.set(root, pre.size);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const [v, i] = top;
      if (i < succ[v].length) {
        top[1]++;
        const w = succ[v][i].to;
        if (seen[w] === 0) { seen[w] = 1; pre.set(w, pre.size); stack.push([w, 0]); }
        else if (seen[w] === 1) back.add(`${v}>${w}`);
      } else {
        seen[v] = 2;
        post.push(v);
        stack.pop();
      }
    }
  };
  for (const r of roots) if (!seen[r]) dfs(r);
  for (let i = 0; i < n; i++) if (!seen[i]) dfs(i);
  const topo = post.slice().reverse();

  // Layers: the longest path, along the edges that go forward.
  const layer = new Array(n).fill(0);
  for (const v of topo) {
    for (const e of succ[v]) {
      if (!back.has(`${v}>${e.to}`)) layer[e.to] = Math.max(layer[e.to], layer[v] + 1);
    }
  }
  // Nodes: the blocks, then points that long edges pass through.
  const nodes = els.map((_, i) => ({ block: i, layer: layer[i], w: 0, h: 0, x: 0, y: 0, ups: [], downs: [] }));
  const edges = [];
  for (let v = 0; v < n; v++) {
    succ[v].forEach((e, k) => {
      const isBack = back.has(`${v}>${e.to}`);
      const ed = { from: v, to: e.to, kind: e.kind, title: e.title, back: isBack, port: k, ports: succ[v].length, via: [] };
      if (!isBack) {
        let prev = v;
        for (let l = layer[v] + 1; l < layer[e.to]; l++) {
          const d = nodes.length;
          nodes.push({ dummy: true, layer: l, w: 12, h: 0, x: 0, y: 0, ups: [prev], downs: [] });
          nodes[prev].downs.push(d);
          ed.via.push(d);
          prev = d;
        }
        nodes[prev].downs.push(e.to);
        nodes[e.to].ups.push(prev);
      }
      edges.push(ed);
    });
  }
  const depth = Math.max(...nodes.map((x) => x.layer)) + 1;
  const layers = Array.from({ length: depth }, () => []);
  // Start in depth-first order (dummies after the block they leave).
  const order = new Map([...pre].map(([v, i]) => [v, i]));
  nodes.forEach((x, i) => { if (x.dummy) order.set(i, order.get(x.ups[0]) + 0.5); });
  nodes.forEach((x, i) => layers[x.layer].push(i));
  for (const L of layers) L.sort((a, b) => (order.get(a) ?? a) - (order.get(b) ?? b));
  // Fewer crossings: sort each layer by the mean position of its
  // neighbours above, then below, a few times.
  const pos = new Map();
  const setPos = () => layers.forEach((L) => L.forEach((v, i) => pos.set(v, i)));
  setPos();
  for (let it = 0; it < 8; it++) {
    const down = it % 2 === 0;
    const seq = down ? layers.slice(1) : layers.slice(0, -1).reverse();
    for (const L of seq) {
      const key = new Map(L.map((v) => {
        const nb = down ? nodes[v].ups : nodes[v].downs;
        return [v, nb.length ? nb.reduce((s, u) => s + pos.get(u), 0) / nb.length : pos.get(v)];
      }));
      L.sort((a, b) => key.get(a) - key.get(b));
      L.forEach((v, i) => pos.set(v, i));
    }
  }

  // The boxes (measured once they are in the page).
  const inner = h("div", { class: "g-inner" });
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", "g-edges");
  inner.append(svg, ...els);
  const sizer = h("div", { class: "g-sizer" }, inner);
  const zoomOut = h("button", { type: "button", title: "Zoom out" }, "−");
  const zoomIn = h("button", { type: "button", title: "Zoom in" }, "+");
  const fit = h("button", { type: "button", title: "Fit the whole graph" }, "Fit");
  const actual = h("button", { type: "button", title: "Actual size" }, "100%");
  const info = h("span", { class: "note" }, opts.info(edges.length));
  const legend = h("span", { class: "g-legend" }, [...opts.legend, ["back", opts.back || "back"]].map(([k, t]) => h("span", { class: `k-${k}` }, t)));
  const view = h("div", { class: "g-view", tabindex: 0, role: "region", "aria-label": opts.label }, sizer);
  wrap.append(h("div", { class: "g-tools" }, zoomOut, actual, zoomIn, fit, info, h("span", { class: "grow" }), legend), view);

  let scale = 1, W = 0, H = 0;
  const applyScale = () => {
    inner.style.transform = `scale(${scale})`;
    sizer.style.width = `${W * scale}px`;
    sizer.style.height = `${H * scale}px`;
    actual.textContent = `${Math.round(scale * 100)}%`;
  };
  const zoom = (f, cx, cy) => {
    const old = scale;
    scale = Math.min(2, Math.max(0.15, scale * f));
    const vx = cx ?? view.clientWidth / 2, vy = cy ?? view.clientHeight / 2;
    const px = (view.scrollLeft + vx) / old, py = (view.scrollTop + vy) / old;
    applyScale();
    view.scrollLeft = px * scale - vx;
    view.scrollTop = py * scale - vy;
  };
  zoomIn.onclick = () => zoom(1.25);
  zoomOut.onclick = () => zoom(0.8);
  actual.onclick = () => zoom(1 / scale);
  fit.onclick = () => { scale = Math.min(1, (view.clientWidth - 8) / W, Math.max(0.15, (view.clientHeight - 8) / H)); applyScale(); view.scrollLeft = 0; view.scrollTop = 0; };
  view.addEventListener("wheel", (e) => {
    if (!e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    const rect = view.getBoundingClientRect();
    zoom(e.deltaY < 0 ? 1.1 : 0.9, e.clientX - rect.left, e.clientY - rect.top);
  }, { passive: false });
  // Drag the background to pan.
  let drag = null;
  view.addEventListener("pointerdown", (e) => {
    if (e.target.closest(".g-node") || e.button !== 0) return;
    drag = { x: e.clientX, y: e.clientY, l: view.scrollLeft, t: view.scrollTop };
    view.setPointerCapture(e.pointerId);
  });
  view.addEventListener("pointermove", (e) => {
    if (!drag) return;
    view.scrollLeft = drag.l - (e.clientX - drag.x);
    view.scrollTop = drag.t - (e.clientY - drag.y);
  });
  view.addEventListener("pointerup", () => { drag = null; });

  // Place everything once the boxes can be measured: in the page (the
  // caller may add the graph to the page later).
  let tries = 0;
  const whenShown = () => {
    if (!wrap.isConnected || !view.clientWidth) {
      if (++tries < 3000) requestAnimationFrame(whenShown);
      return;
    }
    placeAll();
  };
  requestAnimationFrame(whenShown);
  const placeAll = () => {
    nodes.forEach((x, i) => {
      if (i < n) { x.w = els[i].offsetWidth; x.h = els[i].offsetHeight; }
    });
    const GAPX = 28, GAPY = 54, M = 24;
    // y: layer by layer.
    let y = M;
    const layerY = [], layerH = [];
    for (const L of layers) {
      const hgt = Math.max(0, ...L.map((v) => nodes[v].h));
      layerY.push(y);
      layerH.push(hgt);
      L.forEach((v) => { nodes[v].y = y; });
      y += hgt + GAPY;
    }
    // x: each layer in its order, as close as it can be to the centres
    // of the blocks it connects to (above, then below, a few times) without
    // overlapping: isotonic regression (pool adjacent violators) on the
    // positions less the widths before them.
    const center = (v) => nodes[v].x + nodes[v].w / 2;
    const place = (L, want) => {
      // q_i = x_i - s_i must not decrease; fit q to want_i - s_i.
      const sOff = [];
      let acc = 0;
      L.forEach((v, i) => { sOff.push(acc); acc += nodes[v].w + GAPX; });
      const pools = []; // [sum, count, firstIndex]
      L.forEach((v, i) => {
        pools.push([want[i] - sOff[i], 1, i]);
        while (pools.length > 1) {
          const a = pools[pools.length - 2], b = pools[pools.length - 1];
          if (a[0] / a[1] <= b[0] / b[1]) break;
          pools.splice(pools.length - 2, 2, [a[0] + b[0], a[1] + b[1], a[2]]);
        }
      });
      for (const [sum, cnt, first] of pools) {
        for (let i = first; i < first + cnt; i++) nodes[L[i]].x = sum / cnt + sOff[i];
      }
    };
    for (const L of layers) {
      let x = 0;
      for (const v of L) { nodes[v].x = x; x += nodes[v].w + GAPX; }
    }
    for (let it = 0; it < 12; it++) {
      const down = it % 2 === 0;
      const seq = down ? layers.slice(1) : layers.slice(0, -1).reverse();
      for (const L of seq) {
        const want = L.map((v) => {
          const nb = down ? nodes[v].ups : nodes[v].downs;
          if (!nb.length) return nodes[v].x;
          // The middle neighbour (median): straight lines where possible.
          const cs = nb.map(center).sort((a, b) => a - b);
          const mid = cs.length % 2 ? cs[(cs.length - 1) / 2] : (cs[cs.length / 2 - 1] + cs[cs.length / 2]) / 2;
          return mid - nodes[v].w / 2;
        });
        place(L, want);
      }
    }
    const minX = Math.min(...nodes.map((x) => x.x));
    nodes.forEach((x) => { x.x += M - minX; });
    W = Math.max(...nodes.map((x) => x.x + x.w)) + M;
    H = y - GAPY + M;
    // Lanes for the edges that go back up, on the right.
    let lane = 0;
    const paths = [];
    for (const e of edges) {
      const a = nodes[e.from], b = nodes[e.to];
      const sx = a.x + (a.w * (e.port + 1)) / (e.ports + 1), sy = a.y + a.h;
      const tx = b.x + b.w / 2, ty = b.y;
      let d;
      if (e.back) {
        const lo = Math.min(b.layer, a.layer), hi = Math.max(b.layer, a.layer);
        let right = 0;
        nodes.forEach((x) => { if (x.layer >= lo && x.layer <= hi) right = Math.max(right, x.x + x.w); });
        const lx = right + 16 + 10 * (lane++ % 12);
        W = Math.max(W, lx + M);
        const y1 = sy + 12, y2 = ty - 12;
        d = `M${sx},${sy} L${sx},${y1} L${lx},${y1} L${lx},${y2} L${tx},${y2} L${tx},${ty}`;
      } else {
        const pts = [[sx, sy]];
        for (const v of e.via) {
          const p = nodes[v];
          pts.push([p.x + p.w / 2, layerY[p.layer]], [p.x + p.w / 2, layerY[p.layer] + layerH[p.layer]]);
        }
        pts.push([tx, ty]);
        d = `M${pts[0][0]},${pts[0][1]}`;
        for (let i = 1; i < pts.length; i++) {
          const [px, py] = pts[i - 1], [qx, qy] = pts[i];
          if (px === qx) { d += ` L${qx},${qy}`; continue; }
          const my = (qy - py) / 2;
          d += ` C${px},${py + my} ${qx},${qy - my} ${qx},${qy}`;
        }
      }
      const kind = e.back ? "back" : e.kind;
      const path = document.createElementNS(svgNS, "path");
      path.setAttribute("d", d);
      path.setAttribute("class", `g-edge k-${kind}`);
      path.setAttribute("marker-end", `url(#g-arrow-${kind})`);
      path.dataset.from = e.from;
      path.dataset.to = e.to;
      if (e.title) {
        const t = document.createElementNS(svgNS, "title");
        t.textContent = e.title;
        path.appendChild(t);
      }
      paths.push(path);
    }
    H = Math.max(H, ...nodes.map((x) => x.y + x.h + M));
    svg.setAttribute("width", W);
    svg.setAttribute("height", H);
    const defs = document.createElementNS(svgNS, "defs");
    for (const k of [...opts.legend.map(([k]) => k), "back"]) {
      const mk = document.createElementNS(svgNS, "marker");
      mk.setAttribute("id", `g-arrow-${k}`);
      mk.setAttribute("viewBox", "0 0 10 10");
      mk.setAttribute("refX", "9");
      mk.setAttribute("refY", "5");
      mk.setAttribute("markerWidth", "7");
      mk.setAttribute("markerHeight", "7");
      mk.setAttribute("orient", "auto-start-reverse");
      const tip = document.createElementNS(svgNS, "path");
      tip.setAttribute("d", "M0,0 L10,5 L0,10 z");
      tip.setAttribute("class", `g-tip k-${k}`);
      mk.append(tip);
      defs.append(mk);
    }
    svg.append(defs, ...paths);
    nodes.forEach((x, i) => {
      if (i >= n) return;
      els[i].style.left = `${x.x}px`;
      els[i].style.top = `${x.y}px`;
    });
    inner.style.width = `${W}px`;
    inner.style.height = `${H}px`;
    // Start at 100%, or a little smaller for wide graphs (Fit shows all).
    scale = Math.max(0.75, Math.min(1, (view.clientWidth - 8) / W));
    applyScale();
    // A small graph needs no tall pane.
    if (opts.fitHeight) view.style.height = `${Math.min(view.clientHeight, Math.max(160, H * scale + 24))}px`;
    const target = opts.target || null;
    const focus = target ? target.closest(".g-node") : (opts.focus || els[0]);
    if (focus) {
      const fx = (parseFloat(focus.style.left) + focus.offsetWidth / 2) * scale;
      const fy = (parseFloat(focus.style.top) + (target ? target.offsetTop : 0)) * scale;
      view.scrollLeft = Math.max(0, fx - view.clientWidth / 2);
      view.scrollTop = Math.max(0, fy - (target ? view.clientHeight / 2 : 16));
    }
  };

  // Selecting a block marks it and its edges.
  view.addEventListener("click", (e) => {
    const el = e.target.closest(".g-node");
    for (const x of inner.querySelectorAll(".sel")) x.classList.remove("sel");
    if (!el || e.target.closest("a")) return;
    const i = el.dataset.i;
    el.classList.add("sel");
    for (const p of svg.querySelectorAll("path.g-edge")) {
      if (p.dataset.from === i || p.dataset.to === i) p.classList.add("sel");
    }
  });
  return wrap;
}

// ---------------------------------------------------------------------------
// Compiler: source in, assembly / disassembly / decompiled code out
// ---------------------------------------------------------------------------

const CX_EXAMPLE = `// Edit me: the output follows as you type.
#include <stdio.h>

int square(int x) {
    return x * x;
}

int main(int argc, char **argv) {
    int sum = 0;
    for (int i = 0; i < argc; i++)
        sum += square(i);
    printf("%d\\n", sum);
    return sum;
}
`;

const CX_MODES = [
  ["asm", "Assembly", "The compiler's own assembly output (-S, /FAs), without directives and debug sections"],
  ["disasm", "Disassembly", "The program the compiler made, disassembled by Kire"],
  ["decompiled", "Decompiled", "The program the compiler made, decompiled by Kire, scored against the source"],
];

function cxLoad() {
  try { return JSON.parse(localStorage.getItem("rsobjdump-compiler") || "{}"); } catch { return {}; }
}
function cxSave(s) {
  try { localStorage.setItem("rsobjdump-compiler", JSON.stringify(s)); } catch { /* storage unavailable */ }
}

// Each source line its own colour (neighbours apart), as in Compiler Explorer.
const cxColour = (line) => `cxc${(line * 7) % 12}`;

async function renderCompiler(page, params) {
  title("Compiler");
  // A link to this tab carries the whole state (source included, deflate-compressed when large).
  const rawLink = params.get("s") ? await b64urlDecompress(params.get("s")) : null;
  const fromLink = rawLink ? JSON.parse(rawLink) : null;
  const saved = fromLink && typeof fromLink === "object" ? { ...cxLoad(), ...fromLink } : cxLoad();
  const st = {
    source: saved.source ?? CX_EXAMPLE, server: saved.server || "", toolchain: saved.toolchain || "",
    lang: saved.lang || "c", mode: saved.mode || "asm", opt: saved.opt ?? "1", syntax: saved.syntax || "intel",
    flags: saved.flags || "", arch: saved.arch || "", auto: saved.auto ?? true,
  };
  const linkState = debounce(async () => {
    const encState = await b64urlCompress(JSON.stringify({
      source: st.source, server: st.server, toolchain: st.toolchain, lang: st.lang, mode: st.mode,
      opt: st.opt, syntax: st.syntax, flags: st.flags, arch: st.arch,
    }));
    setParams({ s: [encState, null] });
  }, 300);
  const remember = () => { cxSave(st); linkState(); };
  page.append(h("h1", {}, "Compiler"),
    h("p", { class: "lede" }, "Compile code on one of your compile servers and see what it becomes: the compiler's assembly, or the program disassembled or decompiled by kire. Each source line has a colour, and the code it turned into has the same; point at either to see the other."));

  // The controls.
  const serverSel = h("select", { "aria-label": "Compile server" });
  const manageBtn = h("button", { type: "button", class: "quiet" }, "Servers…");
  const tcSel = h("select", { "aria-label": "Compiler" });
  const langSel = h("select", { "aria-label": "Language" },
    h("option", { value: "c" }, "C"), h("option", { value: "c++" }, "C++"), h("option", { value: "rust" }, "Rust"));
  const archSel = h("select", { "aria-label": "Architecture" });
  const archLabel = h("label", { hidden: true }, "Arch", archSel);
  const modeBtns = CX_MODES.map(([v, label, tip]) => h("button", { type: "button", title: tip, "data-mode": v }, label));
  const optSel = h("select", { "aria-label": "Optimisation" }, ["0", "1", "2", "3", "s"].map((o) => h("option", { value: o }, "-O" + o)));
  const synSel = h("select", { "aria-label": "Assembly syntax" }, h("option", { value: "intel" }, "Intel"), h("option", { value: "att" }, "AT&T"));
  const flags = h("input", { type: "text", placeholder: "More flags, e.g. -fno-inline -march=haswell", "aria-label": "Compiler flags", spellcheck: "false" });
  const autoBox = h("input", { type: "checkbox" });
  const goBtn = h("button", { type: "button", class: "primary", title: "Compile (Ctrl+Enter)" }, "Compile");
  const splitBtn = h("button", { type: "button", class: "quiet", title: "Open a second output pane to compare another optimization level or compiler side by side" }, "+ Compare pane");
  const status = h("span", { class: "note" });
  langSel.value = st.lang; optSel.value = st.opt; synSel.value = st.syntax; flags.value = st.flags; autoBox.checked = st.auto;
  page.append(h("div", { class: "toolbar cx-bar" },
    h("label", {}, "Server", serverSel), manageBtn, h("label", {}, "Compiler", tcSel), h("label", {}, "Language", langSel), archLabel),
  h("div", { class: "toolbar cx-bar" },
    h("span", { class: "seg" }, modeBtns), h("label", {}, optSel), h("label", { title: "Syntax of the assembly and disassembly" }, synSel),
    flags, h("label", { title: "Compile a moment after each change" }, autoBox, "Auto"), goBtn, splitBtn, h("span", { class: "grow" }), status));
  const manage = h("div", { class: "cx-manage", hidden: true });
  page.append(manage);

  // The editor: a textarea over a layer that colours its lines.
  const gutter = h("div", { class: "cx-gutter", "aria-hidden": "true" });
  const layer = h("div", { class: "cx-layer", "aria-hidden": "true" });
  const ta = h("textarea", { class: "cx-text", spellcheck: "false", wrap: "off", "aria-label": "Source code", autocapitalize: "off", autocomplete: "off" });
  ta.value = st.source;
  const editor = h("div", { class: "cx-editor" }, gutter, h("div", { class: "cx-code" }, layer, ta));
  const outHead = h("div", { class: "src-head cx-outhead" });
  const outBody = h("div", { class: "cx-out", role: "region", "aria-label": "Compiler output", tabindex: 0 });
  const outBox = h("div", { class: "srcbox cx-outbox" }, outHead, outBody);
  const splitWrap = h("div", { class: "split even cx-split" }, h("div", { class: "srcbox cx-srcbox" },
    h("div", { class: "src-head" }, h("span", { class: "kind-badge source" }, "Source"), h("span", { class: "src-path" }, "example.c")), editor), outBox);
  page.append(splitWrap);
  // Optional second comparison output pane.
  let pane2 = null;
  splitBtn.onclick = () => {
    if (pane2) {
      pane2.remove();
      pane2 = null;
      splitBtn.textContent = "+ Compare pane";
      return;
    }
    const opt2 = h("select", { "aria-label": "Pane 2 optimisation" },
      ["0", "1", "2", "3", "s"].map((o) => h("option", { value: o, selected: o === (st.opt === "0" ? "2" : "0") }, "-O" + o)));
    const flags2 = h("input", { type: "text", placeholder: "Extra flags", style: "width:120px" });
    const run2 = h("button", { type: "button", class: "quiet" }, "Compile");
    const status2 = h("span", { class: "note" });
    const body2 = h("pre", { class: "code", style: "padding:10px;overflow:auto;margin:0;white-space:pre;" }, "(click Compile to compare)");
    const doRun2 = async () => {
      run2.disabled = true;
      status2.textContent = "Compiling…";
      try {
        const r = await send("POST", "compile", {
          server: serverSel.value, toolchain: tcSel.value, lang: langSel.value,
          mode: st.mode, opt: opt2.value, syntax: synSel.value,
          flags: flags2.value, arch: archSel.value, source: ta.value,
        });
        body2.textContent = r.text || r.asm || r.stderr || "(empty output)";
        status2.textContent = r.ok === false ? "error" : "ok";
      } catch (err) {
        body2.textContent = err.message;
        status2.textContent = "error";
      } finally { run2.disabled = false; }
    };
    run2.onclick = doRun2;
    opt2.onchange = doRun2;
    pane2 = h("div", { class: "srcbox cx-outbox" },
      h("div", { class: "src-head cx-outhead" }, h("span", { class: "kind-badge decompiled" }, "Compare"), opt2, flags2, run2, status2),
      body2);
    splitWrap.append(pane2);
    splitBtn.textContent = "Close compare pane";
    doRun2();
  };
  const messages = h("div", { class: "cx-messages" });
  page.append(messages);

  // Lines of the editor.
  let colours = new Map(); // source line -> colour class
  const LH = 20; // line height (px), as in the CSS
  function paintEditor() {
    const n = ta.value.split("\n").length;
    gutter.replaceChildren(...Array.from({ length: n }, (_, i) => h("div", {}, String(i + 1))));
    layer.replaceChildren(...Array.from({ length: n }, (_, i) => h("div", { class: colours.get(i + 1) || "" }, " ")));
    syncScroll();
  }
  function syncScroll() {
    layer.style.transform = `translate(${-ta.scrollLeft}px, ${-ta.scrollTop}px)`;
    gutter.scrollTop = ta.scrollTop;
  }
  ta.addEventListener("scroll", syncScroll);
  // Tab inserts spaces; Ctrl+Enter compiles.
  ta.addEventListener("keydown", (e) => {
    if (e.key === "Tab" && !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      ta.setRangeText("    ", ta.selectionStart, ta.selectionEnd, "end");
      ta.dispatchEvent(new Event("input"));
    } else if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      compile();
    }
  });

  // Pointing at a line (either side) marks the other side.
  let hotLine = null;
  function markLine(line, from) {
    if (line === hotLine) return;
    hotLine = line;
    for (const el of page.querySelectorAll(".cx-hot")) el.classList.remove("cx-hot");
    if (line == null) return;
    const src = layer.children[line - 1];
    if (src) src.classList.add("cx-hot");
    const outs = [...outBody.querySelectorAll(`[data-line="${line}"]`)];
    for (const el of outs) el.classList.add("cx-hot");
    if (from === "out" && src) {
      const y = (line - 1) * LH;
      if (y < ta.scrollTop || y > ta.scrollTop + ta.clientHeight - LH) ta.scrollTop = Math.max(0, y - ta.clientHeight / 3);
    } else if (from === "src" && outs[0]) {
      const el = outs[0];
      if (el.offsetTop < outBody.scrollTop || el.offsetTop > outBody.scrollTop + outBody.clientHeight - 20) outBody.scrollTop = Math.max(0, el.offsetTop - outBody.clientHeight / 3);
    }
  }
  ta.addEventListener("mousemove", (e) => {
    const r = ta.getBoundingClientRect();
    const line = Math.floor((e.clientY - r.top - 8 + ta.scrollTop) / LH) + 1;
    markLine(colours.has(line) ? line : null, "src");
  });
  ta.addEventListener("mouseleave", () => markLine(null));
  outBody.addEventListener("mouseover", (e) => {
    const el = e.target.closest("[data-line]");
    markLine(el ? Number(el.dataset.line) : null, "out");
  });
  outBody.addEventListener("mouseleave", () => markLine(null));

  // Servers and their compilers.
  let servers = [];
  let toolchains = [];
  const tcById = () => toolchains.find((t) => t.id === tcSel.value);
  function setModes() {
    for (const b of modeBtns) b.setAttribute("aria-pressed", String(b.dataset.mode === st.mode));
    const tc = tcById();
    // MSVC writes Intel syntax only; kire can do either.
    synSel.disabled = st.mode === "decompiled" || (st.mode === "asm" && tc && tc.family === "msvc");
  }
  function setArches() {
    const tc = tcById();
    let arches = (tc && tc.arches) || [];
    if (!arches.length && tc && /^x86_64|^amd64/.test(tc.target)) arches = ["x64", "x86"];
    archSel.replaceChildren(...arches.map((a) => h("option", { value: a }, a)));
    archLabel.hidden = !arches.length;
    if (arches.includes(st.arch)) archSel.value = st.arch;
    const langs = (tc && tc.languages) || ["c", "c++"];
    for (const o of langSel.options) o.disabled = !langs.includes(o.value);
  }
  async function loadToolchains() {
    tcSel.replaceChildren();
    toolchains = [];
    if (!serverSel.value) return;
    status.textContent = "Asking the server for its compilers…";
    try {
      const r = await api(`compile/toolchains?server=${enc(serverSel.value)}`);
      toolchains = r.toolchains || [];
      status.textContent = toolchains.length ? "" : "That server has no compilers.";
    } catch (err) {
      status.textContent = err.message;
    }
    tcSel.replaceChildren(...toolchains.map((t) => h("option", { value: t.id, title: `${t.target} — ${t.version}` },
      `${t.id}${t.arches ? ` (${t.arches.join(", ")})` : ""}`)));
    if (toolchains.some((t) => t.id === st.toolchain)) tcSel.value = st.toolchain;
    setArches();
    setModes();
  }
  async function loadServers() {
    try {
      const r = await api("compile/servers");
      servers = r.servers || [];
      renderManage(r);
    } catch (err) {
      servers = [];
      status.textContent = err.message;
    }
    serverSel.replaceChildren(...servers.map((s) => h("option", { value: s.name, title: s.url }, s.name)));
    if (servers.some((s) => s.name === st.server)) serverSel.value = st.server;
    if (!servers.length) {
      manage.hidden = false;
      outBody.replaceChildren(h("p", { class: "note pad" }, "No compile servers yet. Start one (tools/compile-mcp/compile_mcp.py) and add it under Servers, or start this viewer with --compile-server URL."));
      return;
    }
    await loadToolchains();
  }
  function renderManage(r) {
    const rows = (r.servers || []).map((s) => h("tr", {},
      h("td", {}, s.name), h("td", { class: "code" }, s.url), h("td", {}, s.token ? "token" : "no token"),
      h("td", {}, s.fixed ? h("span", { class: "note" }, "from the command line")
        : writable() ? h("button", { type: "button", class: "quiet", onclick: async () => {
          try { await send("DELETE", `compile/servers/${enc(s.name)}`); await loadServers(); } catch (err) { status.textContent = err.message; }
        } }, "Remove") : null)));
    const name = h("input", { type: "text", placeholder: "Name (e.g. buildbox)", "aria-label": "Name" });
    const url = h("input", { type: "text", placeholder: "http://host:8765", "aria-label": "Address" });
    const token = h("input", { type: "password", placeholder: "Token (if it needs one)", "aria-label": "Token", autocomplete: "off" });
    const add = h("button", { type: "button" }, "Add");
    const msg = h("span", { class: "note" });
    add.onclick = async () => {
      try {
        await send("POST", "compile/servers", { name: name.value, url: url.value, token: token.value });
        st.server = name.value || "";
        remember();
        await loadServers();
      } catch (err) { msg.textContent = err.message; }
    };
    manage.replaceChildren(h("h2", {}, "Compile servers"),
      rows.length ? table(["Name", "Address", "Token", ""], rows) : h("p", { class: "note" }, "None yet."),
      writable() ? h("div", { class: "toolbar" }, name, url, token, add, msg) : h("p", { class: "note" }, "The viewer is read-only: start it without --read-only to add servers here."),
      h("p", { class: "note" }, "Kept in ", h("code", {}, r.file || "compile-servers.json"), " (your user's, not the project's). A server is ",
        h("code", {}, "tools/compile-mcp/compile_mcp.py"), " running on a machine with compilers: gcc and clang on Linux, MSVC from an EWDK on Windows."));
  }
  manageBtn.onclick = () => { manage.hidden = !manage.hidden; };

  // Compiling.
  let seqNo = 0;
  let timer = null;
  async function compile() {
    clearTimeout(timer);
    if (!serverSel.value || !tcSel.value) return;
    const n = ++seqNo;
    const tc = tcById();
    Object.assign(st, { source: ta.value, server: serverSel.value, toolchain: tcSel.value, lang: langSel.value, opt: optSel.value,
      syntax: synSel.value, flags: flags.value, arch: archLabel.hidden ? "" : archSel.value, auto: autoBox.checked });
    remember();
    status.textContent = "Compiling…";
    goBtn.disabled = true;
    let r;
    try {
      r = await send("POST", "compile", {
        server: st.server, toolchain: st.toolchain, family: tc ? tc.family : "", language: st.lang, source: st.source,
        mode: st.mode, optimization: st.opt, syntax: st.syntax, flags: st.flags, arch: st.arch,
      });
    } catch (err) {
      if (n !== seqNo) return;
      goBtn.disabled = false;
      status.textContent = "";
      outBody.replaceChildren(h("p", { class: "note pad" }, err.message));
      return;
    }
    if (n !== seqNo) return;
    goBtn.disabled = false;
    status.textContent = r.ok ? `${r.toolchain}${r.arch ? " " + r.arch : ""} · ${(r.seconds || 0).toFixed(2)} s` : "Failed";
    showResult(r);
  }
  function showResult(r) {
    // Messages: what the compiler said.
    const said = (r.steps || []).filter((s) => s.output && s.output.trim());
    messages.replaceChildren(
      said.length ? h("details", { class: "cx-said", open: !r.ok }, h("summary", {}, r.ok ? "Compiler messages" : "The compiler failed"),
        said.map((s) => h("pre", {}, s.output))) : null,
      r.steps && r.steps.length ? h("details", { class: "cx-said" }, h("summary", {}, "Commands"), h("pre", {}, r.steps.map((s) => "$ " + s.command).join("\n"))) : null,
      r.ok && (r.outputs || []).length ? outputsList(r) : null);
    if (!r.ok) {
      colours = new Map();
      paintEditor();
      outHead.replaceChildren(h("span", { class: "kind-badge decompiled" }, "Failed"));
      outBody.replaceChildren(h("p", { class: "note pad" }, "It didn't compile: see the messages below."));
      return;
    }
    // Colours for the source lines the output came from.
    colours = new Map();
    for (const [, line] of r.lines) if (line != null && !colours.has(line)) colours.set(line, cxColour(line));
    paintEditor();
    const label = { asm: "Assembly", disasm: "Disassembly", decompiled: "Decompiled" }[r.mode];
    const head = [h("span", { class: "kind-badge " + (r.mode === "decompiled" ? "decompiled" : "source") }, label),
      h("span", { class: "src-path" }, r.mode === "asm" ? `${r.toolchain}'s output` : `kire, of the ${r.output === "object" ? "object file" : "program"}`)];
    if (r.note) head.push(h("span", { class: "note" }, r.note));
    // Decompiled: how close each function came.
    const scored = (r.functions || []).filter((f) => f.score);
    if (scored.length) {
      head.push(h("span", { class: "cx-scores" }, scored.map((f) => h("span", { class: "cx-score", title: `calls ${f.score.calls_found}/${f.score.calls}, order ${f.score.order_score == null ? "–" : Math.round(f.score.order_score * 100) + "%"}, control flow ${Math.round(f.score.flow_score * 100)}%` },
        f.name, " ", h("strong", {}, pct(f.score.score))))));
    }
    outHead.replaceChildren(...head);
    const rows = r.lines.map(([text, line, addr]) => {
      const el = h("div", { class: "cx-line" + (line != null ? " " + colours.get(line) : "") },
        h("span", { class: "cx-no" }, line != null ? String(line) : ""),
        h("span", { class: "t" }, r.mode === "decompiled" ? highlightC(text) : cxAsm(text)));
      if (line != null) el.dataset.line = line;
      if (addr) el.dataset.addr = addr;
      return el;
    });
    outBody.replaceChildren(...rows);
  }
  function outputsList(r) {
    const files = r.outputs || [];
    const link = (f) => `/api/compile/download?server=${enc(st.server)}&build=${enc(r.build_id)}&file=${enc(f.name)}`;
    const prog = files.find((f) => ["ELF", "PE", "Mach-O"].includes(f.kind) && r.output === "exe");
    const pdb = files.find((f) => /\.pdb$/i.test(f.name) && f.name !== "vc.pdb");
    const addBtn = prog && writable() ? h("button", { type: "button" }, "Add the program to the project") : null;
    const msg = h("span", { class: "note" });
    if (addBtn) {
      addBtn.onclick = async () => {
        addBtn.disabled = true;
        try {
          const a = await send("POST", "compile/add", { server: st.server, build: r.build_id, files: [prog.name, ...(pdb ? [pdb.name] : [])] });
          await reloadProject();
          const id = (a.added || [])[0];
          msg.replaceChildren(id ? h("a", { href: `#/b/${id}` }, "Added: open it") : "Added.");
        } catch (err) { msg.textContent = err.message; addBtn.disabled = false; }
      };
    }
    return h("div", { class: "cx-files" }, h("span", {}, "Files: "),
      files.map((f, i) => [i ? " · " : "", h("a", { href: link(f), download: f.name, title: `${f.kind}, sha256 ${f.sha256}` }, f.name), h("span", { class: "note" }, ` ${size(f.size)}`)]),
      addBtn ? [" ", addBtn, " ", msg] : null);
  }

  // Changes.
  const later = () => {
    clearTimeout(timer);
    if (autoBox.checked) timer = setTimeout(compile, 900);
  };
  ta.addEventListener("input", () => { colours = new Map(); paintEditor(); st.source = ta.value; remember(); later(); });
  serverSel.addEventListener("change", async () => { st.server = serverSel.value; remember(); await loadToolchains(); compile(); });
  tcSel.addEventListener("change", () => { st.toolchain = tcSel.value; setArches(); setModes(); remember(); compile(); });
  for (const el of [langSel, optSel, synSel, archSel]) el.addEventListener("change", compile);
  flags.addEventListener("change", compile);
  flags.addEventListener("keydown", (e) => { if (e.key === "Enter") compile(); });
  autoBox.addEventListener("change", () => { st.auto = autoBox.checked; remember(); });
  for (const b of modeBtns) b.onclick = () => { st.mode = b.dataset.mode; setModes(); remember(); compile(); };
  goBtn.onclick = compile;
  setModes();
  paintEditor();
  await loadServers();
  if (serverSel.value && tcSel.value) compile();
}

// Assembly, lightly: labels, the mnemonic, comments.
function cxAsm(text) {
  if (/^\S.*:$/.test(text) || /^[0-9a-f]+ <.*>:$/.test(text)) return h("span", { class: "cx-label" }, text);
  const m = text.match(/^(\s*(?:[0-9a-f]+:\s+)?)(\S+)(.*)$/);
  if (!m) return text;
  const [, pre, op, rest] = m;
  const [code, comment] = rest.split(/(?=\s[#;]\s)/);
  return [h("span", { class: "cx-addr" }, pre), h("span", { class: "cx-op" }, op), code, comment ? h("span", { class: "c-cm" }, comment) : null];
}

// ---------------------------------------------------------------------------
// Live Debugger (GDB RSP, shared with MCP)
// ---------------------------------------------------------------------------

const dbg = { status: null, polling: false, onUpdate: null };

function dbgNormAddr(a) {
  return String(a || "").trim().toLowerCase().replace(/^0x/, "").replace(/^0+(?=.)/, "");
}

function dbgApply(st) {
  if (!st) return;
  dbg.status = st;
  const dot = document.getElementById("dbg-dot");
  if (dot) {
    dot.hidden = !st.connected;
    dot.className = "dbg-dot" + (st.connected && st.state ? " " + st.state : "");
    dot.title = st.connected ? `Debugger ${st.state || ""}: ${st.stop_reason || ""}` : "";
  }
  paintDebugMarkers(document);
  if (dbg.onUpdate) dbg.onUpdate(st);
  if (st.connected && !dbg.polling) dbgPollLoop();
}

function paintDebugMarkers(root = document) {
  const st = dbg.status;
  const connected = Boolean(st && st.connected);
  const pc = connected && st.state === "stopped" && st.pc ? dbgNormAddr(st.pc) : null;
  const bps = new Set(connected ? (st.breakpoints || []).map((b) => dbgNormAddr(b.address)) : []);
  let pcKey = null;
  for (const el of root.querySelectorAll(".ln[data-addr]")) {
    const a = el.dataset.addr;
    const isPc = pc !== null && a === pc;
    el.classList.toggle("dbg-pc", isPc);
    el.classList.toggle("dbg-bp", bps.has(a));
    if (isPc && el.dataset.key) pcKey = el.dataset.key;
  }
  for (const sl of root.querySelectorAll(".sl.dbg-pc")) sl.classList.remove("dbg-pc");
  if (pcKey) {
    const lineNo = pcKey.split(":")[1];
    for (const sl of root.querySelectorAll(`.sl[data-n="${lineNo}"]`)) sl.classList.add("dbg-pc");
  }
}

async function initDebugWatch() {
  try {
    const st = await api("debug/status");
    dbgApply(st);
  } catch { /* server busy */ }
}

async function dbgPollLoop() {
  if (dbg.polling) return;
  dbg.polling = true;
  try {
    while (dbg.status && dbg.status.connected) {
      const since = dbg.status.event_seq || 0;
      try {
        const st = await api(`debug/status?since=${since}&wait_ms=15000`);
        if (st && (st.event_seq !== since || st.connected !== dbg.status.connected)) {
          dbgApply(st);
        }
      } catch {
        await new Promise((r) => setTimeout(r, 2000));
      }
    }
  } finally {
    dbg.polling = false;
  }
}

function formatHexDump(startHex, hexStr) {
  const start = BigInt("0x" + (dbgNormAddr(startHex) || "0"));
  const bytes = [];
  for (let i = 0; i + 1 < hexStr.length; i += 2) bytes.push(parseInt(hexStr.slice(i, i + 2), 16));
  const lines = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const chunk = bytes.slice(off, off + 16);
    const addr = (start + BigInt(off)).toString(16).padStart(8, "0");
    const hex = chunk.map((b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(16 * 3 - 1, " ");
    const asc = chunk.map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${addr}  ${hex}  |${asc}|`);
  }
  return lines.join("\n") || "(empty)";
}

async function renderDebug(page) {
  title("Debugger");
  page.append(h("h1", {}, "Live Debugger"),
    h("p", { class: "lede" }, "Connect to a GDB RSP target (", h("code", {}, "gdbserver"), ", ",
      h("code", {}, "qemu -s"), ", ", h("code", {}, "lldb-server"), ") or ",
      h("strong", {}, "WinDbg"), " (", h("code", {}, "cdb.exe"), ": launch, attach PID, remote ",
      h("code", {}, "tcp:..."), ", or crash dump). ",
      "The live session is shared with MCP tools: breakpoint hits and steps update here automatically."));

  const errBox = h("p", { class: "dbg-err", role: "alert" });

  // Connection form
  const backendSel = h("select", { "aria-label": "Debugger backend" },
    h("option", { value: "gdb" }, "GDB RSP (gdbserver/qemu)"),
    h("option", { value: "windbg" }, "WinDbg (cdb.exe)"));
  const wModeSel = h("select", { "aria-label": "WinDbg target mode" },
    h("option", { value: "launch" }, "Launch exe"),
    h("option", { value: "attach" }, "Attach PID"),
    h("option", { value: "remote" }, "Remote (tcp:...)"),
    h("option", { value: "dump" }, "Crash Dump (.dmp)"));
  const hostIn = h("input", { type: "text", value: "127.0.0.1", size: 15, spellcheck: "false" });
  const portIn = h("input", { type: "text", value: "1234", size: 6, spellcheck: "false" });
  const pidIn = h("input", { type: "text", placeholder: "e.g. 1234", size: 9, spellcheck: "false" });
  const remoteIn = h("input", { type: "text", placeholder: "tcp:Port=5005,Server=127.0.0.1", size: 28, spellcheck: "false" });
  const dumpIn = h("input", { type: "text", placeholder: "C:\\path\\to\\crash.dmp", size: 24, spellcheck: "false" });
  const cdbIn = h("input", { type: "text", placeholder: "auto-detect cdb.exe", size: 20, spellcheck: "false" });
  const binSel = h("select", { "aria-label": "Binary" },
    state.binaries.map((b) => h("option", { value: b.id }, `${b.name} (#${b.id})`)));
  const baseIn = h("input", { type: "text", placeholder: "auto", size: 13, spellcheck: "false" });
  const progIn = h("input", { type: "text", placeholder: "optional (default: selected binary)", size: 22, spellcheck: "false", title: "Executable path (WinDbg Launch or gdbserver --multi)" });
  const argsIn = h("input", { type: "text", placeholder: "e.g. -v \"input file\"", size: 20, spellcheck: "false", title: "Program arguments" });
  const connBtn = h("button", { type: "button" }, "Connect");
  const discBtn = h("button", { type: "button" }, "Disconnect");

  const hostLbl = h("label", {}, "Host", hostIn);
  const portLbl = h("label", {}, "Port", portIn);
  const wModeLbl = h("label", {}, "Mode", wModeSel);
  const pidLbl = h("label", {}, "PID", pidIn);
  const remoteLbl = h("label", {}, "Remote", remoteIn);
  const dumpLbl = h("label", {}, "Dump (.dmp)", dumpIn);
  const cdbLbl = h("label", {}, "cdb.exe path", cdbIn);
  const progLbl = h("label", {}, "Program", progIn);
  const argsLbl = h("label", {}, "Arguments", argsIn);

  const syncConnFields = () => {
    const isW = backendSel.value === "windbg";
    const wm = wModeSel.value;
    hostLbl.hidden = isW;
    portLbl.hidden = isW;
    wModeLbl.hidden = !isW;
    cdbLbl.hidden = !isW;
    pidLbl.hidden = !isW || wm !== "attach";
    remoteLbl.hidden = !isW || wm !== "remote";
    dumpLbl.hidden = !isW || wm !== "dump";
    progLbl.hidden = isW && wm !== "launch";
    argsLbl.hidden = isW && wm !== "launch";
    connBtn.textContent = isW && wm === "launch" ? "Launch / Connect" : "Connect";
  };
  backendSel.addEventListener("change", syncConnFields);
  wModeSel.addEventListener("change", syncConnFields);
  syncConnFields();

  const connBar = h("div", { class: "dbg-bar" },
    h("label", {}, "Backend", backendSel),
    wModeLbl, hostLbl, portLbl, pidLbl, remoteLbl, dumpLbl,
    h("label", {}, "Binary", binSel),
    h("label", {}, "Base override (hex)", baseIn),
    progLbl, argsLbl, cdbLbl,
    connBtn, discBtn);
  page.append(connBar, errBox);

  // Execution toolbar
  const stateBadge = h("span", { class: "dbg-badge" }, "disconnected");
  const pcSpan = h("span", { class: "code" });
  const reasonSpan = h("span", { class: "note" });
  const btnCont = h("button", { type: "button" }, "Continue");
  const btnPause = h("button", { type: "button" }, "Pause");
  const btnStepIn = h("button", { type: "button" }, "Step Into");
  const btnStepOver = h("button", { type: "button" }, "Step Over");
  const btnStepOut = h("button", { type: "button" }, "Step Out");
  const btnRestart = h("button", { type: "button", title: "Restart / Run target with Program & Arguments (vRun / R00; works with gdbserver --multi)" }, "Restart / Run");
  const execBar = h("div", { class: "dbg-toolbar" },
    stateBadge, btnCont, btnPause, btnStepIn, btnStepOver, btnStepOut, btnRestart, pcSpan, reasonSpan);
  page.append(execBar);

  // Live Disassembly & Decompiled Code panel
  const codeTitle = h("span", { class: "code" }, "Disassembly & Decompiled");
  const followPcBox = h("input", { type: "checkbox", checked: true });
  const codeOpenLink = h("span", { class: "note" });
  const codeBody = h("div", { class: "dbg-code-wrap" }, h("p", { class: "note" }, "Connect and pause the target to view disassembly and decompiled code at PC."));
  const codeCard = h("section", { class: "dbg-card wide" },
    h("div", { class: "dbg-code-head" },
      h("h2", {}, codeTitle),
      h("span", { class: "dbg-row-form", style: "margin:0" }, h("label", {}, followPcBox, " Follow PC"), codeOpenLink)),
    codeBody);
  page.append(codeCard);

  // Panels
  const regsBody = h("tbody");
  const regsCard = h("section", { class: "dbg-card" }, h("h2", {}, "Registers"),
    h("table", { class: "dbg-regs" }, regsBody));

  const bpBaseInfo = h("p", { class: "dbg-bp-base" });
  const bpAddrIn = h("input", { type: "text", placeholder: "symbol, base+offset, or hex (e.g. main, main+0x10, base+0x1234)", size: 32, spellcheck: "false" });
  const bpKindSel = h("select", {},
    ["sw", "hw", "write", "read", "access"].map((k) => h("option", { value: k }, k)));
  const bpAddBtn = h("button", { type: "submit" }, "Set");
  const bpForm = h("form", { class: "dbg-row-form" }, bpAddrIn, bpKindSel, bpAddBtn);
  const bpHelp = h("div", { class: "dbg-bp-help" });
  const bpErr = h("p", { class: "dbg-err", role: "alert" });
  const bpList = h("div");
  const bpCard = h("section", { class: "dbg-card" }, h("h2", {}, "Breakpoints"), bpBaseInfo, bpForm, bpHelp, bpErr, bpList);

  const stackBody = h("div");
  const stackCard = h("section", { class: "dbg-card" }, h("h2", {}, "Stack"), stackBody);

  const memAddrIn = h("input", { type: "text", placeholder: "address (hex)", size: 14, spellcheck: "false" });
  const memSizeIn = h("input", { type: "text", value: "128", size: 5, spellcheck: "false" });
  const memRawBox = h("input", { type: "checkbox" });
  const memReadBtn = h("button", { type: "submit" }, "Read");
  const memForm = h("form", { class: "dbg-row-form" }, memAddrIn, memSizeIn,
    h("label", {}, memRawBox, " raw"), memReadBtn);
  const memWriteHexIn = h("input", { type: "text", placeholder: "hex bytes to write, e.g. 9090", size: 22, spellcheck: "false" });
  const memWriteBtn = h("button", { type: "button" }, "Write");
  const memWriteRow = h("div", { class: "dbg-row-form" }, memWriteHexIn, memWriteBtn);
  const memOut = h("pre", { class: "dbg-mem-out" }, "(read memory when stopped)");
  const memCard = h("section", { class: "dbg-card" }, h("h2", {}, "Memory"), memForm, memWriteRow, memOut);

  const thrBody = h("div");
  const thrCard = h("section", { class: "dbg-card" }, h("h2", {}, "Threads & Modules"), thrBody);

  const cmdIn = h("input", { type: "text", placeholder: "monitor command (qRcmd), e.g. info registers", size: 36, spellcheck: "false" });
  const cmdBtn = h("button", { type: "submit" }, "Send");
  const cmdForm = h("form", { class: "dbg-row-form" }, cmdIn, cmdBtn);
  const logOut = h("pre", { class: "dbg-log" });
  const consoleCard = h("section", { class: "dbg-card wide" }, h("h2", {}, "Debugger Console & Events"), cmdForm, logOut);

  // Persisted Debugger Facts card (explicitly recorded on command)
  const factsBody = h("div", {}, h("p", { class: "note" }, "No recorded debugger facts yet."));
  const loadFacts = async () => {
    try {
      const res = await api("debug/facts");
      const rows = res.facts || [];
      if (!rows.length) {
        factsBody.replaceChildren(h("p", { class: "note" }, "No recorded debugger facts yet. Click a Record button while stopped to save runtime facts."));
        return;
      }
      factsBody.replaceChildren(table(["ID", "Source", "Kind", "Address", "Target", "Value", ""], rows.map((r) => {
        const delBtn = h("button", { type: "button", class: "button", title: "Delete fact" }, "×");
        delBtn.onclick = async () => {
          await send("DELETE", `debug/facts/${r.id}`, {});
          loadFacts();
        };
        const valShort = String(r.value || "").length > 100 ? String(r.value).slice(0, 100) + "…" : String(r.value || "");
        return h("tr", {},
          h("td", { class: "num" }, String(r.id)),
          h("td", {}, r.source || ""),
          h("td", { class: "code" }, r.kind || ""),
          h("td", { class: "addr" }, r.address || "—"),
          h("td", { class: "addr" }, r.target_address || "—"),
          h("td", { class: "code", title: r.value || "" }, valShort),
          h("td", {}, delBtn));
      })));
    } catch (err) {
      factsBody.replaceChildren(h("p", { class: "note" }, err.message));
    }
  };
  const recBtn = (label, kind) => {
    const b = h("button", { type: "button", class: "button" }, label);
    b.onclick = async () => {
      try {
        const res = await send("POST", "debug/facts/record", { kind });
        notice(`Recorded ${res.recorded} ${kind} fact(s).`);
        loadFacts();
      } catch (err) { notice(`Record failed: ${err.message}`); }
    };
    return b;
  };
  const factsBar = h("div", { class: "dbg-row", style: "margin-bottom:8px;gap:6px;" },
    recBtn("Record Registers", "regs"),
    recBtn("Record Modules", "modules"),
    recBtn("Record Stack", "crash_stack"),
    recBtn("Record All", "all"));
  const factsCard = h("section", { class: "dbg-card wide" }, h("h2", {}, "Recorded Debugger Facts"), factsBar, factsBody);
  loadFacts();

  page.append(h("div", { class: "dbg-grid" }, regsCard, bpCard, stackCard, memCard, thrCard, consoleCard, factsCard));

  const runAction = async (fn, localErr = null) => {
    errBox.textContent = "";
    bpErr.textContent = "";
    if (localErr) localErr.textContent = "";
    try {
      const st = await fn();
      if (st) dbgApply(st);
    } catch (err) {
      errBox.textContent = err.message;
      if (localErr) localErr.textContent = err.message;
    }
  };

  connBtn.onclick = () => runAction(() => {
    const isW = backendSel.value === "windbg";
    const body = {
      backend: backendSel.value,
      binary_id: binSel.value ? Number(binSel.value) : null,
      base: baseIn.value.trim() || null,
    };
    if (isW) {
      const wm = wModeSel.value;
      if (cdbIn.value.trim()) body.cdb_path = cdbIn.value.trim();
      if (wm === "attach") body.pid = Number(pidIn.value.trim()) || pidIn.value.trim();
      else if (wm === "remote") body.remote = remoteIn.value.trim();
      else if (wm === "dump") body.dump = dumpIn.value.trim();
      else {
        body.program = progIn.value.trim() || null;
        body.args = argsIn.value;
      }
    } else {
      body.host = hostIn.value.trim() || "127.0.0.1";
      body.port = Number(portIn.value) || 1234;
      body.program = progIn.value.trim() || null;
      body.args = argsIn.value;
    }
    return send("POST", "debug/connect", body);
  });
  discBtn.onclick = () => runAction(() => send("POST", "debug/disconnect", {}));
  btnCont.onclick = () => runAction(() => send("POST", "debug/control", { action: "continue", timeout_ms: 500 }));
  btnPause.onclick = () => runAction(() => send("POST", "debug/control", { action: "interrupt", timeout_ms: 5000 }));
  btnStepIn.onclick = () => runAction(() => send("POST", "debug/control", { action: "step_into", timeout_ms: 5000 }));
  btnStepOver.onclick = () => runAction(() => send("POST", "debug/control", { action: "step_over", timeout_ms: 5000 }));
  btnStepOut.onclick = () => runAction(() => send("POST", "debug/control", { action: "step_out", timeout_ms: 5000 }));
  const doRestart = () => runAction(() => send("POST", "debug/control", {
    action: "restart",
    program: progIn.value.trim(),
    args: argsIn.value,
  }));
  btnRestart.onclick = doRestart;
  argsIn.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !btnRestart.disabled) { ev.preventDefault(); doRestart(); }
  });

  let bpSugSeq = 0;
  const updateBpHelp = debounce(async () => {
    const raw = bpAddrIn.value.trim();
    const st = dbg.status;
    if (!raw || !st || !st.connected) {
      bpHelp.replaceChildren();
      return;
    }
    const sb = BigInt("0x" + (dbgNormAddr(st.static_base) || "0"));
    const rb = BigInt("0x" + (dbgNormAddr(st.runtime_base) || "0"));
    const sl = BigInt("0x" + (dbgNormAddr(st.slide) || "0"));
    const bm = /^(?:base\+|rva:|\+)(?:0x)?([0-9a-f]+)$/i.exec(raw);
    if (bm) {
      const off = BigInt("0x" + bm[1]);
      const sa = (sb + off).toString(16);
      const ra = (rb + off).toString(16);
      bpHelp.replaceChildren(h("span", { class: "code" }, `base+0x${off.toString(16)} → static 0x${sa} · runtime 0x${ra}`));
      return;
    }
    const hm = /^(?:0x)?([0-9a-f]+)$/i.exec(raw);
    if (hm) {
      const val = BigInt("0x" + hm[1]);
      const ra = (val + sl).toString(16);
      const kids = [h("span", { class: "code" }, `static 0x${val.toString(16)} → runtime 0x${ra}`)];
      if (sb >= 0x10000n && val < sb) {
        const bsa = (sb + val).toString(16);
        const bra = (rb + val).toString(16);
        const useRel = h("button", { type: "button", class: "dbg-bp-sug" }, `Use base+0x${val.toString(16)} (0x${bsa}, rt 0x${bra})`);
        useRel.onclick = () => { bpAddrIn.value = `base+0x${val.toString(16)}`; updateBpHelp(); bpAddrIn.focus(); };
        kids.push(useRel);
      }
      bpHelp.replaceChildren(...kids);
      return;
    }
    // Symbol / function lookup
    const mySeq = ++bpSugSeq;
    const symQ = raw.replace(/[+-](?:0x)?[0-9a-f]+$/i, "").trim();
    if (symQ.length < 2) { bpHelp.replaceChildren(); return; }
    try {
      const path = st.binary_id ? `binary/${st.binary_id}/functions?q=${enc(symQ)}&limit=6` : `functions?q=${enc(symQ)}&limit=6`;
      const r = await api(path);
      if (mySeq !== bpSugSeq) return;
      const rows = r.rows || [];
      if (!rows.length) {
        bpHelp.replaceChildren(h("span", {}, `No function matching "${symQ}"`));
        return;
      }
      bpHelp.replaceChildren(
        h("span", {}, "Matches:"),
        ...rows.map((f) => {
          const sa = dbgNormAddr(f.address);
          const ra = (BigInt("0x" + sa) + sl).toString(16);
          const lbl = f.demangled || f.label || f.name || `0x${sa}`;
          const btn = h("button", { type: "button", class: "dbg-bp-sug", title: `static 0x${sa}, runtime 0x${ra}` }, `${lbl} @ 0x${sa}`);
          btn.onclick = () => {
            bpAddrIn.value = lbl;
            bpHelp.replaceChildren(h("span", { class: "code" }, `${lbl} → static 0x${sa} · runtime 0x${ra}`));
            bpAddrIn.focus();
          };
          return btn;
        })
      );
    } catch { /* ignore */ }
  }, 150);
  bpAddrIn.addEventListener("input", updateBpHelp);

  bpForm.onsubmit = (ev) => {
    ev.preventDefault();
    const a = bpAddrIn.value.trim();
    if (!a) return;
    runAction(async () => {
      const st = await send("POST", "debug/breakpoint", { address: a, kind: bpKindSel.value });
      bpAddrIn.value = "";
      bpHelp.replaceChildren();
      return st;
    }, bpErr);
  };

  memForm.onsubmit = async (ev) => {
    ev.preventDefault();
    errBox.textContent = "";
    const a = memAddrIn.value.trim();
    if (!a) return;
    try {
      const r = await api(`debug/memory?address=${enc(a)}&size=${enc(memSizeIn.value.trim() || "128")}&raw=${memRawBox.checked ? "1" : "0"}`);
      memOut.textContent = formatHexDump(r.runtime_address || r.address, r.hex || "");
    } catch (err) {
      errBox.textContent = err.message;
    }
  };
  memWriteBtn.onclick = () => runAction(async () => {
    const a = memAddrIn.value.trim(), hx = memWriteHexIn.value.trim();
    if (!a || !hx) return null;
    await send("POST", "debug/memory", { address: a, hex: hx, raw: memRawBox.checked });
    memWriteHexIn.value = "";
    const r = await api(`debug/memory?address=${enc(a)}&size=${enc(memSizeIn.value.trim() || "128")}&raw=${memRawBox.checked ? "1" : "0"}`);
    memOut.textContent = formatHexDump(r.runtime_address || r.address, r.hex || "");
    return api("debug/status");
  });

  cmdForm.onsubmit = (ev) => {
    ev.preventDefault();
    const c = cmdIn.value.trim();
    if (!c) return;
    runAction(async () => {
      await send("POST", "debug/command", { command: c });
      cmdIn.value = "";
      return api("debug/status");
    });
  };

  let codeCache = { fid: null, reqSeq: 0, liveKey: null };

  function scrollPcIntoView() {
    if (!followPcBox.checked) return;
    const centerIn = (el) => {
      const box = el.closest(".disasm, .srcpane");
      if (!box) return;
      box.scrollTop = Math.max(0, el.offsetTop - box.clientHeight / 2);
    };
    const ln = codeBody.querySelector(".ln.dbg-pc");
    if (ln) centerIn(ln);
    const sl = codeBody.querySelector(".sl.dbg-pc");
    if (sl) centerIn(sl);
  }

  async function updateCodePanel(st) {
    if (!st || !st.connected) {
      codeCache = { fid: null, reqSeq: codeCache.reqSeq + 1, liveKey: null };
      codeTitle.textContent = "Disassembly & Decompiled";
      codeOpenLink.textContent = "";
      codeBody.replaceChildren(h("p", { class: "note" }, "Connect and pause the target to view disassembly and decompiled code at PC."));
      return;
    }
    if (st.state !== "stopped") {
      return;
    }
    const loc = st.location;
    const fid = loc && loc.function_id ? loc.function_id : null;
    const pcHex = st.pc ? dbgNormAddr(st.pc) : null;
    if (fid) {
      codeTitle.textContent = `Code: ${loc.label || "function #" + fid}`;
      codeOpenLink.replaceChildren(h("a", { href: `#/f/${fid}?at=${pcHex || ""}` }, "Open full function view →"));
      if (codeCache.fid === fid) {
        paintDebugMarkers(codeBody);
        scrollPcIntoView();
        return;
      }
      const mySeq = ++codeCache.reqSeq;
      codeCache.liveKey = null;
      codeBody.replaceChildren(h("p", { class: "note" }, "Loading disassembly and decompiled code…"));
      const [disRes, decRes] = await Promise.all([
        api(`function/${fid}/disasm`).catch((e) => e),
        api(`function/${fid}/decompile`).catch((e) => e),
      ]);
      if (mySeq !== codeCache.reqSeq || (mounted && !page.isConnected)) return;
      if (disRes instanceof Error) {
        codeBody.replaceChildren(h("p", { class: "note" }, disRes.message));
        return;
      }
      const dis = listing(disRes, new Map(), null, false, false);
      if (!(decRes instanceof Error) && decRes && decRes.text) {
        const lines = decRes.text.replace(/\n$/, "").split("\n");
        const rd = {
          sources: [{ file: "decompiled", found: "pseudo-C generated from the machine code", first: 1, lines }],
          map: (decRes.map || []).map(([a, l]) => [a, 0, l]),
        };
        const pane = sideBySide(rd, dis, {
          kind: "decompiled",
          links: decRes.links || {},
          data: { map: decRes.data || {}, binary: decRes.binary_id },
        });
        codeBody.replaceChildren(pane);
      } else {
        codeBody.replaceChildren(dis);
      }
      codeCache.fid = fid;
      paintDebugMarkers(codeBody);
      requestAnimationFrame(scrollPcIntoView);
      return;
    }
    // Stopped outside a known project function (e.g. ld.so / libc / unpacked code): show live disassembly at PC.
    const live = st.live_disasm || [];
    const liveKey = `${st.runtime_pc || ""}:${live.length}`;
    codeTitle.textContent = `Live Disassembly at 0x${st.runtime_pc || st.pc || "?"} (outside project functions)`;
    codeOpenLink.textContent = "";
    if (codeCache.fid === null && codeCache.liveKey === liveKey) {
      paintDebugMarkers(codeBody);
      return;
    }
    codeCache = { fid: null, reqSeq: codeCache.reqSeq + 1, liveKey };
    if (!live.length) {
      codeBody.replaceChildren(h("p", { class: "note" }, "PC is outside known project functions and live instructions could not be decoded."));
      return;
    }
    const pre = h("div", { class: "disasm", role: "region", "aria-label": "Live disassembly", tabindex: 0 });
    for (const ins of live) {
      const addr = dbgNormAddr(ins.address);
      const rtAddr = dbgNormAddr(ins.runtime_address);
      const bpBtn = h("button", { type: "button", class: "dbg-bp-btn", title: `Toggle raw breakpoint at 0x${rtAddr}` }, "●");
      bpBtn.onclick = async (ev) => {
        ev.stopPropagation();
        if (!writable()) return;
        const hasBp = (dbg.status.breakpoints || []).some((b) => dbgNormAddr(b.runtime_address) === rtAddr);
        try {
          const nst = await send("POST", "debug/breakpoint", { address: rtAddr, raw: true, remove: hasBp });
          dbgApply(nst);
        } catch (err) {
          notice(`Breakpoint error: ${err.message}`);
        }
      };
      pre.append(h("div", { class: "ln", "data-addr": addr },
        bpBtn,
        h("span", { class: "a" }, rtAddr.padStart(12, " ") + ":"),
        h("span", { class: "bytes" }, ins.bytes || ""),
        h("span", { class: "i" }, ins.text || "")));
    }
    codeBody.replaceChildren(pre);
    paintDebugMarkers(codeBody);
  }

  let mounted = false;
  function paint(st) {
    if (page.isConnected) mounted = true;
    else if (mounted) { dbg.onUpdate = null; return; }
    const connected = Boolean(st && st.connected);
    const stopped = connected && st.state === "stopped";
    const running = connected && st.state === "running";
    const exited = connected && st.state === "exited";
    const canWrite = writable();

    if (connected) {
      if (st.program && !progIn.value && document.activeElement !== progIn) progIn.value = st.program;
      if (Array.isArray(st.args) && st.args.length && !argsIn.value && document.activeElement !== argsIn) {
        argsIn.value = st.args.map((a) => (/\s/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a)).join(" ");
      }
    }
    updateCodePanel(st);

    connBtn.disabled = !canWrite;
    discBtn.disabled = !connected || !canWrite;
    btnCont.disabled = !stopped || !canWrite;
    btnPause.disabled = !running || !canWrite;
    btnStepIn.disabled = !stopped || !canWrite;
    btnStepOver.disabled = !stopped || !canWrite;
    btnStepOut.disabled = !stopped || !canWrite;
    btnRestart.disabled = !(stopped || exited) || !canWrite;
    bpAddBtn.disabled = !stopped || !canWrite;
    memReadBtn.disabled = !stopped;
    memWriteBtn.disabled = !stopped || !canWrite;
    cmdBtn.disabled = !stopped || !canWrite;

    stateBadge.textContent = connected ? (st.state || "connected") : "disconnected";
    stateBadge.className = "dbg-badge" + (connected && st.state ? " " + st.state : "");
    const target = connected && st.host
      ? (st.backend === "windbg" ? st.host : `${st.host}:${st.port}`)
      : "";
    reasonSpan.textContent = connected ? [st.backend, target, st.arch, st.stop_reason].filter(Boolean).join(" · ") : (canWrite ? "" : "read-only mode");
    if (connected && st.backend === "windbg") {
      cmdIn.placeholder = "WinDbg command (e.g. k, lm, !peb, dt, u @rip)";
    } else {
      cmdIn.placeholder = "monitor command (qRcmd), e.g. info registers";
    }

    if (connected && st.pc) {
      const loc = st.location;
      const pcLink = loc && loc.function_id
        ? h("a", { href: `#/f/${loc.function_id}?at=${dbgNormAddr(st.pc)}` }, `0x${st.pc} (${loc.label})`)
        : `0x${st.pc}`;
      pcSpan.replaceChildren("PC: ", pcLink);
      if (!memAddrIn.value) memAddrIn.value = st.pc;
    } else {
      pcSpan.textContent = "";
    }

    // Registers
    regsBody.replaceChildren(...(st && st.registers ? st.registers : []).map((r) => {
      const hx = r.hex != null ? r.hex : Number(r.value || 0).toString(16);
      const valSpan = h("span", { class: "reg-val", title: canWrite && stopped ? "Click to edit register value" : "" }, `0x${hx}`);
      if (canWrite && stopped) {
        valSpan.onclick = () => {
          const nv = prompt(`Set ${r.name} (hex):`, "0x" + hx);
          if (nv && nv.trim()) runAction(() => send("POST", "debug/register", { name: r.name, value: nv.trim() }));
        };
      }
      return h("tr", { class: r.changed ? "changed" : "" }, h("th", {}, r.name), h("td", {}, valSpan));
    }));

    // Breakpoints
    if (connected) {
      bpBaseInfo.textContent = `Static base: 0x${st.static_base || "0"} · Runtime base: 0x${st.runtime_base || "0"} · Slide: +0x${st.slide || "0"} (tip: use base+0xOFF or a symbol name)`;
    } else {
      bpBaseInfo.textContent = "";
    }
    const bps = (st && st.breakpoints) || [];
    bpList.replaceChildren(bps.length
      ? table(["Address", "Kind", "Location", ""], bps.map((b) => {
        const rm = h("button", { type: "button", disabled: !stopped || !canWrite }, "Remove");
        rm.onclick = () => runAction(() => send("POST", "debug/breakpoint", { address: b.address, remove: true }));
        const sym = b.symbol || b.location;
        const loc = sym && sym.function_id
          ? h("a", { href: `#/f/${sym.function_id}?at=${dbgNormAddr(b.address)}` }, sym.label)
          : "";
        return h("tr", {}, h("td", { class: "code" }, `0x${b.address}`), h("td", {}, b.kind), h("td", { class: "code" }, loc), h("td", {}, rm));
      }))
      : h("p", { class: "note" }, "No breakpoints set."));

    // Stack
    const stk = (st && st.stack) || [];
    stackBody.replaceChildren(stk.length
      ? table(["Address", "Value", "Symbol"], stk.map((w) => {
        const sym = w.symbol || w.location;
        const loc = sym && sym.function_id
          ? h("a", { href: `#/f/${sym.function_id}` }, sym.label)
          : "";
        const hx = w.hex != null ? w.hex : Number(w.value || 0).toString(16);
        return h("tr", {}, h("td", { class: "code" }, `0x${w.address}`), h("td", { class: "code" }, `0x${hx}`), h("td", { class: "code" }, loc));
      }))
      : h("p", { class: "note" }, stopped ? "(stack unreadable)" : "Pause target to inspect stack."));

    // Threads & Modules
    const thrs = (st && st.threads) || [];
    const mods = (st && st.modules) || [];
    thrBody.replaceChildren(
      thrs.length
        ? h("div", { class: "dbg-row-form" }, thrs.map((tid) => {
          const active = tid === st.current_thread;
          const btn = h("button", { type: "button", disabled: active || !stopped || !canWrite }, active ? `* ${tid}` : tid);
          btn.onclick = () => runAction(() => send("POST", "debug/thread", { id: tid }));
          return btn;
        }))
        : h("p", { class: "note" }, "No threads reported."),
      mods.length
        ? [h("h3", {}, `Modules (${mods.length})`), table(["Base", "Name"], mods.slice(0, 40).map((m) =>
          h("tr", {}, h("td", { class: "code" }, `0x${m.base}`), h("td", { class: "code" }, m.name))))]
        : null);

    // Log
    logOut.textContent = ((st && (st.console || st.log)) || []).join("\n") || "(no events yet)";
    logOut.scrollTop = logOut.scrollHeight;
  }

  dbg.onUpdate = paint;
  const st = await api("debug/status");
  dbgApply(st);
}

// =========================================================================
// Emulate view (#/emulate): Debug-style interface for Kire's built-in
// emulator — supports both project binary functions and arbitrary assembly
// or hex machine code snippets.
// =========================================================================
let emuPrev = null;

async function renderEmulate(page, params = new URLSearchParams()) {
  const embedded = params.get("embedded") === "1";
  if (!embedded) {
    title("Emulate");
    page.append(
      h("h1", {}, "Emulator"),
      h("p", { class: "lede" },
        "Run a function from any project binary or emulate arbitrary assembly / hex machine code in Kire's built-in emulator (nothing executes natively on your host)."));
  }

  const p = (k, d = "") => params.get(k) ?? d;
  const hasBins = state.binaries.length > 0;
  const initialTarget = p("mode") === "asm" || p("mode") === "hex"
    ? "asm"
    : (p("fn") || p("binary") || p("from") === "dump" || hasBins ? "binary" : "asm");

  const errBox = h("p", { class: "dbg-err", role: "alert" });

  // Target bar (Debug-style .dbg-bar)
  const targetSel = h("select", { "aria-label": "Emulation target" },
    h("option", { value: "binary", selected: initialTarget === "binary" }, "Binary function"),
    h("option", { value: "asm", selected: initialTarget === "asm" }, "Arbitrary Assembly / Hex"));
  const binSel = h("select", { "aria-label": "Binary" },
    state.binaries.map((b) => h("option", { value: String(b.id), selected: String(b.id) === p("binary") }, `${b.name} (#${b.id})`)));
  const fnIn = h("input", { type: "text", value: p("fn"), size: 22, spellcheck: "false", placeholder: "main, or hex address: 401136" });
  const argsIn = h("input", { type: "text", value: p("args"), size: 24, spellcheck: "false", placeholder: "5, 0x10, @buf, \"text\", 1.5" });

  // Arbitrary assembly controls
  const archSel = h("select", { "aria-label": "Architecture" },
    ["x86_64", "x86", "aarch64", "arm", "mips"].map((a) => h("option", { value: a, selected: p("arch", "x86_64") === a }, a)));
  const abiSel = h("select", { "aria-label": "ABI" },
    h("option", { value: "sysv", selected: p("abi", "sysv") === "sysv" }, "SysV (Linux/ELF)"),
    h("option", { value: "win64", selected: p("abi") === "win64" }, "Win64 (Windows/PE)"));
  const inputSel = h("select", { "aria-label": "Input mode" },
    h("option", { value: "asm", selected: p("mode", "asm") !== "hex" }, "Assembly text"),
    h("option", { value: "hex", selected: p("mode") === "hex" }, "Hex bytes"));
  const syntaxSel = h("select", { "aria-label": "Syntax" },
    h("option", { value: "intel", selected: p("syntax", "intel") !== "att" }, "Intel"),
    h("option", { value: "att", selected: p("syntax") === "att" }, "AT&T"));

  const defaultAsm = "mov rax, rdi\nimul rax, rax\nadd rax, rsi\nret";
  const defaultHex = "48 89 f8       ; mov rax, rdi\n48 0f af c0    ; imul rax, rax\n48 01 f0       ; add rax, rsi\nc3             ; ret";
  const codeIn = h("textarea", {
    class: "emu-code-box",
    rows: 6,
    spellcheck: "false",
    placeholder: "Enter assembly instructions (e.g. mov rax, rdi; add rax, 1; ret) or hex bytes (48 89 f8 48 83 c0 01 c3)",
  }, p("code") || (p("mode") === "hex" ? defaultHex : defaultAsm));

  // Advanced / buffers / registers / dumps
  const regsIn = h("input", { type: "text", value: p("regs"), size: 28, spellcheck: "false", placeholder: "rax=0x10, rbx=5, rcx=0x401000" });
  const bufsIn = h("textarea", { rows: 2, spellcheck: "false", placeholder: "{\"buf\": {\"size\": 64, \"hex\": \"0102\"}}" }, p("buffers"));
  const stepsIn = h("input", { type: "text", inputmode: "numeric", value: p("max", "2000000"), size: 10 });
  const dumpsIn = h("textarea", { rows: 2, spellcheck: "false", placeholder: "C:\\dumps\\crash.dmp, /tmp/core, or raw: heap.bin@5000000000" }, p("dumps"));
  const fromDump = h("input", { type: "checkbox", checked: p("from") === "dump" });

  const binLbl = h("label", {}, "Binary", binSel);
  const fnLbl = h("label", {}, "Function", fnIn);
  const archLbl = h("label", {}, "Arch", archSel);
  const abiLbl = h("label", {}, "ABI", abiSel);
  const inputLbl = h("label", {}, "Input", inputSel);
  const syntaxLbl = h("label", {}, "Syntax", syntaxSel);
  const argsLbl = h("label", {}, "Arguments", argsIn);
  const regsLbl = h("label", {}, "Initial Registers", regsIn);

  const asmCard = h("section", { class: "dbg-card wide", style: "margin-bottom:12px" },
    h("div", { class: "dbg-code-head" },
      h("h2", {}, "Assembly / Machine Code"),
      h("span", { class: "note" }, "Loaded at 0x401000. Assembled natively by Kire (no external tools required); Hex bytes also work on all architectures.")),
    codeIn);

  const btnAssemble = h("button", { type: "button", title: "Assemble / disassemble without running" }, "Assemble");
  const defuseChk = h("input", { type: "checkbox", checked: p("view") === "defuse" || localStorage.getItem("kire.emu.defuse") === "1" });
  const defuseLbl = h("label", { class: "emu-defuse-toggle", title: "Show Raw Hex, String Literal, Array Literal, and offset disassembly like defuse.ca" },
    defuseChk, " defuse.ca view");

  const syncMode = () => {
    const isAsm = targetSel.value === "asm";
    binLbl.hidden = isAsm || embedded;
    fnLbl.hidden = isAsm;
    archLbl.hidden = !isAsm;
    abiLbl.hidden = !isAsm;
    inputLbl.hidden = !isAsm;
    syntaxLbl.hidden = !isAsm || inputSel.value === "hex";
    asmCard.hidden = !isAsm;
    btnAssemble.hidden = !isAsm;
    defuseLbl.hidden = !isAsm;
  };
  targetSel.addEventListener("change", syncMode);
  inputSel.addEventListener("change", () => {
    syncMode();
    if (inputSel.value === "hex" && codeIn.value.trim() === defaultAsm) codeIn.value = defaultHex;
    else if (inputSel.value === "asm" && codeIn.value.trim() === defaultHex) codeIn.value = defaultAsm;
  });

  const targetBar = h("div", { class: "dbg-bar" },
    h("label", {}, "Target", targetSel),
    binLbl, fnLbl, archLbl, abiLbl, inputLbl, syntaxLbl, argsLbl, regsLbl);

  const advGrid = h("div", { class: "emu-adv-grid" },
    h("label", { class: "run-field" }, h("span", {}, "Buffers (JSON)"), bufsIn),
    h("label", { class: "run-field" }, h("span", {}, "Max steps"), stepsIn));
  if (writable()) {
    advGrid.append(
      h("label", { class: "run-field" }, h("span", {}, "Memory dumps (binary mode)"), dumpsIn),
      h("label", { class: "run-check" }, fromDump, " Start from dump's thread registers"));
  }
  const advBox = h("details", { class: "emu-adv", open: Boolean(p("buffers") || p("dumps") || p("from")) },
    h("summary", {}, "Buffers, Max Steps & Dumps"), advGrid);

  page.append(targetBar, asmCard, advBox, errBox);
  syncMode();

  // Execution toolbar (Debug-style .dbg-toolbar)
  let currentStep = params.has("step") ? Number(params.get("step")) : null;
  let sessionId = null;
  let sessionConfigKey = null;
  const breakpoints = new Set(
    p("break").split(/[\s,]+/).map((s) => s.trim().replace(/^0x/i, "").toLowerCase()).filter(Boolean)
  );
  let lastResult = null;
  let lastCodeKey = null;

  const stateBadge = h("span", { class: "dbg-badge" }, "ready");
  const pcSpan = h("span", { class: "code" });
  const reasonSpan = h("span", { class: "note" });
  const btnRun = h("button", { type: "button", class: "primary", title: "Run to completion" }, "Run");
  const btnStart = h("button", { type: "button", title: "Pause before instruction 1" }, "Start stepping");
  const btnBack = h("button", { type: "button", title: "Step one instruction back" }, "◀ Back");
  const btnStep = h("button", { type: "button", title: "Step one instruction forward" }, "Step ▶");
  const btnStep10 = h("button", { type: "button", title: "Step 10 instructions forward" }, "Step 10");
  const btnToBp = h("button", { type: "button", title: "Run to next breakpoint" }, "To Breakpoint");
  const execBar = h("div", { class: "dbg-toolbar" },
    stateBadge, btnAssemble, btnRun, btnStart, btnBack, btnStep, btnStep10, btnToBp, pcSpan, reasonSpan);
  page.append(execBar);

  // Full-width Disassembly & Decompiled / Code card
  const codeTitle = h("span", { class: "code" }, "Disassembly");
  const codeMeta = h("span", { class: "note" });
  const codeBody = h("div", { class: "dbg-code-wrap" },
    h("p", { class: "note" }, "Click Assemble, Run, or Start stepping to inspect instructions."));
  const codeCard = h("section", { class: "dbg-card wide" },
    h("div", { class: "dbg-code-head" }, h("h2", {}, codeTitle), h("div", { class: "emu-code-tools" }, defuseLbl, codeMeta)),
    codeBody);
  page.append(codeCard);

  // Debug-style 2-column grid of cards
  const regsBody = h("tbody");
  const flagsBar = h("p", { class: "run-flags", style: "margin:6px 0 0" });
  const vecsBody = h("tbody");
  const regsCard = h("section", { class: "dbg-card" },
    h("h2", {}, "Registers"),
    h("table", { class: "dbg-regs" }, regsBody),
    flagsBar,
    h("table", { class: "dbg-regs", style: "margin-top:6px" }, vecsBody));

  const bpAddrIn = h("input", { type: "text", placeholder: "hex address (e.g. 401004)", size: 22, spellcheck: "false" });
  const bpForm = h("form", { class: "dbg-row-form" }, bpAddrIn, h("button", { type: "submit" }, "Set"));
  const bpList = h("div");
  const bpCard = h("section", { class: "dbg-card" }, h("h2", {}, "Breakpoints"), bpForm, bpList);

  const stackBody = h("div", {}, h("p", { class: "note" }, "Pause the emulator to inspect the stack."));
  const stackCard = h("section", { class: "dbg-card" }, h("h2", {}, "Stack"), stackBody);

  const memAddrIn = h("input", { type: "text", value: p("mem"), placeholder: "hex address or register (rsp, rdi)", size: 20, spellcheck: "false" });
  const memSizeIn = h("input", { type: "text", value: "256", size: 5, spellcheck: "false" });
  const memForm = h("form", { class: "dbg-row-form" }, memAddrIn, memSizeIn, h("button", { type: "submit" }, "Read"));
  const memOut = h("pre", { class: "dbg-mem-out" }, "(enter an address or register and click Read)");
  const memCard = h("section", { class: "dbg-card" }, h("h2", {}, "Memory"), memForm, memOut);

  const ioBody = h("div", {}, h("p", { class: "note" }, "Buffers, function calls, and output appear here after a run."));
  const ioCard = h("section", { class: "dbg-card wide" }, h("h2", {}, "Buffers, Calls & Output"), ioBody);

  page.append(h("div", { class: "dbg-grid" }, regsCard, bpCard, stackCard, memCard, ioCard));

  // Helpers
  const parseArgs = (s) => {
    const out = [];
    for (const raw of s.match(/("([^"\\]|\\.)*"|[^,]+)/g) || []) {
      const a = raw.trim();
      if (!a) continue;
      if (a.startsWith("@")) out.push({ buffer: a.slice(1) });
      else if (a.startsWith("\"")) out.push({ string: JSON.parse(a) });
      else if (/^-?0x[0-9a-f]+$/i.test(a)) out.push({ pointer: a });
      else if (/^-?\d+$/.test(a)) out.push(Number(a));
      else if (/^-?\d*\.\d+(e-?\d+)?$/i.test(a)) out.push({ double: Number(a) });
      else out.push({ string: a });
    }
    return out;
  };
  const parseRegs = (s) => {
    const out = {};
    for (const part of s.split(/[,;\n]+/)) {
      const m = part.trim().match(/^([a-zA-Z0-9_]+)\s*[:=]\s*(.+)$/);
      if (m) out[m[1].toLowerCase()] = m[2].trim();
    }
    return out;
  };

  function renderBpList() {
    const arr = [...breakpoints].sort();
    bpList.replaceChildren(arr.length
      ? table(["Address", ""], arr.map((a) => {
        const del = h("button", { type: "button" }, "Remove");
        del.onclick = () => { breakpoints.delete(a); renderBpList(); paintCodeBpHighlights(); };
        return h("tr", {}, h("td", { class: "code" }, `0x${a}`), h("td", {}, del));
      }))
      : h("p", { class: "note" }, "No breakpoints set. Click a line dot in Disassembly or add an address above."));
  }

  function paintCodeBpHighlights() {
    const pcHex = lastResult && lastResult.paused ? String(lastResult.paused.pc || "").replace(/^0x/i, "").toLowerCase() : null;
    for (const ln of codeBody.querySelectorAll(".ln[data-addr]")) {
      const a = ln.dataset.addr.toLowerCase();
      ln.classList.toggle("dbg-bp", breakpoints.has(a));
      ln.classList.toggle("dbg-pc", pcHex != null && a === pcHex);
    }
  }

  bpForm.onsubmit = (ev) => {
    ev.preventDefault();
    const a = bpAddrIn.value.trim().replace(/^0x/i, "").toLowerCase();
    if (!a || !/^[0-9a-f]+$/.test(a)) { errBox.textContent = "Breakpoint must be a hex address."; return; }
    errBox.textContent = "";
    breakpoints.add(a);
    bpAddrIn.value = "";
    renderBpList();
    paintCodeBpHighlights();
  };
  renderBpList();

  let lastAsmView = null;
  function copyTextBtn(label, text) {
    const btn = h("button", { type: "button", class: "emu-copy-btn" }, label);
    btn.onclick = async () => {
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = label; }, 1200);
      } catch (_) {}
    };
    return btn;
  }

  function renderAsmListing(disasm, pcHex, assembledHex) {
    lastAsmView = { disasm, pcHex, assembledHex };
    const useDefuse = defuseChk.checked;
    const hexPairs = assembledHex ? (assembledHex.match(/../g) || []) : [];
    codeTitle.textContent = useDefuse ? "Assembly Output (defuse.ca style)" : "Disassembly (0x401000)";
    codeMeta.textContent = !useDefuse && hexPairs.length
      ? `${hexPairs.length} bytes: ${hexPairs.join(" ")}`
      : (hexPairs.length ? `${hexPairs.length} bytes` : "");

    if (!disasm || !disasm.length) {
      codeBody.replaceChildren(h("p", { class: "note" }, "No instructions disassembled."));
      return;
    }

    if (useDefuse) {
      const wrap = h("div", { class: "emu-defuse" });
      if (hexPairs.length) {
        const rawHex = hexPairs.join("").toUpperCase();
        const strLit = `"${hexPairs.map((b) => `\\x${b.toLowerCase()}`).join("")}"`;
        const arrLit = `{ ${hexPairs.map((b) => `0x${b.toLowerCase()}`).join(", ")} }`;
        const addBox = (titleTxt, valueTxt) => {
          wrap.append(h("div", { class: "emu-defuse-row" },
            h("div", { class: "emu-defuse-head" }, h("strong", {}, titleTxt), copyTextBtn("Copy", valueTxt)),
            h("pre", { class: "emu-defuse-val" }, valueTxt)));
        };
        addBox(`Raw Hex (${hexPairs.length} bytes)`, rawHex);
        addBox("String Literal", strLit);
        addBox("Array Literal", arrLit);
      }

      const disLines = [];
      const list = h("div", { class: "emu-asm-list emu-defuse-disasm" });
      for (const ins of disasm) {
        const a = String(ins.address || "").replace(/^0x/i, "").toLowerCase();
        const off = ins.offset != null && ins.offset !== ""
          ? String(ins.offset).toLowerCase()
          : (a ? Math.max(0, parseInt(a, 16) - 0x401000).toString(16) : "0");
        const bytesTxt = (ins.bytes || "").toLowerCase();
        const insTxt = ins.text || "";
        disLines.push(`${off.padStart(4, " ")}:  ${bytesTxt.padEnd(23, " ")} ${insTxt}`);
        const dot = h("button", { type: "button", class: "dbg-bp-btn", title: `Toggle breakpoint at 0x${a}` }, "●");
        dot.onclick = () => {
          if (breakpoints.has(a)) breakpoints.delete(a); else breakpoints.add(a);
          renderBpList();
          paintCodeBpHighlights();
        };
        const row = h("div", { class: "ln" + (breakpoints.has(a) ? " dbg-bp" : "") + (pcHex === a ? " dbg-pc" : ""), "data-addr": a },
          dot,
          h("span", { class: "addr" }, `${off}:`),
          h("span", { class: "bytes" }, bytesTxt),
          h("span", {}, insTxt));
        list.append(row);
      }
      wrap.append(h("div", { class: "emu-defuse-row" },
        h("div", { class: "emu-defuse-head" }, h("strong", {}, "Disassembly"), copyTextBtn("Copy", disLines.join("\n"))),
        list));
      codeBody.replaceChildren(wrap);
      const active = list.querySelector(".ln.dbg-pc");
      if (active) active.scrollIntoView({ block: "nearest" });
      return;
    }

    const list = h("div", { class: "emu-asm-list" });
    for (const ins of disasm) {
      const a = String(ins.address || "").replace(/^0x/i, "").toLowerCase();
      const dot = h("button", { type: "button", class: "dbg-bp-btn", title: `Toggle breakpoint at 0x${a}` }, "●");
      dot.onclick = () => {
        if (breakpoints.has(a)) breakpoints.delete(a); else breakpoints.add(a);
        renderBpList();
        paintCodeBpHighlights();
      };
      const row = h("div", { class: "ln" + (breakpoints.has(a) ? " dbg-bp" : "") + (pcHex === a ? " dbg-pc" : ""), "data-addr": a },
        dot,
        h("span", { class: "addr" }, a),
        h("span", { class: "bytes" }, ins.bytes || ""),
        h("span", {}, ins.text || ""));
      list.append(row);
    }
    codeBody.replaceChildren(list);
    const active = list.querySelector(".ln.dbg-pc");
    if (active) active.scrollIntoView({ block: "nearest" });
  }

  defuseChk.addEventListener("change", () => {
    try { localStorage.setItem("kire.emu.defuse", defuseChk.checked ? "1" : "0"); } catch (_) {}
    if (lastAsmView && targetSel.value === "asm") {
      renderAsmListing(lastAsmView.disasm, lastAsmView.pcHex, lastAsmView.assembledHex);
    }
  });

  async function renderBinaryCode(bid, st) {
    const pcHex = st ? String(st.pc || "").replace(/^0x/i, "").toLowerCase() : null;
    if (!st || !pcHex) return;
    // Try to load full Disassembly & Decompiled view for the function at PC
    try {
      const resolved = await api(`binary/${bid}/goto?q=0x${pcHex}`);
      const m = resolved && resolved.href && resolved.href.match(/^#\/f\/(\d+)/);
      if (m) {
        const fid = Number(m[1]);
        const key = `${fid}`;
        if (lastCodeKey !== key) {
          lastCodeKey = key;
          const [dis, dec] = await Promise.all([
            api(`function/${fid}/disasm`),
            api(`function/${fid}/decompile`).catch(() => null),
          ]);
          codeTitle.textContent = st.function ? `${st.function} — Disassembly & Decompiled` : "Disassembly & Decompiled";
          codeMeta.replaceChildren(h("a", { href: `#/f/${fid}` }, "Open function →"));
          const disPane = h("div", { class: "disasm" });
          for (const line of (dis.text || "").split("\n")) {
            const lm = line.match(/^\s*([0-9a-fA-F]+):/);
            const row = h("div", { class: "ln" });
            if (lm) {
              const a = lm[1].toLowerCase();
              row.dataset.addr = a;
              const dot = h("button", { type: "button", class: "dbg-bp-btn", title: `Toggle breakpoint at 0x${a}` }, "●");
              dot.onclick = () => {
                if (breakpoints.has(a)) breakpoints.delete(a); else breakpoints.add(a);
                renderBpList();
                paintCodeBpHighlights();
              };
              row.append(dot, line);
            } else {
              row.textContent = line;
            }
            disPane.append(row);
          }
          if (dec && dec.text) {
            const srcPane = h("pre", { class: "srcpane" }, dec.text);
            codeBody.replaceChildren(h("div", { class: "split" }, disPane, srcPane));
          } else {
            codeBody.replaceChildren(disPane);
          }
        }
        paintCodeBpHighlights();
        const active = codeBody.querySelector(".ln.dbg-pc");
        if (active) active.scrollIntoView({ block: "nearest" });
        return;
      }
    } catch (_) { /* fall back to emulator next instructions */ }
    // Fallback: emulator's next instructions
    lastCodeKey = null;
    const next = (st.next || []).map((n) => ({ address: n.address, bytes: "", text: n.text }));
    renderAsmListing(next, pcHex, null);
  }

  function buildConfig() {
    const isAsm = targetSel.value === "asm";
    const bid = Number(binSel.value);
    if (!isAsm && !fnIn.value.trim() && !fromDump.checked) {
      throw new Error("Enter a function name or hex address (or switch Target to Arbitrary Assembly / Hex).");
    }
    let buffers = {};
    try { buffers = bufsIn.value.trim() ? JSON.parse(bufsIn.value) : {}; } catch (err) {
      throw new Error(`Buffers JSON: ${err.message}`);
    }
    const regs = parseRegs(regsIn.value);
    const parsedArgs = parseArgs(argsIn.value);
    const maxSteps = Number(stepsIn.value) || 2000000;
    const spec = isAsm
      ? {
          arch: archSel.value,
          abi: abiSel.value,
          mode: inputSel.value,
          syntax: syntaxSel.value,
          code: codeIn.value,
          args: parsedArgs,
          regs,
          buffers,
          max_steps: maxSteps,
        }
      : {
          calls: fromDump.checked ? [] : [{ function: fnIn.value.trim(), args: parsedArgs }],
          regs,
          buffers,
          max_steps: maxSteps,
        };
    if (!isAsm) {
      const dumpLines = dumpsIn.value.split("\n").map((l) => l.trim()).filter(Boolean);
      if (dumpLines.length) {
        spec.dumps = dumpLines.map((l) => {
          const m = l.match(/^(.*)@(?:0x)?([0-9a-f]+)$/i);
          return m ? { file: m[1], address: m[2] } : { file: l };
        });
      }
      if (fromDump.checked) spec.start = "dump";
    }
    const key = JSON.stringify({ isAsm, bid: isAsm ? null : bid, spec });
    return { isAsm, bid, spec, key };
  }

  function currentMemReq() {
    const addr = memAddrIn.value.trim();
    if (!addr) return null;
    return { address: addr, size: Math.max(1, Math.min(4096, Number(memSizeIn.value) || 256)) };
  }

  function formatMemChunks(mems) {
    if (!mems || !mems.length) {
      return memAddrIn.value.trim() ? "(memory not mapped at that address)" : "(enter an address or register and click Read)";
    }
    return mems.map((mv) => {
      if (!mv.hex) return `--- 0x${mv.address} ---\n(not mapped)`;
      const lines = [`--- 0x${mv.address} ---`];
      const hx = mv.hex;
      for (let o = 0; o < hx.length; o += 32) {
        const bytes = hx.slice(o, o + 32).match(/../g) || [];
        const txt = bytes.map((b) => { const c = parseInt(b, 16); return c >= 32 && c < 127 ? String.fromCharCode(c) : "."; }).join("");
        const a = (BigInt("0x" + mv.address) + BigInt(o / 2)).toString(16).padStart(8, "0");
        lines.push(`${a}  ${bytes.join(" ").padEnd(47)}  ${txt}`);
      }
      return lines.join("\n");
    }).join("\n\n");
  }

  async function applySnapshot(r, isAsm, bid) {
    lastResult = r;
    if (r.session_id != null) sessionId = r.session_id;
    const st = r.paused;
    const res = (r.results || [])[0] || {};
    if (st) {
      currentStep = st.step;
      stateBadge.textContent = `paused @ step ${num(st.step + 1)}`;
      stateBadge.className = "dbg-badge stopped";
      pcSpan.textContent = `PC: 0x${st.pc}`;
      reasonSpan.textContent = `${st.function ? st.function + " — " : ""}${st.instruction || ""}`;
    } else if (res.stopped) {
      currentStep = res.steps;
      stateBadge.textContent = "stopped";
      stateBadge.className = "dbg-badge exited";
      pcSpan.textContent = res.at ? `PC: 0x${res.at}` : "";
      reasonSpan.textContent = `after ${num(res.steps)} steps: ${res.stopped}`;
    } else if (res.exited != null) {
      currentStep = res.steps;
      stateBadge.textContent = `exited (${res.exited})`;
      stateBadge.className = "dbg-badge exited";
      pcSpan.textContent = "";
      reasonSpan.textContent = `after ${num(res.steps)} steps`;
    } else if (res.returned) {
      currentStep = res.steps;
      const ret = res.returned;
      stateBadge.textContent = "returned";
      stateBadge.className = "dbg-badge stopped";
      pcSpan.textContent = `ret = ${ret.int32} (${ret.hex})`;
      reasonSpan.textContent = (ret.points_to && ret.points_to.string != null ? `→ ${JSON.stringify(ret.points_to.string)} ` : "")
        + `(${num(res.steps)} steps)`;
    } else {
      stateBadge.textContent = "done";
      stateBadge.className = "dbg-badge";
      pcSpan.textContent = "";
      reasonSpan.textContent = "";
    }

    // Code view
    if (isAsm) {
      renderAsmListing(r.disasm || [], st ? String(st.pc || "").toLowerCase() : null, r.assembled_hex);
    } else if (st) {
      await renderBinaryCode(bid, st);
    }

    // Registers (clickable to edit live in the session, like Debug view)
    const emuKey = isAsm ? `asm:${archSel.value}:${codeIn.value}` : `bin:${bid}:${fnIn.value}:${argsIn.value}`;
    const prevRegs = emuPrev && emuPrev.key === emuKey ? emuPrev.regs : new Map();
    const curRegs = (st && st.registers) || [];
    regsBody.replaceChildren(...(curRegs.length
      ? curRegs.map((x) => {
          const changed = prevRegs.size > 0 && prevRegs.get(x.name) !== x.hex;
          const valSpan = h("span", { class: "reg-val", title: "Click to edit register value" }, `0x${x.hex}`);
          valSpan.onclick = async () => {
            if (sessionId == null) return;
            const nv = prompt(`Set ${x.name} (hex or decimal):`, `0x${x.hex}`);
            if (nv == null || !nv.trim()) return;
            try {
              const nr = await send("POST", "emulate/session/register", { session_id: sessionId, name: x.name, value: nv.trim() });
              await applySnapshot(nr, isAsm, bid);
            } catch (err) { errBox.textContent = err.message; }
          };
          return h("tr", { class: changed ? "changed" : "" }, h("th", {}, x.name), h("td", { class: "code" }, valSpan));
        })
      : [h("tr", {}, h("td", { class: "note", colspan: 2 }, st ? "(no registers)" : "Start stepping to inspect registers."))]));
    flagsBar.replaceChildren(...(st && st.flags
      ? ["c", "z", "s", "o"].map((f) => h("span", { class: st.flags[f] ? "on" : "" }, `${f.toUpperCase()}=${st.flags[f] ? 1 : 0}`))
      : []));
    vecsBody.replaceChildren(...((st && st.vectors) || []).map((x) =>
      h("tr", {}, h("th", {}, x.name), h("td", { class: "code" }, `${x.hex}${x.float != null ? ` (${x.float})` : ""}`))));
    if (st) {
      emuPrev = { key: emuKey, regs: new Map(curRegs.map((x) => [x.name, x.hex])) };
    }

    // Stack
    const stk = (st && st.stack) || [];
    stackBody.replaceChildren(stk.length
      ? table(["Address", "Value", "Symbol"], stk.map((s) =>
          h("tr", {}, h("td", { class: "code" }, `0x${s.address}`), h("td", { class: "code" }, `0x${s.hex}`), h("td", { class: "note" }, s.name || ""))))
      : h("p", { class: "note" }, st ? "(stack empty)" : "Start stepping to inspect the stack."));

    // Memory
    memOut.textContent = formatMemChunks(r.memory || []);

    // Buffers, Calls & Output
    const ioParts = [];
    for (const d of r.dumps || []) {
      ioParts.push(h("p", { class: "note" }, `Dump loaded: ${d.what}${d.pc ? ` (PC 0x${d.pc})` : ""}`));
    }
    if (r.output) {
      ioParts.push(h("h3", {}, "Printed output"), h("pre", { class: "dbg-log" }, r.output));
    }
    for (const b of r.buffers || []) {
      ioParts.push(
        h("h3", {}, `Buffer ${b.name} (${num(b.changed)} bytes changed)`),
        h("pre", { class: "dbg-mem-out" }, (b.hex.match(/.{1,32}/g) || []).map((l) => l.match(/../g).join(" ")).join("\n")));
    }
    const called = r.called || [];
    if (called.length) {
      ioParts.push(h("h3", {}, `Called (${called.length})`),
        h("ul", { class: "deplist" }, called.map((c) => h("li", {}, h("code", {}, c.function), ` ${c.times}×`))));
    }
    if ((r.data_written || []).length) {
      ioParts.push(h("h3", {}, "Binary data written"),
        h("ul", { class: "deplist" }, r.data_written.map((w) =>
          h("li", {}, h("code", {}, `0x${w.address}`), w.name ? ` ${w.name}` : "", ` (${w.size} B): `, h("code", {}, w.hex)))));
    }
    ioBody.replaceChildren(...(ioParts.length ? ioParts : [h("p", { class: "note" }, "No buffers, calls, or output recorded.")]));
  }

  async function startSession(pauseFirst, extraPause = null) {
    errBox.textContent = "";
    let cfg;
    try { cfg = buildConfig(); } catch (err) { errBox.textContent = err.message; return; }
    if (extraPause) cfg.spec.pause = extraPause;
    stateBadge.textContent = "starting…";
    stateBadge.className = "dbg-badge running";
    try {
      const r = await send("POST", "emulate/session/start", {
        kind: cfg.isAsm ? "asm" : "binary",
        binary_id: cfg.isAsm ? null : cfg.bid,
        spec: cfg.spec,
        pause_first: pauseFirst,
        memory: currentMemReq(),
      });
      sessionConfigKey = cfg.key;
      await applySnapshot(r, cfg.isAsm, cfg.bid);
    } catch (err) {
      stateBadge.textContent = "error";
      stateBadge.className = "dbg-badge exited";
      errBox.textContent = err.message;
    }
  }

  async function stepSession(count) {
    errBox.textContent = "";
    let cfg;
    try { cfg = buildConfig(); } catch (err) { errBox.textContent = err.message; return; }
    // If no active session yet (or config changed), start paused at step 0 first!
    if (sessionId == null || sessionConfigKey !== cfg.key || !(lastResult && lastResult.paused)) {
      await startSession(true);
      if (count <= 0 || !(lastResult && lastResult.paused)) return;
    }
    try {
      const r = await send("POST", "emulate/session/step", {
        session_id: sessionId,
        count,
        memory: currentMemReq(),
      });
      await applySnapshot(r, cfg.isAsm, cfg.bid);
    } catch (err) {
      stateBadge.textContent = "error";
      stateBadge.className = "dbg-badge exited";
      errBox.textContent = err.message;
    }
  }

  async function continueSession() {
    errBox.textContent = "";
    let cfg;
    try { cfg = buildConfig(); } catch (err) { errBox.textContent = err.message; return; }
    if (sessionId == null || sessionConfigKey !== cfg.key || !(lastResult && lastResult.paused)) {
      await startSession(false, { at: [...breakpoints], from: 0 });
      return;
    }
    stateBadge.textContent = "running…";
    stateBadge.className = "dbg-badge running";
    try {
      const r = await send("POST", "emulate/session/continue", {
        session_id: sessionId,
        breakpoints: [...breakpoints],
        memory: currentMemReq(),
      });
      await applySnapshot(r, cfg.isAsm, cfg.bid);
    } catch (err) {
      stateBadge.textContent = "error";
      stateBadge.className = "dbg-badge exited";
      errBox.textContent = err.message;
    }
  }

  async function backSession() {
    errBox.textContent = "";
    let cfg;
    try { cfg = buildConfig(); } catch (err) { errBox.textContent = err.message; return; }
    const target = Math.max(0, (currentStep ?? 1) - 1);
    if (sessionId == null || sessionConfigKey !== cfg.key) {
      await startSession(false, { after: target, at: [] });
      return;
    }
    try {
      const r = await send("POST", "emulate/session/back", {
        session_id: sessionId,
        step: target,
        memory: currentMemReq(),
      });
      await applySnapshot(r, cfg.isAsm, cfg.bid);
    } catch (err) {
      stateBadge.textContent = "error";
      stateBadge.className = "dbg-badge exited";
      errBox.textContent = err.message;
    }
  }

  async function assembleOnly() {
    errBox.textContent = "";
    let cfg;
    try { cfg = buildConfig(); } catch (err) { errBox.textContent = err.message; return; }
    if (!cfg.isAsm) return;
    stateBadge.textContent = "assembling…";
    stateBadge.className = "dbg-badge running";
    try {
      const r = await send("POST", "emulate/assemble", cfg.spec);
      stateBadge.textContent = `assembled (${r.byte_count} B)`;
      stateBadge.className = "dbg-badge stopped";
      pcSpan.textContent = `base: 0x${r.base || "401000"}`;
      reasonSpan.textContent = `${r.arch} — ${(r.disasm || []).length} instruction(s)`;
      renderAsmListing(r.disasm || [], null, r.assembled_hex);
    } catch (err) {
      stateBadge.textContent = "error";
      stateBadge.className = "dbg-badge exited";
      errBox.textContent = err.message;
    }
  }

  btnAssemble.onclick = () => assembleOnly();
  btnRun.onclick = () => startSession(false);
  btnStart.onclick = () => startSession(true);
  btnBack.onclick = () => backSession();
  btnStep.onclick = () => stepSession(1);
  btnStep10.onclick = () => stepSession(10);
  btnToBp.onclick = () => continueSession();
  memForm.onsubmit = async (ev) => {
    ev.preventDefault();
    errBox.textContent = "";
    const req = currentMemReq();
    if (!req) { memOut.textContent = "(enter an address or register)"; return; }
    if (sessionId == null) {
      await startSession(true);
      return;
    }
    try {
      const mv = await send("POST", "emulate/session/memory", { session_id: sessionId, ...req });
      memOut.textContent = formatMemChunks([mv]);
    } catch (err) {
      errBox.textContent = err.message;
    }
  };

  // Auto-start if navigated with a function/step in the URL
  if (p("fn") || p("from") === "dump" || p("code")) {
    if (currentStep != null && currentStep > 0) {
      await startSession(false, { after: currentStep, at: [] });
    } else if (p("to") === "break") {
      await startSession(false, { at: [...breakpoints], from: 0 });
    } else {
      await startSession(currentStep === 0);
    }
  }
}
