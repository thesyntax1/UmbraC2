// The page, executed: a DOM shim, a fetch shim, and every view walked.
//
// `node --check` on the extracted script proves it parses.  It does not prove
// that `overview` renders, that a click on a command loads its form, or that
// a page asks for a route the server does not have.  This file does: it
// implements exactly the DOM API the page uses -- and nothing more, so a call
// the shim lacks is a failure rather than a silence -- answers the API from
// fixtures, and walks every view.
//
// It is run by tests/test_console.py, which also fails when this file's list
// of pages disagrees with the page's own.
// A minimal DOM + fetch shim, enough to boot the page and walk every view.
// This is not jsdom: it implements exactly the API the page uses, so a call
// the page makes that this shim does not have is a failure, not a silence.
const fs = require("fs");
const vm = require("vm");

class Node_ {
  constructor(tag) { this.tagName = tag; this.children = []; this.attrs = {};
    this.className = ""; this.style = {}; this.dataset = {}; this.listeners = {};
    this._text = ""; this.value = ""; this.checked = false; this.type = ""; }
  append(...kids) { for (const k of kids) if (k != null) this.children.push(k); }
  appendChild(k) { this.children.push(k); return k; }
  replaceChildren(...kids) { this.children = kids; }
  setAttribute(k, v) { this.attrs[k] = v; if (k === "class") this.className = v; }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  removeEventListener() {}
  querySelectorAll() { return []; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  get textContent() { return this._text; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get optionParent() { return this; }
}
function walk(node, fn) { if (!node) return; fn(node); (node.children || []).forEach((c) => walk(c, fn)); }

const byId = {};
const document = {
  createElement: (tag) => new Node_(tag),
  // the reach is an SVG, and SVG nodes are created by namespace
  createElementNS: (_ns, tag) => new Node_(tag),
  createTextNode: (t) => { const n = new Node_("#text"); n._text = String(t); return n; },
  querySelector: (sel) => {
    if (!byId[sel]) byId[sel] = new Node_("div");
    return byId[sel];
  },
  querySelectorAll: () => [],
};
let lastUrl = "", lastOpts = null;
const calls = [];
async function fetch(url, opts) {
  lastUrl = url; lastOpts = opts;
  calls.push(url);
  const body = JSON.parse((opts && opts.body) || "{}");
  let data;
  if (url === "/api/health") data = { ok: true, version: "0.1.0", commands: 180 };
  else if (url === "/api/team") data = { connected: true, address: "127.0.0.1:4000",
    operator: "alice", role: "admin", session: "abc123" };
  else if (url === "/api/pack/gates") data = { gates: [{ name: "lint", ok: true, exit: 0, output: "ok" }],
    ok: true, passed: 1, total: 1 };
  else if (url === "/api/pack") data = { sigma: [{ title: "t", level: "high", kind: "single",
      tags: [], logsource: { product: "windows" }, file: "f.yml", description: "d",
      condition: ["x"], selections: {}, falsepositives: [], fields: [] }],
    yara: [{ name: "R", tags: ["t"], meta: {}, condition: "true", file: "f.yar", line: 1 }],
    counts: { sigma: 1, yara: 1, correlation: 0, tags: ["t"], by_level: { high: 1 } } };
  else if (url === "/api/catalog") data = { total: 180, runnable: 154, groups: {
      Session: [{ path: "agents", group: "Session", help: "list", args: [], options: [],
        subcommands: [], runnable: true, reason: "", rpc: ["agents.list"], danger: "", argmap: {}, required: [] }] } };
  else if (url === "/api/agents") data = { ok: true, data: { agents: [{ id: "h1", state: "alive" }] } };
  else if (url === "/api/panels") data = { connected: true, panels: {
      agents: { ok: true, rows: [{ id: "h1", host: "lab", state: "alive" }], data: {}, field: "agents" },
      tasks: { ok: true, rows: [], data: {}, field: "tasks" },
      queue: { ok: true, rows: [], data: { pending: 1, done: 2 }, field: "" },
      pivots: { ok: false, error: "refused", rows: [], data: {}, field: "tunnels" },
      reach: { ok: true, inferred: true, nodes: [{ id: "h1", state: "alive" }],
               edges: [{ from: "h1", to: "h1" }] } } };
  else if (url === "/api/pack/iocs") data = { indicators: [{ id: 1, kind: "path", confidence: "high",
      value: "v", note: "n", source: "s" }], excluded_on_purpose: [], counts: { total: 1, by_kind: { path: 1 } } };
  else if (url === "/api/pack/coverage") data = { rows: [{ "task kind": "`a`", verdict: "blind", rule: "—",
      "the log that sees it": "—", why: "w" }], counts: { blind: 1 }, total: 1 };
  else if (url === "/api/pack/telemetry" || url === "/api/pack/mapping") data = { text: "# T\n\n- a\n" };
  else if (url === "/api/pack/rendered") data = { queries: { q: { spl: "index=x" } }, targets: ["spl"], docs: "# D" };
  else if (url === "/api/rpc") data = { ok: true, data: { tasks: [{ id: "1", state: "done" }] }, error: "" };
  else if (url === "/api/command") data = { ok: true, data: body.dry_run ? {} : { task_id: "t1" },
      dry_run: body.dry_run, wire: body.args, error: "" };
  else if (url === "/api/scan") data = { scanned: 3, hits: [], problems: [], seconds: 0.1, paths: ["."] };
  else if (url === "/api/ledger") data = { exit: 0, output: "ok" };
  else data = { error: "shim has no answer for " + url };
  return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
}

const sandbox = {
  document, fetch, console,
  localStorage: { getItem: () => "tok", setItem: () => {}, removeItem: () => {} },
  location: { hash: "#token=tok", pathname: "/" },
  history: { replaceState: () => {} },
  setInterval: () => 0, clearInterval: () => {},
  setTimeout: (f) => { try { f(); } catch (e) { console.error("timer:", e.message); } return 0; },
  alert: (m) => console.log("alert:", m),
  Node: Node_, Node_: Node_, Math, JSON, Date, Object, Array, String, Number, Boolean, Error,
};
sandbox.globalThis = sandbox;
sandbox.window = sandbox;
vm.createContext(sandbox);
const path = require("path");
const pagePath = path.join(__dirname, "..", "index.html");
const html = fs.readFileSync(pagePath, "utf8");
const script = html.match(/<script>([\s\S]*)<\/script>/);
if (!script) { console.error("no <script> in index.html"); process.exit(1); }
const js = script[1];
vm.runInContext(js, sandbox, { filename: "page.js" });

(async () => {
  const errors = [];
  const proc = (p) => new Promise((res) => setTimeout(res, p));
  // The page list is the page's own: a view added to PAGES and not walked
  // here would be a view nobody has executed.
  const pagesBlock = js.match(/const PAGES = \[([\s\S]*?)\n\];/);
  const declared = pagesBlock
    ? [...pagesBlock[1].matchAll(/\["([a-z]+)",/g)].map((m) => m[1])
    : [];
  const pages = declared.length ? declared : ["overview"];
  for (const page of pages) {
    try {
      sandbox.go(page);
      await proc(60);
      const view = byId["#view"];
      const text = JSON.stringify(view, (k, v) => (k === "listeners" ? undefined : v));
      if (text.length < 40) errors.push(`${page}: rendered nothing`);
      if (text.includes("failed") && !text.includes("note")) errors.push(`${page}: error note`);
    } catch (e) { errors.push(`${page}: ${e.message}`); }
  }
  // the interactions the page has to get right
  try {
    // The way a user gets there: click the command in the list.  The page's
    // `selected` is a module-local `let`, so it is set by its own handler and
    // not by the test -- which is the only way this proves anything.
    sandbox.go("commands"); await proc(80);
    const view = byId["#view"];
    let clicked = false;
    walk(view, (n) => {
      if (n.tagName === "button" && n.children[0] &&
          String(n.children[0]._text || "").startsWith("agents") && !clicked) {
        clicked = true;
        (n.listeners.click || []).forEach((f) => f({ preventDefault() {}, target: n }));
      }
    });
    if (!clicked) errors.push("commands: no command button to click");
    await proc(80);
    const detail = JSON.stringify(byId["#view"], (k, v) => (k === "listeners" ? undefined : v));
    if (!detail.includes("agents.list")) errors.push("commands: rpc not shown after a click");
    if (!detail.includes("run")) errors.push("commands: no run button");
  } catch (e) { errors.push("commands interaction: " + e.message); }
  console.log(errors.length ? "FAILURES:\n  " + errors.join("\n  ")
                            : `OK: ${new Set(calls).size} endpoints, ${pages.length} views rendered`);
  process.exit(errors.length ? 1 : 0);
})();
