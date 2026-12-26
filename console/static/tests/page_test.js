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
// Rendered by the test that runs this file (tests/test_console.py), from the
// CLI's own parser.  Run directly, it has to exist already, and the message
// says so instead of a stack trace.
let CATALOG;
try {
  CATALOG = require("./catalog.json");
} catch (e) {
  console.error("no catalogue fixture: run this through pytest "
    + "(python -m pytest tests/test_console.py -k page), which renders it "
    + "from the CLI's own parser first");
  process.exit(1);
}
let lastUrl = "", lastOpts = null;
const calls = [];
async function fetch(url, opts) {
  lastUrl = url; lastOpts = opts;
  calls.push(url);
  let body = {};
  try { body = JSON.parse((opts && opts.body) || "{}"); } catch (e) { body = {}; }
  let data;
  if (url === "/api/health") data = { ok: true, service: "umbra-console", version: "0.1.0",
    commands: 180, runnable: 121, started_at: 1700000000, uptime_s: 65,
    team: { connected: true, address: "127.0.0.1:4000", operator: "alice", role: "admin",
            since: 1700000000, dropped: false, error: "" },
    history: { total: 3, failed: 1, ms: 40, dropped: 0 } };
  else if (url === "/api/history/clear") data = { cleared: 3 };
  else if (url === "/api/team") data = { connected: true, address: "127.0.0.1:4000",
    operator: "alice", role: "admin", session: "abc123" };
  else if (url === "/api/pack/gates") data = { gates: [{ name: "lint", ok: true, exit: 0, output: "ok" }],
    ok: true, passed: 1, total: 1 };
  else if (url === "/api/pack") data = { sigma: [{ title: "t", level: "high", kind: "single",
      tags: [], logsource: { product: "windows" }, file: "f.yml", description: "d",
      condition: ["x"], selections: {}, falsepositives: [], fields: [] }],
    yara: [{ name: "R", tags: ["t"], meta: {}, condition: "true", file: "f.yar", line: 1 }],
    counts: { sigma: 1, yara: 1, correlation: 0, tags: ["t"], by_level: { high: 1 } } };
  // The catalogue is the *whole* catalogue, written out by the test that runs
  // this file (tests/test_console.py renders it from the real CLI parser into
  // `catalog.json` beside this script).  A one-command fixture would let every
  // form but one render "the catalogue has no X" and still pass.
  else if (url === "/api/catalog") data = CATALOG;
  else if (url === "/api/agents") data = { ok: true, data: { agents: [{ id: "h1", state: "alive" }] } };
  else if (url.startsWith("/api/history/summary"))
    data = { total: 3, failed: 1, ms: 40, dropped: 0 };
  else if (url.startsWith("/api/history"))
    data = { total: 2, dropped: 0, rows: [
      { seq: 2, at: 1700000000, command: "sleep", rpc: "agents.sleep", ok: false, ms: 9, error: "refused" },
      { seq: 1, at: 1699999990, command: "agents", rpc: "agents.list", ok: true, ms: 12, error: "" }] };
  else if (url.startsWith("/api/deployment"))
    data = { available: true, total: 2, counts: { ready: 1, unknown: 1 },
      sentence: "2 rule(s)",
      rows: [{ rule: "umbra_staged_copy", logsource: "category=file_event, product=windows",
               category: "file_event", product: "windows", state: "ready", needs: [],
               traces: [{ trace: "Staged copy written", source: "Sysmon 11",
                          field: "TargetFilename", state: "ready", needs: [],
                          text: "Sysmon only, not enabled by default" }] },
             { rule: "umbra_lateral_session", logsource: "category=network_connection",
               category: "network_connection", product: "", state: "unknown", needs: [],
               traces: [] }] };
  else if (url.startsWith("/api/targeting"))
    data = url.includes("kind=")
      ? { kind: "shell", best: ["h1"], tied: false, sentence: "h1 is the best host for shell",
          rows: [{ agent: "h1", host: "lab", os: "linux", state: "online", score: 95, raw: 95,
                   can: true, reasons: [{ delta: 20, why: "the beacon is online" }] },
                 { agent: "h2", host: "lab2", os: "windows", state: "online", score: 60, raw: 60,
                   can: true, reasons: [{ delta: 10, why: "it has nothing in flight" }] }] }
      : { agents: 2, some: ["inject"], every: ["shell"], none: ["wasm"], sentence: "2 host(s)" };
  else if (url === "/api/matrix")
    data = { total: 2, counts: { seen: 1, silent: 1 }, used: 1, usage_known: true,
      unmapped: [], coverages: 1, sentence: "2 technique(s) on the wall",
      columns: [{ tactic: "discovery", used: 1,
        counts: { seen: 1, silent: 1 },
        squares: [{ id: "T1082", name: "System Information Discovery", tactic: "discovery",
                    kinds: ["sysinfo"], state: "silent", rules: [], sources: [],
                    seen: [], silent: ["sysinfo"], tasks: 1, agents: ["h1"],
                    last: 1700000000, used: true },
                  { id: "T1059", name: "Command and Scripting Interpreter", tactic: "discovery",
                    kinds: ["shell"], state: "seen", rules: ["umbra_staged_copy"],
                    sources: ["Sysmon 1"], seen: ["shell"], silent: [], tasks: 0,
                    agents: [], last: null, used: false }] }] };
  else if (url === "/api/willitfire")
    data = { total: 3, hosts: 1, platforms: ["linux"], live: ["umbra_staged_copy"],
      counts: { live: 1, "no host": 1, unchecked: 1 },
      sentence: "3 rule(s) against 1 host(s) on linux. 1 can fire here today, and 2 cannot.",
      rows: [{ rule: "umbra_staged_copy", verdict: "live", deployment: "ready", needs: [],
               bound: true, platforms: ["windows"], hosts: 1,
               why: "the log source is there and a host of its platform is connected" },
             { rule: "umbra_persistence_run_key", verdict: "no host", deployment: "ready",
               needs: [], bound: true, platforms: ["windows"], hosts: 0,
               why: "it needs no setting, and no host on windows is connected" },
             { rule: "umbra_lateral_session", verdict: "unchecked", deployment: "unknown",
               needs: [], bound: true, platforms: ["windows"], hosts: 0,
               why: "the telemetry map does not mention this rule" }] };
  else if (url === "/api/reach")
    data = { hosts: [{ agent: "h1", os: "linux", platform: "linux", state: "online" }],
      platforms: ["linux"], unknown_hosts: [],
      counts: { rules: 2, reachable: 1, elsewhere: 1, unbound: 0, hosts: 1 },
      elsewhere: [{ rule: "umbra_persistence_run_key", platforms: ["windows"],
                    why: "logsource" }],
      sentence: "1 host(s) on Linux. 1 of 2 rule(s) can reach at least one of them.",
      rows: [{ rule: "umbra_persistence_systemd_cron", kind: "single", bound: true,
               platforms: ["linux"], product: "linux", reaches: ["h1"], elsewhere: [],
               why: "logsource" },
             { rule: "umbra_persistence_run_key", kind: "single", bound: true,
               platforms: ["windows"], product: "windows", reaches: [], elsewhere: [],
               why: "logsource" }] };
  else if (url === "/api/evidence")
    data = { rules: 2, fields: 3, counts: { selected: 2, mapped: 1, surveyed: 1, "never seen": 1 },
      most_promised: [["TargetFilename", 2], ["User", 1]],
      most_unproven: [["ComputerName", 1]],
      rules_with_gap: ["umbra_lateral_session"],
      sentence: "2 rule(s) promise 4 field(s) an analyst acts on.",
      rows: [{ rule: "umbra_staged_copy", promised: 2, filled: 2, unproven: 0,
               counts: { selected: 2 },
               sentence: "umbra_staged_copy promises 2 field(s), and the source is named for every one of them",
               fields: [{ field: "TargetFilename", state: "selected", why: "it is in the condition" },
                        { field: "Image", state: "selected", why: "it is in the condition" }] },
             { rule: "umbra_lateral_session", promised: 2, filled: 1, unproven: 1,
               counts: { mapped: 1, "never seen": 1 },
               sentence: "umbra_lateral_session promises 2 field(s); the map names no source for 1 (ComputerName)",
               fields: [{ field: "DestinationPort", state: "mapped", why: "the map names it" },
                        { field: "ComputerName", state: "never seen", why: "no row of the map names it" }] }] };
  else if (url === "/api/claims")
    data = { total: 3, on_the_wall: 2, tagged: 2,
      counts: { both: 1, "map-only": 1, "tag-only": 1 },
      inherited: [{ technique: "T1082", name: "System Information Discovery",
                    state: "silent", kinds: ["sysinfo"] }],
      off_map: [{ technique: "T1036", rules: ["umbra_staged_copy"] }],
      sentence: "2 technique(s) on the wall. 1 are claimed by a rule and mapped to a kind",
      rows: [{ technique: "T1055", name: "Process Injection", tactic: "defense-evasion",
               kinds: ["inject"], state: "seen", verdict: "both",
               rules: ["umbra_process_injection"],
               claims: [{ rule: "umbra_process_injection", title: "Injection", level: "high",
                          file: "defense/sigma/umbra_process_injection.yml",
                          tag: "attack.t1055" }] },
             { technique: "T1082", name: "System Information Discovery", tactic: "discovery",
               kinds: ["sysinfo"], state: "silent", verdict: "map-only", rules: [], claims: [] },
             { technique: "T1036", name: "", tactic: "", kinds: [], state: "off-map",
               verdict: "tag-only", rules: ["umbra_staged_copy"],
               claims: [{ rule: "umbra_staged_copy", title: "Staged copy", level: "medium",
                          file: "defense/sigma/umbra_staged_copy.yml", tag: "attack.t1036" }] }] };
  else if (url.startsWith("/api/noise"))
    data = { total: 2, available: true,
      counts: { quiet: 1, silent: 1 },
      sentence: "2 kind(s). 1 fire nothing at all, 1 cost at least one alarm.",
      blind_not_silent: [{ kind: "creds", rules: ["umbra_credential_access"], needs: ["Sysmon"] }],
      rows: [{ kind: "shell", verdict: "covered", source: "Sysmon 1", price: "quiet",
               why: "one rule, one sensor", live: 1, dark: 0, blind_not_silent: false,
               rules: [{ rule: "umbra_staged_copy", state: "ready", needs: [], live: true }] },
             { kind: "creds", verdict: "covered", source: "Sysmon 10", price: "silent",
               why: "no rule can fire here", live: 0, dark: 1, blind_not_silent: true,
               rules: [{ rule: "umbra_credential_access", state: "needs-setting",
                         needs: ["Sysmon"], live: false }] }] };
  else if (url === "/api/timeline")
    data = { counts: { events: 2, timed: 2, untimed: 0, episodes: 1, failed: 0, hosts: 1 },
      sentence: "2 act(s) across 1 host(s), in 1 episode(s)",
      sources: { console: true, ledger: false, tasks: true },
      events: [{ at: 1700000000, source: "console", host: "h1", act: "task", rpc: "task.submit",
                 ok: true, detail: "" },
               { at: 1700000005, source: "task", host: "h1", act: "shell", rpc: "task.submit",
                 ok: true, detail: "" }],
      episodes: [{ n: 1, from: 1700000000, until: 1700000005, ms: 5000,
                   events: [{ at: 1700000000, source: "console", host: "h1", act: "task",
                              rpc: "task.submit", ok: true, detail: "" }],
                   hosts: ["h1"], failed: 0 }],
      hosts: [{ host: "h1", events: 2, failed: 0, acts: { task: 1, shell: 1 } }] };
  else if (url === "/api/blindspot")
    data = { agents: 1, kinds: 2, counts: { silent: 1, covered: 1, available: 2,
      outside: 0, silent_everywhere: 1 }, silent_everywhere: ["keylog"],
      silent_somewhere: [], sentence: "1 host reports 2 usable capabilities",
      hosts: [{ agent: "h1", host: "lab", state: "online", caps: 2, available: 2,
                silent: ["keylog"], covered: ["shell"], unavailable: 0, outside: [],
                silent_pct: 50.0 }] };
  else if (url === "/api/playbook")
    data = { counts: { gaps: 1, done: 1, unchecked: 1, total: 3 },
      sentence: "1 thing missing",
      gaps: [{ id: "persistence", question: "does any host survive a reboot?",
               call: "persist", rpc: "task.submit", why: "a beacon with no persistence dies",
               reads: "agents", state: "missing", evidence: "2 host(s), none with an entry" }],
      done: [{ id: "lateral", question: "is there a second host?", state: "done",
               evidence: "2 host(s) reachable" }],
      unchecked: [{ id: "reach", question: "is there a way in?", state: "unchecked",
                    evidence: "the panel was refused" }],
      rows: [] };
  else if (url.startsWith("/api/packdrift"))
    data = { available: true, schema: "umbra-defense-iocs/1",
      generated_by: "defense/tools/collect_iocs.py",
      counts: { present: 20, moved: 36 }, stale: 0,
      revision: { claimed: "working tree", actual: "abc123", comparable: false,
                  matches: false, state: "not comparable: the pack was collected on a working tree" },
      sentence: "56 indicator(s) checked",
      rows: [{ id: "proto.magic", state: "moved", source: "implant/rust/src/wire.rs",
               line: 16, named: 52, note: "the literal is on line 16" },
             { id: "net.iface", state: "present", source: "implant/rust/src/vpn.rs",
               line: 495, note: "the literal is on the line the entry names" }] };
  else if (url.startsWith("/api/capabilities/host"))
    data = { agent: "h1", host: "lab", state: "online", os: "linux", transport: "tcp",
      has_caps: true, can: ["shell"], cannot: ["inject"], count: 1, of: 2, pct: 50,
      reachable: ["shell"] };
  else if (url.startsWith("/api/capabilities/kind"))
    data = { kind: "inject", state: "some", with_it: ["h1"], without_it: ["h2"],
      sentence: "1 of 2 hosts implement inject" };
  else if (url === "/api/capabilities")
    data = { agents: 2, kinds: 2, counts: { every: 1, some: 1, none: 0 },
      every: ["shell"], some: ["inject"], none: [],
      per_kind: { shell: { kind: "shell", holders: ["h1", "h2"], count: 2, of: 2 },
                  inject: { kind: "inject", holders: ["h1"], count: 1, of: 2 } },
      hosts: [{ agent: "h1", host: "lab", state: "online", count: 2, of: 2, pct: 100,
                can: ["shell", "inject"], cannot: [] },
              { agent: "h2", host: "lab2", state: "online", count: 1, of: 2, pct: 50,
                can: ["shell"], cannot: ["inject"] }],
      sentence: "2 hosts, 2 kinds" };
  else if (url === "/api/stager/contract")
    data = { available: true, source: "server/internal/stager/stager.go",
      platforms: ["windows"], transports: ["tcp", "http"], modes: ["download"],
      env: { http: ["UMBRA_SERVER"], dns: ["UMBRA_DNS_DOMAIN"] } };
  else if (url === "/api/stager/plan")
    data = { ok: true, checked: true, platform: "windows", transport: "http",
      mode: "download", problems: [], warnings: [], env: [
        { name: "UMBRA_SERVER", value: "c2" }, { name: "UMBRA_TRANSPORT", value: "http" }],
      sentence: "the server will build this and refuse nothing" };
  else if (url.startsWith("/api/exposure/query"))
    data = { rule: "umbra_process_injection", target: "eql", text: "// a query" };
  else if (url.startsWith("/api/exposure/rule"))
    data = { rule: "umbra_process_injection", found: true, yara: false, rules: [
      { name: "umbra_process_injection", file: "defense/sigma/x.yml", title: "Injection",
        level: "high", status: "experimental", tags: ["attack.defense_evasion"],
        logsource: "category=create_remote_thread", queries: { eql: "x", splunk: "y" } }] };
  else if (url === "/api/exposure/session")
    data = { total: 2, not_a_task: 5, counts: { covered: 1, blind: 1 },
      sentence: "2 task(s) sent.", rows: [
        { seq: 1, kind: "shell", agent: "h1", verdict: "covered", rule: "r" },
        { seq: 2, kind: "keylog", agent: "h1", verdict: "blind", rule: "" }],
      silent: [{ kind: "keylog", agent: "h1" }], unknown: [] };
  else if (url.startsWith("/api/exposure"))
    data = { total: 2, sentence: "two kinds", counts: { covered: 1, blind: 1 },
      rows: [
        { kind: "shell", verdict: "covered", rule: "umbra_staged_copy", source: "Sysmon 1",
          deployable: "sigma: eql", why: "a child process", action: "run it",
          how: { command: "task", rpc: "task.submit", args: '{"kind": "shell"}' },
          detail: { rule: "umbra_staged_copy", found: true, yara: false, rules: [
            { name: "umbra_staged_copy", title: "Staged", level: "high", logsource: "category=file_event",
              tags: ["attack.persistence"], queries: { eql: "q" }, file: "defense/x.yml" }] } },
        { kind: "keylog", verdict: "blind", rule: "", source: "", deployable: "",
          why: "a hook", action: "arrange telemetry first",
          how: { command: "task", rpc: "task.submit", args: '{"kind": "keylog"}' },
          detail: { rule: "", found: false, yara: false, rules: [] } }] };
  else if (url === "/api/rehearse")
    data = { ok: true, kind: body.kind, agent: body.agent, verdict: "covered",
      sentence: "seen", why: "a rule", action: "run it", source: "Sysmon 1",
      rules: [{ name: "umbra_staged_copy", title: "Staged", level: "high",
                logsource: "category=file_event", queries: ["eql"], file: "f" }],
      yara: false, silent: false, how: { args: '{"kind": "shell"}' },
      rpc: "task.submit", danger: "", sent: false, note: "nothing was sent" };
  else if (url.startsWith("/api/agent"))
    data = { id: "h1", panels: { agent: { ok: true, rows: [], data: { id: "h1" } } } };
  else if (url === "/api/fanout")
    data = { command: body.command, rpc: body.rpc, agents: (body.agents || []).length,
      ok: (body.agents || []).length, failed: 0, partial: false, ms: 22,
      results: (body.agents || []).map((a) => ({ agent: a, ok: true, ms: 5, error: "",
                                                 wire: body.args })) };
  else if (url === "/api/command") data = { ok: true, dry_run: !!body.dry_run,
      wire: body.args, command: body.command, rpc: body.rpc, data: { task_id: "t1" } };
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
  else if (url === "/api/scan") data = { scanned: 3, hits: [], problems: [], seconds: 0.1, paths: ["."] };
  else if (url === "/api/ledger") data = { exit: 0, output: "ok" };
  else data = { error: "shim has no answer for " + url };
  return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
}

const sandbox = {
  document, fetch, console,
  localStorage: (() => {
    const store = {};
    return { getItem: (k) => (k in store ? store[k] : null),
             setItem: (k, v) => { store[k] = String(v); },
             removeItem: (k) => { delete store[k]; } };
  })(),
  location: { hash: "#token=tok", pathname: "/" },
  history: {
    replaceState: (_s, _t, url) => {
      if (typeof url === "string") sandbox.location.hash = url.startsWith("#") ? url : "";
    },
    pushState: (_s, _t, url) => {
      if (typeof url === "string") sandbox.location.hash = url.startsWith("#") ? url : "";
    },
  },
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
  // the fixture refuses `pivots` on purpose, to prove one refused read does
  // not take the page down; the pages that read it are expected to say so
  // Pages that draw a `note bad` on purpose with a good fixture.  `exposure`
  // is one: the session panel says "sent and not seen" for a blind kind, which
  // is the finding the panel exists to show, not an error the page hit.
  const ALLOWED_BAD = new Set(["forensics", "pivot", "overview", "everything", "exposure", "blind", "matrix",
    "claims", "noise", "reach", "evidence", "willitfire"]);
  const proc = (p) => new Promise((res) => setTimeout(res, p));
  // The page list is the page's own: a view added to PAGES and not walked
  // here would be a view nobody has executed.
  // the page list is the page's own
  const pagesBlock = js.match(/const AREAS = \[([\s\S]*?)\n\];/);
  const declared = pagesBlock
    // `[a-z0-9]+`, not `[a-z]+`: a page named `p2p` is a page, and a pattern
    // that cannot match its name is a page nobody walked -- which is exactly
    // the silence this walk exists to break
    ? [...pagesBlock[1].matchAll(/\["([a-z0-9]+)",/g)].map((m) => m[1])
    : [];
  const pages = declared.length ? declared : ["overview"];
  for (const page of pages) {
    try {
      sandbox.go(page);
      await proc(60);
      const view = byId["#view"];
      const text = JSON.stringify(view, (k, v) => (k === "listeners" ? undefined : v));
      if (text.length < 40) errors.push(`${page}: rendered nothing`);
      // The word "failed" is a queue state on the tasks page; an error is a
      // node the page styles as bad.  The first version of this check looked
      // for the word and failed the task page for drawing its own numbers.
      // A panel the *server* refused is a real finding; the page drawing a
      // note about an empty table is not.  The fixture refuses one panel on
      // purpose (pivots), so the pages that read it say so and are exempt.
      const bad = [...text.matchAll(/"className":"note bad"[\s\S]{0,0}/g)].length;
      if (bad && !ALLOWED_BAD.has(page)) errors.push(`${page}: ${bad} error note(s)`);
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

  // The sessions table on Overview is the Cobalt Strike door: click a row and
  // its beacon console (One host) opens. The fixture's agent is h1/lab, so
  // the opened page has to be about that host, not a bare title.
  try {
    sandbox.go("overview"); await proc(120);
    let view = byId["#view"];
    let overviewText = JSON.stringify(view, (k, v) => (k === "listeners" ? undefined : v));
    if (!overviewText.includes("lab")) errors.push("overview: the sessions table did not render the fixture agent");
    if (!overviewText.includes("Beacon commands")) errors.push("overview: the beacon command list is missing");
    let opened = false;
    walk(view, (n) => {
      if (!opened && n.tagName === "tr" && (n.listeners.click || []).length) {
        opened = true;
        n.listeners.click.forEach((f) => f({ preventDefault() {}, target: n }));
      }
    });
    if (!opened) errors.push("overview: no clickable session row");
    await proc(150);
    const after = JSON.stringify(byId["#view"], (k, v) => (k === "listeners" ? undefined : v));
    if (opened && !after.includes("One host")) errors.push("overview: clicking a session did not open its beacon console");
  } catch (e) { errors.push("overview interaction: " + e.message); }

  // The area pages are only an interface if their forms send.  This renders
  // the area pages, fills the first input of every form, presses its run
  // button and reads the request that left the page: the rpc has to be one
  // the catalogue declared for that command, and the arguments have to name
  // the command.  A form that renders but posts the wrong call is the bug
  // this check exists for.
  let FORM_SENDS = 0;
  try {
    const sends = [];
    const realFetch = sandbox.fetch;
    sandbox.fetch = (url, opts) => { 
      if (url === "/api/command") sends.push(JSON.parse(opts.body));
      return realFetch(url, opts);
    };
    // Every page, not a hand-picked few: a form added to a page nobody
    // pressed is a form nobody has executed.
    // The pages that are reports by design: their data is the deliverable.
    const READ_ONLY = new Set(["overview", "team", "detect", "iocs", "coverage",
                               "telemetry", "mapping", "rendered", "scan", "gates",
                               "ledger", "commands", "history", "exposure", "caps", "capskind", "drift", "blind", "playbook",
                               "deployfit", "timeline", "matrix", "targeting",
                               "claims", "noise", "reach", "evidence", "willitfire"]);
    for (const page of pages) {
      sandbox.go(page); await proc(90);
      const view = byId["#view"];
      let pressed = 0;
      // Fill the form before pressing it: a browser user types in the fields
      // the server requires, and a form that sends an empty required field is
      // testing the test, not the page.
      walk(view, (n) => {
        if (n.tagName !== "input" && n.tagName !== "select") return;
        if (n.type === "checkbox") { n.checked = true; return; }
        if (!n.value) n.value = n.tagName === "select" ? "low" : "host-1";
      });
      walk(view, (n) => {
        if (n.tagName !== "button" || !n.listeners.click) return;
        const label = String((n.children[0] && n.children[0]._text) || "");
        // A form's submit button is the one that sends; the label is the
        // page's own wording ("run", "plant", "send", "sweep"), so the check
        // is for the class the page gives a submit button, not for a word.
        if (!/(^|\s)btn(\s|$)/.test(n.className || "")) return;
        if (!/^(run|send|sweep|plant|check|install|approve|deny|create|close|add|kill|freeze|wipe|vanish|apply|set|submit|persist|unpersist|clean|import|resolve|start|stop|test|rotate|remove|delete|fire)\b/i.test(label)) return;
        if (label === "refresh") return;
        pressed++;
        n.listeners.click.forEach((f) => f({ preventDefault() {}, target: n }));
      });
      await proc(120);
      // A page may legitimately have no verbs: the defence package's pages
      // (iocs, coverage, gates) are read-only reports.  What is not allowed is
      // a page whose commands are all runnable and that offers none of them.
      if (!pressed && !READ_ONLY.has(page))
        errors.push(`${page}: no run button found on the area page`);
    }
    sandbox.fetch = realFetch;
    const dry = sends.filter((s) => s.dry_run);
    if (sends.length < 6) errors.push(`only ${sends.length} forms sent anything`);
    // Every form sends the command it was built from, and the call belongs to
    // that command's family.  `case.show` posting `case.create` was the bug
    // the first version of this file found.
    const byPath = {};
    for (const g of Object.values(CATALOG.groups)) for (const c of g) byPath[c.path] = c;
    for (const s of sends) {
      if (!s.command || !s.rpc) { errors.push("a form sent without command or rpc"); continue; }
      const cmd = byPath[s.command];
      if (!cmd) { errors.push(`${s.command}: a form sends a command the catalogue does not have`); continue; }
      if (!cmd.rpc.includes(s.rpc))
        errors.push(`${s.command}: form sends ${s.rpc}, which is not one of ${JSON.stringify(cmd.rpc)}`);
      // and it must fill every field the catalogue marks as going to the wire
      for (const f of cmd.fields || []) {
        if (!(f in s.args) && !s.dry_run)
          errors.push(`${s.command}: form asked for ${f} and sent nothing for it`);
      }
    }
    FORM_SENDS = sends.length;
    if (!dry.length) errors.push("no destructive form asked for a dry run first");
  } catch (e) { errors.push("area forms: " + e.message); }

  // Deep links are routing, not decoration: `go("agent", {id})` has to land
  // in a hash the beacon page itself reads, or a clicked session (and a
  // reload on it) silently opens whichever host happens to be first.
  try {
    sandbox.go("agent", { id: "h1" });
    await proc(150);
    if (!sandbox.location.hash.includes("page=agent")
        || !sandbox.location.hash.includes("agent=h1"))
      errors.push("routing: agent deep link did not land in the hash: " + sandbox.location.hash);
    const agentText = JSON.stringify(byId["#view"], (k, v) => (k === "listeners" ? undefined : v));
    if (!agentText.includes("h1")) errors.push("routing: the agent page did not open h1");
  } catch (e) { errors.push("routing interaction: " + e.message); }

  // The palette: open it, filter it, choose a page.  This is the keyboard
  // fast path, so it is executed the way a keyboard reaches it -- through
  // the input's own handlers, not by calling the destination directly.
  try {
    await sandbox.openPalette();
    await proc(80);
    const results = byId["#palresults"];
    const input = byId["#palinput"];
    const initial = JSON.stringify(results, (k, v) => (k === "listeners" ? undefined : v));
    if (!initial.includes("Overview")) errors.push("palette: no page items rendered");
    if (!input || typeof input.oninput !== "function" || typeof input.onkeydown !== "function")
      errors.push("palette: the search input was not wired");
    input.value = "agents";
    input.oninput({ target: input });
    await proc(30);
    let chose = false;
    walk(results, (n) => {
      if (chose || n.tagName !== "button" || !(n.listeners.click || []).length) return;
      const text = JSON.stringify(n, (k, v) => (k === "listeners" ? undefined : v));
      if (text.includes("Agents")) {
        chose = true;
        n.listeners.click.forEach((f) => f({ preventDefault() {}, target: n }));
      }
    });
    if (!chose) errors.push("palette: filtering for agents offered no Agents page");
    await proc(120);
    if (!sandbox.location.hash.includes("page=session"))
      errors.push("palette: choosing Agents did not navigate: " + sandbox.location.hash);
    if (byId["#palette"] && byId["#palette"].open)
      errors.push("palette: the dialog stayed open after choosing");
  } catch (e) { errors.push("palette interaction: " + e.message); }

  // Locking is a security verb, not a colour change: it has to forget the
  // browser token and put the token dialog back in front of the operator.
  try {
    sandbox.lockConsole();
    await proc(30);
    if (!byId["#tokdlg"] || !byId["#tokdlg"].open)
      errors.push("lock: the token dialog did not reopen");
    const pill = byId["#healthpill"];
    if (!pill || !String(pill._text || "").includes("locked"))
      errors.push("lock: the health pill did not say the console is locked");
  } catch (e) { errors.push("lock interaction: " + e.message); }

  console.log(errors.length ? "FAILURES:\n  " + errors.join("\n  ")
                            : `OK: ${new Set(calls).size} endpoints, ${pages.length} views rendered, `
                              + `${FORM_SENDS} forms pressed`);
  process.exit(errors.length ? 1 : 0);
})();
