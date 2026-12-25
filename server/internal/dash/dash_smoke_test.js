#!/usr/bin/env node
// Headless smoke test for the dashboard page (index.html).
//
// Boots the page's real inline script in a vm context against a tiny
// stub DOM and a canned fetch router, then drives it the way an
// operator would: the sessions table renders, a beacon console opens
// on double-click, and the one-host tools (processes with their
// suspend/resume/kill row actions, files, screen, triage) plus the
// loot pane all run against the stub endpoints and render.
//
// The stub DOM auto-vivifies elements by id (and "#id tag" children),
// which is generous: real markup mistakes in index.html are the Go
// tests' job (dash_test.go checks the embedded page).  This test's
// job is the script: that it boots, wires its menus and tools, speaks
// /api/task + /api/rpc with the right kinds and args, and paints the
// answers.  Run:  node dash_smoke_test.js   (exit 0 = pass)
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

// ---------------------------------------------------------------- stub DOM

class El {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = {};
    this.style = {};
    this._text = "";
    this._listeners = {};
    this.value = "";
    this.checked = false;
    this.className = "";
    this.id = "";
  }
  get textContent() {
    let out = this._text;
    for (const c of this.children) out += c.textContent;
    return out;
  }
  set textContent(v) {
    this._text = v === undefined || v === null ? "" : String(v);
    for (const c of this.children) c.parentNode = null;
    this.children = [];
  }
  get firstChild() { return this.children[0] || null; }
  appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
  removeChild(c) {
    const i = this.children.indexOf(c);
    if (i >= 0) { this.children.splice(i, 1); c.parentNode = null; }
    return c;
  }
  setAttribute(k, v) {
    this.attributes[k] = String(v);
    if (k === "id") this.id = String(v);
    if (k === "class") this.className = String(v);
  }
  getAttribute(k) {
    if (k === "class") return this.className || null;
    if (k === "id") return this.id || null;
    return k in this.attributes ? this.attributes[k] : null;
  }
  addEventListener(type, fn) {
    (this._listeners[type] = this._listeners[type] || []).push(fn);
  }
  dispatch(type) {
    const ev = { type, target: this, preventDefault() {}, stopPropagation() {} };
    if (type === "click" && typeof this.onclick === "function") this.onclick(ev);
    for (const fn of (this._listeners[type] || []).slice()) fn(ev);
  }
  focus() {}
  showModal() {}
  close() {}
  querySelector(sel) { return queryAll(this, sel, true)[0] || null; }
  querySelectorAll(sel) { return queryAll(this, sel, false); }
}

function matchPart(el, part) {
  // One compound selector part: tag, #id, .class, [attr], [attr="v"] mixes.
  let rest = part;
  const tag = /^[a-zA-Z][\w-]*/.exec(rest);
  if (tag) {
    if (el.tagName !== tag[0].toUpperCase()) return false;
    rest = rest.slice(tag[0].length);
  }
  while (rest) {
    if (rest[0] === "#") {
      const m = /^#([\w-]+)/.exec(rest);
      if (!m || el.id !== m[1]) return false;
      rest = rest.slice(m[0].length);
    } else if (rest[0] === ".") {
      const m = /^\.([\w-]+)/.exec(rest);
      if (!m || (" " + el.className + " ").indexOf(" " + m[1] + " ") < 0) return false;
      rest = rest.slice(m[0].length);
    } else if (rest[0] === "[") {
      const m = /^\[([\w-]+)(?:="([^"]*)")?\]/.exec(rest);
      if (!m) return false;
      const v = el.getAttribute(m[1]);
      if (v === null) return false;
      if (m[2] !== undefined && v !== m[2]) return false;
      rest = rest.slice(m[0].length);
    } else {
      return false;
    }
  }
  return true;
}

function walk(el, fn) {
  fn(el);
  for (const c of el.children) walk(c, fn);
}

function queryAll(root, sel, firstOnly) {
  const parts = sel.trim().split(/\s+/);
  const out = [];
  walk(root, (el) => {
    if (firstOnly && out.length) return;
    if (!matchPart(el, parts[parts.length - 1])) return;
    // Remaining parts must match ancestors, nearest last-part upwards.
    let anc = el.parentNode;
    let ok = true;
    for (let i = parts.length - 2; i >= 0; i--) {
      let found = null;
      while (anc) {
        if (matchPart(anc, parts[i])) { found = anc; break; }
        anc = anc.parentNode;
      }
      if (!found) { ok = false; break; }
      anc = found.parentNode;
    }
    if (ok) out.push(el);
  });
  return out;
}

class Doc {
  constructor() {
    this.body = new El("body");
    this.documentElement = this.body;
    this._vivified = new Map();
  }
  createElement(tag) { return new El(tag); }
  getElementById(id) {
    let found = null;
    walk(this.body, (el) => { if (!found && el.id === id) found = el; });
    if (found) return found;
    if (this._vivified.has(id)) return this._vivified.get(id);
    const el = new El("div");
    el.setAttribute("id", id);
    this.body.appendChild(el);
    this._vivified.set(id, el);
    return el;
  }
  querySelector(sel) {
    const hit = queryAll(this.body, sel, true)[0];
    if (hit) return hit;
    // Vivify "#id" and "#id tag" selectors the page renders into.
    const m = /^#([\w-]+)(?:\s+([a-zA-Z][\w-]*))?$/.exec(sel.trim());
    if (m) {
      const host = this.getElementById(m[1]);
      if (!m[2]) return host;
      let kid = host.children.filter((c) => c.tagName === m[2].toUpperCase())[0];
      if (!kid) { kid = new El(m[2]); host.appendChild(kid); }
      return kid;
    }
    return null;
  }
  querySelectorAll(sel) { return queryAll(this.body, sel, false); }
  addEventListener() {}
}

// ------------------------------------------------------------------- canned API

const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
const PNG_1X1 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";

const FAT_AGENT = {
  id: "agent-mock-1", host: "lab-host", hostname: "lab-host", user: "bob",
  os: "linux", arch: "x86_64", pid: 4242, ppid: 1, process: "bash",
  external_ip: "203.0.113.7", internal_ip: "10.0.0.5", addr: "203.0.113.7:8443",
  state: "online", transport: "https", sleep: 60, jitter: 20,
  last_seen: new Date(Date.now() - 5000).toISOString(),
  first_seen: new Date(Date.now() - 3600000).toISOString(),
  version: "1.2.3", tags: ["lab"],
};

const CANNED_OUT = {
  ps: b64("4242 1 bob 2026-01-01T09:00:00Z /bin/bash\n555 4242 bob 2026-01-01T09:01:00Z /usr/bin/chrome\n"),
  ls: b64("- 2026-01-01 123 notes.txt\nd 2026-01-01 4096 documents\n"),
  dir: b64("- 2026-01-01 123 notes.txt\nd 2026-01-01 4096 documents\n"),
  screenshot: PNG_1X1,
  triage: b64("path: /tmp/payload.bin\nsize: 12345\nsha256: deadbeefcafe\nmagic: PE\nentropy: 5.10\nstrings: 42\n"),
  "persist.list": b64("runkey HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run mock-persistence\n"),
  "ai.suggest": b64("1. check persistence on this host\n"),
  "wmi.exec": b64("wmi on dc1.corp.local: whoami\n"),
  "persist": b64("installed: runkey (mock)\n"),
  "unpersist": b64("removed all persistence (mock)\n"),
  "evade.report": b64("posture: {sleep_factor 100} (mock)\n"),
  "evade.shape": b64("shaping: mode random (mock)\n"),
  "wipe.survey": b64("wipe survey: 3 traces present (mock)\n"),
  "vpn": b64("vpn tunnel joined as 10.77.0.2 (mock)\n"),
  "p2p": b64("mock agent: the implant would dial the peer\n"),
  "process.token": b64("token of pid 4242 stolen (mock)\n"),
  "token": b64("PID      PROCESS              ACCOUNT                          SESSION\n1180     explorer.exe         CORP\\alice                       1\n612      winlogon.exe         NT AUTHORITY\\SYSTEM              1\n"),
};

const submissions = []; // {id, kind, args}
const rpcCalls = [];    // {cmd, args}
const tasksById = new Map();
let taskSeq = 0;

function taskOut(kind) {
  return Object.prototype.hasOwnProperty.call(CANNED_OUT, kind) ? CANNED_OUT[kind] : b64("ok\n");
}

function reply(obj) {
  return {
    ok: true, status: 200, statusText: "OK",
    json: async () => obj,
    text: async () => JSON.stringify(obj),
  };
}

async function fakeFetch(url, opts) {
  opts = opts || {};
  const body = opts.body ? JSON.parse(opts.body) : {};
  if (url === "/api/agents") return reply({ agents: [FAT_AGENT] });
  if (url.indexOf("/api/tasks") === 0) return reply({ tasks: [
    { id: "t-old1", agent_id: "agent-mock-1", kind: "triage", state: "failed", created: "2026-01-01T09:00:00Z" },
    { id: "t-old2", agent_id: "agent-mock-1", kind: "shell", state: "pending", created: "2026-01-01T09:05:00Z" },
    { id: "t-old3", agent_id: "agent-mock-1", kind: "shell", state: "claimed", created: "2026-01-01T09:10:00Z" },
    { id: "t-old4", agent_id: "agent-other", kind: "shell", state: "done", created: "2026-01-01T09:15:00Z" },
  ] });
  if (url === "/api/stats") return reply({ agents: 1, tasks: 0, operators: 1, uptime_s: 5 });
  if (url === "/api/task") {
    taskSeq++;
    const tid = "t" + taskSeq;
    submissions.push({ id: body.id, kind: body.kind, args: body.args || {} });
    tasksById.set(tid, {
      id: tid, state: "done", code: 0, err: "", out: taskOut(body.kind),
    });
    return reply({ task_id: tid });
  }
  if (url === "/api/rpc") {
    rpcCalls.push({ cmd: body.cmd, args: body.args || {} });
    if (body.cmd === "task.get") {
      const known = tasksById.get(body.args.task_id);
      return reply({ data: known || {
        id: body.args.task_id, state: "done", code: 0, err: "",
        out: b64("earlier output\n"),
      } });
    }
    if (body.cmd === "stager.generate") {
      return reply({ data: {
        platform: body.args.platform || "windows",
        transport: body.args.transport || "tcp",
        server: body.args.server || "",
        mode: body.args.mode || "download",
        stager: "# mock stager script\n",
      } });
    }
    if (body.cmd === "task.retry") return reply({ data: { task_id: "t-retried" } });
    if (body.cmd === "task.cancel") return reply({ data: {} });
    if (body.cmd === "artifact.list") {
      return reply({ data: { artifacts: [
        { name: "notes.txt", size: 123, sha256: "ab".repeat(32), created: "2026-01-01" },
      ] } });
    }
    return reply({ data: {} });
  }
  return reply({});
}

// --------------------------------------------------------------------- harness

let failures = 0;
let checks = 0;
function check(name, cond, extra) {
  checks++;
  if (cond) {
    console.log("  ok  " + name);
  } else {
    failures++;
    console.log("FAIL  " + name + (extra ? "  -- " + extra : ""));
  }
}

async function settle() {
  for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 5));
}

function findAll(root, pred) {
  const out = [];
  walk(root, (el) => { if (pred(el)) out.push(el); });
  return out;
}
function findButton(root, label) {
  return findAll(root, (el) => el.tagName === "BUTTON" && el.textContent.trim() === label)[0] || null;
}
function lastSubmission(kind) {
  for (let i = submissions.length - 1; i >= 0; i--) {
    if (submissions[i].kind === kind) return submissions[i];
  }
  return null;
}

async function main() {
  const htmlPath = path.join(__dirname, "index.html");
  const html = fs.readFileSync(htmlPath, "utf8");
  const blocks = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  check("page has exactly one inline script block", blocks.length === 1, "found " + blocks.length);
  if (blocks.length !== 1) return;

  const doc = new Doc();
  // The menubar is static markup in the real page; seed the one button
  // this test drives so wireWorkspace()'s [data-act] sweep finds it.
  const lootBtn = doc.createElement("button");
  lootBtn.setAttribute("data-act", "view-loot");
  lootBtn.textContent = "Loot & artifacts";
  doc.body.appendChild(lootBtn);

  const sandbox = {
    console,
    document: doc,
    localStorage: { getItem: () => "test-token", setItem() {}, removeItem() {} },
    fetch: fakeFetch,
    setTimeout, clearTimeout,
    setInterval: () => 0, clearInterval: () => {},
    atob: (s) => Buffer.from(s, "base64").toString("binary"),
    btoa: (s) => Buffer.from(s, "binary").toString("base64"),
    location: { search: "?token=test-token", href: "http://dash/" },
    navigator: {},
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);

  vm.runInContext(blocks[0][1], sandbox, { filename: "index.html<script>" });
  await settle();

  // Sessions table renders the canned agent.
  const agentsBody = doc.querySelector("#agents tbody");
  check("boot renders the sessions table", !!agentsBody && agentsBody.textContent.indexOf("lab-host") >= 0,
    agentsBody ? JSON.stringify(agentsBody.textContent.slice(0, 120)) : "no tbody");

  // Double-click the row: the beacon console opens with its tools.
  const row = agentsBody ? agentsBody.children.filter((c) => c.tagName === "TR")[0] : null;
  check("sessions table has a row to open", !!row);
  if (row) row.dispatch("dblclick");
  await settle();
  const pane = doc.getElementById("pane-beacon-agent-mock-1");
  check("double-click opens the beacon console", !!pane && pane.children.length > 0);
  const paneText = () => (pane ? pane.textContent : "");
  check("beacon console carries the session tools", paneText().indexOf("list processes") >= 0);

  // Processes: list, then the per-row suspend / kill actions.
  const listProcs = findButton(pane, "list processes");
  check("processes tool button exists", !!listProcs);
  if (listProcs) listProcs.dispatch("click");
  await settle();
  check("list processes queues a ps task", !!lastSubmission("ps"),
    "kinds seen: " + submissions.map((s) => s.kind).join(","));
  check("process rows render pid and command",
    paneText().indexOf("/bin/bash") >= 0 && paneText().indexOf("4242") >= 0);

  const suspend = findButton(pane, "suspend");
  check("process rows carry a suspend action", !!suspend);
  if (suspend) suspend.dispatch("click");
  await settle();
  const susp = lastSubmission("process.suspend");
  check("suspend queues process.suspend with the row pid",
    !!susp && susp.args.pid === 4242, susp ? JSON.stringify(susp.args) : "none");

  const kill = findButton(pane, "kill");
  check("process rows carry a kill action", !!kill);
  if (kill) kill.dispatch("click"); // confirmAct: no window.confirm in sandbox -> acts
  await settle();
  const killed = lastSubmission("proc.kill");
  check("kill queues proc.kill with the row pid (after confirm)",
    !!killed && killed.args.pid === 4242, killed ? JSON.stringify(killed.args) : "none");

  // Files: list renders the canned directory.
  const listBtn = findButton(pane, "list");
  check("files tool button exists", !!listBtn);
  if (listBtn) listBtn.dispatch("click");
  await settle();
  check("file list queues an ls task",
    !!lastSubmission("ls") || !!lastSubmission("dir"),
    "kinds seen: " + submissions.map((s) => s.kind).join(","));
  check("file rows render names", paneText().indexOf("notes.txt") >= 0);

  // Screen: one frame grabs and paints an <img>.
  const grab = findButton(pane, "grab one frame");
  check("screen tool button exists", !!grab);
  if (grab) grab.dispatch("click");
  await settle();
  check("grab one frame queues a screenshot task", !!lastSubmission("screenshot"));
  check("the frame paints as an image",
    findAll(pane, (el) => el.tagName === "IMG").length > 0);

  // Triage: the report text lands in the pane.
  const triageBtn = findButton(pane, "triage");
  check("triage button exists", !!triageBtn);
  if (triageBtn) triageBtn.dispatch("click");
  await settle();
  check("triage queues a triage task", !!lastSubmission("triage"));
  check("triage report renders", paneText().indexOf("sha256") >= 0);

  // Persistence + suggestions + remote execution sections.
  const persistBtn = findButton(pane, "persistence list");
  check("persistence tool button exists", !!persistBtn);
  if (persistBtn) persistBtn.dispatch("click");
  await settle();
  check("persistence list queues persist.list", !!lastSubmission("persist.list"));
  check("persistence report renders", paneText().indexOf("mock-persistence") >= 0);

  const suggestBtn = findButton(pane, "suggest locally");
  check("suggestions tool button exists", !!suggestBtn);
  if (suggestBtn) suggestBtn.dispatch("click");
  await settle();
  check("suggest locally queues ai.suggest", !!lastSubmission("ai.suggest"),
    "kinds seen: " + submissions.map((s) => s.kind).join(","));

  const protoSel = findAll(pane, (e) => e.tagName === "SELECT"
    && e.children.some((c) => c.value === "wmi"))[0] || null;
  check("remote execution protocol picker exists", !!protoSel);
  const targetIn = findAll(pane, (e) => e.tagName === "INPUT"
    && e.getAttribute("placeholder") === "target host")[0] || null;
  const cmdIn = findAll(pane, (e) => e.tagName === "INPUT"
    && e.getAttribute("placeholder") === "command (ldap: query)")[0] || null;
  check("remote execution inputs exist", !!targetIn && !!cmdIn);
  if (protoSel) protoSel.value = "wmi";
  if (targetIn) targetIn.value = "dc1.corp.local";
  if (cmdIn) cmdIn.value = "whoami";
  const remoteBtn = findButton(pane, "run remotely");
  check("run remotely button exists", !!remoteBtn);
  if (remoteBtn) remoteBtn.dispatch("click"); // confirmAct: no window.confirm -> acts
  await settle();
  const wmi = lastSubmission("wmi.exec");
  check("run remotely queues wmi.exec with target+command",
    !!wmi && wmi.args.target === "dc1.corp.local" && wmi.args.command === "whoami",
    wmi ? JSON.stringify(wmi.args) : "kinds seen: " + submissions.map((s) => s.kind).join(","));
  check("remote result renders", paneText().indexOf("wmi on dc1.corp.local") >= 0);

  // Loot: the View menu entry lists the store.
  lootBtn.dispatch("click");
  await settle();
  const lootTable = doc.getElementById("lootTable");
  check("loot pane lists the store's artifacts",
    lootTable.textContent.indexOf("notes.txt") >= 0,
    JSON.stringify(lootTable.textContent.slice(0, 120)));
  check("loot status counts the artifacts",
    doc.getElementById("lootState").textContent.indexOf("1 artifacts") >= 0,
    doc.getElementById("lootState").textContent);
  // Bulk loot actions: tick the artifact, download and remove in bulk.
  const lootBox = findAll(doc.body, (el) =>
    el.tagName === "INPUT" && el.type === "checkbox" && el.getAttribute("data-loot") === "notes.txt")[0] || null;
  check("loot rows carry selection checkboxes", !!lootBox);
  const bulkDlBtn = doc.getElementById("lootDlSel");
  check("bulk download button is wired",
    !!(bulkDlBtn._listeners.click && bulkDlBtn._listeners.click.length));
  if (lootBox) lootBox.checked = true;
  const dlMark = rpcCalls.length;
  if (bulkDlBtn) bulkDlBtn.dispatch("click");
  await settle();
  const bulkDlCall = rpcCalls.slice(dlMark).filter((c) => c.cmd === "artifact.get")[0] || null;
  check("bulk download queues artifact.get for the selected artifact",
    !!bulkDlCall && bulkDlCall.args.name === "notes.txt", JSON.stringify(bulkDlCall));


  const bulkVfBtn = doc.getElementById("lootVfSel");
  check("bulk verify button is wired",
    !!(bulkVfBtn._listeners.click && bulkVfBtn._listeners.click.length));
  const vfMark = rpcCalls.length;
  if (bulkVfBtn) bulkVfBtn.dispatch("click");
  await settle();
  const bulkVfCall = rpcCalls.slice(vfMark).filter((c) => c.cmd === "artifact.verify")[0] || null;
  check("bulk verify queues artifact.verify for the selected artifact",
    !!bulkVfCall && bulkVfCall.args.name === "notes.txt", JSON.stringify(bulkVfCall));


  const bulkPsBtn = doc.getElementById("lootPsSel");
  check("bulk push button is wired",
    !!(bulkPsBtn._listeners.click && bulkPsBtn._listeners.click.length));
  bulkPsBtn.dispatch("click");
  await settle();
  const pushThemBtn = findButton(doc.body, "push them");
  check("bulk push opens a push panel for the selection", !!pushThemBtn);
  const pushSelEl = findAll(doc.getElementById("lootPrev"), (el) => el.tagName === "SELECT")[0] || null;
  if (pushSelEl) pushSelEl.value = "agent-mock-1";
  const pushMark = rpcCalls.length;
  if (pushThemBtn) pushThemBtn.dispatch("click");
  await settle();
  const bulkPsCall = rpcCalls.slice(pushMark).filter((c) => c.cmd === "artifact.push")[0] || null;
  check("bulk push queues artifact.push for the selected artifact",
    !!bulkPsCall && bulkPsCall.args.name === "notes.txt" && bulkPsCall.args.agent === "agent-mock-1",
    JSON.stringify(bulkPsCall));

  const lootBox2 = findAll(doc.body, (el) =>
    el.tagName === "INPUT" && el.type === "checkbox" && el.getAttribute("data-loot") === "notes.txt")[0] || null;
  if (lootBox2) lootBox2.checked = true;
  const bulkRmBtn = doc.getElementById("lootRmSel");
  check("bulk remove button is wired",
    !!(bulkRmBtn._listeners.click && bulkRmBtn._listeners.click.length));
  const rmMark = rpcCalls.length;
  if (bulkRmBtn) bulkRmBtn.dispatch("click"); // confirmAct passes in the sandbox
  await settle();
  const bulkRmCall = rpcCalls.slice(rmMark).filter((c) => c.cmd === "artifact.remove")[0] || null;
  check("bulk remove queues artifact.remove for the selected artifact",
    !!bulkRmCall && bulkRmCall.args.name === "notes.txt", JSON.stringify(bulkRmCall));


  // Tasks pane row actions (boot already rendered two canned tasks).
  const retryBtn = findButton(doc.body, "retry");
  check("failed task row carries a retry action", !!retryBtn);
  if (retryBtn) retryBtn.dispatch("click");
  await settle();
  const retryCall = rpcCalls.filter((c) => c.cmd === "task.retry")[0] || null;
  check("retry queues task.retry for the failed task",
    !!retryCall && retryCall.args.task_id === "t-old1", JSON.stringify(retryCall));

  const resultBtn = findButton(doc.body, "result");
  check("task rows carry a result action", !!resultBtn);
  if (resultBtn) resultBtn.dispatch("click");
  await settle();
  check("result shows the earlier output",
    doc.getElementById("taskOut").textContent.indexOf("earlier output") >= 0,
    doc.getElementById("taskOut").textContent.slice(0, 80));

  const cancelBtn = findButton(doc.body, "cancel");
  check("pending task row carries a cancel action", !!cancelBtn);
  if (cancelBtn) cancelBtn.dispatch("click"); // confirmAct passes in the sandbox
  await settle();
  const cancelCall = rpcCalls.filter((c) => c.cmd === "task.cancel")[0] || null;
  check("cancel queues task.cancel for the pending task",
    !!cancelCall && cancelCall.args.task_id === "t-old2", JSON.stringify(cancelCall));
  // Bulk task actions: tick the pending row, cancel in bulk; tick the
  // failed row, retry in bulk.
  const taskBoxFor = (id) => findAll(doc.body, (el) =>
    el.tagName === "INPUT" && el.type === "checkbox" && el.getAttribute("data-task") === id)[0] || null;
  const pendBox = taskBoxFor("t-old2");
  const failBox = taskBoxFor("t-old1");
  check("actionable task rows carry selection checkboxes", !!pendBox && !!failBox);
  const bulkCancelBtn = doc.getElementById("taskCancelSel");
  check("bulk cancel button is wired",
    !!(bulkCancelBtn._listeners.click && bulkCancelBtn._listeners.click.length));
  if (pendBox) pendBox.checked = true;
  const bulkMark1 = rpcCalls.length;
  if (bulkCancelBtn) bulkCancelBtn.dispatch("click");
  await settle();
  const bulkCancelCall = rpcCalls.slice(bulkMark1).filter((c) => c.cmd === "task.cancel")[0] || null;
  check("bulk cancel queues task.cancel for the selected pending task",
    !!bulkCancelCall && bulkCancelCall.args.task_id === "t-old2", JSON.stringify(bulkCancelCall));

  const failBox2 = taskBoxFor("t-old1");
  const bulkRetryBtn = doc.getElementById("taskRetrySel");
  check("bulk retry button is wired",
    !!(bulkRetryBtn._listeners.click && bulkRetryBtn._listeners.click.length));
  if (failBox2) failBox2.checked = true;
  const bulkMark2 = rpcCalls.length;
  if (bulkRetryBtn) bulkRetryBtn.dispatch("click");
  await settle();
  const bulkRetryCall = rpcCalls.slice(bulkMark2).filter((c) => c.cmd === "task.retry")[0] || null;
  check("bulk retry queues task.retry for the selected failed task",
    !!bulkRetryCall && bulkRetryCall.args.task_id === "t-old1", JSON.stringify(bulkRetryCall));
  // State filter narrows the rendered list, then back to all.
  const taskFilter = doc.getElementById("taskStateFilter");
  taskFilter.value = "failed";
  taskFilter.dispatch("change");
  await settle();
  const filteredText = (doc.querySelector("#tasks tbody") || { textContent: "" }).textContent;
  check("state filter narrows the task list to failed only",
    filteredText.indexOf("t-old1") >= 0 && filteredText.indexOf("t-old2") < 0,
    filteredText.slice(0, 120));
  taskFilter.value = "all";
  taskFilter.dispatch("change");
  await settle();
  // Claim/release row actions (parity with the console task rows).
  const claimBtn = findButton(doc.body, "claim");
  check("pending task row carries a claim action", !!claimBtn);
  const claimMark = rpcCalls.length;
  if (claimBtn) claimBtn.dispatch("click");
  await settle();
  const claimCall = rpcCalls.slice(claimMark).filter((c) => c.cmd === "task.claim")[0] || null;
  check("claim queues task.claim for the pending task",
    !!claimCall && claimCall.args.task_id === "t-old2", JSON.stringify(claimCall));

  const releaseBtn = findButton(doc.body, "release");
  check("claimed task row carries a release action", !!releaseBtn);
  const releaseMark = rpcCalls.length;
  if (releaseBtn) releaseBtn.dispatch("click");
  await settle();
  const releaseCall = rpcCalls.slice(releaseMark).filter((c) => c.cmd === "task.release")[0] || null;
  check("release queues task.release for the claimed task",
    !!releaseCall && releaseCall.args.task_id === "t-old3", JSON.stringify(releaseCall));

  // Bulk claim/release over the selected rows.
  const bulkClaimBtn = doc.getElementById("taskClaimSel");
  check("bulk claim button is wired",
    !!(bulkClaimBtn._listeners.click && bulkClaimBtn._listeners.click.length));
  const claimBox = taskBoxFor("t-old2");
  if (claimBox) claimBox.checked = true;
  const bClaimMark = rpcCalls.length;
  bulkClaimBtn.dispatch("click");
  await settle();
  const bClaimCall = rpcCalls.slice(bClaimMark).filter((c) => c.cmd === "task.claim")[0] || null;
  check("bulk claim queues task.claim for the selected pending task",
    !!bClaimCall && bClaimCall.args.task_id === "t-old2", JSON.stringify(bClaimCall));

  const bulkReleaseBtn = doc.getElementById("taskReleaseSel");
  check("bulk release button is wired",
    !!(bulkReleaseBtn._listeners.click && bulkReleaseBtn._listeners.click.length));
  const relBox = taskBoxFor("t-old3");
  if (relBox) relBox.checked = true;
  const bRelMark = rpcCalls.length;
  bulkReleaseBtn.dispatch("click");
  await settle();
  const bRelCall = rpcCalls.slice(bRelMark).filter((c) => c.cmd === "task.release")[0] || null;
  check("bulk release queues task.release for the selected claimed task",
    !!bRelCall && bRelCall.args.task_id === "t-old3", JSON.stringify(bRelCall));
  // Agent filter: narrow to the other agent's task, then back to all.
  const taskAgentFilterEl = doc.getElementById("taskAgentFilter");
  taskAgentFilterEl.value = "agent-other";
  taskAgentFilterEl.dispatch("change");
  await settle();
  const agentFilteredText = (doc.querySelector("#tasks tbody") || { textContent: "" }).textContent;
  check("agent filter narrows the task list to that agent only",
    agentFilteredText.indexOf("t-old4") >= 0 && agentFilteredText.indexOf("t-old1") < 0
      && agentFilteredText.indexOf("t-old2") < 0,
    agentFilteredText.slice(0, 120));
  taskAgentFilterEl.value = "all";
  taskAgentFilterEl.dispatch("change");
  await settle();
  // Filter-aware CSV export: under the failed filter the file carries
  // t-old1 only. The sandbox fakes Blob/URL so the real downloadText runs.
  const taskExportBtn = doc.getElementById("taskExportBtn");
  check("export filtered csv button is wired",
    !!(taskExportBtn._listeners.click && taskExportBtn._listeners.click.length));
  taskFilter.value = "failed";
  taskFilter.dispatch("change");
  await settle();
  const capturedBlobs = [];
  sandbox.Blob = Blob;
  sandbox.URL = {
    createObjectURL: (b) => { capturedBlobs.push(b); return URL.createObjectURL(b); },
    revokeObjectURL: () => {}
  };
  taskExportBtn.dispatch("click");
  await settle();
  const csvText2 = capturedBlobs.length ? await capturedBlobs[capturedBlobs.length - 1].text() : "";
  check("export carries the failed task only under the failed filter",
    csvText2.indexOf("t-old1") >= 0 && csvText2.indexOf("t-old2") < 0, csvText2.slice(0, 120));
  check("export downloads as umbra-tasks.csv",
    findAll(doc.body, (el) => el.tagName === "A" && el.getAttribute("download") === "umbra-tasks.csv").length > 0);
  taskFilter.value = "all";
  taskFilter.dispatch("change");
  await settle();






  // Persistence install/remove from the beacon console.
  const installBtn = findButton(pane, "install persistence");
  check("install persistence button exists", !!installBtn);
  if (installBtn) installBtn.dispatch("click");
  await settle();
  const inst = lastSubmission("persist");
  check("install queues persist with method auto",
    !!inst && inst.args.method === "auto", inst ? JSON.stringify(inst.args) : "none");
  check("install report renders", paneText().indexOf("installed") >= 0);

  const removeBtn = findButton(pane, "remove persistence");
  check("remove persistence button exists", !!removeBtn);
  if (removeBtn) removeBtn.dispatch("click");
  await settle();
  check("remove queues unpersist", !!lastSubmission("unpersist"));

  // Evasion & hygiene section.
  const postureBtn = findButton(pane, "posture report");
  check("posture report button exists", !!postureBtn);
  if (postureBtn) postureBtn.dispatch("click");
  await settle();
  check("posture report queues evade.report", !!lastSubmission("evade.report"));
  check("posture report renders", paneText().indexOf("(mock)") >= 0);

  const shapeSel2 = findAll(pane, (e) => e.tagName === "SELECT"
    && e.children.some((c) => c.value === "random"))[0] || null;
  check("shaping picker exists", !!shapeSel2);
  if (shapeSel2) shapeSel2.value = "random";
  const shapeBtn = findButton(pane, "apply shaping");
  check("apply shaping button exists", !!shapeBtn);
  if (shapeBtn) shapeBtn.dispatch("click");
  await settle();
  const shaped = lastSubmission("evade.shape");
  check("apply shaping queues evade.shape with the mode",
    !!shaped && shaped.args.mode === "random", shaped ? JSON.stringify(shaped.args) : "none");

  const surveyBtn = findButton(pane, "wipe survey");
  check("wipe survey button exists", !!surveyBtn);
  if (surveyBtn) surveyBtn.dispatch("click");
  await settle();
  check("wipe survey queues wipe.survey", !!lastSubmission("wipe.survey"));
  check("wipe survey renders", paneText().indexOf("3 traces present") >= 0);

  // Pivot section: join the VPN, then dial a peer.
  const joinVpn = findButton(pane, "join vpn");
  check("join vpn button exists", !!joinVpn);
  if (joinVpn) joinVpn.dispatch("click");
  await settle();
  check("join vpn queues vpn (start by default)", !!lastSubmission("vpn"),
    "kinds seen: " + submissions.map((s) => s.kind).join(","));

  const peerHost = findAll(pane, (e) => e.tagName === "INPUT"
    && e.getAttribute("placeholder") === "peer host")[0] || null;
  const peerPort = findAll(pane, (e) => e.tagName === "INPUT"
    && e.getAttribute("placeholder") === "peer port")[0] || null;
  check("peer inputs exist", !!peerHost && !!peerPort);
  if (peerHost) peerHost.value = "10.0.0.9";
  if (peerPort) peerPort.value = "51820";
  const connectBtn = findButton(pane, "p2p connect");
  check("p2p connect button exists", !!connectBtn);
  if (connectBtn) connectBtn.dispatch("click"); // confirmAct passes in the sandbox
  await settle();
  const dialed = lastSubmission("p2p");
  check("p2p connect queues p2p connect with host+port",
    !!dialed && dialed.args.action === "connect" && dialed.args.host === "10.0.0.9" && dialed.args.port === 51820,
    dialed ? JSON.stringify(dialed.args) : "none");

  // Process token row action (Windows only on a real beacon).
  const tokenBtn = findButton(pane, "token");
  check("process rows carry a token action", !!tokenBtn);
  if (tokenBtn) tokenBtn.dispatch("click"); // confirmAct passes in the sandbox
  await settle();
  const tok = lastSubmission("process.token");
  check("token queues process.token with the row pid",
    !!tok && tok.args.pid === 4242, tok ? JSON.stringify(tok.args) : "none");
  check("token report renders", paneText().indexOf("stolen") >= 0);

  // Stager generator in the RPC pane.
  const genBtn = findButton(doc.body, "generate stager");
  check("generate stager button exists", !!genBtn);
  const platSel = findAll(doc.body, (e) => e.tagName === "SELECT"
    && e.children.some((c) => c.value === "windows"))[0] || null;
  const transSel = findAll(doc.body, (e) => e.tagName === "SELECT"
    && e.children.some((c) => c.value === "http"))[0] || null;
  check("stager platform/transport pickers exist", !!platSel && !!transSel);
  if (platSel) platSel.value = "windows";
  if (transSel) transSel.value = "http";
  const stagerServer = findAll(doc.body, (e) => e.tagName === "INPUT"
    && e.getAttribute("placeholder") === "listener host:port (blank = server default)")[0] || null;
  check("stager server input exists", !!stagerServer);
  if (stagerServer) stagerServer.value = "203.0.113.7:8443";
  if (genBtn) genBtn.dispatch("click");
  await settle();
  const gen = rpcCalls.filter((c) => c.cmd === "stager.generate")[0] || null;
  check("generate queues stager.generate with platform+transport+server",
    !!gen && gen.args.platform === "windows" && gen.args.transport === "http"
      && gen.args.server === "203.0.113.7:8443",
    JSON.stringify(gen));
  check("the rendered script shows",
    doc.getElementById("stagerOut").textContent.indexOf("mock stager script") >= 0,
    doc.getElementById("stagerOut").textContent.slice(0, 80));
  // Deploy panel: store a beacon file, the stager flips to store mode.
  const deployBtn = findButton(doc.body, "store beacon");
  check("deploy panel carries a store beacon action", !!deployBtn);
  const deployRow = deployBtn ? deployBtn.parentNode : null;
  const deployInEl = deployRow ? findAll(deployRow, (e) =>
    e.tagName === "INPUT" && e.getAttribute("type") === "file")[0] || null : null;
  check("deploy panel carries a beacon file input", !!deployInEl);
  sandbox.FileReader = class {
    readAsArrayBuffer(f) { this.result = f._buf; if (this.onload) this.onload(); }
  };
  if (deployInEl) {
    deployInEl.files = [{ name: "beacon.bin", _buf: new Uint8Array([9, 8, 7, 6, 5]).buffer }];
  }
  const deployMark = rpcCalls.length;
  if (deployBtn) deployBtn.dispatch("click");
  await settle();
  const putCall2 = rpcCalls.slice(deployMark).filter((c) => c.cmd === "artifact.put")[0] || null;
  check("store beacon queues a chunked artifact.put for the file",
    !!putCall2 && putCall2.args.name === "beacon.bin" && putCall2.args.eof === true,
    JSON.stringify(putCall2));
  const modeSelEl = findAll(doc.body, (e) => e.tagName === "SELECT"
    && e.children.some((c) => c.value === "store"))[0] || null;
  check("storing flips the stager mode to store", !!modeSelEl && modeSelEl.value === "store");
  const storeInEl = findAll(doc.body, (e) => e.tagName === "INPUT"
    && e.getAttribute("placeholder") === "store name of the beacon")[0] || null;
  check("storing fills the stager store name",
    !!storeInEl && storeInEl.value === "beacon.bin", storeInEl ? storeInEl.value : "none");


  // Tokens section: list, then become a row's user.
  const listTokens = findButton(pane, "list tokens");
  check("list tokens button exists", !!listTokens);
  if (listTokens) listTokens.dispatch("click");
  await settle();
  const listed = lastSubmission("token");
  check("list tokens queues token{mode:list}",
    !!listed && listed.args.mode === "list", listed ? JSON.stringify(listed.args) : "none");
  check("token rows render the account", paneText().indexOf("explorer.exe") >= 0);
  const becomeBtn = findButton(pane, "become");
  check("token rows carry a become action", !!becomeBtn);
  if (becomeBtn) becomeBtn.dispatch("click"); // confirmAct passes in the sandbox
  await settle();
  const became = submissions.filter((s) => s.kind === "token" && s.args.mode === "become")[0] || null;
  check("become queues token{mode:become,pid}",
    !!became && became.args.pid === 1180, JSON.stringify(became));

  // Files: preview a file, then save the preview to loot.
  const notesBtn = findAll(pane, (e) => e.tagName === "BUTTON"
    && e.textContent.indexOf("notes.txt") >= 0)[0] || null;
  check("file row button exists", !!notesBtn);
  if (notesBtn) notesBtn.dispatch("click");
  await settle();
  check("file click queues a cat task", !!lastSubmission("cat"),
    "kinds seen: " + submissions.map((s) => s.kind).join(","));
  const savePrev = findButton(pane, "save preview to loot");
  check("preview carries a save-to-loot action", !!savePrev);
  if (savePrev) savePrev.dispatch("click");
  await settle();
  const putCall = rpcCalls.filter((c) => c.cmd === "artifact.put")[0] || null;
  check("save preview queues artifact.put", !!putCall, JSON.stringify(putCall));

  console.log(failures === 0
    ? "DASH SMOKE PASS (" + checks + " checks, " + submissions.length + " tasks queued)"
    : "DASH SMOKE FAIL (" + failures + "/" + checks + " checks failed)");
  process.exitCode = failures === 0 ? 0 : 1;
}

main().catch((err) => {
  console.error("DASH SMOKE ERROR", err && err.stack || err);
  process.exitCode = 2;
});
