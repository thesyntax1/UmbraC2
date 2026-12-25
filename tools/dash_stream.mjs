#!/usr/bin/env node
// The live stream, from the page's side.
//
// `dash_smoke.mjs` proves the *fallback*: a browser with no EventSource gets
// the page it always had, one pass over the panels and a timer.  This script
// proves the other half -- that when the stream is there, the page uses it:
// no timer, and a single event refreshes the panels that event made stale
// instead of all twenty-two.
//
// That is the whole point of the change and it cannot be proven in Go: it is
// a property of the JavaScript.  A regression here does not break the page,
// it turns it back into the polling it was supposed to replace -- which is
// exactly the kind of regression nothing notices.
//
//   node tools/dash_stream.mjs            (no dependency beyond Node)
//
// It loads the page's own script into a small DOM stand-in and a fake
// EventSource.  No jsdom: the script needs six methods of `document` and the
// test would rather hold that list than depend on a browser engine.

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const page = readFileSync(join(root, "server", "internal", "dash", "index.html"), "utf8");
const script = page.match(/<script>([\s\S]*?)<\/script>/);
if (!script) {
  console.log("FAILED:\n  - the page has no script");
  process.exit(1);
}
const js = script[1];

const failures = [];
const check = (ok, message) => {
  if (!ok) failures.push(message);
};

// ---------------------------------------------------------------------------
// The smallest DOM the page runs on
// ---------------------------------------------------------------------------

const node = (tag) => ({
  tag,
  children: [],
  // Every real element carries a style object; the page sets
  // style.display when it switches panes, before anything is measured.
  style: {},
  textContent: "",
  className: "",
  value: "",
  innerHTML: "",
  firstChild: null,
  lastChild: null,
  childNodes: [],
  appendChild(child) {
    this.children.push(child);
    return child;
  },
  insertBefore(child) {
    this.children.unshift(child);
    return child;
  },
  removeChild() {},
  addEventListener() {},
  setAttribute() {},
  insertRow() {
    return node("tr");
  },
  insertCell() {
    return node("td");
  },
  querySelector() {
    return null;
  },
  querySelectorAll() {
    return [];
  },
});

const document = {
  getElementById: () => node("div"),
  querySelector: () => node("table"),
  createElement: (tag) => node(tag),
  createTextNode: () => ({ text: true }),
  body: node("body"),
};

// ---------------------------------------------------------------------------
// A fake EventSource that records what the page asks of it
// ---------------------------------------------------------------------------

const streams = [];

class FakeEventSource {
  constructor(url) {
    this.url = url;
    this.readyState = 1;
    this.listeners = {};
    streams.push(this);
    setTimeout(() => this.onopen && this.onopen(), 5);
  }
  addEventListener(name, fn) {
    (this.listeners[name] = this.listeners[name] || []).push(fn);
  }
  close() {
    this.readyState = 2;
    this.closed = true;
  }
  // The server sends every frame as the default type, so this delivers to
  // onmessage -- and to a named listener too, so a regression that starts
  // naming frames again is visible rather than silently passing.
  emit(name, payload) {
    const ev = { data: JSON.stringify(payload) };
    if (this.onmessage) this.onmessage(ev);
    (this.listeners[name] || []).forEach((fn) => fn(ev));
  }
}

// ---------------------------------------------------------------------------
// The page, with fetch recorded and timers counted
// ---------------------------------------------------------------------------

const calls = [];
let timers = 0;

const sandbox = {
  window: { console, EventSource: FakeEventSource, prompt: () => "" },
  document,
  localStorage: { getItem: () => "stream-token", setItem() {} },
  EventSource: FakeEventSource,
  fetch: (path) => {
    calls.push(String(path).split("?")[0]);
    return Promise.resolve({
      ok: true,
      status: 200,
      statusText: "OK",
      json: () => Promise.resolve({}),
    });
  },
  setInterval: () => {
    timers += 1;
    return timers;
  },
  clearInterval: () => {},
  setTimeout,
  clearTimeout,
  Promise,
  Date,
  Math,
  JSON,
  parseInt,
  String,
  Object,
  encodeURIComponent,
  isNaN,
};

const run = new Function(
  ...Object.keys(sandbox),
  js.slice(js.indexOf("(function () {"))
);

try {
  run(...Object.values(sandbox));
} catch (err) {
  console.log("FAILED:\n  - the page threw before it could be measured: " + err.message);
  process.exit(1);
}

// The first pass is a promise chain over twenty-two endpoints; give it room.
const settle = (ms) => new Promise((done) => setTimeout(done, ms));

await settle(1200);

// ---------------------------------------------------------------------------
// The assertions
// ---------------------------------------------------------------------------

check(streams.length === 1, "the page did not open an event stream");
const stream = streams[0];
if (stream) {
  check(
    stream.url.startsWith("/api/stream?after="),
    "the stream does not start from the last event the page saw: " + stream.url
  );
  check(/[?&]token=/.test(stream.url), "the stream carries no token");
}

check(timers === 0, "the page started a polling timer although the stream is up");

const beforeEvent = calls.length;
stream.emit("task", { seq: 7, kind: "task.queued", agent_id: "web-01" });
await settle(400);

const onEvent = calls.slice(beforeEvent);
check(
  onEvent.includes("/api/tasks"),
  "a task event did not refresh the task list: " + onEvent.join(" ")
);
check(
  onEvent.includes("/api/queue"),
  "a task event did not refresh the queue: " + onEvent.join(" ")
);
check(
  !onEvent.includes("/api/persistence") && !onEvent.includes("/api/credentials"),
  "a task event refreshed panels it has nothing to do with: " + onEvent.join(" ")
);

// A burst is one refresh, not one per event: a batch of a hundred results
// must not become a hundred passes over the panels.
const beforeBurst = calls.length;
for (let i = 0; i < 25; i++) {
  stream.emit("result", { seq: 100 + i, kind: "result", task_id: "t-" + i });
}
await settle(400);
const burst = calls.slice(beforeBurst);
check(
  burst.filter((p) => p === "/api/tasks").length === 1,
  "twenty-five events caused " +
    burst.filter((p) => p === "/api/tasks").length +
    " refreshes of the task list, want one"
);

// A kind the page has never heard of still refreshes something.  An event the
// page ignores is an event the operator never sees.
const beforeUnknown = calls.length;
stream.emit("something-new", { seq: 900, kind: "something-new" });
await settle(400);
check(
  calls.length > beforeUnknown,
  "an event kind the page does not know refreshed nothing"
);

// The page listens with onmessage and with no named listener for a kind it
// does not know: a frame that arrived named would be dropped.  The server
// sends every frame as the default type, and this is the assertion that the
// page has not quietly started depending on a name.
const unknownStreams = streams.filter((s2) => Object.keys(s2.listeners).length > 0);
const named = unknownStreams[0]
  ? Object.keys(unknownStreams[0].listeners).filter((n) => n !== "message")
  : [];
check(
  named.length === 0,
  "the page listens for named events (" + named.join(", ") + "); a kind it " +
    "has no listener for would be dropped by the browser"
);

// And the fallback is still there: a stream that fails twice hands back to the
// timer instead of leaving the page silent.
if (stream.onerror) {
  stream.onerror({});
  stream.onerror({});
  check(timers > 0, "a failed stream did not fall back to polling");
} else {
  check(false, "the page does not handle a stream failure");
}

if (failures.length) {
  console.log("FAILED:");
  failures.forEach((f) => console.log("  - " + f));
  process.exit(1);
}
console.log("ok: the stream replaces the timer, refreshes what it invalidates, and falls back");
