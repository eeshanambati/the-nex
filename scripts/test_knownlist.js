#!/usr/bin/env node
// sprint F3: honest known-threats labels. Tests for ui/knownlist.js and the places that use it:
// an empty known-malware list is never shown or counted as working protection.
// Run: node scripts/test_knownlist.js
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const K = require(path.join(__dirname, "..", "ui", "knownlist.js"));
const S = require(path.join(__dirname, "..", "ui", "setup.js"));

const ROOT = path.join(__dirname, "..");
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");
const on = { known_bad_enabled: true, zip_bomb_enabled: true, bin_ai_enabled: true, process_guard_enabled: true, canary_enabled: true };

// Clean machine as shipped: switch on, no list. Not active, with the plain reason and what to do.
let r = K.describe({ toggles: on, known_bad: { loaded: false, entries: 0, created: null } });
assert.strictEqual(r.active, false);
assert.strictEqual(r.label, "Not active yet: no threat list installed");
assert.strictEqual(r.reason, "The Nex has no list of known threats yet, so this check has nothing to compare with.");
assert.match(r.todo, /signed threat list/);
assert.strictEqual(K.working({ toggles: on, known_bad: { loaded: false, entries: 0 } }), false);

// A list installed: active automatically, with the count and the date.
r = K.describe({ known_bad: { loaded: true, entries: 21, created: "2026-11-24T00:00:00+00:00" } });
assert.deepStrictEqual([r.active, r.entries, r.date], [true, 21, "2026-11-24"]);
assert.strictEqual(r.label, "Active: 21 known threats, list of 2026-11-24");
assert.strictEqual(K.describe({ known_bad: { loaded: true, entries: 1 } }).label, "Active: 1 known threat");
assert.strictEqual(K.working({ toggles: on, known_bad: { loaded: true, entries: 21 } }), true);
// Switched off: never working, even with a list.
assert.strictEqual(K.working({ toggles: { ...on, known_bad_enabled: false }, known_bad: { loaded: true, entries: 21 } }), false);

// Malformed or missing input: never active, never throws.
for (const d of [undefined, null, {}, [], "x", 7, { known_bad: null }, { known_bad: [] }, { known_bad: "loaded" },
  { known_bad: { loaded: "true", entries: 5 } }, { known_bad: { loaded: 1, entries: 5 } }, { known_bad: { loaded: true } },
  { known_bad: { loaded: true, entries: "5" } }, { known_bad: { loaded: true, entries: -3 } }, { known_bad: { loaded: true, entries: 1.5 } },
  { known_bad: { loaded: true, entries: NaN } }, { known_bad: { loaded: true, entries: Infinity } }]) {
  assert.strictEqual(K.describe(d).active, false, JSON.stringify(d));
  assert.strictEqual(K.describe(d).label, K.NOT_ACTIVE, JSON.stringify(d));
  assert.strictEqual(K.working(d), false, JSON.stringify(d));
}
// A date that is not a date is left out rather than shown.
assert.strictEqual(K.describe({ known_bad: { loaded: true, entries: 3, created: "<b>soon</b>" } }).label, "Active: 3 known threats");
assert.strictEqual(K.describe({ known_bad: { loaded: true, entries: 3, created: 1795000000 } }).date, "");

// Huge input: a very large list and a very long date string stay one short line, quickly.
const t0 = Date.now();
r = K.describe({ known_bad: { loaded: true, entries: 9007199254740991, created: "2026-11-24" + "x".repeat(5_000_000) } });
assert.strictEqual(r.label, "Active: 9,007,199,254,740,991 known threats, list of 2026-11-24");
for (let i = 0; i < 100000; i++) K.describe({ toggles: on, known_bad: { loaded: i % 2 === 0, entries: i } });
assert.ok(Date.now() - t0 < 2000, "describe stays fast");

// A normal user cannot make the check count by flipping text in the state: only a real boolean
// switch and a list the service reports count.
assert.strictEqual(K.working({ toggles: { ...on, known_bad_enabled: "true" }, known_bad: { loaded: true, entries: 5 } }), false);
assert.strictEqual(K.working({ toggles: on, known_bad: { loaded: false, entries: 5 } }), false);

// The setup checklist uses the same words and never counts the list toward "all set".
let m = S.checklist({
  platform: "windows", daemon: { online: true }, service_installed: true, dry_run: false, model_loaded: true,
  toggles: on, known_bad: { loaded: false, entries: 0 }, canaries: [{}, {}], canaries_intact: 2,
});
const list = m.rows.find((row) => row.id === "list");
assert.strictEqual(list.state, "info");
assert.strictEqual(list.pill, "Not active yet");
assert.ok(list.text.startsWith(`${K.NOT_ACTIVE}. ${K.REASON} ${K.TODO}`), list.text);

// Loaded the browser way (no `module`, globals on `self`, in index.html's order): setup.js finds
// NexKnownList and uses the same words.
{
  const vm = require("vm");
  const page = { console };
  page.self = page;
  vm.createContext(page);
  for (const file of ["ui/knownlist.js", "ui/setup.js"]) vm.runInContext(read(file), page, { filename: file });
  assert.strictEqual(typeof page.NexKnownList.describe, "function");
  const browserRow = page.NexSetup.checklist({ daemon: { online: true }, toggles: on, known_bad: { loaded: false, entries: 0 } }).rows.find((row) => row.id === "list");
  assert.strictEqual(browserRow.pill, "Not active yet");
  assert.strictEqual(page.NexKnownList.working({ toggles: on, known_bad: { loaded: true, entries: 2 } }), true);
}

// The page code: Home's dial, the Protection card, the status list and the assistant all use the
// honest wording (static checks: app.js needs a window to run).
const app = read("ui/app.js");
assert.match(app, /function workingChecks[\s\S]{0,400}NexKnownList\.working\(d\)/, "the dial counts the list only when it works");
assert.match(app, /known_bad: knownListLabel\(d\)/, "Home tile shows the honest label");
assert.match(app, /renderKnownListNote\(d\)/, "Protection card shows the reason");
assert.match(app, /Known threats check: not active yet \(no threat list installed\)/);
assert.ok(!/No list installed yet|no list of known malware installed/.test(app), "old wording is gone");
const html = read("ui/index.html");
const at = (name) => html.indexOf(`<script src="${name}"></script>`);
assert.ok(at("knownlist.js") > 0 && at("knownlist.js") < at("setup.js") && at("setup.js") < at("app.js"), "knownlist.js loads before setup.js and app.js");
assert.match(read("ui/filecheck.js"), /not active yet: no threat list installed/);
const assistant = read("crates/the-nex-gui/src/assistant.rs");
assert.match(assistant, /not active yet[^"]*no threat list installed/i, "the assistant knows the check is not active without a list");
const menubar = read("crates/the-nex-gui/src/menubar.rs");
assert.match(menubar, /t\.known_bad_enabled && state\.known_bad\.loaded/, "the Mac menu bar counts the list only when loaded");

console.log("test_knownlist: all passed");
