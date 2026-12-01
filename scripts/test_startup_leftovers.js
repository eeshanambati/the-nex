#!/usr/bin/env node
// sprint F14: tests for the leftovers wording in ui/startup_leftovers.js.
// Run: node scripts/test_startup_leftovers.js
"use strict";
const assert = require("assert");
const path = require("path");
const L = require(path.join(__dirname, "..", "ui", "startup_leftovers.js"));

// Switch off, or no remembered list yet: says how to turn it on, lists nothing.
for (const r of [undefined, {}, { ready: false, entries: [{ name: "x" }] }, { ready: "yes" }, 5, "text"]) {
  const v = L.describe(r);
  assert.deepStrictEqual(v.lines, []);
  assert.match(v.note, /Turn on Startup change alerts/);
}
// The command failed.
assert.match(L.describe(null).note, /Could not look/);

// Clean: nothing mentions the file.
const clean = L.describe({ ready: true, entries: [] });
assert.deepStrictEqual(clean.lines, []);
assert.match(clean.note, /Nothing in the startup places/);
assert.match(clean.note, /not checked yet/);

// Bad example: one leftover, shown in plain words, "turn off" honestly not active yet.
const one = L.describe({ ready: true, entries: [{ name: "Updater", place: "a Run entry in the registry", command: "C:\\Users\\Kid\\upd.exe --silent", location: "HKCU\\...\\Run" }] });
assert.strictEqual(one.lines.length, 1);
assert.match(one.lines[0], /^Updater \(a Run entry in the registry\): runs C:\\Users\\Kid\\upd\.exe --silent\. Set up in HKCU/);
assert.match(one.note, /not active yet/);
assert.match(one.note, /Nothing was changed/);

// Malformed entries are skipped, not shown as "undefined".
const odd = L.describe({ ready: true, entries: [null, 3, "x", { name: null, place: "p", command: "c", location: "l" }] });
assert.strictEqual(odd.lines.length, 1);
assert.ok(!odd.lines[0].includes("undefined") && odd.lines[0].startsWith("Unnamed"));
assert.match(L.describe({ ready: true, entries: "nope" }).note, /Nothing in the startup places/);

// Huge: bounded list and bounded text.
const many = Array.from({ length: 5000 }, (_, i) => ({ name: `n${i}`, place: "p", command: "x".repeat(100000), location: "l" }));
const big = L.describe({ ready: true, entries: many });
assert.strictEqual(big.lines.length, L.MAX_SHOWN + 1);
assert.match(big.lines[L.MAX_SHOWN], /and 4980 more/);
assert.ok(big.lines.every((line) => line.length < 1500));

console.log("startup_leftovers: all tests passed");
