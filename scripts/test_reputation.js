#!/usr/bin/env node
// sprint F16: tests for ui/reputation.js (Online file check). Off by default, "Not active yet" and
// impossible to switch on with no server, plain consent wording, and only dropped files looked up.
// Run: node scripts/test_reputation.js  (exit 1 on failure)
"use strict";
const assert = require("assert");
const path = require("path");
const R = require(path.join(__dirname, "..", "ui", "reputation.js"));

// No server set up (the shipped state): not active, cannot be switched, even if "on" is claimed.
for (const status of [null, undefined, {}, "on", 42, { on: true }, { on: true, server_set_up: "yes" }]) {
  const view = R.describe(status);
  assert.strictEqual(view.ready, false, JSON.stringify(status));
  assert.strictEqual(view.on, false, JSON.stringify(status));
  assert.strictEqual(view.canSwitch, false, JSON.stringify(status));
  assert.strictEqual(view.label, "Not active yet: no reputation server set up.");
}

// Server set up, owner has not said yes: off, switchable, nothing sent.
const off = R.describe({ server_set_up: true, server_host: "rep.example.org", on: false });
assert.deepStrictEqual([off.ready, off.on, off.canSwitch], [true, false, true]);
assert.ok(off.label.includes("Nothing is sent"));
assert.strictEqual(off.host, "rep.example.org");

const on = R.describe({ server_set_up: true, server_host: "rep.example.org", on: true });
assert.strictEqual(on.on, true);
assert.ok(on.label.includes("Only file fingerprints"));

// Consent screen: what is sent, to whom, how often, how to turn it off, in plain words.
const consent = R.consentText("rep.example.org");
const terms = consent.map(([term]) => term);
assert.deepStrictEqual(terms, ["What is sent", "Who gets it", "How often", "What you get", "How to turn it off"]);
const all = consent.map(([, text]) => text).join(" ");
assert.ok(all.includes("Only a fingerprint"));
assert.ok(all.includes("Never the file's name"));
assert.ok(all.includes("internet (IP) address"));
assert.ok(all.includes("rep.example.org"));
assert.ok(all.includes("Nothing is sent in the background"));
assert.ok(all.includes("never moves or deletes"));
assert.ok(all.includes("switch it off"));
assert.ok(R.consentText("").map(([, t]) => t).join(" ").includes("The reputation server set up for this app."));

// Only a result that clearly matches a dropped file is looked up.
const results = [{ name: "setup.exe" }, { name: "notes.txt" }];
assert.strictEqual(R.pathFor(["C:\\Users\\me\\Downloads\\setup.exe", "/tmp/notes.txt"], results, 0), "C:\\Users\\me\\Downloads\\setup.exe");
assert.strictEqual(R.pathFor(["C:\\Users\\me\\Downloads\\setup.exe", "/tmp/notes.txt"], results, 1), "/tmp/notes.txt");
assert.strictEqual(R.pathFor(["C:\\a\\other.exe", "/tmp/notes.txt"], results, 0), null);
assert.strictEqual(R.pathFor(["C:\\a\\setup.exe"], results, 0), null); // counts differ
assert.strictEqual(R.pathFor(null, results, 0), null);
assert.strictEqual(R.pathFor([42, 43], results, 0), null);
assert.strictEqual(R.pathFor(["a", "b"], [null, {}], 0), null);

// The line on the result: the app's reason only, bounded; malformed answers show nothing.
assert.strictEqual(R.resultLine(null), null);
assert.strictEqual(R.resultLine({ asked: true }), null);
assert.strictEqual(R.resultLine({ asked: true, reason: 7 }), null);
assert.strictEqual(R.resultLine({ asked: true, reason: "" }), null);
assert.strictEqual(R.resultLine({ asked: false, reason: "Online file check could not reach the server (timed out)." }),
  "Online file check could not reach the server (timed out).");
assert.strictEqual(R.resultLine({ asked: true, reason: "x".repeat(100000) }).length, 300);

console.log("online file check (F16) tests passed");
