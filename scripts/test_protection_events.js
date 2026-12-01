#!/usr/bin/env node
// sprint F15: Protection changed. The activity feed and the assistant name the new event type in
// plain words, and the type has no threat styling. Run: node scripts/test_protection_events.js
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

let failures = 0;
function check(name, ok, detail = "") {
  console.log(`  [${ok ? "PASS" : "FAIL"}] ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failures++;
}

const root = path.join(__dirname, "..");
const appSrc = fs.readFileSync(path.join(root, "ui", "app.js"), "utf8");
const botSrc = fs.readFileSync(path.join(root, "ui", "bot.js"), "utf8");
const rustSrc = fs.readFileSync(path.join(root, "crates", "the-nex-core", "src", "protection_events.rs"), "utf8");

// The type string in the feed tables is the one the engine writes.
const eventType = (rustSrc.match(/pub const EVENT: &str = "([A-Z_]+)";/) || [])[1];
check("engine writes PROTECTION_CHANGED", eventType === "PROTECTION_CHANGED", String(eventType));

// ui/app.js: a plain label and a plain note.
const label = (appSrc.match(/PROTECTION_CHANGED: "([^"]+)"/) || [])[1];
check("activity feed label is plain", label === "Protection changed", String(label));
const workLabel = (appSrc.match(/WORK_FOLDER: "([^"]+)"/) || [])[1];
check("trusted work folder changes have a plain label", workLabel === "Trusted work folder", String(workLabel));
const notesSrc = appSrc.slice(appSrc.indexOf("const TYPE_NOTES"));
const appNote = (notesSrc.match(/PROTECTION_CHANGED: "((?:[^"\\]|\\.)+)", \/\/ sprint F15/) || [])[1] || "";
check("activity feed note says nothing is changed back", /Nothing was changed back/.test(appNote), appNote.slice(0, 60));

// ui/bot.js: the assistant explains the type and finds it from plain phrases.
const window = {};
vm.runInNewContext(botSrc, { window, Date, Math, Number, String, Promise, Array, Object, JSON, Error, Set });
const core = window.NexBot._core;
const note = core.TYPE_NOTES.PROTECTION_CHANGED || "";
check("assistant has a note for PROTECTION_CHANGED", note.length > 40, note.slice(0, 60));
check("assistant note matches the feed note", note === appNote.replace(/\\"/g, '"'));
check("note is plain (no codes or jargon)", !/sha-?256|digest|PROTECTION_CHANGED|json/i.test(note));

// Not a threat: the type is not styled as a detection anywhere in the feed tables.
check("not listed as a green (good) type", !/GREEN_TYPES = new Set\([^)]*PROTECTION_CHANGED/.test(appSrc));

if (failures) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("\nAll protection-changed label checks passed");
