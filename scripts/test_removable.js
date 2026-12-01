#!/usr/bin/env node
// Tests for the F10 "USB drive check" wiring in the desktop app: its switch saves to the setting
// the service reads, it is described in plain words, it is an extra check (not one of the five
// counted on Home), and its activity entries have a plain label in the app and the assistant.
// Reads the source files as text: nothing is run, nothing is written.
// Run: node scripts/test_removable.js  (exit 1 on failure)
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const read = (rel) => fs.readFileSync(path.join(root, rel), "utf8");
const app = read("ui/app.js");
const bot = read("ui/bot.js");
const config = read("crates/the-nex-core/src/config.rs");
const removable = read("crates/the-nex-core/src/removable.rs");

// The switch key maps to the field the service saves, and the service parses the same key.
assert.ok(/removable: "removable_enabled"/.test(app), "switch maps to removable_enabled");
assert.ok(/pub removable_enabled: bool/.test(config), "settings field exists");
assert.ok(/"removable" \| "usb"/.test(config), "--set removable=on|off is understood");
assert.ok(/Engine::Removable => "removable"/.test(config), "key round-trips");

// Off by default, in the saved settings and in the live switches.
assert.ok(/removable_enabled: false/.test(config), "off by default");
assert.ok(/removable: AtomicBool::new\(false\)/.test(config), "live switch starts off");

// The Settings row: plain name, plain description that says it only reports, technical name.
const row = app.match(/\["removable", "([^"]+)", "([^"]+)", "([^"]+)"\]/);
assert.ok(row, "a Settings row exists");
const [, title, description, technical] = row;
assert.strictEqual(title, "USB drive check");
assert.ok(/only reports/i.test(description) && /off unless you switch it on/i.test(description));
assert.ok(!/\bsafe\b/i.test(description), "never promises safety");
assert.ok(/removable/.test(technical), "technical name kept for Advanced");

// An extra check: not a Home tile, so the core count stays "N of 5".
const tiles = app.slice(app.indexOf("const ENGINES = ["), app.indexOf("];", app.indexOf("const ENGINES = [")));
assert.ok(!/"removable"/.test(tiles), "not one of the five Home tiles");

// Activity label and explanations for its event type.
assert.ok(/USB_DRIVE_CHECK: "USB drive check"/.test(app), "activity label");
assert.ok(/USB_DRIVE_CHECK: "A USB drive/.test(app), "activity explanation");
assert.ok(/USB_DRIVE_CHECK: "A USB drive/.test(bot), "assistant explanation");
assert.ok(/pub const EVENT: &str = "USB_DRIVE_CHECK"/.test(removable), "same type in the engine");

// The check is report-only and bounded, in the code itself.
assert.ok(/dry_run: true,\s*quiet_events: true/.test(removable), "runs report-only");
assert.ok(/MAX_FILES: u64 = \d/.test(removable) && /MAX_TIME: Duration/.test(removable), "bounded");

// Honest headline: a drive that could not be read, or was only partly checked, is never "clean".
assert.ok(/it could not be read, so nothing was checked/.test(removable), "unreadable drive wording");
assert.ok(/part of the drive was checked/.test(removable), "partly checked wording");
// Quiet on a clean drive: only a finding raises a pop-up (Severity above Low); "worth a look"
// names alone stay an Activity entry.
assert.ok(!/Severity::Medium/.test(removable), "no pop-up for names that are only worth a look");

console.log("test_removable: all passed");
