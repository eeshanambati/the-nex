// sprint F17: attachment folders. Checks the Settings row's wording and that the extra check never
// joins the "N of 5" count. Run: node scripts/test_attachments.js
"use strict";
const fs = require("fs");
const path = require("path");
const assert = require("assert");

const app = fs.readFileSync(path.join(__dirname, "..", "ui", "app.js"), "utf8");
const core = fs.readFileSync(path.join(__dirname, "..", "crates", "the-nex-core", "src", "attachments.rs"), "utf8");

function block(name) {
  const start = app.indexOf(`const ${name} = `);
  assert.ok(start >= 0, `${name} is defined`);
  const end = app.indexOf(name === "TOGGLE_FIELDS" ? "\n};" : "\n];", start);
  assert.ok(end > start, `${name} is closed`);
  return app.slice(start, end);
}

// The plain label, exactly as required, lives in the core module.
assert.ok(core.includes('pub const LABEL: &str = "Attachment folders: checks attachments after your mail app saves them";'));

// Settings row: plain name, the same plain line, technical name for Advanced.
const names = block("ENGINE_NAMES");
const row = names.split("\n").find((line) => line.includes('["attachments"'));
assert.ok(row, "Settings has an Attachment folders row");
assert.ok(row.includes('"Attachment folders"'));
assert.ok(row.includes("Checks attachments after your mail app saves them."));
assert.ok(row.includes("only reports"), "says it is report-only");
assert.ok(row.includes("(attachments)"), "technical name under Advanced");

// Honest wording: never claims to scan email.
const label = core.split("\n").find((line) => line.startsWith("pub const LABEL"));
for (const text of [row, label]) {
  assert.ok(!/email scanning|scans (your )?e-?mail/i.test(text), "never says it scans email");
}

// The switch reads the right setting.
assert.ok(block("TOGGLE_FIELDS").includes('attachments: "attachments_enabled"'));

// Not one of the five counted checks: no Home tile, not in the working-checks count.
assert.ok(!block("ENGINES").includes('"attachments"'), "no Home tile");
const working = app.slice(app.indexOf("function workingChecks"), app.indexOf("function renderHome"));
assert.ok(!working.includes("attachments"), "the N of 5 count is unchanged");

console.log("test_attachments: all checks passed");
