#!/usr/bin/env node
// sprint F9: tests for ui/folderscan.js, the "Scan a folder or drive" button flow. Fakes stand in
// for the app's invoke and events: no folder is opened and nothing is scanned here.
// Run: node scripts/test_folderscan.js  (exit 1 on failure)
"use strict";
const assert = require("assert");
const path = require("path");
const F = require(path.join(__dirname, "..", "ui", "folderscan.js"));

// Input check: empty, blank, huge and malformed input never reach the app.
assert.strictEqual(F.checkInput("").ok, false);
assert.strictEqual(F.checkInput("   ").ok, false);
assert.strictEqual(F.checkInput(null).ok, false);
assert.strictEqual(F.checkInput(42).ok, false);
assert.strictEqual(F.checkInput("x".repeat(5000)).ok, false);
assert.deepStrictEqual(F.checkInput("  C:\\Users\\me\\Downloads "), { ok: true, path: "C:\\Users\\me\\Downloads" });

// Progress words.
assert.strictEqual(F.presentProgress({ files_examined: 1, findings: 0 }), "Looked at 1 file.");
assert.strictEqual(F.presentProgress({ files_examined: 1200, findings: 2 }), "Looked at 1,200 files, 2 things to look at.");
assert.doesNotThrow(() => F.presentProgress(null));

const report = (inner, extra) => ({ report: { folder: "D:\\Games", work_folder: false, never_scan_inside: 0, work_folders_inside: 0, findings_not_listed: 0, report: { files_examined: 10, findings: [], unreadable: [], cancelled: false, truncated: false, dry_run: true, ...inner }, ...extra }, stopped: false, error: null });

// Clean: says nothing suspicious, never "safe", states the limits and that nothing was moved.
const clean = F.presentResult(report({}));
assert.strictEqual(clean.tone, "green");
assert.ok(clean.lines.some((l) => /not a guarantee/.test(l)));
assert.ok(clean.lines.some((l) => /nothing was moved or deleted/.test(l)));

// Bad example: a stand-in finding is listed as text.
const bad = F.presentResult(report({ findings: [{ path: "D:\\Games\\<img src=x>.exe", threat_type: "KNOWN_MALWARE", detail: "matched the test list" }] }));
assert.strictEqual(bad.tone, "red");
assert.strictEqual(bad.headline, "1 file to look at.");
assert.strictEqual(bad.findings[0].path, "D:\\Games\\<img src=x>.exe");

// Trusted work folder and never-scan places inside are named.
const work = F.presentResult(report({}, { work_folder: true, never_scan_inside: 2, work_folders_inside: 1 }));
assert.ok(work.lines.some((l) => /trusted work folders, so anything found is only reported/.test(l)));
assert.ok(work.lines.some((l) => /2 places on your never-scan list inside it were left alone/.test(l)));

// Partial results are never called clean.
const partial = F.presentResult(report({ unreadable: ["D:\\Games\\locked"] }));
assert.strictEqual(partial.tone, "amber");
const stopped = F.presentResult({ ...report({ cancelled: true }), stopped: true });
assert.strictEqual(stopped.tone, "gray");
assert.ok(!stopped.lines.some((l) => /not a guarantee/.test(l)));

// Refused or broken: the plain reason from the app is shown.
const refused = F.presentResult({ report: null, stopped: false, error: "That folder is on your never-scan list, so The Nex leaves it alone." });
assert.strictEqual(refused.tone, "amber");
assert.ok(refused.lines[0].includes("never-scan"));
assert.doesNotThrow(() => F.presentResult(null));
assert.doesNotThrow(() => F.presentResult({ report: { report: { findings: "no" } } }));

// Nothing a result says includes the word "safe".
const all = [clean, bad, work, partial, stopped, refused].map((v) => JSON.stringify(v)).join(" ");
assert.ok(!/\bsafe\b/i.test(all), all);

// The button flow with a fake app.
(async () => {
  const calls = [];
  const handlers = {};
  const seen = { busy: [], status: [], result: [] };
  const view = { busy: (b) => seen.busy.push(b), status: (t) => seen.status.push(t), result: (r) => seen.result.push(r) };
  let answer = async () => "D:\\Games";
  const invoke = (name, args) => { calls.push([name, args]); return name === "folder_scan_start" ? answer(args) : Promise.resolve(true); };
  const listen = (name, fn) => { handlers[name] = fn; };
  const flow = F.controller(invoke, listen, view);

  // Empty input: nothing is sent to the app.
  assert.strictEqual(await flow.start("  "), false);
  assert.strictEqual(calls.length, 0);
  assert.ok(/full path/.test(seen.status.at(-1)));

  // Start: the trimmed path is sent once; a second press while running is ignored.
  assert.strictEqual(await flow.start(" D:\\Games "), true);
  assert.deepStrictEqual(calls[0], ["folder_scan_start", { path: "D:\\Games" }]);
  assert.strictEqual(flow.isBusy(), true);
  assert.strictEqual(await flow.start("D:\\Other"), false);
  assert.strictEqual(calls.length, 1);
  handlers[F.PROGRESS_EVENT]({ payload: { files_examined: 5, findings: 0 } });
  assert.strictEqual(seen.status.at(-1), "Looked at 5 files.");

  // Stop asks the app to cancel; the result event ends the busy state.
  assert.strictEqual(await flow.stop(), true);
  assert.deepStrictEqual(calls[1], ["folder_scan_cancel", undefined]);
  handlers[F.RESULT_EVENT]({ payload: { report: null, stopped: true, error: null } });
  assert.strictEqual(flow.isBusy(), false);
  assert.strictEqual(seen.result.at(-1).headline, "Scan stopped.");
  assert.strictEqual(await flow.stop(), false, "nothing to stop");

  // The app refuses (a never-scan folder, a file, a missing folder): the reason shows, not busy.
  answer = async () => { throw "That is a file, not a folder. To check one file, drag it onto the window."; };
  assert.strictEqual(await flow.start("C:\\notes.txt"), false);
  assert.strictEqual(flow.isBusy(), false);
  assert.ok(/not a folder/.test(seen.status.at(-1)));
  // Progress after the end is not shown.
  const before = seen.status.length;
  handlers[F.PROGRESS_EVENT]({ payload: { files_examined: 9 } });
  assert.strictEqual(seen.status.length, before);
  console.log("folder scan tests passed");
})().catch((error) => { console.error(error); process.exit(1); });
