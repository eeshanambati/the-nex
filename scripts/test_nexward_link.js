#!/usr/bin/env node
// Tests for ui/nexward/link.js: the pairing code (same known vector as the Rust tests), typo
// detection, status lines and when a recognised trigger sends a real alert.
// Run: node scripts/test_nexward_link.js  (exit 1 on failure)
"use strict";
const path = require("path");
const L = require(path.join(__dirname, "..", "ui", "nexward", "link.js"));

let failures = 0;
function check(name, ok, detail = "") {
  console.log(`  [${ok ? "PASS" : "FAIL"}] ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failures++;
}

// ---------------------------------------------------------------- pairing code

const vector = L.formatCode(Array.from({ length: 16 }, (_, i) => i));
check("known vector matches the Rust code", vector === "000G-40R4-0M30-E209-185G-R38E-1WCT", vector);
check("known vector passes the check", L.checkCode(vector).ok);
check("all-ones vector", L.formatCode(new Array(16).fill(255)) === "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZW3K");
check("lower case, spaces, o and l accepted", L.checkCode("ooog 4or4 om3o e2o9 l85g r38e lwct").ok);
check("groups while typing", L.groupCode("000g40r40m") === "000G-40R4-0M");
check("grouping stops at 28 characters", L.groupCode(vector + "AAAA").length === 34);
check("U is refused with a plain message", /not used/.test(L.checkCode("000U").message));
check("short code says how many are typed", /^12 of 28/.test(L.checkCode("000G-40R4-0M30").message));

let seed = 7;
const rand = () => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return seed / 2147483648;
};
let typosCaught = 0;
let typos = 0;
let swapsCaught = 0;
let swaps = 0;
for (let n = 0; n < 20; n++) {
  const bytes = Array.from({ length: 16 }, () => Math.floor(rand() * 256));
  const code = L.formatCode(bytes);
  if (!L.checkCode(code).ok) check(`random code ${code} passes`, false);
  const chars = [...L.normalizeCode(code)];
  for (let i = 0; i < chars.length; i++) {
    for (const other of L.ALPHABET) {
      if (other === chars[i]) continue;
      const typo = chars.slice();
      typo[i] = other;
      typos++;
      if (!L.checkCode(typo.join("")).ok) typosCaught++;
    }
  }
  for (let i = 0; i < 25; i++) {
    if (chars[i] === chars[i + 1]) continue;
    const swapped = chars.slice();
    [swapped[i], swapped[i + 1]] = [swapped[i + 1], swapped[i]];
    swaps++;
    if (!L.checkCode(swapped.join("")).ok) swapsCaught++;
  }
}
check("every single typo is caught", typosCaught === typos, `${typosCaught}/${typos}`);
check("every swap of neighbours is caught", swapsCaught === swaps, `${swapsCaught}/${swaps}`);

// ---------------------------------------------------------------- status lines

check("ago: just now", L.formatAgo(400) === "just now");
check("ago: seconds", L.formatAgo(3000) === "3 s ago");
check("ago: minutes", L.formatAgo(125000) === "2 min ago");
check("ago: unknown", L.formatAgo(null) === "");
check("contact: not paired", L.contactLine({ paired: false }) === "Not paired yet.");
check("contact: not heard", /^Not heard yet/.test(L.contactLine({ paired: true, peers: [], receiving: true })));
check(
  "contact: connected",
  L.contactLine({ paired: true, interval_ms: 2000, peers: [{ name: "Sam's laptop", last_heard_ms_ago: 3000 }] }) ===
    "Connected: last heard from Sam's laptop 3 s ago"
);
check(
  "contact: lost after a long silence",
  /^Lost contact/.test(L.contactLine({ paired: true, interval_ms: 2000, peers: [{ name: "Sam", last_heard_ms_ago: 60000 }] }))
);
check(
  "alert line with place",
  L.alertLine({ from: "Sam's laptop", place: "library 2nd floor", test: false }, "14:05") ===
    "Sam's laptop at 14:05: needs help. Place: library 2nd floor"
);
check("alert line without place says unknown", /Place: unknown$/.test(L.alertLine({ from: "Sam", place: null, test: false })));
check("test alert is marked", /^TEST from Sam/.test(L.alertLine({ from: "Sam", place: null, test: true })));
check("outgoing: waiting", /leaves in 4 s/.test(L.outgoingLine({ state: "waiting", cancel_left_ms: 3200, test: false })));
check(
  "outgoing: sent never claims delivery",
  /cannot confirm/.test(L.outgoingLine({ state: "sent", sent_ms_ago: 2000, copies_total: 3, test: false }))
);
check("outgoing: cancelled", /Nothing was sent/.test(L.outgoingLine({ state: "cancelled", test: false })));

// ---------------------------------------------------------------- when a trigger fires

const live = { accepted: true, paired: true, sending: true, outgoing: null, cooldownLeftMs: 0 };
check("fires when recognised and sending", L.triggerDecision(live).fire === true);
check("not when not recognised", L.triggerDecision({ ...live, accepted: false }).why === "not_recognised");
check("not when sending is off", L.triggerDecision({ ...live, sending: false }).why === "off");
check("not when unpaired", L.triggerDecision({ ...live, paired: false }).why === "off");
check("one at a time", L.triggerDecision({ ...live, outgoing: { state: "waiting" } }).why === "pending");
check("one at a time while copies go out", L.triggerDecision({ ...live, outgoing: { state: "sending", test: false } }).why === "pending");
check("a test alert never holds back a real one", L.triggerDecision({ ...live, outgoing: { state: "waiting", test: true } }).fire === true);
check("nor one whose copies are going out", L.triggerDecision({ ...live, outgoing: { state: "sending", test: true } }).fire === true);
check("again after the last one was sent", L.triggerDecision({ ...live, outgoing: { state: "sent" } }).fire === true);
check("respects the cooldown", L.triggerDecision({ ...live, cooldownLeftMs: 5000 }).why === "cooldown");
check("pad checks itself once taps stop", L.padShouldAutoCheck({ sending: true, tapCount: 6, sinceLastTapMs: 1400, quietMs: 1300 }));
check("pad waits while still tapping", !L.padShouldAutoCheck({ sending: true, tapCount: 6, sinceLastTapMs: 500, quietMs: 1300 }));
check("pad never checks itself while sending is off", !L.padShouldAutoCheck({ sending: false, tapCount: 6, sinceLastTapMs: 5000, quietMs: 1300 }));
check("pad needs a few taps", !L.padShouldAutoCheck({ sending: true, tapCount: 2, sinceLastTapMs: 5000, quietMs: 1300 }));
check("pad never checks itself while calibrating", !L.padShouldAutoCheck({ sending: true, tapCount: 6, sinceLastTapMs: 5000, quietMs: 1300, calibrating: true }));

if (failures) {
  console.log(`${failures} check(s) failed`);
  process.exit(1);
}
console.log("All NexWard link checks passed.");
