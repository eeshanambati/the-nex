#!/usr/bin/env node
// sprint F2: calmer sync. Measures how many requests ui/sync.js sends to the sync service per hour, with fake
// timers and a fake clock (simulated time, not wall-clock time), and checks the new limits.
// Run: node scripts/test_sync_calm.js              (checks ui/sync.js, exit 1 on failure)
//      node scripts/test_sync_calm.js --measure F  (prints the numbers for another copy of sync.js, e.g. an older one)
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const argi = process.argv.indexOf("--measure");
const file = argi > 0 ? path.resolve(process.argv[argi + 1]) : path.join(__dirname, "..", "ui", "sync.js");
const src = fs.readFileSync(file, "utf8");

let failures = 0;
function check(name, ok, detail = "") {
  console.log(`  [${ok ? "PASS" : "FAIL"}] ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failures++;
}
const flush = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
const MIN = 60 * 1000;

// One simulated run. opts: { hidden, active, statusEveryMin, commandEveryMin, warmupMin, hourMin }
async function simulate(opts) {
  const clock = { t: Date.UTC(2026, 11, 1, 9, 0, 0) };
  class FakeDate extends Date {
    constructor(...a) { if (a.length === 0) super(clock.t); else super(...a); }
    static now() { return clock.t; }
  }
  let nextId = 1;
  const timers = new Map();
  const add = (fn, ms, every) => { const id = nextId++; timers.set(id, { at: clock.t + Math.max(0, Number(ms) || 0), fn, every: every ? Math.max(1, Number(ms) || 0) : 0 }); return id; };
  const del = (id) => { timers.delete(id); };

  const requests = []; // { at, method, url }
  const commands = []; // { id, created_at, status, pickedAt }
  let threats = 0;
  // sprint F2 (critic): opts.wakeDuringCheck holds the first command check after the warm-up "on the network"
  // while the window comes back, to catch a second command-check chain.
  const holdFrom = clock.t + opts.warmupMin * MIN;
  let held = null;
  let pollTimersAfterWake = -1;
  const window = {
    NEX_SUPABASE: { url: "https://x.supabase.co", publishableKey: "pk" },
    NexAuth: {
      getSession: () => ({ user: { id: "u1" }, access_token: "tok", expires_at: Math.floor(clock.t / 1000) + 3600 }),
      refresh: async () => ({ ok: true }),
      onSignedIn() {},
    },
  };
  const ctx = {
    window, JSON, Date: FakeDate, Math, Number, String, Promise, Array, Object, encodeURIComponent, Map, Set, AbortSignal,
    crypto: { randomUUID: () => "11111111-2222-3333-4444-555555555555" },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    setTimeout: (fn, ms) => add(fn, ms, false), clearTimeout: del,
    setInterval: (fn, ms) => add(fn, ms, true), clearInterval: del,
    fetch: async (url, o) => {
      url = String(url);
      requests.push({ at: clock.t, method: o.method, url });
      const body = o.body ? JSON.parse(o.body) : undefined;
      if (opts.wakeDuringCheck && !held && clock.t >= holdFrom && o.method === "GET" && url.includes("status=eq.pending")) {
        return new Promise((res) => { held = { res, done: false }; });
      }
      let data = [];
      if (o.method === "GET" && url.includes("device_commands") && url.includes("status=eq.pending")) {
        data = commands.filter((c) => c.status === "pending").map((c) => ({ id: c.id, command: "quick_scan", created_at: new Date(c.created_at).toISOString() }));
      } else if (o.method === "PATCH" && url.includes("device_commands?id=eq.")) {
        const id = decodeURIComponent(/id=eq\.([^&]+)/.exec(url)[1]);
        const c = commands.find((x) => x.id === id);
        if (c && body.status === "running" && c.status === "pending") { c.status = "running"; c.pickedAt = clock.t; data = [{ id }]; }
        else if (c && body.status) { c.status = body.status; data = [{ id }]; }
      }
      return { ok: true, status: 200, headers: { get: () => null }, json: async () => data };
    },
  };
  vm.runInNewContext(src, ctx);
  const sync = window.NexSync;
  const api = async (c) => (c === "get_dashboard_state"
    ? { platform: "windows", dry_run: false, threats_detected: threats, quarantined: 0, canaries_intact: 2, daemon: { online: true, version: "0.5.0" }, toggles: { known_bad_enabled: true, zip_bomb_enabled: true, bin_ai_enabled: true, process_guard_enabled: true, canary_enabled: true }, known_bad: { loaded: true }, canaries: [{}, {}] }
    : { findings: [], files_scanned: 10, duration_ms: 5 });

  if (opts.hidden && sync.setHidden) sync.setHidden(true);
  sync.start(api);
  await flush();

  const total = (opts.warmupMin + opts.hourMin) * MIN;
  const end = clock.t + total;
  const hourStart = clock.t + opts.warmupMin * MIN;
  let nextUser = clock.t + 30000;
  let nextStatus = opts.statusEveryMin ? clock.t + opts.statusEveryMin * MIN : Infinity;
  let nextCmd = opts.commandEveryMin ? hourStart + 0.5 * MIN : Infinity;
  for (;;) {
    let due = null;
    for (const [id, tm] of timers) if (!due || tm.at < due[1].at) due = [id, tm];
    const events = [due ? due[1].at : Infinity, opts.active ? nextUser : Infinity, nextStatus, nextCmd];
    const at = Math.min(...events);
    if (!(at <= end)) break;
    clock.t = at;
    if (opts.active && at === nextUser) { if (sync.noteActivity) sync.noteActivity(); nextUser += 30000; continue; }
    if (at === nextStatus) { threats++; nextStatus += opts.statusEveryMin * MIN; continue; }
    if (at === nextCmd) { commands.push({ id: "c" + commands.length, created_at: clock.t, status: "pending", pickedAt: 0 }); nextCmd += opts.commandEveryMin * MIN; continue; }
    const [id, tm] = due;
    if (tm.every) tm.at += tm.every; else timers.delete(id);
    tm.fn();
    await flush();
    if (held && !held.done) {
      held.done = true;
      sync.setHidden(false); // the window comes back while that check is still waiting
      held.res({ ok: true, status: 200, headers: { get: () => null }, json: async () => [] });
      await flush();
      pollTimersAfterWake = [...timers.values()].filter((x) => !x.every).length;
    }
  }
  sync.stop();
  const inHour = requests.filter((r) => r.at >= hourStart && r.at < hourStart + opts.hourMin * MIN);
  const picked = commands.filter((c) => c.pickedAt);
  const waits = picked.map((c) => c.pickedAt - c.created_at);
  return {
    perHour: Math.round(inHour.length * (60 / opts.hourMin)),
    byKind: {
      status: inHour.filter((r) => r.method === "POST" && r.url.endsWith("/rest/v1/devices")).length,
      checks: inHour.filter((r) => r.method === "GET").length,
      results: inHour.filter((r) => r.method === "PATCH").length,
    },
    commands: commands.length,
    picked: picked.length,
    maxWaitS: waits.length ? Math.round(Math.max(...waits) / 1000) : 0,
    pollTimersAfterWake,
  };
}

(async () => {
  const base = { warmupMin: 10, hourMin: 60 };
  const quietActive = await simulate({ ...base, active: true });
  const quietHidden = await simulate({ ...base, hidden: true });
  const busy = await simulate({ ...base, active: true, statusEveryMin: 1, commandEveryMin: 5 });
  const show = (name, r) => console.log(`  ${name}: ${r.perHour} requests/hour (status uploads ${r.byKind.status}, command checks ${r.byKind.checks}, command updates ${r.byKind.results})` + (r.commands ? `; ${r.picked} of ${r.commands} remote commands picked up, longest wait ${r.maxWaitS} s` : ""));
  console.log(`Measured with simulated time (fake timers), one hour after a 10-minute warm-up, file: ${path.relative(process.cwd(), file)}`);
  show("quiet hour, window open and in use", quietActive);
  show("quiet hour, window hidden", quietHidden);
  show("busy hour (status changes every minute, a remote command every 5 minutes)", busy);
  if (argi > 0) process.exit(0);

  // Limits for the calmer sync (the numbers above are the measurement; these are the guard rails).
  check("quiet hour (in use): at most 20 requests", quietActive.perHour <= 20, String(quietActive.perHour));
  check("quiet hour (hidden): at most 20 requests", quietHidden.perHour <= 20, String(quietHidden.perHour));
  check("busy hour: status uploads at most one per 2 minutes", busy.byKind.status <= 30, String(busy.byKind.status));
  check("busy hour: at most 120 requests", busy.perHour <= 120, String(busy.perHour));
  check("busy hour: every remote command picked up", busy.picked === busy.commands && busy.commands >= 12, `${busy.picked}/${busy.commands}`);
  check("remote command waits at most 5 minutes (inside its 10-minute life)", busy.maxWaitS <= 300, busy.maxWaitS + " s");
  {
    const hidden = await simulate({ warmupMin: 10, hourMin: 60, hidden: true, commandEveryMin: 7 });
    check("window hidden: remote commands still picked up within 5 minutes", hidden.picked === hidden.commands && hidden.maxWaitS <= 300, `${hidden.picked}/${hidden.commands}, ${hidden.maxWaitS} s`);
  }
  {
    // sprint F2 (critic): waking the window while a command check waits for the network must not
    // leave two command-check chains running.
    const w = await simulate({ warmupMin: 10, hourMin: 60, hidden: true, wakeDuringCheck: true });
    check("wake during a command check: still one command-check chain", w.pollTimersAfterWake === 1, String(w.pollTimersAfterWake));
    check("wake during a command check: quiet hour stays at most 20 requests", w.perHour <= 20, String(w.perHour));
  }
  // pure back-off rules
  const ctx ={ window: { NEX_SUPABASE: {}, NexAuth: null }, JSON, Date, Math, Number, String, Promise, Array, Object, encodeURIComponent, Map, Set, setTimeout() {}, clearTimeout() {}, setInterval() {}, clearInterval() {}, localStorage: { getItem: () => null, setItem() {}, removeItem() {} } };
  vm.runInNewContext(src, ctx);
  const d = ctx.window.NexSync.nextPollDelay;
  check("back-off doubles while nothing arrives, capped at 5 min", d(30000, "empty", false) === 60000 && d(240000, "empty", false) === 300000 && d(300000, "empty", false) === 300000);
  check("a command found -> back to 30 s", d(300000, "found", false) === 30000);
  check("hidden or idle -> slow pace", d(30000, "empty", true) === 300000 && d(30000, "found", true) === 300000);
  check("failures back off to at most 10 min", d(30000, "failed", false) === 60000 && d(600000, "failed", false) === 600000);
  check("malformed previous delay still gives a sane delay", d(NaN, "empty", false) === 60000 && d(-5, "failed", false) === 60000, `${d(NaN, "empty", false)} ${d(-5, "failed", false)}`);

  console.log(failures ? `\n${failures} FAILED` : "\nAll calm-sync tests passed");
  process.exit(failures ? 1 : 0);
})();
