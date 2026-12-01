#!/usr/bin/env node
// sprint F2: sign-in is optional. Tests ui/auth.js + ui/sync.js in a vm with fake DOM, fetch, storage and timers:
// signed-out startup, "Skip for now", password reset, the account-deletion request, and that nothing is sent
// while signed out. Run: node scripts/test_signin_optional.js  (exit 1 on failure)
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const authSrc = fs.readFileSync(path.join(__dirname, "..", "ui", "auth.js"), "utf8");
const syncSrc = fs.readFileSync(path.join(__dirname, "..", "ui", "sync.js"), "utf8");

let failures = 0;
function check(name, ok, detail = "") {
  console.log(`  [${ok ? "PASS" : "FAIL"}] ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failures++;
}

const CFG = { url: "https://abc.supabase.co/", publishableKey: "sb_publishable_x" };
const now = () => Math.floor(Date.now() / 1000);
const tokens = (extra) => ({ access_token: "A", refresh_token: "R", expires_in: 3600, user: { id: "u1", email: "a@b.co" }, ...extra });
const settle = async () => { for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r)); };

// A tiny fake element: enough for auth.js's DOM wiring.
function fakeEl(id) {
  const listeners = {};
  const el = {
    id, hidden: false, textContent: "", value: "", dataset: {}, disabled: false, required: true, autocomplete: "", children: [], tabIndex: 0, title: "", type: "", checked: false, className: "",
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    addEventListener(t, fn) { (listeners[t] = listeners[t] || []).push(fn); },
    fire(t, ev) { return Promise.all((listeners[t] || []).map((fn) => fn(ev || { preventDefault() {}, detail: 1 }))); },
    focus() {}, append(...c) { el.children.push(...c); }, replaceChildren(...c) { el.children = c; },
    querySelector: () => fakeEl("q"), parentElement: { title: "" }, elements: [],
    get lastChild() { return el.children[el.children.length - 1]; },
  };
  return el;
}
const textOf = (el) => (el ? [el.textContent || ""].concat((el.children || []).map(textOf)).join(" ") : "");
function findBy(el, pred) {
  if (!el) return null;
  if (pred(el)) return el;
  for (const c of el.children || []) { const f = findBy(c, pred); if (f) return f; }
  return null;
}

// Loads auth.js (and optionally sync.js) with a fake DOM. responses: queue for fetch.
function env({ config = CFG, responses = [], store = new Map(), dom = true, storage = null } = {}) {
  const calls = [];
  const timers = [];
  const els = new Map();
  const get = (id) => { if (!els.has(id)) els.set(id, fakeEl(id)); return els.get(id); };
  const app = fakeEl("app"); app.hidden = true;
  const avatar = fakeEl("avatar");
  let reloads = 0;
  const window = { NEX_SUPABASE: config };
  const document = {
    getElementById: get,
    querySelector: (sel) => (sel === ".app" ? app : sel === ".account .avatar" ? avatar : fakeEl(sel)),
    createElement: (tag) => fakeEl(tag),
    addEventListener() {},
    hidden: false,
    activeElement: null,
  };
  const ctx = {
    window, URL, JSON, Date, Math, Number, String, Promise, Array, Object, Map, Set, encodeURIComponent, AbortSignal,
    crypto: { randomUUID: () => "11111111-2222-3333-4444-555555555555" },
    localStorage: storage || { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimeout() {},
    setInterval: (fn, ms) => { timers.push({ fn, ms, every: true }); return timers.length; }, clearInterval() {},
    location: { reload: () => { reloads++; } },
    fetch: async (url, opts) => {
      calls.push({ url: String(url), method: opts.method, headers: opts.headers, body: opts.body ? JSON.parse(opts.body) : undefined });
      const r = responses.shift();
      if (!r || r === "offline") throw new TypeError("fetch failed");
      return { ok: r.status < 400, status: r.status, headers: { get: () => null }, json: async () => r.body };
    },
  };
  if (dom) ctx.document = document;
  get("login-form").elements = [get("login-email"), get("login-password"), get("login-submit"), get("login-skip")];
  vm.runInNewContext(authSrc, ctx);
  return { auth: window.NexAuth, window, calls, timers, store, get, app, reloads: () => reloads };
}

(async () => {
  // ---- signed-out startup: the dashboard starts at once, nothing is sent -------------------------
  {
    const e = env();
    let started = 0;
    await e.auth.gate(() => started++);
    check("signed out: dashboard starts without an account", started === 1);
    check("signed out: no network request at startup", e.calls.length === 0, String(e.calls.length));
    check("first run: sign-in is offered, with Skip for now", e.get("login").hidden === false && e.app.hidden === true);
    check("signed out: top bar offers Sign in", e.get("signout").textContent === "Sign in" && e.get("account-name").hidden === true);
    await e.get("login-skip").fire("click");
    check("Skip for now: dashboard shown, choice remembered", e.get("login").hidden === true && e.app.hidden === false && e.store.get("thenex.signin.choice") === "skip");
    check("Skip for now sends nothing", e.calls.length === 0);
    const panel = e.get("account-panel");
    check("Computers page explains it needs sign-in and offers it", /needs an account/.test(textOf(panel)) && !!findBy(panel, (n) => n.textContent === "Sign in"));
    check("Computers page says everything else works without an account", /Everything else in The Nex works without one/.test(textOf(panel)));
    const signInBtn = findBy(panel, (n) => n.textContent === "Sign in");
    await signInBtn.fire("click");
    check("Sign in from the Computers page opens the sign-in screen", e.get("login").hidden === false);
  }
  {
    // second launch after Skip: straight to the dashboard
    const store = new Map([["thenex.signin.choice", "skip"]]);
    const e = env({ store });
    let started = 0;
    await e.auth.gate(() => started++);
    check("after Skip: next launch opens straight to the dashboard", started === 1 && e.get("login").hidden === true && e.app.hidden === false && e.calls.length === 0);
  }
  {
    // malformed choice value counts as not chosen; a broken storage still starts the app
    const store = new Map([["thenex.signin.choice", "{\"evil\":1}"]]);
    const e = env({ store });
    check("malformed stored choice is ignored", e.auth.getChoice() === null && e.auth.shouldOfferSignIn() === true);
    const broken = { getItem() { throw new Error("blocked"); }, setItem() { throw new Error("blocked"); }, removeItem() { throw new Error("blocked"); } };
    const e2 = env({ storage: broken });
    let started = 0;
    check("storage that throws: choice reads as not chosen", (() => { try { return e2.auth.getChoice() === null; } catch { return false; } })());
    await e2.auth.gate(() => started++);
    await e2.get("login-skip").fire("click");
    check("storage that throws: app still starts and Skip still works", started === 1 && e2.get("login").hidden === true && e2.app.hidden === false);
  }
  {
    // sign-in not set up in this copy: app starts, no sign-in screen forced
    const e = env({ config: { url: "", publishableKey: "" } });
    let started = 0;
    await e.auth.gate(() => started++);
    check("sign-in not configured: app starts, sign-in screen not forced", started === 1 && e.get("login").hidden === true && e.calls.length === 0);
  }
  {
    // saved session: dashboard starts, no sign-in screen, sync hook fires
    const store = new Map([["thenex.session", JSON.stringify({ access_token: "A", refresh_token: "R", expires_at: now() + 3000, user: { id: "u1", email: "jane.doe@x.co" } })]]);
    const e = env({ store });
    let started = 0, hooked = 0;
    e.auth.onSignedIn(() => hooked++);
    await e.auth.gate(() => started++);
    check("saved session: dashboard starts, signed-in hook runs once", started === 1 && hooked === 1 && e.get("login").hidden === true);
    check("saved session: top bar shows Sign out", e.get("signout").textContent === "Sign out");
  }

  // ---- sync never runs without a session ----------------------------------------------------------
  {
    const calls = [];
    const timers = [];
    const window = { NEX_SUPABASE: CFG, NexAuth: { getSession: () => null, refresh: async () => ({ ok: false }), onSignedIn() {} } };
    vm.runInNewContext(syncSrc, {
      window, JSON, Date, Math, Number, String, Promise, Array, Object, encodeURIComponent, Map, Set, AbortSignal,
      crypto: { randomUUID: () => "11111111-2222-3333-4444-555555555555" },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      setTimeout: (fn, ms) => timers.push(ms), clearTimeout() {}, setInterval: (fn, ms) => timers.push(ms), clearInterval() {},
      fetch: async (url) => { calls.push(url); return { ok: true, status: 200, headers: { get: () => null }, json: async () => [] }; },
    });
    const started = window.NexSync.start(async () => ({}));
    await settle();
    check("signed out: sync does not start", started === false && window.NexSync.isRunning() === false);
    check("signed out: sync sends nothing and sets no timers", calls.length === 0 && timers.length === 0, `requests=${calls.length} timers=${timers.length}`);
  }
  {
    // sync starts when the user signs in later (the hook from auth.js)
    let session = null;
    const hooks = [];
    const calls = [];
    const window = { NEX_SUPABASE: CFG, NexAuth: { getSession: () => session, refresh: async () => ({ ok: true }), onSignedIn: (fn) => hooks.push(fn) } };
    vm.runInNewContext(syncSrc, {
      window, JSON, Date, Math, Number, String, Promise, Array, Object, encodeURIComponent, Map, Set, AbortSignal,
      crypto: { randomUUID: () => "11111111-2222-3333-4444-555555555555" },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      setTimeout: () => 1, clearTimeout() {}, setInterval: () => 1, clearInterval() {},
      fetch: async (url, o) => { calls.push([o.method, url]); return { ok: true, status: 200, headers: { get: () => null }, json: async () => [] }; },
    });
    window.NexSync.start(async () => ({ platform: "windows" }));
    await settle();
    const before = calls.length;
    session = { user: { id: "u1" }, access_token: "tok", expires_at: now() + 3600 };
    hooks.forEach((fn) => fn(session));
    await settle();
    check("sync starts after sign-in, with the kept call function", before === 0 && window.NexSync.isRunning() && calls.some(([m, u]) => m === "POST" && u.endsWith("/rest/v1/devices")));
    const posts = calls.filter(([m, u]) => m === "POST" && u.endsWith("/rest/v1/devices")).length;
    hooks.forEach((fn) => fn(session));
    await settle();
    check("a second signed-in notice does not start sync twice", calls.filter(([m, u]) => m === "POST" && u.endsWith("/rest/v1/devices")).length === posts, String(posts));
  }

  // ---- password reset (provider's reset email) ----------------------------------------------------
  {
    const e = env({ dom: false, responses: [{ status: 200, body: {} }] });
    const r = await e.auth.resetPassword("  a@b.co ");
    check("reset: POSTs the email to auth/v1/recover with the apikey", e.calls.length === 1 && e.calls[0].url === "https://abc.supabase.co/auth/v1/recover" && e.calls[0].body.email === "a@b.co" && e.calls[0].headers.apikey === CFG.publishableKey, e.calls[0] && e.calls[0].url);
    check("reset: reply does not say whether the account exists", r.ok && /^If an account uses a@b\.co/.test(r.message));
    check("reset: says the code step is not active yet (sprint F2)", /not active yet/.test(r.message) && !/type the code below/.test(r.message));
    check("reset: no password or session stored", !e.store.has("thenex.session"));
  }
  {
    const e = env({ dom: false });
    const bad = await e.auth.resetPassword("not-an-email");
    const huge = await e.auth.resetPassword("a".repeat(300) + "@b.co");
    check("reset: malformed or huge email refused before any request", !bad.ok && !huge.ok && e.calls.length === 0);
    const off = env({ dom: false, responses: ["offline"] });
    const r = await off.auth.resetPassword("a@b.co");
    check("reset: offline reported plainly", !r.ok && /Can't reach the sign-in service/.test(r.error));
    const lim = env({ dom: false, responses: [{ status: 429, body: { msg: "Email rate limit exceeded" } }] });
    const r2 = await lim.auth.resetPassword("a@b.co");
    check("reset: rate limit mapped", !r2.ok && /Too many attempts/.test(r2.error));
  }
  {
    const e = env({ dom: false, responses: [{ status: 200, body: tokens() }, { status: 200, body: { id: "u1" } }] });
    const r = await e.auth.finishReset("a@b.co", "123 456", "new-secret-pw");
    check("reset code: verify type=recovery, then PUT the new password with the new token", e.calls[0].url.endsWith("/auth/v1/verify") && e.calls[0].body.type === "recovery" && e.calls[0].body.token === "123456" && e.calls[1].method === "PUT" && e.calls[1].url.endsWith("/auth/v1/user") && e.calls[1].headers.Authorization === "Bearer A");
    check("reset code: signed in after, new password not stored", r.ok && e.store.has("thenex.session") && ![...e.store.values()].some((v) => v.includes("new-secret-pw")));
    const w = env({ dom: false, responses: [{ status: 403, body: { msg: "Token has expired or is invalid" } }] });
    const r2 = await w.auth.finishReset("a@b.co", "999999", "new-secret-pw");
    check("reset code: wrong code explained, password unchanged", !r2.ok && /code is wrong or too old/.test(r2.error) && w.calls.length === 1);
    const n = env({ dom: false });
    const r3 = await n.auth.finishReset("a@b.co", "abc", "pw");
    check("reset code: malformed code refused before any request", !r3.ok && n.calls.length === 0);
  }

  // ---- account deletion request -------------------------------------------------------------------
  const signedInStore = () => new Map([["thenex.session", JSON.stringify({ access_token: "A", refresh_token: "R", expires_at: now() + 3000, user: { id: "u1", email: "a@b.co" } })]]);
  {
    const e = env({ dom: false });
    const r = await e.auth.requestDeletion();
    check("deletion: signed out -> asks to sign in, sends nothing", !r.ok && /Sign in first/.test(r.error) && e.calls.length === 0);
  }
  {
    const e = env({ dom: false, store: signedInStore(), responses: [{ status: 404, body: { message: "Function not found" } }] });
    await e.auth.restore();
    const r = await e.auth.requestDeletion();
    check("deletion: calls the server function with the user's token", e.calls[0].url === "https://abc.supabase.co/functions/v1/request-account-deletion" && e.calls[0].headers.Authorization === "Bearer A" && e.calls[0].body.confirm === true);
    check("deletion: not deployed -> says plainly it could not be sent and how to ask", !r.ok && r.notSetUp && /could not be sent/.test(r.error) && /Report a problem/.test(r.error));
    check("deletion: failed request keeps the session", e.store.has("thenex.session"));
  }
  {
    const e = env({ dom: false, store: signedInStore(), responses: [{ status: 200, body: { status: "deleted" } }] });
    await e.auth.restore();
    const r = await e.auth.requestDeletion();
    check("deletion: done -> signed out locally, protection message", r.ok && r.deleted && !e.store.has("thenex.session") && e.auth.getSession() === null && /keeps protecting/.test(r.message));
  }
  {
    const e = env({ dom: false, store: signedInStore(), responses: [{ status: 202, body: { status: "received" } }] });
    await e.auth.restore();
    const r = await e.auth.requestDeletion();
    // sprint F2 (critic): neutral wording, no promise that no server path backs
    check("deletion: received -> 'Request sent', no promise", r.ok && r.received && /^Request sent/.test(r.message) && !/will be deleted|you will get an email/i.test(r.message) && e.store.has("thenex.session"));
    const off = env({ dom: false, store: signedInStore(), responses: ["offline"] });
    await off.auth.restore();
    const r2 = await off.auth.requestDeletion();
    check("deletion: offline -> could not be sent", !r2.ok && /could not be sent/.test(r2.error));
  }
  {
    // the confirmation in the Computers page needs the tick box; Cancel sends nothing
    const store = signedInStore();
    const e = env({ store, responses: [{ status: 200, body: { status: "deleted" } }] });
    await e.auth.gate(() => {});
    const panel = e.get("account-panel");
    await findBy(panel, (n) => n.textContent === "Ask to delete my account").fire("click");
    check("deletion screen explains what is deleted and what stays", /What is deleted/.test(textOf(panel)) && /What stays: everything on this computer/.test(textOf(panel)));
    await findBy(panel, (n) => n.textContent === "Send deletion request").fire("click");
    check("deletion: not sent until the box is ticked", e.calls.length === 0 && /Tick the box first/.test(textOf(panel)));
    findBy(panel, (n) => n.type === "checkbox").checked = true;
    await findBy(panel, (n) => n.textContent === "Send deletion request").fire("click");
    check("deletion: sent once after the tick, then signed out", e.calls.length === 1 && e.auth.getSession() === null && /Sign in to see your computers/.test(textOf(panel)));
  }

  // ---- sign-out remembers the choice so the next launch does not ask again ------------------------
  {
    const e = env({ dom: false, store: signedInStore(), responses: [{ status: 204, body: null }] });
    await e.auth.restore();
    await e.auth.signOut();
    check("sign-out: next launch opens straight to the dashboard", e.store.get("thenex.signin.choice") === "skip" && e.auth.shouldOfferSignIn() === false);
  }

  console.log(failures ? `\n${failures} FAILED` : "\nAll sign-in-optional tests passed");
  process.exit(failures ? 1 : 0);
})();
