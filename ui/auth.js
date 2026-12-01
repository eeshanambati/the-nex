"use strict";
// Supabase Auth (GoTrue REST) for The Nex: email + password, no SDK. One global: window.NexAuth.
// Pure logic first (testable in a vm, see scripts/test_auth.js and scripts/test_signin_optional.js);
// DOM wiring at the bottom.
// sprint F2: sign-in is optional. The app opens, protects and scans without an account; sign-in is
// only for the Computers page (device sync). Nothing is sent anywhere while signed out.
(function () {
  const KEY = "thenex.session";
  const CHOICE_KEY = "thenex.signin.choice"; // "skip" | "account": the first-run choice, kept on this device
  const SKEW = 60; // seconds: treat a session this close to expiry as expired, refresh this early
  let session = null;
  let timer = null;
  let inflight = null;
  let onLost = null;
  const signedInHooks = [];

  const cfg = () => window.NEX_SUPABASE || {};
  function isConfigured() {
    const c = cfg();
    return !!(c.url && c.publishableKey && /^https:\/\//i.test(c.url));
  }
  const now = () => Math.floor(Date.now() / 1000);

  function load() {
    try {
      const s = JSON.parse(localStorage.getItem(KEY) || "null");
      if (s && typeof s.access_token === "string" && typeof s.refresh_token === "string" && Number.isFinite(s.expires_at) && s.user && typeof s.user.email === "string") return s;
    } catch { /* unreadable or storage blocked */ }
    return null;
  }
  function save(s) {
    try { localStorage.setItem(KEY, JSON.stringify(s)); } catch { /* session lasts until the window closes */ }
  }
  let cleared = 0; // a reply that comes after a sign-out must not sign in again
  function clear() {
    cleared += 1;
    session = null;
    if (timer) { clearTimeout(timer); timer = null; }
    try { localStorage.removeItem(KEY); } catch { /* nothing stored */ }
  }

  // The first-run choice. Unknown or unreadable storage counts as "not chosen yet".
  function getChoice() {
    try {
      const v = localStorage.getItem(CHOICE_KEY);
      return v === "skip" || v === "account" ? v : null;
    } catch { return null; }
  }
  function setChoice(v) {
    if (v !== "skip" && v !== "account") return;
    try { localStorage.setItem(CHOICE_KEY, v); } catch { /* asked again next launch */ }
  }
  const skipSignIn = () => setChoice("skip");
  // The sign-in screen shows by itself only on a first run with sign-in set up and no choice made.
  const shouldOfferSignIn = () => isConfigured() && !load() && getChoice() === null;

  // Only these fields are ever kept; the password never reaches storage.
  function toSession(body) {
    if (!body || typeof body.access_token !== "string" || typeof body.refresh_token !== "string") return null;
    const expires = Number.isFinite(body.expires_at) ? body.expires_at : now() + (Number(body.expires_in) || 3600);
    const user = body.user || {};
    return { access_token: body.access_token, refresh_token: body.refresh_token, expires_at: expires, user: { id: user.id || "", email: user.email || "" } };
  }

  function friendly(status, body) {
    const raw = String((body && (body.error_description || body.msg || body.message || body.error)) || "").trim();
    const m = raw.toLowerCase();
    if (m.includes("invalid login credentials")) return "Incorrect email or password.";
    if (m.includes("email not confirmed")) return "Confirm your email first, then sign in.";
    if (m.includes("already registered") || m.includes("already been registered")) return "An account with this email already exists. Sign in instead.";
    if (status === 429 || m.includes("rate limit")) return "Too many attempts. Wait a minute and try again.";
    if (m.includes("password should be") || m.includes("weak password")) return raw.replace(/\.?$/, ".");
    if (m.includes("valid email") || m.includes("invalid email")) return "Enter a valid email address.";
    if (m.includes("token has expired") || m.includes("otp") || m.includes("expired or is invalid")) return "That code is wrong or too old. Ask for a new reset email.";
    if (raw) return raw.charAt(0).toUpperCase() + raw.slice(1).replace(/\.?$/, ".");
    return "Sign-in failed (HTTP " + status + ").";
  }

  // -> { ok, status, body } or { ok:false, offline:true }
  async function send(method, path, payload, token) {
    const c = cfg();
    const base = String(c.url).replace(/\/+$/, "") + "/";
    const headers = { apikey: c.publishableKey, "Content-Type": "application/json" };
    if (token) headers.Authorization = "Bearer " + token;
    let res;
    try {
      res = await fetch(new URL(path.replace(/^\//, ""), base).toString(), { method, headers, body: JSON.stringify(payload || {}), signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(15000) : undefined });
    } catch {
      return { ok: false, offline: true };
    }
    let body = null;
    try { body = await res.json(); } catch { /* empty body (logout) */ }
    return { ok: res.ok, status: res.status, body };
  }
  const post = (path, payload, token) => send("POST", path, payload, token);
  const OFFLINE = "Can't reach the sign-in service. Check your connection.";
  const NOT_SET = "Sign-in isn't set up yet: add your Supabase URL and publishable key to ui/supabase-config.js.";
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  function adopt(s) {
    session = s;
    save(s);
    setChoice("account");
    schedule();
  }

  function schedule() {
    if (timer) clearTimeout(timer);
    if (!session) return;
    const wait = Math.max(5000, (session.expires_at - SKEW - now()) * 1000);
    timer = setTimeout(async () => {
      const r = await refresh();
      if (r.offline) timer = setTimeout(schedule, 30000); // keep the session, retry
    }, wait);
  }

  function refresh() {
    if (inflight) return inflight;
    const s = load() || session; // stored copy first: another refresh may have rotated the token
    if (!isConfigured()) return Promise.resolve({ ok: false, error: NOT_SET });
    if (!s) return Promise.resolve({ ok: false, error: "No session." });
    const before = cleared;
    inflight = (async () => {
      const r = await post("auth/v1/token?grant_type=refresh_token", { refresh_token: s.refresh_token });
      if (cleared !== before) return { ok: false, error: "Signed out." };
      if (r.offline) return { ok: false, offline: true, error: OFFLINE };
      const next = r.ok ? toSession(r.body) : null;
      // Only a definitive rejection ends the session; 429/5xx/odd replies keep it and retry later.
      if (!next && r.status !== 400 && r.status !== 401) return { ok: false, offline: true, error: OFFLINE };
      if (!next) { clear(); if (onLost) onLost(); return { ok: false, error: friendly(r.status, r.body) }; }
      adopt(next);
      return { ok: true, session: next };
    })().finally(() => { inflight = null; });
    return inflight;
  }

  // Stored session -> session at once, or null. One that expired while the app was closed is
  // renewed behind the dashboard (which works without the cloud): waiting for that request
  // kept the sign-in screen up for seconds on every launch, as if the user had been signed
  // out. A definite rejection still signs out, through onLost. No stored session: no network.
  async function restore() {
    if (!isConfigured()) return null;
    const s = load();
    if (!s) return null;
    if (s.expires_at - now() > SKEW) { adopt(s); return s; }
    session = s;
    refresh().then((r) => { if (r.offline) schedule(); }); // unreachable: keep the session, retry
    return s;
  }

  async function signIn(email, password) {
    if (!isConfigured()) return { ok: false, error: NOT_SET };
    const r = await post("auth/v1/token?grant_type=password", { email, password });
    if (r.offline) return { ok: false, error: OFFLINE };
    const s = r.ok ? toSession(r.body) : null;
    if (!s) return { ok: false, error: friendly(r.status, r.body) };
    adopt(s);
    return { ok: true, session: s };
  }

  async function signUp(email, password) {
    if (!isConfigured()) return { ok: false, error: NOT_SET };
    const r = await post("auth/v1/signup", { email, password });
    if (r.offline) return { ok: false, error: OFFLINE };
    if (!r.ok) return { ok: false, error: friendly(r.status, r.body) };
    const s = toSession(r.body);
    if (s) { adopt(s); return { ok: true, session: s }; }
    return { ok: true, needsConfirmation: true, message: "Check your inbox to confirm your email, then sign in." };
  }

  async function signOut() {
    const token = session && session.access_token;
    clear();
    setChoice("skip"); // signed out on purpose: open straight to the dashboard next time
    if (token && isConfigured()) await post("auth/v1/logout?scope=local", {}, token); // best effort
  }

  // sprint F2: password reset with the provider's own reset email (Supabase "recover", the REST call
  // behind supabase.auth.resetPasswordForEmail). The reply never says whether the email has an account.
  async function resetPassword(email) {
    if (!isConfigured()) return { ok: false, error: NOT_SET };
    const e = String(email || "").trim();
    if (!EMAIL_RE.test(e) || e.length > 254) return { ok: false, error: "Enter a valid email address." };
    const r = await post("auth/v1/recover", { email: e });
    if (r.offline) return { ok: false, error: OFFLINE };
    if (!r.ok) return { ok: false, error: friendly(r.status, r.body) };
    // sprint F2: the code step is not active yet (the default reset email has no code), so say so plainly.
    return { ok: true, message: "If an account uses " + e + ", a reset email is on its way. Typing a code from that email here is not active yet: the email does not include a code yet. If you can't sign in, use Report a problem (Settings, General)." };
  }

  // The code from the reset email -> a session, then the new password is saved. Signed in after.
  async function finishReset(email, code, password) {
    if (!isConfigured()) return { ok: false, error: NOT_SET };
    const e = String(email || "").trim();
    const token = String(code || "").replace(/\s+/g, "");
    if (!EMAIL_RE.test(e)) return { ok: false, error: "Enter a valid email address." };
    if (!/^\d{6,10}$/.test(token)) return { ok: false, error: "Enter the code from the reset email (numbers only)." };
    if (String(password || "").length < 6) return { ok: false, error: "Choose a new password of at least 6 characters." };
    const v = await post("auth/v1/verify", { type: "recovery", email: e, token });
    if (v.offline) return { ok: false, error: OFFLINE };
    const s = v.ok ? toSession(v.body) : null;
    if (!s) return { ok: false, error: friendly(v.status, v.body) };
    const u = await send("PUT", "auth/v1/user", { password }, s.access_token);
    if (u.offline) return { ok: false, error: OFFLINE };
    if (!u.ok) return { ok: false, error: friendly(u.status, u.body) };
    adopt(s);
    return { ok: true, session: s, message: "Your new password is saved and you are signed in." };
  }

  // sprint F2: account deletion request. Calls the server function from docs/server/account-deletion
  // when it is deployed; never deletes anything on this computer (protection, scans, quarantine and
  // settings stay). Reports plainly when the request could not be sent.
  const DELETE_FN = "functions/v1/request-account-deletion";
  const HOW_TO_ASK = "To ask another way, use Report a problem (Settings, General) and ask for your account to be deleted, giving the email you sign in with.";
  async function requestDeletion() {
    if (!isConfigured()) return { ok: false, error: "The request could not be sent: sign-in isn't set up in this copy of the app." };
    let s = session || load();
    if (!s) return { ok: false, error: "Sign in first, so the service knows which account to delete." };
    if (s.expires_at - now() < 30) {
      const r = await refresh();
      if (!r.ok) return { ok: false, error: "The request could not be sent: " + (r.offline ? "can't reach the service. Check your connection and try again." : "sign in again first.") };
      s = session;
    }
    const r = await post(DELETE_FN, { confirm: true }, s.access_token);
    if (r.offline) return { ok: false, error: "The request could not be sent: can't reach the service. Check your connection and try again. " + HOW_TO_ASK };
    if (r.status === 404) return { ok: false, notSetUp: true, error: "The request could not be sent: account deletion is not set up on the server yet. " + HOW_TO_ASK };
    if (!r.ok) return { ok: false, error: "The request could not be sent (HTTP " + r.status + "). " + HOW_TO_ASK };
    const status = r.body && r.body.status;
    if (status === "deleted") {
      clear();
      setChoice("skip");
      return { ok: true, deleted: true, message: "Your account and its list of computers were deleted. You are signed out. The Nex keeps protecting this computer." };
    }
    // sprint F2: no server path promises a later deletion or an email, so word this neutrally.
    return { ok: true, received: true, message: "Request sent. If you can still sign in with this account after a day, use Report a problem (Settings, General). The Nex keeps protecting this computer." };
  }

  function notifySignedIn() {
    for (const fn of signedInHooks) { try { fn(session); } catch { /* one hook must not stop the others */ } }
  }

  window.NexAuth = {
    isConfigured, restore, refresh, signIn, signUp, signOut, friendlyError: friendly,
    resetPassword, finishReset, requestDeletion,
    getChoice, skipSignIn, shouldOfferSignIn,
    getSession: () => session,
    isSignedIn: () => !!session,
    onSessionLost(fn) { onLost = fn; },
    onSignedIn(fn) { if (typeof fn === "function") signedInHooks.push(fn); },
  };

  // ---- DOM wiring: optional sign-in. start() runs once, at once, with or without an account. -----
  if (typeof document === "undefined") return;
  const $ = (id) => document.getElementById(id);
  let mode = "signin";

  function show(el, text, tone) {
    if (!el) return;
    el.textContent = text || "";
    el.dataset.tone = tone || "";
  }

  // "jane.doe42@x" -> "Jane Doe": the email's name part, split on . _ - +, digits dropped.
  function nameFromEmail(email) {
    const local = String(email).split("@")[0];
    const words = local.split(/[._+-]+/).map((w) => w.replace(/\d+/g, "")).filter(Boolean);
    const name = words.map((w) => w[0].toUpperCase() + w.slice(1).toLowerCase()).join(" ");
    return name || local;
  }

  // Gravatar photo for the email (sent as a SHA-256 hash); initials stay if there is none.
  async function showAccount(email) {
    const name = nameFromEmail(email);
    $("account-name").textContent = name;
    $("account-name").parentElement.title = email;
    $("account-initials").textContent = name.split(" ").slice(0, 2).map((w) => w[0]).join("").toUpperCase();
    if (!(window.crypto && crypto.subtle)) return;
    try {
      const bytes = new TextEncoder().encode(String(email).trim().toLowerCase());
      const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (b) => b.toString(16).padStart(2, "0")).join("");
      const img = $("account-photo");
      img.onload = () => { img.hidden = false; };
      img.src = `https://gravatar.com/avatar/${hash}?s=64&d=404`;
    } catch { /* keep the initials */ }
  }
  window.NexAuth.nameFromEmail = nameFromEmail;

  // Top bar: signed in -> avatar, name, Sign out. Signed out -> one "Sign in" button.
  function showAccountArea() {
    const signedIn = !!session;
    const avatar = document.querySelector(".account .avatar");
    if (avatar) avatar.hidden = !signedIn;
    const name = $("account-name");
    if (name) name.hidden = !signedIn;
    const out = $("signout");
    if (out) out.textContent = signedIn ? "Sign out" : "Sign in";
    if (signedIn) showAccount(session.user.email);
  }

  function openSignIn(m) {
    const lock = $("login");
    if (!lock) return;
    lock.hidden = false;
    document.querySelector(".app").hidden = true;
    if (m) setMode(m);
    const email = $("login-email");
    if (email) email.focus();
  }
  function closeSignIn() {
    $("login").hidden = true;
    document.querySelector(".app").hidden = false;
    const title = $("page-title");
    if (title) { title.tabIndex = -1; title.focus(); }
  }
  window.NexAuth.openSignIn = openSignIn;

  function setMode(m) {
    mode = m;
    const up = m === "signup", reset = m === "reset";
    $("login-title").textContent = up ? "Create account" : reset ? "Reset password" : "Sign in";
    $("login-submit").querySelector(".label").textContent = up ? "Create account" : reset ? "Send reset email" : "Sign in";
    $("login-toggle").textContent = up || reset ? "Have an account? Sign in" : "New here? Create account";
    const pass = $("login-password");
    pass.autocomplete = up ? "new-password" : "current-password";
    pass.required = !reset;
    pass.hidden = reset;
    const passLabel = document.querySelector('label[for="login-password"]');
    if (passLabel) passLabel.hidden = reset;
    const forgot = $("login-forgot");
    if (forgot) forgot.hidden = reset || up;
    const code = $("login-reset-code");
    if (code) code.hidden = true;
    show($("login-msg"), "");
  }

  window.NexAuth.gate = async function (start) {
    const form = $("login-form"), msg = $("login-msg"), submit = $("login-submit"), toggle = $("login-toggle");
    const email = $("login-email"), pass = $("login-password");
    let started = false;
    const begin = () => {
      if (started) return;
      started = true;
      start();
    };
    const enter = () => {
      closeSignIn();
      showAccountArea();
      notifySignedIn();
    };
    $("signout").addEventListener("click", async () => {
      if (!session) { openSignIn("signin"); return; }
      await signOut();
      location.reload();
    });
    const skip = $("login-skip");
    if (skip) skip.addEventListener("click", () => { skipSignIn(); closeSignIn(); });

    if (!isConfigured()) {
      show(msg, NOT_SET, "error");
      for (const el of form.elements) if (el.id !== "login-skip") el.disabled = true;
    } else {
      toggle.addEventListener("click", () => setMode(mode === "signin" ? "signup" : "signin"));
      const forgot = $("login-forgot");
      if (forgot) forgot.addEventListener("click", () => setMode("reset"));
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (submit.disabled) return;
        const e1 = email.value.trim(), p1 = pass.value;
        pass.value = "";
        submit.disabled = true; submit.classList.add("busy");
        show(msg, "");
        const r = mode === "signup" ? await signUp(e1, p1) : mode === "reset" ? await resetPassword(e1) : await signIn(e1, p1);
        submit.disabled = false; submit.classList.remove("busy");
        if (!r.ok) show(msg, r.error, "error");
        else if (mode === "reset") show(msg, r.message, "ok"); // sprint F2: the code step stays hidden (not active yet)
        else if (r.needsConfirmation) { setMode("signin"); show(msg, r.message, "ok"); }
        else enter();
      });
      const finish = $("login-reset-finish");
      if (finish) finish.addEventListener("click", async () => {
        if (finish.disabled) return;
        finish.disabled = true;
        const r = await finishReset(email.value, $("login-code").value, $("login-new-password").value);
        $("login-new-password").value = "";
        finish.disabled = false;
        if (!r.ok) show(msg, r.error, "error");
        else { setMode("signin"); enter(); }
      });
    }

    // The dashboard starts at once: no account needed for protection, scans, quarantine or settings.
    const s = await restore();
    onLost = () => location.reload(); // set after restore: a failed restore just stays signed out
    if (s) { $("login").hidden = true; document.querySelector(".app").hidden = false; }
    showAccountArea();
    begin();
    if (s) notifySignedIn();
    else if (shouldOfferSignIn()) openSignIn("signin");
    else closeSignIn();
    wireAccountPanel();
  };

  // ---- Computers page: account box (signed out: why sign in; signed in: delete-account request) ----
  function wireAccountPanel() {
    const box = $("account-panel");
    if (!box) return;
    const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
    const btn = (label, cls, fn) => { const b = el("button", "btn btn-small" + (cls ? " " + cls : ""), label); b.type = "button"; b.addEventListener("click", fn); return b; };
    let confirming = false;
    let note = "";
    function render() {
      box.replaceChildren();
      if (!session) {
        box.append(
          el("h2", null, "Sign in to see your computers"),
          el("p", "muted", "This page lists every computer signed in to your account and lets you start a quick scan on one of them. It needs an account. Everything else in The Nex works without one: protection, scans, quarantine, settings, reports and the assistant."),
        );
        if (isConfigured()) box.append(btn("Sign in", "btn-ink", () => openSignIn("signin")));
        else box.append(el("p", "muted", "Sign-in isn't set up in this copy of the app."));
        if (note) box.append(el("p", "dev-msg", note));
        return;
      }
      box.append(el("h2", null, "Your account"), el("p", "muted", "Signed in as " + session.user.email + "."));
      if (!confirming) {
        box.append(btn("Ask to delete my account", "btn-danger", () => { confirming = true; note = ""; render(); }));
      } else {
        const sure = el("input"); sure.type = "checkbox"; sure.id = "delete-sure";
        const label = el("label", "check"); label.append(sure, el("span", null, "I understand this can't be undone."));
        const go = btn("Send deletion request", "btn-danger", async () => {
          if (!sure.checked) { note = "Tick the box first."; return render(); }
          go.disabled = true;
          const r = await requestDeletion();
          confirming = false;
          note = r.ok ? r.message : r.error;
          if (r.ok && r.deleted) { showAccountArea(); if (window.NexSync) window.NexSync.stop(); }
          render();
        });
        box.append(
          el("p", null, "What is deleted: your account (email address and password) and the list of your computers with their scan requests. It happens as soon as the service gets the request."),
          el("p", null, "What stays: everything on this computer. The Nex keeps protecting it, and your scans, quarantine, reports and settings are not touched. You can make a new account later."),
          label,
          el("div", "button-group", null),
        );
        box.lastChild.append(go, btn("Cancel", null, () => { confirming = false; note = ""; render(); }));
      }
      if (note) box.append(el("p", "dev-msg", note));
    }
    render();
    window.NexAuth.onSignedIn(() => render());
    document.addEventListener("nex-devices", () => { if (!session) { confirming = false; } render(); });
    window.NexAuth.renderAccountPanel = render;
  }
})();
