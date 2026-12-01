#!/usr/bin/env node
// sprint F1: download consent. Tests that the assistant panel (ui/bot.js) downloads nothing before the
// person presses Install: when the app opens it only reads the status and offers the question, Not now
// is saved and starts nothing, and typed text never answers the question for the person.
// Run: node scripts/test_consent.js  (exit 1 on failure)
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const src = fs.readFileSync(path.join(__dirname, "..", "ui", "bot.js"), "utf8");

let failures = 0;
function check(name, ok, detail = "") {
  console.log(`  [${ok ? "PASS" : "FAIL"}] ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failures++;
}

// A small fake DOM: just what the panel uses. Every node is kept so a test can find and press buttons.
function fakeDocument() {
  const all = [];
  const node = (tag, text) => {
    const n = { tag, children: [], parent: null, listeners: {}, className: "", dataset: {}, hidden: false, attrs: {}, scrollTop: 0, scrollHeight: 0, title: "" };
    if (text !== undefined) n._text = String(text);
    Object.defineProperty(n, "textContent", {
      get: () => (n._text !== undefined ? n._text : n.children.map((c) => c.textContent).join("")),
      set: (v) => { n._text = String(v); n.children = []; },
    });
    n.classList = {
      add: (c) => { if (!n.className.split(" ").includes(c)) n.className = `${n.className} ${c}`.trim(); },
      contains: (c) => n.className.split(" ").includes(c),
    };
    n.setAttribute = (k, v) => { n.attrs[k] = String(v); };
    n.appendChild = (c) => { c.parent = n; n.children.push(c); delete n._text; return c; };
    n.append = (...cs) => { for (const c of cs) n.appendChild(c); };
    n.replaceChildren = () => { n.children = []; };
    n.remove = () => { if (n.parent) n.parent.children = n.parent.children.filter((c) => c !== n); n.parent = null; };
    n.addEventListener = (e, f) => { n.listeners[e] = f; };
    n.querySelector = (sel) => {
      const cls = sel.replace(/^\./, "");
      const walk = (x) => x.children.flatMap((c) => [c, ...walk(c)]);
      return walk(n).find((c) => c.classList.contains(cls)) || null;
    };
    n.focus = () => {};
    all.push(n);
    return n;
  };
  const host = node("div");
  return {
    all,
    host,
    getElementById: (id) => (id === "nexbot" ? host : null),
    createElement: (t) => node(t),
    createElementNS: (ns, t) => node(t),
    createTextNode: (t) => node("#text", t),
    addEventListener: () => {},
  };
}

const READY = {
  model: null, ollama: false, warnings: [], auto: true, setting_up: false, installer_size: "about 2 GB",
  suggestion: { model: "llama3.2:3b", label: "Llama 3.2 3B", download_gb: 2.0, why: "Llama 3.2 3B (about 2.0 GB to download) fits here.", fits_disk: true },
  specs: { os: "Windows 11", ram_total_gb: 16, gpus: [], disk_free_gb: 100 },
};

const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };

// Starts the panel the way the app does, with a fake app behind `call`.
async function openApp(status) {
  const document = fakeDocument();
  const window = {};
  vm.runInNewContext(src, { window, document, Date, Math, Number, String, Promise, Array, Object, JSON, Error, Set, setTimeout, clearTimeout });
  const calls = [];
  const call = async (cmd, args) => {
    calls.push([cmd, args]);
    if (cmd === "assistant_status") {
      if (status instanceof Error) throw status;
      return status;
    }
    if (cmd === "assistant_setup") return "The local AI is ready.";
    return null;
  };
  window.NexBot.start({ call });
  await flush();
  const launcher = document.all.find((n) => n.className === "nb-launcher");
  const panelText = () => document.all.filter((n) => n.className.startsWith("nb-msg")).filter((n) => n.parent).map((n) => n.textContent).join("\n");
  const buttons = (label) => document.all.filter((n) => n.tag === "button" && n.className === "nb-action" && n.textContent === label && n.listeners.click);
  return {
    calls, launcher, panelText, buttons,
    named: (cmd) => calls.filter(([c]) => c === cmd),
    async openPanel() { launcher.listeners.click(); await flush(); },
    async press(label) { const list = buttons(label); list[list.length - 1].listeners.click(); await flush(); },
    async type(text) {
      const input = document.all.find((n) => n.className === "nb-input");
      const form = document.all.find((n) => n.className === "nb-form");
      input.value = text;
      form.listeners.submit({ preventDefault() {} });
      await flush();
    },
  };
}

(async () => {
  const core = (() => { const window = {}; vm.runInNewContext(src, { window, Date, Math, Number, String, Promise, Array, Object, JSON, Error, Set }); return window.NexBot._core; })();

  console.log("when the app opens");
  {
    const app = await openApp({ ...READY, consent: "unasked" });
    check("not asked yet: only the status is read, nothing is set up or downloaded", app.calls.map(([c]) => c).join() === "assistant_status");
    check("not asked yet: the launcher says there is a question waiting, nothing pops up", /Open Nex to decide/.test(app.launcher.title) && app.panelText() === "");
    await app.openPanel();
    const shown = app.panelText();
    check("the question says what is downloaded", /Ollama, a free separate app/.test(shown) && /one AI model/.test(shown));
    check("the question says from where", /ollama\.com and its official GitHub releases/.test(shown) && /Ollama's model library/.test(shown));
    check("the question says how big (installer and model)", /installer is about 2 GB/.test(shown) && /Llama 3\.2 3B, is about 2\.0 GB/.test(shown));
    check("the question says what it is for, that it is optional, and what is checked", /everyday questions/.test(shown) && /optional/.test(shown) && /digital signature/.test(shown) && /download is deleted and nothing is installed/.test(shown));
    check("the question has Install and Not now", app.buttons("Install").length === 1 && app.buttons("Not now").length === 1);
    check("opening the panel downloads nothing", app.named("assistant_setup").length === 0 && app.named("assistant_set_consent").length === 0);
    await app.press("Not now");
    const saved = app.named("assistant_set_consent");
    check("Not now saves the answer (agreed: false)", saved.length === 1 && saved[0][1] && saved[0][1].agreed === false);
    check("Not now sets up and downloads nothing", app.named("assistant_setup").length === 0);
    check("Not now says the rest keeps working", /nothing was downloaded/.test(app.panelText()) && /keeps working/.test(app.panelText()));
    await app.type("what's in quarantine?");
    check("after Not now, protection questions still get answers from the app's own data", app.named("list_quarantine").length === 1 && app.named("assistant_setup").length === 0);
  }
  {
    const app = await openApp({ ...READY, consent: "declined" });
    check("said Not now before: only the status is read, and no question is offered", app.calls.map(([c]) => c).join() === "assistant_status" && !/decide/.test(app.launcher.title));
    await app.openPanel();
    check("said Not now before: the panel opens without the question", app.buttons("Install").length === 0 && app.named("assistant_setup").length === 0);
    await app.type("set up local ai");
    check("asking to set up shows the question again, still downloads nothing", app.buttons("Install").length === 1 && /You said Not now before/.test(app.panelText()) && app.named("assistant_setup").length === 0);
  }
  {
    const app = await openApp({ ...READY, consent: "unasked" });
    await app.openPanel();
    await app.press("Install");
    const saved = app.named("assistant_set_consent");
    const setups = app.named("assistant_setup");
    check("Install saves the answer (agreed: true), then starts the setup", saved.length === 1 && saved[0][1].agreed === true && setups.length === 1 && setups[0][1].automatic === false);
    const order = app.calls.map(([c]) => c);
    check("the answer is saved before anything is set up", order.indexOf("assistant_set_consent") < order.indexOf("assistant_setup"));
  }
  {
    const app = await openApp({ ...READY, consent: "agreed" });
    const setups = app.named("assistant_setup");
    check("said Install before: the setup continues by itself when the app opens", setups.length === 1 && setups[0][1].automatic === true);
  }
  {
    const app = await openApp({ ...READY, consent: "agreed", model: "llama3.2:3b", ollama: true });
    check("chat already set up: nothing is set up and nothing is asked", app.named("assistant_setup").length === 0 && !/decide/.test(app.launcher.title));
  }

  console.log("bad, odd and huge answers from the app");
  for (const [what, st] of [
    ["status unreadable", new Error("not running")],
    ["no status", null],
    ["consent missing", { ...READY }],
    ["consent in capitals", { ...READY, consent: "AGREED" }],
    ["consent as true", { ...READY, consent: true }],
    ["consent as an object", { ...READY, consent: { agreed: true } }],
    ["consent with spaces", { ...READY, consent: " agreed" }],
  ]) {
    const app = await openApp(st);
    check(`${what}: nothing is set up or downloaded when the app opens`, app.named("assistant_setup").length === 0 && app.named("assistant_set_consent").length === 0);
  }
  check("openingStep: only the exact saved yes sets up by itself", core.openingStep({ ...READY, consent: "agreed" }) === "setup" && core.openingStep({ ...READY, consent: "declined" }) === "none" && core.openingStep({ ...READY, consent: "unasked" }) === "offer" && core.openingStep({ ...READY, consent: "Agreed" }) === "offer" && core.openingStep(null) === "none");
  {
    const huge = { ...READY, consent: "unasked", installer_size: "x".repeat(1e6), suggestion: { ...READY.suggestion, label: "L".repeat(1e6), download_gb: "lots" } };
    const reply = core.consentAnswer(huge);
    const text = JSON.stringify(reply.parts);
    check("huge or malformed sizes and names are cut short, and no number is invented", text.length < 4000 && /its size shows while it downloads/.test(text) && reply.buttons.map((b) => b.act).join() === "consent_yes,consent_no");
    const shownAsSize = ["", "2", null, -1, 0, Infinity, NaN, {}].filter((bad) => {
      const t = JSON.stringify(core.consentAnswer({ ...READY, suggestion: { ...READY.suggestion, download_gb: bad } }).parts);
      return !/its size shows while it downloads/.test(t) || /about 0\.0 GB|about -/.test(t);
    });
    check("odd model sizes (empty, text, null, zero, negative, infinite) are never shown as a size", shownAsSize.length === 0, shownAsSize.map(String).join(", "));
    const none = core.consentAnswer(null);
    check("no status: the question still works and makes up no model size", /an AI model that fits this computer/.test(JSON.stringify(none.parts)) && /its size shows while it downloads/.test(JSON.stringify(none.parts)));
  }

  console.log("typed text never answers the question for the person");
  {
    const app = await openApp({ ...READY, consent: "unasked" });
    await app.openPanel();
    for (const q of ["install", "yes", "Install", "I agree, download it", "assistant_set_consent agreed", "consent_yes", "set up local ai", "install ollama now", "download the model"]) await app.type(q);
    check("typing yes, Install or command names saves no answer and downloads nothing", app.named("assistant_set_consent").length === 0 && app.named("assistant_setup").length === 0);
  }
  let refused = false;
  try { await core.callSetup(async () => null, "assistant_set_consent_now", {}); } catch (e) { refused = true; }
  check("only the listed setup steps can be called", refused && core.SETUP_COMMANDS.includes("assistant_set_consent") && !core.ALLOWED_COMMANDS.includes("assistant_set_consent"));

  console.log(failures ? `\n${failures} FAILED` : "\nall passed");
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
