// sprint F16: Online file check (technical name: opt-in cloud reputation lookup).
// Settings card, consent screen and the report-only line on a file check result.
// Off by default. With no reputation server set up it says "Not active yet" and cannot be switched on.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.NexReputation = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const NOT_ACTIVE = "Not active yet: no reputation server set up.";
  const TECH = "Advanced: opt-in cloud reputation lookup. Sends {\"sha256\": \"<64 hex>\"} by HTTPS POST to the server named by an administrator in reputation_server.json (protected data folder). No redirects, 8-second limit, answers over 4 KB are ignored. Files on the never-scan list or in trusted work folders are never looked up. The server sees the request's IP address and time, as with any web request.";

  /** What the Settings card shows for a status from the app (anything malformed counts as not set up). */
  function describe(status) {
    const s = status && typeof status === "object" ? status : {};
    const ready = s.server_set_up === true;
    const on = ready && s.on === true;
    let label = NOT_ACTIVE;
    if (ready) label = on ? "On. Only file fingerprints are sent." : "Off. Nothing is sent.";
    const host = ready && typeof s.server_host === "string" ? s.server_host : "";
    return { ready, on, label, host, canSwitch: ready, tone: on ? "green" : "gray" };
  }

  /** The consent screen, in plain words: what is sent, to whom, how often, how to turn it off. */
  function consentText(host) {
    const where = host ? `the reputation server set up for this app (${host})` : "the reputation server set up for this app";
    return [
      ["What is sent", "Only a fingerprint of each file you check: a 64-character code (a SHA-256 hash) that stands for the file. Never the file's name, where it is or what is inside it. Like any website, the server can also see your internet (IP) address and when you asked."],
      ["Who gets it", `${where.charAt(0).toUpperCase()}${where.slice(1)}.`],
      ["How often", "Once for each file you drop on The Nex to check. Nothing is sent in the background."],
      ["What you get", "A note on the result: known harmful, known safe, or not seen before. It never moves or deletes anything."],
      ["How to turn it off", "Settings, Online file check, switch it off. Sending stops at once."],
    ];
  }

  /** The path to look up for result `index`, only when the drop and the results clearly line up. */
  function pathFor(paths, results, index) {
    if (!Array.isArray(paths) || !Array.isArray(results) || paths.length !== results.length) return null;
    const path = paths[index];
    const result = results[index];
    if (typeof path !== "string" || !result || typeof result.name !== "string") return null;
    const base = path.split(/[\\/]/).pop();
    return base === result.name ? path : null;
  }

  /** The line added to a file check result (report only); null when nothing should be shown. */
  function resultLine(answer) {
    if (!answer || typeof answer.reason !== "string" || !answer.reason) return null;
    return answer.reason.slice(0, 300);
  }

  function start() {
    const tauri = typeof window !== "undefined" ? window.__TAURI__ : null;
    const invoke = tauri && tauri.core && typeof tauri.core.invoke === "function" ? tauri.core.invoke : null;
    const grid = document.querySelector("#page-settings .settings-grid");
    if (!invoke || !grid) return;
    let current = describe(null);

    const panel = document.createElement("div");
    panel.className = "panel";
    panel.id = "reputation-panel";
    const head = document.createElement("div");
    head.className = "panel-head";
    const h2 = document.createElement("h2");
    h2.textContent = "Online file check";
    head.append(h2);
    const row = document.createElement("div");
    row.className = "row";
    const text = document.createElement("div");
    const titleRow = document.createElement("div");
    titleRow.className = "row-title";
    const h3 = document.createElement("h3");
    h3.textContent = "Ask a reputation server about files you check";
    const pill = document.createElement("span");
    pill.className = "pill status";
    pill.id = "reputation-state";
    titleRow.append(h3, pill);
    const about = document.createElement("p");
    about.className = "muted";
    about.textContent = "Off unless you turn it on. When on, only a file's fingerprint is sent, never its name or contents. The answer is a note on the result; nothing is moved or deleted.";
    const note = document.createElement("p");
    note.className = "muted small";
    note.setAttribute("role", "status");
    const advanced = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = "Advanced";
    const tech = document.createElement("p");
    tech.className = "muted small mono";
    tech.textContent = TECH;
    advanced.append(summary, tech);
    text.append(titleRow, about, note, advanced);
    const toggle = document.createElement("button");
    toggle.className = "switch";
    toggle.type = "button";
    toggle.setAttribute("role", "switch");
    toggle.setAttribute("aria-label", "Online file check");
    row.append(text, toggle);
    panel.append(head, row);
    const privacy = Array.from(grid.children).find((el) => /Privacy/.test(el.textContent || ""));
    grid.insertBefore(panel, privacy || null);

    function show(status) {
      current = describe(status);
      pill.textContent = current.ready ? (current.on ? "On" : "Off") : "Not active yet";
      pill.className = `pill status ${current.tone}`;
      note.textContent = current.label;
      toggle.setAttribute("aria-checked", current.on ? "true" : "false");
      toggle.disabled = !current.canSwitch;
      toggle.title = current.canSwitch ? "" : NOT_ACTIVE;
    }

    function ask(host) {
      return new Promise((resolve) => {
        const dialog = document.createElement("dialog");
        dialog.className = "panel";
        const title = document.createElement("h2");
        title.textContent = "Turn on Online file check?";
        dialog.append(title);
        const list = document.createElement("dl");
        for (const [term, value] of consentText(host)) {
          const dt = document.createElement("dt");
          dt.textContent = term;
          const dd = document.createElement("dd");
          dd.textContent = value;
          list.append(dt, dd);
        }
        const buttons = document.createElement("div");
        buttons.className = "button-group";
        const yes = document.createElement("button");
        yes.className = "btn btn-ink";
        yes.type = "button";
        yes.textContent = "Turn on";
        const no = document.createElement("button");
        no.className = "btn";
        no.type = "button";
        no.textContent = "Not now";
        buttons.append(no, yes);
        dialog.append(list, buttons);
        const done = (answer) => { dialog.close(); dialog.remove(); resolve(answer); };
        yes.addEventListener("click", () => done(true));
        no.addEventListener("click", () => done(false));
        dialog.addEventListener("cancel", (event) => { event.preventDefault(); done(false); });
        document.body.append(dialog);
        dialog.showModal();
        no.focus();
      });
    }

    toggle.addEventListener("click", async () => {
      if (!current.canSwitch) { note.textContent = NOT_ACTIVE; return; }
      const want = !current.on;
      if (want && !(await ask(current.host))) return;
      try { show(await invoke("reputation_set", { on: want })); }
      catch (e) { note.textContent = String(e); }
    });

    invoke("reputation_status").then(show).catch(() => show(null));
  }

  /** Adds the report-only online line to one checked file, when the owner turned it on. */
  async function annotate(item, path) {
    const tauri = typeof window !== "undefined" ? window.__TAURI__ : null;
    const invoke = tauri && tauri.core && typeof tauri.core.invoke === "function" ? tauri.core.invoke : null;
    if (!invoke || !item || typeof path !== "string") return;
    let status;
    try { status = describe(await invoke("reputation_status")); } catch (e) { return; }
    if (!status.on) return;
    let answer;
    try { answer = await invoke("reputation_check", { path }); } catch (e) { return; }
    const line = resultLine(answer);
    if (!line) return;
    const p = document.createElement("p");
    p.className = "check-line";
    p.textContent = line;
    item.insertBefore(p, item.querySelector(".check-facts"));
  }

  if (typeof window !== "undefined" && typeof document !== "undefined") {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
    else start();
  }

  return { NOT_ACTIVE, describe, consentText, pathFor, resultLine, start, annotate };
});
