// sprint F14: startup change alerts. The leftovers helper beside a quarantined file: what still
// starts by itself and mentions where the file used to be. Read-only; "turn this off" is not
// active yet. describe() is pure, so scripts/test_startup_leftovers.js can check it.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.NexLeftovers = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const MAX_SHOWN = 20;
  const MAX_TEXT = 300;
  const TITLE = "Set to start by itself";
  const NOT_READY = "Turn on Startup change alerts in Settings to see whether this file was also set to start by itself.";
  const NONE = "Nothing in the startup places The Nex watches mentions where this file was. Your own account's Run key, Startup folder and launch agents are not checked yet, so look there too.";
  const FOUND = "These may try to start the file again. Nothing was changed. Turning them off from here is not active yet: you can switch them off yourself in your system's startup settings.";
  const FAILED = "Could not look for startup leftovers right now.";

  function clip(text) {
    const s = String(text == null ? "" : text);
    return s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT - 1)}…` : s;
  }

  /** { title, lines, note } for a result from the startup_leftovers command (or null on error). */
  function describe(result) {
    if (result === null) return { title: TITLE, lines: [], note: FAILED };
    if (!result || typeof result !== "object" || result.ready !== true) return { title: TITLE, lines: [], note: NOT_READY };
    const entries = Array.isArray(result.entries) ? result.entries.filter((e) => e && typeof e === "object") : [];
    if (!entries.length) return { title: TITLE, lines: [], note: NONE };
    const lines = entries.slice(0, MAX_SHOWN).map((e) => `${clip(e.name) || "Unnamed"} (${clip(e.place)}): runs ${clip(e.command)}. Set up in ${clip(e.location)}.`);
    if (entries.length > MAX_SHOWN) lines.push(`… and ${entries.length - MAX_SHOWN} more.`);
    return { title: TITLE, lines, note: FOUND };
  }

  const cache = new Map();

  /** A detail section filled in when the answer arrives. `el` and `call` come from app.js. */
  function section(originalPath, call, el) {
    const holder = el("div", { className: "detail-note" }, [el("b", { text: TITLE })]);
    const key = String(originalPath || "");
    if (!cache.has(key)) {
      cache.set(key, call("startup_leftovers", { originalPath: key }).catch(() => null));
      setTimeout(() => cache.delete(key), 60000);
    }
    cache.get(key).then((result) => {
      const view = describe(result);
      holder.append(...view.lines.map((line) => el("p", { className: "mono small", text: line })), el("p", { className: "muted small", text: view.note }));
    });
    return holder;
  }

  return { describe, section, MAX_SHOWN };
});
