// sprint F3: honest known-threats labels.
// The one place that says whether the Known threats check is really working. With no threat
// list installed it has nothing to compare files with, so it is shown as "Not active yet" and
// never counts toward a green "protected" state. Once the service reports a list
// (dashboard known_bad.loaded with entries), it flips to active and shows the count and date.
// A pure function of the dashboard state, so it is tested without a window (scripts/test_knownlist.js).
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.NexKnownList = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const NOT_ACTIVE = "Not active yet: no threat list installed";
  const REASON = "The Nex has no list of known threats yet, so this check has nothing to compare with.";
  const TODO = "Install a signed threat list when one is available. The other checks work without it.";

  /** The list date as YYYY-MM-DD, or "" when it is missing or not a date. */
  function listDate(created) {
    const text = typeof created === "string" ? created : "";
    return /^\d{4}-\d{2}-\d{2}/.test(text) ? text.slice(0, 10) : "";
  }

  /** {active, entries, date, label, reason, todo}. Anything malformed counts as "no list". */
  function describe(d) {
    const kb = d && typeof d.known_bad === "object" && d.known_bad ? d.known_bad : {};
    const entries = Number.isSafeInteger(kb.entries) && kb.entries > 0 ? kb.entries : 0;
    if (kb.loaded !== true || !entries) {
      return { active: false, entries: 0, date: "", label: NOT_ACTIVE, reason: REASON, todo: TODO };
    }
    const date = listDate(kb.created);
    const amount = `${entries.toLocaleString("en-US")} known threat${entries === 1 ? "" : "s"}`;
    return {
      active: true,
      entries,
      date,
      label: date ? `Active: ${amount}, list of ${date}` : `Active: ${amount}`,
      reason: "",
      todo: "",
    };
  }

  /** True only when the switch is on AND a list is installed: the only way it counts as working. */
  function working(d) {
    const t = d && d.toggles && typeof d.toggles === "object" ? d.toggles : {};
    return t.known_bad_enabled === true && describe(d).active;
  }

  return { describe, working, NOT_ACTIVE, REASON, TODO };
});
