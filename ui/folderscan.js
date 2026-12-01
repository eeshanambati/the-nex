// sprint F9: "Scan a folder or drive". The person types the full path of a folder or drive; the
// app checks it (a full path, there, a folder or drive, not on the never-scan list) and scans it
// with the person's own rights, report only. Nothing is moved or deleted. Progress and the
// result arrive as events from crates/the-nex-gui/src/folderscan.rs.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.NexFolderScan = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const PROGRESS_EVENT = "folderscan://progress";
  const RESULT_EVENT = "folderscan://result";
  const MAX_PATH = 4096;
  const MAX_SHOWN = 50;

  /** A quick look before asking the app: the app checks again, for real. */
  function checkInput(text) {
    const value = typeof text === "string" ? text.trim() : "";
    if (!value) return { ok: false, message: "Type the full path of a folder or drive first." };
    if (value.length > MAX_PATH) return { ok: false, message: "That path is too long." };
    return { ok: true, path: value };
  }

  function count(n, one, many) {
    const k = Number.isFinite(n) ? n : 0;
    return `${k.toLocaleString("en-US")} ${k === 1 ? one : many}`;
  }

  /** One line of progress for the status text. */
  function presentProgress(p) {
    const r = p || {};
    const parts = [`Looked at ${count(r.files_examined, "file", "files")}`];
    if (r.findings > 0) parts.push(count(r.findings, "thing to look at", "things to look at"));
    return parts.join(", ") + ".";
  }

  /** What to show when a scan ends: a tone, a headline, plain lines and the findings. */
  function presentResult(outcome) {
    const o = outcome || {};
    const report = o.report && typeof o.report === "object" ? o.report : null;
    const inner = report && report.report && typeof report.report === "object" ? report.report : {};
    const findings = Array.isArray(inner.findings) ? inner.findings : [];
    const lines = [];
    if (!report) {
      if (o.stopped) return { tone: "gray", headline: "Scan stopped.", lines: ["Nothing was changed."], findings: [] };
      return { tone: "amber", headline: "The scan did not run.", lines: [String(o.error || "Something went wrong.")], findings: [] };
    }
    let tone = "green";
    let headline = "Nothing suspicious found.";
    if (findings.length || report.findings_not_listed > 0) {
      tone = "red";
      const total = findings.length + (Number(report.findings_not_listed) || 0);
      headline = `${count(total, "file", "files")} to look at.`;
    } else if (o.stopped || inner.cancelled) {
      tone = "gray";
      headline = "Scan stopped before the end.";
    } else if (inner.truncated || (Array.isArray(inner.unreadable) && inner.unreadable.length)) {
      tone = "amber";
      headline = "Nothing suspicious found in the part that could be read.";
    }
    lines.push(`Looked at ${count(inner.files_examined, "file", "files")} in ${String(report.folder || "the folder")}.`);
    lines.push("Report only: nothing was moved or deleted.");
    if (report.work_folder) lines.push("This is one of your trusted work folders, so anything found is only reported.");
    if (report.never_scan_inside > 0) lines.push(`${count(report.never_scan_inside, "place", "places")} on your never-scan list inside it ${report.never_scan_inside === 1 ? "was" : "were"} left alone.`);
    if (report.work_folders_inside > 0) lines.push(`${count(report.work_folders_inside, "trusted work folder", "trusted work folders")} inside it: only reported.`);
    if (Array.isArray(inner.unreadable) && inner.unreadable.length) lines.push("Some folders could not be opened, so they were not checked.");
    if (inner.truncated) lines.push("The folder has too many files: the scan stopped early.");
    if (o.stopped || inner.cancelled) lines.push("You stopped the scan, so only part of the folder was checked.");
    if (report.findings_not_listed > 0) lines.push(`${count(report.findings_not_listed, "more file", "more files")} not listed here.`);
    if (tone === "green") lines.push("This is not a guarantee. Some malware gets past checks like this.");
    const shown = findings.slice(0, MAX_SHOWN).map((f) => ({
      path: String((f && f.path) || ""),
      kind: String((f && f.threat_type) || ""),
      detail: String((f && f.detail) || ""),
    }));
    return { tone, headline, lines, findings: shown };
  }

  /** The button flow, with the app's `invoke` and `listen` passed in (so tests can fake them).
   *  `view` gets: busy(bool), status(text), result(presented). */
  function controller(invoke, listen, view) {
    let busy = false;
    const setBusy = (on) => { busy = on; view.busy(on); };
    listen(PROGRESS_EVENT, (event) => { if (busy) view.status(presentProgress(event && event.payload)); });
    listen(RESULT_EVENT, (event) => {
      setBusy(false);
      view.result(presentResult(event && event.payload));
    });
    return {
      async start(text) {
        if (busy) return false;
        const input = checkInput(text);
        if (!input.ok) { view.status(input.message); return false; }
        setBusy(true);
        view.status("Starting…");
        try {
          const folder = await invoke("folder_scan_start", { path: input.path });
          view.status(`Scanning ${folder}…`);
          return true;
        } catch (error) {
          setBusy(false);
          view.status(String(error || "The scan could not start."));
          return false;
        }
      },
      async stop() {
        if (!busy) return false;
        try { return Boolean(await invoke("folder_scan_cancel")); } catch (_) { return false; }
      },
      isBusy() { return busy; },
    };
  }

  /** Wires the Home button and panel. Does nothing outside the app. */
  function start() {
    const tauri = window.__TAURI__;
    const $ = (id) => document.getElementById(id);
    const panel = $("folder-scan");
    if (!tauri || !tauri.core || !tauri.event || !panel) return;
    const input = $("folder-scan-path");
    const go = $("folder-scan-go");
    const stopButton = $("folder-scan-stop");
    const status = $("folder-scan-status");
    const list = $("folder-scan-findings");
    const view = {
      busy(on) { go.disabled = on; input.disabled = on; stopButton.hidden = !on; },
      status(text) { status.textContent = text; },
      result(r) {
        status.textContent = [r.headline, ...r.lines].join(" ");
        status.dataset.tone = r.tone;
        list.replaceChildren();
        for (const f of r.findings) {
          const item = document.createElement("li");
          item.textContent = `${f.path}: ${f.detail || f.kind}`; // untrusted text: never markup
          list.appendChild(item);
        }
      },
    };
    const flow = controller(tauri.core.invoke, tauri.event.listen, view);
    $("folder-scan-open").addEventListener("click", () => { panel.hidden = !panel.hidden; if (!panel.hidden) input.focus(); });
    go.addEventListener("click", () => { list.replaceChildren(); flow.start(input.value); });
    input.addEventListener("keydown", (event) => { if (event.key === "Enter") go.click(); });
    stopButton.addEventListener("click", () => flow.stop());
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
    else start();
  }

  return { checkInput, presentProgress, presentResult, controller, PROGRESS_EVENT, RESULT_EVENT };
});
