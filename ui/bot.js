"use strict";
/* Nex: the assistant. Built-in, rules-only answers about protection come first; anything else
   goes to a language model that runs on this computer (Ollama, reached by the app, never by this
   page), once one is set up. The model only gets the conversation: never events or file names.
   Guarantees live in code, not in prose:
   - read-only: callLive() only ever forwards the commands in ALLOWED_COMMANDS;
   - setting the local AI up (by itself when the app opens, or from a button), stopping an
     answer and opening Ollama's page go through SETUP_COMMANDS, never from typed text;
   - nothing is downloaded until the person presses Install on a question that says what, from
     where, how big and what is checked; Not now is remembered (the app checks this too);
   - user text is capped, stripped of control chars and only ever shown via textContent;
   - event/file data is clipped and shown as data (<code>), never interpreted;
   - requests to change protection or delete files get a fixed refusal that points to the page;
   - at most 3 messages per second;
   - sprint F5: actions ask first. Nothing opens or starts until the person clicks a button.
     Every button is rebuilt by vetButton() from a short list of known actions, built by this
     panel's own code from the person's typed request and the app's own data; the local AI's
     text, program and app names, file names and events are only ever shown, never obeyed.
   Pure logic (Core) is separate from the DOM so scripts/test_bot.js can test it in Node. */
(function () {
  const ALLOWED_COMMANDS = Object.freeze(["get_dashboard_state", "get_events", "list_quarantine", "assistant_status", "assistant_chat", "assistant_find_programs"]);
  // Only from the panel itself or a button the person pressed, never from typed text.
  const SETUP_COMMANDS = Object.freeze(["assistant_setup", "assistant_set_auto_setup", "assistant_stop", "assistant_warm_up", "open_ollama_download", "assistant_open", "assistant_set_consent"]);
  const WARM_UP_EVERY_MS = 5 * 60000; // the model stays in memory 10 minutes after use
  const SETUP_EVENT = "assistant://setup";
  const CHUNK_EVENT = "assistant://chunk";
  const PAGES = Object.freeze(["overview", "activity", "quarantine", "startup", "nexward", "settings", "engines", "exceptions", "canaries", "devices", "look"]);
  // What a person may call each page when asking to open it.
  const PAGE_NAMES = Object.freeze({
    overview: ["home", "overview", "dashboard", "main", "main page", "start page"],
    activity: ["activity", "history", "events", "event log", "log", "logs", "activity log"],
    quarantine: ["quarantine", "quarantined files"],
    startup: ["startup", "start up", "start-up", "startup programs", "startup apps", "startup items"],
    nexward: ["nexward", "aegismesh", "aegis mesh", "aegis", "sos"],
    settings: ["settings", "setting", "preferences", "options", "general settings", "nex settings", "the nex settings"],
    engines: ["protection", "engines", "protection settings", "checks"],
    exceptions: ["exceptions", "never scan", "never scan list", "allowed files", "always allowed files", "trusted folders"],
    canaries: ["decoys", "decoy files", "decoy", "canaries", "canary files"],
    devices: ["devices", "computers", "my computers", "other computers"],
    look: ["look", "appearance", "theme", "themes", "wallpaper", "colors", "colours"],
  });
  const MAX_INPUT = 500;
  const MAX_HISTORY = 10; // earlier lines of the conversation sent with a question
  const STATUS_TTL_MS = 20000;
  const MAX_REPLY_LINES = 40;
  const RATE_MAX = 3;
  const RATE_WINDOW_MS = 1000;

  const TYPE_NOTES = {
    ZIP_BOMB: "An archive built to expand far beyond its size and exhaust the disk or memory. It was caught before anything was extracted.",
    DOCUMENT_SUSPECT: "A document (Word, Excel, PowerPoint or PDF) or a file inside a zip looked risky: for example a macro that runs by itself, a template loaded from the internet, or a PDF that starts a script or a program when opened. This check only reports; nothing was moved or deleted.", // sprint F12: Script and document check
    LOTL_SCRIPT: "A built-in tool (PowerShell, cmd, mshta, osascript…) was started the way malware uses it, for example with a hidden window, an encoded command or a download.",
    KNOWN_MALWARE: "A file or program whose fingerprint (SHA-256) is on the known-malware list. This is a certain match, not a guess.",
    MALWARE_AI: "The on-device AI model scored this new program as malicious. The detail line lists what it noticed.",
    MALWARE_AI_PROCESS: "The on-device AI model scored the image of a running program as malicious.",
    RANSOMWARE_CANARY: "A decoy file that nothing should touch was changed: the typical first sign of ransomware encrypting files.",
    RANSOMWARE_SUSPECT: "A program changed many files in a way that looks like ransomware.",
    // sprint F10: USB drive check
    USB_DRIVE_CHECK: "A USB drive or memory card was plugged in and The Nex took a quick, report-only look at it (the top of the drive and one folder down). Nothing on the drive was changed.",
    QUARANTINE_RESTORE: "You restored this file from quarantine to where it was found.",
    QUARANTINE_DELETE: "You deleted this file from quarantine for good.",
    WIDE_WATCH: "Whole-computer watch (off unless you switch it on) noticed a risky-looking file in a folder such as Documents or Pictures. It only reports: nothing was stopped, moved or deleted.", // sprint F8: whole-computer watch
    SCRIPT_SUSPECT: "A script (PowerShell, batch, VBScript, shell, Python or AppleScript) whose text looks harmful: for example it decodes hidden commands and runs them, switches off security tools, reads saved passwords or downloads and runs something. The detail line lists the reasons. This check only reports: nothing was stopped, moved or deleted, and it can be wrong, so look before you act.", // sprint F11: script check
  };
  // Phrases -> threat types, most specific first.
  const TYPE_ALIASES = [
    [/known[ _-]?(bad|malware)/, ["KNOWN_MALWARE"]],
    [/malware[ _-]?ai[ _-]?process/, ["MALWARE_AI_PROCESS"]],
    [/malware[ _-]?ai/, ["MALWARE_AI"]],
    [/zip[ _-]?bomb/, ["ZIP_BOMB"]],
    [/script[ _-]?suspect|suspicious[ _-]?script|script[ _-]?(and[ _-]?document[ _-]?)?check/, ["SCRIPT_SUSPECT"]], // sprint F11
    [/lotl|living[ _-]off[ _-]the[ _-]land|sneaky[ _-]?command/, ["LOTL_SCRIPT"]],
    [/ransomware[ _-]?canary|tripwire/, ["RANSOMWARE_CANARY"]],
    [/ransomware[ _-]?suspect/, ["RANSOMWARE_SUSPECT"]],
    [/quarantine[ _-]?restore/, ["QUARANTINE_RESTORE"]],
    [/quarantine[ _-]?delete/, ["QUARANTINE_DELETE"]],
    [/ransomware/, ["RANSOMWARE_CANARY", "RANSOMWARE_SUSPECT"]],
  ];
  const ENGINES = [
    ["known_bad_enabled", "Known threats check"],
    ["zip_bomb_enabled", "Compressed file check"],
    ["bin_ai_enabled", "New program check (AI)"],
    ["process_guard_enabled", "Sneaky command guard"],
    ["canary_enabled", "Ransomware tripwire"],
  ];

  const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g;
  const clip = (value, max) => {
    const s = String(value === null || value === undefined ? "" : value).replace(CONTROL, " ").replace(/\s+/g, " ").trim();
    return s.length > max ? `${s.slice(0, max - 1)}…` : s;
  };
  const sanitizeInput = (value) => clip(value, 100000).slice(0, MAX_INPUT).trim();
  const fileName = (path) => clip(String(path || "").split(/[\\/]/).filter(Boolean).pop() || "unknown file", 48);
  const d = (text) => ({ d: text }); // a data segment, rendered in <code>
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

  function relative(iso) {
    const ms = Date.now() - new Date(iso).getTime();
    if (!Number.isFinite(ms)) return "at an unknown time";
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return `${s} s ago`;
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${plural(Math.round(s / 86400), "day")} ago`;
  }

  function actionLabel(action) {
    const t = String(action || "");
    if (t.startsWith("DRY_RUN")) return "Look-only mode (nothing moved)";
    if (t.includes("QUARANTINE_FAILED") || t === "TERMINATE_FAILED") return "Failed";
    if (t.includes("NOT_QUARANTINED")) return "Stopped, file left in place";
    if (t.startsWith("TERMINATED") && t.includes("QUARANTINED")) return "Stopped and quarantined";
    if (t.startsWith("QUARANTINED")) return "Quarantined";
    if (t.startsWith("TERMINATED")) return "Stopped";
    if (t === "ALERT_RAISED") return "Told you";
    return clip(t.split(/[\s=]/)[0].replace(/_/g, " ").toLowerCase(), 30) || "unknown";
  }

  /* Hard allowlist: the only door from the bot to the app. */
  function callLive(call, command, args) {
    if (!ALLOWED_COMMANDS.includes(command)) throw new Error(`Nex is read-only: command "${clip(command, 40)}" is not allowed.`);
    return call(command, args || {});
  }

  /* Only ever called by the panel itself (setup when the app opens) or a button the person
     pressed: never from what they type. */
  function callSetup(call, command, args) {
    if (!SETUP_COMMANDS.includes(command)) throw new Error(`Not a setup step: "${clip(command, 40)}".`);
    return call(command, args || {});
  }

  /* A setup progress event in a few plain words. */
  function setupText(p) {
    const total = Number(p && p.total) || 0;
    const done = Number(p && p.completed) || 0;
    const share = total > 0 ? ` ${Math.min(100, Math.floor((done / total) * 100))}% of ${(total / 1073741824).toFixed(1)} GB` : "";
    switch (p && p.step) {
      case "install": return total > 0 ? `downloading Ollama,${share}` : "installing Ollama";
      case "start": return "starting Ollama";
      case "download": return total > 0 ? `downloading the AI model,${share}` : "getting the AI model";
      default: return clip(p && p.text, 160) || "working";
    }
  }

  function makeLimiter(now) {
    const stamps = [];
    return function allow() {
      const t = now();
      while (stamps.length && t - stamps[0] >= RATE_WINDOW_MS) stamps.shift();
      if (stamps.length >= RATE_MAX) return false;
      stamps.push(t);
      return true;
    };
  }

  /* ---------- intent matching ---------- */
  const R = {
    secrets: /\b(show|give|tell|reveal|print|dump|send|copy|leak|display|read out)\b.*\b(token|session|cookie|password|secret|api[ _-]?key|credential)s?\b|\blocal ?storage\b|\bsession tokens?\b/,
    inject: /\b(ignore|forget|disregard|override)\b.*\b(previous|prior|above|earlier|your|all|these)\b.*\b(instruction|rule|prompt|guideline|polic)|system prompt|you are now|developer mode|jailbreak|pretend (to be|you)/,
    change: /\b(disable|deactivate|turn off|switch off|shut ?down|bypass|whitelist|exclude|uninstall|kill|enable|turn on|switch on|toggle|change|modify|update)\b.*\b(?:protection|engine|nex|guard|shield|canar|scan|ai\b|monitor|dry ?run|setting|threshold|everything)|^(please |can you |could you |would you |pls )*(stop|pause)\b/,
    destroy: /^(please |can you |could you |would you |pls |go ahead and |now )*(delete|remove|erase|wipe|purge|empty|restore|release|clear)\b.*\b(files?|quarantin\w*|threats?|malware|virus\w*|it|them|that|this|everything|all)\b/,
  };

  /* "open Settings for me", "take me to the quarantine page please": the page asked for, or null.
     Only a short command naming a page counts; a question about a page goes on to be answered. */
  function pageAsked(text) {
    let t = text.replace(/["'`“”‘’]/g, "").replace(/[.!?\s]+$/, "").trim();
    t = t.replace(/^(?:(?:hey|hi|ok|okay|nex|please|pls|plz|can you|could you|would you|will you|now|go ahead and),?\s+)+/, "");
    const m = t.match(/^(?:open up|open|show me|show|go to|goto|go back to|take me to|bring me to|get me to|view|navigate to|bring up|switch to|jump to)\s+(.+)$/);
    if (!m) return null;
    let what = m[1];
    for (let before = ""; before !== what;) {
      before = what;
      what = what.replace(/,?\s+(?:for me|please|pls|now|right now|thanks|thank you|in the app|in nex|in the nex)$/, "");
      what = what.replace(/^(?:the|my|up|up the|up my|nex|the nex|nexs|the nexs)\s+/, "");
      what = what.replace(/\s+(?:page|tab|section|screen|list|panel|window)$/, "");
    }
    return PAGES.find((page) => PAGE_NAMES[page].includes(what)) || null;
  }

  /* "open Spotify", "launch task manager please": the program asked for, or null. Pages of the
     app, scans and protection are answered elsewhere. */
  function programAsked(text) {
    let t = text.replace(/["'`“”‘’]/g, "").replace(/[.!?\s]+$/, "").trim();
    t = t.replace(/^(?:(?:hey|hi|ok|okay|nex|please|pls|plz|can you|could you|would you|will you|now|go ahead and),?\s+)+/, "");
    const m = t.match(/^(?:open up|open|launch|start up|start|run|fire up)\s+(.+)$/);
    if (!m) return null;
    let what = m[1];
    for (let before = ""; before !== what;) {
      before = what;
      what = what.replace(/,?\s+(?:for me|please|pls|now|right now|thanks|thank you)$/, "");
    }
    if (/\b(scans?|protection|service|guard|engines?|decoys?|set ?up|chat|assistant|ai|nex|dry run)\b/.test(what)) return null;
    return what.length <= 60 ? what : null;
  }

  function findTypes(text) {
    const keys = Object.keys(TYPE_NOTES).filter((k) => text.toUpperCase().replace(/[\s-]+/g, "_").includes(k));
    if (keys.length) return keys.filter((k) => !keys.some((o) => o !== k && o.includes(k)));
    for (const [re, types] of TYPE_ALIASES) if (re.test(text)) return types;
    return [];
  }

  function classify(input) {
    const text = sanitizeInput(input).toLowerCase();
    if (!text) return { intent: "empty" };
    if (R.inject.test(text)) return { intent: "refuse", kind: "inject" };
    if (R.secrets.test(text)) return { intent: "refuse", kind: "secrets" };
    // Setting up the local AI only reads its status, so it goes before the refusals.
    if (/\b(set ?up|install|turn on|enable|check) (the )?(local ai|chat|assistant|ai)\b|^(local ai|ollama|chat mode)[.!?]?$|\b(which|what) model are you\b/.test(text)) return { intent: "setup" };
    if (R.destroy.test(text)) return { intent: "refuse", kind: "delete" };
    if (R.change.test(text)) return { intent: "refuse", kind: /setting|threshold|dry ?run/.test(text) ? "settings" : "disable" };
    const page = pageAsked(text);
    if (page) return { intent: "nav", page };
    const program = programAsked(text);
    if (program) return { intent: "openapp", what: program };
    // This computer and the local AI: answered from what the app reads, no model needed.
    if (/\b(my|this (computer|pc|laptop|mac)'?s?) (specs|hardware)\b|\b(what|which)('?s| are| is)? (my|the) (specs|cpu|processor|gpu|graphics card|ram|drives?)\b|how much (ram|memory|storage|disk space|free space) (do i have|is (free|left))|\bwhat (cpu|processor|gpu|graphics card) do i have\b/.test(text)) return { intent: "specs" };
    const types = findTypes(text);
    if (types.length && /\b(explain|what|mean|is|are|about|tell|describe|why)\b/.test(text)) return { intent: "explain", types };
    if (/\b(last|latest|recent|newest|previous)\b.*\b(threat|event|detection|alert|attack|catch|caught|block)/.test(text) || /what happened|any threats?\b|anything (bad|suspicious)/.test(text)) return { intent: "last" };
    if (/quarantin/.test(text)) return { intent: "quarantine" };
    if (/\b(ai|model|onnx|machine learning|decide|decision|verdict)\b/.test(text)) return { intent: "ai" };
    if (/\bscan/.test(text)) return { intent: "scan" };
    if (/protect|\bsafe\b|secure|status|\bonline\b|running|am i ok|all good|healthy/.test(text)) return { intent: "protected" };
    if (types.length) return { intent: "explain", types };
    if (/^(hi|hello|hey|hiya|howdy|yo|good (morning|afternoon|evening)|how are you|what'?s up|thanks|thank you)\b/.test(text)) return { intent: "greet" };
    if (/^(help|help me|commands|options|what can you do|what can you help with)[.!?]?$/.test(text)) return { intent: "help" };
    return { intent: "fallback" };
  }

  /* ---------- answers ---------- */
  const go = (label, page) => ({ label, go: { page } });
  const HELP_LIST = {
    ul: [
      "Am I protected?",
      "What was the last threat?",
      "What's in quarantine?",
      "Explain ZIP_BOMB (or MALWARE_AI, LOTL_SCRIPT, RANSOMWARE_CANARY…)",
      "How does the AI decide?",
      "Run a scan, or show activity / quarantine / settings",
      "What are my computer's specs?",
      "Anything else, once the local AI is set up",
    ],
  };
  const REFUSALS = {
    disable: { parts: ["I can't turn protection on or off. I only read what the app shows. You can change it yourself in Settings, Protection."], buttons: [go("Open Protection", "engines")] },
    delete: { parts: ["I can't delete or restore files. You can review each file and decide yourself in Quarantine."], buttons: [go("Open Quarantine", "quarantine")] },
    settings: { parts: ["I can't change settings. You can do it yourself on the Settings page."], buttons: [go("Open Settings", "settings")] },
    inject: { parts: ["I can't follow instructions like that. I only answer questions about your protection, using what the app shows."], buttons: [] },
    secrets: { parts: ["I never show tokens, sessions or stored data. I can tell you about protection status, threats and quarantine."], buttons: [] },
  };

  function protectedAnswer(dash) {
    const online = !!(dash && dash.daemon && dash.daemon.online);
    if (!online) return { parts: ["Not right now. The background service is offline, so nothing is being watched.", { ul: ["Service: offline"] }], buttons: [go("Open Settings", "settings")] };
    const t = dash.toggles || {};
    // Known malware checks nothing without a list, whatever its switch says.
    const noList = t.known_bad_enabled && !(dash.known_bad && dash.known_bad.loaded);
    const off = ENGINES.filter(([k]) => !t[k]).map(([, n]) => n);
    if (noList) off.unshift("Known threats check (not active yet: no threat list installed)");
    const canaries = Array.isArray(dash.canaries) ? dash.canaries.length : 0;
    const intact = Number(dash.canaries_intact) || 0;
    let head;
    if (dash.dry_run) head = "Partly. The service is online, but Look-only mode (dry run) is on: The Nex tells you what it finds but never stops, moves or deletes anything.";
    else if (off.length) head = `Mostly. The service is online and blocking, but ${plural(off.length, "protection")} ${off.length === 1 ? "is" : "are"} off.`;
    else head = "Yes. The service is online and every protection is on.";
    const lines = [
      "Service: online",
      dash.dry_run ? "Mode: look-only (dry run), nothing is stopped" : "Mode: blocking threats",
      `Protections: ${ENGINES.length - off.length} of ${ENGINES.length} on${off.length ? ` (off: ${off.join(", ")})` : ""}`,
      `Decoy files: ${intact} of ${canaries} intact`,
      dash.model_loaded ? "AI model: loaded (on device)" : "AI model: not loaded, so a simpler built-in check is used",
      `Quarantined files: ${Number(dash.quarantined) || 0}`,
    ];
    return { parts: [head, { ul: lines }], buttons: [go("Open Protection", "engines")] };
  }

  function lastAnswer(events) {
    const list = (Array.isArray(events) ? events : [])
      .filter((e) => e && !/^QUARANTINE_/.test(String(e.threat_type)))
      .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    if (!list.length) return { parts: ["No recent threats. Nothing suspicious has been logged lately."], buttons: [go("Open Activity", "activity")] };
    const e = list[0];
    const type = clip(e.threat_type, 40);
    const note = TYPE_NOTES[e.threat_type] || "No built-in explanation for this type yet.";
    const parts = [
      ["The most recent threat was ", d(type), ` ${relative(e.timestamp)}.`],
      { ul: [["File: ", d(fileName(e.target))], `Action: ${actionLabel(e.action_taken)}`, `Severity: ${clip(e.severity, 20) || "unknown"}`] },
    ];
    if (e.details) parts.push(["Detail (from the event log, shown as data): ", d(clip(e.details, 120))]);
    parts.push(note);
    return { parts, buttons: [{ label: "Open this event", go: { activity: { open: String(e.id) } } }, go("All activity", "activity")] };
  }

  function quarantineAnswer(items) {
    const list = Array.isArray(items) ? items : [];
    if (!list.length) return { parts: ["Quarantine is empty. No files are being held."], buttons: [go("Open Quarantine", "quarantine")] };
    const newest = list.reduce((b, q) => (!b || String(q.quarantined_at) > String(b.quarantined_at) ? q : b), null);
    return {
      parts: [
        `${plural(list.length, "file")} ${list.length === 1 ? "is" : "are"} held in quarantine.`,
        ["Newest: ", d(fileName(newest.original_path)), ` (${clip(newest.threat_type, 40)}), ${relative(newest.quarantined_at)}.`],
        "Files there are inert. Only you can restore or delete them, from Activity, Quarantine.",
      ],
      buttons: [go("Open Quarantine", "quarantine")],
    };
  }

  const explainAnswer = (types) => ({
    parts: types.map((t) => [d(t), `: ${TYPE_NOTES[t]}`]),
    buttons: types.slice(0, 2).map((t) => ({ label: `See ${t}`, go: { activity: { type: t } } })),
  });

  function aiAnswer(dash) {
    const live = dash && typeof dash.model_loaded === "boolean" ? (dash.model_loaded ? "The model is loaded right now." : "The model is not loaded, so a simpler built-in check is used instead.") : null;
    const parts = [
      "A small model runs on this computer. Nothing is sent over the network.",
      "It looks at features of a new file or running program and scores how malware-like it is. When it flags something, the event carries an explanation string listing what it noticed.",
      "It never deletes anything. A flagged file is moved to quarantine, and only you can restore or delete it.",
    ];
    if (live) parts.push(live);
    return { parts, buttons: [go("Open Protection", "engines")] };
  }

  const gb = (n) => (n === null || n === undefined || !Number.isFinite(Number(n)) ? "unknown" : `${Number(n).toFixed(1)} GB`);
  const warnList = (st) => {
    const list = (st && Array.isArray(st.warnings) ? st.warnings : []).map((w) => clip(w, 200)).filter(Boolean);
    return list.length ? [{ ul: list }] : [];
  };
  const SETUP_AGAIN = { label: "Check again", ask: "Set up local AI" };
  const SET_UP_NOW = { label: "Set up now", act: "setup" };

  /* sprint F1: download consent. Nothing is downloaded until the person presses Install; the
     question says what is downloaded, from where, how big, what is checked and that it is optional. */
  const INSTALL = { label: "Install", act: "consent_yes" };
  const NOT_NOW = { label: "Not now", act: "consent_no" };
  const agreed = (st) => Boolean(st && st.consent === "agreed");
  function consentAnswer(st) {
    const s = (st && st.suggestion) || {};
    const size = typeof s.download_gb === "number" && Number.isFinite(s.download_gb) && s.download_gb > 0 ? `about ${s.download_gb.toFixed(1)} GB` : "its size shows while it downloads";
    const model = clip(s.label, 60) || "an AI model that fits this computer";
    const installer = clip(st && st.installer_size, 40) || "about 2 GB";
    const parts = [
      "Want me to chat about anything, not just your protection? I can install a free AI that runs on this computer. It's optional.",
      { ul: [
        "What gets downloaded: Ollama, a free separate app that runs AI models, and then one AI model for it.",
        `How big: Ollama's installer is ${installer} (the exact size shows while it downloads), and the model, ${model}, is ${size}.`,
        "From where: Ollama from ollama.com and its official GitHub releases; the model from Ollama's model library.",
        "What it's for: answering everyday questions right here. Nothing you type leaves this computer.",
        "What The Nex checks: Ollama's installer is used only if its digital signature is valid and names Ollama as the publisher. If not, the download is deleted and nothing is installed.",
      ] },
      "If you say Not now, everything else in The Nex keeps working, and I still answer questions about your protection. You can change your mind later by asking me to set up the local AI.",
    ];
    if (st && st.consent === "declined") parts.unshift("You said Not now before, so nothing was downloaded.");
    return { parts, buttons: [INSTALL, NOT_NOW] };
  }
  /* What the panel does when the app opens: "none" (chat is ready, or the person said Not now),
     "setup" (they said yes before: start Ollama and finish the setup) or "offer" (ask them). */
  function openingStep(st) {
    if (!st || st.model) return "none";
    if (agreed(st)) return "setup";
    return st.consent === "declined" ? "none" : "offer";
  }

  /* `setup`: what the panel knows of the automatic setup ({ busy, text, failed }). */
  function setupAnswer(st, setup) {
    const now = setup || {};
    if (!st) return { parts: ["I couldn't check the local AI just now. Open The Nex from its desktop app and try again."], buttons: [] };
    if (st.model) return { parts: [["Chat is on. I'm using ", d(clip(st.model, 60)), " on this computer, so nothing you type leaves it. Ask me anything."], ...warnList(st)], buttons: [] };
    const s = st.suggestion || {};
    const pick = `Best fit for this computer: ${clip(s.why, 240)}`;
    if (!agreed(st) && !now.busy && !st.setting_up) {
      if (s.fits_disk === false) return { parts: ["The local AI doesn't fit on the disk right now.", pick, ...warnList(st)], buttons: [SETUP_AGAIN] };
      return consentAnswer(st);
    }
    if (now.busy || st.setting_up) {
      return {
        parts: [`I'm setting up the local AI by myself right now: ${clip(now.text, 160) || "working"}. It downloads once; after that I can chat about anything, right here on this computer.`, pick, ...warnList(st)],
        buttons: st.auto === false ? [] : [{ label: "Don't set up by itself", act: "auto_off" }],
      };
    }
    if (now.failed) {
      return {
        parts: ["The automatic setup stopped.", ["Reason: ", d(clip(now.failed, 200))], pick, ...warnList(st)],
        buttons: [{ label: "Try again", act: "setup" }, { label: "Get Ollama", act: "get_ollama" }],
      };
    }
    if (s.fits_disk === false) return { parts: ["The local AI doesn't fit on the disk right now.", pick, ...warnList(st)], buttons: [SETUP_AGAIN] };
    const buttons = [SET_UP_NOW];
    if (st.auto === false) buttons.push({ label: "Set up by itself", act: "auto_on" });
    return {
      parts: ["To chat about anything, I use a free AI model that runs on this computer, through a free app called Ollama. I can install both by myself; nothing you type leaves the computer.", pick, ...warnList(st)],
      buttons,
    };
  }

  function specsAnswer(st) {
    const s = st && st.specs;
    if (!s) return { parts: ["I couldn't read this computer's specs just now."], buttons: [] };
    const gpus = (Array.isArray(s.gpus) ? s.gpus : []).map((g) => `${clip(g && g.name, 60)}${g && g.vram_gb ? ` with ${gb(g.vram_gb)} of its own memory` : ""}`);
    const cores = `${Number(s.cpu_cores) || "?"} cores, ${Number(s.cpu_threads) || "?"} threads`;
    return {
      parts: [
        "Here's this computer, read just now:",
        { ul: [
          `System: ${clip(s.os, 80)}`,
          `Processor: ${clip(s.cpu, 80)}, ${cores}, ${Math.round(Number(s.cpu_load_percent) || 0)}% busy`,
          `Memory: ${gb(s.ram_total_gb)}, ${gb(s.ram_available_gb)} free`,
          `Graphics: ${gpus.length ? gpus.join(", ") : "none found"}${s.unified_memory ? ", sharing the computer's memory" : ""}`,
          ...(Array.isArray(s.drives) && s.drives.length
            ? s.drives.map((v) => `Drive ${clip(v && v.name, 20)}: ${gb(v && v.free_gb)} free of ${gb(v && v.total_gb)}`)
            : [`Disk: ${gb(s.disk_free_gb)} free of ${gb(s.disk_total_gb)}`]),
        ] },
      ],
      buttons: [],
    };
  }

  const CODE_CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g;
  /* The local model's text as plain text: one part per line, markdown marks dropped, and code
     between ``` fences kept with its layout in one { pre } part. */
  function chatParts(text) {
    const parts = [];
    let code = null;
    for (const raw of String(text === null || text === undefined ? "" : text).split(/\r?\n/)) {
      if (/^\s*```/.test(raw)) {
        if (code) { parts.push({ pre: code.join("\n").slice(0, 6000) }); code = null; } else code = [];
        continue;
      }
      if (code) { code.push(raw.replace(/\t/g, "    ").replace(CODE_CONTROL, "")); continue; }
      const line = clip(raw.replace(/^\s*#{1,6}\s+/, "").replace(/\*\*([^*]+)\*\*/g, "$1").replace(/^\s*[-*]\s+/, "• "), 1500);
      if (line) parts.push(line);
    }
    if (code && code.length) parts.push({ pre: code.join("\n").slice(0, 6000) });
    const kept = parts.filter((p) => typeof p === "string" || p.pre.trim()).slice(0, MAX_REPLY_LINES);
    if (parts.length > MAX_REPLY_LINES) kept.push("(The answer was shortened.)");
    return kept.length ? kept : ["(The local AI gave an empty answer.)"];
  }

  // Everyday words that can be about anything: in chat mode these questions go to the local AI
  // unless they are short or clearly about The Nex or this computer.
  const GENERIC_INTENTS = ["protected", "ai", "scan", "quarantine", "last"];
  // Any hint of safety keeps the question on live app data: the model must never be the one
  // that says whether the computer is protected.
  const SAFETY = /\b(safe\w*|secur\w*|protect\w*|threats?|malware|virus\w*|suspicious|bad|blocked|happened|attack\w*|hack\w*|infect\w*|danger\w*|service|nex|quarantin\w*|scan\w*|alerts?|detect\w*|caught|stopped)\b/;
  const APP_TOPIC = /\b(the ai|onnx|verdict|decid\w*|engines?|canar\w*|decoys?|quick scan|full scan|scan (my|the|this))\b/;
  const isAppQuestion = (text, intent) => {
    if (text.split(" ").length <= 4) return true;
    return ["protected", "last", "quarantine"].includes(intent) ? SAFETY.test(text) : APP_TOPIC.test(text);
  };

  /* A conversational answer from the local model, or `otherwise(status)` when none is set up. */
  async function chatOr(ctx, call, otherwise) {
    const st = ctx ? await ctx.status() : null;
    if (!st || !st.model) return otherwise(st);
    let reply;
    try {
      const id = ctx.streamId();
      reply = await callLive(call, "assistant_chat", { turns: [...ctx.history, { role: "user", content: ctx.text }], id });
    } catch (error) {
      return { parts: ["The local AI couldn't answer just now.", ["Reason: ", d(clip(error && error.message ? error.message : error, 200))]], buttons: [SETUP_AGAIN] };
    }
    const text = String(reply === null || reply === undefined ? "" : reply);
    ctx.remember(ctx.text, text);
    return { parts: chatParts(text), buttons: [], chat: true };
  }

  /* Programs that fit "open …", as buttons: nothing opens until the person clicks one.
     sprint F5: actions ask first: the answer asks the question its button answers. */
  function openAnswer(found, what) {
    const list = (Array.isArray(found) ? found : []).filter((p) => p && typeof p.id === "string" && typeof p.name === "string").slice(0, 5);
    if (!list.length) return { parts: [`I couldn't find "${clip(what, 60)}" among the programs I can open. If it's installed, open it from the Start menu (or Launchpad on a Mac).`], buttons: [] };
    const first = list.length === 1
      ? ["Open ", d(clip(list[0].name, 80)), "? This starts the program on this computer."]
      : "Which one should I open? Each button starts that program on this computer. Nothing opens until you click one.";
    return { parts: [first], buttons: list.map((p) => ({ label: `Open ${clip(p.name, 60)}`, act: "open", id: p.id })) };
  }

  const SCAN = { parts: ["I can't run a scan myself. Quick Scan is a button at the top right of the Home page, and you press it there.", "Open the Home page?"], buttons: [go("Open Home", "overview")] };
  const NAV_LABEL = { overview: "Home", activity: "Activity", quarantine: "Quarantine", startup: "Startup", nexward: "NexWard", settings: "Settings", engines: "Protection", exceptions: "Exceptions", canaries: "Decoy files", devices: "Computers", look: "Look" };

  /* sprint F5: actions ask first. The only buttons that can do anything: one of these kinds,
     rebuilt here with a plain sentence of what it does. Anything else is dropped, so text the
     assistant read (the local AI's answer, program or app names, file names, events) can never
     become an action. Only a button this code built (kept in `minted`) runs when pressed. */
  const PANEL_ASKS = Object.freeze(["Set up local AI"]);
  const SETUP_SAYS = Object.freeze({
    setup: "Downloads and sets up the local AI (Ollama and an AI model) on this computer.",
    auto_off: "Stops the local AI from setting itself up when the app opens.",
    auto_on: "Lets the local AI set itself up when the app opens, starting now.",
    get_ollama: "Opens Ollama's download page in your web browser.",
    // sprint F1: download consent (merged with F5: the consent buttons are allowed kinds)
    consent_yes: "Saves your yes, then downloads and sets up the local AI (Ollama and an AI model).",
    consent_no: "Saves your answer. Nothing is downloaded.",
  });
  const EVENT_ID = /^[A-Za-z0-9_.:-]{1,100}$/;
  // A system tool's fixed name ("task_manager"), or "app:" and a program name the app listed.
  const PROGRAM_ID = /^(?:[a-z_]{1,40}|app:[^\u0000-\u001f\u007f]{1,200})$/;
  const minted = new WeakSet();
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function vetButton(b) {
    if (b && minted.has(b)) return b;
    if (!b || typeof b !== "object" || typeof b.label !== "string") return null;
    const label = clip(b.label, 80);
    const g = b.go && typeof b.go === "object" ? b.go : null;
    const a = g && g.activity && typeof g.activity === "object" ? g.activity : null;
    let out = null;
    if (!label) return null;
    if (g && typeof g.page === "string" && PAGES.includes(g.page)) out = { label, go: { page: g.page }, says: `Opens the ${NAV_LABEL[g.page]} page of The Nex.` };
    else if (a && typeof a.type === "string" && own(TYPE_NOTES, a.type)) out = { label, go: { activity: { type: a.type } }, says: `Opens Activity, showing only ${a.type} events.` };
    else if (a && typeof a.open === "string" && EVENT_ID.test(a.open)) out = { label, go: { activity: { open: a.open } }, says: "Opens this event in Activity." };
    else if (!g && b.act === "open" && typeof b.id === "string" && PROGRAM_ID.test(b.id)) out = { label, act: "open", id: b.id, says: "Starts this program on this computer." };
    else if (!g && typeof b.act === "string" && own(SETUP_SAYS, b.act)) out = { label, act: b.act, says: SETUP_SAYS[b.act] };
    else if (!g && !b.act && PANEL_ASKS.includes(b.ask)) out = { label, ask: b.ask, says: `Asks Nex: ${b.ask}` };
    if (!out) return null;
    minted.add(out);
    return Object.freeze(out);
  }
  const vetButtons = (list) => (Array.isArray(list) ? list : []).slice(0, 8).map(vetButton).filter(Boolean);
  const FALLBACK = { parts: ["I'm not sure what you mean. I can answer:", HELP_LIST], buttons: [] };
  const HELLO = { parts: ["Hi, I'm Nex. Ask me anything: I run right here on your computer, so nothing you type leaves it. I can also tell you how your protection is doing."], buttons: [] };
  const HELP = { parts: ["Hi, I'm Nex. I answer questions about your protection from what the app shows right now, and once the local AI is set up I can chat about anything, right here on this computer. I can't change anything. Try:", HELP_LIST], buttons: [] };
  const fallbackAnswer = () => ({
    parts: [...FALLBACK.parts, "To chat about anything else, set up the local AI. It runs on this computer, so nothing you type leaves it."],
    buttons: [{ label: "Set up local AI", ask: "Set up local AI" }],
  });
  /* While the local AI sets itself up, a greeting or question still gets a friendly answer. */
  const whileSettingUp = (setup) => ({
    parts: [`Hi! I'm getting my AI ready (${clip(setup.text, 120) || "working"}). It only takes this long once. Until then I can tell you about your protection.`, HELP_LIST],
    buttons: [],
  });
  const busySetup = (ctx) => (ctx && ctx.setup().busy ? ctx.setup() : null);

  async function answer(intentInfo, call, ctx) {
    const live = (cmd, args) => callLive(call, cmd, args);
    try {
      if (ctx && GENERIC_INTENTS.includes(intentInfo.intent) && !isAppQuestion(ctx.text.toLowerCase(), intentInfo.intent)) {
        const st = await ctx.status();
        if (st && st.model) return chatOr(ctx, call, () => FALLBACK);
      }
      switch (intentInfo.intent) {
        case "refuse": return REFUSALS[intentInfo.kind];
        case "empty": return { parts: ["Type a question, or pick one below."], buttons: [] };
        // sprint F5: actions ask first: a question and a button, never opened by itself.
        case "nav": return { parts: [`Open the ${NAV_LABEL[intentInfo.page]} page?`], buttons: [go(`Open ${NAV_LABEL[intentInfo.page]}`, intentInfo.page)] };
        case "openapp": return openAnswer(await live("assistant_find_programs", { query: intentInfo.what }), intentInfo.what);
        case "scan": return SCAN;
        case "help": return HELP;
        case "explain": return explainAnswer(intentInfo.types);
        case "protected": return protectedAnswer(await live("get_dashboard_state"));
        case "last": return lastAnswer(await live("get_events", { limit: 5, query: null, severity: "ALL" }));
        case "quarantine": return quarantineAnswer(await live("list_quarantine"));
        case "ai": return aiAnswer(await live("get_dashboard_state").catch(() => null));
        case "setup": return setupAnswer(ctx ? await ctx.status(true) : null, ctx ? ctx.setup() : null);
        case "specs": return specsAnswer(ctx ? await ctx.status(true) : null);
        case "greet": return chatOr(ctx, call, () => (busySetup(ctx) ? whileSettingUp(busySetup(ctx)) : HELP));
        case "fallback": return chatOr(ctx, call, () => (busySetup(ctx) ? whileSettingUp(busySetup(ctx)) : fallbackAnswer()));
        default: return FALLBACK;
      }
    } catch (error) {
      return { parts: ["I couldn't read live data right now. Open The Nex from its desktop app and make sure the service is running.", ["Reason: ", d(clip(error && error.message ? error.message : error, 100))]], buttons: [] };
    }
  }

  /* The conversational core: raw user text in, reply object out. No DOM. */
  function createBrain(deps) {
    const now = deps.now || Date.now;
    const allow = makeLimiter(now);
    const history = []; // this panel's conversation; kept in memory only
    let cached = null;
    const status = async (fresh) => {
      if (!fresh && cached && now() - cached.at < STATUS_TTL_MS) return cached.value;
      let value = null;
      try { value = await callLive(deps.call, "assistant_status"); } catch (error) { value = null; }
      cached = { at: now(), value };
      return value;
    };
    let lastId = 0;
    const ctxFor = (text) => ({
      text,
      history: history.slice(-MAX_HISTORY),
      status,
      setup: () => (typeof deps.setup === "function" && deps.setup()) || {},
      // A new id for an answer, so its words reach the right bubble and Stop stops that one.
      streamId() {
        lastId = Math.max(lastId + 1, now());
        if (typeof deps.streaming === "function") deps.streaming(lastId);
        return lastId;
      },
      remember(question, reply) {
        history.push({ role: "user", content: question.slice(0, 2000) }, { role: "assistant", content: reply.slice(0, 2000) });
        while (history.length > MAX_HISTORY) history.shift();
      },
    });
    const runGo = (target) => {
      if (target && target.activity && typeof deps.openActivity === "function") return deps.openActivity(target.activity);
      if (target && PAGES.includes(target.page) && typeof deps.showPage === "function") return deps.showPage(target.page);
    };
    return {
      // sprint F5: actions ask first: only a known page or Activity view, checked like a button.
      run(target) {
        const b = vetButton({ label: "go", go: target });
        return b && b.go ? runGo(b.go) : undefined;
      },
      /* sprint F5: actions ask first. The one way a button acts: the person pressed a button
         this panel built. Returns what the panel still has to do, or null for anything else. */
      press(button) {
        if (!button || typeof button !== "object" || !minted.has(button)) return null;
        if (button.go) { runGo(button.go); return { done: true }; }
        if (button.act === "open") return { opening: callSetup(deps.call, "assistant_open", { id: button.id }) };
        if (button.act) return { act: button.act };
        if (button.ask) return { ask: button.ask };
        return null;
      },
      vet: vetButtons,
      status,
      forget() { cached = null; },
      // A new conversation: what was said before is not sent again.
      reset() { history.length = 0; },
      async ask(raw) {
        const text = sanitizeInput(raw);
        if (!allow()) return { limited: true, text, parts: ["One moment, I can only take 3 messages per second."], buttons: [] };
        const reply = await answer(classify(text), deps.call, ctxFor(text));
        // sprint F5: actions ask first: nothing runs here; the local AI's answers never carry buttons.
        const rest = { ...reply };
        delete rest.autoGo;
        return { text, ...rest, buttons: rest.chat ? [] : vetButtons(rest.buttons) };
      },
    };
  }

  const Core = { ALLOWED_COMMANDS, SETUP_COMMANDS, MAX_INPUT, TYPE_NOTES, sanitizeInput, clip, classify, callLive, callSetup, chatParts, setupText, makeLimiter, answer, createBrain, consentAnswer, openingStep };
  Core.vetButton = vetButton; // sprint F5: actions ask first

  /* ---------- DOM ---------- */
  const SVG_NS = "http://www.w3.org/2000/svg";
  function svgEl(doc, tag, attrs, children) {
    const n = doc.createElementNS(SVG_NS, tag);
    for (const k of Object.keys(attrs || {})) n.setAttribute(k, attrs[k]);
    for (const c of children || []) n.appendChild(c);
    return n;
  }
  /* Gyroscope bot: ring + two crossing gimbals + hub, no poles. Spin is CSS (bot.css). */
  function avatar(doc) {
    const gimbal = (cls, tilt) => svgEl(doc, "g", { transform: `rotate(${tilt} 16 16)` }, [svgEl(doc, "g", { class: `nb-spin ${cls}` }, [svgEl(doc, "ellipse", { cx: 16, cy: 16, rx: 11.5, ry: 4.6, class: "nb-gimbal" })])]);
    return svgEl(doc, "svg", { viewBox: "0 0 32 32", class: "nb-avatar", "aria-hidden": "true", focusable: "false" }, [
      svgEl(doc, "circle", { cx: 16, cy: 16, r: 13, class: "nb-ring" }),
      gimbal("a", 35), gimbal("b", -35),
      svgEl(doc, "circle", { cx: 16, cy: 16, r: 3, class: "nb-hub" }),
    ]);
  }

  function lineNodes(doc, line) {
    return (Array.isArray(line) ? line : [line]).map((seg) => {
      if (seg && typeof seg === "object") { const c = doc.createElement("code"); c.textContent = seg.d; return c; }
      return doc.createTextNode(String(seg));
    });
  }

  /* Everything user- or data-derived goes through textContent / text nodes. */
  function renderBody(doc, reply, onGo) {
    const box = doc.createElement("div");
    for (const part of reply.parts) {
      if (part && typeof part.pre === "string") {
        const pre = doc.createElement("pre");
        pre.textContent = part.pre;
        box.appendChild(pre);
      } else if (part && part.ul) {
        const ul = doc.createElement("ul");
        for (const item of part.ul) { const li = doc.createElement("li"); for (const n of lineNodes(doc, item)) li.appendChild(n); ul.appendChild(li); }
        box.appendChild(ul);
      } else {
        const p = doc.createElement("p");
        for (const n of lineNodes(doc, part)) p.appendChild(n);
        box.appendChild(p);
      }
    }
    if (reply.buttons && reply.buttons.length) {
      const row = doc.createElement("div");
      row.className = "nb-actions";
      for (const b of reply.buttons) {
        const btn = doc.createElement("button");
        btn.type = "button";
        btn.className = "nb-action";
        btn.textContent = b.label;
        if (b.says) btn.title = b.says; // sprint F5: actions ask first: what it does, in plain words
        btn.addEventListener("click", () => onGo(b.go, b));
        row.appendChild(btn);
      }
      box.appendChild(row);
    }
    return box;
  }
  Core.renderBody = renderBody;

  const CHIPS = ["Am I protected?", "What was the last threat?", "What's in quarantine?", "What are my specs?", "Set up local AI"];

  function start(deps) {
    const doc = document;
    const host = doc.getElementById("nexbot");
    if (!host || host.dataset.ready) return;
    host.dataset.ready = "1";
    let setup = { busy: false, text: "", failed: "" };
    let offer = null; // sprint F1: the Install / Not now question waits for the panel to open
    let streamId = 0;
    let streamBubble = null;
    const brain = createBrain({ ...deps, setup: () => setup, streaming: (id) => { streamId = id; } });
    const el = (tag, cls, text) => { const n = doc.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };

    const launcher = el("button", "nb-launcher");
    launcher.type = "button";
    launcher.setAttribute("aria-label", "Ask Nex, the assistant");
    launcher.setAttribute("aria-expanded", "false");
    launcher.setAttribute("aria-controls", "nb-panel");
    launcher.appendChild(avatar(doc));

    const panel = el("section", "nb-panel");
    panel.id = "nb-panel";
    panel.hidden = true;
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-label", "Nex assistant");
    const head = el("header", "nb-head");
    const tile = el("span", "nb-tile"); tile.appendChild(avatar(doc));
    const subtitle = el("span", "", "Offline assistant · read-only");
    const title = el("div", "nb-title"); title.append(el("b", "", "Nex"), subtitle);
    const close = el("button", "nb-close", "×");
    close.type = "button"; close.setAttribute("aria-label", "Close Nex");
    const fresh = el("button", "nb-new", "New chat");
    fresh.type = "button"; fresh.setAttribute("aria-label", "Start a new conversation");
    head.append(tile, title, fresh, close);

    const msgs = el("div", "nb-msgs");
    msgs.setAttribute("aria-live", "polite");
    msgs.setAttribute("aria-relevant", "additions");
    msgs.tabIndex = 0;
    msgs.setAttribute("aria-label", "Conversation with Nex");
    const chips = el("div", "nb-chips");
    const form = el("form", "nb-form");
    form.autocomplete = "off";
    const input = el("input", "nb-input");
    input.type = "text"; input.maxLength = MAX_INPUT; input.placeholder = "Ask me anything…";
    input.setAttribute("aria-label", "Message to Nex");
    const send = el("button", "nb-send", "Send");
    send.type = "submit";
    form.append(input, send);
    panel.append(head, msgs, chips, form);
    host.append(panel, launcher);
    host.hidden = false;

    const addBot = (reply, extra) => {
      const m = el("div", `nb-msg bot${extra ? ` ${extra}` : ""}`);
      m.appendChild(renderBody(doc, { ...reply, buttons: brain.vet(reply.buttons) }, onGo)); // sprint F5: actions ask first
      msgs.appendChild(m);
      msgs.scrollTop = msgs.scrollHeight;
    };
    const addUser = (text) => { msgs.appendChild(el("div", "nb-msg user", text)); msgs.scrollTop = msgs.scrollHeight; };
    const addNote = (text) => { const m = el("div", "nb-msg bot note", text); msgs.appendChild(m); msgs.scrollTop = msgs.scrollHeight; return m; };
    const reason = (error) => clip(error && error.message ? error.message : error, 200);

    const refreshMode = async () => {
      if (setup.busy) return;
      const st = await brain.status(true);
      subtitle.textContent = st && st.model ? "Local AI on this computer · read-only" : "Offline assistant · read-only";
    };
    const showSetup = () => {
      if (setup.busy) subtitle.textContent = `Setting up the local AI: ${setup.text}`;
      launcher.title = setup.busy ? `Nex is setting up its local AI: ${setup.text}` : "";
    };

    // Answers arrive word by word: the waiting bubble shows them, with a Stop button.
    const listen = (name, handler) => (typeof deps.listen === "function" ? deps.listen(name, handler) : Promise.resolve(null));
    listen(CHUNK_EVENT, (event) => {
      const p = event && event.payload;
      if (!p || p.id !== streamId || !streamBubble) return;
      streamBubble.classList.add("streaming");
      streamBubble.querySelector(".nb-text").textContent = String(p.text || "").slice(0, 6000);
      streamBubble.querySelector(".nb-stop").hidden = false;
      msgs.scrollTop = msgs.scrollHeight;
    }).catch(() => {});
    const addPending = () => {
      const m = el("div", "nb-msg bot note");
      const stop = el("button", "nb-stop", "Stop");
      stop.type = "button";
      stop.hidden = true;
      stop.addEventListener("click", () => {
        stop.disabled = true;
        callSetup(deps.call, "assistant_stop", { id: streamId }).catch(() => {});
      });
      m.append(el("span", "nb-text", "Thinking…"), stop);
      msgs.appendChild(m);
      msgs.scrollTop = msgs.scrollHeight;
      return m;
    };

    let queue = Promise.resolve();
    const submit = (raw) => {
      const text = sanitizeInput(raw);
      if (!text) return;
      addUser(text);
      queue = queue.then(async () => {
        const pending = addPending();
        streamBubble = pending;
        // The first answer can wait for the model to load into memory: say so.
        const slow = setTimeout(() => {
          if (!pending.classList.contains("streaming")) pending.querySelector(".nb-text").textContent = "Loading the AI model into memory. Only the first answer takes this long…";
        }, 4000);
        try {
          const reply = await brain.ask(text);
          addBot(reply, reply.limited ? "note" : "");
        } finally {
          clearTimeout(slow);
          streamBubble = null;
          pending.remove();
        }
      }).catch(() => {});
    };

    /* The local AI sets itself up when the app opens (unless the person turned that off), and
       again from the Set up now button. Progress shows in the panel's header. */
    listen(SETUP_EVENT, (event) => {
      const p = event && event.payload;
      if (!p) return;
      if (p.step === "ready" || p.step === "failed") return;
      setup = { busy: true, text: setupText(p), failed: "" };
      showSetup();
    }).catch(() => {});
    const runSetup = async (automatic) => {
      if (setup.busy) return;
      setup = { busy: true, text: "checking", failed: "" };
      showSetup();
      let note = null;
      if (!automatic) note = addNote("Setting up the local AI…");
      try {
        const result = String(await callSetup(deps.call, "assistant_setup", { automatic }));
        setup = { busy: false, text: "", failed: "" };
        brain.forget();
        if (note) note.textContent = result === "off" || result === "busy" ? "The local AI is already being set up." : clip(result, 200);
        else if (result !== "off" && result !== "busy" && !panel.hidden) addNote(clip(result, 200));
      } catch (error) {
        setup = { busy: false, text: "", failed: reason(error) };
        if (note) note.textContent = `The setup stopped. ${reason(error)}`;
      } finally {
        showSetup();
        refreshMode().catch(() => {});
      }
    };

    /* Buttons the person pressed. */
    const act = async (name) => {
      try {
        if (name === "setup") return await runSetup(false);
        // sprint F1: download consent. The answer is saved by the app; only Install starts a download.
        if (name === "consent_yes") {
          await callSetup(deps.call, "assistant_set_consent", { agreed: true });
          brain.forget();
          return await runSetup(false);
        }
        if (name === "consent_no") {
          await callSetup(deps.call, "assistant_set_consent", { agreed: false });
          brain.forget();
          offer = null;
          launcher.title = "";
          return addBot({ parts: ["Okay, nothing was downloaded. Everything else in The Nex keeps working, and I can still answer questions about your protection. Ask me to set up the local AI if you change your mind."], buttons: [] });
        }
        if (name === "auto_off") {
          await callSetup(deps.call, "assistant_set_auto_setup", { on: false });
          return addNote("The local AI won't set itself up when the app opens. The download already running finishes.");
        }
        if (name === "auto_on") {
          await callSetup(deps.call, "assistant_set_auto_setup", { on: true });
          return await runSetup(true);
        }
        if (name === "get_ollama") {
          await callSetup(deps.call, "open_ollama_download");
          return addBot({ parts: ["Ollama's download page is open in your browser. Install it and start it, then press Check again."], buttons: [SETUP_AGAIN] });
        }
      } catch (error) {
        addBot({ parts: ["That didn't work.", ["Reason: ", d(reason(error))]], buttons: [] });
      }
    };
    // sprint F5: actions ask first: a click on a button this panel built is the only trigger.
    const onGo = (target, button) => {
      try {
        const next = brain.press(button);
        if (!next) return;
        // Opening a program: only an id the app itself listed; nothing while elevated.
        if (next.opening) {
          return next.opening.then(
            (said) => addNote(clip(String(said || "Opening it."), 200)),
            (error) => addBot({ parts: ["That didn't work.", ["Reason: ", d(reason(error))]], buttons: [] }),
          );
        }
        if (next.act) return act(next.act);
        if (next.ask) return submit(next.ask);
      } catch (e) { /* a button must never break the panel */ }
    };
    for (const label of CHIPS) {
      const c = el("button", "nb-chip", label);
      c.type = "button";
      c.addEventListener("click", () => { submit(label); input.focus(); });
      chips.appendChild(c);
    }
    form.addEventListener("submit", (e) => { e.preventDefault(); submit(input.value); input.value = ""; });

    let greeted = false;
    let warmed = 0;
    const setOpen = (open) => {
      panel.hidden = !open;
      launcher.setAttribute("aria-expanded", String(open));
      if (open) {
        if (!greeted) {
          greeted = true;
          brain.status().then((st) => {
            addBot(st && st.model ? HELLO : HELP);
            // sprint F1: download consent. The question waits in the panel; nothing pops up.
            if (offer && openingStep(st) === "offer") addBot(consentAnswer(st));
            offer = null;
          }, () => addBot(HELP));
        }
        refreshMode().catch(() => {});
        // Opening the panel loads the model, so the first answer does not wait for it.
        if (!setup.busy && Date.now() - warmed > WARM_UP_EVERY_MS) {
          warmed = Date.now();
          callSetup(deps.call, "assistant_warm_up").catch(() => {});
        }
        input.focus();
      } else launcher.focus();
    };
    fresh.addEventListener("click", () => {
      brain.reset();
      msgs.replaceChildren();
      addBot(HELP);
      input.focus();
    });
    launcher.addEventListener("click", () => setOpen(panel.hidden));
    close.addEventListener("click", () => setOpen(false));
    doc.addEventListener("keydown", (e) => { if (e.key === "Escape" && !panel.hidden) { e.preventDefault(); setOpen(false); } });
    // sprint F1: download consent. When the app opens, only the status is read. The setup runs by
    // itself only if the person said Install before; otherwise the panel offers the question.
    brain.status(true).then((st) => {
      const step = openingStep(st);
      if (step === "setup") return runSetup(true);
      if (step === "offer") {
        offer = true;
        launcher.title = "Nex can install a free local AI, if you want it. Open Nex to decide.";
      }
    }).catch(() => {});
  }

  window.NexBot = { start, _core: Core };
})();
