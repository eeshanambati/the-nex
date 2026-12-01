// NexWard alert link helpers: pairing-code checks while typing, plain-language status lines and
// the rule for when a recognised trigger sends a real alert. Pure functions, no DOM, no network.
// Works in the console page (window.NexWardLink) and in Node (scripts/test_nexward_link.js).
// The pairing code format mirrors crates/nexward-core/src/link.rs.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.NexWardLink = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  const DATA_CHARS = 26;
  const CODE_CHARS = 28;
  const GROUP = 4;

  function charValue(c) {
    let u = c.toUpperCase();
    if (u === "O") u = "0";
    if (u === "I" || u === "L") u = "1";
    const i = ALPHABET.indexOf(u);
    return i >= 0 ? i : null;
  }

  function checksum(values) {
    let plain = 0;
    let weighted = 0;
    values.forEach((v, i) => {
      plain += v;
      weighted += (i + 1) * v;
    });
    return [plain % 32, weighted % 32];
  }

  // Letters and numbers only, upper case, O read as 0 and I/L as 1; other characters dropped.
  function normalizeCode(text) {
    let out = "";
    for (const c of String(text || "")) {
      const v = charValue(c);
      if (v !== null) out += ALPHABET[v];
    }
    return out;
  }

  // "XXXX-XXXX-…" as the person types.
  function groupCode(text) {
    const clean = normalizeCode(text).slice(0, CODE_CHARS);
    const groups = [];
    for (let i = 0; i < clean.length; i += GROUP) groups.push(clean.slice(i, i + GROUP));
    return groups.join("-");
  }

  // { ok, message } in plain words; ok only for a complete code with a correct checksum.
  function checkCode(text) {
    const raw = String(text || "");
    for (const c of raw) {
      if (/\s|-|_|\./.test(c)) continue;
      if (charValue(c) === null) return { ok: false, message: `"${c}" is not used in pairing codes.` };
    }
    const values = [...normalizeCode(raw)].map(charValue);
    if (values.length < CODE_CHARS) return { ok: false, message: `${values.length} of ${CODE_CHARS} letters and numbers typed.` };
    if (values.length > CODE_CHARS) return { ok: false, message: `Too long: a code has ${CODE_CHARS} letters and numbers.` };
    const data = values.slice(0, DATA_CHARS);
    const [a, b] = checksum(data);
    if (a !== values[DATA_CHARS] || b !== values[DATA_CHARS + 1] || (data[DATA_CHARS - 1] & 0b11) !== 0) {
      return { ok: false, message: "That code has a typo. Check each group against the other computer's screen." };
    }
    return { ok: true, message: "Code looks right." };
  }

  // Code for 16 bytes (an array of numbers); used by the tests to match the Rust vector.
  function formatCode(bytes) {
    const values = [];
    let acc = 0;
    let bits = 0;
    for (const b of bytes) {
      acc = ((acc << 8) | b) & 0xffff;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        values.push((acc >> bits) & 31);
      }
    }
    if (bits > 0) values.push((acc << (5 - bits)) & 31);
    const all = values.concat(checksum(values));
    return groupCode(all.map((v) => ALPHABET[v]).join(""));
  }

  function formatAgo(ms) {
    if (ms === null || ms === undefined || !Number.isFinite(ms)) return "";
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 2) return "just now";
    if (s < 60) return `${s} s ago`;
    const m = Math.round(s / 60);
    if (m < 60) return `${m} min ago`;
    return `${Math.round(m / 60)} h ago`;
  }

  // One line for the "Trusted contact" card.
  function contactLine(status) {
    if (!status || !status.paired) return "Not paired yet.";
    const peers = (status.peers || []).slice().sort((a, b) => a.last_heard_ms_ago - b.last_heard_ms_ago);
    if (!peers.length) return status.receiving ? "Not heard yet. Is sending on, on the other computer?" : "Not heard yet.";
    const p = peers[0];
    const quiet = p.last_heard_ms_ago > Math.max(15000, (status.interval_ms || 2000) * 6);
    return `${quiet ? "Lost contact" : "Connected"}: last heard from ${p.name || "Unnamed computer"} ${formatAgo(p.last_heard_ms_ago)}`;
  }

  // What the person sees about their own alert.
  function outgoingLine(out) {
    if (!out) return "";
    const what = out.test ? "Test alert" : "Alert";
    switch (out.state) {
      case "waiting":
        return `${what} leaves in ${Math.ceil((out.cancel_left_ms || 0) / 1000)} s. You can still cancel.`;
      case "sending":
        return `${what} going out (${out.copies_sent} of ${out.copies_total} copies sent).`;
      case "sent":
        return `${what} sent ${formatAgo(out.sent_ms_ago)} (${out.copies_total} copies). NexWard cannot confirm it arrived.`;
      case "cancelled":
        return `${what} cancelled. Nothing was sent.`;
      default:
        return "";
    }
  }

  function alertLine(alert, timeText) {
    const place = alert.place ? alert.place : "unknown";
    const at = timeText ? ` at ${timeText}` : "";
    return alert.test
      ? `TEST from ${alert.from}${at}: only a test, nobody needs help. Place: ${place}`
      : `${alert.from}${at}: needs help. Place: ${place}`;
  }

  // Whether a recognised trigger sends a real alert now. Off, unpaired, not recognised, a real
  // alert already waiting or cooling down: no. A test alert still going out never holds back a
  // real one (the app replaces it).
  function triggerDecision({ accepted, paired, sending, outgoing, cooldownLeftMs }) {
    if (!accepted) return { fire: false, why: "not_recognised" };
    if (!paired || !sending) return { fire: false, why: "off" };
    if (outgoing && !outgoing.test && (outgoing.state === "waiting" || outgoing.state === "sending")) return { fire: false, why: "pending" };
    if (cooldownLeftMs > 0) return { fire: false, why: "cooldown" };
    return { fire: true, why: "ok" };
  }

  // The tap pad checks the rhythm by itself once the taps stop, but only while sending is on and
  // not while the person is recording calibration samples on the same pad.
  function padShouldAutoCheck({ sending, tapCount, sinceLastTapMs, quietMs, minTaps = 3, calibrating = false }) {
    return Boolean(sending) && !calibrating && tapCount >= minTaps && sinceLastTapMs >= quietMs;
  }

  return {
    ALPHABET,
    CODE_CHARS,
    normalizeCode,
    groupCode,
    checkCode,
    formatCode,
    formatAgo,
    contactLine,
    outgoingLine,
    alertLine,
    triggerDecision,
    padShouldAutoCheck,
  };
});
