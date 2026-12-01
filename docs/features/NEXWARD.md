# NexWard: what works for real, what is simulated, what it never does

NexWard is The Nex's silent-SOS companion (the NexWard page in The Nex, or the standalone
`nexward-gui`). Since branch `feature/nw-link` it has one real network feature: an encrypted
silent alert to **one paired computer on the same local network**. Everything else on the page
is still a simulation and is labelled as one.

## In plain words (what the page says)

> NexWard sends an encrypted alert to your paired computer on the same network. It does not call
> emergency services. Both computers must be on, awake and on the same network; some school or
> public Wi-Fi blocks this. Windows may ask you to allow NexWard through the firewall: choose
> Private networks.

## What works for real

| Part | Where | What it does |
|---|---|---|
| Pairing | `crates/nexward-core/src/link.rs` (`new_pair_code`, `parse_pair_code`, `pairing_secret`, `check_word`) | "Pair a computer" makes a random 128-bit code, shown as 7 groups of 4 (Crockford base32: no I, L, O or U; 26 characters for the bits plus a 2-character checksum). The other computer types it in ("Join with a code"); lower case, spaces, O for 0 and I/L for 1 are accepted. The checksum catches every single wrong character and every swap of two neighbours (tested exhaustively). Both sides compute the same secret, SHA-256("nexward/pair" ‖ code), and show the same 6-character check word. |
| Memory only | `link.rs` `Shared` | The secret, the names heard and the received alerts live in memory. Nothing is written to disk. **Pair again after you restart NexWard.** |
| Names and place | Contact tab, op `link_settings` | Each computer has a display name (up to 32 bytes). The place is "unknown" unless the person types a short note (up to 60 bytes). There is no GPS and no made-up position. |
| Receiving | ops `link_start_receive` / `link_stop_receive` | Listens on UDP port 47474 on all interfaces (`0.0.0.0`) while "Receive alerts" is on; a background thread stops when it is turned off. |
| Sending | ops `link_start_send` / `link_stop_send` | While "Send alerts" is on, one encrypted datagram of exactly 149 bytes goes out every 2 seconds (the heartbeat) to the local broadcast address `255.255.255.255:47474` (switchable under Advanced) and to the contact's address if one was typed. |
| Alerts look like heartbeats | `Sender::next_datagram` | An SOS (or a TEST alert) takes the place of the next 3 heartbeats: same size, same 2-second beat. The receiver shows it once however many copies arrive. |
| Keys per minute | `window_key`, `decode` | Each minute's key is HMAC-SHA256(secret, "nexward/link/window" ‖ minute number). The receiver tries its own minute and the two either side, so clocks may differ by up to two minutes. Because the key depends only on the secret and the time, a receiver that slept (or missed hours of heartbeats) reads the next alert straight away. This replaces the old ratchet, which gave up after 64 missed epochs (about 8.5 minutes). |
| Refusals | `Listener::process` | Wrong length or version, garbage, a different pairing's key, tampering, and replays (a ledger of nonces, kept while their minute can still be accepted) are refused and counted, never shown, and never panic. At most 64 datagrams a second are processed; the rest are dropped unread. The alert list keeps the newest 50 and the heard-from list 16 computers. A computer ignores its own broadcasts. |
| Notification | `notification_text`, `show_notification` (notify-rust, as in the-nex-core) | A received alert raises a desktop notification on the receiving computer, e.g. "NexWard alert from Sam's laptop at 14:05" / "Needs help. Place: library 2nd floor". A test alert says "TEST" and "Only a test: nobody needs help". It also appears in the Contact tab's alert list. Heartbeats are only counted ("Connected: last heard from Sam's laptop 3 s ago"). |
| Triggers | `ui/nexward/console.js` `linkTrigger` | When "Send alerts" is on, an accepted tap rhythm on the on-screen pad (checked by itself once the taps stop), an accepted tap rhythm seen by the real webcam, a recognised emergency sign, or the "Send SOS" button queues **one** real alert. A discreet bar shows "Alert in 5 s · Cancel". After a real alert there is a 30-second cooldown (cancelling clears it). The person's saved rhythm is used if they saved one. There is no global keyboard hook. When sending is off, the old simulation runs as before and its log says it was a simulation. |
| Test alert | "Send a test alert" | Sends a clearly marked TEST alert through the same path. |
| One state, one command | `link::handle` via `console::handle` | Ops `link_pair_new`, `link_pair_join`, `link_forget`, `link_settings`, `link_start_receive`, `link_stop_receive`, `link_start_send`, `link_stop_send`, `link_status`, `link_poll`, `link_send_sos`, `link_cancel`, `link_clear_alerts`. One global link per app (a `OnceLock<Mutex<…>>`), reached through the existing `nexward` Tauri command, so The Nex and `nexward-gui` both work with no new command. |
| Simulator | `nexward-sim --new-pair-code`, `--listen <addr> --pair-code <code>`, `--send <addr> --pair-code <code> --trigger-after <s>` | JSON lines such as `{"event":"sos_received","from":"…","place":"unknown"}`. |

## What is still simulated

The ring, bracelet and clothing tag, their Bluetooth radio, the mesh relays, the GNSS fix, the
battery and range figures, the zeroization timer, the benchmark and the privacy audit. The page
keeps its "Simulation" badge for these; the Contact tab carries a "Real" badge.

Small fixes that came with this branch: the bracelet and clothing-tag sensor LEDs light up again
(three.js renames `Sensor_0.001` to `Sensor_0001`; `wearable3d.js` now accepts both and
`userData.name`), the sign log no longer says "location wiped" or "SOS sent" before anything has
happened (it shows the real outcome), and the page falls back to its built-in defaults when the
app's `defaults` call fails.

## What it never does

- It never contacts emergency services, police, campus security or any dispatcher.
- It has no GPS and never sends a made-up location.
- It does not work with real rings, bracelets, clothing tags or Bluetooth.
- It never promises delivery: the page says when an alert was sent, never that it arrived. UDP can
  be lost, firewalls and Wi-Fi that isolates devices block it, and a computer that is asleep, off
  or on another network receives nothing.
- It sends only to the local network and to the contact address the person typed (IPv4 only),
  never to us or to any server; it never writes the secret or alerts to disk and never turns off
  a firewall.

## Honest limits

- The encryption is this project's own SHA-256 counter-mode stream plus a 16-byte HMAC tag
  (`ephemeral_crypto.rs`), not a reviewed AEAD. Keys per minute are derived from the pairing
  secret, so anyone who learns the code can read and forge alerts until the computers pair again.
- Someone on the network can see that a computer sends a 149-byte UDP datagram every 2 seconds to
  port 47474 (a fingerprint of NexWard), and the sender's IP and MAC address. They cannot read it
  or tell an alert from a heartbeat by size or timing.
- Broadcast reaches only the local subnet, and on a computer with several network adapters it may reach only one
  of them. If alerts do not arrive, type the other computer's IP address under Advanced.
- Windows usually asks to allow the app through the firewall the first time it listens; "Private networks"
  is enough at home. On public networks the prompt or the network may block it.
- One pairing at a time; pairing again replaces it.

## Tests

| Test | What it checks | Where it runs |
|---|---|---|
| `crates/nexward-core/tests/link_suite.rs` | known pairing-code vector (same as the JS test); 200 random codes round trip, typed in lower case with O/l; every single typo and every neighbour swap refused; exactly one alert among 40 datagrams over real loopback UDP (SOS on ticks 13-15 after the 5 s cancel window, 2 repeats); replay refused within the acceptance window and foreign an hour later; a foreign secret refused; empty, short, long, 4 KiB, random and every single-bit-flipped datagram refused without panic; rate limit; every datagram 149 bytes (pinned, as quoted on the privacy page) whatever the name and place; a receiver whose last datagram was 15 minutes or 2 hours ago still decodes; clock skew of 119 s accepted and 5 min refused; cancel window, one-at-a-time and cooldown; place unknown by default; own broadcasts ignored; contact address parsing; the console ops end to end on 127.0.0.1 (pair, join, settings, send heartbeats, test alert, cancelled SOS that never arrives, receive an SOS from another sender, poll, clear, stop, forget). | CI (`cargo test --workspace --locked`, Windows and macOS). Rust cannot be compiled on the development PC (Smart App Control). |
| `scripts/test_nexward_link.js` | the JS pairing-code check (same known vector, every typo and swap caught), status and alert lines, the trigger rule (fires only when recognised, paired, sending, nothing waiting, no cooldown), the pad's auto-check rule. | CI and locally (`node scripts/test_nexward_link.js`). |
| `scripts/verify_nexward.py` | adds: `--listen` without a code is refused; a fresh code from `--new-pair-code`; a listener and a sender on 127.0.0.1 report exactly one `sos_received` among heartbeats, all datagrams the same size, place "unknown"; and the sandbox still holds zero files afterwards. | CI after the release build. |

## Files

`crates/nexward-core/src/link.rs` (new), `ephemeral_crypto.rs` (`SessionKey::derived`),
`console.rs` (routes `link_*`), `lib.rs`, `Cargo.toml` (notify-rust, already in the lockfile),
`crates/nexward-core/tests/link_suite.rs` (new), `crates/nexward-sim/src/main.rs`,
`scripts/verify_nexward.py`, `ui/nexward/link.js` (new), `index.html`, `console.js`,
`console.css`, `wearable3d.js`, `scripts/test_nexward_link.js` (new), `ui/privacy.html`.
