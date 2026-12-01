//! The real NexWard alert link: an encrypted silent alert between two paired computers on the
//! same local network, over UDP. Unlike the rest of this crate it is not a simulation.
//!
//! Pairing: one computer makes a random 128-bit code, shown as 7 groups of 4 letters and numbers
//! (Crockford base32 plus a 2-character checksum that catches any single typo or swapped
//! neighbours). The other computer types it in. Both derive the same 32-byte secret,
//! SHA-256("nexward/pair" || code). The secret is kept in memory only: after a restart the two
//! computers pair again.
//!
//! Link: while sending is on, the sender sends one fixed-size encrypted datagram every
//! `INTERVAL_MS` (a heartbeat) to the local network's broadcast address and, if typed, to the
//! contact's address. An SOS takes the place of the next `SOS_REPEATS` heartbeats: same size, same
//! cadence. The key changes every minute and is derived from the pairing secret and the minute
//! number, so a receiver that was asleep decodes the next datagram straight away; a clock
//! difference of up to two minutes either way is accepted. Replays (a ledger of nonces), foreign
//! keys and truncated, oversized or garbage datagrams are refused without panicking, and incoming
//! work is rate-limited.
//!
//! Limits, stated plainly: the encryption is this crate's SHA-256 encrypt-then-MAC construction,
//! not a reviewed AEAD. Delivery is never guaranteed (UDP, firewalls, Wi-Fi that isolates
//! devices, sleeping computers). A steady heartbeat shows that NexWard is running on the network.
//! Nothing here contacts emergency services, police or any dispatcher.

use crate::ephemeral_crypto::{self, SealedBox, SessionKey, KEY_LEN, NONCE_LEN, TAG_LEN};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// UDP port the receiving computer listens on.
pub const PORT: u16 = 47474;
/// One datagram per interval while sending is on, heartbeat or SOS.
pub const INTERVAL_MS: u64 = 2000;
/// Keys change every minute.
pub const WINDOW_MS: i64 = 60_000;
/// Minutes of clock difference accepted either way.
pub const SKEW_WINDOWS: i64 = 2;
/// Default time to cancel a triggered alert before it leaves.
pub const CANCEL_MS: i64 = 5000;
/// After a real SOS is queued, another one waits this long (cancelling clears it).
pub const COOLDOWN_MS: i64 = 30_000;
/// An alert replaces this many heartbeats in a row, in case one datagram is lost.
pub const SOS_REPEATS: u8 = 3;
/// Longest name and place note, in bytes (UTF-8).
pub const NAME_MAX: usize = 32;
pub const PLACE_MAX: usize = 60;
/// Alerts kept for the console list; older ones drop off.
pub const MAX_ALERTS: usize = 50;
pub const MAX_PEERS: usize = 16;
/// Datagrams handled per second; the rest are dropped unread.
pub const MAX_PER_SECOND: u32 = 64;
pub const VERSION: u8 = 1;

const OFF_SENDER: usize = 1;
const OFF_EVENT: usize = OFF_SENDER + 8;
const OFF_TIME: usize = OFF_EVENT + 8;
const OFF_NAME: usize = OFF_TIME + 8;
const OFF_PLACE: usize = OFF_NAME + 1 + NAME_MAX;
const OFF_FILL: usize = OFF_PLACE + 1 + PLACE_MAX;
/// kind, sender id, event id, time, name (length + bytes), place (length + bytes), filler.
pub const PLAINTEXT_LEN: usize = OFF_FILL + 1;
/// Every datagram has exactly this length: version, nonce, ciphertext, tag.
pub const DATAGRAM_LEN: usize = 1 + NONCE_LEN + PLAINTEXT_LEN + TAG_LEN;

const LEDGER_CAP: usize = 4096;
const EVENT_CAP: usize = 256;
const RECEIVE_BUFFER: usize = 2048;
/// Windows' "message too long" error code (a datagram bigger than the receive buffer).
const WSAEMSGSIZE: i32 = 10040;

const NOT_PAIRED: &str = "Pair with your contact's computer first.";
const NOTHING_TO_CANCEL: &str = "There is no alert waiting to be sent.";
const TOO_LATE: &str =
    "Too late to cancel: the alert has already gone out. Tell your contact you are OK.";

pub fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn window_of(unix_ms: i64) -> i64 {
    unix_ms.div_euclid(WINDOW_MS)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Drops control characters and trims, then cuts to `max_bytes` on a character boundary.
pub fn clip(text: &str, max_bytes: usize) -> String {
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    let mut out = String::new();
    for c in cleaned.trim().chars() {
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------- pairing code

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const CODE_BYTES: usize = 16;
const DATA_CHARS: usize = 26;
/// Letters and numbers in a pairing code: 26 for the 128 bits, 2 for the checksum.
pub const CODE_CHARS: usize = DATA_CHARS + 2;
const GROUP: usize = 4;

fn char_value(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    ALPHABET
        .iter()
        .position(|&a| char::from(a) == c)
        .and_then(|p| u8::try_from(p).ok())
}

/// Plain sum catches any single wrong character; the position-weighted sum catches two
/// neighbours swapped.
fn code_checksum(values: &[u8]) -> [u8; 2] {
    let mut plain = 0u32;
    let mut weighted = 0u32;
    for (i, &v) in values.iter().enumerate() {
        plain += u32::from(v);
        weighted += (i as u32 + 1) * u32::from(v);
    }
    [(plain % 32) as u8, (weighted % 32) as u8]
}

fn bytes_to_values(bytes: &[u8; CODE_BYTES]) -> [u8; DATA_CHARS] {
    let mut out = [0u8; DATA_CHARS];
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut i = 0usize;
    for &b in bytes {
        acc = ((acc << 8) | u32::from(b)) & 0xFFFF;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out[i] = ((acc >> bits) & 31) as u8;
            i += 1;
        }
    }
    if bits > 0 {
        out[i] = ((acc << (5 - bits)) & 31) as u8;
    }
    out
}

fn values_to_bytes(values: &[u8]) -> Option<[u8; CODE_BYTES]> {
    let mut out = [0u8; CODE_BYTES];
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut i = 0usize;
    for &v in values {
        acc = ((acc << 5) | u32::from(v)) & 0xFFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(i)? = ((acc >> bits) & 0xFF) as u8;
            i += 1;
        }
    }
    // 26 characters carry 130 bits: the last 2 must be zero.
    (i == CODE_BYTES && bits == 2 && (acc & 0b11) == 0).then_some(out)
}

/// "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX".
pub fn format_pair_code(bytes: &[u8; CODE_BYTES]) -> String {
    let values = bytes_to_values(bytes);
    let check = code_checksum(&values);
    let chars: Vec<char> = values
        .iter()
        .chain(check.iter())
        .map(|&v| char::from(ALPHABET[usize::from(v)]))
        .collect();
    chars
        .chunks(GROUP)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// Accepts lower case, spaces and dashes, and reads O as 0 and I or L as 1.
pub fn parse_pair_code(text: &str) -> Result<[u8; CODE_BYTES], String> {
    if text.len() > 200 {
        return Err("That is too long to be a pairing code.".into());
    }
    let mut values = Vec::with_capacity(CODE_CHARS);
    for c in text.chars() {
        if c.is_whitespace() || matches!(c, '-' | '_' | '.') {
            continue;
        }
        match char_value(c) {
            Some(v) => values.push(v),
            None => {
                return Err(format!(
                    "\"{c}\" is not used in pairing codes. Check the code on the other computer."
                ))
            }
        }
    }
    if values.len() != CODE_CHARS {
        return Err(format!(
            "A pairing code has {CODE_CHARS} letters and numbers (7 groups of 4). This one has {}.",
            values.len()
        ));
    }
    let (data, check) = values.split_at(DATA_CHARS);
    if code_checksum(data) != [check[0], check[1]] {
        return Err(
            "That code has a typo. Check each group against the other computer's screen.".into(),
        );
    }
    values_to_bytes(data)
        .ok_or_else(|| "That code has a typo. Check the last group again.".to_string())
}

pub fn new_pair_code() -> ([u8; CODE_BYTES], String) {
    let bytes = ephemeral_crypto::random_bytes::<CODE_BYTES>();
    let code = format_pair_code(&bytes);
    (bytes, code)
}

pub fn pairing_secret(code: &[u8; CODE_BYTES]) -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(ephemeral_crypto::sha256(&[
        b"nexward/pair".as_slice(),
        code.as_slice(),
    ]))
}

/// Six characters both screens show after pairing, so people can see they match.
pub fn check_word(secret: &[u8; KEY_LEN]) -> String {
    let digest = ephemeral_crypto::sha256(&[b"nexward/pair-check".as_slice(), secret.as_slice()]);
    hex(&digest[..3]).to_uppercase()
}

fn window_key(secret: &[u8; KEY_LEN], window: i64) -> SessionKey {
    let w = window.to_le_bytes();
    let bytes = Zeroizing::new(ephemeral_crypto::hmac_sha256(
        secret.as_slice(),
        &[b"nexward/link/window".as_slice(), w.as_slice()],
    ));
    SessionKey::derived(*bytes, u64::try_from(window).unwrap_or(0))
}

// ---------------------------------------------------------------- datagrams

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Heartbeat,
    Sos,
    Test,
}

impl Kind {
    fn byte(self) -> u8 {
        match self {
            Kind::Heartbeat => 0,
            Kind::Sos => 1,
            Kind::Test => 2,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Kind::Heartbeat),
            1 => Some(Kind::Sos),
            2 => Some(Kind::Test),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    /// Random per app run; lets a computer ignore its own broadcasts.
    pub sender_id: [u8; 8],
    /// Random per datagram for heartbeats; the same for every copy of one alert.
    pub event_id: [u8; 8],
    pub sent_unix_ms: i64,
    pub name: String,
    /// Empty means unknown. Never a made-up position.
    pub place: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// Wrong length, wrong version or an unreadable inside.
    Malformed,
    /// Does not open with this pairing's keys (another pair, tampering or a clock far off).
    Foreign,
}

fn write_text(field: &mut [u8], text: &str, max: usize) {
    let text = clip(text, max);
    let bytes = text.as_bytes();
    field[0] = bytes.len() as u8;
    field[1..1 + bytes.len()].copy_from_slice(bytes);
}

fn read_text(field: &[u8], max: usize) -> Option<String> {
    let len = usize::from(*field.first()?);
    if len > max {
        return None;
    }
    let bytes = field.get(1..1 + len)?;
    String::from_utf8(bytes.to_vec()).ok()
}

/// Seals `message` under the key of the minute `now_ms` falls in.
pub fn encode(secret: &[u8; KEY_LEN], message: &Message, now_ms: i64) -> [u8; DATAGRAM_LEN] {
    let mut plain = Zeroizing::new([0u8; PLAINTEXT_LEN]);
    plain[0] = message.kind.byte();
    plain[OFF_SENDER..OFF_SENDER + 8].copy_from_slice(&message.sender_id);
    plain[OFF_EVENT..OFF_EVENT + 8].copy_from_slice(&message.event_id);
    plain[OFF_TIME..OFF_TIME + 8].copy_from_slice(&message.sent_unix_ms.to_le_bytes());
    write_text(&mut plain[OFF_NAME..OFF_PLACE], &message.name, NAME_MAX);
    write_text(&mut plain[OFF_PLACE..OFF_FILL], &message.place, PLACE_MAX);
    plain[OFF_FILL] = ephemeral_crypto::random_bytes::<1>()[0];
    let key = window_key(secret, window_of(now_ms));
    let sealed = ephemeral_crypto::seal(&key, plain.as_slice());
    let mut out = [0u8; DATAGRAM_LEN];
    out[0] = VERSION;
    out[1..1 + NONCE_LEN].copy_from_slice(&sealed.nonce);
    out[1 + NONCE_LEN..1 + NONCE_LEN + PLAINTEXT_LEN].copy_from_slice(&sealed.ciphertext);
    out[1 + NONCE_LEN + PLAINTEXT_LEN..].copy_from_slice(&sealed.tag);
    out
}

fn parse_plaintext(plain: &[u8]) -> Option<Message> {
    if plain.len() != PLAINTEXT_LEN {
        return None;
    }
    let kind = Kind::from_byte(plain[0])?;
    let mut sender_id = [0u8; 8];
    sender_id.copy_from_slice(&plain[OFF_SENDER..OFF_SENDER + 8]);
    let mut event_id = [0u8; 8];
    event_id.copy_from_slice(&plain[OFF_EVENT..OFF_EVENT + 8]);
    let mut time = [0u8; 8];
    time.copy_from_slice(&plain[OFF_TIME..OFF_TIME + 8]);
    Some(Message {
        kind,
        sender_id,
        event_id,
        sent_unix_ms: i64::from_le_bytes(time),
        name: read_text(&plain[OFF_NAME..OFF_PLACE], NAME_MAX)?,
        place: read_text(&plain[OFF_PLACE..OFF_FILL], PLACE_MAX)?,
    })
}

/// Opens a datagram with the keys of the receiver's minute and the two either side. Returns the
/// message and the minute whose key opened it.
pub fn decode(
    secret: &[u8; KEY_LEN],
    datagram: &[u8],
    now_ms: i64,
) -> Result<(Message, i64), Refusal> {
    if datagram.len() != DATAGRAM_LEN || datagram[0] != VERSION {
        return Err(Refusal::Malformed);
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&datagram[1..1 + NONCE_LEN]);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&datagram[1 + NONCE_LEN + PLAINTEXT_LEN..]);
    let sealed = SealedBox {
        nonce,
        ciphertext: datagram[1 + NONCE_LEN..1 + NONCE_LEN + PLAINTEXT_LEN].to_vec(),
        tag,
    };
    let current = window_of(now_ms);
    for offset in [0i64, -1, 1, -2, 2] {
        let window = current + offset;
        let key = window_key(secret, window);
        if let Some(plain) = ephemeral_crypto::open(&key, &sealed) {
            return parse_plaintext(&plain)
                .map(|message| (message, window))
                .ok_or(Refusal::Malformed);
        }
    }
    Err(Refusal::Foreign)
}

// ---------------------------------------------------------------- sender

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutState {
    /// Queued; can still be cancelled.
    Waiting,
    /// Some copies have gone out.
    Sending,
    /// Every copy has gone out. Nobody confirmed it arrived.
    Sent,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outgoing {
    pub id: String,
    pub test: bool,
    pub source: String,
    pub state: OutState,
    pub queued_unix_ms: i64,
    pub due_unix_ms: i64,
    pub sent_unix_ms: Option<i64>,
    pub copies_sent: u8,
}

/// Builds one datagram per tick: a heartbeat, or the waiting alert once it is due.
pub struct Sender {
    secret: Zeroizing<[u8; KEY_LEN]>,
    pub sender_id: [u8; 8],
    pub name: String,
    pub place: String,
    event: [u8; 8],
    outgoing: Option<Outgoing>,
    cooldown_until_ms: i64,
}

impl Sender {
    pub fn new(secret: &[u8; KEY_LEN], sender_id: [u8; 8], name: &str) -> Self {
        Self {
            secret: Zeroizing::new(*secret),
            sender_id,
            name: clip(name, NAME_MAX),
            place: String::new(),
            event: [0u8; 8],
            outgoing: None,
            cooldown_until_ms: 0,
        }
    }

    pub fn outgoing(&self) -> Option<&Outgoing> {
        self.outgoing.as_ref()
    }

    pub fn cooldown_left_ms(&self, now_ms: i64) -> i64 {
        (self.cooldown_until_ms - now_ms).max(0)
    }

    /// Queues one alert that leaves `delay_ms` from now unless cancelled. One at a time, except
    /// that a real SOS always replaces a test alert still going out. A real SOS also starts the
    /// cooldown.
    pub fn queue(
        &mut self,
        test: bool,
        source: &str,
        now_ms: i64,
        delay_ms: i64,
    ) -> Result<Outgoing, String> {
        if let Some(out) = &self.outgoing {
            let live = matches!(out.state, OutState::Waiting | OutState::Sending);
            if live && (test || !out.test) {
                return Err("An alert is already on its way.".into());
            }
        }
        let delay_ms = delay_ms.max(0);
        if !test {
            let left = self.cooldown_left_ms(now_ms);
            if left > 0 {
                return Err(format!(
                    "An alert was just sent. You can send another in {} s.",
                    (left + 999) / 1000
                ));
            }
            self.cooldown_until_ms = now_ms + delay_ms + COOLDOWN_MS;
        }
        self.event = ephemeral_crypto::random_bytes::<8>();
        let out = Outgoing {
            id: hex(&self.event),
            test,
            source: clip(source, 40),
            state: OutState::Waiting,
            queued_unix_ms: now_ms,
            due_unix_ms: now_ms + delay_ms,
            sent_unix_ms: None,
            copies_sent: 0,
        };
        self.outgoing = Some(out.clone());
        Ok(out)
    }

    /// Stops a waiting alert. Once a copy has left it cannot be called back.
    pub fn cancel(&mut self) -> Result<(), String> {
        let Some(out) = self.outgoing.as_mut() else {
            return Err(NOTHING_TO_CANCEL.into());
        };
        match out.state {
            OutState::Waiting => {
                out.state = OutState::Cancelled;
                let test = out.test;
                if !test {
                    self.cooldown_until_ms = 0;
                }
                Ok(())
            }
            OutState::Sending | OutState::Sent => Err(TOO_LATE.into()),
            OutState::Cancelled => Err(NOTHING_TO_CANCEL.into()),
        }
    }

    /// The datagram for this tick. Same length and same cadence whether or not an alert is in
    /// it.
    pub fn next_datagram(&mut self, now_ms: i64) -> ([u8; DATAGRAM_LEN], Kind) {
        let mut kind = Kind::Heartbeat;
        let mut event_id = ephemeral_crypto::random_bytes::<8>();
        let mut place = String::new();
        if let Some(out) = self.outgoing.as_mut() {
            let live = matches!(out.state, OutState::Waiting | OutState::Sending);
            if live && now_ms >= out.due_unix_ms && out.copies_sent < SOS_REPEATS {
                kind = if out.test { Kind::Test } else { Kind::Sos };
                event_id = self.event;
                place = self.place.clone();
                out.copies_sent += 1;
                if out.sent_unix_ms.is_none() {
                    out.sent_unix_ms = Some(now_ms);
                }
                out.state = if out.copies_sent >= SOS_REPEATS {
                    OutState::Sent
                } else {
                    OutState::Sending
                };
            }
        }
        let message = Message {
            kind,
            sender_id: self.sender_id,
            event_id,
            sent_unix_ms: now_ms,
            name: self.name.clone(),
            place,
        };
        (encode(&self.secret, &message, now_ms), kind)
    }
}

// ---------------------------------------------------------------- listener

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerStats {
    pub heartbeats: u64,
    pub alerts: u64,
    /// Further copies of an alert already shown.
    pub repeats: u64,
    pub replays: u64,
    pub foreign: u64,
    pub malformed: u64,
    pub rate_limited: u64,
    /// This computer's own broadcasts.
    pub own: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub test: bool,
    pub from: String,
    /// None means unknown.
    pub place: Option<String>,
    pub sent_unix_ms: i64,
    pub received_unix_ms: i64,
    /// Where the datagram came from, when known.
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    Heartbeat { sender: [u8; 8], name: String },
    Alert(Alert),
    Repeat,
    Replay,
    Foreign,
    Malformed,
    RateLimited,
    Own,
}

impl Received {
    pub fn label(&self) -> &'static str {
        match self {
            Received::Heartbeat { .. } => "heartbeat",
            Received::Alert(_) => "alert",
            Received::Repeat => "repeat",
            Received::Replay => "replay",
            Received::Foreign => "foreign",
            Received::Malformed => "malformed",
            Received::RateLimited => "rate_limited",
            Received::Own => "own",
        }
    }
}

/// Opens datagrams for one pairing: refuses replays, foreign keys and malformed input, and
/// shows each alert once however many copies arrive.
pub struct Listener {
    secret: Zeroizing<[u8; KEY_LEN]>,
    ignore_sender: Option<[u8; 8]>,
    seen: HashSet<[u8; NONCE_LEN]>,
    seen_order: VecDeque<(i64, [u8; NONCE_LEN])>,
    events: HashSet<[u8; 8]>,
    event_order: VecDeque<[u8; 8]>,
    rate_second: i64,
    rate_count: u32,
    pub stats: ListenerStats,
}

impl Listener {
    pub fn new(secret: &[u8; KEY_LEN], ignore_sender: Option<[u8; 8]>) -> Self {
        Self {
            secret: Zeroizing::new(*secret),
            ignore_sender,
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            events: HashSet::new(),
            event_order: VecDeque::new(),
            rate_second: i64::MIN,
            rate_count: 0,
            stats: ListenerStats::default(),
        }
    }

    fn remember_event(&mut self, id: [u8; 8]) -> bool {
        if !self.events.insert(id) {
            return false;
        }
        self.event_order.push_back(id);
        while self.event_order.len() > EVENT_CAP {
            if let Some(old) = self.event_order.pop_front() {
                self.events.remove(&old);
            }
        }
        true
    }

    pub fn process(&mut self, datagram: &[u8], now_ms: i64) -> Received {
        let second = now_ms.div_euclid(1000);
        if second != self.rate_second {
            self.rate_second = second;
            self.rate_count = 0;
        }
        self.rate_count = self.rate_count.saturating_add(1);
        if self.rate_count > MAX_PER_SECOND {
            self.stats.rate_limited += 1;
            return Received::RateLimited;
        }
        let (message, window) = match decode(&self.secret, datagram, now_ms) {
            Ok(opened) => opened,
            Err(Refusal::Malformed) => {
                self.stats.malformed += 1;
                return Received::Malformed;
            }
            Err(Refusal::Foreign) => {
                self.stats.foreign += 1;
                return Received::Foreign;
            }
        };
        if self.ignore_sender == Some(message.sender_id) {
            self.stats.own += 1;
            return Received::Own;
        }
        // A nonce only needs remembering while its minute can still be accepted.
        let oldest = window_of(now_ms) - SKEW_WINDOWS;
        while let Some(&(w, old)) = self.seen_order.front() {
            if w < oldest || self.seen_order.len() >= LEDGER_CAP {
                self.seen_order.pop_front();
                self.seen.remove(&old);
            } else {
                break;
            }
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&datagram[1..1 + NONCE_LEN]);
        if !self.seen.insert(nonce) {
            self.stats.replays += 1;
            return Received::Replay;
        }
        self.seen_order.push_back((window, nonce));
        match message.kind {
            Kind::Heartbeat => {
                self.stats.heartbeats += 1;
                Received::Heartbeat {
                    sender: message.sender_id,
                    name: message.name,
                }
            }
            Kind::Sos | Kind::Test => {
                if !self.remember_event(message.event_id) {
                    self.stats.repeats += 1;
                    return Received::Repeat;
                }
                self.stats.alerts += 1;
                let from = if message.name.is_empty() {
                    "Unnamed computer".to_string()
                } else {
                    message.name
                };
                let place = (!message.place.is_empty()).then_some(message.place);
                Received::Alert(Alert {
                    id: hex(&message.event_id),
                    test: message.kind == Kind::Test,
                    from,
                    place,
                    sent_unix_ms: message.sent_unix_ms,
                    received_unix_ms: now_ms,
                    address: String::new(),
                })
            }
        }
    }
}

/// Desktop notification title and text for a received alert, e.g.
/// "NexWard alert from Sam's laptop at 14:05" / "Needs help. Place: library 2nd floor".
pub fn notification_text(alert: &Alert) -> (String, String) {
    let at = chrono::DateTime::from_timestamp_millis(alert.received_unix_ms)
        .map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string())
        .unwrap_or_default();
    let place = alert.place.as_deref().unwrap_or("unknown");
    if alert.test {
        (
            format!("NexWard TEST alert from {} at {at}", alert.from),
            format!("Only a test: nobody needs help. Place: {place}"),
        )
    } else {
        (
            format!("NexWard alert from {} at {at}", alert.from),
            format!("Needs help. Place: {place}"),
        )
    }
}

#[cfg(windows)]
fn show_notification(title: &str, body: &str) -> Result<(), String> {
    notify_rust::Notification::new()
        .summary(title)
        .body(body)
        .sound_name("SMS")
        .show()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
fn show_notification(title: &str, body: &str) -> Result<(), String> {
    // Without an application the library asks macOS for "use_default", which opens a
    // "Where is use_default?" window. The Nex's bundle id is the one installed.
    static APP_SET: std::sync::Once = std::sync::Once::new();
    APP_SET.call_once(|| {
        let _ = notify_rust::set_application("com.thenex.edr");
    });
    notify_rust::Notification::new()
        .summary(title)
        .body(body)
        .show()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn show_notification(title: &str, body: &str) -> Result<(), String> {
    notify_rust::Notification::new()
        .summary(title)
        .body(body)
        .show()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- the app's one link

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// This computer's name as the contact sees it.
    pub name: String,
    /// Typed place note sent with an alert; empty means "unknown".
    pub place: String,
    /// The contact's address ("ip:port"), empty for none.
    pub contact: String,
    /// Also send to the whole local network.
    pub broadcast: bool,
    /// Show a desktop notification when an alert arrives.
    pub notify: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            name: String::new(),
            place: String::new(),
            contact: String::new(),
            broadcast: true,
            notify: true,
        }
    }
}

/// "192.168.1.20" (port 47474 added) or "192.168.1.20:47474"; empty clears it.
pub fn parse_contact(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    let addr = match text.parse::<IpAddr>() {
        Ok(ip) => Ok(SocketAddr::new(ip, PORT)),
        Err(_) => text.parse::<SocketAddr>(),
    };
    // The link sends and listens over IPv4 only, so an IPv6 address would never work.
    match addr {
        Ok(addr) if addr.port() != 0 && addr.is_ipv4() && !addr.ip().is_unspecified() => {
            Ok(addr.to_string())
        }
        _ => Err(
            "Type the other computer's IP address, for example 192.168.1.20 (it is in that computer's network settings).".into(),
        ),
    }
}

struct Pairing {
    check: String,
    role: &'static str,
}

struct Worker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    address: String,
}

impl Worker {
    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct Peer {
    sender: [u8; 8],
    name: String,
    last_heard_ms: i64,
    heartbeats: u64,
    address: String,
}

struct Shared {
    sender_id: [u8; 8],
    settings: Settings,
    pairing: Option<Pairing>,
    sender: Option<Sender>,
    listener: Option<Listener>,
    send: Option<Worker>,
    receive: Option<Worker>,
    interval_ms: u64,
    sent: u64,
    last_sent_ms: Option<i64>,
    send_error: Option<String>,
    receive_error: Option<String>,
    notify_error: Option<String>,
    alerts: VecDeque<Alert>,
    peers: Vec<Peer>,
}

impl Shared {
    fn new() -> Self {
        Self {
            sender_id: ephemeral_crypto::random_bytes::<8>(),
            settings: Settings::default(),
            pairing: None,
            sender: None,
            listener: None,
            send: None,
            receive: None,
            interval_ms: INTERVAL_MS,
            sent: 0,
            last_sent_ms: None,
            send_error: None,
            receive_error: None,
            notify_error: None,
            alerts: VecDeque::new(),
            peers: Vec::new(),
        }
    }

    fn heard(&mut self, sender: [u8; 8], name: String, from: SocketAddr, now_ms: i64) {
        if let Some(peer) = self.peers.iter_mut().find(|p| p.sender == sender) {
            peer.name = name;
            peer.last_heard_ms = now_ms;
            peer.heartbeats += 1;
            peer.address = from.to_string();
            return;
        }
        if self.peers.len() >= MAX_PEERS {
            let oldest = self
                .peers
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.last_heard_ms)
                .map(|(i, _)| i);
            if let Some(oldest) = oldest {
                self.peers.swap_remove(oldest);
            }
        }
        self.peers.push(Peer {
            sender,
            name,
            last_heard_ms: now_ms,
            heartbeats: 1,
            address: from.to_string(),
        });
    }

    /// Handles one datagram; returns a notification to show when it was a new alert.
    fn on_datagram(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now_ms: i64,
    ) -> Option<(String, String)> {
        let received = self.listener.as_mut()?.process(datagram, now_ms);
        match received {
            Received::Heartbeat { sender, name } => {
                self.heard(sender, name, from, now_ms);
                None
            }
            Received::Alert(mut alert) => {
                alert.address = from.to_string();
                let note = if self.settings.notify {
                    Some(notification_text(&alert))
                } else {
                    None
                };
                self.alerts.push_front(alert);
                self.alerts.truncate(MAX_ALERTS);
                note
            }
            _ => None,
        }
    }

    /// The datagram and where to send it this tick, or None when there is nowhere to send.
    fn prepare_tick(&mut self, now_ms: i64) -> Option<([u8; DATAGRAM_LEN], Vec<SocketAddr>)> {
        let mut targets = Vec::new();
        if self.settings.broadcast {
            targets.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT));
        }
        if let Ok(addr) = self.settings.contact.parse::<SocketAddr>() {
            targets.push(addr);
        }
        if targets.is_empty() {
            self.send_error = Some(
                "Nowhere to send: turn on \"Whole network\" or type your contact's address.".into(),
            );
            return None;
        }
        let (datagram, _kind) = self.sender.as_mut()?.next_datagram(now_ms);
        Some((datagram, targets))
    }

    fn status(&self, with_alerts: bool, now_ms: i64) -> Value {
        let outgoing = self
            .sender
            .as_ref()
            .and_then(Sender::outgoing)
            .map(|out| outgoing_json(out, now_ms));
        let cooldown = self
            .sender
            .as_ref()
            .map(|s| s.cooldown_left_ms(now_ms))
            .unwrap_or(0);
        let peers: Vec<Value> = self
            .peers
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "last_heard_ms_ago": (now_ms - p.last_heard_ms).max(0),
                    "heartbeats": p.heartbeats,
                    "address": p.address,
                })
            })
            .collect();
        let stats = self
            .listener
            .as_ref()
            .map(|l| l.stats.clone())
            .unwrap_or_default();
        let check = self.pairing.as_ref().map(|p| p.check.clone());
        let role = self.pairing.as_ref().map(|p| p.role);
        let receive_address = self.receive.as_ref().map(|w| w.address.clone());
        let send_address = self.send.as_ref().map(|w| w.address.clone());
        let last_sent = self.last_sent_ms.map(|t| (now_ms - t).max(0));
        let mut out = json!({
            "paired": self.pairing.is_some(),
            "check": check,
            "pair_role": role,
            "settings": self.settings,
            "port": PORT,
            "receiving": self.receive.is_some(),
            "receive_address": receive_address,
            "receive_error": self.receive_error,
            "sending": self.send.is_some(),
            "send_address": send_address,
            "send_error": self.send_error,
            "interval_ms": self.interval_ms,
            "sent": self.sent,
            "last_sent_ms_ago": last_sent,
            "peers": peers,
            "outgoing": outgoing,
            "cooldown_left_ms": cooldown,
            "stats": stats,
            "alert_count": self.alerts.len(),
            "notify_error": self.notify_error,
            "datagram_bytes": DATAGRAM_LEN,
            "memory_only": true,
        });
        if with_alerts {
            out["alerts"] = json!(self.alerts.iter().collect::<Vec<_>>());
        }
        out
    }
}

fn outgoing_json(out: &Outgoing, now_ms: i64) -> Value {
    let cancel_left = if out.state == OutState::Waiting {
        (out.due_unix_ms - now_ms).max(0)
    } else {
        0
    };
    let sent_ago = out.sent_unix_ms.map(|t| (now_ms - t).max(0));
    json!({
        "id": out.id,
        "test": out.test,
        "source": out.source,
        "state": out.state,
        "cancel_left_ms": cancel_left,
        "queued_ms_ago": (now_ms - out.queued_unix_ms).max(0),
        "sent_ms_ago": sent_ago,
        "copies_sent": out.copies_sent,
        "copies_total": SOS_REPEATS,
    })
}

fn shared() -> MutexGuard<'static, Shared> {
    static STATE: OnceLock<Mutex<Shared>> = OnceLock::new();
    STATE
        .get_or_init(|| Mutex::new(Shared::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn status_json(with_alerts: bool) -> Value {
    let now = unix_ms();
    let state = shared();
    state.status(with_alerts, now)
}

fn notify_in_background(title: String, body: String) {
    let spawned = thread::Builder::new()
        .name("nexward-notify".into())
        .spawn(move || {
            if let Err(e) = show_notification(&title, &body) {
                shared().notify_error = Some(e);
            }
        });
    if let Err(e) = spawned {
        shared().notify_error = Some(e.to_string());
    }
}

fn receive_loop(socket: UdpSocket, stop: Arc<AtomicBool>) {
    let mut buf = [0u8; RECEIVE_BUFFER];
    while !stop.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((len, from)) => {
                let len = len.min(buf.len());
                let note = shared().on_datagram(&buf[..len], from, unix_ms());
                if let Some((title, body)) = note {
                    notify_in_background(title, body);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(WSAEMSGSIZE) => {
                // Windows reports a datagram too big for the buffer as an error. It is not one
                // of ours: count it like any other malformed datagram, not as a problem.
                if let Some(listener) = shared().listener.as_mut() {
                    listener.stats.malformed += 1;
                }
            }
            Err(e) => {
                shared().receive_error = Some(e.to_string());
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Sends one datagram. Windows reports a "port unreachable" answer to an earlier datagram (for
/// example a typed contact address whose computer is not receiving) as an error on the next
/// send, which then does not leave; one retry keeps the heartbeat and any alert going. Should the
/// first try have left after all, the receiver refuses the copy as a replay.
pub fn send_datagram(socket: &UdpSocket, datagram: &[u8], target: SocketAddr) -> io::Result<usize> {
    match socket.send_to(datagram, target) {
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => socket.send_to(datagram, target),
        other => other,
    }
}

fn send_loop(socket: UdpSocket, stop: Arc<AtomicBool>, interval: Duration) {
    let mut next = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now < next {
            thread::sleep((next - now).min(Duration::from_millis(100)));
            continue;
        }
        next += interval;
        if next <= now {
            // The computer slept or the thread was held up: carry on from now.
            next = now + interval;
        }
        let tick = shared().prepare_tick(unix_ms());
        let Some((datagram, targets)) = tick else {
            continue;
        };
        let mut delivered = 0usize;
        let mut error = None;
        for target in &targets {
            match send_datagram(&socket, &datagram, *target) {
                Ok(_) => delivered += 1,
                Err(e) => error = Some(format!("{target}: {e}")),
            }
        }
        let mut state = shared();
        if delivered > 0 {
            state.sent += 1;
            state.last_sent_ms = Some(unix_ms());
        }
        state.send_error = error;
    }
}

fn parse<T: DeserializeOwned>(args: &Value) -> Result<T, String> {
    let args = if args.is_null() {
        Value::Object(Default::default())
    } else {
        args.clone()
    };
    serde_json::from_value(args).map_err(|e| format!("bad arguments: {e}"))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PairRequest {
    code: String,
    name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SettingsRequest {
    name: Option<String>,
    place: Option<String>,
    contact: Option<String>,
    broadcast: Option<bool>,
    notify: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ReceiveRequest {
    port: Option<u16>,
    address: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SendRequest {
    interval_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SosRequest {
    test: bool,
    source: String,
    cancel_seconds: Option<f64>,
}

fn install_pairing(code: &[u8; CODE_BYTES], role: &'static str, name: Option<String>) -> String {
    let secret = pairing_secret(code);
    let check = check_word(&secret);
    let mut state = shared();
    if let Some(name) = name {
        state.settings.name = clip(&name, NAME_MAX);
    }
    let sender_id = state.sender_id;
    let mut sender = Sender::new(&secret, sender_id, &state.settings.name);
    sender.place = state.settings.place.clone();
    state.sender = Some(sender);
    state.listener = Some(Listener::new(&secret, Some(sender_id)));
    state.pairing = Some(Pairing {
        check: check.clone(),
        role,
    });
    state.peers.clear();
    check
}

fn pair_new(args: &Value) -> Result<Value, String> {
    let req: PairRequest = parse(args)?;
    let (bytes, code) = new_pair_code();
    let check = install_pairing(&bytes, "made", req.name);
    Ok(json!({ "code": code, "check": check, "status": status_json(false) }))
}

fn pair_join(args: &Value) -> Result<Value, String> {
    let req: PairRequest = parse(args)?;
    let bytes = parse_pair_code(&req.code)?;
    let check = install_pairing(&bytes, "joined", req.name);
    Ok(json!({ "check": check, "status": status_json(false) }))
}

fn stop_send() {
    let worker = shared().send.take();
    if let Some(worker) = worker {
        worker.stop();
    }
    let mut state = shared();
    if let Some(sender) = state.sender.as_mut() {
        // An alert still waiting when sending stops never leaves.
        let _ = sender.cancel();
    }
}

fn stop_receive() {
    let worker = shared().receive.take();
    if let Some(worker) = worker {
        worker.stop();
    }
}

fn forget() -> Result<Value, String> {
    stop_send();
    stop_receive();
    {
        let mut state = shared();
        state.pairing = None;
        state.sender = None;
        state.listener = None;
        state.peers.clear();
    }
    Ok(status_json(true))
}

fn update_settings(args: &Value) -> Result<Value, String> {
    let req: SettingsRequest = parse(args)?;
    let contact = match req.contact.as_deref() {
        Some(text) => Some(parse_contact(text)?),
        None => None,
    };
    {
        let mut state = shared();
        if let Some(name) = req.name {
            state.settings.name = clip(&name, NAME_MAX);
        }
        if let Some(place) = req.place {
            state.settings.place = clip(&place, PLACE_MAX);
        }
        if let Some(contact) = contact {
            state.settings.contact = contact;
        }
        if let Some(broadcast) = req.broadcast {
            state.settings.broadcast = broadcast;
        }
        if let Some(notify) = req.notify {
            state.settings.notify = notify;
        }
        let name = state.settings.name.clone();
        let place = state.settings.place.clone();
        if let Some(sender) = state.sender.as_mut() {
            sender.name = name;
            sender.place = place;
        }
    }
    Ok(status_json(false))
}

fn is_paired() -> bool {
    shared().pairing.is_some()
}

fn start_receive(args: &Value) -> Result<Value, String> {
    let req: ReceiveRequest = parse(args)?;
    if !is_paired() {
        return Err(NOT_PAIRED.into());
    }
    stop_receive();
    let ip: IpAddr = match req.address.as_deref() {
        None | Some("") => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        Some(text) => text
            .parse::<IpAddr>()
            .map_err(|_| format!("\"{text}\" is not an IP address."))?,
    };
    let port = req.port.unwrap_or(PORT);
    let socket = UdpSocket::bind(SocketAddr::new(ip, port)).map_err(|e| {
        format!(
            "NexWard could not listen on port {port}: {e}. Another program, or a second NexWard window, may be using it."
        )
    })?;
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| e.to_string())?;
    let address = socket
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = thread::Builder::new()
        .name("nexward-receive".into())
        .spawn(move || receive_loop(socket, flag))
        .map_err(|e| e.to_string())?;
    {
        let mut state = shared();
        state.receive = Some(Worker {
            stop,
            handle: Some(handle),
            address,
        });
        state.receive_error = None;
    }
    Ok(status_json(false))
}

fn start_send(args: &Value) -> Result<Value, String> {
    let req: SendRequest = parse(args)?;
    if !is_paired() {
        return Err(NOT_PAIRED.into());
    }
    stop_send();
    let interval = req.interval_ms.unwrap_or(INTERVAL_MS).clamp(100, 60_000);
    let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .map_err(|e| format!("NexWard could not open a network socket: {e}"))?;
    socket.set_broadcast(true).map_err(|e| e.to_string())?;
    let address = socket
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = thread::Builder::new()
        .name("nexward-send".into())
        .spawn(move || send_loop(socket, flag, Duration::from_millis(interval)))
        .map_err(|e| e.to_string())?;
    {
        let mut state = shared();
        state.interval_ms = interval;
        state.send = Some(Worker {
            stop,
            handle: Some(handle),
            address,
        });
        state.send_error = None;
    }
    Ok(status_json(false))
}

fn send_sos(args: &Value) -> Result<Value, String> {
    let req: SosRequest = parse(args)?;
    let seconds = req
        .cancel_seconds
        .unwrap_or(CANCEL_MS as f64 / 1000.0)
        .clamp(0.0, 30.0);
    let delay_ms = (seconds * 1000.0) as i64;
    let now = unix_ms();
    let result = {
        let mut state = shared();
        if state.send.is_none() {
            None
        } else {
            state
                .sender
                .as_mut()
                .map(|sender| sender.queue(req.test, &req.source, now, delay_ms))
        }
    };
    match result {
        None => Ok(json!({
            "queued": false,
            "reason": "off",
            "message": "Sending alerts is off, so nothing was sent to your contact.",
        })),
        Some(Err(message)) => Ok(json!({ "queued": false, "reason": "busy", "message": message })),
        Some(Ok(out)) => Ok(json!({
            "queued": true,
            "outgoing": outgoing_json(&out, now),
            "status": status_json(false),
        })),
    }
}

fn cancel() -> Result<Value, String> {
    let result = {
        let mut state = shared();
        match state.sender.as_mut() {
            Some(sender) => sender.cancel(),
            None => Err(NOTHING_TO_CANCEL.to_string()),
        }
    };
    Ok(match result {
        Ok(()) => json!({ "cancelled": true, "message": "Cancelled. Nothing was sent." }),
        Err(message) => json!({ "cancelled": false, "message": message }),
    })
}

fn clear_alerts() -> Result<Value, String> {
    shared().alerts.clear();
    Ok(status_json(true))
}

/// Console operations for the link (`link_*`); None for any other op.
pub fn handle(op: &str, args: &Value) -> Option<Result<Value, String>> {
    let result = match op {
        "link_pair_new" => pair_new(args),
        "link_pair_join" => pair_join(args),
        "link_forget" => forget(),
        "link_settings" => update_settings(args),
        "link_start_receive" => start_receive(args),
        "link_stop_receive" => {
            stop_receive();
            Ok(status_json(false))
        }
        "link_start_send" => start_send(args),
        "link_stop_send" => {
            stop_send();
            Ok(status_json(false))
        }
        "link_status" => Ok(status_json(false)),
        "link_poll" => Ok(status_json(true)),
        "link_send_sos" => send_sos(args),
        "link_cancel" => cancel(),
        "link_clear_alerts" => clear_alerts(),
        _ => return None,
    };
    Some(result)
}
