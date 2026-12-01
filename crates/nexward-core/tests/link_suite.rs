//! NexWard alert link: pairing codes, datagrams over real loopback UDP, replay and foreign-key
//! refusal, malformed input, clock skew and a receiver that slept, and the console ops.
//! Everything binds 127.0.0.1 (CI has no LAN); nothing is broadcast.

use nexward_core::console;
use nexward_core::link::{
    self, Kind, Listener, Message, OutState, Received, Sender, CODE_BYTES, CODE_CHARS,
    DATAGRAM_LEN, MAX_PER_SECOND, PLACE_MAX, SOS_REPEATS,
};
use serde_json::{json, Value};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

/// A fixed clock (2026-09-21) so the tests do not depend on the runner's time.
const T0: i64 = 1_790_000_000_000;
const TICK: i64 = 2000;

fn secret_of(code: &str) -> [u8; 32] {
    *link::pairing_secret(&link::parse_pair_code(code).expect("valid code"))
}

fn paired() -> ([u8; 32], [u8; 32]) {
    let (bytes, code) = link::new_pair_code();
    let made = *link::pairing_secret(&bytes);
    (made, secret_of(&code))
}

#[test]
fn pairing_code_known_vector_round_trip_and_same_secret() {
    let bytes: [u8; CODE_BYTES] = std::array::from_fn(|i| i as u8);
    let code = link::format_pair_code(&bytes);
    // Same vector as scripts/test_nexward_link.js.
    assert_eq!(code, "000G-40R4-0M30-E209-185G-R38E-1WCT");
    assert_eq!(link::parse_pair_code(&code).unwrap(), bytes);
    let secret = link::pairing_secret(&bytes);
    assert_eq!(link::check_word(&secret), "2DB40A");

    for _ in 0..200 {
        let (bytes, code) = link::new_pair_code();
        assert_eq!(code.len(), CODE_CHARS + 6, "{code}");
        assert_eq!(code.split('-').count(), 7, "{code}");
        assert_eq!(link::parse_pair_code(&code).unwrap(), bytes);
        // Typed the way people type: lower case, spaces, O for 0 and l for 1.
        let typed = code
            .to_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        assert_eq!(link::parse_pair_code(&typed).unwrap(), bytes, "{typed}");
        // Both sides end up with the same secret and the same check word.
        let a = link::pairing_secret(&bytes);
        let b = link::pairing_secret(&link::parse_pair_code(&typed).unwrap());
        assert_eq!(*a, *b);
        assert_eq!(link::check_word(&a), link::check_word(&b));
    }
}

#[test]
fn pairing_code_catches_every_single_typo_and_swap() {
    let alphabet: Vec<char> = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".chars().collect();
    for _ in 0..5 {
        let (_, code) = link::new_pair_code();
        let chars: Vec<char> = code.chars().filter(|c| *c != '-').collect();
        assert_eq!(chars.len(), CODE_CHARS);
        for i in 0..CODE_CHARS {
            for &other in &alphabet {
                if other == chars[i] {
                    continue;
                }
                let mut typo = chars.clone();
                typo[i] = other;
                let text: String = typo.iter().collect();
                assert!(
                    link::parse_pair_code(&text).is_err(),
                    "typo at {i} ({other}) accepted: {text}"
                );
            }
        }
        for i in 0..CODE_CHARS - 3 {
            if chars[i] == chars[i + 1] {
                continue;
            }
            let mut swapped = chars.clone();
            swapped.swap(i, i + 1);
            let text: String = swapped.iter().collect();
            assert!(
                link::parse_pair_code(&text).is_err(),
                "swap at {i} accepted: {text}"
            );
        }
        let short: String = chars[..CODE_CHARS - 1].iter().collect();
        assert!(link::parse_pair_code(&short).is_err());
        let long: String = chars.iter().chain(std::iter::once(&'A')).collect();
        assert!(link::parse_pair_code(&long).is_err());
    }
    assert!(link::parse_pair_code("UUUU-UUUU").is_err());
    assert!(link::parse_pair_code("").is_err());
    assert!(link::parse_pair_code(&"A".repeat(5000)).is_err());
}

#[test]
fn exactly_one_alert_among_many_heartbeats_over_udp() {
    let (sender_secret, listener_secret) = paired();
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = rx.local_addr().unwrap();

    let mut sender = Sender::new(&sender_secret, [7; 8], "Sam's laptop");
    sender.place = "library 2nd floor".into();
    let mut listener = Listener::new(&listener_secret, None);
    let mut alerts = Vec::new();
    let mut kinds = Vec::new();
    let mut buf = [0u8; 2048];
    for tick in 0..40i64 {
        let now = T0 + tick * TICK;
        if tick == 10 {
            let out = sender.queue(false, "tap pad", now, 5000).unwrap();
            assert_eq!(out.state, OutState::Waiting);
        }
        let (datagram, kind) = sender.next_datagram(now);
        kinds.push(kind);
        tx.send_to(&datagram, to).unwrap();
        let (len, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(len, DATAGRAM_LEN, "every datagram has the same length");
        if let Received::Alert(alert) = listener.process(&buf[..len], now) {
            alerts.push(alert);
        }
    }
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let alert = &alerts[0];
    assert!(!alert.test);
    assert_eq!(alert.from, "Sam's laptop");
    assert_eq!(alert.place.as_deref(), Some("library 2nd floor"));
    // The SOS left after the 5-second cancel window, as SOS_REPEATS copies, one per tick.
    let sos_ticks: Vec<usize> = kinds
        .iter()
        .enumerate()
        .filter(|(_, k)| **k == Kind::Sos)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(sos_ticks, vec![13, 14, 15]);
    assert_eq!(sos_ticks.len(), usize::from(SOS_REPEATS));
    assert_eq!(listener.stats.repeats, u64::from(SOS_REPEATS) - 1);
    assert_eq!(listener.stats.heartbeats, 40 - u64::from(SOS_REPEATS));
    assert_eq!(sender.outgoing().unwrap().state, OutState::Sent);
}

#[test]
fn replayed_datagrams_are_refused() {
    let (secret, other_side) = paired();
    let mut sender = Sender::new(&secret, [1; 8], "A");
    let mut listener = Listener::new(&other_side, None);
    let (heartbeat, _) = sender.next_datagram(T0);
    assert!(matches!(
        listener.process(&heartbeat, T0),
        Received::Heartbeat { .. }
    ));
    assert_eq!(listener.process(&heartbeat, T0 + 500), Received::Replay);

    sender.queue(false, "button", T0, 0).unwrap();
    let (sos, kind) = sender.next_datagram(T0 + TICK);
    assert_eq!(kind, Kind::Sos);
    assert!(matches!(
        listener.process(&sos, T0 + TICK),
        Received::Alert(_)
    ));
    for later in [T0 + TICK + 10, T0 + 60_000, T0 + 120_000] {
        assert_eq!(listener.process(&sos, later), Received::Replay);
    }
    // Long after, the minute's key is no longer accepted at all.
    assert_eq!(listener.process(&sos, T0 + 3_600_000), Received::Foreign);
    assert_eq!(listener.stats.alerts, 1);
}

#[test]
fn a_foreign_secret_is_refused() {
    let (secret, _) = paired();
    let (stranger, _) = paired();
    let mut sender = Sender::new(&stranger, [2; 8], "Stranger");
    let mut listener = Listener::new(&secret, None);
    sender.queue(false, "button", T0, 0).unwrap();
    for tick in 0..5 {
        let now = T0 + tick * TICK;
        let (datagram, _) = sender.next_datagram(now);
        assert_eq!(listener.process(&datagram, now), Received::Foreign);
    }
    assert_eq!(listener.stats.alerts, 0);
    assert_eq!(listener.stats.foreign, 5);
}

#[test]
fn garbage_truncated_and_oversized_datagrams_are_ignored() {
    let (secret, other_side) = paired();
    let mut listener = Listener::new(&other_side, None);
    let mut sender = Sender::new(&secret, [3; 8], "A");
    sender.queue(false, "button", T0, 0).unwrap();
    let (valid, _) = sender.next_datagram(T0);

    let mut longer = valid.to_vec();
    longer.push(0);
    let mut inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![1],
        valid[..DATAGRAM_LEN - 1].to_vec(),
        longer,
        vec![0xAB; 4096],
        vec![0; DATAGRAM_LEN],
        vec![0xFF; DATAGRAM_LEN],
    ];
    let mut seed = 0x5EED_u64;
    for _ in 0..40 {
        let mut noise = vec![0u8; DATAGRAM_LEN];
        for byte in noise.iter_mut() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (seed >> 56) as u8;
        }
        noise[0] = link::VERSION;
        inputs.push(noise);
    }
    for i in 0..DATAGRAM_LEN {
        let mut flipped = valid.to_vec();
        flipped[i] ^= 0x01;
        inputs.push(flipped);
    }
    for (n, input) in inputs.iter().enumerate() {
        // Stay under the rate limit: one second per input.
        let now = T0 + n as i64 * 1000 % 30_000;
        let got = listener.process(input, now);
        assert!(
            matches!(got, Received::Malformed | Received::Foreign),
            "input {n} gave {got:?}"
        );
    }
    // The untouched datagram still works afterwards.
    assert!(matches!(listener.process(&valid, T0), Received::Alert(_)));
}

#[test]
fn incoming_work_is_rate_limited() {
    let (secret, _) = paired();
    let mut listener = Listener::new(&secret, None);
    let junk = vec![0u8; DATAGRAM_LEN];
    for _ in 0..500 {
        listener.process(&junk, T0);
    }
    assert_eq!(listener.stats.rate_limited, 500 - u64::from(MAX_PER_SECOND));
    assert_eq!(listener.stats.malformed, u64::from(MAX_PER_SECOND));
    // The next second is handled again.
    assert_eq!(listener.process(&junk, T0 + 1000), Received::Malformed);
}

#[test]
fn every_datagram_has_the_same_length() {
    // The privacy page and docs quote these: keep them in step.
    assert_eq!(DATAGRAM_LEN, 149);
    assert_eq!(link::INTERVAL_MS, 2000);
    assert_eq!(link::PORT, 47474);
    let (secret, _) = paired();
    let long = "x".repeat(500);
    for (name, place) in [("", ""), ("Sam", "library"), (long.as_str(), long.as_str())] {
        let mut sender = Sender::new(&secret, [4; 8], name);
        sender.place = place.into();
        let (heartbeat, _) = sender.next_datagram(T0);
        sender.queue(true, "test", T0, 0).unwrap();
        let (test, kind) = sender.next_datagram(T0);
        assert_eq!(kind, Kind::Test);
        assert_eq!(heartbeat.len(), DATAGRAM_LEN);
        assert_eq!(test.len(), DATAGRAM_LEN);
    }
    let message = Message {
        kind: Kind::Sos,
        sender_id: [0; 8],
        event_id: [0; 8],
        sent_unix_ms: T0,
        name: "é".repeat(100),
        place: "ü".repeat(100),
    };
    let datagram = link::encode(&secret, &message, T0);
    let (opened, _) = link::decode(&secret, &datagram, T0).unwrap();
    assert!(opened.name.len() <= link::NAME_MAX);
    assert!(opened.place.len() <= PLACE_MAX);
    assert!(opened.place.chars().all(|c| c == 'ü'));
}

#[test]
fn a_receiver_that_slept_still_decodes_later_alerts() {
    let (secret, other_side) = paired();
    let mut sender = Sender::new(&secret, [5; 8], "Sam's laptop");
    let mut listener = Listener::new(&other_side, None);
    let (first, _) = sender.next_datagram(T0);
    assert!(matches!(
        listener.process(&first, T0),
        Received::Heartbeat { .. }
    ));
    // Both clocks move on 15 minutes and 2 hours while the receiver hears nothing (the old
    // ratchet gave up after 64 missed epochs, about 8.5 minutes).
    for gap in [15 * 60_000, 2 * 3_600_000] {
        let later = T0 + gap;
        for tick in 0..20 {
            sender.next_datagram(later + tick * TICK);
        }
        sender.queue(false, "sign", later, 0).unwrap();
        let (sos, kind) = sender.next_datagram(later + 50 * TICK);
        assert_eq!(kind, Kind::Sos);
        assert!(
            matches!(
                listener.process(&sos, later + 50 * TICK),
                Received::Alert(_)
            ),
            "gap {gap} ms"
        );
        while sender.outgoing().map(|o| o.state) != Some(OutState::Sent) {
            sender.next_datagram(later + 60 * TICK);
        }
        sender.next_datagram(later + 100 * TICK);
    }
    assert_eq!(listener.stats.alerts, 2);
}

#[test]
fn small_clock_differences_are_accepted_large_ones_are_not() {
    let (secret, other_side) = paired();
    let mut sender = Sender::new(&secret, [6; 8], "A");
    let mut listener = Listener::new(&other_side, None);
    for (skew, ok) in [
        (0, true),
        (90_000, true),
        (-90_000, true),
        (119_000, true),
        (-119_000, true),
        (5 * 60_000, false),
        (-5 * 60_000, false),
    ] {
        let (datagram, _) = sender.next_datagram(T0 + 30_000 + skew);
        let got = listener.process(&datagram, T0 + 30_000);
        assert_eq!(
            matches!(got, Received::Heartbeat { .. }),
            ok,
            "skew {skew}: {got:?}"
        );
    }
}

#[test]
fn cancel_window_and_cooldown() {
    let (secret, other_side) = paired();
    let mut sender = Sender::new(&secret, [8; 8], "A");
    let mut listener = Listener::new(&other_side, None);

    // Cancelled inside the window: nothing but heartbeats goes out.
    sender.queue(false, "tap pad", T0, 5000).unwrap();
    assert!(sender.queue(true, "test", T0, 0).is_err(), "one at a time");
    sender.cancel().unwrap();
    assert_eq!(sender.outgoing().unwrap().state, OutState::Cancelled);
    for tick in 0..10 {
        let now = T0 + tick * TICK;
        let (datagram, kind) = sender.next_datagram(now);
        assert_eq!(kind, Kind::Heartbeat);
        assert!(matches!(
            listener.process(&datagram, now),
            Received::Heartbeat { .. }
        ));
    }
    assert!(sender.cancel().is_err(), "nothing left to cancel");

    // Cancelling cleared the cooldown, so a real SOS can follow straight away.
    let now = T0 + 30_000;
    sender.queue(false, "button", now, 0).unwrap();
    let (_, kind) = sender.next_datagram(now);
    assert_eq!(kind, Kind::Sos);
    assert!(sender.cancel().is_err(), "too late once a copy has left");
    for tick in 1..=3 {
        sender.next_datagram(now + tick * TICK);
    }
    assert_eq!(sender.outgoing().unwrap().state, OutState::Sent);
    let err = sender.queue(false, "button", now + 10_000, 0).unwrap_err();
    assert!(err.contains("another in"), "{err}");
    assert!(sender.cooldown_left_ms(now + 10_000) > 0);
    // Test alerts are not held back by the cooldown.
    sender.queue(true, "test", now + 10_000, 0).unwrap();
    for tick in 0..3 {
        sender.next_datagram(now + 10_000 + tick * TICK);
    }
    assert_eq!(sender.cooldown_left_ms(now + 60_000), 0);
    sender.queue(false, "button", now + 60_000, 0).unwrap();
}

#[test]
fn a_real_sos_is_never_held_back_by_a_test_alert() {
    let (secret, other_side) = paired();
    let mut sender = Sender::new(&secret, [10; 8], "A");
    let mut listener = Listener::new(&other_side, None);
    // A test alert has started going out (one copy left) when a real emergency happens.
    sender.queue(true, "test button", T0, 0).unwrap();
    let (first, kind) = sender.next_datagram(T0);
    assert_eq!(kind, Kind::Test);
    assert_eq!(sender.outgoing().unwrap().state, OutState::Sending);
    let real = sender.queue(false, "sign", T0 + 500, 0).unwrap();
    assert!(!real.test);
    // But a second test never pushes a real alert aside.
    assert!(sender.queue(true, "test button", T0 + 600, 0).is_err());
    let mut got = Vec::new();
    if let Received::Alert(alert) = listener.process(&first, T0) {
        got.push(alert.test);
    }
    for tick in 1..6 {
        let now = T0 + tick * TICK;
        let (datagram, _) = sender.next_datagram(now);
        if let Received::Alert(alert) = listener.process(&datagram, now) {
            got.push(alert.test);
        }
    }
    assert_eq!(got, vec![true, false], "the test, then the real alert");
    assert_eq!(sender.outgoing().unwrap().state, OutState::Sent);
    assert!(!sender.outgoing().unwrap().test);
}

#[test]
fn place_is_unknown_unless_typed_and_own_broadcasts_are_ignored() {
    let (secret, other_side) = paired();
    let mut sender = Sender::new(&secret, [9; 8], "");
    let mut listener = Listener::new(&other_side, None);
    sender.queue(true, "test", T0, 0).unwrap();
    let (datagram, _) = sender.next_datagram(T0);
    match listener.process(&datagram, T0) {
        Received::Alert(alert) => {
            assert!(alert.test);
            assert_eq!(alert.place, None, "never a made-up place");
            assert_eq!(alert.from, "Unnamed computer");
            let (title, body) = link::notification_text(&alert);
            assert!(title.starts_with("NexWard TEST alert from Unnamed computer at "));
            assert!(body.contains("Place: unknown"), "{body}");
        }
        other => panic!("expected an alert, got {other:?}"),
    }
    let mut own = Listener::new(&secret, Some([9; 8]));
    let (heartbeat, _) = sender.next_datagram(T0 + TICK);
    assert_eq!(own.process(&heartbeat, T0 + TICK), Received::Own);
}

#[test]
fn contact_addresses() {
    assert_eq!(link::parse_contact("").unwrap(), "");
    assert_eq!(
        link::parse_contact(" 192.168.1.20 ").unwrap(),
        "192.168.1.20:47474"
    );
    assert_eq!(
        link::parse_contact("10.0.0.5:5000").unwrap(),
        "10.0.0.5:5000"
    );
    assert!(link::parse_contact("10.0.0.5:0").is_err());
    assert!(link::parse_contact("sams-laptop").is_err());
    // The link is IPv4 only, and 0.0.0.0 is nobody.
    assert!(link::parse_contact("fe80::1").is_err());
    assert!(link::parse_contact("[::1]:47474").is_err());
    assert!(link::parse_contact("0.0.0.0").is_err());
}

fn op(name: &str, request: Value) -> Value {
    console::handle(name, &request).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn wait_for<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The only test that touches the app's global link (one per test binary).
#[test]
fn console_ops_round_trip_on_loopback() {
    let status = op("link_status", Value::Null);
    assert_eq!(status["paired"], false);
    assert_eq!(status["datagram_bytes"], DATAGRAM_LEN);
    assert!(console::handle("link_start_send", &Value::Null).is_err());
    assert!(console::handle("link_pair_join", &json!({ "code": "nope" })).is_err());
    assert!(console::handle("link_bogus", &Value::Null).is_err());
    let off = op("link_send_sos", json!({ "test": true }));
    assert_eq!(off["queued"], false);

    let made = op("link_pair_new", json!({ "name": "Test A" }));
    let code = made["code"].as_str().unwrap().to_string();
    let joined = op("link_pair_join", json!({ "code": code.to_lowercase() }));
    assert_eq!(made["check"], joined["check"]);
    assert_eq!(joined["status"]["paired"], true);

    // A listener on this test's own socket plays the contact's computer.
    let contact = UdpSocket::bind("127.0.0.1:0").unwrap();
    contact
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let contact_addr = contact.local_addr().unwrap().to_string();
    let settings = op(
        "link_settings",
        json!({
            "name": "Sam's laptop",
            "place": "library 2nd floor",
            "contact": contact_addr,
            "broadcast": false,
            "notify": false,
        }),
    );
    assert_eq!(settings["settings"]["name"], "Sam's laptop");
    assert_eq!(settings["settings"]["contact"], contact_addr);
    assert!(console::handle("link_settings", &json!({ "contact": "not an address" })).is_err());

    let sending = op("link_start_send", json!({ "interval_ms": 100 }));
    assert_eq!(sending["sending"], true);
    let mut listener = Listener::new(&secret_of(&code), None);
    let mut buf = [0u8; 2048];
    let mut next = |listener: &mut Listener| -> Option<Received> {
        let (len, _) = contact.recv_from(&mut buf).ok()?;
        Some(listener.process(&buf[..len], link::unix_ms()))
    };
    wait_for("a heartbeat", || match next(&mut listener) {
        Some(Received::Heartbeat { name, .. }) if name == "Sam's laptop" => Some(()),
        _ => None,
    });

    let queued = op(
        "link_send_sos",
        json!({ "test": true, "source": "test button", "cancel_seconds": 0 }),
    );
    assert_eq!(queued["queued"], true, "{queued}");
    let alert = wait_for("the test alert", || match next(&mut listener) {
        Some(Received::Alert(alert)) => Some(alert),
        _ => None,
    });
    assert!(alert.test);
    assert_eq!(alert.from, "Sam's laptop");
    assert_eq!(alert.place.as_deref(), Some("library 2nd floor"));

    // A real SOS with a 10-second cancel window, cancelled: only heartbeats arrive.
    wait_for("the test alert to finish", || {
        let status = op("link_status", Value::Null);
        (status["outgoing"]["state"] == "sent").then_some(())
    });
    let queued = op("link_send_sos", json!({ "cancel_seconds": 10 }));
    assert_eq!(queued["queued"], true, "{queued}");
    assert_eq!(queued["outgoing"]["state"], "waiting");
    let cancelled = op("link_cancel", Value::Null);
    assert_eq!(cancelled["cancelled"], true, "{cancelled}");
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(800) {
        if let Some(Received::Alert(alert)) = next(&mut listener) {
            panic!("cancelled alert arrived: {alert:?}");
        }
    }
    assert_eq!(op("link_cancel", Value::Null)["cancelled"], false);

    // Receiving: this computer listens, another sender (same pairing) sends it an SOS.
    let receiving = op(
        "link_start_receive",
        json!({ "port": 0, "address": "127.0.0.1" }),
    );
    assert_eq!(receiving["receiving"], true, "{receiving}");
    let address = receiving["receive_address"].as_str().unwrap().to_string();
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut other_sender = Sender::new(&secret_of(&code), [42; 8], "Other laptop");
    let (heartbeat, _) = other_sender.next_datagram(link::unix_ms());
    other.send_to(&heartbeat, &address).unwrap();
    other_sender
        .queue(false, "button", link::unix_ms(), 0)
        .unwrap();
    for _ in 0..SOS_REPEATS {
        let (datagram, _) = other_sender.next_datagram(link::unix_ms());
        other.send_to(&datagram, &address).unwrap();
    }
    other.send_to(&[0u8; 7], &address).unwrap();
    let polled = wait_for("the received alert", || {
        let polled = op("link_poll", Value::Null);
        (polled["alerts"].as_array().map(Vec::len) == Some(1) && polled["stats"]["malformed"] == 1)
            .then_some(polled)
    });
    let alerts = polled["alerts"].as_array().unwrap();
    assert_eq!(alerts[0]["from"], "Other laptop");
    assert_eq!(alerts[0]["test"], false);
    assert_eq!(polled["stats"]["repeats"], u64::from(SOS_REPEATS) - 1);
    let peers = polled["peers"].as_array().unwrap();
    assert!(
        peers.iter().any(|p| p["name"] == "Other laptop"),
        "{peers:?}"
    );

    let cleared = op("link_clear_alerts", Value::Null);
    assert_eq!(cleared["alerts"].as_array().map(Vec::len), Some(0));
    assert_eq!(op("link_stop_send", Value::Null)["sending"], false);
    assert_eq!(op("link_stop_receive", Value::Null)["receiving"], false);
    let forgotten = op("link_forget", Value::Null);
    assert_eq!(forgotten["paired"], false);
    assert_eq!(forgotten["memory_only"], true);
}
