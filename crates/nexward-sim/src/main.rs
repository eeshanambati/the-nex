use nexward_core::device::FormFactor;
use nexward_core::ephemeral_crypto;
use nexward_core::link::{self, OutState, Received};
use nexward_core::scenario::{self, MeshConfig};
use serde_json::{json, Value};
use std::io;
use std::net::{ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

const USAGE: &str = "\
Usage: nexward-sim [SCENARIOS] [OPTIONS]

Scenarios (all of them when none is given):
  --simulate-tap         recognise the secret tap rhythm; reject walking, typing and fidgeting
  --simulate-mesh        silent SOS relayed hop by hop to the simulated responder
  --verify-zeroization   location and session buffers wiped right after dispatch
  --privacy-audit        anti-spyware and metadata checks
  --benchmark            Monte-Carlo detection and false-trigger rates

Options:
  --json-logs            print one JSON object per scenario
  --form <FORM>          ring (default), bracelet or clothing-tag
  --relays <N>           relays between wearable and responder, 1-12 (default 4)
  --ttl <N>              hop limit, 1-16 (default 6)
  --help                 show this help

Alert link (real, encrypted UDP on this network; prints one JSON line per event):
  --new-pair-code        print a fresh pairing code
  --listen <ADDR>        receive alerts on ADDR, e.g. 0.0.0.0:47474 or 127.0.0.1:0
  --send <ADDR>          send heartbeats to ADDR
  --pair-code <CODE>     the pairing code (needed by --listen and --send)
  --trigger-after <S>    with --send: send one SOS after S seconds, then stop
  --exit-after <S>       stop after S seconds
  --interval-ms <N>      with --send: one datagram every N ms, 100-60000 (default 2000)
  --name <TEXT>          with --send: this computer's name
  --place <TEXT>         with --send: a short place note (default: unknown)

The scenarios run in memory: no radio, network, file or emergency service is used. The alert
link modes use the local network only, write no files and never contact emergency services.
";

const ALL: [&str; 5] = [
    "simulate-tap",
    "simulate-mesh",
    "verify-zeroization",
    "privacy-audit",
    "benchmark",
];
const BENCHMARK_SEED: u64 = 0xAE61_5EED;

enum Mode {
    Scenarios,
    NewPairCode,
    Listen(String),
    Send(String),
}

struct Options {
    scenarios: Vec<&'static str>,
    json: bool,
    form: FormFactor,
    relays: usize,
    ttl: u8,
    mode: Mode,
    pair_code: Option<String>,
    trigger_after: Option<f64>,
    exit_after: Option<f64>,
    interval_ms: u64,
    name: String,
    place: String,
}

fn value<I: Iterator<Item = String>>(args: &mut I, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|v| !v.starts_with("--"))
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn seconds(text: &str, flag: &str) -> Result<f64, String> {
    text.parse::<f64>()
        .ok()
        .filter(|s| s.is_finite() && (0.0..=3600.0).contains(s))
        .ok_or_else(|| format!("{flag} expects seconds from 0 to 3600"))
}

fn parse<I: Iterator<Item = String>>(mut args: I) -> Result<Option<Options>, String> {
    let mut opts = Options {
        scenarios: Vec::new(),
        json: false,
        form: FormFactor::Ring,
        relays: 4,
        ttl: 6,
        mode: Mode::Scenarios,
        pair_code: None,
        trigger_after: None,
        exit_after: None,
        interval_ms: link::INTERVAL_MS,
        name: String::new(),
        place: String::new(),
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--simulate-tap" => opts.scenarios.push(ALL[0]),
            "--simulate-mesh" => opts.scenarios.push(ALL[1]),
            "--verify-zeroization" => opts.scenarios.push(ALL[2]),
            "--privacy-audit" => opts.scenarios.push(ALL[3]),
            "--benchmark" => opts.scenarios.push(ALL[4]),
            "--all" => opts.scenarios.extend(ALL),
            "--json-logs" => opts.json = true,
            "--form" => {
                let name = value(&mut args, "--form")?;
                opts.form = FormFactor::parse(&name)
                    .ok_or_else(|| format!("unknown form factor: {name}"))?;
            }
            "--relays" => {
                opts.relays = value(&mut args, "--relays")?
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=12).contains(n))
                    .ok_or("--relays expects a number from 1 to 12")?;
            }
            "--ttl" => {
                opts.ttl = value(&mut args, "--ttl")?
                    .parse::<u8>()
                    .ok()
                    .filter(|n| (1..=16).contains(n))
                    .ok_or("--ttl expects a number from 1 to 16")?;
            }
            "--new-pair-code" => opts.mode = Mode::NewPairCode,
            "--listen" => opts.mode = Mode::Listen(value(&mut args, "--listen")?),
            "--send" => opts.mode = Mode::Send(value(&mut args, "--send")?),
            "--pair-code" => opts.pair_code = Some(value(&mut args, "--pair-code")?),
            "--trigger-after" => {
                let text = value(&mut args, "--trigger-after")?;
                opts.trigger_after = Some(seconds(&text, "--trigger-after")?);
            }
            "--exit-after" => {
                let text = value(&mut args, "--exit-after")?;
                opts.exit_after = Some(seconds(&text, "--exit-after")?);
            }
            "--interval-ms" => {
                opts.interval_ms = value(&mut args, "--interval-ms")?
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (100..=60_000).contains(n))
                    .ok_or("--interval-ms expects a number from 100 to 60000")?;
            }
            "--name" => opts.name = value(&mut args, "--name")?,
            "--place" => opts.place = value(&mut args, "--place")?,
            "--help" | "-h" => return Ok(None),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if matches!(opts.mode, Mode::Listen(_) | Mode::Send(_)) && opts.pair_code.is_none() {
        return Err("--listen and --send need --pair-code (make one with --new-pair-code)".into());
    }
    if opts.scenarios.is_empty() {
        opts.scenarios.extend(ALL);
    }
    let mut seen: Vec<&str> = Vec::new();
    opts.scenarios.retain(|name| {
        if seen.contains(name) {
            false
        } else {
            seen.push(*name);
            true
        }
    });
    Ok(Some(opts))
}

fn run(name: &str, opts: &Options) -> (bool, String, Value) {
    let profile = opts.form.default_profile();
    match name {
        "simulate-tap" => {
            let cases = scenario::tap_cases(&profile, 7);
            let passed = cases.iter().filter(|c| c.pass).count();
            let detail: Vec<Value> = cases
                .iter()
                .map(|c| {
                    json!({
                        "case": c.name,
                        "expect_accept": c.expect_accept,
                        "accepted": c.verdict.accepted,
                        "reason": c.verdict.reason,
                    })
                })
                .collect();
            (
                passed == cases.len(),
                format!(
                    "{passed}/{} cases as expected (secret rhythm accepted; walking, typing and fidgeting rejected)",
                    cases.len()
                ),
                Value::Array(detail),
            )
        }
        "simulate-mesh" => {
            let outcome = scenario::mesh_scenario(&MeshConfig {
                form: opts.form,
                relays: opts.relays,
                ttl: opts.ttl,
                ..MeshConfig::default()
            });
            let summary = format!(
                "SOS delivered {}x in {} hop(s) across {} relays; {} duplicates dropped; {} stored-and-forwarded; phone effects: {}",
                outcome.stats.delivered_sos,
                outcome.stats.max_hops,
                outcome.config.relays,
                outcome.stats.duplicates_dropped,
                outcome.stats.stored_then_forwarded,
                if outcome.phone.is_silent() { "none" } else { "PRESENT" }
            );
            let detail = json!({
                "checks": outcome.checks,
                "stats": outcome.stats,
                "phone": outcome.phone,
                "frames_sent": outcome.frames_sent,
                "hop_events": outcome.events.len(),
            });
            (outcome.pass, summary, detail)
        }
        "verify-zeroization" => {
            let outcome = scenario::zeroization_scenario(opts.form);
            let summary = match &outcome.wipe {
                Some(wipe) => format!(
                    "{} bytes wiped {:.1} us after dispatch, verified zero: {}; {} bytes retained",
                    wipe.wiped_bytes,
                    wipe.elapsed_ns as f64 / 1000.0,
                    wipe.verified_zero,
                    outcome.retained_location_bytes
                ),
                None => "no SOS was dispatched".to_string(),
            };
            (outcome.pass, summary, json!(outcome))
        }
        "privacy-audit" => {
            let checks = scenario::privacy_audit(opts.form);
            let passed = checks.iter().filter(|c| c.passed).count();
            (
                passed == checks.len(),
                format!(
                    "{passed}/{} privacy and anti-spyware checks passed",
                    checks.len()
                ),
                json!(checks),
            )
        }
        "benchmark" => {
            let report = scenario::robustness(&profile, 2000, BENCHMARK_SEED);
            let pass = report.detection_rate >= 0.99
                && report
                    .false_accepts
                    .iter()
                    .all(|f| match f.activity.as_str() {
                        "typing" => f.rate <= 0.004,
                        "random bumps" => f.rate <= 0.02,
                        _ => f.false_accepts == 0,
                    });
            let worst = report
                .false_accepts
                .iter()
                .map(|f| f.per_hour)
                .fold(0.0, f64::max);
            (
                pass,
                format!(
                    "{:.1}% of attempts recognised ({:.1}% when sloppy); worst false-trigger rate {worst:.2} per hour",
                    report.detection_rate * 100.0,
                    report.sloppy_detection_rate * 100.0
                ),
                json!(report),
            )
        }
        other => (false, format!("unknown scenario {other}"), Value::Null),
    }
}

fn pairing(opts: &Options) -> Result<[u8; 32], String> {
    let code = link::parse_pair_code(opts.pair_code.as_deref().unwrap_or_default())?;
    Ok(*link::pairing_secret(&code))
}

fn listen(addr: &str, opts: &Options) -> Result<(), String> {
    let secret = pairing(opts)?;
    let socket = UdpSocket::bind(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| e.to_string())?;
    let local = socket.local_addr().map_err(|e| e.to_string())?;
    let ready = json!({
        "event": "listening",
        "address": local.to_string(),
        "datagram_bytes": link::DATAGRAM_LEN,
    });
    println!("{ready}");
    let mut listener = link::Listener::new(&secret, None);
    let started = Instant::now();
    let mut buf = [0u8; 2048];
    while opts
        .exit_after
        .map_or(true, |limit| started.elapsed().as_secs_f64() < limit)
    {
        match socket.recv_from(&mut buf) {
            Ok((len, from)) => {
                let len = len.min(buf.len());
                let line = match listener.process(&buf[..len], link::unix_ms()) {
                    Received::Heartbeat { name, .. } => {
                        json!({ "event": "heartbeat_received", "from": name })
                    }
                    Received::Alert(alert) => {
                        let event = if alert.test {
                            "test_alert_received"
                        } else {
                            "sos_received"
                        };
                        let place = alert.place.clone().unwrap_or_else(|| "unknown".into());
                        json!({
                            "event": event,
                            "from": alert.from,
                            "place": place,
                            "address": from.to_string(),
                            "id": alert.id,
                        })
                    }
                    other => json!({ "event": "refused", "reason": other.label() }),
                };
                println!("{line}");
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => {
                let line = json!({ "event": "receive_error", "message": e.to_string() });
                println!("{line}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let done = json!({ "event": "stopped", "stats": listener.stats });
    println!("{done}");
    Ok(())
}

fn send(addr: &str, opts: &Options) -> Result<(), String> {
    let secret = pairing(opts)?;
    let target = addr
        .to_socket_addrs()
        .map_err(|e| format!("bad address {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("bad address {addr}"))?;
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    let sender_id = ephemeral_crypto::random_bytes::<8>();
    let mut sender = link::Sender::new(&secret, sender_id, &opts.name);
    sender.place = opts.place.clone();
    let start = json!({
        "event": "sending",
        "to": target.to_string(),
        "interval_ms": opts.interval_ms,
        "datagram_bytes": link::DATAGRAM_LEN,
    });
    println!("{start}");
    let started = Instant::now();
    let interval = Duration::from_millis(opts.interval_ms);
    let mut queued = false;
    let mut sent = 0u64;
    let mut ticks_after = 0u32;
    loop {
        let elapsed = started.elapsed().as_secs_f64();
        let now = link::unix_ms();
        if let Some(at) = opts.trigger_after {
            if !queued && elapsed >= at {
                sender.queue(false, "nexward-sim", now, 0)?;
                queued = true;
                println!("{}", json!({ "event": "sos_queued" }));
            }
        }
        let (datagram, kind) = sender.next_datagram(now);
        link::send_datagram(&socket, &datagram, target)
            .map_err(|e| format!("send to {target} failed: {e}"))?;
        sent += 1;
        let line = json!({ "event": "datagram_sent", "kind": kind, "bytes": datagram.len() });
        println!("{line}");
        if queued && sender.outgoing().map(|o| o.state) == Some(OutState::Sent) {
            // One more heartbeat after the last copy, then stop.
            ticks_after += 1;
            if ticks_after > 1 {
                break;
            }
        }
        if opts.exit_after.is_some_and(|limit| elapsed >= limit) {
            break;
        }
        thread::sleep(interval);
    }
    println!("{}", json!({ "event": "done", "sent": sent }));
    Ok(())
}

fn finish(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("{}", json!({ "event": "error", "message": message }));
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned());
    let opts = match parse(args) {
        Ok(Some(opts)) => opts,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match &opts.mode {
        Mode::Scenarios => {}
        Mode::NewPairCode => {
            let (_, code) = link::new_pair_code();
            println!("{}", json!({ "event": "pair_code", "code": code }));
            return ExitCode::SUCCESS;
        }
        Mode::Listen(addr) => return finish(listen(addr, &opts)),
        Mode::Send(addr) => return finish(send(addr, &opts)),
    }
    let mut all_pass = true;
    for &name in &opts.scenarios {
        let (pass, summary, detail) = run(name, &opts);
        all_pass &= pass;
        if opts.json {
            let line = json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "scenario": name,
                "form": opts.form,
                "pass": pass,
                "summary": summary,
                "detail": detail,
            });
            println!("{line}");
        } else {
            let status = if pass { "PASS" } else { "FAIL" };
            println!("[{status}] {name:<20} {summary}");
        }
    }
    if all_pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
