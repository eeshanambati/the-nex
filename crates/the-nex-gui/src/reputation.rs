//! sprint F16: Online file check (technical name: opt-in cloud reputation lookup).
//!
//! When the owner has said yes on the consent screen, the app may ask a reputation server what it
//! knows about one file. It sends **only the file's SHA-256 fingerprint** (`{"sha256":"<64 hex>"}`):
//! never the file's name, its folder, its contents or anything about the computer or the person.
//! The answer (known bad / known good / unknown) is a report-only reason shown next to the file
//! check result; it never stops, moves or deletes anything.
//!
//! Off by default. The server address is not a per-user setting: it is read only from
//! `reputation_server.json` in the protected data folder (written by an administrator). With no
//! server set up the feature is "not active yet" and cannot be switched on. The owner's choice
//! (on/off and when) lives in the app's own per-user `settings.json` under `reputation`.
//!
//! The client uses HTTPS only, follows no redirects at all (so it can never be sent to another
//! host), has short timeouts and reads at most `MAX_RESPONSE` bytes of any answer. Files on the
//! never-scan list or inside trusted work folders are never looked up.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, Manager, Runtime};
use the_nex_core::config::{self, AppConfig};
use url::Url;

/// The administrator-written file (in the protected data folder) that names the server.
pub const SERVER_FILE: &str = "reputation_server.json";
const SETTINGS_FILE: &str = "settings.json";
const SETTINGS_KEY: &str = "reputation";
const MAX_SERVER_FILE: u64 = 4 * 1024;
/// The largest answer read from the server; anything longer is refused.
pub const MAX_RESPONSE: u64 = 4 * 1024;
const MAX_URL_LEN: usize = 2048;
/// Files larger than this are not fingerprinted for an online check (hashing would take too long).
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
/// The whole request (connect, send, answer) must finish within this time.
const WHOLE_LIMIT: Duration = Duration::from_secs(8);
const USER_AGENT: &str = "TheNex-online-file-check/1";
/// At most this many dropped files are remembered as allowed to be looked up.
const MAX_DROPPED: usize = 64;
/// The files the owner just dropped on the window to check: the only ones that may be looked up,
/// so nothing (a page script, a synced command) can make the app fingerprint any other file.
static DROPPED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
pub const NOT_ACTIVE: &str = "Not active yet: no reputation server set up.";

/// What the server said about a fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    KnownBad,
    KnownGood,
    Unknown,
}

impl Verdict {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "known_bad" => Some(Self::KnownBad),
            "known_good" => Some(Self::KnownGood),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// The report-only reason shown on the file check result.
    pub fn reason(self) -> &'static str {
        match self {
            Self::KnownBad => "Online file check: the reputation server knows this exact file as harmful. Nothing was moved or deleted; you decide what to do.",
            Self::KnownGood => "Online file check: the reputation server knows this exact file as safe. Other checks still apply.",
            Self::Unknown => "Online file check: the reputation server has not seen this exact file before. That is normal for new or personal files.",
        }
    }
}

/// Why a lookup did not give a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    NotConsented,
    NoServer,
    BadHash,
    Network(String),
    Refused(String),
    Malformed(String),
    TooLarge,
}

impl LookupError {
    pub fn plain(&self) -> String {
        match self {
            Self::NotConsented => "Online file check is off.".to_string(),
            Self::NoServer => NOT_ACTIVE.to_string(),
            Self::BadHash => {
                "Online file check: the file's fingerprint could not be made.".to_string()
            }
            Self::Network(why) => format!("Online file check could not reach the server ({why})."),
            Self::Refused(why) => format!("Online file check did not get an answer: {why}."),
            Self::Malformed(why) => {
                format!(
                    "Online file check got an answer it could not read ({why}), so it was ignored."
                )
            }
            Self::TooLarge => {
                "Online file check got an answer that was far too long, so it was ignored."
                    .to_string()
            }
        }
    }
}

/// The owner's choice, kept in the per-user `settings.json` under `reputation`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Consent {
    pub on: bool,
    pub since: Option<String>,
}

pub fn load_consent(path: &Path) -> Consent {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|root| root.get(SETTINGS_KEY).cloned())
        .and_then(|value| serde_json::from_value::<Consent>(value).ok())
        .unwrap_or_default()
}

/// Writes `consent` into the `reputation` key, keeping every other key in the file.
pub fn store_consent(path: &Path, consent: &Consent) -> io::Result<()> {
    let mut root = fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(|value| value.is_object())
        .unwrap_or_else(|| serde_json::json!({}));
    root[SETTINGS_KEY] = serde_json::to_value(consent).map_err(io::Error::other)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let staging = path.with_extension("json.f16.tmp");
    fs::write(
        &staging,
        serde_json::to_vec_pretty(&root).map_err(io::Error::other)?,
    )?;
    fs::rename(&staging, path)
}

/// Checks a server address: HTTPS, a host, no name/password, no query or fragment.
pub fn parse_endpoint(text: &str) -> Result<Url, String> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_URL_LEN {
        return Err("The server address is empty or too long.".to_string());
    }
    let url =
        Url::parse(text).map_err(|_| "The server address is not a web address.".to_string())?;
    if url.scheme() != "https" {
        return Err("The server address must start with https://".to_string());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("The server address has no host.".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("The server address must not contain a name or password.".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("The server address must not contain ? or # parts.".to_string());
    }
    Ok(url)
}

/// Reads the administrator-written server file: `{"endpoint": "https://..."}`. Missing, too large,
/// malformed or unsafe means "no server set up".
pub fn load_server(path: &Path) -> Option<Url> {
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_SERVER_FILE + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_SERVER_FILE {
        return None;
    }
    let root: Value = serde_json::from_slice(&bytes).ok()?;
    parse_endpoint(root.get("endpoint")?.as_str()?).ok()
}

/// Remembers the files the owner just dropped to check (called from the drop handler).
pub fn note_dropped(paths: &[PathBuf]) {
    let mut dropped = DROPPED.lock().unwrap_or_else(|e| e.into_inner());
    dropped.clear();
    dropped.extend(paths.iter().take(MAX_DROPPED).cloned());
}

fn was_dropped(path: &Path) -> bool {
    DROPPED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|dropped| dropped.as_path() == path)
}

fn normalize_hash(text: &str) -> Option<String> {
    let lower = text.trim().to_ascii_lowercase();
    (lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit())).then_some(lower)
}

/// The whole request body: the fingerprint and nothing else.
pub fn request_body(sha256: &str) -> Result<String, LookupError> {
    let hash = normalize_hash(sha256).ok_or(LookupError::BadHash)?;
    Ok(serde_json::json!({ "sha256": hash }).to_string())
}

/// Reads the server's answer: `{"verdict": "known_bad" | "known_good" | "unknown"}`, optionally
/// echoing `"sha256"` (which must then be the fingerprint that was asked about).
pub fn parse_response(bytes: &[u8], sha256: &str) -> Result<Verdict, LookupError> {
    if bytes.len() as u64 > MAX_RESPONSE {
        return Err(LookupError::TooLarge);
    }
    let root: Value = serde_json::from_slice(bytes)
        .map_err(|_| LookupError::Malformed("not JSON".to_string()))?;
    let object = root
        .as_object()
        .ok_or_else(|| LookupError::Malformed("not an object".to_string()))?;
    if let Some(echo) = object.get("sha256") {
        if echo.as_str().map(str::to_ascii_lowercase).as_deref() != Some(sha256) {
            return Err(LookupError::Malformed(
                "it was about a different file".to_string(),
            ));
        }
    }
    object
        .get("verdict")
        .and_then(Value::as_str)
        .and_then(Verdict::parse)
        .ok_or_else(|| LookupError::Malformed("no known verdict".to_string()))
}

fn builder(whole: Duration) -> ureq::AgentBuilder {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(3).min(whole))
        .timeout_read(whole)
        .timeout_write(whole)
        .timeout(whole)
        .redirects(0)
        .user_agent(USER_AGENT)
}

fn https_agent() -> Result<ureq::Agent, LookupError> {
    let tls = native_tls::TlsConnector::new()
        .map_err(|e| LookupError::Network(format!("TLS is unavailable: {e}")))?;
    Ok(builder(WHOLE_LIMIT)
        .tls_connector(Arc::new(tls))
        .https_only(true)
        .build())
}

fn send(agent: &ureq::Agent, endpoint: &Url, sha256: &str) -> Result<Verdict, LookupError> {
    let hash = normalize_hash(sha256).ok_or(LookupError::BadHash)?;
    let body = request_body(&hash)?;
    let response = match agent
        .post(endpoint.as_str())
        .set("Content-Type", "application/json")
        .set("Accept", "application/json")
        .send_string(&body)
    {
        Ok(response) => response,
        Err(ureq::Error::Status(code, _)) => {
            return Err(LookupError::Refused(format!(
                "the server answered with error {code}"
            )))
        }
        Err(ureq::Error::Transport(failed)) => {
            return Err(LookupError::Network(failed.to_string()))
        }
    };
    let status = response.status();
    if (300..400).contains(&status) {
        return Err(LookupError::Refused(
            "the server tried to send the question somewhere else, which is not allowed"
                .to_string(),
        ));
    }
    if status != 200 {
        return Err(LookupError::Refused(format!(
            "the server answered with code {status}"
        )));
    }
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(MAX_RESPONSE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| LookupError::Network(e.to_string()))?;
    parse_response(&bytes, &hash)
}

/// Asks the server about one fingerprint, only when the owner said yes and a server is set up.
pub fn lookup_hash(
    agent: &ureq::Agent,
    consent: &Consent,
    server: Option<&Url>,
    sha256: &str,
) -> Result<Verdict, LookupError> {
    if !consent.on {
        return Err(LookupError::NotConsented);
    }
    let endpoint = server.ok_or(LookupError::NoServer)?;
    send(agent, endpoint, sha256)
}

/// What the Settings card shows.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Status {
    pub server_set_up: bool,
    pub server_host: Option<String>,
    pub on: bool,
    pub since: Option<String>,
    pub label: String,
}

/// "On" only counts when a server is set up: a per-user file cannot switch it on by itself.
pub fn status_for(consent: &Consent, server: Option<&Url>) -> Status {
    let on = consent.on && server.is_some();
    Status {
        server_set_up: server.is_some(),
        server_host: server.and_then(|url| url.host_str().map(str::to_string)),
        on,
        since: if on { consent.since.clone() } else { None },
        label: match (server.is_some(), on) {
            (false, _) => NOT_ACTIVE.to_string(),
            (true, false) => "Off. Nothing is sent.".to_string(),
            (true, true) => "On. Only file fingerprints are sent.".to_string(),
        },
    }
}

/// The reason added to a file check result.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Answer {
    pub asked: bool,
    pub verdict: Option<Verdict>,
    pub reason: String,
}

impl Answer {
    fn not_asked(reason: &str) -> Self {
        Self {
            asked: false,
            verdict: None,
            reason: reason.to_string(),
        }
    }
}

fn server_path() -> PathBuf {
    config::app_data_dir().join(SERVER_FILE)
}

fn settings_path<R: Runtime>(app: &AppHandle<R>) -> Result<PathBuf, String> {
    app.path()
        .app_config_dir()
        .map(|dir| dir.join(SETTINGS_FILE))
        .map_err(|e| e.to_string())
}

fn check_file(settings: &Path, file: &Path) -> Answer {
    let consent = load_consent(settings);
    let server = load_server(&server_path());
    if server.is_none() {
        return Answer::not_asked(NOT_ACTIVE);
    }
    if !consent.on {
        return Answer::not_asked(&LookupError::NotConsented.plain());
    }
    if !was_dropped(file) {
        return Answer::not_asked(
            "Online file check only looks at files you drop on The Nex to check.",
        );
    }
    let cfg = AppConfig::for_base_dir(&config::app_data_dir());
    if cfg.is_skipped(file) || cfg.in_work_folder(file) {
        return Answer::not_asked(
            "Online file check skipped: this file is on your never-scan list or in a trusted work folder.",
        );
    }
    match fs::metadata(file) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_FILE_BYTES => {}
        Ok(meta) if meta.is_file() => {
            return Answer::not_asked("Online file check skipped: the file is very large.")
        }
        _ => {
            return Answer::not_asked("Online file check skipped: this is not a file it can read.")
        }
    }
    let sha256 = match the_nex_core::quarantine::sha256_file(file) {
        Ok(hash) => hash,
        Err(_) => return Answer::not_asked(&LookupError::BadHash.plain()),
    };
    let result =
        https_agent().and_then(|agent| lookup_hash(&agent, &consent, server.as_ref(), &sha256));
    match result {
        Ok(verdict) => Answer {
            asked: true,
            verdict: Some(verdict),
            reason: verdict.reason().to_string(),
        },
        Err(e) => Answer::not_asked(&e.plain()),
    }
}

#[tauri::command]
pub fn reputation_status(app: AppHandle) -> Result<Status, String> {
    let consent = load_consent(&settings_path(&app)?);
    Ok(status_for(&consent, load_server(&server_path()).as_ref()))
}

/// Turns the online file check on (after the consent screen) or off. Refused while no server
/// is set up, so the switch cannot be turned on.
#[tauri::command]
pub fn reputation_set(app: AppHandle, on: bool) -> Result<Status, String> {
    let server = load_server(&server_path());
    if on && server.is_none() {
        return Err(NOT_ACTIVE.to_string());
    }
    let consent = Consent {
        on,
        since: on.then(|| chrono::Local::now().to_rfc3339()),
    };
    let path = settings_path(&app)?;
    store_consent(&path, &consent).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(status_for(&consent, server.as_ref()))
}

/// Looks one checked file up online (report only). Does nothing unless the owner said yes.
#[tauri::command]
pub async fn reputation_check(app: AppHandle, path: String) -> Result<Answer, String> {
    let settings = settings_path(&app)?;
    tauri::async_runtime::spawn_blocking(move || check_file(&settings, Path::new(&path)))
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Instant;

    const HASH: &str = "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea";

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nex-f16-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn read_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            data.extend_from_slice(&buf[..n]);
            if let Some(end) = find(&data, b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if data.len() >= end + 4 + length {
                    break;
                }
            }
        }
        data
    }

    fn reply(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// A one-request stand-in server on this computer; returns its address and the request.
    fn serve_once(answer: Vec<u8>, delay: Duration) -> (Url, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/check", listener.local_addr().unwrap())).unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let request = read_request(&mut stream);
            thread::sleep(delay);
            let _ = stream.write_all(&answer);
            let _ = stream.flush();
            request
        });
        (url, handle)
    }

    fn plain_agent(whole: Duration) -> ureq::Agent {
        builder(whole).build()
    }

    fn yes() -> Consent {
        Consent {
            on: true,
            since: None,
        }
    }

    #[test]
    fn request_body_is_only_the_hash() {
        let body = request_body(&HASH.to_ascii_uppercase()).unwrap();
        assert_eq!(body, format!("{{\"sha256\":\"{HASH}\"}}"));
        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 1);
        assert_eq!(request_body("not a hash"), Err(LookupError::BadHash));
        assert_eq!(request_body(&"a".repeat(65)), Err(LookupError::BadHash));
        assert_eq!(
            request_body("C:\\Users\\x\\file.exe"),
            Err(LookupError::BadHash)
        );
    }

    #[test]
    fn the_request_on_the_wire_has_no_name_path_or_content() {
        let dir = temp_dir("wire");
        let name = "stand-in-holiday-photos-F16.txt";
        let content = b"harmless stand-in content for the F16 wire test";
        let file = dir.join(name);
        fs::write(&file, content).unwrap();
        let hash = the_nex_core::quarantine::sha256_file(&file).unwrap();
        let (url, server) = serve_once(
            reply("200 OK", "", br#"{"verdict":"unknown"}"#),
            Duration::ZERO,
        );
        let verdict = lookup_hash(
            &plain_agent(Duration::from_secs(5)),
            &yes(),
            Some(&url),
            &hash,
        );
        assert_eq!(verdict, Ok(Verdict::Unknown));
        let request = server.join().unwrap();
        let text = String::from_utf8_lossy(&request);
        assert!(text.starts_with("POST /check "));
        assert!(text.contains(&hash));
        assert!(!text.contains(name));
        assert!(!text.contains("stand-in-holiday-photos"));
        assert!(!text.contains("harmless stand-in content"));
        assert!(!text.contains(&dir.display().to_string()));
        let body = &request[find(&request, b"\r\n\r\n").unwrap() + 4..];
        assert_eq!(body, format!("{{\"sha256\":\"{hash}\"}}").as_bytes());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn known_bad_and_known_good_answers_are_read() {
        let (url, server) = serve_once(
            reply(
                "200 OK",
                "",
                format!(r#"{{"sha256":"{HASH}","verdict":"known_bad"}}"#).as_bytes(),
            ),
            Duration::ZERO,
        );
        let agent = plain_agent(Duration::from_secs(5));
        assert_eq!(
            lookup_hash(&agent, &yes(), Some(&url), HASH),
            Ok(Verdict::KnownBad)
        );
        server.join().unwrap();
        let (url, server) = serve_once(
            reply("200 OK", "", br#"{"verdict":"known_good"}"#),
            Duration::ZERO,
        );
        assert_eq!(
            lookup_hash(&agent, &yes(), Some(&url), HASH),
            Ok(Verdict::KnownGood)
        );
        server.join().unwrap();
        assert!(Verdict::KnownBad
            .reason()
            .contains("Nothing was moved or deleted"));
    }

    #[test]
    fn refuses_without_consent_or_server_and_sends_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = Url::parse(&format!("http://{}/check", listener.local_addr().unwrap())).unwrap();
        let agent = plain_agent(Duration::from_secs(2));
        assert_eq!(
            lookup_hash(&agent, &Consent::default(), Some(&url), HASH),
            Err(LookupError::NotConsented)
        );
        assert_eq!(
            lookup_hash(&agent, &yes(), None, HASH),
            Err(LookupError::NoServer)
        );
        let nothing = listener.accept();
        assert!(nothing.is_err(), "no connection may be made");
    }

    #[test]
    fn a_huge_answer_is_refused() {
        let huge = " ".repeat(1024 * 1024);
        let (url, _server) = serve_once(reply("200 OK", "", huge.as_bytes()), Duration::ZERO);
        assert_eq!(
            lookup_hash(
                &plain_agent(Duration::from_secs(5)),
                &yes(),
                Some(&url),
                HASH
            ),
            Err(LookupError::TooLarge)
        );
        assert_eq!(
            parse_response("x".repeat(MAX_RESPONSE as usize + 1).as_bytes(), HASH),
            Err(LookupError::TooLarge)
        );
    }

    #[test]
    fn malformed_answers_are_ignored() {
        for bad in [
            "not json at all",
            r#"["known_bad"]"#,
            r#"{"verdict":"maybe"}"#,
            r#"{"verdict":1}"#,
            "{}",
            "",
        ] {
            assert!(matches!(
                parse_response(bad.as_bytes(), HASH),
                Err(LookupError::Malformed(_))
            ));
        }
        let other = format!(
            r#"{{"sha256":"{}","verdict":"known_good"}}"#,
            "0".repeat(64)
        );
        assert!(matches!(
            parse_response(other.as_bytes(), HASH),
            Err(LookupError::Malformed(_))
        ));
        let (url, server) = serve_once(reply("200 OK", "", b"<html>hi</html>"), Duration::ZERO);
        assert!(matches!(
            lookup_hash(
                &plain_agent(Duration::from_secs(5)),
                &yes(),
                Some(&url),
                HASH
            ),
            Err(LookupError::Malformed(_))
        ));
        server.join().unwrap();
        let (url, server) = serve_once(
            reply("500 Internal Server Error", "", b"{}"),
            Duration::ZERO,
        );
        assert!(matches!(
            lookup_hash(
                &plain_agent(Duration::from_secs(5)),
                &yes(),
                Some(&url),
                HASH
            ),
            Err(LookupError::Refused(_))
        ));
        server.join().unwrap();
    }

    #[test]
    fn a_slow_server_times_out() {
        let (url, _server) = serve_once(
            reply("200 OK", "", br#"{"verdict":"known_bad"}"#),
            Duration::from_secs(4),
        );
        let started = Instant::now();
        let result = lookup_hash(
            &plain_agent(Duration::from_secs(1)),
            &yes(),
            Some(&url),
            HASH,
        );
        assert!(matches!(result, Err(LookupError::Network(_))), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn redirects_are_refused() {
        let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
        elsewhere.set_nonblocking(true).unwrap();
        let location = format!(
            "Location: http://{}/check\r\n",
            elsewhere.local_addr().unwrap()
        );
        for status in [
            "302 Found",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let (url, server) = serve_once(reply(status, &location, b""), Duration::ZERO);
            assert!(matches!(
                lookup_hash(
                    &plain_agent(Duration::from_secs(5)),
                    &yes(),
                    Some(&url),
                    HASH
                ),
                Err(LookupError::Refused(_))
            ));
            server.join().unwrap();
        }
        assert!(
            elsewhere.accept().is_err(),
            "the redirect target must not be contacted"
        );
    }

    #[test]
    fn the_real_agent_refuses_plain_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = Url::parse(&format!("http://{}/check", listener.local_addr().unwrap())).unwrap();
        let agent = https_agent().unwrap();
        assert!(matches!(
            lookup_hash(&agent, &yes(), Some(&url), HASH),
            Err(LookupError::Network(_))
        ));
        assert!(listener.accept().is_err(), "plain http must not be used");
    }

    #[test]
    fn only_files_just_dropped_may_be_looked_up() {
        let a = PathBuf::from("stand-in-dropped-a.txt");
        let b = PathBuf::from("stand-in-not-dropped-b.txt");
        note_dropped(std::slice::from_ref(&a));
        assert!(was_dropped(&a));
        assert!(!was_dropped(&b));
        let many: Vec<PathBuf> = (0..MAX_DROPPED + 10)
            .map(|i| PathBuf::from(format!("stand-in-{i}.txt")))
            .collect();
        note_dropped(&many);
        assert!(!was_dropped(&a));
        assert!(was_dropped(&many[0]));
        assert!(!was_dropped(&many[MAX_DROPPED]));
        note_dropped(&[]);
        assert!(!was_dropped(&many[0]));
    }

    #[test]
    fn endpoints_must_be_plain_https() {
        assert!(parse_endpoint("https://reputation.example.org/functions/v1/reputation").is_ok());
        for bad in [
            "",
            "http://reputation.example.org/check",
            "ftp://reputation.example.org/",
            "https://user:pass@reputation.example.org/",
            "https://reputation.example.org/check?key=secret",
            "https://reputation.example.org/check#x",
            "not a url",
            "file:///C:/Windows/notepad.exe",
        ] {
            assert!(parse_endpoint(bad).is_err(), "{bad}");
        }
        assert!(
            parse_endpoint(&format!("https://example.org/{}", "a".repeat(MAX_URL_LEN))).is_err()
        );
    }

    #[test]
    fn the_server_file_is_read_safely() {
        let dir = temp_dir("server");
        let file = dir.join(SERVER_FILE);
        assert_eq!(load_server(&file), None);
        fs::write(&file, "{not json").unwrap();
        assert_eq!(load_server(&file), None);
        fs::write(&file, r#"{"endpoint":"http://plain.example.org/"}"#).unwrap();
        assert_eq!(load_server(&file), None);
        let padded = format!(
            r#"{{"endpoint":"https://ok.example.org/","pad":"{}"}}"#,
            "x".repeat(MAX_SERVER_FILE as usize)
        );
        fs::write(&file, padded).unwrap();
        assert_eq!(load_server(&file), None);
        fs::write(&file, r#"{"endpoint":"https://ok.example.org/rep"}"#).unwrap();
        assert_eq!(
            load_server(&file).map(|url| url.to_string()),
            Some("https://ok.example.org/rep".to_string())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_per_user_file_cannot_switch_it_on_or_choose_the_server() {
        let dir = temp_dir("user");
        let settings = dir.join(SETTINGS_FILE);
        fs::write(
            &settings,
            r#"{"reputation":{"on":true,"endpoint":"https://attacker.example.org/"}}"#,
        )
        .unwrap();
        let consent = load_consent(&settings);
        let status = status_for(&consent, load_server(&dir.join(SERVER_FILE)).as_ref());
        assert!(!status.on);
        assert!(!status.server_set_up);
        assert_eq!(status.label, NOT_ACTIVE);
        assert_eq!(status.server_host, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consent_is_saved_without_touching_other_settings() {
        let dir = temp_dir("consent");
        let settings = dir.join(SETTINGS_FILE);
        assert_eq!(load_consent(&settings), Consent::default());
        fs::write(&settings, r#"{"appearance":{"blur":12}}"#).unwrap();
        let on = Consent {
            on: true,
            since: Some("2026-12-01T11:00:00+05:30".to_string()),
        };
        store_consent(&settings, &on).unwrap();
        assert_eq!(load_consent(&settings), on);
        let root: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
        assert_eq!(root["appearance"]["blur"], 12);
        fs::write(&settings, "garbage").unwrap();
        assert_eq!(load_consent(&settings), Consent::default());
        let server = Url::parse("https://ok.example.org/rep").unwrap();
        assert!(status_for(&on, Some(&server)).on);
        assert!(!status_for(&Consent::default(), Some(&server)).on);
        let _ = fs::remove_dir_all(&dir);
    }
}
