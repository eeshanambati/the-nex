//! sprint F15: Protection changed. One plain entry in the activity feed when a setting is
//! changed, when the background protection starts or stops, and a tamper alert at start-up when
//! the settings file or a protected list was changed on disk by something other than The Nex.
//!
//! Report-only and always on: it never changes anything back. Changes to the trusted work
//! folders, the never-scan list and the allow list already log one entry each (`WORK_FOLDER`,
//! `NEVER_SCAN`, `ALLOWLIST`); their writers only call `remember` here, so a change made through
//! The Nex is never reported a second time as a tamper alert.

use crate::config::{self, AppConfig, RuntimeToggles};
use crate::logger;
use crate::quarantine::{self, Severity, ThreatEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The event type in events.jsonl; the activity feed calls it "Protection changed".
pub const EVENT: &str = "PROTECTION_CHANGED";
/// Fingerprints of the protection files as The Nex last wrote them (in the protected data folder).
pub const DIGEST_FILE_NAME: &str = "protection_digest.json";
/// A saved record bigger than this is not one The Nex wrote: it is treated as damaged unread.
const MAX_DIGEST_BYTES: u64 = 64 * 1024;
/// A protection file bigger than this is fingerprinted by its size only (never read whole).
const MAX_HASHED_BYTES: u64 = 32 * 1024 * 1024;
const DIGEST_VERSION: u32 = 1;
const MISSING: &str = "missing";
const UNREADABLE: &str = "unreadable";

/// Who made a change, as the activity feed shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// The desktop app wrote the change itself.
    App,
    /// The `the-nex` command (the app also uses it when it asks for administrator approval).
    CommandLine,
    /// Found changed on disk at start-up: not written by The Nex.
    OnDisk,
    /// The background protection itself (start and stop).
    Service,
}

impl Who {
    pub fn plain(self) -> &'static str {
        match self {
            Who::App => "you, in the app",
            Who::CommandLine => "the-nex command (the app uses it after administrator approval)",
            Who::OnDisk => "something other than The Nex (found changed on disk)",
            Who::Service => "The Nex background protection",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Who::App => "app",
            Who::CommandLine => "command_line",
            Who::OnDisk => "on_disk",
            Who::Service => "service",
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    files: BTreeMap<String, String>,
}

/// The protection files: (record key, plain name, path).
fn protected(cfg: &AppConfig) -> [(&'static str, &'static str, &Path); 4] {
    [
        ("settings", "Settings", cfg.settings_file.as_path()),
        (
            "work_folders",
            "Trusted work folders list",
            cfg.trusted_file.as_path(),
        ),
        ("never_scan", "Never-scan list", cfg.skipped_file.as_path()),
        (
            "allow_list",
            "Always-allowed files list",
            cfg.allowed_file.as_path(),
        ),
    ]
}

pub fn digest_path(cfg: &AppConfig) -> PathBuf {
    cfg.base_dir.join(DIGEST_FILE_NAME)
}

/// A file's fingerprint: its SHA-256, or a marker for missing, unreadable or very large files.
fn fingerprint(path: &Path) -> String {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => MISSING.to_string(),
        Err(_) => UNREADABLE.to_string(),
        Ok(meta) if meta.len() > MAX_HASHED_BYTES => format!("size:{}", meta.len()),
        Ok(_) => quarantine::sha256_file(path).unwrap_or_else(|_| UNREADABLE.to_string()),
    }
}

/// A plain description of a file's state; `saved` is true for the state The Nex saved, so a
/// file with different contents reads "as The Nex saved it -> new contents" (no hex codes).
fn shown_fingerprint(fp: &str, saved: bool) -> String {
    match fp {
        MISSING => "not there".to_string(),
        UNREADABLE => "could not be read".to_string(),
        _ => match fp.strip_prefix("size:") {
            Some(size) => format!("too big to check ({size} bytes)"),
            None if saved => "as The Nex saved it".to_string(),
            None => "new contents".to_string(),
        },
    }
}

fn current(cfg: &AppConfig) -> BTreeMap<String, String> {
    protected(cfg)
        .iter()
        .map(|(key, _, path)| (key.to_string(), fingerprint(path)))
        .collect()
}

/// `Ok(None)` when there is no record yet (a first start); `Err` when it is damaged.
fn load_stored(path: &Path) -> Result<Option<Stored>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !meta.is_file() {
        return Err("not a plain file".to_string());
    }
    if meta.len() > MAX_DIGEST_BYTES {
        return Err(format!("too big ({} bytes)", meta.len()));
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let stored: Stored = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if stored.version != DIGEST_VERSION {
        return Err(format!("unknown version {}", stored.version));
    }
    Ok(Some(stored))
}

fn save_current(cfg: &AppConfig, files: BTreeMap<String, String>) {
    let stored = Stored {
        version: DIGEST_VERSION,
        files,
    };
    let written = serde_json::to_vec_pretty(&stored)
        .map_err(io::Error::other)
        .and_then(|body| config::write_atomic(&digest_path(cfg), &body));
    if let Err(e) = written {
        logger::info(format!("cannot save {}: {e}", digest_path(cfg).display()));
    }
}

/// Saves the fingerprints of the protection files as they are now. Every writer of those files
/// in The Nex calls this after writing, so its own changes are never reported as tampering.
pub fn remember(cfg: &AppConfig) {
    save_current(cfg, current(cfg));
}

/// Logs one PROTECTION_CHANGED event; nothing when `old` and `new` are the same.
fn log_change(cfg: &AppConfig, what: &str, old: &str, new: &str, who: Who) -> bool {
    if old == new {
        return false;
    }
    let tamper = who == Who::OnDisk;
    let (severity, action) = if tamper {
        (Severity::Medium, "Changed outside The Nex")
    } else {
        (Severity::Low, "Changed")
    };
    let mut event = ThreatEvent::new(
        EVENT,
        severity,
        what,
        action,
        format!(
            "{what}: {old} -> {new}. Changed by {}. Nothing was changed back.",
            who.plain()
        ),
    );
    // A change the person made is a record, not an alarm; only a tamper alert notifies.
    event.quiet = !tamper;
    quarantine::record_event(cfg, event);
    true
}

/// Logs one PROTECTION_CHANGED event for a change The Nex made (or saw), then remembers the
/// protection files as they are now. Returns false, and logs nothing, when nothing changed.
pub fn record(cfg: &AppConfig, what: &str, old: &str, new: &str, who: Who) -> bool {
    let logged = log_change(cfg, what, old, new, who);
    remember(cfg);
    logged
}

/// The plain name of a settings.json key.
pub fn setting_name(key: &str) -> String {
    let plain = match key {
        "known_bad_enabled" => "Known threats check",
        "zip_bomb_enabled" => "Compressed file check",
        "bin_ai_enabled" => "New program check (AI)",
        "process_guard_enabled" => "Sneaky command guard",
        "canary_enabled" => "Ransomware tripwire",
        "dry_run" => "Look-only mode",
        "scan_schedule" => "Scheduled scan",
        other => return format!("Setting {}", other.replace('_', " ")),
    };
    plain.to_string()
}

fn shown_value(value: &Value) -> String {
    match value {
        Value::Bool(true) => "on".to_string(),
        Value::Bool(false) => "off".to_string(),
        Value::String(text) => text.clone(),
        Value::Null => "not set".to_string(),
        other => other.to_string(),
    }
}

/// One event per setting whose value changed between `before` (None: the defaults) and `after`,
/// then remembers the protection files. Returns how many events were logged.
pub fn settings_changed(
    cfg: &AppConfig,
    before: Option<&RuntimeToggles>,
    after: &RuntimeToggles,
    who: Who,
) -> usize {
    let defaults = RuntimeToggles::default();
    let before = before.unwrap_or(&defaults);
    let mut logged = 0;
    if let (Ok(Value::Object(old)), Ok(Value::Object(new))) =
        (serde_json::to_value(before), serde_json::to_value(after))
    {
        for (key, value) in &new {
            let previous = old.get(key).unwrap_or(&Value::Null);
            if previous != value {
                let (was, now) = (shown_value(previous), shown_value(value));
                logged += usize::from(log_change(cfg, &setting_name(key), &was, &now, who));
            }
        }
    }
    // Always: a rewrite with the same values can still change the file's bytes.
    remember(cfg);
    logged
}

/// At start-up: compares the protection files with the fingerprints The Nex saved, logs one
/// tamper alert per file changed by something else, and saves the fingerprints as they are now.
/// Quiet on a first start (nothing saved yet). Returns how many alerts were logged.
pub fn check_on_disk(cfg: &AppConfig) -> usize {
    let now = current(cfg);
    let mut alerts = 0;
    match load_stored(&digest_path(cfg)) {
        Ok(None) => {}
        Ok(Some(stored)) => {
            for (key, what, _) in protected(cfg) {
                // A file the saved record does not know yet (an older record) is learned quietly.
                let (Some(old), Some(new)) = (stored.files.get(key), now.get(key)) else {
                    continue;
                };
                if old != new {
                    let (was, is) = (shown_fingerprint(old, true), shown_fingerprint(new, false));
                    alerts += usize::from(log_change(cfg, what, &was, &is, Who::OnDisk));
                }
            }
        }
        Err(reason) => {
            let damaged = format!("damaged ({reason}); a new one was saved");
            alerts += usize::from(log_change(
                cfg,
                "Saved check of protection files",
                "readable",
                &damaged,
                Who::OnDisk,
            ));
        }
    }
    save_current(cfg, now);
    alerts
}

/// The background protection is starting: the tamper check, then one "started" entry.
pub fn service_started(cfg: &AppConfig) {
    check_on_disk(cfg);
    log_change(
        cfg,
        "Background protection",
        "stopped",
        "running",
        Who::Service,
    );
}

/// The background protection is stopping normally.
pub fn service_stopped(cfg: &AppConfig) {
    log_change(
        cfg,
        "Background protection",
        "running",
        "stopped",
        Who::Service,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Engine;

    fn temp_cfg(name: &str) -> (PathBuf, AppConfig) {
        let root = std::env::temp_dir().join(format!(
            "thenex-f15-{name}-{}-{}",
            std::process::id(),
            quarantine::new_id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let cfg = AppConfig::for_base_dir(&root);
        (root, cfg)
    }

    /// This feature's events, oldest first (`read_recent_events` gives the newest first).
    fn changes(cfg: &AppConfig) -> Vec<ThreatEvent> {
        let mut events: Vec<ThreatEvent> = quarantine::read_recent_events(&cfg.events_log, 1 << 20)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.threat_type == EVENT)
            .collect();
        events.reverse();
        events
    }

    #[test]
    fn one_setting_change_is_exactly_one_quiet_event() {
        let (root, cfg) = temp_cfg("one");
        let before = RuntimeToggles::default();
        let mut after = before;
        after.set(Engine::ZipBomb, false);
        after.save(&cfg.settings_file).unwrap();
        assert_eq!(settings_changed(&cfg, Some(&before), &after, Who::App), 1);
        let events = changes(&cfg);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].target, "Compressed file check");
        assert!(
            events[0].details.contains("on -> off"),
            "{}",
            events[0].details
        );
        assert!(events[0].details.contains("Changed by you, in the app."));
        assert_eq!(events[0].severity, Severity::Low);
        assert!(events[0].quiet && !events[0].is_alert());
        // Changed through The Nex: the start-up check finds nothing to report.
        assert_eq!(check_on_disk(&cfg), 0);
        assert_eq!(changes(&cfg).len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn each_kind_of_change_is_one_event_and_no_change_is_none() {
        let (root, cfg) = temp_cfg("kinds");
        let before = RuntimeToggles::default();
        // Nothing changed: no event.
        assert_eq!(
            settings_changed(&cfg, Some(&before), &before, Who::CommandLine),
            0
        );
        assert!(!record(&cfg, "Settings", "on", "on", Who::App));
        assert!(changes(&cfg).is_empty());
        // Look-only mode and the schedule, from the command line.
        let mut after = before;
        after.set(Engine::DryRun, true);
        assert_eq!(
            settings_changed(&cfg, Some(&before), &after, Who::CommandLine),
            1
        );
        // No "before" means the defaults.
        assert_eq!(settings_changed(&cfg, None, &after, Who::App), 1);
        // Start and stop: one each.
        service_stopped(&cfg);
        service_started(&cfg);
        let events = changes(&cfg);
        assert_eq!(events.len(), 4, "{events:#?}");
        assert_eq!(events[0].target, "Look-only mode");
        assert!(events[0].details.contains(Who::CommandLine.plain()));
        assert_eq!(events[2].target, "Background protection");
        assert!(events[2].details.contains("running -> stopped"));
        assert!(events[3].details.contains("stopped -> running"));
        assert!(events.iter().all(|e| e.severity == Severity::Low));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_settings_file_changed_on_disk_is_one_tamper_alert() {
        let (root, cfg) = temp_cfg("tamper");
        RuntimeToggles::default().save(&cfg.settings_file).unwrap();
        // First start: nothing saved yet, so nothing to compare with and nothing reported.
        assert_eq!(check_on_disk(&cfg), 0);
        assert!(changes(&cfg).is_empty());
        // A later start with nothing changed: still quiet.
        assert_eq!(check_on_disk(&cfg), 0);
        // Someone edits settings.json behind The Nex's back (switching a check off).
        let mut off = RuntimeToggles::default();
        off.set(Engine::ProcessGuard, false);
        let body = serde_json::to_vec(&off).unwrap();
        fs::write(&cfg.settings_file, body).unwrap();
        assert_eq!(check_on_disk(&cfg), 1);
        let events = changes(&cfg);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].target, "Settings");
        assert_eq!(events[0].severity, Severity::Medium);
        assert!(events[0].is_alert());
        assert!(events[0].details.contains(Who::OnDisk.plain()));
        assert!(
            events[0]
                .details
                .contains("as The Nex saved it -> new contents"),
            "{}",
            events[0].details
        );
        // Reported once, not at every start.
        assert_eq!(check_on_disk(&cfg), 0);
        // A protected list deleted on disk is reported too.
        fs::write(&cfg.skipped_file, b"[]").unwrap();
        assert_eq!(check_on_disk(&cfg), 1);
        fs::remove_file(&cfg.skipped_file).unwrap();
        assert_eq!(check_on_disk(&cfg), 1);
        let last = changes(&cfg).pop().unwrap();
        assert_eq!(last.target, "Never-scan list");
        assert!(last.details.contains("not there"), "{}", last.details);
        // Nothing was changed back.
        assert!(!cfg.skipped_file.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_damaged_saved_record_is_one_alert_then_quiet() {
        for (name, body) in [
            ("garbage", b"not json {{{".to_vec()),
            ("version", br#"{"version":99,"files":{}}"#.to_vec()),
            (
                "extra",
                br#"{"version":1,"files":{},"trust":"me"}"#.to_vec(),
            ),
            ("huge", vec![b' '; (MAX_DIGEST_BYTES + 1) as usize]),
        ] {
            let (root, cfg) = temp_cfg(name);
            fs::write(digest_path(&cfg), body).unwrap();
            assert_eq!(check_on_disk(&cfg), 1, "{name}");
            let events = changes(&cfg);
            assert_eq!(events.len(), 1, "{name}");
            assert_eq!(events[0].target, "Saved check of protection files");
            // A new record was saved, so the next start is quiet.
            assert_eq!(check_on_disk(&cfg), 0, "{name}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn list_writers_remember_so_their_changes_are_not_tamper_alerts() {
        let (root, cfg) = temp_cfg("lists");
        assert_eq!(check_on_disk(&cfg), 0);
        // A folder that may be listed (the temporary folder may not).
        let place = crate::skiplist::tests::listable("f15");
        assert!(crate::skiplist::add(&cfg, &place, true).unwrap());
        assert_eq!(check_on_disk(&cfg), 0);
        assert!(crate::skiplist::remove(&cfg, &place).unwrap());
        assert_eq!(check_on_disk(&cfg), 0);
        let entry =
            crate::allowlist::AllowedFile::new(&"ab".repeat(32), "test.exe", "MANUAL").unwrap();
        assert!(crate::allowlist::add(&cfg, entry).unwrap());
        assert_eq!(check_on_disk(&cfg), 0);
        // The lists log their own one entry per change; none of them is a tamper alert.
        assert!(changes(&cfg).is_empty());
        let _ = fs::remove_dir_all(&place);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_very_large_protection_file_is_fingerprinted_by_size() {
        let (root, cfg) = temp_cfg("large");
        let file = fs::File::create(&cfg.allowed_file).unwrap();
        file.set_len(MAX_HASHED_BYTES + 1).unwrap();
        assert!(fingerprint(&cfg.allowed_file).starts_with("size:"));
        assert_eq!(check_on_disk(&cfg), 0);
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&cfg.allowed_file)
            .unwrap();
        file.set_len(MAX_HASHED_BYTES + 2).unwrap();
        drop(file);
        assert_eq!(check_on_disk(&cfg), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plain_names_for_settings() {
        assert_eq!(setting_name("canary_enabled"), "Ransomware tripwire");
        // The pop-up title for a tamper alert uses the plain name too.
        assert_eq!(quarantine::plain_threat(EVENT), "Protection changed");
        assert_eq!(
            setting_name("usb_check_enabled"),
            "Setting usb check enabled"
        );
        assert_eq!(shown_fingerprint(MISSING, true), "not there");
        assert_eq!(
            shown_fingerprint(&"a".repeat(64), true),
            "as The Nex saved it"
        );
        assert_eq!(shown_fingerprint(&"a".repeat(64), false), "new contents");
        // No hex code and no internal names in what the person reads.
        let (root, cfg) = temp_cfg("plain");
        RuntimeToggles::default().save(&cfg.settings_file).unwrap();
        assert_eq!(check_on_disk(&cfg), 0);
        fs::write(&cfg.settings_file, b"{}").unwrap();
        assert_eq!(check_on_disk(&cfg), 1);
        let events = changes(&cfg);
        let details = &events[0].details;
        assert!(!details.contains("changed_by"), "{details}");
        assert!(!details.contains("fingerprint"), "{details}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_tamper_alert_does_not_raise_the_threat_count() {
        let (root, cfg) = temp_cfg("count");
        RuntimeToggles::default().save(&cfg.settings_file).unwrap();
        assert_eq!(check_on_disk(&cfg), 0);
        // The counter is shared by every test in this process and other tests may add to it at
        // the same moment, so try a few rounds: one round with no growth shows it is kept out.
        let mut kept_out = false;
        for round in 0..20 {
            let mut toggles = RuntimeToggles::default();
            toggles.set(Engine::ProcessGuard, round % 2 == 1);
            fs::write(&cfg.settings_file, serde_json::to_vec(&toggles).unwrap()).unwrap();
            let before = quarantine::threat_events_recorded();
            assert_eq!(check_on_disk(&cfg), 1, "round {round}");
            if quarantine::threat_events_recorded() == before {
                kept_out = true;
                break;
            }
        }
        assert!(kept_out, "every tamper alert raised the threat count");
        let _ = fs::remove_dir_all(&root);
    }
}
