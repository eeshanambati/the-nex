//! USB drive check (sprint F10; technical name: removable-volume arrival scan).
//!
//! Notices a USB stick, memory card or external disk being plugged in and, when the owner switched
//! the check on (off by default), gives it one quick, look-only check: the top of the drive and
//! one folder level down, bounded in files and time. It never writes to the drive, never moves or
//! deletes anything on it (the scan runs in report-only mode) and stops quietly when the drive is
//! taken out. Drives the owner trusted (with administrator approval) are left alone; a trusted
//! drive is known by its volume serial number (Windows) or volume UUID (macOS), so a new drive
//! letter does not matter.
//!
//! Detection is a cheap look every few seconds: `GetLogicalDrives` + `GetDriveTypeW` on Windows,
//! the entries of `/Volumes` on macOS (with `diskutil` asked once per newly seen volume).

use crate::allowlist::{self, LoadError};
use crate::bin_ai::BinaryAiScanner;
use crate::config::{self, AppConfig, Engine};
use crate::engine::{self, ScanLimits};
use crate::logger;
use crate::quarantine::{self, Severity, ThreatEvent};
use crate::status::Telemetry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Activity entry for one finished check.
pub const EVENT: &str = "USB_DRIVE_CHECK";
/// The drives the owner trusted, in the protected data folder (next to the allow list).
pub const TRUSTED_FILE_NAME: &str = "trusted_drives.json";
pub const MAX_TRUSTED: usize = 100;
/// How often the list of drives is looked at.
pub const POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Bounds of one check.
pub const MAX_FILES: u64 = 2_000;
pub const MAX_TIME: Duration = Duration::from_secs(60);
pub const MAX_DEPTH: usize = 1;
/// Top-level names listed as "worth a look" in one summary, at most.
pub const MAX_NOTES: usize = 20;

pub const LIMITS: ScanLimits = ScanLimits {
    max_depth: MAX_DEPTH,
    max_files: MAX_FILES,
    report_unreadable_depth: 0,
    report_unreadable_under: &[],
    hash_every_file: false,
};

/// One plugged-in drive.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Volume {
    /// Where it is mounted: `E:\` or `/Volumes/STICK`.
    pub root: PathBuf,
    /// Stable identity (see [`windows_key`] and [`mac_key`]); empty when it cannot be told.
    pub id: String,
    /// The drive's name as the owner sees it (may be empty).
    pub label: String,
}

/// What changed between two looks at the drives: (arrived, left). A drive that moved to another
/// letter counts as left and arrived; one whose identity changed under the same letter (a card
/// swapped in a reader) too. Drives are compared by where they are mounted and their identity
/// only, so renaming a drive's label is not a new arrival.
pub fn diff(before: &[Volume], after: &[Volume]) -> (Vec<Volume>, Vec<Volume>) {
    fn keys(volumes: &[Volume]) -> BTreeSet<(&Path, &str)> {
        volumes
            .iter()
            .map(|v| (v.root.as_path(), v.id.as_str()))
            .collect()
    }
    let old = keys(before);
    let new = keys(after);
    let arrived = after
        .iter()
        .filter(|v| !old.contains(&(v.root.as_path(), v.id.as_str())))
        .cloned()
        .collect();
    let left = before
        .iter()
        .filter(|v| !new.contains(&(v.root.as_path(), v.id.as_str())))
        .cloned()
        .collect();
    (arrived, left)
}

/// Waits about one [`POLL_INTERVAL`] in short steps, so a stopping service is not held up.
fn wait_unless_stopping(shutdown: &AtomicBool) {
    const STEPS: u32 = 10;
    for _ in 0..STEPS {
        if shutdown.load(Ordering::SeqCst) {
            return;
        }
        thread::sleep(POLL_INTERVAL / STEPS);
    }
}

/// Identity of a Windows volume from its serial number (the same whatever letter it gets).
pub fn windows_key(serial: u32) -> String {
    format!("win-serial:{serial:08X}")
}

/// Identity of a macOS volume from its UUID; None for anything that is not a UUID.
pub fn mac_key(uuid: &str) -> Option<String> {
    let uuid = uuid.trim();
    let groups: Vec<&str> = uuid.split('-').collect();
    let shape_ok = groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()));
    shape_ok.then(|| format!("mac-uuid:{}", uuid.to_ascii_uppercase()))
}

/// True for an identity [`windows_key`] or [`mac_key`] could have made.
pub fn is_valid_key(key: &str) -> bool {
    if let Some(hex) = key.strip_prefix("win-serial:") {
        return hex.len() == 8
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    }
    key.strip_prefix("mac-uuid:")
        .and_then(mac_key)
        .is_some_and(|again| again == key)
}

/// Kinds of top-level file worth a look on a drive that was just plugged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risky {
    /// A program that can run straight from the drive.
    Program,
    /// A script (batch, PowerShell, VBScript, JavaScript, shell).
    Script,
    /// A shortcut: on a USB drive these are the classic disguise for a hidden folder.
    Shortcut,
    /// An autorun.inf style file, which once started programs by itself.
    Autorun,
    /// A compressed file that can hide any of the above.
    Archive,
}

impl Risky {
    pub fn plain(self) -> &'static str {
        match self {
            Risky::Program => "program",
            Risky::Script => "script",
            Risky::Shortcut => "shortcut",
            Risky::Autorun => "start-up file (autorun.inf)",
            Risky::Archive => "compressed file",
        }
    }
}

/// The kind of a top-level file name, when it is one worth a look. By name only: nothing is
/// trusted or flagged as a threat because of a name, this only decides what the summary lists.
pub fn risky_kind(name: &str) -> Option<Risky> {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "autorun.inf" {
        return Some(Risky::Autorun);
    }
    let ext = Path::new(&lower).extension()?.to_str()?;
    Some(match ext {
        "exe" | "com" | "scr" | "pif" | "msi" | "dll" | "cpl" | "app" | "pkg" | "dmg" => {
            Risky::Program
        }
        "bat" | "cmd" | "ps1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta" | "sh"
        | "command" => Risky::Script,
        "lnk" | "url" | "scf" => Risky::Shortcut,
        "zip" | "rar" | "7z" | "iso" | "img" | "cab" => Risky::Archive,
        _ => return None,
    })
}

/// The worth-a-look names at the top of a drive, at most [`MAX_NOTES`]; a drive that cannot be
/// read gives none.
pub fn top_level_notes(root: &Path) -> Vec<(String, Risky)> {
    let mut notes = Vec::new();
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(kind) = risky_kind(&name) {
            notes.push((name, kind));
            if notes.len() >= MAX_NOTES {
                break;
            }
        }
    }
    notes.sort();
    notes
}

/// Why a check stopped before the end, if it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The drive was taken out.
    Gone,
    /// It took longer than [`MAX_TIME`].
    TimeUp,
    /// The service is stopping or the owner switched the check off.
    Off,
}

/// Decides, between files, whether the check goes on. Pure, so the limits can be tested.
pub fn keep_going(
    elapsed: Duration,
    limit: Duration,
    drive_present: bool,
    on: bool,
) -> Result<(), Stop> {
    if !on {
        Err(Stop::Off)
    } else if !drive_present {
        Err(Stop::Gone)
    } else if elapsed >= limit {
        Err(Stop::TimeUp)
    } else {
        Ok(())
    }
}

/// `n` with thousands separators, for plain-words text ("2,000").
fn with_commas(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The plain-words headline of one check. `truncated`: the file limit was reached, so only part
/// of the drive was checked. `unreadable`: the drive (or part of it) could not be opened. Neither
/// is ever reported as a plain "nothing found".
pub fn summary_line(
    files: u64,
    threats: usize,
    notes: usize,
    stop: Option<Stop>,
    truncated: bool,
    unreadable: bool,
) -> String {
    if unreadable && files == 0 && threats == 0 {
        return "Checked your USB drive: it could not be read, so nothing was checked".to_string();
    }
    // The scan counts the file that went over the limit too; report what was actually checked.
    let files = files.min(MAX_FILES);
    let files_word = if files == 1 { "file" } else { "files" };
    let mut line = if threats > 0 {
        format!("Checked your USB drive: {files} {files_word}, {threats} threat(s) found")
    } else if notes > 0 {
        format!("Checked your USB drive: {files} {files_word}, nothing harmful found, {notes} thing(s) worth a look")
    } else {
        format!("Checked your USB drive: {files} {files_word}, nothing found")
    };
    if truncated {
        line.push_str(&format!(
            " (stopped at {} files; part of the drive was checked)",
            with_commas(MAX_FILES)
        ));
    }
    if unreadable {
        line.push_str(" (part of the drive could not be read)");
    }
    match stop {
        Some(Stop::Gone) => line.push_str(" (the drive was taken out before the end)"),
        Some(Stop::TimeUp) => {
            line.push_str(" (stopped after a minute; part of the drive was checked)")
        }
        Some(Stop::Off) => line.push_str(" (stopped early)"),
        None => {}
    }
    line
}

// ---------------------------------------------------------------------------------------------
// Trusted drives: only an administrator changes the list (the data folder's permissions, plus
// an explicit check here); a list that is damaged or not ours trusts nothing.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDrive {
    pub id: String,
    #[serde(default)]
    pub label: String,
}

pub fn trusted_file(cfg: &AppConfig) -> PathBuf {
    cfg.base_dir.join(TRUSTED_FILE_NAME)
}

/// The trusted drives. A missing file trusts none; a damaged one is an error and is never partly
/// used.
pub fn load_trusted(path: &Path, privileged: bool) -> Result<Vec<TrustedDrive>, LoadError> {
    let Some(bytes) = allowlist::read_protected(path, privileged)? else {
        return Ok(Vec::new());
    };
    parse_trusted(&bytes).map_err(LoadError::Damaged)
}

/// Parses and checks a trusted-drives list.
pub fn parse_trusted(bytes: &[u8]) -> Result<Vec<TrustedDrive>, String> {
    let entries: Vec<TrustedDrive> =
        serde_json::from_slice(bytes).map_err(|e| format!("damaged: {e}"))?;
    let mut seen = BTreeSet::new();
    let ok = entries.len() <= MAX_TRUSTED
        && entries
            .iter()
            .all(|e| is_valid_key(&e.id) && e.label.chars().count() <= 64 && seen.insert(&e.id));
    if ok {
        Ok(entries)
    } else {
        Err("damaged: an entry is malformed or the list is over its limit".to_string())
    }
}

/// True when the owner trusted this drive. A drive whose identity cannot be told is never trusted.
pub fn is_trusted(trusted: &[TrustedDrive], volume: &Volume) -> bool {
    !volume.id.is_empty() && trusted.iter().any(|t| t.id == volume.id)
}

/// Adds a drive to the trusted list (false when already there). Needs administrator rights:
/// `privileged` is [`config::running_privileged`] outside tests.
pub fn trust_drive_with(path: &Path, id: &str, label: &str, privileged: bool) -> io::Result<bool> {
    if !privileged {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trusting a drive needs administrator approval",
        ));
    }
    if !is_valid_key(id) {
        return Err(allowlist::invalid("that is not a drive identity"));
    }
    let _lock = allowlist::lock(path, Duration::from_secs(5))?;
    let mut entries = allowlist::load_for_update(path, load_trusted)?;
    if entries.iter().any(|e| e.id == id) {
        return Ok(false);
    }
    if entries.len() >= MAX_TRUSTED {
        return Err(allowlist::invalid("the list of trusted drives is full"));
    }
    entries.push(TrustedDrive {
        id: id.to_string(),
        label: label.chars().take(64).collect(),
    });
    let body = serde_json::to_vec_pretty(&entries).map_err(io::Error::other)?;
    config::write_atomic(path, &body)?;
    Ok(true)
}

/// [`trust_drive_with`] for the running process.
pub fn trust_drive(cfg: &AppConfig, id: &str, label: &str) -> io::Result<bool> {
    trust_drive_with(&trusted_file(cfg), id, label, config::running_privileged())
}

// ---------------------------------------------------------------------------------------------
// Finding the drives that are plugged in.
// ---------------------------------------------------------------------------------------------

/// Removable drives plugged in right now (USB sticks, memory cards). External disks that Windows
/// reports as fixed disks are not included (not done yet).
#[cfg(windows)]
pub fn current_volumes() -> Vec<Volume> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    // windows-sys keeps this constant in a feature the workspace does not enable.
    const DRIVE_REMOVABLE: u32 = 2;
    // SAFETY: no arguments; returns a bit mask of drive letters.
    let mask = unsafe { GetLogicalDrives() };
    let mut volumes = Vec::new();
    for bit in 0..26u32 {
        if mask & (1 << bit) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + bit as u8) as char);
        let wide: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
        // SAFETY: `wide` is a NUL-terminated drive root such as "E:\".
        if unsafe { GetDriveTypeW(wide.as_ptr()) } != DRIVE_REMOVABLE {
            continue;
        }
        let mut name = [0u16; 261];
        let mut serial = 0u32;
        // SAFETY: the buffers are valid for the sizes given; unused outputs are null.
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                name.as_mut_ptr(),
                name.len() as u32,
                &mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        // An empty card reader slot has a letter but no volume: nothing is plugged in there.
        if ok == 0 {
            continue;
        }
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        volumes.push(Volume {
            root: PathBuf::from(root),
            id: windows_key(serial),
            label: String::from_utf16_lossy(&name[..len]),
        });
    }
    volumes.sort();
    volumes
}

/// What `diskutil info -plist` says about a volume: (is external and not a disk image, UUID, name).
pub fn parse_diskutil_plist(text: &str) -> (bool, Option<String>, String) {
    fn string_after(text: &str, key: &str) -> Option<String> {
        let at = text.find(&format!("<key>{key}</key>"))?;
        let rest = &text[at..];
        let start = rest.find("<string>")? + "<string>".len();
        let end = rest[start..].find("</string>")? + start;
        // The value must belong to this key, not to one further down.
        let own_value = rest[..start].matches("<key>").count() == 1;
        own_value.then(|| rest[start..end].to_string())
    }
    fn bool_after(text: &str, key: &str) -> Option<bool> {
        let at = text.find(&format!("<key>{key}</key>"))?;
        let rest = text[at + key.len() + 11..].trim_start();
        if rest.starts_with("<true/>") {
            Some(true)
        } else if rest.starts_with("<false/>") {
            Some(false)
        } else {
            None
        }
    }
    let internal = bool_after(text, "Internal").unwrap_or(true);
    let disk_image = string_after(text, "BusProtocol").is_some_and(|p| p == "Disk Image");
    let uuid = string_after(text, "VolumeUUID").and_then(|u| mac_key(&u));
    let name = string_after(text, "VolumeName").unwrap_or_default();
    (!internal && !disk_image, uuid, name)
}

/// External drives under /Volumes. The start-up disk (a link to / or on the same device as /)
/// and disk images are left out; `diskutil` is asked only about volumes not seen before.
#[cfg(target_os = "macos")]
pub fn current_volumes_cached(cache: &mut Vec<(PathBuf, u64, Option<Volume>)>) -> Vec<Volume> {
    use std::os::unix::fs::MetadataExt;
    let root_dev = fs::metadata("/").map(|m| m.dev()).unwrap_or(0);
    let mut seen = Vec::new();
    for entry in fs::read_dir("/Volumes").into_iter().flatten().flatten() {
        let path = entry.path();
        if entry
            .file_type()
            .map_or(true, |t| t.is_symlink() || !t.is_dir())
        {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let dev = meta.dev();
        if dev == root_dev {
            continue;
        }
        if !cache.iter().any(|(p, d, _)| *p == path && *d == dev) {
            // New here (or another drive under the same name): ask once.
            cache.retain(|(p, _, _)| *p != path);
            let volume = ask_diskutil(&path);
            cache.push((path.clone(), dev, volume));
        }
        seen.push(path);
    }
    cache.retain(|(p, _, _)| seen.contains(p));
    let mut volumes: Vec<Volume> = cache.iter().filter_map(|(_, _, v)| v.clone()).collect();
    volumes.sort();
    volumes.dedup();
    volumes
}

#[cfg(target_os = "macos")]
fn ask_diskutil(path: &Path) -> Option<Volume> {
    let output = std::process::Command::new("/usr/sbin/diskutil")
        .arg("info")
        .arg("-plist")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let (external, uuid, name) = parse_diskutil_plist(&String::from_utf8_lossy(&output.stdout));
    external.then(|| Volume {
        root: path.to_path_buf(),
        id: uuid.unwrap_or_default(),
        label: name,
    })
}

// ---------------------------------------------------------------------------------------------
// The service side.
// ---------------------------------------------------------------------------------------------

/// The platform's way of listing drives, with what it remembers between looks.
#[derive(Default)]
struct Drives {
    #[cfg(target_os = "macos")]
    cache: Vec<(PathBuf, u64, Option<Volume>)>,
}

impl Drives {
    fn look(&mut self) -> Vec<Volume> {
        #[cfg(windows)]
        {
            current_volumes()
        }
        #[cfg(target_os = "macos")]
        {
            current_volumes_cached(&mut self.cache)
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            Vec::new()
        }
    }
}

/// Runs until `shutdown`: looks at the drives every [`POLL_INTERVAL`] and checks each one that
/// arrives while the switch is on. Drives already there when it starts (or when the switch is
/// turned on) are not checked: only new arrivals are.
pub fn run(
    cfg: Arc<AppConfig>,
    scanner: Arc<BinaryAiScanner>,
    telemetry: Arc<Telemetry>,
    shutdown: Arc<AtomicBool>,
) {
    let mut drives = Drives::default();
    let mut known: Option<Vec<Volume>> = None;
    while !shutdown.load(Ordering::SeqCst) {
        wait_unless_stopping(&shutdown);
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        if !cfg.engine_enabled(Engine::Removable) {
            // Off: nothing is looked at, and what is plugged in when it is turned on is not new.
            known = None;
            continue;
        }
        let now = drives.look();
        let Some(before) = known.replace(now.clone()) else {
            continue;
        };
        let (arrived, _left) = diff(&before, &now);
        for volume in arrived {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            check_volume(&cfg, &scanner, &telemetry, &shutdown, &volume);
        }
    }
}

/// One look-only check of a drive that was just plugged in; records one activity entry.
pub fn check_volume(
    cfg: &AppConfig,
    scanner: &BinaryAiScanner,
    telemetry: &Telemetry,
    shutdown: &AtomicBool,
    volume: &Volume,
) {
    let trusted = load_trusted(&trusted_file(cfg), config::running_privileged());
    match &trusted {
        Ok(list) if is_trusted(list, volume) => {
            logger::info(format!(
                "USB drive check: {} is a trusted drive; not checked",
                volume.root.display()
            ));
            return;
        }
        Ok(_) => {}
        Err(e) => logger::warn(format!("trusted drives list not used: {e}")),
    }
    if cfg.is_skipped(&volume.root) {
        return;
    }
    // Report only, whatever the other settings say: nothing on the drive is moved or changed.
    let report_only = AppConfig {
        dry_run: true,
        quiet_events: true,
        ..cfg.clone()
    };
    let started = Instant::now();
    let mut stop = None;
    let root = volume.root.clone();
    let mut on_dir = |_: &engine::QuickScanReport, _: &Path| {
        let present = root.is_dir();
        let on = !shutdown.load(Ordering::SeqCst) && cfg.engine_enabled(Engine::Removable);
        match keep_going(started.elapsed(), MAX_TIME, present, on) {
            Ok(()) => true,
            Err(why) => {
                stop = Some(why);
                false
            }
        }
    };
    let report = engine::scan_tree(
        &report_only,
        scanner,
        std::slice::from_ref(&volume.root),
        telemetry,
        &LIMITS,
        &mut on_dir,
    );
    if stop == Some(Stop::Gone) {
        // Taken out: nothing to tell about a drive that is no longer there.
        logger::info(format!(
            "USB drive check: {} was taken out during the check",
            volume.root.display()
        ));
        return;
    }
    let notes = if stop.is_none() {
        top_level_notes(&volume.root)
    } else {
        Vec::new()
    };
    let headline = summary_line(
        report.files_examined,
        report.findings.len(),
        notes.len(),
        stop,
        report.truncated,
        !report.unreadable.is_empty(),
    );
    let listed: Vec<String> = notes
        .iter()
        .map(|(name, kind)| format!("{name} ({})", kind.plain()))
        .collect();
    // Only a finding raises a pop-up. "Worth a look" names (programs, shortcuts, archives on an
    // ordinary stick) stay an Activity entry, so a clean drive is quiet every time it is plugged in.
    let severity = if report.findings.is_empty() {
        Severity::Low
    } else {
        Severity::High
    };
    let label = if volume.label.is_empty() {
        volume.root.display().to_string()
    } else {
        format!("{} ({})", volume.label, volume.root.display())
    };
    quarantine::record_event(
        cfg,
        ThreatEvent::new(
            EVENT,
            severity,
            label,
            headline,
            format!(
                "report only; examined={} scanned={} truncated={} unreadable={} drive_id={} worth_a_look=[{}] duration_ms={}",
                report.files_examined,
                report.files_scanned,
                report.truncated,
                report.unreadable.len(),
                if volume.id.is_empty() {
                    "unknown"
                } else {
                    volume.id.as_str()
                },
                listed.join("; "),
                report.duration_ms
            ),
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol(root: &str, id: &str) -> Volume {
        Volume {
            root: PathBuf::from(root),
            id: id.to_string(),
            label: String::new(),
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nex-f10-{name}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn diff_finds_arrivals_and_departures() {
        let a = vol("E:\\", &windows_key(1));
        let b = vol("F:\\", &windows_key(2));
        let (arrived, left) = diff(&[a.clone()], &[a.clone(), b.clone()]);
        assert_eq!(arrived, vec![b.clone()]);
        assert!(left.is_empty());
        let (arrived, left) = diff(&[a.clone(), b.clone()], &[b.clone()]);
        assert!(arrived.is_empty());
        assert_eq!(left, vec![a.clone()]);
        // Nothing changed: nothing to do (a clean machine stays quiet).
        assert_eq!(diff(&[a.clone()], &[a.clone()]), (vec![], vec![]));
        assert_eq!(diff(&[], &[]), (vec![], vec![]));
    }

    #[test]
    fn a_card_swapped_under_the_same_letter_is_a_new_arrival() {
        let old = vol("E:\\", &windows_key(1));
        let new = vol("E:\\", &windows_key(2));
        let (arrived, left) = diff(&[old.clone()], &[new.clone()]);
        assert_eq!(arrived, vec![new]);
        assert_eq!(left, vec![old]);
    }

    #[test]
    fn a_renamed_drive_is_not_a_new_arrival() {
        let before = vol("E:\\", &windows_key(1));
        let mut after = before.clone();
        after.label = "HOLIDAY".to_string();
        assert_eq!(diff(&[before], &[after]), (vec![], vec![]));
    }

    #[test]
    fn drive_identity_survives_a_new_letter() {
        let on_e = vol("E:\\", &windows_key(0xDEAD_BEEF));
        let on_g = vol("G:\\", &windows_key(0xDEAD_BEEF));
        let trusted = vec![TrustedDrive {
            id: on_e.id.clone(),
            label: "Stick".into(),
        }];
        assert!(is_trusted(&trusted, &on_e));
        assert!(is_trusted(&trusted, &on_g));
        assert!(!is_trusted(&trusted, &vol("G:\\", &windows_key(1))));
        // A drive whose identity cannot be told is never trusted.
        assert!(!is_trusted(&trusted, &vol("G:\\", "")));
    }

    #[test]
    fn identity_keys_are_strict() {
        assert_eq!(windows_key(0x1A2B), "win-serial:00001A2B");
        assert!(is_valid_key(&windows_key(u32::MAX)));
        let mac = mac_key("12345678-9abc-def0-1234-56789abcdef0").unwrap();
        assert_eq!(mac, "mac-uuid:12345678-9ABC-DEF0-1234-56789ABCDEF0");
        assert!(is_valid_key(&mac));
        // Malformed input.
        for bad in [
            "",
            "win-serial:",
            "win-serial:1234",
            "win-serial:0000zzzz",
            "win-serial:00001a2b",
            "mac-uuid:not-a-uuid",
            "mac-uuid:12345678-9abc-def0-1234-56789abcdef0",
            "E:\\",
            "STICK",
        ] {
            assert!(!is_valid_key(bad), "{bad}");
        }
        assert!(mac_key("12345678-9abc-def0-1234").is_none());
        assert!(mac_key("1234567g-9abc-def0-1234-56789abcdef0").is_none());
    }

    #[test]
    fn risky_types_by_name() {
        assert_eq!(risky_kind("AUTORUN.INF"), Some(Risky::Autorun));
        assert_eq!(risky_kind("setup.exe"), Some(Risky::Program));
        assert_eq!(risky_kind("Photos.lnk"), Some(Risky::Shortcut));
        assert_eq!(risky_kind("run.BAT"), Some(Risky::Script));
        assert_eq!(risky_kind("tool.ps1"), Some(Risky::Script));
        assert_eq!(risky_kind("backup.zip"), Some(Risky::Archive));
        // Clean examples.
        assert_eq!(risky_kind("holiday.jpg"), None);
        assert_eq!(risky_kind("notes.txt"), None);
        assert_eq!(risky_kind("README"), None);
        assert_eq!(risky_kind(""), None);
        assert_eq!(risky_kind("."), None);
    }

    #[test]
    fn simulated_volume_lists_what_is_worth_a_look_and_is_never_changed() {
        let drive = temp_dir("volume");
        fs::write(
            drive.join("autorun.inf"),
            "[autorun]\n; harmless stand-in\n",
        )
        .unwrap();
        fs::write(drive.join("Photos.lnk"), "stand-in shortcut text").unwrap();
        fs::write(drive.join("holiday.jpg"), "not really a picture").unwrap();
        fs::create_dir(drive.join("Photos")).unwrap();
        let listing = |dir: &Path| {
            let mut all: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| (e.file_name(), e.metadata().unwrap().len()))
                .collect();
            all.sort();
            all
        };
        let before = listing(drive.as_path());
        let notes = top_level_notes(&drive);
        assert_eq!(
            notes,
            vec![
                ("Photos.lnk".to_string(), Risky::Shortcut),
                ("autorun.inf".to_string(), Risky::Autorun),
            ]
        );
        assert_eq!(
            before,
            listing(drive.as_path()),
            "the drive must never be changed"
        );
        fs::remove_dir_all(&drive).unwrap();
        // A drive that is gone gives nothing, quietly.
        assert!(top_level_notes(&drive).is_empty());
    }

    #[test]
    fn a_huge_drive_lists_a_bounded_number_of_notes() {
        let drive = temp_dir("huge");
        for i in 0..(MAX_NOTES + 30) {
            fs::write(drive.join(format!("copy{i}.lnk")), "x").unwrap();
        }
        assert_eq!(top_level_notes(&drive).len(), MAX_NOTES);
        fs::remove_dir_all(&drive).unwrap();
    }

    #[test]
    fn scan_limits_stop_the_check() {
        let limit = Duration::from_secs(60);
        assert_eq!(keep_going(Duration::ZERO, limit, true, true), Ok(()));
        assert_eq!(
            keep_going(Duration::from_secs(61), limit, true, true),
            Err(Stop::TimeUp)
        );
        assert_eq!(
            keep_going(Duration::ZERO, limit, false, true),
            Err(Stop::Gone)
        );
        assert_eq!(
            keep_going(Duration::ZERO, limit, true, false),
            Err(Stop::Off)
        );
        assert!(LIMITS.max_files <= 10_000 && LIMITS.max_depth <= 2 && !LIMITS.hash_every_file);
    }

    #[test]
    fn summary_lines_are_plain() {
        assert_eq!(
            summary_line(12, 0, 0, None, false, false),
            "Checked your USB drive: 12 files, nothing found"
        );
        assert_eq!(
            summary_line(1, 0, 0, None, false, false),
            "Checked your USB drive: 1 file, nothing found"
        );
        assert!(summary_line(5, 2, 0, None, false, false).contains("2 threat(s) found"));
        assert!(summary_line(5, 0, 3, None, false, false).contains("3 thing(s) worth a look"));
        assert!(
            summary_line(5, 0, 0, Some(Stop::TimeUp), false, false).contains("part of the drive")
        );
        // The file limit was reached: the real count, and it says only part was checked.
        let truncated = summary_line(MAX_FILES + 1, 0, 0, None, true, false);
        assert!(truncated.contains("2000 files"), "{truncated}");
        assert!(!truncated.contains("2001"), "{truncated}");
        assert!(truncated.contains("part of the drive"), "{truncated}");
        assert!(truncated.contains("stopped at 2,000 files"), "{truncated}");
        // A drive that could not be read is never called clean.
        let unreadable = summary_line(0, 0, 0, None, false, true);
        assert!(!unreadable.contains("nothing found"), "{unreadable}");
        assert_eq!(
            unreadable,
            "Checked your USB drive: it could not be read, so nothing was checked"
        );
    }

    #[test]
    fn thousands_are_written_plainly() {
        assert_eq!(with_commas(0), "0");
        assert_eq!(with_commas(999), "999");
        assert_eq!(with_commas(2_000), "2,000");
        assert_eq!(with_commas(1_234_567), "1,234,567");
    }

    #[test]
    fn trusted_list_rejects_damage() {
        let good = br#"[{"id":"win-serial:DEADBEEF","label":"Stick"}]"#;
        assert_eq!(parse_trusted(good).unwrap().len(), 1);
        assert!(parse_trusted(b"not json").is_err());
        assert!(parse_trusted(br#"[{"id":"E:\\"}]"#).is_err());
        assert!(
            parse_trusted(br#"[{"id":"win-serial:DEADBEEF"},{"id":"win-serial:DEADBEEF"}]"#)
                .is_err()
        );
        let many: Vec<TrustedDrive> = (0..=MAX_TRUSTED as u32)
            .map(|i| TrustedDrive {
                id: windows_key(i),
                label: String::new(),
            })
            .collect();
        assert!(parse_trusted(&serde_json::to_vec(&many).unwrap()).is_err());
    }

    #[test]
    fn a_normal_user_cannot_trust_a_drive() {
        let dir = temp_dir("trust");
        let list = dir.join(TRUSTED_FILE_NAME);
        let err = trust_drive_with(&list, &windows_key(7), "Stick", false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!list.exists());
        // With approval it is stored, once, and read back.
        assert!(trust_drive_with(&list, &windows_key(7), "Stick", true).unwrap());
        assert!(!trust_drive_with(&list, &windows_key(7), "Stick", true).unwrap());
        assert!(trust_drive_with(&list, "E:\\", "letter", true).is_err());
        let loaded = parse_trusted(&fs::read(&list).unwrap()).unwrap();
        assert_eq!(loaded.len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn diskutil_output_is_read_carefully() {
        let usb = "<plist><dict><key>BusProtocol</key><string>USB</string>\
            <key>Internal</key><false/>\
            <key>VolumeName</key><string>STICK</string>\
            <key>VolumeUUID</key><string>12345678-9ABC-DEF0-1234-56789ABCDEF0</string></dict></plist>";
        let (external, uuid, name) = parse_diskutil_plist(usb);
        assert!(external);
        assert_eq!(
            uuid.as_deref(),
            Some("mac-uuid:12345678-9ABC-DEF0-1234-56789ABCDEF0")
        );
        assert_eq!(name, "STICK");
        let image = usb.replace("<string>USB</string>", "<string>Disk Image</string>");
        assert!(!parse_diskutil_plist(&image).0);
        let internal = usb.replace("<false/>", "<true/>");
        assert!(!parse_diskutil_plist(&internal).0);
        // Malformed: nothing is assumed external.
        assert_eq!(
            parse_diskutil_plist("garbage"),
            (false, None, String::new())
        );
    }
}
