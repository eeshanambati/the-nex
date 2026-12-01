//! Startup change alerts (sprint F14; technical name `startup_watch`, setting `startup_watch`).
//!
//! When the owner turns it on, the service reads what starts by itself every few minutes (the
//! same places `startup` reads: Windows Run/RunOnce keys and Startup folders, macOS
//! LaunchAgents/LaunchDaemons and crontab), without judging anything, keeps the last list in
//! the protected data folder, and logs one plain alert (`STARTUP_ADDED`) for each entry that
//! was not there before, saying what it runs. It never removes, turns off or changes anything.
//!
//! The first look only remembers the list (no alerts), so a clean machine stays quiet. A list
//! that could not be read completely is merged with the last one, so an entry that was left out
//! once does not come back later as "new". Anything on the never-scan list is not alerted;
//! programs inside a trusted work folder are recorded quietly (no pop-up).
//!
//! The leftovers helper (`leftovers`) is a pure function: given the original path of a
//! quarantined file, it lists the remembered entries that still mention it.

use crate::config::{write_atomic, AppConfig, Engine};
use crate::logger;
use crate::quarantine::{self, Severity, ThreatEvent};
use crate::startup::{self, Candidate};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The activity entry type for "something new starts by itself".
pub const EVENT_TYPE: &str = "STARTUP_ADDED";
/// Kept in the protected data folder, next to settings.json.
pub const SNAPSHOT_FILE: &str = "startup_snapshot.json";
/// How often the startup places are read while the switch is on.
pub const CHECK_EVERY: Duration = Duration::from_secs(5 * 60);
/// The first look waits a little, so it does not add to the service's own start.
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(2 * 60);
/// Reading the places stops after this; what was read so far counts as incomplete.
const READ_TIME: Duration = Duration::from_secs(60);
pub const MAX_ENTRIES: usize = startup::MAX_ITEMS;
/// A remembered list larger than this is not read (it is not one this module wrote).
pub const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;
/// At most this many alerts per look; the rest are summed up in one more alert.
pub const MAX_ALERTS: usize = 10;
const MAX_FIELD: usize = 1024;
const MAX_ARGS: usize = 64;
const ACTION: &str = "REPORTED_ONLY";

/// One thing that starts by itself, as remembered between looks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    /// "launch_daemon", "launch_agent", "cron", "run_key", "run_once_key" or "startup_folder".
    pub kind: String,
    /// The file or registry key that sets it up.
    pub location: String,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub arguments: Vec<String>,
    /// The whole line a shell runs (cron), when there is one.
    #[serde(default)]
    pub line: Option<String>,
}

/// At most `max` bytes of `text`, cut on a character boundary.
fn cut(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

impl Entry {
    pub fn from_candidate(c: &Candidate) -> Self {
        Self {
            name: c.name.clone(),
            kind: c.kind.to_string(),
            location: c.location.clone(),
            program: c.program.clone(),
            arguments: c.arguments.clone(),
            line: c.shell_command.clone(),
        }
        .bounded()
    }

    /// Every field cut to its limit, whatever the source said.
    pub fn bounded(mut self) -> Self {
        for text in [&mut self.name, &mut self.kind, &mut self.location] {
            *text = cut(text, MAX_FIELD);
        }
        for text in self.program.iter_mut().chain(self.line.iter_mut()) {
            *text = cut(text, MAX_FIELD);
        }
        self.arguments.truncate(MAX_ARGS);
        for arg in &mut self.arguments {
            *arg = cut(arg, MAX_FIELD);
        }
        self
    }

    /// Two entries with the same key are the same entry. Letter case is ignored, so a change
    /// of case alone is not news.
    pub fn key(&self) -> String {
        format!(
            "{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}",
            self.kind,
            self.location,
            self.name,
            self.program.as_deref().unwrap_or(""),
            self.arguments.join("\u{1}"),
            self.line.as_deref().unwrap_or("")
        )
        .to_lowercase()
    }

    /// What it runs, as one line for people.
    pub fn command(&self) -> String {
        if let Some(line) = &self.line {
            return line.clone();
        }
        let mut parts: Vec<String> = Vec::new();
        if let Some(program) = &self.program {
            parts.push(quoted(program));
        }
        parts.extend(self.arguments.iter().map(|a| quoted(a)));
        if parts.is_empty() {
            "(could not be read)".to_string()
        } else {
            parts.join(" ")
        }
    }

    /// Every text in which a file path can appear.
    fn texts(&self) -> Vec<String> {
        let mut texts = vec![self.location.clone(), self.command()];
        texts.extend(self.program.iter().cloned());
        texts.extend(self.arguments.iter().cloned());
        texts.extend(self.line.iter().cloned());
        texts
    }
}

fn quoted(text: &str) -> String {
    if text.contains(char::is_whitespace) {
        format!("\"{text}\"")
    } else {
        text.to_string()
    }
}

/// A plain name for each kind of startup place.
pub fn plain_kind(kind: &str) -> &'static str {
    match kind {
        "run_key" => "a Run entry in the registry",
        "run_once_key" => "a RunOnce entry in the registry",
        "startup_folder" => "the Startup folder",
        "launch_agent" => "a launch agent",
        "launch_daemon" => "a launch daemon (runs for the whole computer)",
        "cron" => "a timed task (crontab)",
        _ => "a startup place",
    }
}

/// The remembered list.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub taken_at: Option<DateTime<Utc>>,
    pub entries: Vec<Entry>,
}

/// None for anything that is not a list this module wrote: too large, not JSON, wrong shape.
/// A good one is cut to `MAX_ENTRIES`, each field to its limit.
pub fn parse_snapshot(bytes: &[u8]) -> Option<Snapshot> {
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
        return None;
    }
    let mut snapshot: Snapshot = serde_json::from_slice(bytes).ok()?;
    snapshot.entries.truncate(MAX_ENTRIES);
    snapshot.entries = snapshot.entries.into_iter().map(Entry::bounded).collect();
    Some(snapshot)
}

pub fn snapshot_path(cfg: &AppConfig) -> PathBuf {
    cfg.base_dir.join(SNAPSHOT_FILE)
}

/// The remembered list, or None when there is none or it cannot be used (then the next look
/// starts a new one, quietly).
pub fn load_snapshot(path: &Path) -> Option<Snapshot> {
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    let parsed = parse_snapshot(&bytes);
    if parsed.is_none() {
        logger::warn(format!(
            "startup change alerts: the remembered list {} could not be used; starting a new one",
            path.display()
        ));
    }
    parsed
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Diff {
    pub added: Vec<Entry>,
    pub removed: Vec<Entry>,
    pub unchanged: usize,
}

/// What is new in `now` and what is gone from `before`. Duplicates count once.
pub fn diff(before: &[Entry], now: &[Entry]) -> Diff {
    let old: HashSet<String> = before.iter().map(Entry::key).collect();
    let new: HashSet<String> = now.iter().map(Entry::key).collect();
    let mut out = Diff::default();
    let mut seen = HashSet::new();
    for entry in now {
        let key = entry.key();
        if !seen.insert(key.clone()) {
            continue;
        }
        if old.contains(&key) {
            out.unchanged += 1;
        } else {
            out.added.push(entry.clone());
        }
    }
    let mut gone = HashSet::new();
    for entry in before {
        let key = entry.key();
        if !new.contains(&key) && gone.insert(key) {
            out.removed.push(entry.clone());
        }
    }
    out
}

/// The outcome of one look: what to alert, and the list to remember.
#[derive(Debug, Clone, PartialEq)]
pub struct Review {
    pub added: Vec<Entry>,
    pub next: Vec<Entry>,
}

/// `before` None (first look, or the list was unusable): nothing is alerted. `complete` false
/// (time ran out, too many): the old entries are kept too, so they are not "new" next time.
pub fn review(before: Option<&Snapshot>, now: Vec<Entry>, complete: bool) -> Review {
    let Some(before) = before else {
        let mut next = now;
        next.truncate(MAX_ENTRIES);
        return Review {
            added: Vec::new(),
            next,
        };
    };
    let changes = diff(&before.entries, &now);
    let mut next = now;
    if !complete {
        next.extend(changes.removed);
    }
    next.truncate(MAX_ENTRIES);
    Review {
        added: changes.added,
        next,
    }
}

// ---- Leftovers helper ----

/// A path made comparable: outer quotes and spaces gone, lower case; on Windows `/` read as
/// `\` and the `\\?\` prefix dropped.
fn comparable(text: &str, windows: bool) -> String {
    let text = text.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    let text = if windows {
        text.replace('/', "\\").replace("\\\\?\\", "")
    } else {
        text.to_string()
    };
    text.to_lowercase()
}

fn is_edge(c: Option<char>) -> bool {
    match c {
        None => true,
        Some(c) => c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ',' | ';' | '(' | ')'),
    }
}

/// `path` appears in `text` as a whole path, not as the start of a longer one.
fn mentions(text: &str, path: &str) -> bool {
    let mut from = 0;
    while let Some(at) = text[from..].find(path) {
        let start = from + at;
        let end = start + path.len();
        if is_edge(text[..start].chars().next_back()) && is_edge(text[end..].chars().next()) {
            return true;
        }
        from = start + path.chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// The entries that still mention `original` (where a quarantined file used to be): the file
/// itself in a Startup folder, the program, an argument, or inside a command line, quoted or
/// not. Letter case is ignored. Nothing is changed.
pub fn leftovers<'a>(original: &str, entries: &'a [Entry], windows: bool) -> Vec<&'a Entry> {
    let wanted = comparable(original, windows);
    // A bare name or an empty path would match far too much.
    let full = if windows {
        wanted.contains('\\')
    } else {
        wanted.starts_with('/')
    };
    if !full || wanted.len() < 4 {
        return Vec::new();
    }
    entries
        .iter()
        .filter(|e| {
            e.texts()
                .iter()
                .any(|t| mentions(&comparable(t, windows), &wanted))
        })
        .collect()
}

/// The leftovers of `original` in the remembered list (empty when there is none yet).
pub fn leftovers_of(cfg: &AppConfig, original: &str) -> Vec<Entry> {
    let Some(snapshot) = load_snapshot(&snapshot_path(cfg)) else {
        return Vec::new();
    };
    leftovers(original, &snapshot.entries, cfg!(windows))
        .into_iter()
        .cloned()
        .collect()
}

// ---- The look itself (service only) ----

fn alert_for(entry: &Entry, quiet: bool) -> ThreatEvent {
    let target = entry
        .program
        .clone()
        .unwrap_or_else(|| entry.location.clone());
    let details = format!(
        "Something new now starts by itself: \"{}\", from {}. It runs: {}. It is set up in: {}. \
         Nothing was changed or turned off. If you do not know what this is, look at it in \
         Startup.",
        entry.name,
        plain_kind(&entry.kind),
        entry.command(),
        entry.location
    );
    let mut event = ThreatEvent::new(EVENT_TYPE, Severity::Medium, target, ACTION, details);
    event.quiet = quiet;
    event
}

/// Reads the startup places once, alerts what is new and remembers the list.
pub fn check(cfg: &AppConfig) {
    let (candidates, truncated) = startup::read_unjudged(cfg, MAX_ENTRIES, READ_TIME);
    let now: Vec<Entry> = candidates.iter().map(Entry::from_candidate).collect();
    let path = snapshot_path(cfg);
    let before = load_snapshot(&path);
    let outcome = review(before.as_ref(), now, !truncated);
    let mut alerted = 0;
    let mut more = 0;
    for entry in &outcome.added {
        let what = entry.program.as_deref().unwrap_or(entry.location.as_str());
        if cfg.is_skipped(Path::new(what)) {
            continue;
        }
        if alerted >= MAX_ALERTS {
            more += 1;
            continue;
        }
        let quiet = cfg.in_work_folder(Path::new(what));
        quarantine::record_event(cfg, alert_for(entry, quiet));
        alerted += 1;
    }
    if more > 0 {
        quarantine::record_event(
            cfg,
            ThreatEvent::new(
                EVENT_TYPE,
                Severity::Medium,
                "Startup",
                ACTION,
                format!(
                    "{more} more new things now start by themselves. Nothing was changed. Open \
                     Startup to see them all."
                ),
            ),
        );
    }
    let snapshot = Snapshot {
        taken_at: Some(Utc::now()),
        entries: outcome.next,
    };
    let saved = serde_json::to_vec(&snapshot)
        .map_err(std::io::Error::other)
        .and_then(|json| write_atomic(&path, &json));
    if let Err(e) = saved {
        logger::warn(format!(
            "startup change alerts: cannot remember the list: {e}"
        ));
    }
}

static NEXT_CHECK: Mutex<Option<Instant>> = Mutex::new(None);
static RUNNING: AtomicBool = AtomicBool::new(false);

struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Called by the service about once a second. Does nothing while the switch is off; otherwise
/// starts one look every `CHECK_EVERY` on its own low-priority thread, never two at once.
pub fn tick(cfg: &Arc<AppConfig>) {
    if !cfg.engine_enabled(Engine::StartupWatch) {
        return;
    }
    let now = Instant::now();
    {
        let Ok(mut next) = NEXT_CHECK.lock() else {
            return;
        };
        let due = *next;
        match due {
            None => {
                *next = Some(now + FIRST_CHECK_AFTER);
                return;
            }
            Some(at) if now < at => return,
            Some(_) => *next = Some(now + CHECK_EVERY),
        }
    }
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let guard = Running;
    let cfg = Arc::clone(cfg);
    let spawned = thread::Builder::new()
        .name("startup-watch".into())
        .spawn(move || {
            let _guard = guard;
            crate::schedule::lower_priority();
            check(&cfg);
        });
    if let Err(e) = spawned {
        logger::warn(format!("startup change alerts: cannot start a look: {e}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, location: &str, program: Option<&str>, args: &[&str]) -> Entry {
        Entry {
            name: "Thing".into(),
            kind: kind.into(),
            location: location.into(),
            program: program.map(String::from),
            arguments: args.iter().map(|a| a.to_string()).collect(),
            line: None,
        }
    }

    fn run_key(program: &str) -> Entry {
        entry(
            "run_key",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            Some(program),
            &[],
        )
    }

    #[test]
    fn diff_added_removed_unchanged() {
        let a = run_key(r"C:\Apps\a.exe");
        let b = run_key(r"C:\Apps\b.exe");
        let c = run_key(r"C:\Apps\c.exe");
        let d = diff(&[a.clone(), b.clone()], &[b.clone(), c.clone()]);
        assert_eq!(d.added, vec![c]);
        assert_eq!(d.removed, vec![a.clone()]);
        assert_eq!(d.unchanged, 1);
        // Nothing changed: nothing to say.
        let same = diff(&[a.clone(), b.clone()], &[b.clone(), a.clone()]);
        assert!(same.added.is_empty() && same.removed.is_empty() && same.unchanged == 2);
        // Letter case alone is not news; duplicates count once.
        let upper = run_key(r"C:\APPS\A.EXE");
        let d = diff(&[a.clone()], &[upper.clone(), upper]);
        assert!(d.added.is_empty() && d.removed.is_empty() && d.unchanged == 1);
        // A new argument is a new entry.
        let mut changed = a.clone();
        changed.arguments.push("--evil".into());
        assert_eq!(diff(&[a], &[changed.clone()]).added, vec![changed]);
    }

    #[test]
    fn first_look_and_incomplete_reads_stay_quiet() {
        let a = run_key(r"C:\Apps\a.exe");
        let b = run_key(r"C:\Apps\b.exe");
        // First look: remembered, nothing alerted.
        let first = review(None, vec![a.clone()], true);
        assert!(first.added.is_empty());
        assert_eq!(first.next, vec![a.clone()]);
        let before = Snapshot {
            taken_at: None,
            entries: vec![a.clone()],
        };
        // A new entry is alerted.
        let next = review(Some(&before), vec![a.clone(), b.clone()], true);
        assert_eq!(next.added, vec![b.clone()]);
        // An incomplete read that missed `a` keeps it, so it is not "new" next time.
        let partial = review(Some(&before), vec![b.clone()], false);
        assert!(partial.next.contains(&a) && partial.next.contains(&b));
        // A complete read forgets what is gone.
        let full = review(Some(&before), vec![b.clone()], true);
        assert_eq!(full.next, vec![b]);
    }

    #[test]
    fn malformed_snapshots_are_not_used() {
        let bad_inputs: [&[u8]; 6] = [
            b"",
            b"not json",
            b"[1,2,3]",
            b"{\"entries\": 5}",
            b"{\"entries\": [{\"name\": 1}]}",
            b"\xff\xfe\x00",
        ];
        for bad in bad_inputs {
            assert!(parse_snapshot(bad).is_none(), "{bad:?}");
        }
        // Missing fields are fine (older or partial files).
        let ok = parse_snapshot(b"{}").unwrap();
        assert!(ok.entries.is_empty() && ok.taken_at.is_none());
        let one = br#"{"entries":[{"name":"n","kind":"cron","location":"crontab"}]}"#;
        assert_eq!(parse_snapshot(one).unwrap().entries.len(), 1);
        // Too large: not read at all.
        let huge = vec![b' '; MAX_SNAPSHOT_BYTES as usize + 1];
        assert!(parse_snapshot(&huge).is_none());
        // A file that is not there, or is a folder: no list.
        let dir = std::env::temp_dir().join(format!("nex-f14-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        assert!(load_snapshot(&dir.join("missing.json")).is_none());
        assert!(load_snapshot(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn huge_lists_are_bounded() {
        let many: Vec<Entry> = (0..MAX_ENTRIES * 3)
            .map(|i| run_key(&format!(r"C:\Apps\{i}.exe")))
            .collect();
        let snapshot = Snapshot {
            taken_at: None,
            entries: many.clone(),
        };
        let json = serde_json::to_vec(&snapshot).unwrap();
        assert_eq!(parse_snapshot(&json).unwrap().entries.len(), MAX_ENTRIES);
        assert_eq!(review(None, many.clone(), true).next.len(), MAX_ENTRIES);
        let before = Snapshot {
            taken_at: None,
            entries: many[..MAX_ENTRIES].to_vec(),
        };
        assert!(
            review(Some(&before), many[MAX_ENTRIES..].to_vec(), false)
                .next
                .len()
                <= MAX_ENTRIES
        );
        // Huge fields are cut.
        let mut big = run_key(&"x".repeat(100_000));
        big.arguments = vec!["é".repeat(1_000); 100];
        let big = big.bounded();
        assert!(big.program.unwrap().len() <= MAX_FIELD);
        assert_eq!(big.arguments.len(), MAX_ARGS);
        assert!(big.arguments.iter().all(|a| a.len() <= MAX_FIELD));
    }

    #[test]
    fn leftovers_on_windows_ignore_case_quotes_and_slashes() {
        let original = r"C:\Users\Kid\AppData\Roaming\Updater\upd.exe";
        let entries = vec![
            run_key(r#""C:\users\kid\appdata\roaming\updater\UPD.EXE""#),
            entry(
                "run_key",
                r"HKCU\...\Run",
                Some(r"C:\Windows\System32\cmd.exe"),
                &[
                    "/c",
                    r#"start "" "C:/Users/Kid/AppData/Roaming/Updater/upd.exe" -q"#,
                ],
            ),
            entry(
                "startup_folder",
                r"C:\Users\Kid\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\upd.exe",
                None,
                &[],
            ),
            // A longer path that only starts the same way is not a match.
            run_key(r"C:\Users\Kid\AppData\Roaming\Updater\upd.exe.bak"),
            run_key(r"C:\Users\Kid\AppData\Roaming\Updater\upd.exe2"),
            run_key(r"C:\Program Files\Clean\clean.exe"),
        ];
        let found = leftovers(original, &entries, true);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(std::ptr::eq(found[0], &entries[0]));
        assert!(std::ptr::eq(found[1], &entries[1]));
        // The quarantined file itself was in the Startup folder.
        let in_folder =
            r"c:\users\kid\appdata\roaming\microsoft\windows\start menu\programs\startup\UPD.exe";
        let found = leftovers(in_folder, &entries, true);
        assert_eq!(found.len(), 1);
        assert!(std::ptr::eq(found[0], &entries[2]));
        // `\\?\` long-path prefix and quotes around the original.
        let long = format!("\"\\\\?\\{original}\"");
        assert_eq!(leftovers(&long, &entries, true).len(), 2);
    }

    #[test]
    fn leftovers_on_macos_read_program_arguments() {
        // ProgramArguments: the first is the program, the rest are arguments.
        let plist = entry(
            "launch_agent",
            "/Users/kid/Library/LaunchAgents/com.example.helper.plist",
            Some("/bin/sh"),
            &["-c", "/Users/kid/Library/Helper/run.sh; echo done"],
        );
        let direct = entry(
            "launch_agent",
            "/Users/kid/Library/LaunchAgents/com.example.direct.plist",
            Some("/Users/kid/Library/Helper/run.sh"),
            &[],
        );
        let mut cron = entry("cron", "crontab", None, &[]);
        cron.line = Some("*/5 * * * * '/Users/kid/Library/Helper/run.sh' >/dev/null".into());
        let other = entry(
            "launch_agent",
            "/Users/kid/Library/LaunchAgents/com.example.other.plist",
            Some("/Users/kid/Library/Helper/run.sh.old"),
            &[],
        );
        let entries = vec![plist, direct, cron, other];
        let found = leftovers("/Users/kid/Library/Helper/run.sh", &entries, false);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found.iter().all(|e| !e.location.contains("other")));
    }

    #[test]
    fn leftovers_never_match_on_a_bare_or_empty_name() {
        let entries = vec![run_key(r"C:\Apps\a.exe"), run_key("a.exe")];
        for original in ["", " ", "\"\"", "a.exe", r"C:", "/"] {
            assert!(leftovers(original, &entries, true).is_empty(), "{original}");
            assert!(
                leftovers(original, &entries, false).is_empty(),
                "{original}"
            );
        }
    }

    #[test]
    fn alerts_are_plain_and_report_only() {
        let e = entry(
            "run_key",
            r"HKCU\...\Run",
            Some(r"C:\Users\Kid\Downloads\new thing.exe"),
            &["--quiet"],
        );
        let event = alert_for(&e, false);
        assert_eq!(event.threat_type, EVENT_TYPE);
        assert_eq!(event.action_taken, ACTION);
        assert!(event.is_alert());
        assert!(event.quarantine_id().is_none());
        assert!(event
            .details
            .contains("\"C:\\Users\\Kid\\Downloads\\new thing.exe\" --quiet"));
        assert!(event.details.contains("Nothing was changed"));
        assert!(!alert_for(&e, true).is_alert());
    }

    #[test]
    fn the_switch_is_off_by_default() {
        let toggles = crate::config::RuntimeToggles::default();
        assert!(!toggles.get(Engine::StartupWatch));
        let mut on = toggles;
        on.set(Engine::StartupWatch, true);
        assert!(on.get(Engine::StartupWatch));
        assert_eq!(Engine::parse("startup_watch"), Some(Engine::StartupWatch));
    }
}
