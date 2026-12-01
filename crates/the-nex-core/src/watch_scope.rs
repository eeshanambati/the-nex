//! Whole-computer watch (sprint F8). Live watching normally covers each person's Downloads,
//! Desktop and temp folders. With the "Whole-computer watch" switch on (off by default), it also
//! covers where people keep and run things: Documents, Pictures, Videos (Movies on a Mac), Music,
//! the per-user program folder (Windows: AppData\Local\Programs; macOS: ~/Applications) and any
//! extra root another part of The Nex adds (removable drives: `add_root`).
//!
//! What it finds there is **reported only**: it uses the same read-only check as "Check a file"
//! and never stops, moves or deletes anything. It skips the never-scan list, The Nex's own
//! folders and online-only cloud files, and leaves files live watching already covers (where the
//! decoys sit) to it. It lets only a few changes a moment through from one folder, and only a
//! few from all trusted work folders together, so a build tool writing thousands of files does
//! not turn into thousands of checks.

use crate::bin_ai::BinaryAiScanner;
use crate::check_file::{self, Verdict};
use crate::config::{AppConfig, Engine};
use crate::logger::{self, lock_or_recover};
use crate::platform;
use crate::quarantine::{self, Severity, ThreatEvent};
use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Event type for what this watch reports (plain label: "Found by whole-computer watch").
pub const EVENT: &str = "WIDE_WATCH";

/// Folders inside each person's home that the switch adds, as path parts.
#[cfg(windows)]
pub const HOME_FOLDERS: &[&[&str]] = &[
    &["Documents"],
    &["Pictures"],
    &["Videos"],
    &["Music"],
    &["AppData", "Local", "Programs"],
];
#[cfg(not(windows))]
pub const HOME_FOLDERS: &[&[&str]] = &[
    &["Documents"],
    &["Pictures"],
    &["Movies"],
    &["Music"],
    &["Applications"],
];

/// How long the burst limiter counts changes before it starts again.
pub const BURST_WINDOW: Duration = Duration::from_secs(10);
/// Changes let through per folder per window.
pub const PER_FOLDER: u32 = 200;
/// Changes let through inside trusted work folders (build output): per window across all
/// trusted work folders together.
pub const PER_WORK_FOLDER: u32 = 20;
/// Changes let through per window across every whole-computer folder together.
pub const TOTAL: u32 = 2_000;

/// A file is looked at once it has been quiet this long (half-written files are not checked).
const SETTLE: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_millis(250);
const MAX_PENDING: usize = 10_000;
const MAX_REPORTED: usize = 10_000;

static EXTRA_ROOTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Adds a folder (for example a removable drive that was just connected) to the whole-computer
/// watch. It is watched only while the switch is on, and never if it is on the never-scan list.
pub fn add_root(path: &Path) {
    let mut roots = lock_or_recover(&EXTRA_ROOTS);
    let key = platform::path_key(path);
    if !roots.iter().any(|r| platform::path_key(r) == key) {
        roots.push(path.to_path_buf());
    }
}

/// Takes a folder added with `add_root` off the watch (a drive that was removed).
pub fn remove_root(path: &Path) {
    let key = platform::path_key(path);
    lock_or_recover(&EXTRA_ROOTS).retain(|r| platform::path_key(r) != key);
}

/// The folders added with `add_root`.
pub fn extra_roots() -> Vec<PathBuf> {
    lock_or_recover(&EXTRA_ROOTS).clone()
}

/// True when the switch is on and the engine is not running on one test folder (`--watch-dir`).
pub fn is_enabled(cfg: &AppConfig) -> bool {
    cfg.watch_dir.is_none() && cfg.engine_enabled(Engine::WatchScope)
}

/// The homes behind the folders the quick scan already finds (their Downloads and Desktop): a
/// redirected OneDrive Desktop gives the OneDrive folder, which holds the redirected Documents.
pub fn homes_of(dirs: &[PathBuf]) -> Vec<PathBuf> {
    dedup(
        dirs.iter()
            .filter_map(|d| d.parent())
            .map(Path::to_path_buf),
    )
}

/// A real folder: not a link or junction (root must never follow one out of a home).
fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

fn dedup(paths: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    paths
        .filter(|p| seen.insert(platform::path_key(p)))
        .collect()
}

/// The pure watch set. `enabled` is the switch; `homes` the people's home folders; `extra` the
/// folders added with `add_root`; `main` what live watching already covers (a folder inside one
/// of those is left to it); `skipped` the never-scan list. Only real folders are returned.
pub fn plan(
    enabled: bool,
    homes: &[PathBuf],
    extra: &[PathBuf],
    main: &[PathBuf],
    skipped: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    if !enabled {
        return Vec::new();
    }
    let in_home = homes.iter().flat_map(|home| {
        HOME_FOLDERS
            .iter()
            .map(move |parts| parts.iter().fold(home.clone(), |p, part| p.join(part)))
    });
    let inside_main = |dir: &Path| {
        main.iter().any(|m| {
            platform::path_is_within(dir, m) && platform::path_key(dir) != platform::path_key(m)
        })
    };
    dedup(
        in_home.chain(extra.iter().cloned()).filter(|dir| {
            is_real_dir(dir) && !skipped(dir.as_path()) && !inside_main(dir.as_path())
        }),
    )
}

/// Counts changes per folder (and all trusted work folders as one) and lets only so many through
/// per window, so that a burst (a build, an unpacked archive, a photo import) costs a bounded
/// amount of work.
#[derive(Debug)]
pub struct BurstLimiter {
    window: Duration,
    per_folder: u32,
    per_work_folder: u32,
    total: u32,
    started: Option<Instant>,
    used: u32,
    work_used: u32,
    folders: HashMap<String, u32>,
    dropped: u64,
}

impl Default for BurstLimiter {
    fn default() -> Self {
        Self::new(BURST_WINDOW, PER_FOLDER, PER_WORK_FOLDER, TOTAL)
    }
}

impl BurstLimiter {
    pub fn new(window: Duration, per_folder: u32, per_work_folder: u32, total: u32) -> Self {
        Self {
            window,
            per_folder,
            per_work_folder,
            total,
            started: None,
            used: 0,
            work_used: 0,
            folders: HashMap::new(),
            dropped: 0,
        }
    }

    /// True when this change may be looked at. `in_work_folder`: it is inside one of the owner's
    /// trusted work folders, where one much smaller budget is shared by all of them (a build
    /// writing into hundreds of subfolders is still only sampled).
    pub fn admit(&mut self, path: &Path, in_work_folder: bool, now: Instant) -> bool {
        if self
            .started
            .is_none_or(|t| now.saturating_duration_since(t) >= self.window)
        {
            self.started = Some(now);
            self.used = 0;
            self.work_used = 0;
            self.folders.clear();
        }
        if in_work_folder {
            if self.work_used >= self.per_work_folder || self.used >= self.total {
                self.dropped += 1;
                return false;
            }
            self.work_used += 1;
            self.used += 1;
            return true;
        }
        let key = path.parent().map(platform::path_key).unwrap_or_default();
        let count = self.folders.get(&key).copied().unwrap_or(0);
        if count >= self.per_folder || self.used >= self.total {
            self.dropped += 1;
            return false;
        }
        // At most `total` entries per window: one is added only when a change is let through.
        self.folders.insert(key, count + 1);
        self.used += 1;
        true
    }

    /// Changes not looked at so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// The kinds of change worth a look (the same ones live watching uses).
fn worth_a_look(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Any
            | EventKind::Create(_)
            | EventKind::Modify(
                ModifyKind::Any | ModifyKind::Data(_) | ModifyKind::Name(_) | ModifyKind::Other
            )
    )
}

/// A file directly inside a folder live watching already covers is its job, not this one's (the
/// wide folders are never inside a folder live watching covers whole: `plan` leaves those out).
fn left_to_main(main: &[PathBuf], path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let key = platform::path_key(parent);
    main.iter().any(|m| platform::path_key(m) == key)
}

/// Runs the whole-computer watch next to live watching. `refresh` is called by the engine every
/// time it looks for folders again (and when the settings change it within a minute).
#[derive(Default)]
pub struct WideWatch {
    watcher: Option<RecommendedWatcher>,
    watched: Vec<PathBuf>,
    main: Arc<Mutex<Vec<PathBuf>>>,
    dropped: Arc<AtomicU64>,
    logged_dropped: u64,
}

impl WideWatch {
    pub fn refresh<'a>(
        &mut self,
        cfg: &Arc<AppConfig>,
        scanner: &Arc<BinaryAiScanner>,
        main: impl Iterator<Item = &'a PathBuf>,
    ) {
        let main: Vec<PathBuf> = main.cloned().collect();
        let want = if is_enabled(cfg) {
            cfg.trusted.refresh();
            plan(
                true,
                &homes_of(&platform::discover_quick_scan_dirs()),
                &extra_roots(),
                &main,
                |dir| cfg.is_skipped(dir),
            )
        } else {
            Vec::new()
        };
        *lock_or_recover(&self.main) = main;
        if want.is_empty() {
            if self.watcher.take().is_some() {
                logger::info("whole-computer watch: off");
            }
            self.watched.clear();
            return;
        }
        if self.watcher.is_none() {
            self.watcher = self.start(cfg, scanner);
            self.watched.clear();
        }
        let Some(watcher) = self.watcher.as_mut() else {
            return;
        };
        let want_keys: HashSet<String> = want.iter().map(|d| platform::path_key(d)).collect();
        self.watched.retain(|dir| {
            if want_keys.contains(&platform::path_key(dir)) {
                true
            } else {
                let _ = watcher.unwatch(dir);
                false
            }
        });
        for dir in want {
            let key = platform::path_key(&dir);
            if self.watched.iter().any(|d| platform::path_key(d) == key) {
                continue;
            }
            match watcher.watch(&dir, RecursiveMode::Recursive) {
                Ok(()) => {
                    logger::info(format!("whole-computer watch: watching {}", dir.display()));
                    self.watched.push(dir);
                }
                Err(e) => logger::warn(format!(
                    "whole-computer watch: cannot watch {}: {e}",
                    dir.display()
                )),
            }
        }
        let dropped = self.dropped.load(Ordering::Relaxed);
        if dropped > self.logged_dropped {
            logger::info(format!(
                "whole-computer watch: {} quick changes in busy folders were not checked (a Full Scan covers them)",
                dropped - self.logged_dropped
            ));
            self.logged_dropped = dropped;
        }
    }

    /// The folders this watch covers now (shown with the other watched folders).
    pub fn dirs(&self) -> Vec<PathBuf> {
        self.watched.clone()
    }

    fn start(
        &self,
        cfg: &Arc<AppConfig>,
        scanner: &Arc<BinaryAiScanner>,
    ) -> Option<RecommendedWatcher> {
        let (tx, rx) = mpsc::channel::<PathBuf>();
        let (worker_cfg, worker_scanner) = (Arc::clone(cfg), Arc::clone(scanner));
        if let Err(e) = thread::Builder::new()
            .name("nex-wide-watch".to_string())
            .spawn(move || worker(worker_cfg, worker_scanner, rx))
        {
            logger::error(format!("cannot start whole-computer watch: {e}"));
            return None;
        }
        let handler_cfg = Arc::clone(cfg);
        let main = Arc::clone(&self.main);
        let dropped = Arc::clone(&self.dropped);
        let mut limiter = BurstLimiter::default();
        let handler = move |result: notify::Result<Event>| {
            let event = match result {
                Ok(event) => event,
                Err(e) => {
                    logger::warn(format!("whole-computer watch error: {e}"));
                    return;
                }
            };
            if !worth_a_look(&event.kind) {
                return;
            }
            let now = Instant::now();
            let main = lock_or_recover(&main).clone();
            for path in event.paths {
                if left_to_main(&main, &path) {
                    continue;
                }
                let in_work = handler_cfg.trusted.covers(&path);
                if limiter.admit(&path, in_work, now) {
                    let _ = tx.send(path);
                } else {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        };
        match notify::recommended_watcher(handler) {
            Ok(watcher) => {
                logger::info("whole-computer watch: on (report only)");
                Some(watcher)
            }
            Err(e) => {
                logger::error(format!("cannot create the whole-computer watcher: {e}"));
                None
            }
        }
    }
}

/// Looks at each file once it has settled; stops when the watcher (and its sender) is gone.
fn worker(cfg: Arc<AppConfig>, scanner: Arc<BinaryAiScanner>, rx: Receiver<PathBuf>) {
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut reported: HashSet<String> = HashSet::new();
    loop {
        match rx.recv_timeout(TICK) {
            Ok(path) => {
                pending.insert(path, Instant::now());
                while let Ok(more) = rx.try_recv() {
                    pending.insert(more, Instant::now());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if pending.len() > MAX_PENDING {
            logger::warn(
                "whole-computer watch: too many changes at once; they were not checked (a Full Scan covers them)",
            );
            pending.clear();
        }
        let ready: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, seen)| seen.elapsed() >= SETTLE)
            .map(|(path, _)| path.clone())
            .collect();
        for path in ready {
            pending.remove(&path);
            let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
                look_at(&cfg, &scanner, &path, &mut reported)
            }));
            if outcome.is_err() {
                logger::error(format!(
                    "whole-computer watch recovered from a panic on {}",
                    path.display()
                ));
            }
        }
    }
}

/// True for a file this watch must leave alone without opening it.
pub fn leave_alone(cfg: &AppConfig, path: &Path) -> bool {
    cfg.is_skipped(path)
        || platform::path_is_within(path, &cfg.base_dir)
        || platform::path_is_within(path, &cfg.quarantine_dir)
        || !fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
        || crate::engine::is_dataless(path)
}

/// Read-only: a suspicious file is recorded once (by its SHA-256) and nothing is done to it.
fn look_at(
    cfg: &AppConfig,
    scanner: &BinaryAiScanner,
    path: &Path,
    reported: &mut HashSet<String>,
) {
    if !is_enabled(cfg) || leave_alone(cfg, path) {
        return;
    }
    let found = check_file::check(cfg, scanner, path);
    if found.verdict != Verdict::Suspicious {
        return;
    }
    let key = found
        .sha256
        .clone()
        .unwrap_or_else(|| platform::path_key(path));
    if reported.len() >= MAX_REPORTED {
        reported.clear();
    }
    if !reported.insert(key) {
        return;
    }
    let why = found
        .reasons
        .first()
        .cloned()
        .unwrap_or_else(|| "It looks risky.".to_string());
    let mut event = ThreatEvent::new(
        EVENT,
        Severity::Medium,
        path.display().to_string(),
        "REPORTED: nothing was done (whole-computer watch only reports)",
        format!("Whole-computer watch found a file that looks risky: {why}"),
    );
    event.sha256 = found.sha256;
    quarantine::record_event(cfg, event);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary;

    fn temp_tree(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "thenex-wide-{name}-{}-{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_home(root: &Path) -> PathBuf {
        let home = root.join("kim");
        for parts in HOME_FOLDERS {
            fs::create_dir_all(parts.iter().fold(home.clone(), |p, part| p.join(part))).unwrap();
        }
        fs::create_dir_all(home.join("Downloads")).unwrap();
        home
    }

    #[test]
    fn new_folders_are_watched_only_when_the_switch_is_on() {
        let root = temp_tree("switch");
        let home = make_home(&root);
        let homes = vec![home.clone()];
        let on = plan(true, &homes, &[], &[], |_| false);
        assert!(on.contains(&home.join("Documents")), "{on:?}");
        assert!(on.contains(&home.join("Pictures")), "{on:?}");
        assert_eq!(on.len(), HOME_FOLDERS.len(), "{on:?}");
        assert!(plan(false, &homes, &[], &[], |_| false).is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn never_scan_places_missing_folders_and_main_folders_are_left_out() {
        let root = temp_tree("skip");
        let home = make_home(&root);
        let docs = home.join("Documents");
        let got = plan(true, &[home.clone()], &[], &[], |dir| {
            platform::path_key(dir) == platform::path_key(&docs)
        });
        assert!(!got.contains(&docs), "{got:?}");
        assert!(got.contains(&home.join("Music")));
        // A home that does not exist and malformed extras add nothing.
        let ghost = plan(
            true,
            &[root.join("nobody")],
            &[PathBuf::new(), root.join("no-such-drive")],
            &[],
            |_| false,
        );
        assert!(ghost.is_empty(), "{ghost:?}");
        // A folder already inside live watching is left to it.
        let got = plan(true, &[home.clone()], &[], &[home.clone()], |_| false);
        assert!(got.is_empty(), "{got:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_added_root_such_as_a_removable_drive_is_watched_when_on() {
        let root = temp_tree("extra");
        let drive = root.join("USB");
        fs::create_dir_all(&drive).unwrap();
        let got = plan(true, &[], &[drive.clone()], &[], |_| false);
        assert_eq!(got, vec![drive.clone()]);
        add_root(&drive);
        add_root(&drive);
        assert_eq!(
            extra_roots()
                .iter()
                .filter(|r| platform::path_key(r) == platform::path_key(&drive))
                .count(),
            1
        );
        remove_root(&drive);
        assert!(!extra_roots()
            .iter()
            .any(|r| platform::path_key(r) == platform::path_key(&drive)));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_is_a_link_is_never_watched() {
        let root = temp_tree("link");
        let home = root.join("kim");
        fs::create_dir_all(&home).unwrap();
        let elsewhere = root.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join("Documents")).unwrap();
        let got = plan(true, &[home], &[], &[], |_| false);
        assert!(got.is_empty(), "{got:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn homes_come_from_the_downloads_and_desktop_folders() {
        let homes = homes_of(&[
            PathBuf::from("/Users/kim/Downloads"),
            PathBuf::from("/Users/kim/Desktop"),
            PathBuf::from("/Users/lee/Desktop"),
        ]);
        assert_eq!(
            homes,
            vec![PathBuf::from("/Users/kim"), PathBuf::from("/Users/lee")]
        );
    }

    #[test]
    fn a_burst_from_a_busy_build_folder_is_rate_limited() {
        let mut limiter = BurstLimiter::default();
        let now = Instant::now();
        let build = Path::new("/work/app/target/debug");
        let admitted = (0..5_000)
            .filter(|i| limiter.admit(&build.join(format!("obj{i}.o")), true, now))
            .count();
        assert_eq!(admitted, PER_WORK_FOLDER as usize);
        assert_eq!(limiter.dropped(), 5_000 - PER_WORK_FOLDER as u64);
        // An ordinary folder still gets its own, larger budget in the same moment...
        let photos = Path::new("/Users/kim/Pictures/import");
        let admitted = (0..5_000)
            .filter(|i| limiter.admit(&photos.join(format!("img{i}.jpg")), false, now))
            .count();
        assert_eq!(admitted, PER_FOLDER as usize);
        // ...and once the window has passed, the build folder is looked at again.
        let later = now + BURST_WINDOW;
        assert!(limiter.admit(&build.join("next.o"), true, later));
    }

    #[test]
    fn a_build_spread_over_many_subfolders_is_still_sampled() {
        let mut limiter = BurstLimiter::default();
        let now = Instant::now();
        let admitted = (0..5_000)
            .filter(|i| {
                let path = PathBuf::from(format!("/work/app/node_modules/p{}/f{i}.js", i % 500));
                limiter.admit(&path, true, now)
            })
            .count();
        assert_eq!(admitted, PER_WORK_FOLDER as usize);
        assert_eq!(limiter.dropped(), 5_000 - PER_WORK_FOLDER as u64);
        // The shared work budget keeps no per-folder entries.
        assert!(limiter.folders.is_empty());
    }

    #[test]
    fn many_busy_folders_together_stay_under_the_total() {
        let mut limiter = BurstLimiter::default();
        let now = Instant::now();
        let mut admitted = 0usize;
        for folder in 0..1_000 {
            for file in 0..50 {
                let path = PathBuf::from(format!("/data/f{folder}/x{file}"));
                if limiter.admit(&path, false, now) {
                    admitted += 1;
                }
            }
        }
        assert_eq!(admitted, TOTAL as usize);
        assert!(limiter.folders.len() <= TOTAL as usize);
    }

    /// CI-only measurement (this cannot run on the development PC): N real files are created in
    /// a temp tree, every change goes through the limiter, and the work let through (each one is
    /// a file check) must stay within the budget however many files there are.
    #[test]
    fn per_event_work_stays_bounded_for_a_real_file_tree() {
        const FOLDERS: usize = 20;
        const FILES: usize = 250;
        let root = temp_tree("bounded");
        let mut limiter = BurstLimiter::default();
        let started = Instant::now();
        let now = Instant::now();
        let mut admitted = 0usize;
        for f in 0..FOLDERS {
            let dir = root.join(format!("build{f}"));
            fs::create_dir_all(&dir).unwrap();
            for i in 0..FILES {
                let file = dir.join(format!("out{i}.tmp"));
                fs::write(&file, b"stand-in build output").unwrap();
                if limiter.admit(&file, f % 2 == 0, now) {
                    admitted += 1;
                }
            }
        }
        let events = FOLDERS * FILES;
        let bound = (FOLDERS / 2) * PER_WORK_FOLDER as usize + (FOLDERS / 2) * PER_FOLDER as usize;
        assert!(
            admitted <= bound.min(TOTAL as usize),
            "{admitted} > {bound}"
        );
        assert_eq!(limiter.dropped() as usize, events - admitted);
        eprintln!(
            "whole-computer watch: {events} file events, {admitted} let through, {:?} in all",
            started.elapsed()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn decoys_and_files_live_watching_covers_are_not_taken_twice() {
        let main = vec![PathBuf::from("/Users/kim/Documents")];
        assert!(left_to_main(
            &main,
            Path::new("/Users/kim/Documents/report.docx")
        ));
        assert!(!left_to_main(
            &main,
            Path::new("/Users/kim/Pictures/report.docx")
        ));
        assert!(!left_to_main(&[], Path::new("/x/y")));
        // A real decoy sits in a folder live watching covers, so it is left to it...
        let decoy = Path::new("/Users/kim/Documents/.thenex_canary_01.docx");
        assert!(canary::is_canary_path(decoy));
        assert!(left_to_main(&main, decoy));
        // ...but a file that only borrows the decoy name elsewhere is not trusted by its name.
        assert!(!left_to_main(
            &main,
            Path::new("/Users/kim/Pictures/sub/.thenex_canary_x.exe")
        ));
    }

    fn wide_events(cfg: &AppConfig) -> Vec<ThreatEvent> {
        quarantine::read_recent_events(&cfg.events_log, 1 << 20)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.threat_type == EVENT)
            .collect()
    }

    /// A harmless stand-in file put on a test known-threats list: with the switch off nothing is
    /// recorded; with it on it is reported once, and the file stays exactly where it was.
    #[test]
    fn a_risky_file_is_reported_once_and_never_moved() {
        use crate::known_bad;
        let root = temp_tree("report");
        let docs = root.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        let file = docs.join("stand-in.bin");
        fs::write(&file, b"harmless stand-in that is on this test's list").unwrap();
        let clean = docs.join("notes.txt");
        fs::write(&clean, b"a short harmless note").unwrap();
        let list = root.join("list.bin");
        let digest = known_bad::hash_file(&file, u64::MAX).unwrap();
        known_bad::write_list(&list, &[digest], 1).unwrap();
        let mut cfg = AppConfig::for_base_dir(&root.join("TheNex"));
        cfg.ensure_dirs().unwrap();
        cfg.hash_list = Some(list);
        cfg.load_known_bad().unwrap();
        let scanner = BinaryAiScanner::heuristic_only();
        let mut reported = HashSet::new();

        look_at(&cfg, &scanner, &file, &mut reported);
        assert!(wide_events(&cfg).is_empty(), "the switch is off by default");

        let mut toggles = cfg.toggles.snapshot();
        toggles.set(Engine::WatchScope, true);
        cfg.toggles.apply(toggles);
        look_at(&cfg, &scanner, &file, &mut reported);
        look_at(&cfg, &scanner, &file, &mut reported);
        look_at(&cfg, &scanner, &clean, &mut reported);
        look_at(&cfg, &scanner, &docs.join("missing.bin"), &mut reported);
        let found = wide_events(&cfg);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].action_taken.starts_with("REPORTED"), "{found:?}");
        assert!(file.is_file(), "a report never moves the file");
        assert_eq!(
            fs::read(&file).unwrap(),
            b"harmless stand-in that is on this test's list"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn only_changes_worth_a_look_are_taken() {
        use notify::event::{AccessKind, CreateKind, RemoveKind};
        assert!(worth_a_look(&EventKind::Create(CreateKind::File)));
        assert!(!worth_a_look(&EventKind::Access(AccessKind::Any)));
        assert!(!worth_a_look(&EventKind::Remove(RemoveKind::File)));
    }
}
