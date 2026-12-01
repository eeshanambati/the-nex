//! Custom scan ("Scan a folder or drive"): one folder or drive the person chooses.
//!
//! The pure logic behind `the-nex --scan-folder <FOLDER>` and the desktop app's button, kept here
//! so other features (whole-computer watching, removable drives, download origin) can reuse it:
//! checking a path someone typed, building what the walk covers, and the walk itself.
//!
//! Safety:
//! - Report only, always: nothing is moved, quarantined or deleted, whatever the settings say.
//! - The desktop app never hands a typed path to the background service. It runs this scan in a
//!   child process with the person's own rights (like "Check a file"), so a path typed into the
//!   app can only reach folders that person can already open.
//! - The path is checked first: it must be given in full, exist, be a folder or a drive, and not
//!   be on (or inside) the never-scan list. Never-scan places inside it are skipped by the walk;
//!   trusted work folders are scanned and only reported, like everything here.

use crate::bin_ai::BinaryAiScanner;
use crate::check_file::clean_display_name;
use crate::config::AppConfig;
use crate::engine::{self, QuickScanReport, ScanLimits};
use crate::platform;
use crate::status::Telemetry;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Longer paths are refused before anything is looked up.
pub const MAX_PATH_LEN: usize = 4096;
/// At most this many findings are listed in the report; the rest are only counted.
pub const MAX_FINDINGS_LISTED: usize = 200;
/// A walk stops (and says so) after this many files.
pub const MAX_FILES: u64 = 5_000_000;
const PROGRESS_EVERY: Duration = Duration::from_millis(250);

/// Why a path cannot be scanned, in plain words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Empty,
    TooLong,
    NotFullPath,
    Missing,
    CannotOpen,
    NotAFolder,
    NeverScan,
}

impl Refusal {
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Empty => "Type the full path of a folder or drive first.",
            Refusal::TooLong => "That path is too long.",
            Refusal::NotFullPath => {
                "Give the full path, starting with the drive letter (like C:\\Users) or with / on a Mac."
            }
            Refusal::Missing => "That folder could not be found.",
            Refusal::CannotOpen => {
                "That folder could not be opened. You may not have permission to look inside it."
            }
            Refusal::NotAFolder => {
                "That is a file, not a folder. To check one file, drag it onto the window."
            }
            Refusal::NeverScan => {
                "That folder is on your never-scan list, so The Nex leaves it alone."
            }
        }
    }
}

/// A folder that passed [`validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanTarget {
    /// The folder as the disk spells it (links followed).
    pub root: PathBuf,
    /// A whole drive (or the top of the disk).
    pub drive: bool,
    /// Inside one of the owner's trusted work folders: reported only (as everything here is).
    pub work_folder: bool,
}

/// What one walk covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanScope {
    pub roots: Vec<PathBuf>,
    /// Never-scan places inside the folder: the walk leaves them alone.
    pub never_scan_inside: usize,
    /// Trusted work folders inside the folder: scanned and reported, nothing done.
    pub work_folders_inside: usize,
    /// Look every file up in the known-threats list (false for a whole drive: far too slow).
    pub hash_every_file: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Progress {
    pub files_examined: u64,
    pub files_scanned: u64,
    pub findings: u64,
    /// The folder being read, made safe to show.
    pub current: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomScanReport {
    /// The scanned folder, made safe to show.
    pub folder: String,
    pub work_folder: bool,
    pub never_scan_inside: usize,
    pub work_folders_inside: usize,
    pub report: QuickScanReport,
    /// Findings beyond [`MAX_FINDINGS_LISTED`], left out of `report.findings`.
    pub findings_not_listed: u64,
}

/// One line of `--scan-folder` output (JSON, one per line).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Line {
    Progress(Progress),
    Refused { reason: String },
    Done(Box<CustomScanReport>),
}

/// Windows answers `\\?\C:\x`; people know it as `C:\x`.
fn plain(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => path,
    }
}

fn shown(path: &Path) -> String {
    clean_display_name(&path.display().to_string())
}

/// Checks a path someone typed: given in full, there, a folder or drive, not on the never-scan
/// list. Nothing inside it is opened here.
pub fn validate(cfg: &AppConfig, raw: &Path) -> Result<ScanTarget, Refusal> {
    let text = raw.as_os_str();
    if text.is_empty() {
        return Err(Refusal::Empty);
    }
    if text.len() > MAX_PATH_LEN {
        return Err(Refusal::TooLong);
    }
    if !raw.is_absolute() {
        return Err(Refusal::NotFullPath);
    }
    cfg.skipped.refresh();
    // As typed, and below as the disk spells it: another spelling must not get around the list.
    if cfg.is_skipped(raw) {
        return Err(Refusal::NeverScan);
    }
    let real = match fs::canonicalize(raw) {
        Ok(real) => plain(real),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Refusal::Missing),
        Err(_) => return Err(Refusal::CannotOpen),
    };
    match fs::metadata(&real) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(Refusal::NotAFolder),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Refusal::Missing),
        Err(_) => return Err(Refusal::CannotOpen),
    }
    if cfg.is_skipped(&real) {
        return Err(Refusal::NeverScan);
    }
    Ok(ScanTarget {
        drive: real.parent().is_none(),
        work_folder: cfg.in_work_folder(&real),
        root: real,
    })
}

/// True when the place with path key `key` lies strictly inside the folder with key `root`.
fn is_inside(key: &str, root: &str) -> bool {
    let sep = if cfg!(windows) { '\\' } else { '/' };
    if root.ends_with(sep) {
        key.len() > root.len() && key.starts_with(root)
    } else {
        key.strip_prefix(root)
            .is_some_and(|rest| rest.starts_with(sep))
    }
}

/// What a walk of `target` covers, and which of the owner's places lie inside it.
pub fn build_scope(cfg: &AppConfig, target: &ScanTarget) -> ScanScope {
    let root = platform::path_key(&target.root);
    let inside = |places: Vec<(String, bool)>| {
        places
            .iter()
            .filter(|(key, _)| is_inside(key, &root))
            .count()
    };
    cfg.skipped.refresh();
    cfg.trusted.refresh();
    ScanScope {
        roots: vec![target.root.clone()],
        never_scan_inside: inside(cfg.skipped.places()),
        work_folders_inside: inside(cfg.trusted.places()),
        hash_every_file: !target.drive,
    }
}

fn limits(scope: &ScanScope) -> ScanLimits {
    ScanLimits {
        max_depth: 64,
        max_files: MAX_FILES,
        report_unreadable_depth: 0,
        report_unreadable_under: &[],
        hash_every_file: scope.hash_every_file,
    }
}

/// Walks `target`, report only. `on_progress` is called a few times a second; returning false
/// stops the walk (the report then says `cancelled`).
pub fn run(
    cfg: &AppConfig,
    scanner: &BinaryAiScanner,
    target: &ScanTarget,
    on_progress: &mut dyn FnMut(&Progress) -> bool,
) -> CustomScanReport {
    let scope = build_scope(cfg, target);
    // Report only, always: a chosen folder may hold someone's projects or installed programs.
    let report_only = AppConfig {
        dry_run: true,
        quiet_events: true,
        ..cfg.clone()
    };
    let mut last: Option<Instant> = None;
    let mut report = engine::scan_tree(
        &report_only,
        scanner,
        &scope.roots,
        &Telemetry::default(),
        &limits(&scope),
        &mut |so_far, dir| {
            if last.is_some_and(|t| t.elapsed() < PROGRESS_EVERY) {
                return true;
            }
            last = Some(Instant::now());
            on_progress(&Progress {
                files_examined: so_far.files_examined,
                files_scanned: so_far.files_scanned,
                findings: so_far.findings.len() as u64,
                current: shown(dir),
            })
        },
    );
    report.finished_at = chrono::Utc::now().to_rfc3339();
    let findings_not_listed = report.findings.len().saturating_sub(MAX_FINDINGS_LISTED) as u64;
    report.findings.truncate(MAX_FINDINGS_LISTED);
    CustomScanReport {
        folder: shown(&target.root),
        work_folder: target.work_folder,
        never_scan_inside: scope.never_scan_inside,
        work_folders_inside: scope.work_folders_inside,
        report,
        findings_not_listed,
    }
}

fn write_line(out: &mut dyn Write, line: &Line) -> bool {
    match serde_json::to_string(line) {
        Ok(json) => writeln!(out, "{json}").and_then(|_| out.flush()).is_ok(),
        Err(_) => false,
    }
}

/// `--scan-folder`: checks the path, then walks it, writing one JSON line per progress step and
/// a last line with the report, or one line saying why it was refused. True when it ran.
pub fn run_and_print(
    cfg: &AppConfig,
    scanner: &BinaryAiScanner,
    raw: &Path,
    out: &mut dyn Write,
) -> bool {
    let target = match validate(cfg, raw) {
        Ok(target) => target,
        Err(refusal) => {
            write_line(
                out,
                &Line::Refused {
                    reason: refusal.message().to_string(),
                },
            );
            return false;
        }
    };
    let report = run(cfg, scanner, &target, &mut |progress| {
        // A reader that went away (the app stopped the scan) ends the walk.
        write_line(&mut *out, &Line::Progress(progress.clone()))
    });
    write_line(out, &Line::Done(Box::new(report)));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::known_bad;
    use crate::skiplist::{self, Places};

    fn sandbox(tag: &str) -> (PathBuf, AppConfig) {
        let root = skiplist::tests::listable(&format!("custom-{tag}"));
        let cfg = AppConfig::for_base_dir(&root.join("base"));
        cfg.ensure_dirs().unwrap();
        (root, cfg)
    }

    #[test]
    fn the_command_line_option_takes_the_path_exactly() {
        let parse =
            |list: &[&str]| crate::config::parse_args(list.iter().map(std::ffi::OsString::from));
        assert_eq!(
            parse(&["--scan-folder", "/a b/c "]).unwrap().mode,
            crate::config::Mode::ScanFolder(PathBuf::from("/a b/c "))
        );
        assert!(parse(&["--scan-folder"]).is_err());
    }

    #[test]
    fn missing_relative_empty_and_overlong_paths_are_refused() {
        let (root, cfg) = sandbox("bad-paths");
        assert_eq!(validate(&cfg, Path::new("")), Err(Refusal::Empty));
        assert_eq!(
            validate(&cfg, Path::new("relative/folder")),
            Err(Refusal::NotFullPath)
        );
        assert_eq!(
            validate(&cfg, &root.join("not-there")),
            Err(Refusal::Missing)
        );
        let long = root.join("x".repeat(MAX_PATH_LEN + 1));
        assert_eq!(validate(&cfg, &long), Err(Refusal::TooLong));
        // Every refusal has plain words for the page.
        for refusal in [
            Refusal::Empty,
            Refusal::TooLong,
            Refusal::NotFullPath,
            Refusal::Missing,
            Refusal::CannotOpen,
            Refusal::NotAFolder,
            Refusal::NeverScan,
        ] {
            assert!(!refusal.message().is_empty());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_is_not_a_folder_and_a_folder_is_accepted() {
        let (root, cfg) = sandbox("file");
        let folder = root.join("Projects");
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("notes.txt");
        fs::write(&file, b"plain text").unwrap();
        assert_eq!(validate(&cfg, &file), Err(Refusal::NotAFolder));
        let target = validate(&cfg, &folder).unwrap();
        assert!(target.root.is_absolute() && !target.drive && !target.work_folder);
        assert!(target.root.ends_with("Projects"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_never_scan_folder_is_refused_however_it_is_spelled() {
        let (root, cfg) = sandbox("never");
        let private = root.join("Private");
        fs::create_dir_all(private.join("inner")).unwrap();
        assert!(skiplist::add(&cfg, &private, true).unwrap());
        assert_eq!(validate(&cfg, &private), Err(Refusal::NeverScan));
        assert_eq!(
            validate(&cfg, &private.join("inner")),
            Err(Refusal::NeverScan)
        );
        // A normal user trying another spelling of the same folder.
        let dotted = private.join("inner").join("..");
        assert_eq!(validate(&cfg, &dotted), Err(Refusal::NeverScan));
        // The folder around it may be scanned; the walk leaves the listed place alone.
        let target = validate(&cfg, &root).unwrap();
        let scope = build_scope(&cfg, &target);
        assert_eq!(scope.never_scan_inside, 1);
        assert_eq!(scope.roots, vec![target.root.clone()]);
        fs::write(private.join("inner").join("hidden.exe"), b"MZ stand-in").unwrap();
        let report = run(
            &cfg,
            &BinaryAiScanner::with_fixed_score(0.99),
            &target,
            &mut |_| true,
        );
        assert!(report.report.never_scan >= 1);
        assert!(report
            .report
            .findings
            .iter()
            .all(|f| !f.path.starts_with(&private)));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_trusted_work_folder_is_scanned_and_only_reported() {
        let (root, cfg) = sandbox("work");
        let work = root.join("MyGame");
        fs::create_dir_all(&work).unwrap();
        // A harmless stand-in, put on a known-threats list made for this test.
        let listed = work.join("build.docm");
        fs::write(&listed, b"harmless stand-in on a test list").unwrap();
        let mut cfg = cfg;
        let list = root.join("list.bin");
        let digest = known_bad::hash_file(&listed, u64::MAX).unwrap();
        known_bad::write_list(&list, &[digest], 1_795_000_000).unwrap();
        cfg.hash_list = Some(list);
        cfg.load_known_bad().unwrap();
        assert!(skiplist::add_to(Places::WorkFolders, &cfg, &work, true).unwrap());

        let target = validate(&cfg, &work).unwrap();
        assert!(target.work_folder);
        let outer = build_scope(&cfg, &validate(&cfg, &root).unwrap());
        assert_eq!(outer.work_folders_inside, 1);

        // Even with dry run off in the settings, the file is found and stays where it is.
        assert!(!cfg.dry_run);
        let report = run(
            &cfg,
            &BinaryAiScanner::heuristic_only(),
            &target,
            &mut |_| true,
        );
        assert!(report.work_folder && report.report.dry_run);
        assert_eq!(report.report.findings.len(), 1);
        assert_eq!(
            report.report.findings[0].threat_type,
            known_bad::THREAT_TYPE
        );
        assert!(listed.exists(), "report only: nothing is moved");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scope_of_a_drive_does_not_hash_every_file_and_inside_is_exact() {
        let (root, cfg) = sandbox("scope");
        let target = ScanTarget {
            root: root.clone(),
            drive: true,
            work_folder: false,
        };
        let scope = build_scope(&cfg, &target);
        assert!(!scope.hash_every_file);
        assert_eq!((scope.never_scan_inside, scope.work_folders_inside), (0, 0));
        let folder = ScanTarget {
            drive: false,
            ..target
        };
        assert!(build_scope(&cfg, &folder).hash_every_file);
        let sep = if cfg!(windows) { "\\" } else { "/" };
        let base = format!("{sep}data{sep}games");
        assert!(is_inside(&format!("{base}{sep}a"), &base));
        assert!(!is_inside(&format!("{base}2{sep}a"), &base), "a sibling");
        assert!(!is_inside(&base, &base), "the folder itself");
        assert!(is_inside(&format!("{sep}a"), sep));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_command_line_prints_json_lines_and_can_be_stopped() {
        let (root, cfg) = sandbox("cli");
        let scanner = BinaryAiScanner::heuristic_only();
        // Malformed input: one refusal line, nothing scanned.
        let mut out = Vec::new();
        assert!(!run_and_print(
            &cfg,
            &scanner,
            Path::new("no/full/path"),
            &mut out
        ));
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 1);
        match serde_json::from_str::<Line>(text.trim()).unwrap() {
            Line::Refused { reason } => assert!(reason.contains("full path")),
            other => panic!("{other:?}"),
        }
        // A folder with many small files: progress lines, then the report as the last line.
        let many = root.join("many");
        fs::create_dir_all(&many).unwrap();
        for i in 0..300 {
            fs::write(many.join(format!("{i}.txt")), b"plain").unwrap();
        }
        let mut out = Vec::new();
        assert!(run_and_print(&cfg, &scanner, &many, &mut out));
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<Line> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(matches!(lines[0], Line::Progress(_)));
        match lines.last().unwrap() {
            Line::Done(done) => {
                assert_eq!(done.report.files_examined, 300);
                assert!(done.report.dry_run && !done.report.cancelled);
                assert!(done.report.findings.is_empty());
                assert!(!done.report.finished_at.is_empty());
            }
            other => panic!("{other:?}"),
        }
        // Stopped by the reader: the walk ends and says so.
        let target = validate(&cfg, &many).unwrap();
        let report = run(&cfg, &scanner, &target, &mut |_| false);
        assert!(report.report.cancelled);
        assert!(report.report.files_examined < 300);
        let _ = fs::remove_dir_all(&root);
    }
}
