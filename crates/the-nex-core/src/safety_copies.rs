//! Ransomware safety copies (Advanced: versioned copies of chosen folders).
//!
//! For a few folders the owner picks, The Nex keeps recent copies of changed files in its own
//! protected data folder (`safety_copies/` beside settings.json), so a file wrecked by ransomware
//! or by mistake can be brought back. It is a small safety net, not a full backup:
//! - opt in only: nothing is copied until the owner picks folders;
//! - originals are only ever read, never changed, moved or deleted;
//! - links (symlinks, junctions) are never followed, and only regular files are copied;
//! - places on the never-scan list are skipped;
//! - a file above `Limits::max_file_bytes` is skipped, and copying stops at
//!   `Limits::max_total_bytes` and whenever the drive's free space would drop under
//!   `Limits::min_free_bytes` (or cannot be read);
//! - only the newest `Limits::keep_versions` copies of each file are kept; pruning removes only
//!   The Nex's own copies (files this module named, inside its own folder);
//! - restoring writes the saved version next to the original under a new name, never over
//!   anything, and only after the person confirmed.
//!
//! Not active yet: no setting, screen or schedule calls this module (see docs/features/F18.md).

use crate::config::AppConfig;
use crate::quarantine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

/// The folder inside the protected data folder that holds the copies.
pub const STORE_DIR_NAME: &str = "safety_copies";
/// Shown wherever safety copies are offered.
pub const WARNING: &str = "This is a small safety net, not a full backup.";
const COPY_EXT: &str = "copy";
const META_EXT: &str = "json";
const PART_EXT: &str = "part";
const MAX_DEPTH: usize = 32;
const MAX_META_BYTES: u64 = 64 * 1024;
const MAX_RESTORE_NAMES: usize = 100;
const MB: u64 = 1024 * 1024;
const GB: u64 = 1024 * MB;

static ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// How much may be copied. Every limit stops copying; none of them ever touches an original.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// A bigger file is skipped.
    pub max_file_bytes: u64,
    /// All copies together never grow past this.
    pub max_total_bytes: u64,
    /// Copying stops before the drive's free space would drop under this.
    pub min_free_bytes: u64,
    /// Copies kept per file; older ones are pruned.
    pub keep_versions: usize,
    /// Files and folders looked at in one run, so a huge folder cannot keep it busy for hours.
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 50 * MB,
            max_total_bytes: 2 * GB,
            min_free_bytes: 10 * GB,
            keep_versions: 5,
            max_entries: 20_000,
        }
    }
}

/// Why a run stopped early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// All copies together reached `Limits::max_total_bytes`.
    CapReached,
    /// The drive is nearly full, or its free space could not be read.
    LowDiskSpace,
    /// More than `Limits::max_entries` files and folders were looked at.
    TooManyFiles,
}

impl Stop {
    /// Plain words for the person.
    pub fn plain(self) -> &'static str {
        match self {
            Self::CapReached => "Safety copies are full. Older copies are still kept.",
            Self::LowDiskSpace => "Your drive is nearly full, so no more safety copies were made.",
            Self::TooManyFiles => "These folders have too many files. Only some were copied.",
        }
    }
}

/// What one run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub copied: usize,
    pub unchanged: usize,
    pub too_big: usize,
    pub links_skipped: usize,
    pub never_scan_skipped: usize,
    pub failed: usize,
    pub pruned: usize,
    pub stopped: Option<Stop>,
}

/// One saved version of one file, kept as `<id>.json` beside its `<id>.copy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedVersion {
    pub id: String,
    /// Where the file was when it was copied.
    pub original: String,
    pub size: u64,
    /// Milliseconds since 1970 of the original's last change, when known.
    #[serde(default)]
    pub modified_ms: Option<u64>,
    pub sha256: String,
    pub saved_at: DateTime<Utc>,
}

/// The newest saved state of one original.
struct Latest {
    size: u64,
    modified_ms: Option<u64>,
    sha256: String,
}

enum Saved {
    Copied(SavedVersion),
    Unchanged,
    TooBig,
    Link,
    Stopped(Stop),
}

/// The copies' folder inside the protected data folder.
pub fn store_dir(cfg: &AppConfig) -> PathBuf {
    cfg.base_dir.join(STORE_DIR_NAME)
}

/// Free bytes on the drive holding `path` (or its nearest existing parent).
pub fn free_space(path: &Path) -> Option<u64> {
    let existing = path.ancestors().find(|p| p.exists())?;
    space_of(existing)
}

#[cfg(windows)]
fn space_of(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut free, mut total) = (0u64, 0u64);
    let none = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated, the two out pointers are valid, the last may be null.
    let done = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, none) };
    (done != 0).then_some(free)
}

#[cfg(unix)]
fn space_of(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: an all-zero statvfs is a valid value to be filled in.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `name` is NUL-terminated and `stat` is a valid out pointer.
    if unsafe { libc::statvfs(name.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some(stat.f_bavail as u64 * stat.f_frsize as u64)
}

/// Copies what changed in `folders` into the protected data folder, skipping the never-scan
/// list, then prunes old copies.
pub fn save_changed(cfg: &AppConfig, folders: &[PathBuf], limits: &Limits) -> io::Result<Report> {
    let skip = |path: &Path| cfg.skipped.covers(path);
    save_changed_in(&store_dir(cfg), folders, limits, &skip, &free_space)
}

/// `save_changed` with the store, the never-scan check and the free-space reading given.
pub fn save_changed_in(
    store: &Path,
    folders: &[PathBuf],
    limits: &Limits,
    skip: &dyn Fn(&Path) -> bool,
    free: &dyn Fn(&Path) -> Option<u64>,
) -> io::Result<Report> {
    fs::create_dir_all(store)?;
    let versions = list_in(store)?;
    let mut used: u64 = versions.iter().map(|v| v.size).sum();
    let mut latest: HashMap<String, Latest> = HashMap::new();
    for v in versions {
        latest.insert(
            v.original,
            Latest {
                size: v.size,
                modified_ms: v.modified_ms,
                sha256: v.sha256,
            },
        );
    }
    let mut report = Report::default();
    let mut seen = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = folders.iter().map(|f| (f.clone(), 0)).collect();
    'walk: while let Some((dir, depth)) = stack.pop() {
        if dir.starts_with(store) {
            continue;
        }
        if skip(&dir) {
            report.never_scan_skipped += 1;
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            report.failed += 1;
            continue;
        };
        if meta.file_type().is_symlink() {
            report.links_skipped += 1;
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            report.failed += 1;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                report.failed += 1;
                continue;
            };
            seen += 1;
            if seen > limits.max_entries {
                report.stopped = Some(Stop::TooManyFiles);
                break 'walk;
            }
            let path = entry.path();
            if path.starts_with(store) {
                continue;
            }
            // Does not follow links, on Windows either (a junction reads as a link).
            let Ok(kind) = entry.file_type() else {
                report.failed += 1;
                continue;
            };
            if kind.is_symlink() {
                report.links_skipped += 1;
                continue;
            }
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            if skip(&path) {
                report.never_scan_skipped += 1;
                continue;
            }
            match save_one(store, &path, limits, used, free, &latest) {
                Ok(Saved::Copied(v)) => {
                    used = used.saturating_add(v.size);
                    report.copied += 1;
                    latest.insert(
                        v.original,
                        Latest {
                            size: v.size,
                            modified_ms: v.modified_ms,
                            sha256: v.sha256,
                        },
                    );
                }
                Ok(Saved::Unchanged) => report.unchanged += 1,
                Ok(Saved::TooBig) => report.too_big += 1,
                Ok(Saved::Link) => report.links_skipped += 1,
                Ok(Saved::Stopped(stop)) => {
                    report.stopped = Some(stop);
                    break 'walk;
                }
                Err(_) => report.failed += 1,
            }
        }
    }
    report.pruned = prune_in(store, limits.keep_versions)?;
    Ok(report)
}

fn modified_ms(meta: &fs::Metadata) -> Option<u64> {
    let since = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some(since.as_millis() as u64)
}

fn new_id() -> String {
    let n = ID_COUNTER.fetch_add(1, Ordering::Relaxed) % 1_000_000;
    format!(
        "{}-{:x}-{n:06}",
        Utc::now().format("%Y%m%d%H%M%S%6f"),
        std::process::id()
    )
}

fn save_one(
    store: &Path,
    path: &Path,
    limits: &Limits,
    used: u64,
    free: &dyn Fn(&Path) -> Option<u64>,
    latest: &HashMap<String, Latest>,
) -> io::Result<Saved> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(Saved::Link);
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let Some(original) = path.to_str() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a name that cannot be written down safely",
        ));
    };
    let size = meta.len();
    if size > limits.max_file_bytes {
        return Ok(Saved::TooBig);
    }
    let modified = modified_ms(&meta);
    let before = latest.get(original);
    if before.is_some_and(|b| b.size == size && modified.is_some() && b.modified_ms == modified) {
        return Ok(Saved::Unchanged);
    }
    if used.saturating_add(size) > limits.max_total_bytes {
        return Ok(Saved::Stopped(Stop::CapReached));
    }
    match free(store) {
        Some(bytes) if bytes >= size.saturating_add(limits.min_free_bytes) => {}
        _ => return Ok(Saved::Stopped(Stop::LowDiskSpace)),
    }
    let mut from = quarantine::open_nofollow(path)?;
    if !from.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let id = new_id();
    let part = store.join(format!("{id}.{PART_EXT}"));
    let copied = copy_hashed(&mut from, &part, limits.max_file_bytes);
    let (written, sha256) = match copied {
        Ok(done) => done,
        Err(e) => {
            let _ = fs::remove_file(&part);
            return Err(e);
        }
    };
    if before.is_some_and(|b| b.sha256 == sha256) {
        let _ = fs::remove_file(&part);
        return Ok(Saved::Unchanged);
    }
    if used.saturating_add(written) > limits.max_total_bytes {
        let _ = fs::remove_file(&part);
        return Ok(Saved::Stopped(Stop::CapReached));
    }
    let version = SavedVersion {
        id: id.clone(),
        original: original.to_string(),
        size: written,
        modified_ms: modified,
        sha256,
        saved_at: Utc::now(),
    };
    let copy = store.join(format!("{id}.{COPY_EXT}"));
    let meta_file = store.join(format!("{id}.{META_EXT}"));
    let stored = fs::rename(&part, &copy).and_then(|()| write_meta(&meta_file, &version));
    if let Err(e) = stored {
        let _ = fs::remove_file(&part);
        let _ = fs::remove_file(&copy);
        let _ = fs::remove_file(&meta_file);
        return Err(e);
    }
    Ok(Saved::Copied(version))
}

/// Copies at most `max` bytes into a new file at `to` (never an existing one), hashing as it goes.
fn copy_hashed(from: &mut File, to: &Path, max: u64) -> io::Result<(u64, String)> {
    let mut out = OpenOptions::new().write(true).create_new(true).open(to)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = from.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the file grew past the size limit while it was copied",
            ));
        }
        hasher.update(&buffer[..n]);
        out.write_all(&buffer[..n])?;
    }
    out.sync_all()?;
    Ok((total, quarantine::to_hex(&hasher.finalize())))
}

fn write_meta(path: &Path, version: &SavedVersion) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(version).map_err(io::Error::other)?;
    let mut out = OpenOptions::new().write(true).create_new(true).open(path)?;
    out.write_all(&bytes)?;
    out.sync_all()
}

fn read_meta(path: &Path) -> io::Result<SavedVersion> {
    let mut bytes = Vec::new();
    quarantine::open_nofollow(path)?
        .take(MAX_META_BYTES)
        .read_to_end(&mut bytes)?;
    serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "this saved copy is damaged"))
}

/// The saved versions in the protected data folder, oldest first.
pub fn list(cfg: &AppConfig) -> io::Result<Vec<SavedVersion>> {
    list_in(&store_dir(cfg))
}

/// The saved versions in `store`, oldest first. Damaged or foreign files are left out.
pub fn list_in(store: &Path) -> io::Result<Vec<SavedVersion>> {
    let entries = match fs::read_dir(store) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut versions = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(META_EXT) {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !quarantine::is_valid_id(id) {
            continue;
        }
        let Ok(version) = read_meta(&path) else {
            continue;
        };
        let copy = store.join(format!("{id}.{COPY_EXT}"));
        let is_copy = fs::symlink_metadata(&copy).is_ok_and(|m| m.is_file());
        if version.id == id && is_copy {
            versions.push(version);
        }
    }
    versions.sort_by(|a, b| (a.saved_at, &a.id).cmp(&(b.saved_at, &b.id)));
    Ok(versions)
}

/// Keeps the newest `keep` (at least one) versions of each file and removes the older ones.
/// Only files this module wrote are removed: `<id>.copy` and `<id>.json` of a listed version.
pub fn prune_in(store: &Path, keep: usize) -> io::Result<usize> {
    let keep = keep.max(1);
    let mut by_file: HashMap<String, Vec<SavedVersion>> = HashMap::new();
    for version in list_in(store)? {
        by_file
            .entry(version.original.clone())
            .or_default()
            .push(version);
    }
    let mut pruned = 0;
    for versions in by_file.values() {
        if versions.len() <= keep {
            continue;
        }
        for old in &versions[..versions.len() - keep] {
            fs::remove_file(store.join(format!("{}.{COPY_EXT}", old.id)))?;
            fs::remove_file(store.join(format!("{}.{META_EXT}", old.id)))?;
            pruned += 1;
        }
    }
    Ok(pruned)
}

/// `restore_in` for the protected data folder.
pub fn restore(cfg: &AppConfig, id: &str, confirmed: bool) -> io::Result<PathBuf> {
    restore_in(&store_dir(cfg), id, confirmed)
}

/// The name a restored copy gets next to the original.
fn restored_name(original: &Path, saved_at: DateTime<Utc>, n: usize) -> Option<String> {
    let stem = original.file_stem()?.to_str()?;
    let when = saved_at.format("%Y-%m-%d %H%M%S");
    let numbered = if n <= 1 {
        format!("{stem} (restored {when})")
    } else {
        format!("{stem} (restored {when} {n})")
    };
    Some(match original.extension().and_then(|e| e.to_str()) {
        Some(ext) => format!("{numbered}.{ext}"),
        None => numbered,
    })
}

/// Copies saved version `id` back next to its original under a new name and returns that path.
/// Needs `confirmed`; never overwrites a file (a taken name gets a number), never writes into a
/// linked folder, and refuses a saved copy that no longer matches what was saved.
pub fn restore_in(store: &Path, id: &str, confirmed: bool) -> io::Result<PathBuf> {
    if !confirmed {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "restoring needs your confirmation first",
        ));
    }
    if !quarantine::is_valid_id(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this is not a saved copy",
        ));
    }
    let version = read_meta(&store.join(format!("{id}.{META_EXT}")))?;
    if version.id != id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "this saved copy is damaged",
        ));
    }
    let original = Path::new(&version.original);
    let folder = original
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "this saved copy is damaged"))?;
    if !fs::symlink_metadata(folder)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the folder this file was in is gone",
        ));
    }
    for n in 1..=MAX_RESTORE_NAMES {
        let Some(name) = restored_name(original, version.saved_at, n) else {
            break;
        };
        let target = folder.join(name);
        let out = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(out) => out,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let done = copy_checked(store, &version, out);
        if let Err(e) = done {
            // Only the file this call just created.
            let _ = fs::remove_file(&target);
            return Err(e);
        }
        return Ok(target);
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "too many restored copies of this file already",
    ))
}

fn copy_checked(store: &Path, version: &SavedVersion, mut out: File) -> io::Result<()> {
    let mut from = quarantine::open_nofollow(&store.join(format!("{}.{COPY_EXT}", version.id)))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = from.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > version.size {
            break;
        }
        hasher.update(&buffer[..n]);
        out.write_all(&buffer[..n])?;
    }
    if total != version.size || quarantine::to_hex(&hasher.finalize()) != version.sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "this saved copy was changed after it was saved, so it was not restored",
        ));
    }
    out.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("thenex-safety-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let folder = root.join("Documents");
        let store = root.join("TheNex").join(STORE_DIR_NAME);
        fs::create_dir_all(&folder).unwrap();
        (root, folder, store)
    }

    fn plenty(_: &Path) -> Option<u64> {
        Some(u64::MAX)
    }

    fn never(_: &Path) -> bool {
        false
    }

    fn small() -> Limits {
        Limits {
            max_file_bytes: 1000,
            max_total_bytes: 10_000,
            min_free_bytes: 0,
            keep_versions: 3,
            max_entries: 1000,
        }
    }

    fn run(store: &Path, folder: &Path, limits: &Limits) -> Report {
        save_changed_in(store, &[folder.to_path_buf()], limits, &never, &plenty).unwrap()
    }

    #[test]
    fn copies_changed_files_within_the_cap_and_leaves_originals_alone() {
        let (root, folder, store) = setup("copy");
        fs::write(folder.join("essay.txt"), b"first draft").unwrap();
        fs::create_dir_all(folder.join("school")).unwrap();
        fs::write(folder.join("school").join("notes.md"), b"notes").unwrap();
        let first = run(&store, &folder, &small());
        assert_eq!(first.copied, 2);
        assert_eq!(first.stopped, None);
        let again = run(&store, &folder, &small());
        assert_eq!((again.copied, again.unchanged), (0, 2));
        fs::write(folder.join("essay.txt"), b"second, longer draft").unwrap();
        let changed = run(&store, &folder, &small());
        assert_eq!(changed.copied, 1);
        assert_eq!(list_in(&store).unwrap().len(), 3);
        assert_eq!(
            fs::read(folder.join("essay.txt")).unwrap(),
            b"second, longer draft"
        );
        assert_eq!(
            fs::read(folder.join("school").join("notes.md")).unwrap(),
            b"notes"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn stops_at_the_total_cap() {
        let (root, folder, store) = setup("cap");
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::write(folder.join(name), [b'x'; 100]).unwrap();
        }
        let limits = Limits {
            max_total_bytes: 150,
            ..small()
        };
        let report = run(&store, &folder, &limits);
        assert_eq!(report.copied, 1);
        assert_eq!(report.stopped, Some(Stop::CapReached));
        let used: u64 = list_in(&store).unwrap().iter().map(|v| v.size).sum();
        assert!(used <= 150);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn stops_when_the_drive_is_nearly_full_or_unreadable() {
        let (root, folder, store) = setup("free");
        fs::write(folder.join("a.txt"), [b'x'; 100]).unwrap();
        let limits = Limits {
            min_free_bytes: 1000,
            ..small()
        };
        let nearly_full = |_: &Path| Some(500u64);
        let report =
            save_changed_in(&store, &[folder.clone()], &limits, &never, &nearly_full).unwrap();
        assert_eq!(report.copied, 0);
        assert_eq!(report.stopped, Some(Stop::LowDiskSpace));
        let unknown = |_: &Path| -> Option<u64> { None };
        let report = save_changed_in(&store, &[folder.clone()], &limits, &never, &unknown).unwrap();
        assert_eq!(report.copied, 0);
        assert_eq!(report.stopped, Some(Stop::LowDiskSpace));
        assert!(list_in(&store).unwrap().is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_huge_file_is_skipped() {
        let (root, folder, store) = setup("huge");
        fs::write(folder.join("video.bin"), vec![0u8; 5000]).unwrap();
        fs::write(folder.join("small.txt"), b"ok").unwrap();
        let report = run(&store, &folder, &small());
        assert_eq!((report.copied, report.too_big), (1, 1));
        let saved = list_in(&store).unwrap();
        assert!(saved.iter().all(|v| !v.original.ends_with("video.bin")));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_huge_folder_stops_at_the_entry_limit() {
        let (root, folder, store) = setup("many");
        for n in 0..10 {
            fs::write(folder.join(format!("{n}.txt")), b"x").unwrap();
        }
        let limits = Limits {
            max_entries: 4,
            ..small()
        };
        let report = run(&store, &folder, &limits);
        assert_eq!(report.stopped, Some(Stop::TooManyFiles));
        assert!(report.copied <= 4);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn retention_prunes_only_the_nex_own_copies() {
        let (root, folder, store) = setup("prune");
        let file = folder.join("diary.txt");
        for n in 1..=5 {
            fs::write(&file, "x".repeat(n)).unwrap();
            run(&store, &folder, &small());
        }
        fs::write(store.join("notes.txt"), b"not ours").unwrap();
        fs::write(store.join("someone.json"), b"{not json").unwrap();
        fs::write(store.join("someone.copy"), b"not ours either").unwrap();
        let pruned = prune_in(&store, 2).unwrap();
        assert_eq!(pruned, 1);
        let left = list_in(&store).unwrap();
        assert_eq!(left.len(), 2);
        assert_eq!(left.last().unwrap().size, 5);
        assert!(store.join("notes.txt").exists());
        assert!(store.join("someone.json").exists());
        assert!(store.join("someone.copy").exists());
        assert_eq!(fs::read(&file).unwrap(), b"xxxxx");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn restore_needs_confirmation_and_never_overwrites() {
        let (root, folder, store) = setup("restore");
        let file = folder.join("essay.txt");
        fs::write(&file, b"the good version").unwrap();
        run(&store, &folder, &small());
        fs::write(&file, b"scrambled by ransomware!!").unwrap();
        let id = list_in(&store).unwrap()[0].id.clone();

        let refused = restore_in(&store, &id, false).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);

        let first = restore_in(&store, &id, true).unwrap();
        let second = restore_in(&store, &id, true).unwrap();
        assert_ne!(first, file);
        assert_ne!(second, file);
        assert_ne!(first, second);
        assert_eq!(first.parent().unwrap(), folder.as_path());
        assert_eq!(fs::read(&first).unwrap(), b"the good version");
        assert_eq!(fs::read(&second).unwrap(), b"the good version");
        assert_eq!(fs::read(&file).unwrap(), b"scrambled by ransomware!!");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_changed_or_damaged_copy_is_not_restored() {
        let (root, folder, store) = setup("tamper");
        let file = folder.join("a.txt");
        fs::write(&file, b"original").unwrap();
        run(&store, &folder, &small());
        let id = list_in(&store).unwrap()[0].id.clone();
        fs::write(store.join(format!("{id}.copy")), b"swapped!").unwrap();
        let err = restore_in(&store, &id, true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);

        fs::write(store.join(format!("{id}.json")), b"{broken").unwrap();
        assert!(restore_in(&store, &id, true).is_err());
        assert!(list_in(&store).unwrap().is_empty());
        for bad in ["", "../x", "..\\x", "a/b", "a b"] {
            assert!(restore_in(&store, bad, true).is_err());
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn the_never_scan_list_is_skipped() {
        let (root, folder, store) = setup("skip");
        let private = folder.join("private");
        fs::create_dir_all(&private).unwrap();
        fs::write(private.join("secret.txt"), b"s").unwrap();
        fs::write(folder.join("open.txt"), b"o").unwrap();
        let skip = |p: &Path| p.starts_with(&private);
        let report = save_changed_in(&store, &[folder.clone()], &small(), &skip, &plenty).unwrap();
        assert_eq!(report.copied, 1);
        assert!(report.never_scan_skipped >= 1);
        let saved = list_in(&store).unwrap();
        assert!(saved.iter().all(|v| !v.original.contains("secret")));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn the_store_itself_is_never_copied() {
        let (root, folder, _) = setup("self");
        let store = folder.join("TheNex").join(STORE_DIR_NAME);
        fs::write(folder.join("a.txt"), b"a").unwrap();
        run(&store, &folder, &small());
        let report = run(&store, &folder, &small());
        assert_eq!((report.copied, report.unchanged), (0, 1));
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    fn link(target: &Path, link: &Path, _folder: bool) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    #[cfg(windows)]
    fn link(target: &Path, link: &Path, folder: bool) -> bool {
        if folder {
            std::os::windows::fs::symlink_dir(target, link).is_ok()
        } else {
            std::os::windows::fs::symlink_file(target, link).is_ok()
        }
    }

    #[test]
    fn links_are_not_followed() {
        let (root, folder, store) = setup("links");
        let outside = root.join("elsewhere");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("other.txt"), b"not chosen").unwrap();
        fs::write(folder.join("real.txt"), b"chosen").unwrap();
        let file_link = link(&outside.join("other.txt"), &folder.join("link.txt"), false);
        let dir_link = link(&outside, &folder.join("linked-folder"), true);
        if !file_link && !dir_link {
            // This runner may not create links (Windows without the right); nothing to check.
            let _ = fs::remove_dir_all(root);
            return;
        }
        let report = run(&store, &folder, &small());
        assert_eq!(report.copied, 1);
        assert!(report.links_skipped >= 1);
        let saved = list_in(&store).unwrap();
        assert!(saved.iter().all(|v| v.original.ends_with("real.txt")));
        // A chosen folder that is itself a link is refused too.
        if dir_link {
            let linked = folder.join("linked-folder");
            let report = save_changed_in(&store, &[linked], &small(), &never, &plenty).unwrap();
            assert_eq!(report.copied, 0);
            assert_eq!(report.links_skipped, 1);
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn restore_names_keep_the_extension() {
        let when = DateTime::parse_from_rfc3339("2026-12-01T10:20:30Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            restored_name(Path::new("/x/essay.txt"), when, 1).unwrap(),
            "essay (restored 2026-12-01 102030).txt"
        );
        assert_eq!(
            restored_name(Path::new("/x/essay.txt"), when, 2).unwrap(),
            "essay (restored 2026-12-01 102030 2).txt"
        );
        assert_eq!(
            restored_name(Path::new("/x/Makefile"), when, 1).unwrap(),
            "Makefile (restored 2026-12-01 102030)"
        );
    }
}
