//! Attachment folders (sprint F17): the folders where mail apps keep attachments they have saved or
//! opened. When the owner switches this on, those folders are added to the live watch, so every
//! file a mail app writes there is judged by the same checks as any other watched file (and, once
//! they land, by the script and document checks of F11 and F12, which `engine.rs` calls for every
//! judged file).
//!
//! This is not email scanning: The Nex never reads mail, a mailbox or a mail server. It only looks
//! at files a mail app has already written to disk. Off by default; when on, it only reports:
//! nothing found in these folders is moved, stopped or deleted. The never-scan list is respected,
//! and trusted work folders keep their rule (reported, never acted on) because every file still
//! goes through the engine's usual checks.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use notify::{RecommendedWatcher, Watcher};

use crate::config::{AppConfig, Engine};
use crate::platform;

/// The plain name and line shown in Settings (never "email scanning": it does not read mail).
pub const LABEL: &str = "Attachment folders: checks attachments after your mail app saves them";

/// Which list of known folders applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailPlatform {
    Windows,
    Mac,
}

impl MailPlatform {
    pub fn current() -> Self {
        if cfg!(windows) {
            MailPlatform::Windows
        } else {
            MailPlatform::Mac
        }
    }
}

/// One known place where a mail app keeps attachments, relative to a user's home folder.
#[derive(Debug)]
pub struct Location {
    /// Plain words for the Advanced view and the logs.
    pub app: &'static str,
    /// Folder names below the home folder.
    pub rel: &'static [&'static str],
    /// True when the live watcher already covers it (Downloads, the temporary folder): listed so
    /// the owner sees it, never added twice.
    pub already_watched: bool,
}

/// Windows. Outlook keeps a temporary copy of every attachment it opens under INetCache
/// (Content.Outlook); older Windows used "Temporary Internet Files". The Windows Mail app keeps
/// attachments in its package folder. Thunderbird opens attachments from the temporary folder or
/// Downloads, depending on its version and settings; both are already watched on Windows.
const WINDOWS: &[Location] = &[
    Location {
        app: "Outlook: copies of attachments you open",
        rel: &[
            "AppData",
            "Local",
            "Microsoft",
            "Windows",
            "INetCache",
            "Content.Outlook",
        ],
        already_watched: false,
    },
    Location {
        app: "Outlook on older Windows: copies of attachments you open",
        rel: &[
            "AppData",
            "Local",
            "Microsoft",
            "Windows",
            "Temporary Internet Files",
            "Content.Outlook",
        ],
        already_watched: false,
    },
    Location {
        app: "Windows Mail: saved attachments",
        rel: &[
            "AppData",
            "Local",
            "Packages",
            "microsoft.windowscommunicationsapps_8wekyb3d8bbwe",
            "LocalState",
            "Files",
        ],
        already_watched: false,
    },
    Location {
        app: "Thunderbird and others: your temporary folder",
        rel: &["AppData", "Local", "Temp"],
        already_watched: true,
    },
    Location {
        app: "Downloads: where most mail apps and browsers save attachments",
        rel: &["Downloads"],
        already_watched: true,
    },
];

/// macOS. Apple Mail keeps attachments it opens or saves in "Mail Downloads" inside its container.
/// Outlook for Mac uses an "Outlook Temp" folder (inside its container on current versions, in the
/// home Caches folder on Outlook 2011).
const MAC: &[Location] = &[
    Location {
        app: "Apple Mail: attachments you open or save",
        rel: &[
            "Library",
            "Containers",
            "com.apple.mail",
            "Data",
            "Library",
            "Mail Downloads",
        ],
        already_watched: false,
    },
    Location {
        app: "Outlook for Mac: copies of attachments you open",
        rel: &[
            "Library",
            "Containers",
            "com.microsoft.Outlook",
            "Data",
            "Library",
            "Caches",
            "TemporaryItems",
            "Outlook Temp",
        ],
        already_watched: false,
    },
    Location {
        app: "Outlook 2011 for Mac: copies of attachments you open",
        rel: &["Library", "Caches", "TemporaryItems", "Outlook Temp"],
        already_watched: false,
    },
    Location {
        app: "Downloads: where most mail apps and browsers save attachments",
        rel: &["Downloads"],
        already_watched: true,
    },
];

/// Every known location for `platform`, existing or not.
pub fn locations(os: MailPlatform) -> &'static [Location] {
    match os {
        MailPlatform::Windows => WINDOWS,
        MailPlatform::Mac => MAC,
    }
}

fn join_rel(home: &Path, rel: &[&str]) -> PathBuf {
    rel.iter()
        .fold(home.to_path_buf(), |path, part| path.join(part))
}

/// A real folder: not a file, not missing, and not a link (a link could lead the watch anywhere).
fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}

/// The known locations under `home` that exist as real folders.
pub fn existing_locations(os: MailPlatform, home: &Path) -> Vec<(&'static Location, PathBuf)> {
    locations(os)
        .iter()
        .map(|loc| (loc, join_rel(home, loc.rel)))
        .filter(|(_, path)| is_real_dir(path))
        .collect()
}

/// The folders this feature adds for `homes`: existing, not already watched, not on the never-scan
/// list. Empty while the switch is off.
pub fn dirs_for(cfg: &AppConfig, os: MailPlatform, homes: &[PathBuf]) -> Vec<PathBuf> {
    if !cfg.engine_enabled(Engine::Attachments) {
        return Vec::new();
    }
    cfg.skipped.refresh();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for home in homes {
        for (loc, path) in existing_locations(os, home) {
            if loc.already_watched || cfg.is_skipped(&path) {
                continue;
            }
            if !dirs
                .iter()
                .any(|d| platform::path_key(d) == platform::path_key(&path))
            {
                dirs.push(path);
            }
        }
    }
    dirs
}

/// The folders to add on this computer, for every real user. Empty while the switch is off, and
/// when the engine watches one chosen folder only (`--watch-dir`).
pub fn extra_watch_dirs(cfg: &AppConfig) -> Vec<PathBuf> {
    if cfg.watch_dir.is_some() || !cfg.engine_enabled(Engine::Attachments) {
        return Vec::new();
    }
    dirs_for(cfg, MailPlatform::current(), &platform::user_home_dirs())
}

/// The hook in `engine::watch_plan`: adds each attachment folder (watched with its subfolders)
/// unless a watched folder already covers it.
pub fn add_to_watch_plan(cfg: &AppConfig, plan: &mut Vec<(PathBuf, bool)>) {
    add_dirs(plan, extra_watch_dirs(cfg));
}

fn add_dirs(plan: &mut Vec<(PathBuf, bool)>, dirs: Vec<PathBuf>) {
    for dir in dirs {
        let covered = plan.iter().any(|(watched, recursive)| {
            platform::path_key(watched) == platform::path_key(&dir)
                || (*recursive && platform::path_is_within(&dir, watched))
        });
        if !covered {
            plan.push((dir, true));
        }
    }
}

/// The hook in `engine::refresh_watches`: once the switch is off, the attachment folders this
/// feature added stop being watched at the next rediscovery, instead of staying watched until the
/// service restarts. With one chosen folder (`--watch-dir`) this feature adds nothing, so nothing is
/// taken away either: the chosen folder stays watched even when it is itself a mail folder.
pub fn unwatch_when_off(
    cfg: &AppConfig,
    watcher: &mut RecommendedWatcher,
    watched: &mut HashMap<String, PathBuf>,
) {
    if cfg.watch_dir.is_some() || cfg.engine_enabled(Engine::Attachments) {
        return;
    }
    let os = MailPlatform::current();
    watched.retain(|_, dir| {
        if is_location_root(os, dir) {
            let _ = watcher.unwatch(dir);
            false
        } else {
            true
        }
    });
}

/// True when `dir` is itself one of the mail-only locations of `os` (not a folder inside one).
fn is_location_root(os: MailPlatform, dir: &Path) -> bool {
    let key = text_key(dir);
    let key = key.trim_end_matches('/');
    locations(os)
        .iter()
        .filter(|loc| !loc.already_watched)
        .any(|loc| key.ends_with(&format!("/{}", loc.rel.join("/").to_lowercase())))
}

/// Lower-case, forward slashes: compared by text only, so it costs no disk access per file.
fn text_key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

/// True when the text of `path` names one of the mail-only locations of `os` anywhere in it (not
/// Downloads or the temporary folder). Text only, so it is a cheap first filter and never enough on
/// its own: anyone can make folders with these names inside Downloads or the temporary folder.
/// `judging_config_for` also checks the real folders under each user's home.
pub fn in_attachment_folder_for(os: MailPlatform, path: &Path) -> bool {
    let key = text_key(path);
    locations(os)
        .iter()
        .filter(|loc| !loc.already_watched)
        .any(|loc| {
            let needle = format!("/{}/", loc.rel.join("/").to_lowercase());
            key.contains(&needle)
        })
}

/// The real mail-only folders of `os` under each of `homes` (existing or not). Downloads and the
/// temporary folder are not among them.
fn attachment_roots(os: MailPlatform, homes: &[PathBuf]) -> Vec<PathBuf> {
    homes
        .iter()
        .flat_map(|home| {
            locations(os)
                .iter()
                .filter(|loc| !loc.already_watched)
                .map(move |loc| join_rel(home, loc.rel))
        })
        .collect()
}

/// The folders the live watch covers without this feature, with their usual actions: the chosen
/// folder (`--watch-dir`), or Downloads, Desktop and the temporary folders that are not on the
/// never-scan list (as `engine::watch_plan` builds them).
/// For the lead: when F8 (whole-computer watching) merges, add its watch roots here, so this feature
/// never lowers the protection F8 gives in these folders.
fn other_watched_dirs(cfg: &AppConfig) -> Vec<PathBuf> {
    if let Some(dir) = &cfg.watch_dir {
        return vec![dir.clone()];
    }
    platform::discover_watched_dirs()
        .into_iter()
        .filter(|dir| !cfg.is_skipped(dir))
        .collect()
}

/// Look-only only for a file that this feature alone brings into view: the dry run is off, the
/// switch is on, the path text names a mail folder (cheap, no disk access), the path is really
/// inside a mail-only folder under one of `homes` (a path with ".." never is), and no other watched
/// folder covers it. `homes` and `other_watches` are only asked for once the text test has matched.
fn judging_config_with<'a>(
    cfg: &'a AppConfig,
    os: MailPlatform,
    path: &Path,
    homes: impl FnOnce() -> Vec<PathBuf>,
    other_watches: impl FnOnce() -> Vec<PathBuf>,
) -> Cow<'a, AppConfig> {
    if cfg.is_dry_run()
        || !cfg.engine_enabled(Engine::Attachments)
        || !in_attachment_folder_for(os, path)
    {
        return Cow::Borrowed(cfg);
    }
    let in_real_mail_folder = attachment_roots(os, &homes())
        .iter()
        .any(|root| platform::path_is_within(path, root));
    if !in_real_mail_folder
        || other_watches()
            .iter()
            .any(|dir| platform::path_is_within(path, dir))
    {
        return Cow::Borrowed(cfg);
    }
    Cow::Owned(AppConfig {
        dry_run: true,
        ..cfg.clone()
    })
}

/// Look-only for a file inside a real mail-only folder under one of `homes`, never for a folder
/// with the same names anywhere else (such as inside Downloads or the temporary folder). Tests pass
/// their own `homes`; other watched folders are not considered here (see `judging_config`).
pub fn judging_config_for<'a>(
    cfg: &'a AppConfig,
    os: MailPlatform,
    homes: &[PathBuf],
    path: &Path,
) -> Cow<'a, AppConfig> {
    judging_config_with(cfg, os, path, || homes.to_vec(), Vec::new)
}

/// The hook at the start of `engine::scan_path`: while the switch is on, a file inside a real
/// mail-only attachment folder of a user on this computer, which no other watched folder covers, is
/// judged in look-only mode (reported, never moved). Everything else is judged with `cfg` unchanged.
pub fn judging_config<'a>(cfg: &'a AppConfig, path: &Path) -> Cow<'a, AppConfig> {
    judging_config_with(
        cfg,
        MailPlatform::current(),
        path,
        platform::user_home_dirs,
        || other_watched_dirs(cfg),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("thenex-f17-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cfg_in(root: &Path, on: bool) -> AppConfig {
        let cfg = AppConfig::for_base_dir(&root.join("base"));
        let mut toggles = cfg.toggles.snapshot();
        toggles.set(Engine::Attachments, on);
        cfg.toggles.apply(toggles);
        cfg
    }

    fn make(home: &Path, rel: &[&str]) -> PathBuf {
        let dir = join_rel(home, rel);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const OUTLOOK: &[&str] = &[
        "AppData",
        "Local",
        "Microsoft",
        "Windows",
        "INetCache",
        "Content.Outlook",
    ];
    const APPLE_MAIL: &[&str] = &[
        "Library",
        "Containers",
        "com.apple.mail",
        "Data",
        "Library",
        "Mail Downloads",
    ];

    #[test]
    fn the_label_says_what_it_does_and_never_claims_email_scanning() {
        assert_eq!(
            LABEL,
            "Attachment folders: checks attachments after your mail app saves them"
        );
        let lower = LABEL.to_lowercase();
        assert!(!lower.contains("email scanning") && !lower.contains("scans email"));
        assert!(!lower.contains("scans your mail") && !lower.contains("reads"));
    }

    #[test]
    fn the_switch_is_off_by_default_and_old_settings_still_load() {
        assert!(!crate::config::RuntimeToggles::default().attachments_enabled);
        let old: crate::config::RuntimeToggles =
            serde_json::from_str(r#"{"zip_bomb_enabled":true}"#).unwrap();
        assert!(!old.attachments_enabled);
        assert_eq!(Engine::parse("attachments"), Some(Engine::Attachments));
        assert_eq!(Engine::Attachments.key(), "attachments");
    }

    #[test]
    fn only_folders_that_exist_in_a_home_are_listed() {
        let home = temp_home("list");
        let outlook = make(&home, OUTLOOK);
        let downloads = make(&home, &["Downloads"]);
        let apple = make(&home, APPLE_MAIL);

        let win: Vec<PathBuf> = existing_locations(MailPlatform::Windows, &home)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert_eq!(win, vec![outlook.clone(), downloads.clone()]);
        let mac: Vec<PathBuf> = existing_locations(MailPlatform::Mac, &home)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert_eq!(mac, vec![apple.clone(), downloads.clone()]);

        // An empty home lists nothing at all.
        let empty = temp_home("empty");
        assert!(existing_locations(MailPlatform::Windows, &empty).is_empty());
        assert!(existing_locations(MailPlatform::Mac, &empty).is_empty());
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&empty);
    }

    #[test]
    fn nothing_is_added_while_the_switch_is_off() {
        let root = temp_home("off");
        let home = root.join("home");
        make(&home, OUTLOOK);
        make(&home, APPLE_MAIL);
        let cfg = cfg_in(&root, false);
        for os in [MailPlatform::Windows, MailPlatform::Mac] {
            assert!(dirs_for(&cfg, os, std::slice::from_ref(&home)).is_empty());
        }
        assert!(extra_watch_dirs(&cfg).is_empty());
        let mut plan = vec![(home.join("Downloads"), true)];
        add_to_watch_plan(&cfg, &mut plan);
        assert_eq!(plan.len(), 1, "the watch plan is unchanged");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn when_on_only_mail_folders_are_added_and_downloads_is_not_added_twice() {
        let root = temp_home("on");
        let home = root.join("home");
        let outlook = make(&home, OUTLOOK);
        let downloads = make(&home, &["Downloads"]);
        let apple = make(&home, APPLE_MAIL);
        let cfg = cfg_in(&root, true);
        let homes = vec![home.clone(), home.clone()];
        assert_eq!(
            dirs_for(&cfg, MailPlatform::Windows, &homes),
            vec![outlook.clone()]
        );
        assert_eq!(dirs_for(&cfg, MailPlatform::Mac, &homes), vec![apple]);

        let mut plan = vec![(downloads.clone(), true)];
        add_dirs(&mut plan, vec![outlook.clone(), outlook.clone()]);
        assert_eq!(plan, vec![(downloads, true), (outlook.clone(), true)]);
        // A folder already covered by a watched parent is not added again.
        let mut covered = vec![(home.clone(), true)];
        add_dirs(&mut covered, vec![outlook]);
        assert_eq!(covered.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_on_the_never_scan_list_is_not_added() {
        let root = crate::skiplist::tests::listable("attachments");
        let home = root.join("home");
        let outlook = make(&home, OUTLOOK);
        let apple = make(&home, APPLE_MAIL);
        let cfg = cfg_in(&root, true);
        cfg.ensure_dirs().unwrap();
        assert!(crate::skiplist::add(&cfg, &outlook, true).unwrap());
        assert!(crate::skiplist::add(&cfg, &apple, true).unwrap());
        for os in [MailPlatform::Windows, MailPlatform::Mac] {
            assert!(dirs_for(&cfg, os, std::slice::from_ref(&home)).is_empty());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_where_a_folder_should_be_is_not_added() {
        let root = temp_home("file");
        let home = root.join("home");
        let outlook = join_rel(&home, OUTLOOK);
        fs::create_dir_all(outlook.parent().unwrap()).unwrap();
        fs::write(&outlook, b"not a folder").unwrap();
        let cfg = cfg_in(&root, true);
        assert!(dirs_for(&cfg, MailPlatform::Windows, &[home]).is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_where_a_folder_should_be_is_not_added() {
        let root = temp_home("link");
        let home = root.join("home");
        let elsewhere = root.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let apple = join_rel(&home, APPLE_MAIL);
        fs::create_dir_all(apple.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &apple).unwrap();
        let cfg = cfg_in(&root, true);
        assert!(dirs_for(&cfg, MailPlatform::Mac, &[home]).is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn files_in_mail_folders_are_recognised_by_their_path() {
        let win = Path::new(
            r"C:\Users\Sam\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\invoice.js",
        );
        assert!(in_attachment_folder_for(MailPlatform::Windows, win));
        let upper = Path::new(
            r"C:\USERS\SAM\APPDATA\LOCAL\MICROSOFT\WINDOWS\INETCACHE\CONTENT.OUTLOOK\X\a.docm",
        );
        assert!(in_attachment_folder_for(MailPlatform::Windows, upper));
        let mac = Path::new(
            "/Users/sam/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/1A2B/notes.pdf",
        );
        assert!(in_attachment_folder_for(MailPlatform::Mac, mac));
        // Downloads and ordinary folders keep their usual rules.
        for clean in [
            Path::new(r"C:\Users\Sam\Downloads\invoice.js"),
            Path::new(r"C:\Users\Sam\Documents\Content.Outlook.txt"),
            Path::new(""),
        ] {
            assert!(!in_attachment_folder_for(MailPlatform::Windows, clean));
        }
        assert!(!in_attachment_folder_for(
            MailPlatform::Mac,
            Path::new("/Users/sam/Downloads/notes.pdf")
        ));
        // A very long path is answered quickly and correctly.
        let long = format!("C:/{}x.js", "deep/".repeat(20_000));
        let started = Instant::now();
        assert!(!in_attachment_folder_for(
            MailPlatform::Windows,
            Path::new(&long)
        ));
        assert!(started.elapsed().as_secs() < 5);
    }

    #[test]
    fn switching_off_stops_watching_the_attachment_folders() {
        let root = temp_home("unwatch");
        let rel = match MailPlatform::current() {
            MailPlatform::Windows => OUTLOOK,
            MailPlatform::Mac => APPLE_MAIL,
        };
        let mail = make(&root.join("home"), rel);
        let other = make(&root, &["Downloads"]);
        let mut watcher =
            notify::recommended_watcher(|_: notify::Result<notify::Event>| {}).unwrap();
        let mut watched = HashMap::new();
        for dir in [&mail, &other] {
            watcher
                .watch(dir, notify::RecursiveMode::Recursive)
                .unwrap();
            watched.insert(platform::path_key(dir), dir.clone());
        }
        let on = cfg_in(&root, true);
        unwatch_when_off(&on, &mut watcher, &mut watched);
        assert_eq!(watched.len(), 2, "kept while the switch is on");
        // One chosen folder (`--watch-dir`) that is itself a mail folder is never unwatched.
        let mut chosen = cfg_in(&root, false);
        chosen.watch_dir = Some(mail.clone());
        unwatch_when_off(&chosen, &mut watcher, &mut watched);
        assert_eq!(watched.len(), 2, "the chosen folder stays watched");
        let off = cfg_in(&root, false);
        unwatch_when_off(&off, &mut watcher, &mut watched);
        assert_eq!(watched.into_values().collect::<Vec<_>>(), vec![other]);
        assert!(is_location_root(
            MailPlatform::Windows,
            Path::new(r"C:\Users\Sam\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\")
        ));
        assert!(!is_location_root(
            MailPlatform::Windows,
            Path::new(
                r"C:\Users\Sam\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12"
            )
        ));
        drop(watcher);
        let _ = fs::remove_dir_all(&root);
    }

    /// A plainly spelled stand-in home folder: the judging tests compare path text only, so it
    /// does not need to exist (a temporary folder may be spelled with a short name on Windows).
    fn plain_home(name: &str) -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\Users").join(name)
        } else {
            PathBuf::from("/Users").join(name)
        }
    }

    fn mail_rels() -> [(MailPlatform, &'static [&'static str]); 2] {
        [
            (MailPlatform::Windows, OUTLOOK),
            (MailPlatform::Mac, APPLE_MAIL),
        ]
    }

    #[test]
    fn files_in_mail_folders_are_only_reported_while_the_switch_is_on() {
        let root = temp_home("judge");
        let home = plain_home("sam");
        let homes = vec![home.clone()];
        let on = cfg_in(&root, true);
        let off = cfg_in(&root, false);
        assert!(!on.is_dry_run());
        for (os, rel) in mail_rels() {
            // Clean example: a file in the real mail folder is only reported.
            let inside = join_rel(&home, rel).join("a.js");
            let judged = judging_config_for(&on, os, &homes, &inside);
            assert!(
                matches!(judged, Cow::Owned(_)) && judged.is_dry_run(),
                "{os:?}"
            );
            // Downloads keeps its usual rules.
            let outside = home.join("Downloads").join("a.js");
            let judged = judging_config_for(&on, os, &homes, &outside);
            assert!(matches!(judged, Cow::Borrowed(_)) && !judged.is_dry_run());
            // Switch off: unchanged.
            let judged = judging_config_for(&off, os, &homes, &inside);
            assert!(matches!(judged, Cow::Borrowed(_)) && !judged.is_dry_run());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_mail_folder_name_made_inside_downloads_or_temp_is_not_trusted() {
        let root = temp_home("lookalike");
        let home = plain_home("sam");
        let homes = vec![home.clone()];
        let on = cfg_in(&root, true);
        for (os, rel) in mail_rels() {
            // Bad example: a program makes the mail folder names inside Downloads or Temp.
            for base in [
                home.join("Downloads").join("x"),
                join_rel(&home, &["AppData", "Local", "Temp", "x"]),
            ] {
                let fake = join_rel(&base, rel).join("payload.exe");
                assert!(
                    in_attachment_folder_for(os, &fake),
                    "the text filter matches"
                );
                let judged = judging_config_for(&on, os, &homes, &fake);
                assert!(matches!(judged, Cow::Borrowed(_)), "{os:?} {fake:?}");
                assert!(!judged.is_dry_run(), "usual actions are kept");
            }
            // Same names, wrong home: another user's look-alike tree that is not a real home.
            let other = plain_home("elsewhere").join("deep");
            let wrong = join_rel(&other, rel).join("a.js");
            let judged = judging_config_for(&on, os, &homes, &wrong);
            assert!(matches!(judged, Cow::Borrowed(_)) && !judged.is_dry_run());
            // Malformed: ".." that leads out of the mail folder is never look-only.
            let escape = join_rel(&home, rel)
                .join("..")
                .join("..")
                .join("payload.exe");
            assert!(matches!(
                judging_config_for(&on, os, &homes, &escape),
                Cow::Borrowed(_)
            ));
            // No homes at all: nothing is look-only.
            let inside = join_rel(&home, rel).join("a.js");
            assert!(matches!(
                judging_config_for(&on, os, &[], &inside),
                Cow::Borrowed(_)
            ));
        }
        // The real hook: a look-alike tree under this computer's temporary folder is not a real
        // user's mail folder, so it keeps the usual rules.
        let rel = match MailPlatform::current() {
            MailPlatform::Windows => OUTLOOK,
            MailPlatform::Mac => APPLE_MAIL,
        };
        let fake = join_rel(&root.join("x"), rel).join("payload.exe");
        let judged = judging_config(&on, &fake);
        assert!(matches!(judged, Cow::Borrowed(_)) && !judged.is_dry_run());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_mail_folder_another_watch_already_covers_keeps_its_usual_rules() {
        let root = temp_home("covered");
        let home = plain_home("sam");
        let on = cfg_in(&root, true);
        for (os, rel) in mail_rels() {
            let inside = join_rel(&home, rel).join("a.js");
            let homes = || vec![home.clone()];
            let judged = judging_config_with(&on, os, &inside, homes, || vec![home.clone()]);
            assert!(matches!(judged, Cow::Borrowed(_)) && !judged.is_dry_run());
            let elsewhere = || vec![home.join("Downloads")];
            let judged = judging_config_with(&on, os, &inside, homes, elsewhere);
            assert!(judged.is_dry_run(), "only folders this feature alone adds");
        }
        // With one chosen folder, that folder is the other watch.
        let mut chosen = cfg_in(&root, true);
        chosen.watch_dir = Some(home.clone());
        assert_eq!(other_watched_dirs(&chosen), vec![home.clone()]);
        // A very long look-alike path is answered quickly and keeps the usual rules.
        let (os, rel) = mail_rels()[0];
        let long = join_rel(&home.join("deep/".repeat(20_000)), rel).join("x.js");
        let started = Instant::now();
        let homes = vec![home.clone()];
        assert!(matches!(
            judging_config_for(&on, os, &homes, &long),
            Cow::Borrowed(_)
        ));
        assert!(started.elapsed().as_secs() < 5);
        let _ = fs::remove_dir_all(&root);
    }
}
