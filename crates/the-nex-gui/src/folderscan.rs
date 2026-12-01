//! sprint F9: "Scan a folder or drive".
//!
//! The page sends the path the person typed. It is checked here first
//! (`the_nex_core::custom_scan::validate`: a full path, there, a folder or drive, not on the
//! never-scan list) and then scanned by the bundled engine (`the-nex --scan-folder`) in a child
//! process with the person's own rights. Never by the background service: a typed path can only
//! reach folders the person can already open. Report only: nothing is moved or deleted. Progress
//! and the result come back as events; Stop ends the child.

use serde::Serialize;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use tauri::{Emitter, Window};
use the_nex_core::custom_scan::{self, CustomScanReport, Line};
use the_nex_core::platform;

pub const PROGRESS_EVENT: &str = "folderscan://progress";
pub const RESULT_EVENT: &str = "folderscan://result";
/// Progress lines are small and the report lists at most 200 findings.
const MAX_OUTPUT: u64 = 64 * 1024 * 1024;

/// The running scan, if any: one at a time.
static RUNNING: Mutex<Option<Child>> = Mutex::new(None);
/// The person pressed Stop.
static STOPPED: AtomicBool = AtomicBool::new(false);

fn running() -> MutexGuard<'static, Option<Child>> {
    RUNNING.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Serialize, Clone)]
struct Outcome {
    report: Option<CustomScanReport>,
    /// Stopped by the person.
    stopped: bool,
    /// Plain words when there is no report.
    error: Option<String>,
}

/// Reads the engine's JSON lines: progress goes to the page as it comes, the last line is the
/// report. Anything else is ignored.
fn follow(window: &Window, stdout: impl Read) -> Outcome {
    let mut reader = BufReader::new(stdout.take(MAX_OUTPUT));
    let mut line = String::new();
    let mut report = None;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        match serde_json::from_str::<Line>(line.trim_end()) {
            Ok(Line::Progress(progress)) => {
                let _ = window.emit(PROGRESS_EVENT, progress);
            }
            Ok(Line::Done(done)) => report = Some(*done),
            Ok(Line::Refused { reason }) => {
                return Outcome {
                    report: None,
                    stopped: false,
                    error: Some(reason),
                }
            }
            Err(_) => {}
        }
    }
    let stopped = STOPPED.load(Ordering::SeqCst);
    let error = (report.is_none() && !stopped)
        .then(|| "The scan could not finish, so there is no result.".to_string());
    Outcome {
        report,
        stopped,
        error,
    }
}

/// Starts a report-only scan of the folder the person typed. Ok(the folder as shown) when it
/// started, Err(plain reason) when it did not.
#[tauri::command]
pub fn folder_scan_start(window: Window, path: String) -> Result<String, String> {
    let cfg = crate::config();
    let target =
        custom_scan::validate(&cfg, Path::new(&path)).map_err(|r| r.message().to_string())?;
    let mut slot = running();
    if slot.is_some() {
        return Err("A folder scan is already running.".to_string());
    }
    let engine = platform::sibling_executable(platform::DAEMON_EXE_STEM);
    if !engine.is_file() {
        return Err(
            "The Nex's protection engine was not found next to the app, so nothing was scanned."
                .to_string(),
        );
    }
    let mut command = Command::new(&engine);
    command
        .arg("--scan-folder")
        .arg(&target.root)
        // The app's own data folder, never one named by a THENEX_DATA_DIR it inherited.
        .env(the_nex_core::config::DATA_DIR_ENV, &cfg.base_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flash
    }
    let not_started =
        || "The Nex's protection engine could not be started, so nothing was scanned.".to_string();
    let mut child = command.spawn().map_err(|_| not_started())?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(not_started());
    };
    STOPPED.store(false, Ordering::SeqCst);
    *slot = Some(child);
    drop(slot);
    std::thread::spawn(move || {
        let outcome = follow(&window, stdout);
        let finished = running().take();
        if let Some(mut child) = finished {
            let _ = child.wait();
        }
        let _ = window.emit(RESULT_EVENT, outcome);
    });
    Ok(the_nex_core::check_file::clean_display_name(
        &target.root.display().to_string(),
    ))
}

/// Stops the running folder scan; false when none was running. Nothing was changed by it.
#[tauri::command]
pub fn folder_scan_cancel() -> bool {
    let mut slot = running();
    match slot.as_mut() {
        Some(child) => {
            STOPPED.store(true, Ordering::SeqCst);
            let _ = child.kill();
            true
        }
        None => false,
    }
}
