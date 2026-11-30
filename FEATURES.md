# The Nex: every feature, with an honest status

Inventory of `main` at 6268981 (branch `upgrade/real-antivirus`, round 2, 2026-11-30), from the code.

**Status words.** Nothing of The Nex could be run on the machine this list was made on (Smart App
Control blocks locally built programs, and The Nex installed there was deliberately left alone), so
no line says "works here". Instead:

- **CI**: built and exercised by GitHub's Windows and macOS runners: unit tests, the 14 live checks
  of `scripts/verify_thenex.py`, the installer install/uninstall smoke test, the AI false-alarm gate.
  `main` 6268981 passed all of them on both systems.
- **PC (round 1)**: also run by a person on a real Windows PC in round 1 (see UPGRADE_LOG.md).
- **Code only**: read in the code; no run of it that this list can point to.
- **Partly**, **Broken**, **Hidden** (in code, not reachable from the app), **Missing** (a normal
  antivirus feature that is not there), **mac only** / **Windows only**.

## 1. Protection engines

| Feature | What it does | Acts? | Status | Evidence |
|---|---|---|---|---|
| Known-malware list (`known_bad`) | SHA-256 of every new file and new program against a shipped list | quarantine / stop + quarantine | **Idle: no list ships** | `known_bad.rs`; live check 6 with a test list (CI) |
| Zip-bomb check (`zip_bomb`) | reads an archive's directory without unpacking: ratio, size, nesting, overlaps, header mismatch | quarantine | CI, PC (round 1) | `zip_bomb.rs`; live checks 2–5 |
| Binary AI (`bin_ai`) | ONNX model (5 small networks, 14 features) scores unsigned programs and libraries (anything starting with MZ or Mach-O) | quarantine ≥ 0.65; stop a new program ≥ 0.90 | CI; Windows 0/400 OS programs flagged (round 1) | `bin_ai.rs`, `ai_policy.rs`; parity + false-positive gate |
| Command guard (`process_guard`, "LotL") | judges command lines of PowerShell, pwsh, cmd, wscript, cscript, mshta, certutil (Windows) and zsh, bash, sh, osascript, curl, python3 (macOS) | stop the process (weak single signs only alert) | CI, PC (round 1) | `process_guard.rs`; live check 7 |
| AI on running programs | scores the program file of every new process | stop all its processes + quarantine its file at ≥ 0.90 | CI | `process_guard::scan_executable` |
| Ransomware tripwire (`canary`) | two hidden decoy files in each Desktop and Documents; a change raises an alert, the decoy is rebuilt and the busiest writer is stopped | stop a process | CI (alert + rebuild only: live check 8 runs in dry run, so the stop is never live-checked) | `canary.rs`; live check 8 |
| Developer output: object files | `.o` / Mach-O object files are never scored | — | CI | `bin_ai.rs` tests |
| Cloud placeholders (OneDrive) | online-only files are not opened (no download) | — | PC (round 1) | `engine::is_cloud_placeholder` |
| Self-protection of data | data folder owned by Administrators/root; lists ignored if others can write them | — | CI (macOS), code (Windows) | `allowlist::read_protected`, installer |
| Real-time watching | file events in watched folders, folders that arrive whole are walked | — | CI, PC (round 1) | `engine.rs` |
| Web/phishing protection | — | — | **Missing** | — |
| USB / removable drives | not watched or scanned | — | **Missing** | `discover_watched_dirs` |
| Script/Office/PDF inspection | contents of .ps1, .js, .docm, .pdf are not inspected (only hashed for the list) | — | **Missing** | `engine::classify_file` |
| Signature updates / self-update | no update channel | — | **Missing** | — |
| Behaviour blocking before launch | programs are seen ~0.4 s after they start (polling) | — | **Missing** | `POLL_INTERVAL` |

## 2. Scans and checks

| Feature | Looks at | Acts? | Status | Evidence |
|---|---|---|---|---|
| Live watching | each user's Downloads, Desktop, `AppData\Local\Temp`, `C:\Windows\Temp` (macOS: Downloads, Desktop, /tmp) | yes | CI | `discover_watched_dirs` |
| Quick Scan | Downloads and Desktop | yes (quarantine) | CI, PC (round 1: 17 ms per signed program) | `engine::run_scan(Quick)` |
| Full Scan | everywhere software can be installed or dropped | **report only** | CI, PC (round 1, fixed bug 2) | `run_scan(Full)` uses `report_only` |
| Scheduled scan | Downloads and Desktop, daily or weekly | **report only** | CI (live check 13) | `schedule.rs` |
| Check one file (drag onto the window, `--check-file`) | one file, every engine | never | CI (live check 11) | `check_file.rs`, `filecheck.rs` |
| Explain a verdict (`--scan-file`) | AI reasons for a file/folder/list | never | CI | daemon `scan_file` |
| Startup programs check (`--list-startup`) | Run keys, Startup folders, scheduled tasks, services (Windows); launch agents/daemons (macOS); judges each | never | CI (live check 14) | `startup.rs` |
| Decoy check (`--rearm-canaries`, "Check and repair") | the decoys | rebuilds decoys | CI | `canary.rs` |

## 3. Responses

| Response | When | Undo | Status |
|---|---|---|---|
| Alert (event + notification) | every detection above Low severity | — | CI (round 1 bug 3 fixed) |
| Quarantine (move to `Quarantine`, locked) | zip bomb, AI ≥ 0.65 on a file, list match | Restore (checks SHA-256 and the folder) | CI, PC (round 1) |
| Stop a process | command guard (conclusive), AI ≥ 0.90 on a new program, list match, tripwire busiest writer | none (the program can be started again) | CI (command guard), code (tripwire) |
| Dry run | everything above is only logged | switch off | CI (live check 10) |
| Restore | person's choice | — | CI (live check 9) |
| Always allow one exact file (SHA-256) | person's choice, needs administrator | `--disallow` | CI (live check 12) |
| Never scan a folder or file | person's choice, needs administrator | `--scan-again` | CI |
| Delete from quarantine | person's choice, second click on the same file | **none** | CI |
| Alert only for "weak" signs, programs running at start, system places, signed programs, restored files | built in | — | CI |

## 4. Lists and stores (all in the data folder: `C:\ProgramData\TheNex`, macOS `/Library/Application Support/TheNex`)

| Store | File | Who can change it |
|---|---|---|
| Settings and switches | `settings.json` | an administrator (the app asks for approval) |
| Always-allowed files | `allowed.json` | an administrator |
| Never-scan places | `never_scan.json` | an administrator |
| Quarantine | `Quarantine\` + `.meta.json` per file | the service; Restore/Delete through the app need approval |
| Event log | `logs\events.jsonl` (rotates at 50 MB, one old copy kept) | the service |
| Scheduled scan state, seen findings | `schedule*.json` | the service |
| Scan requests | `requests\` | **any local user may add a request** (by design; see round 1 review) |
| Status | `status.json` | the service |
| Known-malware list | `known_bad.bin` (pinned by checksum at build) | nobody at run time |
| App preferences (theme, look, session) | browser storage of the app window | the signed-in user |

## 5. The app's pages and controls

| Page | Controls | Status |
|---|---|---|
| Sign-in | email, password, Sign in, Create account | CI (Node tests), PC (round 1: page seen) |
| Top bar | Home, Activity, Startup, AegisMesh, Settings tabs; search; light/dark; Sign out | code |
| Home (Overview) | Full Scan, Quick Scan (Cancel, View activity, Close), file-check card (Dismiss), setup hint, recent detections, "What is switched on", Dry run switch, "View all" | code; dashboard pages not seen in round 1 |
| Activity | filters by type and day, open an event, Always allow from an event | code |
| Quarantine | per file: Restore, Delete, Restore and always allow | code |
| Protection (engines) | a switch per engine | code |
| Decoy files | list, Check and repair | code |
| Startup | Check startup programs, list of findings | code |
| Settings | Setup checklist; background service Install/Uninstall; Always open as administrator (Windows); scheduled scan Off/Daily/Weekly; summary report (7/30 days, include folder names, Save); report a problem (opens website form); watched folders; where things are kept; privacy link; always-allowed list; never-scan list (path, Add, Remove) | code; admin switch PC (round 1) |
| Look | wallpaper URL or file, dim, blur, opacity, reset | code |
| Devices | computers on the account; Quick Scan or decoy check on another one | code, Node tests |
| AegisMesh | wearable SOS simulation (see 12) | CI (simulation checks) |
| Help assistant "Nex" | chat panel, read-only, answers from the app's data | Node tests (`test_bot.js`) |

## 6. Command line (`the-nex`)

All modes and options of the `--help` text: run as service (no arguments), `--install`,
`--uninstall`, `--console`, `--notifier`, `--tray` (Windows), `--quick-scan`, `--full-scan`,
`--rearm-canaries`, `--scan-file`, `--check-file`, `--list-startup`, `--restore`, `--delete`,
`--set <engine>=on|off`, `--set scan_schedule=off|daily|weekly`, `--allow` (+ `--allow-name`,
`--allow-type`), `--allow-event`, `--disallow`, `--allow-quarantined`, `--expect`, `--list-allowed`,
`--never-scan`, `--never-scan-file`, `--scan-again`, `--list-never-scan`, `--help`; options
`--dry-run`, `--watch-dir`, `--quarantine-dir`, `--log-file`, `--hash-list`. **Hidden** (not in
`--help`): `--fresh-data` (installer only). Status: CI (daemon CLI tests, live checks).

## 7. Settings

| Setting | Default | Range | In the app? |
|---|---|---|---|
| Five engine switches | on | on/off | yes |
| Dry run | **off** | on/off | yes |
| Scheduled scan | off | off/daily/weekly | yes |
| AI threshold | 0.65 | 0.50–0.99 (clamped) | **Hidden** (settings file only) |
| Stop-a-program AI level | 0.90 | fixed | no |
| Zip limits | ratio 100:1 above 16 MB, 5 GB, depth 3 (+2 for jars), 16 MB nested read | fixed | no |
| AI size limit | 100 MB | fixed | no |
| Always open as administrator (Windows) | off | on/off | yes |
| Theme, wallpaper, dim, blur, opacity | light, none | — | yes |

## 8. Background, tray, notifications, install

| Feature | Status |
|---|---|
| Windows service `TheNex` (SYSTEM), restarts on failure | CI (installer smoke test), PC (round 1 bugs 15, 16) |
| macOS LaunchDaemon + menu-bar item (Open, Quick Scan, Full Scan, shortcuts, Quit) | CI (build), mac only |
| Windows tray icon (`--tray`) | code, Windows only |
| Desktop notifications for detections | CI (round 1 bug 3) |
| Windows installer `TheNexSetup.exe` (NSIS): copies program to ProgramData, registers and starts service, tray, shortcuts; `--fresh-data` sets aside a data folder that was not ours | CI |
| Windows uninstaller: removes service, program files, shortcuts; **keeps** quarantine and logs | CI |
| macOS `.pkg`/`.dmg`, uninstall script (`--purge` **deletes the quarantine too**, see Phase 0 D2) | CI, mac only |
| Unsigned installers: SmartScreen/Gatekeeper warn; Smart App Control blocks | known |

## 9. Accounts and sync (Supabase)

Sign-in (email + password), device summary every 60 s, command poll every 15 s, remote Quick Scan
and decoy check between one's own devices, Gravatar photo by email hash. Protection works without
sign-in, but **the dashboard does not open without it**. Status: Node tests (`test_auth.js`,
`test_sync.js`); live service not checked here.

## 10. Utilities

Help assistant (read-only, offline), summary report (saved to Downloads), problem report (opens the
website form; the app sends nothing), file check by drag and drop, startup-programs list, setup
checklist. Status: Node tests for each (`test_bot`, `test_summary`, `test_report`, `test_filecheck`,
`test_startup`, `test_setup`); Rust parts CI.

## 11. Platform support

| | Windows | macOS |
|---|---|---|
| All five engines | yes (compiled and live-checked in CI; run on a PC in round 1) | yes (CI) |
| Tray | `--tray` | menu bar |
| Request-folder scans | yes | yes |
| Cloud placeholder skip | OneDrive | iCloud/File Provider |
| Installer | NSIS `.exe` | `.pkg` / `.dmg` |
| Process start events | polling 0.4 s | polling 0.4 s |

## 12. Not security features

- **AegisMesh**: a simulated silent-SOS wearable (ring, bracelet, tag), tap rhythms, hand signs,
  camera on-device, relay-mesh simulation. Never contacts anyone. CI (simulation checks), Node tests.
- **Website** (`web/`): landing, privacy, terms, report form (Vercel).
- **Appearance**: wallpaper and glass effects.

## Things in the code that people should know about

- Every protection acts by default (dry run off); nothing asks first.
- The tripwire can stop a signed interpreter (python, node, powershell) that did not touch a decoy.
- Libraries (.dll, .pyd, .node) are scored and moved like programs.
- The macOS uninstaller's `--purge` and the Windows developer script's `-Purge` delete the quarantine.
- Any local user can queue scans through the request folder.
