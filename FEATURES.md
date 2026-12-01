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
| Ransomware tripwire (`canary`) | two hidden decoy files in each Desktop and Documents; a change raises an alert and the decoy is rebuilt; **since Round 2** the busiest writer is stopped only when two different decoys change within two minutes (one changed decoy, or one that cannot be read, is only reported) | stop a process | CI (alert + rebuild only: live check 8 runs in dry run, so the stop is never live-checked) | `canary.rs`; live check 8 |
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
| Check files (drag onto the window, `--check-file`) | up to 20 files per drop (30 s each, 120 s in all), each up to 256 MB, every engine; on the Exceptions page a drop offers to never scan that place instead; not available when opened as administrator | never | CI (live check 11) | `check_file.rs`, `filecheck.rs` |
| Explain a verdict (`--scan-file`) | AI reasons for a file/folder/list | never | CI | daemon `scan_file` |
| Startup programs check (`--list-startup`) | Run/RunOnce keys and Startup folders (Windows; services, scheduled tasks, policy Run, Winlogon and Active Setup are listed as "not checked yet"); LaunchDaemons, LaunchAgents and your crontab (macOS; Login Items not checked); judges each | never | CI (live check 14) | `startup.rs` |
| Decoy check (`--rearm-canaries`, "Check and repair") | the decoys | rebuilds decoys | CI | `canary.rs` |

## 3. Responses

| Response | When | Undo | Status |
|---|---|---|---|
| Alert (event + notification) | every detection above Low severity, except findings of a Full or Scheduled scan: those are logged quietly with one summary alert per scan (none for a clean scheduled scan); at most 3 notifications per half second, then one "N more" | — | CI (round 1 bug 3 fixed) |
| Quarantine (move to `Quarantine`, locked) | zip bomb, AI ≥ 0.65 on a file, list match | Restore (checks SHA-256 and the folder) | CI, PC (round 1) |
| Stop a process | command guard (conclusive), AI ≥ 0.90 on a new program, list match, tripwire busiest writer | none (the program can be started again) | CI (command guard), code (tripwire) |
| Dry run | everything above is only logged | switch off | CI (live check 10) |
| Restore | person's choice | — | CI (live check 9) |
| Always allow one exact file (SHA-256) | person's choice, needs administrator; only for AI and zip-bomb detections (never a known-malware match, a command line or a decoy); up to 1000 files | `--disallow` | CI (live check 12) |
| Never scan a folder or file | person's choice, needs administrator; up to 100 places; system, temporary and autostart folders are refused; the command guard and decoys elsewhere stay on | `--scan-again` | CI |
| Trusted work folder (Round 2) | person's choice, needs administrator; up to 100 folders. Findings in it are reported, never acted on. A running program counts as from it only when its own program file is there (not an interpreter, not in `node_modules`/`site-packages`/`.venv`/`venv`/`env`/`vendor`), or it is an interpreter the system vouches for by place or signature (Python, Node, PowerShell, Perl, Ruby, a shell, osascript, Windows Script Host) running a script there by its full path (strict options, no code-loading settings pointing elsewhere); on macOS also its children, three levels. The tripwire spares only the first kind. Refused: drives, homes, Desktop/Documents/OneDrive themselves, Downloads, AppData, Public, program and system folders, other disks (`/Volumes`), removable/CD/network drives | `--untrust-folder` | Rust unit tests; CI live check 15 (stand-in project, passed on Windows; macOS not yet run: no runner) |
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
| Status, scan reports, scan progress | `logs\status.json` (every 2 s, stale after 10 s), `logs\last_quick_scan.json`, `last_full_scan.json`, `last_scheduled_scan.json`, `scan_progress.json` | the service |
| Engine log | `logs\thenex.log` (rotates at 10 MB, one old copy) | the service |
| Trusted work folders (Round 2) | `trusted_folders.json` (up to 100; protected like the never-scan list) | an administrator |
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
`--help`): `--fresh-data` (installer only), `--startup-dir <PATH>` (testing; lists one folder, only with `--list-startup`); `-h` and `/?` also show help. The data folder can be moved with `THENEX_DATA_DIR` (unprivileged runs only).
Round 2 adds `--trust-folder <FOLDER>`, `--untrust-folder <FOLDER>` and `--list-work-folders`. Status: CI (daemon CLI tests, live checks).

## 7. Settings

| Setting | Default | Range | In the app? |
|---|---|---|---|
| Five engine switches | on | on/off | yes |
| Dry run | **off** | on/off | yes |
| Scheduled scan | off | off/daily/weekly | yes |
| AI threshold | 0.65 | fixed in code (`ai_policy` would clamp any value to 0.50–0.99, but no file, flag or setting sets it) | no |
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
| macOS `.pkg`/`.dmg`, uninstall script (Round 2: `--purge` keeps the Quarantine folder; a first install starts in look-only mode) | CI, mac only |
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

- Before Round 2 every protection acted by default (dry run off). Round 2: a first install starts in look-only mode, and a settings file that cannot be read means look-only.
- The tripwire can stop a signed interpreter (python, node, powershell) that did not touch a decoy.
- Libraries (.dll, .pyd, .node) are scored and moved like programs.
- Before Round 2 the macOS uninstaller's `--purge` and the Windows developer script's `-Purge` deleted the quarantine; they now keep it.
- Any local user can queue scans through the request folder.

## Corrections and additions from the independent critic (Phase 1)

Two critics (engine, app) read the code against this file. Wrong lines above are corrected in
place; what was missing is listed here.

- **Scans:** Quick Scan goes 8 folders deep and stops at 50,000 files. Full Scan covers the system
  drive only on Windows (macOS: /Applications, /Users, /Library, /opt, /usr/local and the temp
  folders), 64 deep, at most 20 million files, and hashes only program, archive, script and
  document types. From the app, Full Scan needs the background service.
- **Scheduled scan:** waits 10 minutes after start, wake or switch-on; at most one start per
  hour; runs on battery; a person's scan stops it once per period; findings already reported are
  not logged again (`scheduled_seen.json`, up to 5000).
- **Zip check verdicts:** ratio, size, nesting, overlapping entries, header mismatch, more than 10
  million entries, nested size mismatch, malformed directory; gives up (lets the file through)
  after 10 s; partial downloads (.crdownload, .part, .tmp) are skipped. "Archive" means any file
  starting with `PK`, so .docx/.xlsx, .whl, .jar, .npz and PyTorch files are checked too.
- **Binary AI without its model file:** scores with a built-in heuristic.
- **Scan requests:** empty files `quick-scan`, `full-scan`, `cancel-scan` in `requests\`, read every
  second. Any local user can start a scan or cancel one a person started. A Quick Scan can also
  be started from another signed-in computer, the tray, the menu bar or the command line.
- **Reloads:** settings and lists are reloaded every second without a restart; watched and decoy
  folders are found again every 60 s. The top level of each Documents folder is watched too.
- **Event types:** KNOWN_MALWARE, ZIP_BOMB, MALWARE_AI, MALWARE_AI_PROCESS, LOTL_SCRIPT,
  RANSOMWARE_CANARY, RANSOMWARE_SUSPECT, INTEGRITY, NEVER_SCAN, WORK_FOLDER (Round 2), ALLOWLIST,
  QUARANTINE_RESTORE, QUARANTINE_DELETE, QUICK_SCAN, FULL_SCAN, SCHEDULED_SCAN.
- **Windows tray:** Open The Nex, Quick Scan (asks for administrator approval), Exit Tray; starts
  from HKCU Run `TheNexTray` (the notifier from HKLM Run `TheNexNotifier`).
- **macOS menu bar:** status and last-scan lines (15 s), Open, Quick Scan, Full Scan, Activity,
  Quarantine, Settings, Quit; closing the window keeps the app in the menu bar; `thenex://` opens it.
- **App pages:** five tabs (Home, Activity, Startup, AegisMesh, Settings). Activity has History
  (severity tiles, search, a 7-day chart and by-type list, Report as safe, Always allow) and
  Quarantine. Settings has General, Protection, Exceptions (trusted work folders, always-allowed
  files, never-scan places), Decoy files, Computers (rename this one, remove another; remote
  requests expire after 10 minutes and never raise an administrator prompt) and Look (theme,
  preset wallpapers, an image URL or file up to 25 MB, dim 0–90 %, blur 0–24 px, opacity 85–100 %).
  The Dry run switch and "What is switched on" live in Settings > Protection, not on Home.
- **Report as safe:** copies the details without folder or account names and opens the website
  form; the app itself sends nothing.
- **Decoy check:** refused while the decoy engine is off; repair asks for administrator approval.
- **Installers:** Windows CI checks files, service, Start-menu shortcut and uninstall entry; the
  tray and `--fresh-data` are code only. `scripts/install_win.ps1` (developer install) skips the
  installer's folder-ownership reset, shortcuts and uninstall entry.
- **Website:** the report form sends kind, message, optional details, contact email and app
  version to the Supabase `reports` table. **CI** also runs an EMBER2024 sample check and
  publishes a GitHub Release with the installers for a `v*` tag (no in-app updater).

## Sprint `sprint/core-antivirus` (2026-12-01)

Status at the end of the sprint (11:52 IST), with the final CI result added afterwards. CI run 46588897952 on
this branch's head (5b67aa5, all twelve merges) passed on Windows and macOS: format, compile with `-D warnings`,
every Rust and Node test, the live end-to-end checks, both installers with their install and uninstall smoke
tests, the AI false-positive check and the AegisMesh simulation. Its report-only clippy step found style issues,
no failing test (see UPGRADE_LOG.md). Every new protection is off by default and report-only. Branches that were
not merged are on GitHub as `sprint/<id>`, with notes in `docs/features/<id>.md` on that branch. Times and
evidence: UPGRADE_LOG.md.

| # | Feature | Status | Tests that prove it | What you need to do |
|---|---|---|---|---|
| F1 | Local AI asks before downloading (Ollama), signer pinned to Ollama | Done and merged (by the lead, just after the freeze); CI passed on Windows and macOS (run 46588897952) | scripts/test_consent.js, scripts/test_bot.js, Rust tests in assistant.rs and platform signer tests | Nothing to set up. Try Install once on a real Windows PC and Mac. |
| F2 | Sign-in optional, password reset, account-deletion request, privacy page, calmer sync | Done and merged; CI passed on Windows and macOS (run 46588897952) | scripts/test_signin_optional.js (42 checks), scripts/test_sync_calm.js (14 checks), test_auth.js, test_sync.js | Deploy the deletion function (docs/server/account-deletion/README.md); add the code to Supabase's reset email template. |
| F3 | Honest "Not active yet: no threat list installed" labels; CI runs every test | Done and merged; CI passed on Windows and macOS (run 46588897952) | scripts/test_knownlist.js, test_setup.js, test_filecheck.js; CI loops over every scripts/test_*.js | Fix the clippy findings listed in UPGRADE_LOG.md, then make clippy blocking. |
| F4 | Website: every number has a source, honest wording | Done and merged; CI passed (run 46588897952). Not deployed | scripts/test_web_claims.js | Deploy web/ when you are happy with it (nothing was deployed). |
| F5 | Assistant asks before it opens anything; what it reads is untrusted | Done and merged; CI passed on Windows and macOS (run 46588897952) | scripts/test_bot.js (button allowlist, no auto-open, injected text does nothing) | Nothing. |
| F6 | "Open The Nex" link on Windows (thenex://) | Done and merged; CI passed on Windows and macOS (run 46588897952). Never clicked on a real PC | scripts/test_deeplink.js, Rust tests in deeplink.rs | Click the website button once on a Windows PC with the new installer. |
| F7 | Signed known-threats list: import, signature, freshness | Done and merged; CI passed on Windows and macOS (run 46588897952). No list ships; every list is refused until the key exists | Rust tests in list_signing.rs and known_bad.rs, scripts/sign_hash_list.py --self-test | Make the Ed25519 key offline and put its public half in crates/the-nex-core/list_signing.pub; find a list source whose licence allows it. |
| F8 | Whole-computer watch (report only, off by default) | Done and merged; CI passed on Windows and macOS (run 46588897952) | Rust tests in watch_scope.rs | Nothing to set up; it is off until switched on. |
| F9 | Scan a folder or drive (report only) | Done but not merged: stopped by the freeze (branch sprint/F9) | scripts/test_folderscan.js, Rust tests in custom_scan.rs | Nothing. |
| F10 | USB drive check (report only, off by default) | Done and merged; CI passed on Windows and macOS (run 46588897952) | scripts/test_removable.js, Rust tests in removable.rs | Nothing; USB disks that Windows calls fixed disks are not detected yet. |
| F11 | Script check (report only, off by default) | Done and merged; CI passed on Windows and macOS (run 46588897952) | Rust tests in script_check.rs (engine-level test included) | Nothing. |
| F12 | Office, PDF and archive check (report only, off by default) | Done and merged; CI passed on Windows and macOS (run 46588897952) | Rust tests in doc_check.rs | Nothing. |
| F13 | Download origin check and known-bad address list | Done but not merged: stopped by the freeze (branch sprint/F13) | Rust tests in origin.rs | No address list ships; an administrator has to install one. |
| F14 | Startup change alerts and the leftovers helper | Partly done and labelled, not merged (branch sprint/F14): "Turn this off" is not active yet | scripts/test_startup_leftovers.js, Rust tests in startup_watch.rs | Nothing; "Turn this off" is not active yet. |
| F15 | Protection changed and tamper alerts | Done but not merged: stopped by the freeze (branch sprint/F15) | scripts/test_protection_events.js, Rust tests in protection_events.rs, daemon CLI test | Nothing. |
| F16 | Online file check (opt-in cloud reputation, off, no server) | Partly done and labelled, not merged (branch sprint/F16): not active, no server exists | scripts/test_reputation.js, Rust tests in reputation.rs | Build and host the server from the spec, choose its data, add privacy wording. Not active until then. |
| F17 | Attachment folders (checks attachments after your mail app saves them) | Done but not merged: stopped by the freeze (branch sprint/F17) | scripts/test_attachments.js, Rust tests in attachments.rs | Nothing; check the folders with real mail apps. |
| F18 | Ransomware safety copies (opt-in, capped) | Partly done and labelled, merged; CI passed (run 46588897952): the module and its tests only, not switched on anywhere | Rust tests in safety_copies.rs | Not switched on anywhere: needs a setting, a timer and a restore screen first. |

### Still missing, and why (not built in the sprint)

| Missing | Why |
|---|---|
| Blocking a program before it runs | Needs a kernel driver or deep operating-system hooks; it cannot be built or safely tested in an hour. The Nex sees a new program about half a second after it starts. |
| Firewall, network traffic inspection, phishing protection in browsers | Needs a network driver and a browser extension. |
| Rootkit and boot-time scanning | Needs code that runs before the operating system, or a kernel driver. |
| A code-signing certificate for the installers | Has to be bought, with an identity check, by the owner. |
| Independent lab testing | Can only come from an outside lab. |
| VPN, password manager, parental controls, PC cleaner | Not security checks of files and programs; out of scope. |
| Full backup and full ransomware rollback | The sprint's F18 is at most a small, opt-in safety net, not a backup. |
