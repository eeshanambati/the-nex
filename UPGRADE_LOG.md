# Upgrade log

## Sprint `sprint/core-antivirus`: one hour (core antivirus features and the audit fixes)

- **Start: 2026-12-01 10:52:43 IST. Deadline: 11:52:43 IST.** Stop starting new work at 11:32 (minute 40), code
  freeze at 11:42 (minute 50), pull request by 11:49 (minute 57), report by 11:52.
- Base: `upgrade/real-antivirus` at 0bba159 (Round 2 with main 30a93f0 merged in), then merged
  `feature/assistant-actions` (58ae6f9) and `fix/audit-findings` (6b59bf5). Node tests 9/9 pass, `cargo fmt --check`
  passes (minute 1.5).
- **Build strategy (decision).** Smart App Control on this PC blocks every locally built executable, so no Rust is
  compiled or tested here: `cargo fmt`, Node and Python tests run locally, and GitHub CI (Windows and macOS) is the
  only Rust compiler. Each feature branch is pushed so CI runs on it in parallel; the macOS runners queue.
  12 threads, 14 GB RAM, 201 GB free disk.
- **Lanes (decision).** One builder agent per feature F1 to F18, each in its own worktree
  (`.worktrees/wt-<id>`, branch `sprint/<id>` from this branch) and its own temp folder; an independent critic per
  feature; merges into this branch one at a time behind a lock (`%TEMP%\nex-sprint-merge.lock`), each followed by
  `cargo fmt --check` and the Node tests. Agents edit shared files in small, local hunks on their own branch rather
  than as patch files, and resolve conflicts at merge by keeping both sides (decision: git merges handle overlapping
  lists better than hand-applied patches).
- Round 2's pull request is owned by the session that built it (`upgrade/real-antivirus`, CI running); it opens it
  when CI is green and does not merge it.
- 11:09 F4 merged: website figures carry their source ("1 in 175" kept with its method, USENIX 70.2% corrected), plain check names, scripts/test_web_claims.js, Node tests 10/10, fmt ok
- 11:19 F10 merged: USB drive check on connect (off by default, look-only, trusted drives need admin; Rust not compiled yet, CI run 133 for 9e432a9 still queued), Node tests 11/11, fmt ok
- 11:20 F5 merged: assistant buttons ask first and only panel-built, vetted buttons act on a click (no autoGo; ui/bot.js and scripts/test_bot.js only, no Rust; CI for 6ac4d08 not seen yet), Node tests 11/11, fmt ok
- 11:22 F2 merged: app works without an account (sign-in skippable, no Supabase calls while signed out), reset email sent but the code step labelled not active yet, deletion request whose server function is repo files only (not deployed), calmer sync; ui/, docs/ and scripts/ only, no Rust, no conflicts, Node tests 13/13, fmt ok
- 11:24 F3 merged: Known threats check shows "Not active yet: no threat list installed" everywhere until a list is installed (shared ui/knownlist.js; small Rust hunks in assistant.rs, menubar.rs, summary.rs not compiled here, CI not seen yet), CI runs every Python self-test and fails on an unlisted #[ignore] test, no conflicts, Node tests 14/14, Python self-tests 5/5, fmt ok
- 11:25 F6 merged: installer registers thenex:// on Windows and a new deeplink.rs accepts only thenex://open, overview, activity or settings, bringing an open copy forward instead of a second dashboard (Rust not compiled here, CI for d1c1f0a not seen yet, link never clicked on a real Windows PC), scripts/test_deeplink.js, no conflicts, Node tests 15/15, fmt ok
- 11:29 F18 merged: ransomware safety copies core module safety_copies.rs (opt-in, size-capped, restore asks first and never overwrites; not active yet: no setting, screen or schedule calls it; CI run 46584173809 on sprint/F18 green per builder, overall status only), lib.rs conflict with F10 resolved keeping both module lines, Rust not compiled here, Node tests 15/15, fmt ok
- 11:32 F7 merged: known-threats lists accepted only when Ed25519-signed (new list_signing.rs, ed25519-compact, admin-only `--import-list`, refused lists leave the current one in use, freshness shown; built-in key is the placeholder 'none' so every real list is refused until Eeshan makes one; Rust not compiled here, CI run 146 for 3485515 queued at 11:25 per builder, not seen green), ui/app.js conflict with F3 resolved keeping F3's not-active labels and F7's freshness pills, sign_hash_list.py self-test passed, Node tests 15/15, fmt ok
- 11:37 F12 merged: Script and document check, documents part (new doc_check.rs: Office macros, auto-run and remote-template links, old .doc/.xls VBA, PDF auto-run scripts/Launch/embedded files, documents inside zips 3 levels deep; off by default, report only, size/time capped, password-protected files reported as not checked; Rust not compiled here, no CI result seen for 9758f37), config.rs conflict with F10 resolved keeping both switches (Engine::ALL now 8), Node tests 15/15, fmt ok
- 11:40 F8 merged: Whole-computer watch (new watch_scope.rs: adds Documents, Pictures, Videos/Movies, Music and the personal programs folder to live watching; off by default, report only (WIDE_WATCH events, never moves or deletes), skips the never-scan list, own folders, online-only files, links/junctions and decoys, burst limits 200 per folder, 20 shared by trusted work folders, 2,000 total per 10 s; Rust not compiled here, no CI result seen for 9540da0), config.rs, assistant.rs and ui/app.js conflicts with F10/F11/F12/F3 resolved keeping both sides (Engine::ALL now 9), Node tests 15/15, fmt ok
- 11:42 F11 merged: Script and document check, scripts part (new script_check.rs: 37 rules kept as data for PowerShell, batch, VBScript, JScript, HTA, shell, Python and AppleScript; off by default, report only (SCRIPT_SUSPECT events), skips the never-scan list; Rust not compiled here, CI runs 117 and 128 were cancelled and run 150 for 1843524 was queued at 11:30 per builder, not seen green), conflicts in config.rs (kept the one shared ScriptDocCheck switch from F12 and dropped F11's duplicate copy, added the script_check alias), engine.rs (both doc_check and script_check calls), assistant.rs, ui/app.js and ui/bot.js resolved keeping both sides; to check: the Settings line still says documents are not active yet although F12's doc_check is now wired, Node tests 15/15, fmt ok

Branch `upgrade/real-antivirus`.

- 11:43 F1 merged by the lead after the freeze (must-finish group; its merger stopped at 11:42 while F11 held the
  lock). One conflict in ui/bot.js: kept F5's vetButton export and F1's consentAnswer/openingStep, and added F1's
  consent_yes and consent_no to F5's button allowlist (SETUP_SAYS), or Install and Not now would have been dropped
  (checked in Node: both pass, a made-up button is still refused). ui/privacy.html says the local AI is set up only
  after a yes. Node tests 16/16, fmt ok, Rust not compiled here.
- 11:43 The lead's docs merged: README (sign-in optional and how often sync talks to the service, how a signed list is
  imported and why every list is refused for now, the assistant, the still-missing list), FEATURES.md, and
  docs/TECHNICAL.md (the EMBER-trained model shipped in v0.5.0).
- **Freeze at 11:42:43.** Not merged, stopped by the freeze: F9, F13, F14, F15, F16, F17 (their branches
  `sprint/<id>` are on GitHub with notes in `docs/features/<id>.md`).
- **CI.** Checkpoint branch `sprint/ci-check-1` (cff6f8e: the sprint base with F2, F4, F5 and F10) passed on Windows
  and macOS in run 46586223021. **The final run 46588897952 on this branch's head (5b67aa5, all twelve merges:
  F1 to F8, F10 to F12, F18) passed on Windows (16 min 31 s) and macOS (9 min 3 s)**: format,
  compile with `-D warnings`, every Rust and Node test (including every new sprint test), the live end-to-end checks,
  the AI parity and false-positive check, the AegisMesh simulation, and both installers with their install, verify
  and uninstall smoke tests. The macOS step that runs the ignored test `no_running_program_loses_its_protection`
  passed (1 passed). Lane CI runs were cancelled during the sprint to free the runners.
- **Installers** (from run 46588897952, not installed on any computer): `TheNexSetup-windows-x64` (22.3 MB, the
  one-click Windows installer), `the-nex-macos` (51.2 MB, the macOS build), `the-nex-windows-x64` (27.4 MB,
  the bare programs) and `aegismesh-windows-x64` (15.7 MB), at
  https://github.com/eeshanambati/the-nex/actions/runs/46588897952 (signed-in GitHub account needed to download).
- **Clippy (report only) findings in run 46588897952.** The run page shows "Process completed with exit code 101"
  (macOS) and "exit code 1" (Windows). Both come from the clippy step, which F3 made report-only
  (`continue-on-error`); no test failed. Clippy stops at the first crate that fails, so `the-nex-gui` and
  `the-nex-daemon` were not linted. Findings, none of them a wrong result:
  - `crates/the-nex-core/src/doc_check.rs:388` (F12): `entries < 0xFFFF && entries <= MAX_DECLARED_ENTRIES`; the
    first test can never decide anything because `MAX_DECLARED_ENTRIES` is 50,000. Redundant, not a bug.
  - `crates/the-nex-core/src/removable.rs:232` (F10): `% 3 == 0` instead of `.is_multiple_of(3)`.
  - `crates/the-nex-core/src/script_check.rs:779` (F11): clippy asks for another form of `chunks_exact(2)`.
  - `crates/the-nex-core/src/script_check.rs:822` (F11): `sort_by` could be `sort_by_key`.
  - `crates/the-nex-core/src/platform/windows.rs:597` (before the sprint, Windows only): `chunks_exact(2)`.
  - `crates/aegismesh-core/src/camera_taps.rs:63` and `tap_classifier.rs:146`: left alone (AegisMesh is out of
    scope and is being renamed on its own branch).
  Fix these and lint the other crates before making clippy blocking.
- **Measured:** only F2's sync request rates, with simulated time (`scripts/test_sync_calm.js`): a quiet hour went
  from 300 requests to 16, and a busy hour from 324 to 93. No detection rate or speed was measured.
- Round 2's pull request: eeshanambati/the-nex#5 (opened by the lead at 11:21 from Round 2's prepared description;
  not merged).

## Scope of this pass

The written plan for this branch (`the-nex-claude-code-prompt.md`) was not on the machine this
work was done on, and no copy could be found. Nothing here is guessed from its title. This pass
covers the work that was described outside that file: apply the plain-language patch, build, run
and test the Windows version for real, and write down and fix every bug found. The plan's own
items and their priority order are still open.

## Where it was run

Windows 11 Home 10.0.26300, 64-bit, ordinary (not administrator) account, Rust 1.100.0 (MSVC).
Before any change: 267 Rust tests passed, 0 failed, 4 ignored.

## Bugs found and fixed

| # | What went wrong on Windows | How it was seen | Fix | Test |
|---|---|---|---|---|
| 1 | A restored file went straight back into quarantine (three times in a row) | log of a real install | an estimate only reports a file a person put back, matched by place and SHA-256; a known-malware match still quarantines | `a_restored_file_stays_where_it_was_put`, live run |
| 2 | Full Scan never worked: the app did not hand scans to the service | reading the code, then a failing test | the service lets local users add request files; the app uses it | `a_requested_full_scan_runs_reports_and_never_moves_files`, real app |
| 3 | With the tray running, AI detections and ransomware suspects raised no notification at all | reading the code, then a failing test | every event above Low severity alerts | `every_detection_is_an_alert_and_a_record_is_not` |
| 4 | Scans and live protection opened online-only OneDrive files, which downloads them | reading the code, then a real cloud placeholder | they are left alone until their content arrives | `only_content_windows_would_download_is_left_alone`, real placeholder |
| 5 | Every PowerShell command run by Claude Code was terminated | command line of a running process | one weak sign alone is recorded quietly, two (or one with a fetch or decode) are stopped | `one_weak_sign_alone_is_recorded_and_never_stopped` |
| 6 | A laptop maker's updater was flagged for running a script in a hidden window | log of a real install | same as 5 | same as 5 |
| 7 | A Minecraft modpack was quarantined as a zip bomb, only because it holds jars inside jars | log of a real install | jars may nest two levels deeper; size and ratio are still checked all the way down | `jars_inside_jars_are_how_programs_are_packed` |
| 8 | The app would give up on a service scan after 180 s in all (one real quick scan took 1,073 s) | log of a real install | 180 s without progress | `a_long_scan_is_waited_for_while_it_moves` |
| 9 | Folders under `C:\Users` that could not be read were missing from the report, so a scan could read as clean | reading the code, then a failing test | the drive is ignored when comparing | `a_locked_folder_of_a_person_is_reported_by_a_full_scan` |
| 10 | Paths were shown as `\\?\C:\...` | log of a real install | plain paths are recorded | `the_recorded_place_is_written_the_way_people_read_it` |
| 11 | A backtick (`` i`ex ``) hid a PowerShell pattern | writing the test for 5 | backticks are ignored like quotes and carets | `a_weak_sign_with_another_or_with_something_fetched_or_decoded_is_stopped` |
| 12 | The scheduled scan's report was not recognised as the engine's own file | reading the code, then a failing test | added to the list | `every_report_the_engine_writes_is_its_own_output` |
| 13 | The build needs Rust 1.96, which nothing said (25 dependency errors on 1.89) | the first build | `rust-version` in `Cargo.toml` | - |
| 14 | Another file of the same size and modified time could take the place of a judged file, and an always-allowed decision then covered it (Windows CI failed on this already) | CI of the main branch, then a failing test | the stamp on Windows is the file's volume, index and change time | `a_same_size_file_with_a_forged_time_is_still_another_file` |
| 15 | Install in the app registered the service but never started it ("installed but not responding", Windows exit code 1077) | this PC | install starts it | live, after approval |
| 16 | Install in the app made the SYSTEM service run the program from wherever the app was, such as a build folder any program of the user's could change | this PC | install copies the program into the protected data folder and registers that copy | `the_service_runs_a_copy_in_the_protected_folder` |

Decisions worth knowing:

- **4:** only `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` counts. `attrib +O` lets any program mark its
  own file offline, so skipping on that would be a way to hide from every scan. Checked on this
  PC: a program can set OFFLINE and cannot set RECALL_ON_DATA_ACCESS.
- **5 and 6 make the guard less strict on purpose.** A lone hidden window, `-ep bypass` or
  `Invoke-Expression` no longer ends the process. The startup list still treats them as suspicious.
- **1:** remembered through the event log, so until that rotates (50 MB).

## Added: always open as administrator (Windows)

Settings, "Running in the background": a switch that makes the app start itself again through the
Windows approval prompt each time it opens, so Restore, Delete and Always allow do not ask again
while it is open. Declining the prompt opens it as usual; an elevated copy never starts another.
The choice is an empty file, `%APPDATA%\TheNex\open-as-administrator`. Dragging a file onto
the window does not work while it runs as administrator (Windows blocks it). Checked in the real
app: the switch saves and clears the choice. Not checked: the restart itself, which needs a
person to approve the prompt.

## Merged with main

`main` moved on while this branch was made (never-scan list, a new app layout, plain words of
its own, fixes from two reviews). In the merge, the app's pages, their tests and the README
are main's: its own plain-language redesign replaces the patch's, and the patch's copy of the
old README (`docs/TECHNICAL.md`) is gone. Main had fixed the scan wait the same way (bug 8); its
version is kept. Its restore message now says what is true after bug 1.

## Independent review

One reviewer read the diff without being told the conclusions. Acted on:

- **The relaxed command-line rules went too far.** A hidden window running a script from Temp,
  Downloads, AppData, Desktop or Public, or `iex` on a file's content, is stopped again.
- **A program can make its own cloud placeholders** (this pass did so as a standard user to test
  bug 4). Scans now skip only placeholder files, never a folder, so a folder of them cannot hide
  what is in it.
- **`was_restored` parsed the whole log on every detection.** It now parses only lines that
  mention a restore, and also reads the rotated log.
- **Waiting for a scan was kept alive by any scan**, including the scheduled one. It now waits
  only while the kind of scan asked for is running, and its test has a real margin.
- **Paths of 248 characters or more** keep their `\\?\` form.

Left as is, with the reason:

- Any local user can keep a request file open, so others' requests are ignored until the service
  restarts. This was already true on macOS, where scans already went through the request folder.
  The design note at the top of `scan_jobs.rs` already says requests have no per-user checks.
- `cargo clippy -D warnings` fails on one `chunks_exact` in `platform/windows.rs`. That code was
  already there, and CI does not run clippy.

## Measured on this PC

| What | Result |
|---|---|
| Rust tests | 280 passed, 0 failed, 4 ignored |
| Node tests | 9 of 9 files |
| Live checks (`scripts/verify_thenex.py`) | 13 of 13 run; check 7 (process kill) skipped, see below |
| AegisMesh checks | 22 of 22 |
| AI on the committed EMBER2024 sample | 59.2% of 1,020 malware caught, 3.0% of 1,020 clean flagged |
| AI on real Windows programs | 0 of 400 OS programs flagged |
| Rust and Python features | 779 files compared, 0 differ |
| Quick scan speed | 17 ms per signed program, 13 ms per zip, 0.5 ms per other file |
| Real cloud placeholder | skipped, not downloaded |

The 1,073 s scan was not reproduced. One of its folders was in OneDrive and nothing was skipped,
which fits bug 4, but that is not proven.

## Not done or not checked

- The plan in the missing file.
- **Live check 7** was not run on this PC: it would have ended script hosts that belonged to other
  running programs. CI runs it.
- **The installed service** (running as SYSTEM, the installer, the administrator prompts) was not
  run on this PC. CI installs it on a throwaway machine and now checks the request folder too.
- **The dashboard pages** were not seen: the app shows a sign-in page first. Its window, sign-in
  page and commands were exercised.
- No known-malware list ships yet, so that check still catches nothing.
- Binaries are still installed under ProgramData (see the note in `platform/windows.rs`).
- A folder swapped for a junction between a check and a move (see `quarantine.rs`) is still open.
- macOS was not run here; CI builds and tests it.

# Round 2 (started 2026-11-30): stop deleting developers' work

## Where this round runs, and what it cannot do here

- Eeshan's Windows 11 PC through Remote Control, branch `upgrade/real-antivirus` made from `main`
  at 6268981. `main` was already current with GitHub; the uncommitted work found on this PC (an
  unfinished assistant feature and a presentation) is on the local branch `local-backup-2026-11-30`.
- **Rust cannot be built here.** Smart App Control blocks every locally built program (a one-line
  `rustc` test produced no program) and now `rustfmt` too. GitHub's Windows and macOS runners are
  the only compiler and test bed for Rust in this round.
- **An installed The Nex is running on this PC** (service `TheNex`). It was not touched, read or
  reconfigured, and nothing that could trip it (programs, hidden-window shells, bulk writes in
  Desktop or Documents) was run here. Live tests run on GitHub's throwaway machines.
- Not possible here (Aarav's computer only): look-only mode on the real install, the real
  quarantine, the real event log and the real JARVIS folder. Phase 0 is therefore a code
  investigation, and the acceptance test uses a harmless stand-in project (`scripts/standin_project.py`).

## Baseline (this PC)

| What | Result |
|---|---|
| Node tests (`scripts/test_*.js`) | 9 of 9 files pass |
| Python self-tests (hash list, EMBER evaluator, CI runner) | pass |
| Rust tests | 395 `#[test]` in the code; not runnable here, CI only |

## Phase 0: every way The Nex can stop, move or delete something (code investigation)

Read on `main` at 6268981. "Acts" means not in dry run. Paths are under `crates/the-nex-core/src/`.

### Stopping a program

| # | Mechanism | Exact code path | Condition | How a developer's work hits it |
|---|---|---|---|---|
| S1 | Command guard (Windows) | `process_guard::poll` → `inspect_command` → `match_lotl` → `respond_lotl` → `kill_if_still` | A process named powershell, pwsh, cmd, wscript, cscript, mshta or certutil whose command line holds a *conclusive* pattern: `-enc`/`-ec`/`-encodedcommand`, `downloadstring`, `frombase64string`, `certutil -urlcache`; **or two weak signs of different kinds** (`iex`/Invoke-Expression, `-w hidden`, `-ep bypass`); **or one weak sign plus any "payload" text**, which includes ordinary places: `\appdata\`, `\downloads\`, `\desktop\`, `\users\public\`, `%temp%`, `$env:temp`, and `http:`, `base64`, `get-content`, `-join`. Ended at once, no warning first. | `powershell -ep bypass -w hidden …` (two weak signs) from any automation; the spelled-out `-ExecutionPolicy Bypass` is *not* a sign (corrected after the critic), so `-ExecutionPolicy Bypass -WindowStyle Hidden -File …` is one weak sign and is stopped only with a payload word, such as a script path under `\Desktop\` or `\AppData\`; a hidden-window script that lives on the Desktop or in AppData (weak sign + place); any tool that passes `-EncodedCommand`. JARVIS-style voice automation does exactly this. |
| S2 | Command guard at service start | same, first `poll` | On the first poll **every process already running** goes through `inspect_command`, not only new ones. | Restarting or upgrading the service ends long-running hidden PowerShell windows that match S1. |
| S3 | Command guard (macOS) | `match_lotl_macos` | zsh, bash, sh, osascript, curl, python3 with `curl … \| sh`, `base64 -d`, `launchctl load`, `chmod +x /tmp/…`, osascript shell fetch. | Build and install scripts that pipe curl to sh; tools that decode base64. |
| S4 | AI on running programs | `inspect_binary` → `scan_executable` → `ai_policy::decide` → `respond` → `kill_all_with_exe` | A process that started after protection started, program file not validly signed, not in a system folder, the never-scan list or The Nex's data, AI score ≥ 0.90. **Every** process running that file is ended and the file is quarantined. Applies anywhere on disk, not only watched folders. 0.65–0.90 only alerts. | Freshly built unsigned programs: PyInstaller one-file builds (a compressed payload appended = high entropy + appended data, what the model treats as packed), Rust/Unreal/Electron dev builds. README already lists developer output as a false-positive weakness. |
| S5 | Known-threats list on a running program | `respond_known_bad` → `known_bad::decide` | Exact SHA-256 match. Idle today: no list ships. | Only through a wrong list entry. |
| S6 | Ransomware tripwire | `canary::handle_fs_event`/`sweep` → `on_tamper` → `hunt` → `select_suspect` → `kill_if_still` | **Any** change or removal of **one** decoy (`.thenex_canary_01.docx`/`02.xlsx`, hidden, in every Desktop and Documents) → alert, recreate the decoy, then measure disk writes of **all** processes for 300 ms and end the busiest writer (> 4 KB) that is not pid 0/1/4/The Nex and not a "safe writer" name at a system path or signed. `may_terminate`: a signed program is spared **unless it is an interpreter** (python, node, powershell…). The program stopped does not have to be the one that touched the decoy. Cooldown 3 s. | JARVIS (python) writing notes while anything touches a decoy; a "tidy my Desktop/Documents" script that also moves hidden files; sync or copy tools rewriting Documents; a formatter over Documents. **Strongest suspect for a Python assistant.** |

### Moving a file (quarantine)

| # | Mechanism | Exact code path | Condition | How a developer's work hits it |
|---|---|---|---|---|
| Q1 | AI on new files in watched folders | `engine::scan_path` → `inspect_file` → `bin_ai::scan_and_respond` → `ai_policy::decide` → `quarantine::quarantine_file` | Watched: each user's Downloads, Desktop, `AppData\Local\Temp`, `C:\Windows\Temp`, the service's temp. Any file starting with `MZ` (every Windows program **and library**: .exe, .dll, **.pyd, .node**) or Mach-O, or named exe/dll/scr/sys/cpl/ocx/com/efi; not validly signed; score ≥ 0.65 → moved. | **PyInstaller apps unpack their .pyd/.dll files into `%TEMP%\_MEI…` at every launch**: scored and moved, so the app breaks on the next start. pip builds wheels in Temp. Projects kept on the Desktop: every build output is scored. |
| Q2 | Quick Scan | `engine::run_scan(Quick)` with the live config | Same rules as Q1 and Q3 on Downloads and Desktop. Full and scheduled scans use a report-only config and never act (`report_only` in `run_scan`). | Pressing Quick Scan with projects on the Desktop. |
| Q3 | Compressed-file check | `zip_bomb::scan_and_respond` → `quarantine_file` | Archive in a watched folder (or Quick Scan): ratio > 100:1 with ≥ 16 MB unpacked, > 5 GB declared, nested > 3 (jars +2), overlapping entries, header/directory mismatch, too many entries, malformed. | Highly compressible data (logs, sparse model or array files) zipped on the Desktop; odd zip writers. |
| Q4 | Known-threats list on a file | `known_bad::decide` → `quarantine_file` | Exact match; idle today. | — |
| Q5 | AI/list on a running program | S4/S5 | quarantines the program file wherever it is. | see S4 |

Every move goes through one function, `quarantine::quarantine_file`, which already refuses never-scan places.

### Deleting

| # | What | Code path | Condition | Verdict |
|---|---|---|---|---|
| D1 | Delete a quarantined file | `quarantine::delete_quarantined_file`, from the app (Quarantine, Delete, then a second click on that same file within a few seconds) and the CLI `--delete <id>` | Only on a person's request, one file at a time. | OK: explicit and per file. |
| D2 | **Mac uninstaller `--purge`** | `packaging/macos/uninstall_mac.sh` | `rm -rf` of the data folder **including Quarantine**, no warning; INSTALL.md tells people to use `--purge`. | **Deletes users' quarantined files.** Fix in Phase 2 D. |
| D3 | **Windows dev uninstall `-Purge`** | `scripts/uninstall_win.ps1` | `Remove-Item -Recurse` of the data folder including Quarantine. | Same problem (developer script). |
| D4 | Event log rotation | `quarantine::rotate_events_if_needed` (50 MB) | Older history deleted; files untouched. Side effect: the "you restored this" memory is lost after two rotations, so a restored file can be taken again. | History only. |
| D5 | Fresh-data set-aside on install | `platform::set_aside_planted` | Moves (never deletes) a pre-existing data folder's lists, logs and quarantine to `*.planted-N`. | Not lost, but those items no longer show in the app. |
| D6 | The Nex's own files | own decoys only, request folder cleanup, staging `.tmp` sweep, log rotation, Windows uninstaller (program files only; keeps ProgramData) | product files | OK. |

Not found anywhere: a quarantine retention or auto-purge rule, an updater, a scheduled scan that
acts (scheduled = report-only), code that edits anyone else's startup entries (it adds and removes only its own two Run values, `TheNexNotifier` and `TheNexTray`) (`startup.rs` only reads; its only
child processes are read-only system queries).

### Ranking for "it keeps taking my Python project's files"

1. **Q1 + S4 (AI on developer output)** if JARVIS is packed with PyInstaller or lives on the Desktop:
   unpacked .pyd/.dll in Temp and unsigned builds look like packed malware to the model.
2. **S6 (tripwire)**: a Python program can be stopped even when signed, and it does not have to
   touch a decoy, only be the busiest writer at that moment.
3. **S1/S2 (command guard)**: hidden-window PowerShell with a second weak sign, or with a Desktop/AppData path, a URL or a registry path anywhere on its command line.
4. Q3 only for unusual archives. No retention or updater cause exists.

None of this could be checked against Aarav's real event log from here: these are the code paths
that can do it, ranked by how well they fit a Python voice assistant.

### What the independent critic added to Phase 0

Three critics (processes, files, outside the engines) read the code against the tables above.
Corrections already made in place: S1's example, the startup-entry sentence, ranking item 3.
New ways The Nex could stop or move a developer's things:

- **S1 payload words are searched in the whole command line, data included**: `hkcu:`, `hklm:`,
  `https:`, `curl `, `iwr `, `irm `, `gc ` and more. `irm ` also matched inside "confirm ". A hidden
  window that only writes a registry value or prints a URL could be ended.
- **S3 ran on Windows too**: `python3.12.exe` matched the macOS Python rule, so a command line with
  `b64decode` was ended. The macOS rules also stop `osascript ... with hidden answer` and
  `do shell script` touching /tmp/.
- **Never-scan and Always allow do not cover the command guard or the tripwire**, so a developer
  who listed their project after a first incident was still stopped.
- **S6 also fires when a decoy cannot be read** (held open by a backup or sync tool, permissions
  changed), and on Windows "disk writes" are all I/O writes, network and pipes included: a voice
  assistant streaming audio counts as a busy writer.
- **S2 also happens whenever the command guard is switched back on**, at every install and app
  "Install" click, before look-only mode can be switched on.
- **S4 is not only PyInstaller**: any unsigned launcher or interpreter outside Program Files or
  System32 (venv `Scripts\*.exe` stubs, uv/conda/pyenv-win Python) qualifies.
- **Q1 also watches the top level of every Documents folder**, re-scores a folder that is created,
  renamed, moved or unzipped (to any depth), and "archive" means any `PK` file (.docx, .whl, .npz,
  .pt). For one-file PyInstaller builds, Restore does not stick: each start unpacks to a new
  `_MEI<random>` folder.
- **Q2 can start without anyone pressing it**: from another signed-in computer, the tray, the
  command line, or any local program dropping `requests\quick-scan`.
- **`--console` / `--watch-dir <dir>`** run a second, acting engine and plant decoys in that folder.
- **Look-only silently turned off when settings.json could not be read at start.**
- **D5 set-aside** can happen on any `--install` and drops the never-scan list, Always allow and
  look-only mode along with the planted items.
- **Quarantine and Restore change a file's read-only flag, ACL and owner on Windows.**

## Phase 2: Developer Safety (order A, D, C, B, E)

Everything below is in code with unit tests; GitHub CI is the only compiler (see "Where this
round runs"). Nothing was installed on this PC.

**A. Trusted work folders (trust places, not names).** A second protected list,
`trusted_folders.json`, kept exactly like the never-scan list (administrator only, links
resolved, read with the same owner checks). Unlike never-scan, a work folder is still watched
and every finding is still reported; nothing in it is stopped, moved or deleted. It is enforced
at the choke points, so no engine can forget it: `ai_policy::spare_work` after every AI and
known-list verdict, the zip check, and `quarantine_file` itself refuses a file in a work folder.
Refused as too broad: a whole drive, anything on another disk on a Mac (`/Volumes/...`) and,
on Windows, a removable, CD/disk-image or network drive (checked when the folder is added), a
home folder, Desktop, Documents or any OneDrive folder themselves (a project inside them is fine),
Downloads, AppData and the Mac's Public folder and anything in them, ProgramData, Program Files,
the system folders and everything the never-scan list refuses. A link
inside a work folder that points elsewhere is not trusted. Nothing is trusted by name.
CLI: `--trust-folder`, `--untrust-folder`, `--list-work-folders`. App: Settings > Exceptions.

**D. Never lose a file.** A first install (or one whose old settings were set aside) starts in
look-only mode on Windows and macOS. A settings file that exists but cannot be read means
look-only, and it is read again every second until it can be. `uninstall_mac.sh --purge` and `uninstall_win.ps1 -Purge` keep the
Quarantine folder and say where it is. Quarantine was already a reversible move, never a delete.

**C. False alarms fixed at the source.**
- Command guard: a short sign (`irm `, `iwr `, `gc `, `curl `, `wget `, `iex `) counts only as a
  word of its own; Windows programs are never judged by the macOS rules; a command line that was
  already running when protection started (service restart, switching the guard back on, a new
  install) is reported, not ended, the same rule the AI already had.
- Tripwire: a program is stopped only when two different decoys change within two minutes. One
  changed decoy is reported with the busiest writer named; a decoy that cannot be read is
  reported only. A stopping hunt is never held back by the cooldown of a reporting one, and the
  moment The Nex ignores after rewriting a decoy now covers only that decoy, so a second decoy
  changed in the same instant counts at once.
- AI: Python and Node.js modules (`.pyd`, `.node`) are reported, never moved, when the file's own
  header says it is a library (a DLL, or a Mach-O bundle or dylib). They cannot start by
  themselves, and a one-file PyInstaller build unpacks hundreds of them on every start. A program
  renamed to `.pyd` is still a program and is quarantined as before.
- Not changed, on purpose: `-ExecutionPolicy Bypass` spelled out stays a non-sign; the payload
  word list stays (it catches real stagers). Work folders are the fix for a developer's own
  hidden-window scripts.

**B. Process chains (redesigned after the critic, see below).** A process counts as the owner's
work only by facts a program cannot choose for itself:
- the program file the system reports for it is in a work folder (a venv, a build in `dist\`, a
  PyInstaller folder build); or
- that program file is an interpreter (Python, Node, PowerShell, Windows Script Host, a shell;
  known by the file that runs, never by the name it was started under) whose command line passes
  the strict rules the startup check already uses (`startup::script_of`: only known harmless
  options, then a script given by its full path), the script is an existing file in a work
  folder, and nothing in its environment makes that interpreter load other code first
  (`PYTHONPATH`, `NODE_OPTIONS`, `DYLD_INSERT_LIBRARIES` and the like); or
- on macOS only, it was started (up to three levels up) by such a process, with start times that
  rule out a reused process number.
`cmd /c` never earns trust (the rest of its line can run anything), a relative script is never
resolved against the working folder (a program can change its own), and on Windows a parent
proves nothing (the program that starts a process can name any of its owner's processes as the
parent). Applied to the command guard, the AI on running programs (and to the other copies
`kill_all_with_exe` would end) and the tripwire.
What this means for a developer on Windows: a hidden command a trusted program starts is judged
on its own. Put the commands in a `.ps1` file in the project and run it with
`-NoProfile -File <full path>` (trusted), or start PowerShell with the `CREATE_NO_WINDOW` flag
instead of `-WindowStyle Hidden` (no longer a weak sign). Start Python with the script's full
path (`python C:\...\main.py`), not `python main.py`.
Trade-off, stated plainly: a malicious script placed inside a trusted folder (for example a
package's install script under `node_modules`) is also only reported. Everything is still logged
and notified.

**E. Developer setup.** Settings > Exceptions has a "Trusted work folders" panel: paste a path or
press "Find my projects" (folders one level inside home, Desktop, Documents, source, repos,
Projects, dev, code and OneDrive with `.git`, `pyproject.toml`, `requirements.txt`,
`package.json`, `Cargo.toml`, a Unity or an Unreal project). Each one is confirmed in two steps
and approved as an administrator; nothing is trusted automatically. The panel tells PyInstaller
users to build with `--onedir`. Look-only mode is the other preset; both are one switch.

### What the independent critic found in Phase 2, and what was done

Three lenses: security, compile and correctness, and "does it protect a developer's work".

| Finding | Done |
|---|---|
| Any program could pass as the owner's work by putting a trusted folder on its command line: the interpreter was taken from `argv[0]`, and the folder itself counted as a script | Fixed: the interpreter is known by its reported program file; the script must be an existing file, given by its full path after known harmless options only (`startup::script_of`) |
| A program could change its working folder into a trusted one, and a relative script was resolved there | Fixed: relative scripts are never trusted |
| On Windows a program can name a trusted process as its parent and inherit its trust | Fixed: no inherited trust on Windows; on macOS the parent is the real one |
| `NODE_OPTIONS`, `PYTHONPATH` and similar make a trusted script's interpreter run other code first | Fixed: such settings for that interpreter (and `DYLD_`/`LD_` for any) void the trust |
| `.pyd`/`.node` were spared by name only | Fixed: the header must say library |
| Two decoys changed within 2 s counted as one, so a stop could wait up to 30 s | Fixed: only the decoy just rewritten is ignored |
| On macOS a process running since start-up could `exec` into a new dangerous command and be spared | Fixed: spared only while it is still the program it was at start-up |
| A momentary read error left look-only mode on until a setting changed | Fixed: the file is read again every second until it can be |
| A folder on a removable, network or disk-image volume was trusted by its mount name | Fixed: refused on macOS (`/Volumes/...`) and on Windows removable, CD and network drives. Limit: most external USB disks and mounted VHD images report themselves as fixed disks and are not recognised |
| Business OneDrive (`OneDrive - <Org>`) and its Desktop and Documents could be trusted whole | Fixed |
| The Mac's Public folder (with its Drop Box anyone can write to) could be trusted | Fixed |
| Python `-X utf8`, `-W ignore`, `node -r x`: an option's value was taken as the script (compile lens) | Fixed with the strict parser: such a line is not trusted by script (it may still be trusted by its program file) |
| An interpreter outside the project (a uv-managed `python.exe`) could be quarantined while a trusted project runs on it | Fixed: when a work copy was left running, the file is not moved (`NOT_QUARANTINED`) |
| The app's own Install button, and the Windows installer for its first seconds, ran without look-only mode | Fixed: `--install` writes look-only settings before the service starts when there are none |
| A planted `trusted_folders.json` survived the fresh-data set-aside | Fixed: it is set aside with the other lists |
| On Windows the app said a folder was trusted even when the running service was too old to read the list | Fixed: refused with "older than this app, reinstall it" |
| A project folder dropped on the Exceptions page went to Never scan | Fixed: a folder that can be a work folder goes to Trusted work folders; anything else to Never scan; both are confirmed |
| `~\` and `~/` did not work on Windows; the Mac administrator prompt showed a raw command for trusting | Fixed |
| Not fixed: a one-file PyInstaller build's unpacked DLLs in the temporary folder can still be quarantined (the temporary folder cannot be trusted) | Stated in the panel and the README: build with `--onedir` |
| Not fixed: debugger launchers (`debugpy`, `pydevd`) and `python -m` are not recognised as the project's script | Stated: start the script by its full path |

## Phase 3: plain language

The five checks are now the Known threats check, the Compressed file check, the New program check
(AI), the Sneaky command guard and the Ransomware tripwire. Each has one plain sentence, with its
technical name underneath, on the Protection page, and the same names are used in the setup list,
the help assistant, the file check, the summary report, the menu bar, the Windows tray and the
website. Dry run is "Look-only mode (dry run)". Desktop notifications, the tray tooltip and the
summary report now say what happened in words ("Look-only mode, nothing done", "Moved to
quarantine") instead of codes; the event log keeps the codes. The README is short and plain and
lists what The Nex cannot do; the long technical README came back as `docs/TECHNICAL.md` (the
round-1 note above says it was gone; it is not any more). INSTALL.md says a first install is
look-only and explains trusted work folders.

### What the independent critic found in Phase 3, and what was done

Two lenses: plain names everywhere, and is the README true.

| Finding | Done |
|---|---|
| Old names left: Windows tray "Protected (dry run)", website, notifications and tooltip codes, "known-malware list" in Restore and file-check messages, setup list, Home, Never-scan text, privacy page, summary report, help assistant, Computers page, menu bar, service description, installer title, INSTALL.md | Fixed |
| Home card said "Stopped" in look-only mode | Fixed: it says "Found" |
| README pointed at v0.4.1, which has none of this | Fixed: says these come in the next release |
| README said only a Full Scan looks outside the watched folders; the AI stops new programs anywhere | Fixed |
| README left out the online account and what it sends | Fixed |
| README said a list of known threats could be installed; it cannot | Fixed |
| README said no detection rate was measured; EMBER2024 rates are in docs/TECHNICAL.md | Fixed: points there, and says no real-computer rate exists |
| README left out: programs already running are only reported, nothing is blocked before it runs, Full Disk Access on a Mac, full command paths, which folders cannot be trusted | Fixed |
| Purge kept only a folder named exactly `Quarantine` | Fixed: every `Quarantine*` folder with files is kept |
| Kept on purpose: event-type labels in the Activity list ("Dangerous command", "Trick zip file") | They name what happened, not a check |

## Phase 4: build, acceptance and the final critic

CI (GitHub, the only compiler here), commit 3a40286: Windows passed everything (format, compile,
every test, every live check, the installer build and the install/uninstall test on the runner,
including the first-install Look-only check). Commit 9c462aa: format and compile passed; one new
unit test (it read a temporary file's identity, which Windows does not report) and live check 14
(it looked for the old "known-malware list" wording) failed and were fixed in ac925a8. Live check
15, the stand-in developer project in a trusted work folder, passed on Windows. macOS did not run
on any of these commits: GitHub had no macOS runner ("not acquired by Runner ... capacity").

### What the independent final critic found, and what was done

| Finding | Done |
|---|---|
| Blocker: a program was taken for an interpreter by its file's name, so `%LOCALAPPDATA%\x\python.exe` given a work-folder file counted as work | Fixed: the script route needs an interpreter the system vouches for by place or signature (`platform::is_trusted_binary`), as the startup check already did |
| On Windows `\Users\...\main.py` (no drive letter) was checked on C: but run on the interpreter's drive | Fixed: a drive letter is required |
| A program file in a work folder was trusted whatever it was told: a venv's python with `-c`, `electron.exe` in `node_modules`, a test runner told to load a module | Partly fixed: interpreters are never trusted by place, and nothing in `node_modules`, `site-packages`, `.venv`, `venv`, `env` or `vendor` is trusted. Not fixed, stated in the README: the project's own scripts told to run other code (a framework's shell, a test runner's options after the script) |
| The environment is read when a process is judged, and a process can change it before then | Limit stated. The tripwire, the last line against ransomware, now spares only a program file of the owner's own in a work folder, never a script's interpreter |
| A file left in place was shown as "moved to quarantine" | Fixed: its own words in notifications, the app and the help assistant |
| macOS exec: the fix covered only the command guard, and only a change of program | Fixed: the AI's "already running" and the copies `kill_all_with_exe` spares use it too, and the start-time command line must also be the same |
| Any `PYTHONPATH` or `NODE_OPTIONS` voided the trust | Fixed: only search paths outside the work folders, and `NODE_OPTIONS` that load a module |
| USB wording overstated what is refused | Fixed in the README, the app and this log |
| A universal (fat) Mac `.node` was not seen as a library | Fixed: the first slice's header is read |
| Not fixed, stated here: a DLL named `.pyd` can be run with `rundll32`, which the command guard does not judge; such a file is reported, not moved | |
| `onedrive*` also refused a project folder such as `OneDriveSync` | Fixed: `onedrive` and `onedrive - *` only |
| Home card said "Stopped" for findings that were only reported | Fixed: it says "Threats" |
