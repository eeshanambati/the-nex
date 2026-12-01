# Adding a new protection (sprint pattern)

Every new protection in the `sprint/core-antivirus` sprint registers itself the same way, so that eighteen
branches merge without fighting. Read the existing code for the exact shapes: this guide says *where* things go.

## 1. Your own files first
- Core logic: a new module `crates/the-nex-core/src/<module>.rs` (or `crates/the-nex-gui/src/<module>.rs` for
  something only the desktop app does). Put unit tests at the bottom of that file.
- Page logic: a new `ui/<module>.js` loaded from `ui/index.html` with one `<script>` line, if you need more than a
  few lines of UI.
- Node tests: `scripts/test_<module>.js`. CI runs every `scripts/test_*.js` on Windows and macOS automatically.
- Python tooling: `scripts/<name>.py`, run with `python -I`, with a `--self-test` mode.
- Documentation: `docs/features/<id>.md` (what it does in plain words, its setting and default, what it never
  does, the tests that prove it, what is not done). The lead merges these into `FEATURES.md`.

## 2. Shared files: small hunks, marked
Shared files may only get **small, local** additions, each with a comment `sprint <id>: <plain name>` so a merge
can keep both sides. Never reformat, reorder or rewrite existing lines in a shared file.

| What | Where | How |
|---|---|---|
| Module | `crates/the-nex-core/src/lib.rs` | one `pub mod <module>;` line |
| On/off setting | `config.rs`: `Toggles` (field `<module>_enabled: bool`), its `Default`, the `Engine` enum and its `set` match, the runtime atomics, the `--set <module>=on\|off` parser and the usage text | follow `zip_bomb_enabled` exactly, one line per place |
| Hook into watching or scanning | `engine.rs` | one call into your module at the point where a file is judged; no logic in `engine.rs` |
| Desktop command | `crates/the-nex-gui/src/main.rs` | one `#[tauri::command]` in your own module, one line in `generate_handler!` |
| Settings row | `ui/app.js` `ENGINES` lists (plain name, one-line description, technical name for Advanced) and the `ENGINE` key map | one row each |
| Activity entries | event `threat_type` strings `UPPER_SNAKE`, with a plain label where `ui/app.js` and `ui/bot.js` (`TYPE_NOTES`) name types | one row each |
| Assistant knowledge | `ui/bot.js` `TYPE_NOTES` for each new event type; `APP_FACTS` in `crates/the-nex-gui/src/assistant.rs` gets one short sentence per protection (merges collect them) | one line each |

Owners: **CI** (`.github/workflows/ci.yml`) belongs to F3 only; the **website** (`web/`) to F4 only; `FEATURES.md`,
`README.md`, `UPGRADE_LOG.md` and the release notes to the lead only.

## 3. Rules every protection follows
- **Off by default, report only when on.** New switches default to off unless your feature text says otherwise.
  When on, the protection records and alerts; it never stops, moves or deletes anything unless a separate,
  explicit, administrator-approved setting says so.
- **The core count stays "N of 5".** The five original checks are the ones counted on Home, in the status
  headline and by the assistant. New protections appear as extra, report-only checks and never change that count.
- **Respect the owner's lists.** Skip anything on the never-scan list (`skiplist.rs`) and only report inside
  trusted work folders (Round 2). Never trust a program because of its name.
- **Lowering protection needs an administrator** and lives in the protected data folder, like the allow list.
- **Plain words** for every name, message and setting (a 14 to 16 year old understands it); technical names only
  under Advanced. Anything not working by the deadline is hidden or labelled "not active yet".
- **Tests:** a bad example, a clean example, a malformed input, a huge or slow input, and a normal-user attempt to
  weaken protection, where that applies. Harmless stand-ins only: never real malware.

## 4. Building on this PC
Smart App Control blocks locally built programs, so Rust cannot be compiled or tested here. Run `cargo fmt --all`
and keep `cargo fmt --all -- --check` clean; check every API you use against the crate sources in
`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/` and the existing code; GitHub CI (Windows and macOS,
`-D warnings`) is the compiler. Node (`node scripts/test_*.js`) and Python (`python -I`) run locally.
