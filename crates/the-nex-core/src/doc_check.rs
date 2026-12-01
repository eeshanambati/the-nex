//! Script and document check, documents part (sprint F12).
//!
//! Looks inside Office documents (.docx/.docm/.xlsx/.xlsm/.pptx/.pptm and the older .doc/.xls/.ppt),
//! PDF files and zip archives for the tricks attackers use: macros that run by themselves,
//! macros that start programs or download files, templates loaded from the internet, PDF
//! scripts that run on opening, and PDF "launch a program" actions.
//!
//! Report only: it never opens a document in its program, never runs, follows or downloads
//! anything, and never moves or deletes a file. Every read is bounded (bytes, entries, depth and
//! time), so a damaged, huge or deliberately slow file costs a fixed amount of work. What could
//! not be read (a password-protected entry, a file over the limits) is said to be "not checked",
//! never called clean.

use crate::config::{AppConfig, Engine};
use crate::quarantine::{self, Severity, ThreatEvent};
use crate::zip_bomb;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::time::{Duration, Instant};
use zip::ZipArchive;

/// Activity entry type for a document that looks risky.
pub const THREAT_TYPE: &str = "DOCUMENT_SUSPECT";

/// Bytes read from one PDF, one older Office file, or one entry inside a zip.
const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Decompressed bytes read in total for one file on disk, nested entries included. The same
/// figure as the compressed-file check's own sampling budget, so the two together stay bounded.
const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Entries a zip may declare before its contents are left unchecked (said so, not called clean).
const MAX_DECLARED_ENTRIES: u64 = 50_000;
/// Central directory size above which the contents are left unchecked.
const MAX_CD_BYTES: u64 = 16 * 1024 * 1024;
/// Entries looked at inside one zip.
const MAX_ENTRIES_LOOKED_AT: usize = 5_000;
/// Zips inside zips: the file itself is depth 0.
const MAX_DEPTH: u32 = 3;
/// A whole check stops here and says it is partial.
const TIME_BUDGET: Duration = Duration::from_secs(5);
/// Counting stops here: enough to say "many".
const MAX_COUNT: usize = 1_000;
/// Reasons and not-checked notes kept per file.
const MAX_NOTES: usize = 20;
/// Pieces of `Chr(` above this many in macro text read as deliberately scrambled.
const CHR_PIECES_SCRAMBLED: usize = 40;

const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// File name endings this check looks at (lower case, without the dot).
pub const DOCUMENT_EXTENSIONS: &[&str] = &[
    "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "xlam", "pptx", "pptm", "potx",
    "potm", "ppsx", "ppsm", "doc", "dot", "xls", "xlt", "ppt", "pps", "pdf", "zip",
];

/// What a finding is about, for the rules below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    /// A macro named to run by itself when the document opens or closes.
    AutoRun,
    /// Macro text that starts programs or downloads files.
    Behaviour,
    /// Macro text that hides what it does.
    Scrambled,
}

/// Macro text rules, as data: the text looked for (lower case) and what it means. Matching
/// ignores case and tolerates the single zero byte that VBA's own compression puts between runs
/// of plain text, and the zero bytes of UTF-16 text. The plain wording is per group, in
/// `macro_reasons`.
#[rustfmt::skip]
const MACRO_RULES: &[(&str, Group)] = &[
    ("autoopen", Group::AutoRun),
    ("auto_open", Group::AutoRun),
    ("autoexec", Group::AutoRun),
    ("autoclose", Group::AutoRun),
    ("auto_close", Group::AutoRun),
    ("document_open", Group::AutoRun),
    ("document_close", Group::AutoRun),
    ("workbook_open", Group::AutoRun),
    ("wscript.shell", Group::Behaviour),
    ("shellexecute", Group::Behaviour),
    ("shell(", Group::Behaviour),
    ("urldownloadtofile", Group::Behaviour),
    ("xmlhttp", Group::Behaviour),
    ("winhttprequest", Group::Behaviour),
    ("adodb.stream", Group::Behaviour),
    ("powershell", Group::Behaviour),
    ("cmd.exe", Group::Behaviour),
    ("mshta", Group::Behaviour),
    ("certutil", Group::Behaviour),
    ("regsvr32", Group::Behaviour),
    ("rundll32", Group::Behaviour),
    ("strreverse", Group::Scrambled),
    ("callbyname", Group::Scrambled),
];

/// Relationship types that load something when an Office document opens. An outside address
/// on one of these is template injection (or a remote object) and is reported.
const REMOTE_LOAD_TYPES: &[&str] = &["/attachedtemplate", "/oleobject", "/frame", "/subdocument"];

/// Address beginnings that point at another computer (the internet or a network share).
const REMOTE_TARGETS: &[&str] = &["http://", "https://", "\\\\", "//"];

/// Relationship types where a file on this computer is an ordinary "Paste link" (a linked Excel
/// range or frame), so a `file://` target there is detail, not an alert.
const LOCAL_LINK_TYPES: &[&str] = &["/oleobject", "/frame"];

/// Endings of a web address that downloads a program or script.
const PROGRAM_ENDINGS: &[&str] = &[
    ".exe", ".scr", ".msi", ".bat", ".cmd", ".com", ".pif", ".hta", ".js", ".jse", ".vbs", ".vbe",
    ".wsf", ".ps1", ".dll", ".jar", ".lnk",
];

/// One reason a document was flagged, in plain words, with its technical name for Advanced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub plain: String,
    pub technical: String,
    /// A strong reason is reported on its own; a weak one only adds detail to a report.
    pub strong: bool,
}

/// What the check found in one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocReport {
    pub reasons: Vec<Reason>,
    /// Parts that could not be read, such as password-protected entries. Never called clean.
    pub not_checked: Vec<String>,
    /// True when a limit (size, entries, depth or time) stopped the check early.
    pub partial: bool,
}

impl DocReport {
    /// True when at least one strong reason was found.
    pub fn is_suspect(&self) -> bool {
        self.reasons.iter().any(|r| r.strong)
    }

    /// Plain-language verdict. Never says "clean": at most "nothing risky found".
    pub fn verdict(&self) -> &'static str {
        if self.is_suspect() {
            "looks risky"
        } else if !self.not_checked.is_empty() || self.partial {
            "partly checked"
        } else {
            "nothing risky found"
        }
    }

    /// One line for the activity list: plain reasons first, technical names after.
    pub fn summary(&self) -> String {
        let plain: Vec<&str> = self.reasons.iter().map(|r| r.plain.as_str()).collect();
        let technical: Vec<&str> = self.reasons.iter().map(|r| r.technical.as_str()).collect();
        let mut line = plain.join(" ");
        if !self.not_checked.is_empty() {
            line.push_str(&format!(" Not checked: {}.", self.not_checked.join("; ")));
        }
        if self.partial {
            line.push_str(" Only part of the file was checked (it is very large or slow to read).");
        }
        line.push_str(&format!(" [Advanced: {}]", technical.join(", ")));
        line
    }

    fn add(&mut self, plain: impl Into<String>, technical: impl Into<String>, strong: bool) {
        let technical = technical.into();
        if self.reasons.len() < MAX_NOTES && !self.reasons.iter().any(|r| r.technical == technical)
        {
            self.reasons.push(Reason {
                plain: plain.into(),
                technical,
                strong,
            });
        }
    }

    fn not_checked(&mut self, what: String) {
        if self.not_checked.len() < MAX_NOTES {
            self.not_checked.push(what);
        } else {
            self.partial = true;
        }
    }

    /// Takes what a document inside an archive showed, naming where it was found.
    fn absorb(&mut self, inner: &str, other: DocReport) {
        for r in other.reasons {
            self.add(
                format!("Inside \"{inner}\": {}", r.plain),
                format!("{inner}: {}", r.technical),
                r.strong,
            );
        }
        for n in other.not_checked {
            self.not_checked(format!("{inner}: {n}"));
        }
        self.partial |= other.partial;
    }
}

/// True for the file types this check looks at, by name ending.
pub fn is_document_name(path: &Path) -> bool {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .is_some_and(|e| DOCUMENT_EXTENSIONS.contains(&e.as_str()))
}

/// The engine's hook (one call per place a file is judged). Off unless the owner switched on
/// "Script and document check". Report only: records an activity entry, changes nothing.
/// `live` = the file was just written, so wait until the writer has finished.
pub fn check_and_report(cfg: &AppConfig, path: &Path, live: bool) {
    if !cfg.engine_enabled(Engine::ScriptDocCheck) || !is_document_name(path) {
        return;
    }
    if cfg.is_skipped(path) || (live && !zip_bomb::wait_for_file_ready(path)) {
        return;
    }
    // A fault in this check must never stop the scan or the watcher that called it.
    let checked = panic::catch_unwind(AssertUnwindSafe(|| inspect_path(path)));
    let Ok(Some(report)) = checked else {
        return;
    };
    if report.is_suspect() {
        quarantine::record_event(
            cfg,
            ThreatEvent::new(
                THREAT_TYPE,
                Severity::Medium,
                path.display().to_string(),
                "ALERT_RAISED",
                format!("This document {}. {}", report.verdict(), report.summary()),
            ),
        );
    } else if !report.not_checked.is_empty() {
        crate::logger::info(format!(
            "document check: {} partly checked; not checked: {}",
            path.display(),
            report.not_checked.join("; ")
        ));
    }
}

/// Checks one file on disk. Links are never followed. `None` when it cannot be opened.
pub fn inspect_path(path: &Path) -> Option<DocReport> {
    let mut file = quarantine::open_nofollow(path).ok()?;
    let deadline = Instant::now() + TIME_BUDGET;
    let mut budget = MAX_TOTAL_BYTES;
    let mut head = [0u8; 8];
    let got = read_up_to_into(&mut file, &mut head);
    file.seek(SeekFrom::Start(0)).ok()?;
    if head[..got].starts_with(b"PK") {
        let mut report = DocReport::default();
        inspect_zip(BufReader::new(file), 0, &mut budget, deadline, &mut report);
        return Some(report);
    }
    let mut bytes = Vec::new();
    let read = file.take(MAX_READ_BYTES + 1).read_to_end(&mut bytes).ok()?;
    let mut report = inspect_flat(&bytes[..read.min(MAX_READ_BYTES as usize)]);
    report.partial |= read as u64 > MAX_READ_BYTES;
    Some(report)
}

/// Checks a file already in memory (tests, and entries read out of archives).
pub fn inspect_bytes(bytes: &[u8]) -> DocReport {
    let deadline = Instant::now() + TIME_BUDGET;
    let mut budget = MAX_TOTAL_BYTES;
    inspect_bytes_at(bytes, 0, &mut budget, deadline)
}

fn inspect_bytes_at(bytes: &[u8], depth: u32, budget: &mut u64, deadline: Instant) -> DocReport {
    if bytes.starts_with(b"PK") {
        let mut report = DocReport::default();
        inspect_zip(Cursor::new(bytes), depth, budget, deadline, &mut report);
        report
    } else {
        inspect_flat(bytes)
    }
}

fn read_up_to_into(reader: &mut impl Read, buf: &mut [u8]) -> usize {
    let mut got = 0;
    while got < buf.len() {
        match reader.read(&mut buf[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    got
}

/// A PDF or an older (OLE) Office file; anything else is left alone.
fn inspect_flat(bytes: &[u8]) -> DocReport {
    let mut report = DocReport::default();
    if bytes.starts_with(&OLE_MAGIC) {
        inspect_ole(bytes, &mut report);
    } else if is_pdf(bytes) {
        inspect_pdf(bytes, &mut report);
    }
    report
}

// ---------------------------------------------------------------- Office: macros

/// An older Office file, or the vbaProject.bin inside a newer one. No full parser: the VBA
/// project is recognised by its stream names and its `Attribute VB_` text.
fn inspect_ole(bytes: &[u8], report: &mut DocReport) {
    let low = bytes.to_ascii_lowercase();
    if count_loose(&low, b"encryptedpackage", 1) > 0 {
        report.not_checked(
            "the document is password-protected, so its contents were not checked".into(),
        );
        return;
    }
    let has_vba =
        count_loose(&low, b"_vba_project", 1) > 0 || count_loose(&low, b"attribute vb_", 1) > 0;
    if has_vba {
        report.add(
            "It contains macros (small programs inside the document).",
            "VBA project present",
            false,
        );
        macro_reasons(&low, report);
    }
}

/// Macro text rules on lower-cased macro container bytes.
fn macro_reasons(low: &[u8], report: &mut DocReport) {
    let mut auto = Vec::new();
    let mut behaviour = Vec::new();
    let mut scrambled = Vec::new();
    for &(needle, group) in MACRO_RULES {
        if count_loose(low, needle.as_bytes(), 1) > 0 {
            match group {
                Group::AutoRun => auto.push(needle),
                Group::Behaviour => behaviour.push(needle),
                Group::Scrambled => scrambled.push(needle),
            }
        }
    }
    if count_loose(low, b"chr(", CHR_PIECES_SCRAMBLED + 1) > CHR_PIECES_SCRAMBLED {
        scrambled.push("many chr() pieces");
    }
    if !auto.is_empty() {
        report.add(
            "A macro is set to run by itself as soon as the document is opened or closed.",
            format!("auto-run macro: {}", auto.join(", ")),
            true,
        );
    }
    if !behaviour.is_empty() {
        report.add(
            "A macro can start other programs or download files from the internet.",
            format!("shell/download strings: {}", behaviour.join(", ")),
            true,
        );
    }
    if !scrambled.is_empty() {
        report.add(
            "The macro text looks deliberately scrambled to hide what it does.",
            format!("obfuscation: {}", scrambled.join(", ")),
            false,
        );
    }
}

// ---------------------------------------------------------------- Office and archives: zip

/// Reads the end-of-central-directory record so a zip that declares a huge number of entries
/// (or a huge directory) is left unchecked before any directory parsing starts.
fn zip_is_reasonable<R: Read + Seek>(reader: &mut R) -> Option<bool> {
    let len = reader.seek(SeekFrom::End(0)).ok()?;
    let tail_len = len.min(22 + u16::MAX as u64);
    reader.seek(SeekFrom::Start(len - tail_len)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    reader.read_exact(&mut tail).ok()?;
    let at = tail
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06".as_slice())?;
    let field = |off: usize, n: usize| -> Option<u64> {
        let b = tail.get(at + off..at + off + n)?;
        Some(b.iter().rev().fold(0u64, |acc, &x| (acc << 8) | x as u64))
    };
    let entries = field(10, 2)?;
    let cd_size = field(12, 4)?;
    reader.seek(SeekFrom::Start(0)).ok()?;
    // 0xFFFF / 0xFFFFFFFF mean "see the ZIP64 record": treated as too many, said so.
    Some(entries < 0xFFFF && entries <= MAX_DECLARED_ENTRIES && cd_size <= MAX_CD_BYTES)
}

fn inspect_zip<R: Read + Seek>(
    mut reader: R,
    depth: u32,
    budget: &mut u64,
    deadline: Instant,
    report: &mut DocReport,
) {
    match zip_is_reasonable(&mut reader) {
        Some(true) => {}
        Some(false) => {
            report.not_checked("it holds too many files to look inside".into());
            return;
        }
        // Damaged or not really a zip: nothing to read, nothing claimed.
        None => return,
    }
    let Ok(mut archive) = ZipArchive::new(reader) else {
        return;
    };
    let mut embedded = 0usize;
    for index in 0..archive.len() {
        if index >= MAX_ENTRIES_LOOKED_AT || Instant::now() > deadline || *budget == 0 {
            report.partial = true;
            break;
        }
        let (name, encrypted, is_dir) = match archive.by_index_raw(index) {
            Ok(entry) => (entry.name().to_string(), entry.encrypted(), entry.is_dir()),
            // A damaged entry: the rest is still looked at, and the report says it is partial.
            Err(_) => {
                report.partial = true;
                continue;
            }
        };
        if is_dir {
            continue;
        }
        let low = name.to_ascii_lowercase();
        let shown = display_name(&name);
        let wanted = low.ends_with("vbaproject.bin")
            || low.ends_with(".rels")
            || is_document_name(Path::new(&low));
        if low.contains("/macrosheets/") {
            report.add(
                "It contains old-style Excel macro sheets (small programs inside the file).",
                "XLM macro sheet",
                false,
            );
        }
        if (low.contains("/embeddings/") && low.contains("oleobject")) || low.contains("/activex/")
        {
            embedded += 1;
        }
        if !wanted {
            continue;
        }
        if encrypted {
            report.not_checked(format!("\"{shown}\" is password-protected, not checked"));
            continue;
        }
        let Some(bytes) = read_entry(&mut archive, index, budget, report) else {
            report.not_checked(format!("\"{shown}\" could not be read, not checked"));
            continue;
        };
        if low.ends_with("vbaproject.bin") {
            report.add(
                "It contains macros (small programs inside the document).",
                "vbaProject.bin present",
                false,
            );
            macro_reasons(&bytes.to_ascii_lowercase(), report);
        } else if low.ends_with(".rels") {
            rels_reasons(&bytes, report);
        } else if depth + 1 >= MAX_DEPTH {
            report.not_checked(format!("\"{shown}\" is packed too deep to look inside"));
        } else {
            let inner = inspect_bytes_at(&bytes, depth + 1, budget, deadline);
            report.absorb(&shown, inner);
        }
    }
    if embedded > 0 {
        report.add(
            "It has objects or controls embedded inside it.",
            format!("embedded OLE/ActiveX parts: {}", embedded.min(MAX_COUNT)),
            false,
        );
    }
}

/// Reads one entry, bounded by the per-entry cap and what is left of the file's budget.
fn read_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    budget: &mut u64,
    report: &mut DocReport,
) -> Option<Vec<u8>> {
    let cap = MAX_READ_BYTES.min(*budget);
    let entry = archive.by_index(index).ok()?;
    let mut bytes = Vec::new();
    let read = entry.take(cap + 1).read_to_end(&mut bytes).ok()? as u64;
    if read > cap {
        bytes.truncate(cap as usize);
        report.partial = true;
    }
    *budget = budget.saturating_sub(read.min(cap));
    Some(bytes)
}

/// Relationships that load a template or object from outside the document when it opens.
fn rels_reasons(bytes: &[u8], report: &mut DocReport) {
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let mut found = 0usize;
    let mut example = String::new();
    let mut local_links = 0usize;
    for chunk in text.split("<relationship").skip(1).take(MAX_COUNT) {
        let element = chunk.split('>').next().unwrap_or("");
        let kind = attribute(element, "type").unwrap_or("");
        let target = attribute(element, "target").unwrap_or("");
        let external = attribute(element, "targetmode").is_some_and(|m| m == "external");
        let loads = REMOTE_LOAD_TYPES.iter().any(|t| kind.ends_with(t));
        if !external || !loads {
            continue;
        }
        let remote = REMOTE_TARGETS.iter().any(|p| target.starts_with(p));
        let local = target.starts_with("file://");
        if local && LOCAL_LINK_TYPES.iter().any(|t| kind.ends_with(t)) {
            local_links += 1;
        } else if remote || local {
            found += 1;
            if example.is_empty() {
                example = display_name(target);
            }
        }
    }
    if local_links > 0 {
        report.add(
            "It shows a linked file from this computer.",
            format!("external local link (file://) x{local_links}"),
            false,
        );
    }
    if found > 0 {
        report.add(
            format!(
                "When opened, it loads a template or object from outside the file ({example})."
            ),
            format!("external template/object relationship x{found}"),
            true,
        );
    }
}

/// Value of `name="..."` (or single quotes) in one XML element, already lower case.
fn attribute<'a>(element: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = element;
    while let Some(at) = rest.find(name) {
        let before_ok = at == 0 || rest.as_bytes()[at - 1].is_ascii_whitespace();
        let after = rest[at + name.len()..].trim_start();
        if before_ok {
            if let Some(value) = after.strip_prefix('=') {
                let value = value.trim_start();
                let quote = value.chars().next()?;
                if quote == '"' || quote == '\'' {
                    let body = &value[1..];
                    return body.find(quote).map(|end| &body[..end]);
                }
            }
        }
        rest = &rest[at + name.len()..];
    }
    None
}

// ---------------------------------------------------------------- PDF

fn is_pdf(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(1024)];
    head.windows(5).any(|w| w == b"%PDF-")
}

fn inspect_pdf(bytes: &[u8], report: &mut DocReport) {
    // Names may be written with #xx escapes (/J#61vaScript); decoded once so they still match.
    let text = decode_name_escapes(bytes);
    let js = count_pdf_name(&text, b"/JavaScript") + count_pdf_name(&text, b"/JS");
    let open_action = count_pdf_name(&text, b"/OpenAction");
    // /AA = actions on a page or form field (typing, leaving a field); ordinary fillable forms
    // use them to format numbers, so on their own they are detail, not an alert.
    let field_actions = count_pdf_name(&text, b"/AA");
    let launch = count_pdf_name(&text, b"/Launch");
    let embedded = count_pdf_name(&text, b"/EmbeddedFile");
    if js > 0 && open_action > 0 {
        report.add(
            "It is set to run a script as soon as it is opened.",
            format!("/OpenAction with /JavaScript (/JS) x{}", js.min(MAX_COUNT)),
            true,
        );
    } else if js > 0 && field_actions > 0 {
        report.add(
            "It contains scripts that run when you use the page or its form fields.",
            format!("/AA with /JavaScript (/JS) x{}", js.min(MAX_COUNT)),
            false,
        );
    } else if js > 0 {
        report.add(
            "It contains scripts (JavaScript).",
            format!("/JavaScript (/JS) x{}", js.min(MAX_COUNT)),
            false,
        );
    }
    if launch > 0 {
        report.add(
            "It can try to start a program on your computer.",
            format!("/Launch x{}", launch.min(MAX_COUNT)),
            true,
        );
    }
    if embedded > 0 {
        report.add(
            "It carries other files hidden inside it.",
            format!("/EmbeddedFile x{}", embedded.min(MAX_COUNT)),
            false,
        );
    }
    let (risky_links, example) = risky_uris(&text);
    if risky_links > 0 {
        report.add(
            format!("It links to a program download or a bare number address ({example})."),
            format!(
                "/URI to raw IP or executable x{}",
                risky_links.min(MAX_COUNT)
            ),
            true,
        );
    }
}

/// `#xx` hex escapes decoded; everything else copied as is.
fn decode_name_escapes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Counts a PDF name that is not the start of a longer name (/JS but not /JSON).
fn count_pdf_name(text: &[u8], name: &[u8]) -> usize {
    let mut count = 0;
    let mut i = 0;
    while count < MAX_COUNT {
        let Some(at) = find(&text[i..], name) else {
            break;
        };
        let end = i + at + name.len();
        if !text.get(end).is_some_and(|b| b.is_ascii_alphanumeric()) {
            count += 1;
        }
        i = end;
    }
    count
}

/// `/URI (address)` entries that point at a bare IPv4 address or end in a program file.
fn risky_uris(text: &[u8]) -> (usize, String) {
    let mut count = 0;
    let mut example = String::new();
    let mut i = 0;
    let mut looked = 0;
    while looked < MAX_COUNT {
        let Some(at) = find(&text[i..], b"/URI") else {
            break;
        };
        looked += 1;
        i += at + 4;
        let rest = &text[i..text.len().min(i + 2048)];
        let Some(open) = rest.iter().position(|&b| !b.is_ascii_whitespace()) else {
            break;
        };
        if rest[open] != b'(' {
            continue;
        }
        let body = &rest[open + 1..];
        let Some(close) = body.iter().position(|&b| b == b')') else {
            continue;
        };
        let uri = String::from_utf8_lossy(&body[..close]).to_ascii_lowercase();
        if uri_is_risky(&uri) {
            count += 1;
            if example.is_empty() {
                example = display_name(&uri);
            }
        }
    }
    (count, example)
}

fn uri_is_risky(uri: &str) -> bool {
    let Some(rest) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
    else {
        return false;
    };
    let host_end = rest.find(['/', ':', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..host_end];
    let parts: Vec<&str> = host.split('.').collect();
    let raw_ip = parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()));
    let path = rest[host_end..].split(['?', '#']).next().unwrap_or("");
    let program = PROGRAM_ENDINGS.iter().any(|e| path.ends_with(e));
    raw_ip || program
}

// ---------------------------------------------------------------- matching helpers

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Counts `needle` (lower case) in `hay` (lower case), allowing one zero byte before each
/// character after the first: VBA's compression flag bytes and UTF-16 text both look like that.
fn count_loose(hay: &[u8], needle: &[u8], cap: usize) -> usize {
    let Some((&first, rest)) = needle.split_first() else {
        return 0;
    };
    let mut count = 0;
    let mut i = 0;
    while i < hay.len() && count < cap {
        if hay[i] == first {
            if let Some(end) = match_loose(hay, i + 1, rest) {
                count += 1;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    count
}

fn match_loose(hay: &[u8], mut at: usize, rest: &[u8]) -> Option<usize> {
    for &c in rest {
        match hay.get(at) {
            Some(&b) if b == c => at += 1,
            Some(0) if hay.get(at + 1) == Some(&c) => at += 2,
            _ => return None,
        }
    }
    Some(at)
}

/// A name or address from inside a file, made safe to show: printable characters only, short.
fn display_name(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| !c.is_control()).take(80).collect();
    if raw.chars().count() > 80 {
        format!("{clean}...")
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn zip_of(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, data) in entries {
                writer.start_file(*name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    const CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?><Types></Types>";
    const PLAIN_DOC: &[u8] =
        b"<w:document><w:body><w:p>Hello, homework.</w:p></w:body></w:document>";

    /// A harmless stand-in for a macro container: text only, nothing that runs.
    fn stand_in_vba(text: &str) -> Vec<u8> {
        let mut bytes = OLE_MAGIC.to_vec();
        bytes.extend_from_slice(b"\0\0_VBA_PROJECT\0\0");
        bytes.extend_from_slice(text.as_bytes());
        bytes
    }

    #[test]
    fn a_macro_document_that_runs_on_opening_is_flagged_in_plain_words() {
        let vba =
            stand_in_vba("Attribute VB_Name = \"ThisDocument\"\r\nSub Document_Open()\r\nEnd Sub");
        let doc = zip_of(&[
            ("[Content_Types].xml", CONTENT_TYPES.to_vec()),
            ("word/document.xml", PLAIN_DOC.to_vec()),
            ("word/vbaProject.bin", vba),
        ]);
        let report = inspect_bytes(&doc);
        assert!(report.is_suspect(), "{report:?}");
        assert_eq!(report.verdict(), "looks risky");
        let summary = report.summary();
        assert!(summary.contains("macros"), "{summary}");
        assert!(summary.contains("run by itself"), "{summary}");
        assert!(summary.contains("document_open"), "{summary}");
    }

    #[test]
    fn macro_text_that_starts_programs_or_downloads_is_flagged() {
        let vba = stand_in_vba("Sub Go()\r\nSet s = CreateObject(\"WScript.Shell\")\r\nEnd Sub");
        let report = inspect_bytes(&zip_of(&[("xl/vbaProject.bin", vba)]));
        assert!(report.is_suspect());
        assert!(report.summary().contains("start other programs"));
    }

    #[test]
    fn compressed_or_utf16_macro_text_still_matches() {
        // a zero flag byte in the middle, as VBA compression leaves between runs of text
        let mut low = b"xxdocument\0_open yy".to_vec();
        assert_eq!(count_loose(&low, b"document_open", 5), 1);
        low = "_VBA_PROJECT"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect::<Vec<u8>>()
            .to_ascii_lowercase();
        assert_eq!(count_loose(&low, b"_vba_project", 5), 1);
    }

    #[test]
    fn a_template_loaded_from_the_internet_is_flagged() {
        let rels = br#"<?xml version="1.0"?><Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="http://203.0.113.7/t.dotm" TargetMode="External"/></Relationships>"#;
        let doc = zip_of(&[
            ("[Content_Types].xml", CONTENT_TYPES.to_vec()),
            ("word/document.xml", PLAIN_DOC.to_vec()),
            ("word/_rels/settings.xml.rels", rels.to_vec()),
        ]);
        let report = inspect_bytes(&doc);
        assert!(report.is_suspect(), "{report:?}");
        assert!(report.summary().contains("loads a template"));
        assert!(report.summary().contains("203.0.113.7"));
    }

    #[test]
    fn an_ordinary_web_link_in_a_document_is_not_flagged() {
        let rels = br#"<Relationships><Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.org/" TargetMode="External"/></Relationships>"#;
        let doc = zip_of(&[
            ("[Content_Types].xml", CONTENT_TYPES.to_vec()),
            ("word/document.xml", PLAIN_DOC.to_vec()),
            ("word/_rels/document.xml.rels", rels.to_vec()),
        ]);
        let report = inspect_bytes(&doc);
        assert!(!report.is_suspect(), "{report:?}");
        assert_eq!(report.verdict(), "nothing risky found");
    }

    #[test]
    fn a_plain_document_is_not_flagged() {
        let doc = zip_of(&[
            ("[Content_Types].xml", CONTENT_TYPES.to_vec()),
            ("word/document.xml", PLAIN_DOC.to_vec()),
        ]);
        let report = inspect_bytes(&doc);
        assert!(report.reasons.is_empty(), "{report:?}");
        assert!(!report.partial);
    }

    #[test]
    fn embedded_objects_alone_are_detail_not_an_alert() {
        let doc = zip_of(&[
            ("word/document.xml", PLAIN_DOC.to_vec()),
            ("word/embeddings/oleObject1.bin", b"chart data".to_vec()),
        ]);
        let report = inspect_bytes(&doc);
        assert!(!report.is_suspect());
        assert!(report.summary().contains("embedded"));
    }

    #[test]
    fn a_pdf_that_runs_a_script_on_opening_is_flagged() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert\\('stand-in'\\)) >> endobj\n%%EOF";
        let report = inspect_bytes(pdf);
        assert!(report.is_suspect(), "{report:?}");
        assert!(report
            .summary()
            .contains("run a script as soon as it is opened"));
    }

    #[test]
    fn pdf_launch_hidden_names_and_risky_links_are_flagged() {
        let launch = b"%PDF-1.4\n1 0 obj << /S /L#61unch /F (calc) >> endobj";
        assert!(inspect_bytes(launch).summary().contains("start a program"));
        let link = b"%PDF-1.4\n1 0 obj << /S /URI /URI (http://198.51.100.4/update.exe) >> endobj";
        let report = inspect_bytes(link);
        assert!(report.is_suspect());
        assert!(report.summary().contains("198.51.100.4"));
    }

    #[test]
    fn a_plain_pdf_with_a_normal_link_is_not_flagged() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n3 0 obj << /S /URI /URI (https://example.org/help) >> endobj\n4 0 obj << /JSON 1 >> endobj\n%%EOF";
        let report = inspect_bytes(pdf);
        assert!(report.reasons.is_empty(), "{report:?}");
    }

    #[test]
    fn a_fillable_pdf_form_with_field_scripts_is_not_an_alert() {
        // Tax and school forms format numbers with field scripts (/AA), not on opening.
        let pdf =
            br"%PDF-1.7 << /AA << /K << /S /JavaScript /JS (AFNumber_Keystroke\(2\)) >> >> >>";
        let report = inspect_bytes(pdf);
        assert!(!report.is_suspect(), "{report:?}");
        assert!(
            report.summary().contains("form fields"),
            "{}",
            report.summary()
        );
        assert!(!report.summary().contains("as soon as it is opened"));
    }

    #[test]
    fn a_linked_excel_range_on_this_computer_is_not_an_alert() {
        // "Paste link" of an Excel range in a school report.
        let rels = br#"<Relationships><Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="file:///C:/Users/student/Book1.xlsx" TargetMode="External"/></Relationships>"#;
        let doc = zip_of(&[
            ("[Content_Types].xml", CONTENT_TYPES.to_vec()),
            ("word/document.xml", PLAIN_DOC.to_vec()),
            ("word/_rels/document.xml.rels", rels.to_vec()),
        ]);
        let report = inspect_bytes(&doc);
        assert!(!report.is_suspect(), "{report:?}");
        assert!(report.summary().contains("linked file from this computer"));
    }

    #[test]
    fn a_template_or_object_from_a_network_share_or_file_template_is_flagged() {
        let rels = br#"<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="\\203.0.113.7\share\o.bin" TargetMode="External"/></Relationships>"#;
        let doc = zip_of(&[
            ("word/document.xml", PLAIN_DOC.to_vec()),
            ("word/_rels/document.xml.rels", rels.to_vec()),
        ]);
        assert!(inspect_bytes(&doc).is_suspect());
        let rels = br#"<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="file:///C:/Temp/t.dotm" TargetMode="External"/></Relationships>"#;
        let doc = zip_of(&[
            ("word/document.xml", PLAIN_DOC.to_vec()),
            ("word/_rels/settings.xml.rels", rels.to_vec()),
        ]);
        assert!(inspect_bytes(&doc).is_suspect());
    }

    #[test]
    fn the_hook_records_nothing_while_off_and_one_alert_when_switched_on() {
        let root = std::env::temp_dir().join(format!("thenex-doccheck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let cfg = AppConfig::for_base_dir(&root.join("base"));
        // A harmless stand-in .docm: text that only looks like an auto-run macro.
        let path = root.join("stand-in.docm");
        let doc = zip_of(&[
            ("[Content_Types].xml", CONTENT_TYPES.to_vec()),
            ("word/document.xml", PLAIN_DOC.to_vec()),
            (
                "word/vbaProject.bin",
                stand_in_vba("Sub AutoOpen()\r\nEnd Sub"),
            ),
        ]);
        std::fs::write(&path, doc).unwrap();
        let alerts = |cfg: &AppConfig| -> Vec<ThreatEvent> {
            quarantine::read_recent_events(&cfg.events_log, 1 << 20)
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.threat_type == THREAT_TYPE)
                .collect()
        };

        // Off by default: nothing is recorded.
        assert!(!cfg.engine_enabled(Engine::ScriptDocCheck));
        check_and_report(&cfg, &path, false);
        assert!(alerts(&cfg).is_empty());

        // Switched on: exactly one report-only alert, and the file is left where it was.
        let mut toggles = cfg.toggles.snapshot();
        toggles.set(Engine::ScriptDocCheck, true);
        cfg.toggles.apply(toggles);
        check_and_report(&cfg, &path, false);
        let found = alerts(&cfg);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].action_taken, "ALERT_RAISED");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn documents_inside_an_archive_are_checked_and_named() {
        let vba = stand_in_vba("Sub AutoOpen()\r\nEnd Sub");
        let inner = zip_of(&[("word/vbaProject.bin", vba)]);
        let pdf: &[u8] = b"%PDF-1.4 << /OpenAction 1 0 R /JS (x) >>";
        let outer = zip_of(&[
            ("letters/invoice.docm", inner),
            ("readme.pdf", pdf.to_vec()),
        ]);
        let report = inspect_bytes(&outer);
        assert!(report.is_suspect());
        let summary = report.summary();
        assert!(
            summary.contains("Inside \"letters/invoice.docm\""),
            "{summary}"
        );
        assert!(summary.contains("Inside \"readme.pdf\""), "{summary}");
    }

    #[test]
    fn archives_packed_too_deep_are_not_checked_and_say_so() {
        let mut data = zip_of(&[("a.pdf", b"%PDF-1.4 /Launch".to_vec())]);
        for level in 0..5 {
            let name = format!("level{level}.zip");
            let wrapped = zip_of(&[(name.as_str(), data)]);
            data = wrapped;
        }
        let report = inspect_bytes(&data);
        assert!(!report.is_suspect());
        assert!(report.summary().contains("too deep"), "{report:?}");
        assert_eq!(report.verdict(), "partly checked");
    }

    #[test]
    fn password_protected_entries_are_never_called_clean() {
        let mut data = zip_of(&[("secret.docm", PLAIN_DOC.to_vec())]);
        // set the "encrypted" flag on the local and central headers of the stand-in
        for sig in [[0x50u8, 0x4b, 0x03, 0x04], [0x50, 0x4b, 0x01, 0x02]] {
            let at = data.windows(4).position(|w| w == sig.as_slice()).unwrap();
            let flag_at = if sig[2] == 3 { at + 6 } else { at + 8 };
            data[flag_at] |= 1;
        }
        let report = inspect_bytes(&data);
        assert_eq!(report.verdict(), "partly checked", "{report:?}");
        assert!(report.summary().contains("password-protected, not checked"));
        let ole = [
            OLE_MAGIC.as_slice(),
            b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0".as_slice(),
        ]
        .concat();
        assert_eq!(inspect_bytes(&ole).verdict(), "partly checked");
    }

    #[test]
    fn malformed_inputs_do_not_panic() {
        let doc = zip_of(&[("word/vbaProject.bin", stand_in_vba("Sub AutoOpen()"))]);
        for cut in [0, 2, 3, 10, doc.len() / 2, doc.len() - 1] {
            let _ = inspect_bytes(&doc[..cut]);
        }
        let garbage_inputs: [&[u8]; 9] = [
            &b"%PDF-"[..],
            b"%PDF-1.4 /URI (",
            b"%PDF-1.4 /URI",
            b"#",
            b"#4",
            b"PK",
            b"PK\x05\x06",
            &OLE_MAGIC[..],
            b"\xff\xfe\x00garbage\x00\x00",
        ];
        for garbage in garbage_inputs {
            let report = inspect_bytes(garbage);
            assert!(!report.is_suspect(), "{garbage:?}");
        }
        assert_eq!(attribute("target=", "target"), None);
        assert_eq!(attribute("target=\"unterminated", "target"), None);
        assert!(!uri_is_risky("http://"));
    }

    #[test]
    fn huge_inputs_are_bounded() {
        // A PDF far over the read cap: checked up to the cap and said to be partial.
        let dir = std::env::temp_dir().join(format!("thenex-doc-check-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("big.pdf");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(b"%PDF-1.4\n").unwrap();
            let block = vec![b' '; 1024 * 1024];
            for _ in 0..(MAX_READ_BYTES / (1024 * 1024) + 2) {
                f.write_all(&block).unwrap();
            }
            // past the cap: not read, so not reported
            f.write_all(b"/Launch").unwrap();
        }
        let report = inspect_path(&path).unwrap();
        assert!(report.partial);
        assert!(!report.is_suspect());
        let _ = std::fs::remove_dir_all(&dir);

        // Thousands of name tokens: counting stops at the cap.
        let many = [b"%PDF-1.4 ".to_vec(), b"/JS ".repeat(5_000)].concat();
        assert_eq!(count_pdf_name(&many, b"/JS"), MAX_COUNT);

        // A zip whose entry expands far past the per-entry cap is read only up to the cap.
        let zeros = vec![0u8; (MAX_READ_BYTES + 1024) as usize];
        let big = zip_of(&[("inner.pdf", zeros)]);
        let report = inspect_bytes(&big);
        assert!(report.partial);
    }

    #[test]
    fn only_document_names_are_looked_at() {
        assert!(is_document_name(Path::new("C:/x/Report.DOCM")));
        assert!(is_document_name(Path::new("/tmp/a.pdf")));
        assert!(!is_document_name(Path::new("/tmp/a.txt")));
        assert!(!is_document_name(Path::new("/tmp/noext")));
    }
}
