//! Download origin check (sprint F13): where a file came from, in report-only mode.
//!
//! Browsers and mail programs mark what they download. Windows keeps the mark in a hidden
//! `Zone.Identifier` stream next to the file (`ZoneId`, `HostUrl`, `ReferrerUrl`); macOS keeps it
//! in the `com.apple.quarantine` and `kMDItemWhereFroms` extended attributes. This module reads
//! those marks (bounded, never failing a scan when they are missing), adds a plain sentence to a
//! finding ("downloaded from the internet (example.com)") and checks the recorded web address
//! against a local list of known-bad addresses. Nothing leaves the device, and where a file came
//! from never makes The Nex act on its own: the hooks only add text.
//!
//! The switch (`origin_enabled`, "Download origin check") is off by default.

use crate::config::{AppConfig, Engine};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::Path;

/// The local known-bad web address list, in The Nex's protected data folder. None comes with The
/// Nex: with no list the address check says so ([`LIST_NOT_ACTIVE`]).
pub const ADDRESS_LIST_FILE: &str = "known_bad_addresses.txt";
/// A real mark is a few hundred bytes. Anything larger is not read at all.
pub const MAX_MARK_BYTES: usize = 8 * 1024;
/// Longest web address kept from a mark; the rest is cut off.
pub const MAX_URL_CHARS: usize = 2048;
/// A list larger than this is refused whole (it is not a list anyone wrote by hand or tooling made).
pub const MAX_LIST_BYTES: u64 = 8 * 1024 * 1024;
/// At most this many addresses are kept from a list.
pub const MAX_LIST_ENTRIES: usize = 200_000;
/// How much "came from the internet" adds to a program's score, for the report only. It is never
/// used to decide an action: see [`nudged_score`].
pub const ORIGIN_NUDGE: f32 = 0.05;
/// The honest label when no address list is installed.
pub const LIST_NOT_ACTIVE: &str = "not active yet: no address list installed";
/// Windows `ZoneId` for the internet; 4 is "restricted sites", also from outside.
const INTERNET_ZONE: u32 = 3;
const MAX_HOST_CHARS: usize = 253;

/// What a file's "downloaded from the internet" mark says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OriginMark {
    /// Windows security zone (0 this computer, 1 local network, 2 trusted, 3 internet,
    /// 4 restricted). macOS marks count as 3.
    pub zone: Option<u32>,
    /// The address the file itself was downloaded from, when recorded.
    pub host_url: Option<String>,
    /// The page that linked to it, when recorded.
    pub referrer_url: Option<String>,
}

impl OriginMark {
    /// True when the mark says the file came from outside this computer and network.
    pub fn from_internet(&self) -> bool {
        match self.zone {
            Some(zone) => zone >= INTERNET_ZONE,
            None => self.host_url.is_some(),
        }
    }

    /// The host of the download address, or of the linking page when the download's own address
    /// is missing or not a web address (browsers sometimes write `about:internet`).
    pub fn host(&self) -> Option<String> {
        self.host_url
            .as_deref()
            .and_then(host_of)
            .or_else(|| self.referrer_url.as_deref().and_then(host_of))
    }
}

/// Text from a mark made safe to keep: no control or invisible characters, bounded length.
fn clean_value(raw: &str) -> Option<String> {
    let value: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !crate::check_file::is_invisible_format(*c))
        .take(MAX_URL_CHARS)
        .collect();
    (!value.is_empty()).then_some(value)
}

fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// Reads the text of a Windows `Zone.Identifier` stream. `None` for anything that is not a real
/// mark: no `[ZoneTransfer]` section, neither a zone nor an address in it, or larger than
/// [`MAX_MARK_BYTES`].
pub fn parse_zone_identifier(bytes: &[u8]) -> Option<OriginMark> {
    if bytes.len() > MAX_MARK_BYTES {
        return None;
    }
    let text = decode_text(bytes);
    let mut mark = OriginMark::default();
    let mut in_section = false;
    let mut seen_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line.eq_ignore_ascii_case("[ZoneTransfer]");
            seen_section |= in_section;
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.eq_ignore_ascii_case("ZoneId") {
            mark.zone = value.trim().parse::<u32>().ok().filter(|zone| *zone <= 4);
        } else if key.eq_ignore_ascii_case("HostUrl") {
            mark.host_url = clean_value(value);
        } else if key.eq_ignore_ascii_case("ReferrerUrl") {
            mark.referrer_url = clean_value(value);
        }
    }
    (seen_section && (mark.zone.is_some() || mark.host_url.is_some())).then_some(mark)
}

/// The web addresses in a macOS `kMDItemWhereFroms` value (a binary property list of strings).
/// Only ASCII strings that start with http:// or https:// are taken, using the length the list
/// records for each one when it is there.
pub fn urls_in_where_froms(bytes: &[u8]) -> Vec<String> {
    let bytes = &bytes[..bytes.len().min(MAX_MARK_BYTES)];
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() && found.len() < 4 {
        let rest = &bytes[at..];
        if !(rest.starts_with(b"http://") || rest.starts_with(b"https://")) {
            at += 1;
            continue;
        }
        // Binary plist ASCII string: 0x5F + int marker + length, or 0x5N (N < 15 is the length).
        let recorded = if at >= 3 && bytes[at - 3] == 0x5F && bytes[at - 2] == 0x10 {
            Some(usize::from(bytes[at - 1]))
        } else if at >= 4 && bytes[at - 4] == 0x5F && bytes[at - 3] == 0x11 {
            Some(usize::from(u16::from_be_bytes([
                bytes[at - 2],
                bytes[at - 1],
            ])))
        } else if at >= 1 && bytes[at - 1] & 0xF0 == 0x50 && bytes[at - 1] != 0x5F {
            Some(usize::from(bytes[at - 1] & 0x0F))
        } else {
            None
        };
        let printable = rest.iter().take_while(|b| b.is_ascii_graphic()).count();
        let len = recorded.map_or(printable, |n| n.min(printable));
        if let Some(url) = std::str::from_utf8(&rest[..len]).ok().and_then(clean_value) {
            found.push(url);
        }
        at += len.max(1);
    }
    found
}

/// A macOS mark from the raw `com.apple.quarantine` and `kMDItemWhereFroms` values. The
/// quarantine attribute alone means "downloaded"; the first address is the download, the second
/// (when there) the page it came from.
pub fn mark_from_mac(_quarantine: &[u8], where_froms: &[u8]) -> OriginMark {
    let mut urls = urls_in_where_froms(where_froms).into_iter();
    OriginMark {
        zone: Some(INTERNET_ZONE),
        host_url: urls.next(),
        referrer_url: urls.next(),
    }
}

/// The host of a web address, lower-case, without user name, port or trailing dot. `None` for
/// anything that is not an http, https or ftp address with a plausible host name.
pub fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://")?;
    if !["http", "https", "ftp"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    // The host is after the last '@': "https://good.com@evil.example/" goes to evil.example.
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        format!("[{}]", v6.split(']').next()?)
    } else {
        host_port.split(':').next()?.to_string()
    };
    normalize_host(&host)
}

/// Lower-case, no trailing dot, only the characters a host name or IP address can have.
fn normalize_host(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid = !host.is_empty()
        && host.len() <= MAX_HOST_CHARS
        && !host.starts_with('.')
        && !host.contains("..")
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'));
    valid.then_some(host)
}

/// The local list of known-bad web addresses: one host per line, `#` starts a comment. A host
/// also covers every address under it (`evil.example` covers `dl.evil.example`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressList {
    hosts: HashSet<String>,
    /// Lines that were not a usable host name.
    pub skipped: usize,
}

impl AddressList {
    pub fn parse(text: &str) -> Self {
        let mut list = AddressList::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let entry = line.trim_start_matches("*.").trim_start_matches('.');
            match normalize_host(entry) {
                Some(host) if list.hosts.len() < MAX_LIST_ENTRIES => {
                    list.hosts.insert(host);
                }
                _ => list.skipped += 1,
            }
        }
        list
    }

    /// A missing file is an empty list. A list that cannot be read or is too big is refused.
    pub fn load(path: &Path) -> Result<Self, String> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("the web address list could not be read: {e}")),
        };
        let mut bytes = Vec::new();
        file.take(MAX_LIST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("the web address list could not be read: {e}"))?;
        if bytes.len() as u64 > MAX_LIST_BYTES {
            return Err("the web address list is too big and was not used".to_string());
        }
        Ok(Self::parse(&decode_text(&bytes)))
    }

    /// The list installed in The Nex's protected data folder; empty when there is none or it was
    /// refused.
    pub fn installed(cfg: &AppConfig) -> Self {
        Self::load(&cfg.base_dir.join(ADDRESS_LIST_FILE)).unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// True when `host` or a domain above it is on the list.
    pub fn matches(&self, host: &str) -> bool {
        let Some(host) = normalize_host(host) else {
            return false;
        };
        let mut rest = host.as_str();
        loop {
            if self.hosts.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => rest = parent,
                _ => return false,
            }
        }
    }

    /// Plain status for the Settings page and reports.
    pub fn status(&self) -> String {
        match self.len() {
            0 => LIST_NOT_ACTIVE.to_string(),
            1 => "1 web address on the list".to_string(),
            n => format!("{n} web addresses on the list"),
        }
    }
}

/// The report-only score: a little higher for a file from the internet. Shown, never acted on.
pub fn nudged_score(score: f32, mark: &OriginMark) -> f32 {
    if mark.from_internet() {
        (score + ORIGIN_NUDGE).min(1.0)
    } else {
        score
    }
}

/// Reads a file's "downloaded from the internet" mark. `None` when there is none, it cannot be
/// read, or it is not a real mark. Never fails a scan.
#[cfg(windows)]
pub fn read_mark(path: &Path) -> Option<OriginMark> {
    let mut stream = path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    let file = fs::File::open(&stream).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_MARK_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    parse_zone_identifier(&bytes)
}

#[cfg(target_os = "macos")]
fn read_xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let c_name = CString::new(name).ok()?;
    let mut buf = vec![0u8; MAX_MARK_BYTES];
    // SAFETY: both strings are NUL-terminated and outlive the call; `buf` is valid for
    // `buf.len()` bytes. A value larger than the buffer fails with ERANGE (not read).
    let got = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    let got = usize::try_from(got).ok()?;
    buf.truncate(got);
    Some(buf)
}

#[cfg(target_os = "macos")]
pub fn read_mark(path: &Path) -> Option<OriginMark> {
    let quarantine = read_xattr(path, "com.apple.quarantine")?;
    let where_froms = read_xattr(path, "com.apple.metadata:kMDItemWhereFroms").unwrap_or_default();
    Some(mark_from_mac(&quarantine, &where_froms))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn read_mark(_path: &Path) -> Option<OriginMark> {
    None
}

/// The plain sentences for one mark. `score` is (score, threshold) for a scored program;
/// `suspicious` is the verdict already reached without the mark, which this cannot change.
/// `verbose` adds the address list's state (for a check the user asked for).
pub fn explain(
    mark: &OriginMark,
    list: &AddressList,
    score: Option<(f32, f32)>,
    suspicious: bool,
    verbose: bool,
) -> Vec<String> {
    if !mark.from_internet() {
        return Vec::new();
    }
    let host = mark.host();
    let mut out = vec![match &host {
        Some(host) => format!(
            "It was downloaded from the internet ({host}). This is only noted: on its own it never makes The Nex act."
        ),
        None => "It was downloaded from the internet. This is only noted: on its own it never makes The Nex act."
            .to_string(),
    }];
    match &host {
        Some(host) if list.matches(host) => out.push(format!(
            "The address it came from ({host}) is on your list of known-bad web addresses."
        )),
        Some(_) if verbose && list.is_empty() => {
            out.push(format!("Known-bad web address check: {LIST_NOT_ACTIVE}."))
        }
        _ => {}
    }
    if let Some((score, threshold)) = score {
        if !suspicious && score < threshold && nudged_score(score, mark) >= threshold {
            out.push(
                "It scored just under the line, and it came from the internet, so it is worth a second look. Nothing was done because of where it came from."
                    .to_string(),
            );
        }
    }
    out
}

fn wanted(cfg: &AppConfig, path: &Path) -> bool {
    cfg.engine_enabled(Engine::Origin) && !cfg.is_skipped(path)
}

/// Hook for `check_file`: adds where the file came from to its reasons. It only adds text; the
/// verdict is passed by value and cannot change.
pub fn add_reasons(
    cfg: &AppConfig,
    path: &Path,
    score: Option<(f32, f32)>,
    suspicious: bool,
    reasons: &mut Vec<String>,
) {
    if !wanted(cfg, path) {
        return;
    }
    if let Some(mark) = read_mark(path) {
        let list = AddressList::installed(cfg);
        reasons.extend(explain(&mark, &list, score, suspicious, true));
    }
}

/// Hook for a detection's explanation, called after the action was decided: appends where the
/// file came from. It only adds text.
pub fn with_note(cfg: &AppConfig, path: &Path, details: String) -> String {
    if !wanted(cfg, path) {
        return details;
    }
    let Some(mark) = read_mark(path) else {
        return details;
    };
    let notes = explain(&mark, &AddressList::installed(cfg), None, true, false);
    if notes.is_empty() {
        details
    } else {
        format!("{details}; {}", notes.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuntimeToggles;
    use std::path::PathBuf;

    const VALID: &str = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/downloads\r\nHostUrl=https://dl.example.com/setup.exe\r\n";

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("thenex-origin-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn origin_on(cfg: &AppConfig, on: bool) {
        let mut toggles: RuntimeToggles = cfg.toggles.snapshot();
        toggles.set(Engine::Origin, on);
        cfg.toggles.apply(toggles);
    }

    #[test]
    fn a_real_zone_identifier_is_read() {
        let mark = parse_zone_identifier(VALID.as_bytes()).unwrap();
        assert_eq!(mark.zone, Some(3));
        assert_eq!(
            mark.host_url.as_deref(),
            Some("https://dl.example.com/setup.exe")
        );
        assert_eq!(
            mark.referrer_url.as_deref(),
            Some("https://example.com/downloads")
        );
        assert!(mark.from_internet());
        assert_eq!(mark.host().as_deref(), Some("dl.example.com"));
    }

    #[test]
    fn utf16_and_bom_marks_are_read() {
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in VALID.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(parse_zone_identifier(&utf16).unwrap().zone, Some(3));
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(VALID.as_bytes());
        assert_eq!(parse_zone_identifier(&bom).unwrap().zone, Some(3));
    }

    #[test]
    fn local_zones_are_not_from_the_internet() {
        for zone in 0..3 {
            let text = format!("[ZoneTransfer]\nZoneId={zone}\n");
            let mark = parse_zone_identifier(text.as_bytes()).unwrap();
            assert!(!mark.from_internet(), "zone {zone}");
            assert!(explain(&mark, &AddressList::default(), None, false, true).is_empty());
        }
    }

    #[test]
    fn malformed_marks_are_ignored() {
        for bad in [
            "",
            "ZoneId=3\nHostUrl=https://example.com/",
            "[Other]\nZoneId=3\n",
            "[ZoneTransfer]\n",
            "[ZoneTransfer]\nZoneId=banana\n",
            "[ZoneTransfer]\nZoneId=99\n",
            "\u{0}\u{1}\u{2}garbage",
        ] {
            assert_eq!(parse_zone_identifier(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(parse_zone_identifier(&[0xFF, 0xFE, 0x00]), None);
        // Odd values are kept but cleaned: no control or invisible characters.
        let text = "[ZoneTransfer]\nZoneId=3\nHostUrl=https://ex\u{202E}ample.com/\u{7}a\n";
        let mark = parse_zone_identifier(text.as_bytes()).unwrap();
        assert_eq!(mark.host_url.as_deref(), Some("https://example.com/a"));
        assert_eq!(mark.host().as_deref(), Some("example.com"));
        // about:internet is not a web address: the linking page is used instead, else none.
        let text = "[ZoneTransfer]\nZoneId=3\nHostUrl=about:internet\n";
        let mark = parse_zone_identifier(text.as_bytes()).unwrap();
        assert!(mark.from_internet() && mark.host().is_none());
        assert_eq!(
            explain(&mark, &AddressList::default(), None, false, false),
            vec!["It was downloaded from the internet. This is only noted: on its own it never makes The Nex act.".to_string()]
        );
    }

    #[test]
    fn huge_marks_are_not_read_and_long_addresses_are_cut() {
        let mut huge = VALID.as_bytes().to_vec();
        huge.resize(MAX_MARK_BYTES + 1, b'A');
        assert_eq!(parse_zone_identifier(&huge), None);
        let long = format!(
            "[ZoneTransfer]\nZoneId=3\nHostUrl=https://example.com/{}\n",
            "a".repeat(5000)
        );
        let mark = parse_zone_identifier(long.as_bytes()).unwrap();
        assert_eq!(mark.host_url.unwrap().chars().count(), MAX_URL_CHARS);
        let started = std::time::Instant::now();
        let many_lines = "[ZoneTransfer]\n".to_string() + &"x=y\n".repeat(2000);
        assert_eq!(parse_zone_identifier(many_lines.as_bytes()), None);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn hosts_are_taken_from_addresses_the_way_a_browser_does() {
        let cases = [
            ("https://Example.COM/a", Some("example.com")),
            ("http://example.com:8080/x", Some("example.com")),
            ("https://user:pw@example.com/", Some("example.com")),
            ("https://good.com@evil.example/x", Some("evil.example")),
            ("https://evil.example./x", Some("evil.example")),
            ("https://example.com?x=@good.com", Some("example.com")),
            ("ftp://files.example.org/a.zip", Some("files.example.org")),
            ("https://[::1]:8443/a", Some("[::1]")),
            ("https://203.0.113.7/a", Some("203.0.113.7")),
            ("about:internet", None),
            ("file:///C:/x.exe", None),
            ("javascript:alert(1)", None),
            ("https:///nohost", None),
            ("https://bad host.com/", None),
            ("https://a..b/", None),
        ];
        for (url, want) in cases {
            assert_eq!(host_of(url).as_deref(), want, "{url}");
        }
    }

    #[test]
    fn hosts_are_matched_against_a_test_list() {
        let list = AddressList::parse(
            "# test list: stand-in names only\nevil.example\n*.bad.test\n.worse.test # trailing comment\n\nnot a host\n",
        );
        assert_eq!(list.len(), 3);
        assert_eq!(list.skipped, 1);
        for bad in [
            "evil.example",
            "dl.evil.example",
            "EVIL.EXAMPLE.",
            "x.y.bad.test",
            "bad.test",
            "worse.test",
        ] {
            assert!(list.matches(bad), "{bad}");
        }
        for clean in [
            "example.com",
            "notevil.example",
            "evil.example.com",
            "test",
            "",
            "..",
        ] {
            assert!(!list.matches(clean), "{clean}");
        }
        let mark = parse_zone_identifier(
            b"[ZoneTransfer]\nZoneId=3\nHostUrl=https://dl.evil.example/a.exe\n",
        )
        .unwrap();
        let notes = explain(&mark, &list, None, false, false);
        assert_eq!(notes.len(), 2);
        assert!(notes[1].contains("known-bad web addresses"), "{notes:?}");
    }

    #[test]
    fn an_empty_list_says_it_is_not_active_yet() {
        let empty = AddressList::parse("# no entries\n\n");
        assert!(empty.is_empty());
        assert_eq!(empty.status(), LIST_NOT_ACTIVE);
        let mark = parse_zone_identifier(VALID.as_bytes()).unwrap();
        let notes = explain(&mark, &empty, None, false, true);
        assert_eq!(notes.len(), 2);
        assert!(notes[0].contains("(dl.example.com)"));
        assert!(notes[1].contains(LIST_NOT_ACTIVE));
        assert_eq!(
            AddressList::parse("a.example\n").status(),
            "1 web address on the list"
        );
    }

    #[test]
    fn the_shipped_list_is_empty() {
        let shipped = include_str!("../../../data/known_bad_addresses.txt");
        assert!(AddressList::parse(shipped).is_empty());
        assert_eq!(AddressList::parse(shipped).skipped, 0);
    }

    #[test]
    fn list_loading_is_bounded_and_missing_is_empty() {
        let dir = scratch("list");
        assert!(AddressList::load(&dir.join("none.txt")).unwrap().is_empty());
        let big = dir.join("big.txt");
        let file = fs::File::create(&big).unwrap();
        file.set_len(MAX_LIST_BYTES + 1).unwrap();
        drop(file);
        assert!(AddressList::load(&big).is_err());
        let ok = dir.join("ok.txt");
        fs::write(&ok, "evil.example\n").unwrap();
        assert!(AddressList::load(&ok).unwrap().matches("evil.example"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_scoring_nudge_stays_report_only() {
        let mark = parse_zone_identifier(VALID.as_bytes()).unwrap();
        let local = parse_zone_identifier(b"[ZoneTransfer]\nZoneId=1\n").unwrap();
        assert!((nudged_score(0.62, &mark) - 0.67).abs() < 1e-6);
        assert_eq!(nudged_score(0.62, &local), 0.62);
        assert_eq!(nudged_score(0.99, &mark), 1.0);
        let list = AddressList::default();
        // Just under the line: a note saying nothing was done, never a verdict.
        let notes = explain(&mark, &list, Some((0.62, 0.65)), false, false);
        assert!(notes
            .iter()
            .any(|n| n.contains("worth a second look") && n.contains("Nothing was done")));
        // Far under the line: no note. Already suspicious: nothing more to say about the score.
        assert_eq!(
            explain(&mark, &list, Some((0.2, 0.65)), false, false).len(),
            1
        );
        assert_eq!(
            explain(&mark, &list, Some((0.9, 0.65)), true, false).len(),
            1
        );
        // Every sentence says the origin alone never makes The Nex act.
        assert!(notes[0].contains("never makes The Nex act"));
    }

    #[test]
    fn mac_where_froms_addresses_are_read() {
        // bplist00, array of two ASCII strings (length 32 via 0x5F 0x10 0x20, and 13 via 0x5D).
        let first = b"https://dl.example.com/setup.dmg";
        let second = b"https://e.com";
        let mut plist = b"bplist00\xA2\x01\x02\x5F\x10".to_vec();
        plist.push(first.len() as u8);
        plist.extend_from_slice(first);
        plist.push(0x50 | second.len() as u8);
        plist.extend_from_slice(second);
        plist.extend_from_slice(&[0x08, 0x0B, 0x00, 0x00]);
        let urls = urls_in_where_froms(&plist);
        assert_eq!(
            urls,
            vec![
                "https://dl.example.com/setup.dmg".to_string(),
                "https://e.com".to_string()
            ]
        );
        let mark = mark_from_mac(b"0083;00000000;Safari;", &plist);
        assert!(mark.from_internet());
        assert_eq!(mark.host().as_deref(), Some("dl.example.com"));
        // A quarantine mark with no addresses still means "downloaded".
        let bare = mark_from_mac(b"0083;00000000;Mail;", b"");
        assert!(bare.from_internet() && bare.host().is_none());
        assert!(urls_in_where_froms(&vec![b'h'; 100_000]).is_empty());
    }

    #[test]
    fn a_file_without_a_mark_has_none_and_the_switch_starts_off() {
        let dir = scratch("missing");
        let file = dir.join("plain.txt");
        fs::write(&file, "just text").unwrap();
        assert_eq!(read_mark(&file), None);
        assert_eq!(read_mark(&dir.join("not-there.txt")), None);
        let cfg = AppConfig::for_base_dir(&dir.join("TheNex"));
        assert!(!RuntimeToggles::default().origin_enabled);
        let mut reasons = Vec::new();
        add_reasons(&cfg, &file, None, false, &mut reasons);
        assert!(reasons.is_empty());
        assert_eq!(with_note(&cfg, &file, "x".into()), "x");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_mark_is_read_from_the_stream_and_only_noted_when_on() {
        let dir = scratch("ads");
        let file = dir.join("stand-in.exe");
        fs::write(&file, "not a real program").unwrap();
        let mut stream = file.as_os_str().to_os_string();
        stream.push(":Zone.Identifier");
        fs::write(&stream, VALID).unwrap();
        let mark = read_mark(&file).unwrap();
        assert_eq!(mark.host().as_deref(), Some("dl.example.com"));
        let cfg = AppConfig::for_base_dir(&dir.join("TheNex"));
        // Off (the default): nothing is added.
        assert_eq!(with_note(&cfg, &file, "found".into()), "found");
        origin_on(&cfg, true);
        let noted = with_note(&cfg, &file, "found".into());
        assert!(noted.starts_with("found; It was downloaded from the internet (dl.example.com)."));
        let mut reasons = Vec::new();
        add_reasons(&cfg, &file, None, false, &mut reasons);
        assert!(
            reasons.iter().any(|r| r.contains(LIST_NOT_ACTIVE)),
            "{reasons:?}"
        );
        // With an installed test list in the data folder the address is matched.
        fs::create_dir_all(&cfg.base_dir).unwrap();
        fs::write(cfg.base_dir.join(ADDRESS_LIST_FILE), "example.com\n").unwrap();
        let mut reasons = Vec::new();
        add_reasons(&cfg, &file, None, false, &mut reasons);
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("known-bad web addresses")),
            "{reasons:?}"
        );
        // A huge stream is not read.
        fs::write(&stream, vec![b'A'; MAX_MARK_BYTES + 10]).unwrap();
        assert_eq!(read_mark(&file), None);
        origin_on(&cfg, false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_mark_is_read_from_the_attributes() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let dir = scratch("xattr");
        let file = dir.join("stand-in.dmg");
        fs::write(&file, "not a real disk image").unwrap();
        let c_path = CString::new(file.as_os_str().as_bytes()).unwrap();
        let name = CString::new("com.apple.quarantine").unwrap();
        let value = b"0083;00000000;Safari;";
        // SAFETY: valid NUL-terminated strings and a buffer of the given length.
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                0,
            )
        };
        assert_eq!(rc, 0);
        let mark = read_mark(&file).unwrap();
        assert!(mark.from_internet());
        let cfg = AppConfig::for_base_dir(&dir.join("TheNex"));
        origin_on(&cfg, true);
        let noted = with_note(&cfg, &file, "found".into());
        assert!(noted.contains("downloaded from the internet"), "{noted}");
        let _ = fs::remove_dir_all(&dir);
    }
}
