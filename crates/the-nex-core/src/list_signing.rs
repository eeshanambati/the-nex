//! sprint F7: signed known-threats lists.
//!
//! A newer known-threats list reaches the product only as a signed file, imported by an
//! administrator (`--import-list FILE`). It must be signed with the publisher's Ed25519 key,
//! whose public half is built into this program from `list_signing.pub`. The signed file is:
//!   0..8    magic `NEXKBS\x01\0`
//!   8..72   Ed25519 signature over `DOMAIN || the list's 56-byte header`
//!   72..    the list itself, exactly as `known_bad.rs` describes it
//! The header holds the entry count, the created time and the SHA-256 of the body, and the
//! loader checks the exact length and that checksum, so signing the header covers the list.
//!
//! An imported list is kept in the data folder (only an administrator can write there) as
//! `known_bad-<first 16 hex of its checksum>.bin`, next to `known_bad.sig.json`, which names it
//! and holds its signature and the time it was installed. Replacing that small file is the one
//! switch-over step, so a refused or interrupted import leaves the previous list in use.
//!
//! The committed key is `none`: until the publisher makes a key pair (docs/features/F7.md),
//! every list is refused and the known-threats check stays "not active yet".

use crate::config::{self, AppConfig};
use crate::known_bad::KnownBad;
use crate::logger;
use crate::quarantine;
use chrono::{DateTime, TimeZone, Utc};
use ed25519_compact::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::Path;

pub const SIGNED_MAGIC: [u8; 8] = *b"NEXKBS\x01\0";
pub const SIG_FILE_NAME: &str = "known_bad.sig.json";
/// A fixed label in front of what is signed, so a signature made for anything else never fits.
const DOMAIN: &[u8] = b"the-nex known-threats list v1\0";
const LIST_HEADER_LEN: usize = 56;
const SIGNATURE_LEN: usize = 64;
const SIGNED_HEADER_LEN: usize = 8 + SIGNATURE_LEN;
/// About four million entries; anything larger is not one of ours.
pub const MAX_SIGNED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RECORD_BYTES: u64 = 4096;
const STAGING_NAME: &str = "known_bad.import.tmp";

/// The publisher's public key as 64 hex characters, or `none` (the committed placeholder: no
/// list is accepted until the publisher generates a key pair and puts the public half here).
const PRODUCTION_KEY: &str = include_str!("../list_signing.pub");

pub type PublicKeyBytes = [u8; 32];

/// The built-in production key; `None` while the placeholder is in place.
pub fn production_key() -> Option<PublicKeyBytes> {
    from_hex::<32>(PRODUCTION_KEY)
}

fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let text = text.trim();
    if text.len() != N * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn signed_message(header: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(DOMAIN.len() + header.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(header);
    message
}

/// Checks the signature of a list header against one key.
pub fn verify_header(
    header: &[u8],
    signature: &[u8; SIGNATURE_LEN],
    key: &PublicKeyBytes,
) -> Result<(), String> {
    PublicKey::new(*key)
        .verify(signed_message(header), &Signature::new(*signature))
        .map_err(|_| {
            "it is not signed by The Nex's publisher, or it was changed after signing".to_string()
        })
}

/// The saved record of the imported list (`known_bad.sig.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledList {
    /// File name of the list in the data folder.
    pub file: String,
    /// Ed25519 signature over the list header, hex.
    pub signature: String,
    /// When the list was installed on this computer.
    pub installed: DateTime<Utc>,
}

/// True when the data folder holds an imported list (it still has to pass every check).
pub fn is_installed(base_dir: &Path) -> bool {
    base_dir.join(SIG_FILE_NAME).is_file()
}

/// The imported list in `base_dir`, checked against the built-in key.
pub fn load_installed(base_dir: &Path) -> Result<KnownBad, String> {
    let key = production_key()
        .ok_or("this build has no list-signing key yet, so it accepts no imported list")?;
    load_installed_with(base_dir, &key)
}

/// The imported list in `base_dir`, checked against `key`: the record, the file it names, the
/// list's own checks (`KnownBad::load`) and the signature. Anything off refuses the whole list.
pub fn load_installed_with(base_dir: &Path, key: &PublicKeyBytes) -> Result<KnownBad, String> {
    let record_path = base_dir.join(SIG_FILE_NAME);
    let bytes = read_capped(&record_path, MAX_RECORD_BYTES)?;
    let record: InstalledList =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", record_path.display()))?;
    if !is_list_file_name(&record.file) {
        return Err(format!(
            "{}: names an unexpected file",
            record_path.display()
        ));
    }
    let signature = from_hex::<SIGNATURE_LEN>(&record.signature)
        .ok_or_else(|| format!("{}: the signature is malformed", record_path.display()))?;
    let mut list = KnownBad::load(&base_dir.join(&record.file))?;
    verify_header(&list.header(), &signature, key)?;
    list.set_installed(record.installed);
    Ok(list)
}

/// Which list the product uses when an imported list is present: `installed` is the imported
/// list as loaded, `shipped` the list this build was made with (`None` for a build without one).
/// A list that fails its checks is skipped with a warning, so the other keeps working; when both
/// load, the newer one wins and the shipped one on a tie. `Err` only when no list could be loaded.
pub fn pick_newer(
    installed: Result<KnownBad, String>,
    shipped: Option<Result<KnownBad, String>>,
) -> Result<KnownBad, String> {
    let installed = installed.map_err(|e| format!("the imported threat list was refused: {e}"));
    match (installed, shipped) {
        (Ok(imported), Some(Ok(shipped))) => {
            Ok(if imported.created_secs() > shipped.created_secs() {
                imported
            } else {
                shipped
            })
        }
        (Ok(list), None) => Ok(list),
        (Ok(list), Some(Err(e))) | (Err(e), Some(Ok(list))) => {
            logger::warn(format!(
                "sprint F7: signed known-threats list: {e}; using the other list"
            ));
            Ok(list)
        }
        (Err(e), None) => Err(e),
        (Err(imported), Some(Err(shipped))) => Err(format!("{imported}; {shipped}")),
    }
}

/// `known_bad-` + 16 lowercase hex + `.bin`, so the record can never point anywhere else.
fn is_list_file_name(name: &str) -> bool {
    name.strip_prefix("known_bad-")
        .and_then(|rest| rest.strip_suffix(".bin"))
        .is_some_and(|hex| {
            hex.len() == 16
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let file = quarantine::open_nofollow(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len > cap {
        return Err(format!(
            "{} is too large to be a threat list ({len} bytes)",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > cap {
        return Err(format!(
            "{} grew past the size limit while being read",
            path.display()
        ));
    }
    Ok(bytes)
}

fn refused(why: String) -> String {
    format!("Refused: {why}. Your current threat list keeps working.")
}

fn day(created: u64) -> String {
    i64::try_from(created)
        .ok()
        .and_then(|secs| Utc.timestamp_opt(secs, 0).single())
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "an unknown date".to_string())
}

/// "3 known threats, list made 2026-11-18"
pub fn plain_summary(list: &KnownBad) -> String {
    let noun = if list.len() == 1 {
        "known threat"
    } else {
        "known threats"
    };
    format!(
        "{} {noun}, list made {}",
        list.len(),
        day(list.created_secs())
    )
}

/// `--import-list`: checks a signed list against the built-in key and installs it. The caller
/// has administrator approval and has loaded the current list into `cfg` (if there is one).
pub fn import(cfg: &AppConfig, signed_file: &Path) -> Result<String, String> {
    let key = production_key().ok_or_else(|| {
        "Refused: this copy of The Nex has no list-signing key built in yet, so it cannot accept \
         any threat list. Nothing was changed."
            .to_string()
    })?;
    import_with_key(cfg, signed_file, &key, Utc::now())
}

/// `import` with the key and the clock given (tests use a test-only key).
pub fn import_with_key(
    cfg: &AppConfig,
    signed_file: &Path,
    key: &PublicKeyBytes,
    now: DateTime<Utc>,
) -> Result<String, String> {
    let bytes = read_capped(signed_file, MAX_SIGNED_BYTES).map_err(refused)?;
    if bytes.len() < SIGNED_HEADER_LEN + LIST_HEADER_LEN || bytes[..8] != SIGNED_MAGIC {
        return Err(refused(
            "this is not a signed threat list file, or it is cut short".to_string(),
        ));
    }
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(&bytes[8..SIGNED_HEADER_LEN]);
    fs::create_dir_all(&cfg.base_dir)
        .map_err(|e| refused(format!("cannot use the data folder: {e}")))?;
    let staging = cfg.base_dir.join(STAGING_NAME);
    fs::write(&staging, &bytes[SIGNED_HEADER_LEN..])
        .map_err(|e| refused(format!("cannot write to the data folder: {e}")))?;
    let staged = KnownBad::load(&staging)
        .map_err(|e| format!("the list is damaged or incomplete ({e})"))
        .and_then(|list| verify_header(&list.header(), &signature, key).map(|()| list));
    let list = match staged {
        Ok(list) => list,
        Err(e) => {
            let _ = fs::remove_file(&staging);
            return Err(refused(e));
        }
    };
    let summary = plain_summary(&list);
    let checksum = *list.checksum();
    let created = list.created_secs();
    // Unmapped before the file is renamed or removed (Windows refuses either on a mapped file).
    drop(list);

    let previous = current_list(cfg, key);
    if let Some((current_checksum, current_created, _)) = &previous {
        let problem = if *current_checksum == checksum {
            Some(Ok(format!(
                "This threat list is already installed ({summary})."
            )))
        } else if created <= *current_created {
            Some(Err(refused(format!(
                "this list (made {}) is not newer than the one installed (made {})",
                day(created),
                day(*current_created)
            ))))
        } else {
            None
        };
        if let Some(outcome) = problem {
            let _ = fs::remove_file(&staging);
            return outcome;
        }
    }

    let file = format!("known_bad-{}.bin", &quarantine::to_hex(&checksum)[..16]);
    if let Err(e) = fs::rename(&staging, cfg.base_dir.join(&file)) {
        let _ = fs::remove_file(&staging);
        return Err(refused(format!("cannot install it: {e}")));
    }
    let record = InstalledList {
        file: file.clone(),
        signature: quarantine::to_hex(&signature),
        installed: now,
    };
    let body = serde_json::to_vec_pretty(&record).map_err(|e| refused(e.to_string()))?;
    config::write_atomic(&cfg.base_dir.join(SIG_FILE_NAME), &body)
        .map_err(|e| refused(format!("cannot save it: {e}")))?;
    // The list it replaced is The Nex's own file; best effort (a running service may still
    // have it open, and then it stays until the next import).
    if let Some((_, _, Some(old_file))) = previous {
        if old_file != file {
            let _ = fs::remove_file(cfg.base_dir.join(old_file));
        }
    }
    Ok(format!(
        "Installed: {summary}. The background protection starts using it the next time it \
         starts."
    ))
}

/// Checksum, created time and (for an imported list) file name of the list in use now: the
/// newer of the imported one (when it passes its checks) and the one loaded into `cfg`. The file
/// name is the imported list's whenever it passes, so a replaced list is tidied away.
fn current_list(cfg: &AppConfig, key: &PublicKeyBytes) -> Option<([u8; 32], u64, Option<String>)> {
    let mut newest = None;
    let mut file = None;
    if let Ok(list) = load_installed_with(&cfg.base_dir, key) {
        file = fs::read(cfg.base_dir.join(SIG_FILE_NAME))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<InstalledList>(&bytes).ok())
            .map(|record| record.file);
        newest = Some((*list.checksum(), list.created_secs()));
    }
    if !cfg.known_bad.is_empty() {
        let loaded = (*cfg.known_bad.checksum(), cfg.known_bad.created_secs());
        if newest.is_none_or(|(_, created)| loaded.1 > created) {
            newest = Some(loaded);
        }
    }
    newest.map(|(checksum, created)| (checksum, created, file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::known_bad::{self, Digest32};
    use ed25519_compact::{KeyPair, Seed};
    use std::path::PathBuf;

    /// TEST ONLY: the seed (private half) of a throw-away key pair for these tests. The product
    /// never accepts this key: real lists are checked against `list_signing.pub` only.
    const TEST_ONLY_SEED: [u8; 32] = [0x42; 32];
    /// TEST ONLY: a second key, standing in for anyone who is not the publisher.
    const OTHER_TEST_SEED: [u8; 32] = [0x17; 32];

    fn key(seed: [u8; 32]) -> KeyPair {
        KeyPair::from_seed(Seed::new(seed))
    }

    fn public(seed: [u8; 32]) -> PublicKeyBytes {
        *key(seed).pk
    }

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("thenex-ls-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn list_bytes(dir: &Path, digests: &[Digest32], created: u64) -> Vec<u8> {
        let path = dir.join("plain.bin");
        known_bad::write_list(&path, digests, created).unwrap();
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        bytes
    }

    fn sign(list: &[u8], seed: [u8; 32]) -> Vec<u8> {
        let signature = key(seed)
            .sk
            .sign(signed_message(&list[..LIST_HEADER_LEN]), None);
        let mut out = SIGNED_MAGIC.to_vec();
        out.extend_from_slice(&*signature);
        out.extend_from_slice(list);
        out
    }

    fn put(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn harmless_digest(dir: &Path, name: &str) -> (PathBuf, Digest32) {
        let path = put(
            dir,
            name,
            format!("harmless stand-in file {name}").as_bytes(),
        );
        let digest = known_bad::hash_file(&path, 1024).unwrap();
        (path, digest)
    }

    #[test]
    fn a_signed_list_is_imported_and_catches_the_listed_file() {
        let dir = temp("import");
        let cfg = AppConfig::for_base_dir(&dir.join("data"));
        let (_, listed) = harmless_digest(&dir, "listed.txt");
        let (_, clean) = harmless_digest(&dir, "clean.txt");
        let signed = put(
            &dir,
            "update.nexlist",
            &sign(&list_bytes(&dir, &[listed], 1_795_000_000), TEST_ONLY_SEED),
        );
        let now = Utc.timestamp_opt(1_795_100_000, 0).single().unwrap();
        let message = import_with_key(&cfg, &signed, &public(TEST_ONLY_SEED), now).unwrap();
        assert_eq!(
            message,
            "Installed: 1 known threat, list made 2026-11-18. The background protection starts \
             using it the next time it starts."
        );
        let list = load_installed_with(&cfg.base_dir, &public(TEST_ONLY_SEED)).unwrap();
        assert!(list.contains(&listed));
        assert!(!list.contains(&clean));
        assert_eq!(list.installed(), Some(now));
        assert!(!cfg.base_dir.join(STAGING_NAME).exists());
        // Importing the same list again changes nothing.
        let again = import_with_key(&cfg, &signed, &public(TEST_ONLY_SEED), now).unwrap();
        assert!(
            again.starts_with("This threat list is already installed"),
            "{again}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Made by `scripts/sign_hash_list.py` (its RFC 8032 code) with the TEST-ONLY seed: one
    /// entry, the stand-in file "listed.txt", created 1_795_000_000. Proves tool and product agree.
    const PYTHON_SIGNED_HEX: &str = "4e45584b4253010057e7f3fefdb13c568643d1b3159ca421c526c455b0727e45f89fc45c028d855cd992bb0f4edc7e0645d1bbbaa328470b742da1e27f77105853f4c4cfab98d10e4e45584b420100000100000000000000c086fd6a000000004dbbe9916f9ca3c8e1322ef0a66107feff307d35a4599f729033a158ed8042cc5603334fc51d94d7642c294e8485b6b6";
    const TEST_ONLY_PUBLIC_HEX: &str =
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

    #[test]
    fn a_list_signed_by_the_python_tool_is_accepted() {
        assert_eq!(
            quarantine::to_hex(&public(TEST_ONLY_SEED)),
            TEST_ONLY_PUBLIC_HEX
        );
        let dir = temp("python");
        let cfg = AppConfig::for_base_dir(&dir.join("data"));
        let bytes: Vec<u8> = (0..PYTHON_SIGNED_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&PYTHON_SIGNED_HEX[i..i + 2], 16).unwrap())
            .collect();
        let signed = put(&dir, "python.nexlist", &bytes);
        let (_, listed) = harmless_digest(&dir, "listed.txt");
        import_with_key(&cfg, &signed, &public(TEST_ONLY_SEED), Utc::now()).unwrap();
        let list = load_installed_with(&cfg.base_dir, &public(TEST_ONLY_SEED)).unwrap();
        assert!(list.contains(&listed));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_product_never_accepts_the_test_key() {
        let dir = temp("product");
        let mut cfg = AppConfig::for_base_dir(&dir.join("data"));
        let (_, listed) = harmless_digest(&dir, "listed.txt");
        let signed = put(
            &dir,
            "update.nexlist",
            &sign(&list_bytes(&dir, &[listed], 1_795_000_000), TEST_ONLY_SEED),
        );
        import_with_key(&cfg, &signed, &public(TEST_ONLY_SEED), Utc::now()).unwrap();
        let pin = PRODUCTION_KEY.trim();
        assert!(pin.eq_ignore_ascii_case("none") || pin.len() == 64, "{pin}");
        assert_ne!(production_key(), Some(public(TEST_ONLY_SEED)));
        // The service's own loader checks against the built-in key only. (With no shipped list
        // in tests, `load_known_bad` may report the refusal or not; either way nothing loads.)
        assert!(load_installed(&cfg.base_dir).is_err());
        let _ = cfg.load_known_bad();
        assert!(cfg.known_bad.is_empty());
        if production_key().is_none() {
            let err = import(&cfg, &signed).unwrap_err();
            assert!(err.contains("no list-signing key"), "{err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_old_and_truncated_lists_are_refused_and_the_good_one_keeps_working() {
        let dir = temp("refuse");
        let cfg = AppConfig::for_base_dir(&dir.join("data"));
        let test_key = public(TEST_ONLY_SEED);
        let (_, first) = harmless_digest(&dir, "first.txt");
        let (_, second) = harmless_digest(&dir, "second.txt");
        let good = list_bytes(&dir, &[first], 1_795_000_000);
        let good_file = put(&dir, "good.nexlist", &sign(&good, TEST_ONLY_SEED));
        import_with_key(&cfg, &good_file, &test_key, Utc::now()).unwrap();

        let newer = list_bytes(&dir, &[first, second], 1_796_000_000);
        let newer_signed = sign(&newer, TEST_ONLY_SEED);
        let still_good = || {
            let list = load_installed_with(&cfg.base_dir, &test_key).unwrap();
            assert!(list.contains(&first) && !list.contains(&second));
            assert!(!cfg.base_dir.join(STAGING_NAME).exists());
        };
        let refuse = |bytes: &[u8], why: &str| {
            let path = put(&dir, "attempt.nexlist", bytes);
            let err = import_with_key(&cfg, &path, &test_key, Utc::now()).expect_err(why);
            assert!(err.starts_with("Refused: "), "{why}: {err}");
            assert!(
                err.ends_with("Your current threat list keeps working."),
                "{why}"
            );
            still_good();
        };

        let mut flipped = newer_signed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        refuse(&flipped, "a flipped bit in the body");

        // Another valid list under the newer list's signature: only the signature catches it.
        let mut swapped = newer_signed[..SIGNED_HEADER_LEN].to_vec();
        swapped.extend_from_slice(&list_bytes(&dir, &[second], 1_796_000_000));
        refuse(&swapped, "a different list under a copied signature");

        refuse(&sign(&newer, OTHER_TEST_SEED), "signed by someone else");
        let mut bad_signature = newer_signed.clone();
        bad_signature[20] ^= 0x80;
        refuse(&bad_signature, "a damaged signature");

        refuse(
            &sign(&list_bytes(&dir, &[second], 1_794_000_000), TEST_ONLY_SEED),
            "older than the installed list",
        );
        refuse(
            &sign(&list_bytes(&dir, &[second], 1_795_000_000), TEST_ONLY_SEED),
            "the same date as the installed list but different content",
        );

        refuse(
            &newer_signed[..newer_signed.len() - 1],
            "cut short by a byte",
        );
        refuse(&newer_signed[..newer_signed.len() - 16], "an entry missing");
        refuse(&newer_signed[..40], "cut inside the signature");
        refuse(&newer, "a plain list without a signature");
        refuse(b"", "an empty file");
        refuse(&[0xFF; 300], "random bytes");

        // The newer list itself is accepted, and replaces the old one.
        let newer_file = put(&dir, "newer.nexlist", &newer_signed);
        import_with_key(&cfg, &newer_file, &test_key, Utc::now()).unwrap();
        let list = load_installed_with(&cfg.base_dir, &test_key).unwrap();
        assert!(list.contains(&first) && list.contains(&second));
        assert_eq!(list.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A plain (unsigned) list, verified by `KnownBad::load`, standing in for a shipped list.
    fn plain_list(dir: &Path, name: &str, digests: &[Digest32], created: u64) -> KnownBad {
        let path = dir.join(name);
        known_bad::write_list(&path, digests, created).unwrap();
        KnownBad::load(&path).unwrap()
    }

    #[test]
    fn a_broken_imported_list_falls_back_to_the_other_list() {
        let dir = temp("fallback");
        let cfg = AppConfig::for_base_dir(&dir.join("data"));
        let test_key = public(TEST_ONLY_SEED);
        let (_, imported_entry) = harmless_digest(&dir, "imported.txt");
        let (_, shipped_entry) = harmless_digest(&dir, "shipped.txt");
        let signed = put(
            &dir,
            "update.nexlist",
            &sign(
                &list_bytes(&dir, &[imported_entry], 1_796_000_000),
                TEST_ONLY_SEED,
            ),
        );
        import_with_key(&cfg, &signed, &test_key, Utc::now()).unwrap();
        // Damage the record of the imported list.
        let record_path = cfg.base_dir.join(SIG_FILE_NAME);
        let record = fs::read_to_string(&record_path).unwrap();
        fs::write(&record_path, "not json").unwrap();
        let broken = load_installed_with(&cfg.base_dir, &test_key);
        assert!(broken.is_err());
        {
            let shipped = plain_list(&dir, "shipped.bin", &[shipped_entry], 1_795_000_000);
            let used = pick_newer(broken, Some(Ok(shipped))).unwrap();
            assert!(!used.is_empty());
            assert!(used.contains(&shipped_entry) && !used.contains(&imported_entry));
        }
        // With no other list, the refusal is reported and nothing is used.
        let err =
            pick_newer(load_installed_with(&cfg.base_dir, &test_key), None).expect_err("no list");
        assert!(err.contains("imported threat list was refused"), "{err}");
        // A broken shipped list never hides a good imported one.
        fs::write(&record_path, &record).unwrap();
        {
            let installed = load_installed_with(&cfg.base_dir, &test_key);
            let used = pick_newer(installed, Some(Err("damaged".to_string()))).unwrap();
            assert!(used.contains(&imported_entry));
        }
        let both_broken = pick_newer(Err("a".to_string()), Some(Err("b".to_string())));
        assert!(both_broken.is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_newer_list_is_used_and_an_older_import_is_refused() {
        let dir = temp("newer");
        let mut cfg = AppConfig::for_base_dir(&dir.join("data"));
        let test_key = public(TEST_ONLY_SEED);
        let (_, old_entry) = harmless_digest(&dir, "old.txt");
        let (_, new_entry) = harmless_digest(&dir, "new.txt");
        let older = put(
            &dir,
            "older.nexlist",
            &sign(
                &list_bytes(&dir, &[old_entry], 1_795_000_000),
                TEST_ONLY_SEED,
            ),
        );
        import_with_key(&cfg, &older, &test_key, Utc::now()).unwrap();
        {
            // An imported list older than the shipped one: the shipped one is used.
            let installed = load_installed_with(&cfg.base_dir, &test_key);
            let shipped = plain_list(&dir, "shipped-new.bin", &[new_entry], 1_797_000_000);
            let used = pick_newer(installed, Some(Ok(shipped))).unwrap();
            assert!(used.contains(&new_entry) && !used.contains(&old_entry));
            assert_eq!(used.created_secs(), 1_797_000_000);
        }
        {
            // An imported list newer than the shipped one: the imported one is used.
            let installed = load_installed_with(&cfg.base_dir, &test_key);
            let shipped = plain_list(&dir, "shipped-old.bin", &[new_entry], 1_794_000_000);
            let used = pick_newer(installed, Some(Ok(shipped))).unwrap();
            assert!(used.contains(&old_entry) && !used.contains(&new_entry));
        }
        {
            // The same date: the shipped one is used.
            let installed = load_installed_with(&cfg.base_dir, &test_key);
            let shipped = plain_list(&dir, "shipped-tie.bin", &[new_entry], 1_795_000_000);
            let used = pick_newer(installed, Some(Ok(shipped))).unwrap();
            assert!(used.contains(&new_entry));
        }
        // With a newer shipped list in use, an import newer than the imported list but older
        // than the shipped one is refused.
        cfg.known_bad = std::sync::Arc::new(plain_list(
            &dir,
            "shipped-in-use.bin",
            &[new_entry],
            1_797_000_000,
        ));
        let between = put(
            &dir,
            "between.nexlist",
            &sign(
                &list_bytes(&dir, &[old_entry, new_entry], 1_796_000_000),
                TEST_ONLY_SEED,
            ),
        );
        let err = import_with_key(&cfg, &between, &test_key, Utc::now()).unwrap_err();
        assert!(err.contains("not newer"), "{err}");
        let still = load_installed_with(&cfg.base_dir, &test_key).unwrap();
        assert_eq!(still.created_secs(), 1_795_000_000);
        drop(still);
        cfg.known_bad = std::sync::Arc::new(KnownBad::empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_import_command_parses() {
        let parse =
            |args: &[&str]| config::parse_args(args.iter().map(|a| std::ffi::OsString::from(*a)));
        assert_eq!(
            parse(&["--import-list", "update.nexlist"]).unwrap().mode,
            config::Mode::ImportList(PathBuf::from("update.nexlist"))
        );
        assert!(parse(&["--import-list"]).is_err());
        assert!(parse(&["--import-list", "a.nexlist", "--hash-list", "b.bin"]).is_err());
        assert!(parse(&["--import-list", "a.nexlist", "--allow-name", "x"]).is_err());
        assert!(config::USAGE.contains("--import-list"));
    }

    #[test]
    fn huge_and_malformed_inputs_are_refused() {
        let dir = temp("huge");
        let cfg = AppConfig::for_base_dir(&dir.join("data"));
        let test_key = public(TEST_ONLY_SEED);
        let huge = dir.join("huge.nexlist");
        fs::File::create(&huge)
            .unwrap()
            .set_len(MAX_SIGNED_BYTES + 1)
            .unwrap();
        let err = import_with_key(&cfg, &huge, &test_key, Utc::now()).unwrap_err();
        assert!(err.contains("too large"), "{err}");
        assert!(import_with_key(&cfg, &dir.join("missing"), &test_key, Utc::now()).is_err());

        // A damaged or misleading record of the installed list refuses the list.
        let (_, listed) = harmless_digest(&dir, "listed.txt");
        let good = put(
            &dir,
            "good.nexlist",
            &sign(&list_bytes(&dir, &[listed], 1_795_000_000), TEST_ONLY_SEED),
        );
        import_with_key(&cfg, &good, &test_key, Utc::now()).unwrap();
        let record_path = cfg.base_dir.join(SIG_FILE_NAME);
        let record = fs::read_to_string(&record_path).unwrap();
        for broken in [
            "not json".to_string(),
            record.replace("known_bad-", "../known_bad-"),
            record.replace("\"signature\": \"", "\"signature\": \"00"),
        ] {
            fs::write(&record_path, &broken).unwrap();
            assert!(
                load_installed_with(&cfg.base_dir, &test_key).is_err(),
                "{broken}"
            );
        }
        fs::write(&record_path, &record).unwrap();
        assert!(load_installed_with(&cfg.base_dir, &test_key).is_ok());

        assert!(from_hex::<2>("+f00").is_none());
        assert_eq!(from_hex::<2>("0aFf"), Some([0x0a, 0xff]));
        assert!(is_list_file_name("known_bad-0123456789abcdef.bin"));
        for name in [
            "known_bad.bin",
            "known_bad-0123456789ABCDEF.bin",
            "../x.bin",
            "",
        ] {
            assert!(!is_list_file_name(name), "{name}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
