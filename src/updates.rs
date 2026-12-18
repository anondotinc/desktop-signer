//! Signed release metadata. Network and offline inputs use the same verifier.
//! Never derive a hostname, path, command or trust key from a feed.
pub(crate) mod schedule;
mod transport;
pub(crate) use transport::{helper, Check};

use anon_desktop_signer::{vault, Result};
use data_encoding::BASE64;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{cmp::Ordering, fs, io::Read, path::Path};
use time::{Date, Month};

pub(crate) const INSTALLED: &str = env!("CARGO_PKG_VERSION");
pub(crate) const FEED_URL: &str = "https://downloads.anon.inc/desktop-signer/updates/stable.json";
const CDN: &str = "https://downloads.anon.inc/desktop-signer";
const KEY_HEX: &str = include_str!("../assets/update-key.hex");
const SCHEMA: &str = "anon-desktop-signer-updates-v1";
const MAX_BYTES: usize = 16 * 1024;
const MAX_ARCHIVE: u64 = 128 * 1024 * 1024;
const INVALID: &str = "Invalid signed update file. Get a fresh copy from the release page.";
const UNTRUSTED: &str = "Update signature could not be verified. Do not use this file.";
const MISMATCH: &str = "This archive does not match the signed update. Do not install it.";
const READ_FAILED: &str = "Could not read the download. Select a local archive file.";

const MAC: &str = "macos-universal.zip";
const WINDOWS: &str = "windows-x86_64.zip";
const LINUX: &str = "linux-x86_64.tar.gz";
const TARGETS: [&str; 3] = [MAC, WINDOWS, LINUX];
const PLATFORM_INFO: (&str, &str) = if cfg!(all(
    target_os = "macos",
    any(target_arch = "aarch64", target_arch = "x86_64")
)) {
    ("macOS Universal", MAC)
} else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
    ("Windows x86-64", WINDOWS)
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    ("Linux x86-64", LINUX)
} else {
    ("Unsupported platform", "")
};
pub(crate) const PLATFORM: &str = PLATFORM_INFO.0;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Release {
    pub version: String,
    pub published: String,
    pub commit: String,
    pub notes: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub url: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Feed {
    schema: String,
    version: String,
    commit: String,
    published: String,
    highlights: Vec<String>,
    assets: [Asset; 3],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    name: String,
    size: u64,
    sha256: String,
}

// Match the publisher's compact JSON and declared field order. This also
// excludes positional arrays, duplicate fields and alternate encodings.
fn canonical<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let item: T = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if serde_json::to_vec(&item).map_err(|_| INVALID)? != bytes {
        return Err(INVALID);
    }
    Ok(item)
}

fn valid_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text.bytes().any(|b| b != b'0')
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn exact_version(text: &str) -> Result<[u16; 3]> {
    let mut fields = text.split('.');
    let mut version = [0; 3];
    for item in &mut version {
        let value = fields.next().ok_or(INVALID)?;
        *item = value.parse().map_err(|_| INVALID)?;
        if item.to_string() != value {
            return Err(INVALID);
        }
    }
    if fields.next().is_some() {
        return Err(INVALID);
    }
    Ok(version)
}

fn valid_date(date: &str) -> bool {
    if date.len() != 10 || !date.is_ascii() {
        return false;
    }
    let bytes = date.as_bytes();
    if !bytes.iter().enumerate().all(|(i, b)| {
        if i == 4 || i == 7 {
            *b == b'-'
        } else {
            b.is_ascii_digit()
        }
    }) {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        date[..4].parse::<i32>(),
        date[5..7].parse::<u8>(),
        date[8..].parse::<u8>(),
    ) else {
        return false;
    };
    year >= 2026
        && Month::try_from(month).is_ok_and(|m| Date::from_calendar_date(year, m, day).is_ok())
}

fn decode_base64(encoded: &str) -> Result<Vec<u8>> {
    let bytes = BASE64.decode(encoded.as_bytes()).map_err(|_| INVALID)?;
    if BASE64.encode(&bytes) != encoded {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn public_key() -> Result<[u8; 32]> {
    let text = KEY_HEX.strip_suffix('\n').ok_or(UNTRUSTED)?;
    if !valid_hex(text, 64) {
        return Err(UNTRUSTED);
    }
    let mut key = [0; 32];
    hex::decode_to_slice(text, &mut key).map_err(|_| UNTRUSTED)?;
    Ok(key)
}

fn verify(bytes: &[u8]) -> Result<Option<Release>> {
    schedule::accept(bytes, verify_only)
}

fn verify_only(bytes: &[u8]) -> Result<Option<Release>> {
    verify_with(bytes, &public_key()?, INSTALLED, PLATFORM_INFO.1)
}

/// A valid older announcement must not replace an already verified update,
/// including one kept only in memory when local storage is unavailable.
pub(crate) fn protect_pending(
    previous: Option<&Release>,
    candidate: Result<Option<Release>>,
) -> Result<Option<Release>> {
    let next = candidate?;
    if let Some(previous) = previous {
        let stale = "A newer signed update is already available. Keeping that update.";
        let offered = next.as_ref().ok_or(stale)?;
        match exact_version(&offered.version)?.cmp(&exact_version(&previous.version)?) {
            Ordering::Less => return Err(stale),
            Ordering::Equal if offered != previous => {
                return Err("This version has conflicting release information. Keeping the previous update.");
            }
            _ => {}
        }
    }
    Ok(next)
}

fn verify_with(
    bytes: &[u8],
    key: &[u8; 32],
    installed: &str,
    target: &str,
) -> Result<Option<Release>> {
    if bytes.len() > MAX_BYTES {
        return Err(INVALID);
    }
    let envelope = canonical::<Envelope>(bytes)?;
    let message = decode_base64(&envelope.payload)?;
    let signature = decode_base64(&envelope.signature)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&message, &signature)
        .map_err(|_| UNTRUSTED)?;

    // The signature covers the exact UTF-8 payload, never a reserialization.
    let feed = canonical::<Feed>(&message)?;
    if feed.schema != SCHEMA
        || !valid_hex(&feed.commit, 40)
        || !valid_date(&feed.published)
        || !(1..=8).contains(&feed.highlights.len())
        || feed.highlights.iter().enumerate().any(|(i, s)| {
            !(1..=200).contains(&s.len())
                || s.trim() != s
                || !s.bytes().all(|b| (0x20..=0x7e).contains(&b))
                || feed.highlights[..i].contains(s)
        })
    {
        return Err(INVALID);
    }
    let version = exact_version(&feed.version)?;
    // Exactly three entries must map one-to-one to the published filenames.
    let mut selected = None;
    for suffix in TARGETS {
        let name = format!("anon-desktop-signer-v{}-{suffix}", feed.version);
        let asset = feed.assets.iter().find(|a| a.name == name).ok_or(INVALID)?;
        if !valid_hex(&asset.sha256, 64) || !(1..=MAX_ARCHIVE).contains(&asset.size) {
            return Err(INVALID);
        }
        if target == suffix {
            selected = Some((name, asset));
        }
    }
    let (name, asset) = selected.ok_or("No release is available for this platform.")?;
    match version.cmp(&exact_version(installed)?) {
        Ordering::Less => {
            Err("The update file is older than this app. Keep your installed version.")
        }
        Ordering::Equal => Ok(None),
        Ordering::Greater => Ok(Some(Release {
            url: format!("{CDN}/v{}/{name}", feed.version),
            version: feed.version,
            published: feed.published,
            commit: feed.commit,
            notes: feed.highlights,
            sha256: asset.sha256.clone(),
            size: asset.size,
        })),
    }
}

pub(crate) fn import(path: &Path) -> Result<Option<Release>> {
    let data = vault::read_file(path, MAX_BYTES)
        .map_err(|_| "Choose a local signed update file up to 16 KiB.")?;
    verify(&data)
}

/// Read only the chosen archive. Never extract it or run an installer.
pub(crate) fn verify_archive(path: &Path, release: &Release) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| READ_FAILED)?;
    if !meta.is_file() {
        return Err(READ_FAILED);
    }
    if meta.len() != release.size || !(1..=MAX_ARCHIVE).contains(&release.size) {
        return Err(MISMATCH);
    }
    let file = fs::File::open(path).map_err(|_| READ_FAILED)?;
    let mut hash = Sha256::new();
    let size =
        std::io::copy(&mut file.take(release.size + 1), &mut hash).map_err(|_| READ_FAILED)?;
    if size != release.size || hex::encode(hash.finalize()) != release.sha256 {
        return Err(MISMATCH);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
