//! One versioned, authenticated snapshot per encrypted vault. Only encrypted
//! bytes reach disk, including the temporary file used for atomic replacement.
use super::{Log, LIMIT};
use crate::{local_storage, vault, Result};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions, TryLockError},
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"ANONAH01";
const NONCE: usize = 24;
const TAG: usize = 16;
const HEADER: usize = MAGIC.len() + NONCE;
const MAX_BYTES: usize = 2 * 1024 * 1024;
const STORAGE: &str = "Can’t access local activity. Check your user account and permissions.";
const BUSY: &str = "Another window is updating activity. Try again shortly.";
const DAMAGED: &str = "Can’t verify saved activity. The existing file was left unchanged.";
const TOO_LARGE: &str = "Activity exceeds the local storage limit.";

fn path(key: &[u8; 32]) -> Result<PathBuf> {
    let id = hex::encode(Sha256::digest(key));
    Ok(local_storage::folder("history-v1")
        .ok_or(STORAGE)?
        .join(format!("{id}.bin")))
}

// Keep the same lock inode across snapshot replacements. Never truncate an
// existing lock or block the UI waiting for another process to release it.
fn lock(path: &Path) -> Result<File> {
    let target = path.with_extension("lock");
    let present = local_storage::file_exists(&target).map_err(|_| STORAGE)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(!present);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&target).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => BUSY,
        _ => STORAGE,
    })?;
    if !local_storage::file_exists(&target).map_err(|_| STORAGE)? {
        return Err(STORAGE);
    }
    file.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => BUSY,
        TryLockError::Error(_) => STORAGE,
    })?;
    Ok(file)
}

// Keep the authenticated plaintext in its zeroizing buffer so an update
// can compare bytes without cloning every entry, step and field.
fn read(path: &Path, key: &[u8; 32]) -> Result<(Log, Zeroizing<Vec<u8>>)> {
    if !local_storage::file_exists(path).map_err(|_| STORAGE)? {
        return Ok((Log::default(), Zeroizing::new(Vec::new())));
    }
    let mut bytes = vault::read_file(path, MAX_BYTES).map_err(|_| DAMAGED)?;
    if bytes.len() <= HEADER + TAG || !bytes.starts_with(MAGIC) {
        return Err(DAMAGED);
    }
    let (header, rest) = bytes.split_at_mut(HEADER);
    let (body, tag) = rest.split_at_mut(rest.len() - TAG);
    XChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached((&header[MAGIC.len()..]).into(), MAGIC, body, (&*tag).into())
        .map_err(|_| DAMAGED)?;
    let log: Log = serde_json::from_slice(body).map_err(|_| DAMAGED)?;
    if log.entries.len() > LIMIT {
        return Err(DAMAGED);
    }
    Ok((log, bytes))
}

fn save(path: &Path, key: &[u8; 32], log: &Log, previous: &[u8]) -> Result<()> {
    if log.entries.len() > LIMIT {
        return Err(TOO_LARGE);
    }
    if previous.is_empty() && log == &Log::default() {
        return Ok(());
    }
    // A fixed-capacity writer bounds serialized size and avoids reallocating
    // a plaintext buffer while serializing private activity descriptions.
    let capacity = MAX_BYTES - HEADER - TAG;
    let mut bytes = Zeroizing::new(vec![0u8; capacity]);
    let mut writer = &mut bytes[..];
    serde_json::to_writer(&mut writer, log).map_err(|_| TOO_LARGE)?;
    let used = capacity - writer.len();
    // A paused log must not reveal a signing time via a rewritten snapshot.
    if previous.len() == HEADER + used + TAG && previous[HEADER..HEADER + used] == bytes[..used] {
        return Ok(());
    }
    let mut nonce = [0u8; NONCE];
    getrandom::getrandom(&mut nonce).map_err(|_| "System randomness unavailable.")?;
    let tag = XChaCha20Poly1305::new(key.into())
        .encrypt_in_place_detached((&nonce).into(), MAGIC, &mut bytes[..used])
        .map_err(|_| STORAGE)?;

    let dir = path.parent().ok_or(STORAGE)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|_| STORAGE)?;
    temp.write_all(MAGIC)
        .and_then(|()| temp.write_all(&nonce))
        .and_then(|()| temp.write_all(&bytes[..used]))
        .and_then(|()| temp.write_all(&tag))
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|_| STORAGE)?;
    temp.persist(path).map_err(|_| STORAGE)?;
    #[cfg(unix)]
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|_| STORAGE)?;
    Ok(())
}

// Atomic replacement lets readers see the previous or the next complete
// snapshot without creating directories or lock files on a first unlock.
pub(super) fn load(key: &[u8; 32]) -> Result<Log> {
    let path = path(key)?;
    if !local_storage::directory_exists(path.parent().ok_or(STORAGE)?).map_err(|_| STORAGE)? {
        return Ok(Log::default());
    }
    read(&path, key).map(|(log, _)| log)
}

pub(super) fn update(key: &[u8; 32], change: impl FnOnce(&mut Log)) -> Result<Log> {
    let path = path(key)?;
    local_storage::ensure_directory(path.parent().ok_or(STORAGE)?).map_err(|_| STORAGE)?;
    let _lock = lock(&path)?;
    // Never apply a stale UI snapshot or overwrite unauthenticated data.
    let (mut log, previous) = read(&path, key)?;
    change(&mut log);
    save(&path, key, &log, &previous)?;
    Ok(log)
}

#[cfg(test)]
mod tests;
