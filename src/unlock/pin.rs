//! Only the encrypted vault is portable. This computer needs both a local
//! random key and a separate, authenticated credential in the user's OS store.
//! Keep the retry budget inside that credential. Never reconstruct it on read.
use super::{id, new_binding, FileKey};
use crate::{local_storage, now, vault, Result, Zeroizing};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    sync::Weak,
};

#[cfg(not(test))]
const SERVICE: &str = "inc.anon.signer.pin.v1";
#[cfg(test)]
const SERVICE: &str = "inc.anon.signer.pin.test.v1";
const MISSING: &str =
    "PIN unavailable. Use the original computer and user account, or restore from your backup.";
const UNAVAILABLE: &str =
    "Unlock your system keychain and try again. A local credential store is required for PINs.";
const DAMAGED: &str = "PIN protection data is missing or damaged. Restore from your backup.";
const BUSY: &str = "Another window is checking this PIN. Try again shortly.";
const WAIT: &str = "Too many incorrect PINs. Wait before trying again.";
const STORAGE: &str = "Can’t access the local PIN folder. Check your user account and permissions.";

// The keychain receives only ciphertext. In particular a roaming Windows
// credential by itself cannot supply the binding on another computer.
trait Credentials {
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>>;
    fn write(&self, name: &str, bytes: &[u8]) -> Result<()>;
    fn delete(&self, name: &str);
}

struct System;

#[cfg(target_os = "macos")]
impl Credentials for System {
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        use security_framework::passwords::get_generic_password;
        match get_generic_password(SERVICE, name) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.code() == -25300 => Ok(None),
            Err(_) => Err(UNAVAILABLE),
        }
    }
    fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        security_framework::passwords::set_generic_password(SERVICE, name, bytes)
            .map_err(|_| UNAVAILABLE)
    }
    fn delete(&self, name: &str) {
        let _ = security_framework::passwords::delete_generic_password(SERVICE, name);
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl Credentials for System {
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let entry = keyring::Entry::new(SERVICE, name).map_err(|_| UNAVAILABLE)?;
        match entry.get_password() {
            Ok(text) => hex::decode(text).map(Some).map_err(|_| DAMAGED),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(UNAVAILABLE),
        }
    }
    fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let entry = keyring::Entry::new(SERVICE, name).map_err(|_| UNAVAILABLE)?;
        entry
            .set_password(&hex::encode(bytes))
            .map_err(|_| UNAVAILABLE)
    }
    fn delete(&self, name: &str) {
        if let Ok(entry) = keyring::Entry::new(SERVICE, name) {
            let _ = entry.delete_credential();
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
impl Credentials for System {
    fn read(&self, _: &str) -> Result<Option<Vec<u8>>> {
        Err(UNAVAILABLE)
    }
    fn write(&self, _: &str, _: &[u8]) -> Result<()> {
        Err(UNAVAILABLE)
    }
    fn delete(&self, _: &str) {}
}

fn folder() -> Result<PathBuf> {
    local_storage::folder("pin-v1").ok_or(STORAGE)
}

fn require_directory(dir: &Path) -> Result<()> {
    if !local_storage::directory_exists(dir).map_err(|_| STORAGE)? {
        return Err(MISSING);
    }
    Ok(())
}

struct State {
    secret: FileKey,
    failures: u8,
    retry_at: u64,
}

struct Record {
    name: String,
    cipher: XChaCha20Poly1305,
}

impl Record {
    fn new(digest: &str, local: &FileKey) -> Self {
        // An independent name per installation avoids collisions in synced
        // credential stores. Neither the PIN nor an account name is an ID.
        let name = format!("{digest}.{}", id(&local[..]));
        Self {
            name,
            cipher: XChaCha20Poly1305::new((&**local).into()),
        }
    }

    fn load(&self, store: &dyn Credentials) -> Result<State> {
        let mut bytes = Zeroizing::new(store.read(&self.name)?.ok_or(MISSING)?);
        if bytes.len() != 24 + 32 + 1 + 8 + 16 {
            return Err(DAMAGED);
        }
        let (nonce, rest) = bytes.split_at_mut(24);
        let (body, tag) = rest.split_at_mut(41);
        self.cipher
            .decrypt_in_place_detached((&*nonce).into(), self.name.as_bytes(), body, (&*tag).into())
            .map_err(|_| DAMAGED)?;
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&body[..32]);
        Ok(State {
            secret,
            failures: body[32],
            retry_at: u64::from_be_bytes(body[33..].try_into().expect("fixed-length state")),
        })
    }

    fn save(&self, store: &dyn Credentials, state: &State) -> Result<()> {
        let mut bytes = Zeroizing::new([0u8; 24 + 41 + 16]);
        let (nonce, rest) = bytes.split_at_mut(24);
        let (body, tag) = rest.split_at_mut(41);
        getrandom::getrandom(nonce).map_err(|_| "System randomness unavailable.")?;
        body[..32].copy_from_slice(&state.secret[..]);
        body[32] = state.failures;
        body[33..].copy_from_slice(&state.retry_at.to_be_bytes());
        let auth = self
            .cipher
            .encrypt_in_place_detached((&*nonce).into(), self.name.as_bytes(), body)
            .map_err(|_| STORAGE)?;
        tag.copy_from_slice(&auth);
        store.write(&self.name, &bytes[..])?;
        // Never release a key based on a failed or silently ignored write.
        if store.read(&self.name)?.as_deref() != Some(&bytes[..]) {
            return Err(STORAGE);
        }
        Ok(())
    }
}

// The foreground must still own the request before it publishes either file.
// Abandoning setup drops the random local key and removes its unused record.
pub(super) struct Registration {
    local: FileKey,
    name: String,
    path: PathBuf,
    saved: bool,
    store: Box<dyn Credentials + Send>,
}

impl Registration {
    pub(super) fn prepare(digest: &str, secret: FileKey) -> Result<Self> {
        Self::with_store(folder()?, Box::new(System), digest, secret)
    }

    fn with_store(
        dir: PathBuf,
        store: Box<dyn Credentials + Send>,
        digest: &str,
        secret: FileKey,
    ) -> Result<Self> {
        local_storage::ensure_directory(&dir).map_err(|_| STORAGE)?;
        let local = new_binding()?;
        let record = Record::new(digest, &local);
        if store.read(&record.name)?.is_some() {
            return Err(STORAGE);
        }
        let registration = Self {
            local,
            name: record.name.clone(),
            path: dir.join(digest),
            saved: false,
            store,
        };
        record.save(
            registration.store.as_ref(),
            &State {
                secret,
                failures: 0,
                retry_at: 0,
            },
        )?;
        Ok(registration)
    }

    pub(super) fn commit(mut self, target: &Path, data: &[u8]) -> Result<()> {
        if self.path.file_name() != Some(std::ffi::OsStr::new(&id(data))) {
            return Err(STORAGE);
        }
        let dir = self.path.parent().ok_or(STORAGE)?;
        require_directory(dir)?;
        vault::write_new(&self.path, &self.local[..])?;
        if let Err(e) = vault::write_new(target, data) {
            let _ = fs::remove_file(&self.path);
            return Err(e);
        }
        self.saved = true;
        Ok(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if !self.saved {
            self.store.delete(&self.name);
        }
    }
}

fn pause(n: u8) -> u64 {
    match n {
        0..=4 => 0,
        5 => 60,
        6 => 300,
        7 => 900,
        8 => 3600,
        _ => 86400,
    }
}

pub(super) struct Attempt {
    pub key: Result<FileKey>,
    pub retry_at: u64,
}

pub(super) fn attempt(data: &[u8], pin: Weak<Zeroizing<String>>) -> Result<Attempt> {
    verify(&folder()?, &System, data, pin, now)
}

fn verify(
    dir: &Path,
    store: &dyn Credentials,
    data: &[u8],
    pin: Weak<Zeroizing<String>>,
    clock: impl Fn() -> u64,
) -> Result<Attempt> {
    let digest = id(data);
    let path = dir.join(&digest);
    require_directory(dir)?;
    if !local_storage::file_exists(&path).map_err(|_| STORAGE)? {
        return Err(MISSING);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|_| MISSING)?;
    // One lock for all processes, paths and byte-for-byte copies of this vault.
    file.try_lock().map_err(|_| BUSY)?;
    let record = read_record(&mut file, &digest)?;
    let mut state = record.load(store)?;
    let time = clock();
    if time < state.retry_at {
        return Ok(Attempt {
            key: Err(WAIT),
            retry_at: state.retry_at,
        });
    }

    // Never hold the PIN over a blocking OS prompt. Cancelling or locking
    // drops the only strong reference, so a late answer cannot start a guess.
    let cancelled = "PIN check cancelled.";
    if pin.strong_count() == 0 {
        return Err(cancelled);
    }
    // Charge before checking. Killing the app mid-guess never grants a free try.
    state.failures = state.failures.saturating_add(1);
    let delay = pause(state.failures);
    state.retry_at = if delay == 0 {
        0
    } else {
        time.saturating_add(delay)
    };
    record.save(store, &state)?;
    let verified = {
        let input = pin.upgrade().ok_or(cancelled)?;
        vault::verified_pin_key(data, &input, &state.secret)
    };
    let key = match verified {
        Ok(key) => {
            state.failures = 0;
            state.retry_at = 0;
            record.save(store, &state)?;
            Ok(key)
        }
        Err(_) => Err(match state.failures {
            1 => "Wrong PIN. 4 attempts left before a pause.",
            2 => "Wrong PIN. 3 attempts left before a pause.",
            3 => "Wrong PIN. 2 attempts left before a pause.",
            4 => "Wrong PIN. 1 attempt left before a pause.",
            _ => WAIT,
        }),
    };
    Ok(Attempt {
        key,
        retry_at: state.retry_at,
    })
}

fn read_record(file: &mut File, digest: &str) -> Result<Record> {
    let mut local = Zeroizing::new([0u8; 32]);
    if file.metadata().map_err(|_| STORAGE)?.len() != 32 {
        return Err(DAMAGED);
    }
    file.read_exact(&mut local[..]).map_err(|_| DAMAGED)?;
    Ok(Record::new(digest, &local))
}

#[cfg(test)]
mod tests;
