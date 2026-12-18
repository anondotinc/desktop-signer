//! A separate Windows Hello credential protects each encrypted vault. Its
//! signature is a local secret for this protocol, never a sign-in response.
//! Call from the worker, since WinRT's async operations may wait for a gesture.
use ::windows::{
    core::HSTRING,
    Security::{
        Credentials::{
            KeyCredential, KeyCredentialCreationOption, KeyCredentialManager as Hello,
            KeyCredentialRetrievalResult, KeyCredentialStatus as Status,
        },
        Cryptography::{
            Core::{
                AsymmetricAlgorithmNames, AsymmetricKeyAlgorithmProvider, CryptographicEngine,
                CryptographicPublicKeyBlobType, HashAlgorithmNames, HashAlgorithmProvider,
            },
            CryptographicBuffer,
        },
    },
    Storage::Streams::DataReader,
};
use anon_desktop_signer::{vault, Result};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305};
use std::{
    env, fs,
    io::ErrorKind,
    path::{Component, PathBuf, Prefix},
};
use zeroize::Zeroizing;

const SERVICE: &str = "inc.anon.signer.device-unlock.v1";
const NONCE: usize = 24;
const TAG_START: usize = NONCE + 32;
const SIZE: usize = TAG_START + 16;
const UNAVAILABLE: &str = "Windows Hello is unavailable. Use your vault password or PIN.";
const STORAGE: &str =
    "Windows Hello unlock storage is unavailable. Use your vault password or PIN.";
const EXISTS: &str =
    "A Windows Hello registration exists for this vault. Remove it before enrolling again.";
const MISSING: &str = "Windows Hello is not set up for this vault on this PC.";
const INVALID: &str = "Invalid Windows Hello unlock record. Use your vault password or PIN.";

const CANCELLED: &str = "Windows Hello cancelled.";
const INCOMPATIBLE: &str =
    "This Windows Hello key cannot protect a vault. Use your vault password or PIN.";

fn win<T>(value: ::windows::core::Result<T>) -> Result<T> {
    // WinRT can report cancellation as an HRESULT instead of a credential status.
    value.map_err(|e| match e.code().0 as u32 {
        // ERROR_CANCELLED (HRESULT_FROM_WIN32), NTE_USER_CANCELLED, E_ABORT.
        0x8007_04c7 | 0x8009_0036 | 0x8000_4004 => CANCELLED,
        _ => UNAVAILABLE,
    })
}

fn check(status: Status) -> Result<()> {
    match status {
        Status::Success => Ok(()),
        Status::NotFound => Err(MISSING),
        Status::CredentialAlreadyExists => Err(EXISTS),
        Status::UserCanceled => Err(CANCELLED),
        Status::UserPrefersPassword => Err("Use your vault password or PIN."),
        Status::SecurityDeviceLocked => {
            Err("Windows Hello is locked. Use your vault password or PIN.")
        }
        _ => Err(UNAVAILABLE),
    }
}

struct Record {
    name: HSTRING,
    path: PathBuf,
    context: String,
}

impl Record {
    fn for_vault(id: &str) -> Result<Self> {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid vault identifier.");
        }
        let id = id.to_ascii_lowercase();
        let root = PathBuf::from(env::var_os("LOCALAPPDATA").ok_or(STORAGE)?);
        // Reject relative paths, UNC shares and device namespaces.
        if !root.is_absolute()
            || root.components().any(|c| c == Component::ParentDir)
            || !matches!(root.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        {
            return Err(STORAGE);
        }
        Ok(Self {
            name: HSTRING::from(format!("{SERVICE}.{id}")),
            path: root
                .join("AnonDesktopSigner")
                .join("hello-v1")
                .join(format!("{id}.bin")),
            context: format!("{SERVICE}/windows-hello/wrap/{id}"),
        })
    }

    fn exists(&self) -> Result<bool> {
        use std::os::windows::fs::MetadataExt;
        const REPARSE: u32 = 0x400;
        // Checking the leaf first would already have followed any junction
        // in an ancestor, potentially accessing a network share.
        for path in self.path.ancestors().collect::<Vec<_>>().into_iter().rev() {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_attributes() & REPARSE != 0 => return Err(STORAGE),
                Ok(meta) if path == self.path && meta.is_file() => return Ok(true),
                Ok(meta) if path != self.path && meta.is_dir() => (),
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
                _ => return Err(STORAGE),
            }
        }
        Err(STORAGE)
    }

    fn create(&self) -> Result<KeyCredentialRetrievalResult> {
        if self.exists()? {
            return Err(EXISTS);
        }
        if !win(Hello::IsSupportedAsync().and_then(|op| op.get()))? {
            return Err(UNAVAILABLE);
        }
        fs::create_dir_all(self.path.parent().ok_or(STORAGE)?).map_err(|_| STORAGE)?;
        if self.exists()? {
            return Err(EXISTS);
        }
        let result = win(Hello::RequestCreateAsync(
            &self.name,
            KeyCredentialCreationOption::FailIfExists,
        )
        .and_then(|op| op.get()))?;
        check(win(result.Status())?)?;
        Ok(result)
    }

    fn registration(self, created: KeyCredentialRetrievalResult) -> Result<Registration> {
        // A credential now exists even if the separate signing prompt fails.
        // Only explicit removal can delete it. Never adopt an existing key.
        let cipher = win(created.Credential())
            .and_then(|credential| self.cipher(credential))
            .map_err(|error| match error {
                CANCELLED => "Windows Hello setup cancelled. Remove device unlock before retrying.",
                INCOMPATIBLE => "This Windows Hello key is incompatible. Remove device unlock and use your vault password or PIN.",
                _ => "Windows Hello setup failed. Remove device unlock before retrying.",
            })?;
        Ok(Registration(self, cipher))
    }

    fn cipher(&self, credential: KeyCredential) -> Result<XChaCha20Poly1305> {
        let format = CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo;
        let blob = win(credential.RetrievePublicKeyWithBlobType(format))?;
        let algorithm = win(AsymmetricAlgorithmNames::RsaSignPkcs1Sha256())?;
        let provider = win(AsymmetricKeyAlgorithmProvider::OpenAlgorithm(&algorithm))?;
        let public = provider
            .ImportPublicKeyWithBlobType(&blob, format)
            .map_err(|_| INCOMPATIBLE)?;
        if win(public.KeySize())? != 2048 {
            return Err(INCOMPATIBLE);
        }

        let data = win(CryptographicBuffer::CreateFromByteArray(
            self.context.as_bytes(),
        ))?;
        // Request authorization on every use, including the first. Windows
        // chooses the available face, fingerprint or Windows PIN prompt.
        let signed = win(credential.RequestSignAsync(&data).and_then(|op| op.get()))?;
        check(win(signed.Status())?)?;
        let signature = win(signed.Result())?;

        // Never enroll a randomized signature scheme such as RSA-PSS. Only
        // deterministic RSA PKCS#1 v1.5 can reproduce this wrapping key later.
        if win(signature.Length())? != 256
            || !CryptographicEngine::VerifySignature(&public, &data, &signature)
                .map_err(|_| INCOMPATIBLE)?
        {
            return Err(INCOMPATIBLE);
        }

        // Keep the signature entirely in WinRT. Copy only its SHA-256 digest
        // into a short-lived zeroizing key. Nothing from Hello is cached.
        let sha256 = win(HashAlgorithmNames::Sha256())?;
        let hash = win(HashAlgorithmProvider::OpenAlgorithm(&sha256))?;
        let digest = win(hash.HashData(&signature))?;
        if win(digest.Length())? != 32 {
            return Err(UNAVAILABLE);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        win(win(DataReader::FromBuffer(&digest))?.ReadBytes(&mut *key))?;
        Ok(XChaCha20Poly1305::new((&*key).into()))
    }
}

pub(super) struct Registration(Record, XChaCha20Poly1305);

pub(super) fn prepare(id: &str) -> Result<Registration> {
    let record = Record::for_vault(id)?;
    let created = record.create()?;
    record.registration(created)
}

// Only the foreground owner of a still-active registration has the vault key.
pub(super) fn enroll(Registration(record, cipher): Registration, key: &[u8; 32]) -> Result<()> {
    if record.exists()? {
        return Err(EXISTS);
    }
    let mut bytes = Zeroizing::new([0u8; SIZE]);
    let (nonce, body) = bytes.split_at_mut(NONCE);
    getrandom::getrandom(nonce).map_err(|_| "Operating system randomness unavailable.")?;
    let (encrypted, tag) = body.split_at_mut(32);
    encrypted.copy_from_slice(key);
    let seal = cipher
        .encrypt_in_place_detached((&*nonce).into(), record.context.as_bytes(), encrypted)
        .map_err(|_| UNAVAILABLE)?;
    tag.copy_from_slice(&seal);
    vault::write_new(&record.path, &*bytes)
        .map_err(|_| "Couldn’t store the protected key. Remove device unlock before trying again.")
}

pub(super) fn retrieve(id: &str) -> Result<Zeroizing<[u8; 32]>> {
    let record = Record::for_vault(id)?;
    if !record.exists()? {
        return Err(MISSING);
    }
    let bytes = vault::read_file(&record.path, SIZE).map_err(|_| INVALID)?;
    if bytes.len() != SIZE {
        return Err(INVALID);
    }
    let result = win(Hello::OpenAsync(&record.name).and_then(|op| op.get()))?;
    let status = win(result.Status())?;
    if status == Status::NotFound {
        return Err("Windows Hello key missing. Remove device unlock and set it up again.");
    }
    check(status)?;
    let cipher = record.cipher(win(result.Credential())?)?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes[NONCE..TAG_START]);
    cipher
        .decrypt_in_place_detached(
            (&bytes[..NONCE]).into(),
            record.context.as_bytes(),
            &mut *key,
            (&bytes[TAG_START..]).into(),
        )
        .map_err(|_| INVALID)?;
    Ok(key)
}

pub(super) fn remove(id: &str) -> Result<()> {
    let record = Record::for_vault(id)?;
    let had_record = record.exists()?;
    // Explicit removal also handles an interrupted enrollment (key only)
    // and a Windows Hello reset (local record only).
    let result = win(Hello::OpenAsync(&record.name).and_then(|op| op.get()))?;
    let status = win(result.Status())?;
    if status != Status::NotFound {
        check(status)?;
        win(Hello::DeleteAsync(&record.name).and_then(|op| op.get()))?;
    }
    if !had_record {
        return if status == Status::NotFound {
            Err(MISSING)
        } else {
            Ok(())
        };
    }
    // Recheck the directory chain after waiting for Windows.
    if record.exists()? {
        fs::remove_file(&record.path).map_err(|_| STORAGE)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_success_authorizes_hello() {
        assert_eq!(check(Status::Success), Ok(()));
        assert_eq!(check(Status::UserCanceled), Err(CANCELLED));
        for status in [
            Status::UnknownError,
            Status::NotFound,
            Status::UserPrefersPassword,
            Status::CredentialAlreadyExists,
            Status::SecurityDeviceLocked,
            Status(-1),
        ] {
            assert!(check(status).is_err());
        }
    }

    #[test]
    #[ignore = "Creates a temporary Windows Hello credential and requires real OS prompts"]
    fn windows_hello_round_trip() -> Result<()> {
        if env::var("ANON_SIGNER_TEST_WINDOWS_HELLO").as_deref() != Ok("1") {
            return Err(
                "Set ANON_SIGNER_TEST_WINDOWS_HELLO=1 to allow real Windows Hello prompts.",
            );
        }
        let mut salt = [0u8; 32];
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut salt).map_err(|_| "Random ID unavailable.")?;
        getrandom::getrandom(&mut *key).map_err(|_| "Random key unavailable.")?;
        let id = hex::encode(salt);
        let record = Record::for_vault(&id)?;
        // FailIfExists and a missing file are required before we own cleanup.
        let created = record.create()?;
        let outcome = record.registration(created).and_then(|registration| {
            enroll(registration, &key)?;
            for _ in 0..2 {
                if *retrieve(&id)? != *key {
                    return Err("Windows Hello returned a different test key.");
                }
            }
            Ok(())
        });
        // Also clean up a cancelled signing prompt or a failed first/second read.
        remove(&id)?;
        outcome?;
        let record = Record::for_vault(&id)?;
        let opened = win(Hello::OpenAsync(&record.name).and_then(|op| op.get()))?;
        if record.exists()? || win(opened.Status())? != Status::NotFound {
            return Err("Temporary Windows Hello registration still present.");
        }
        Ok(())
    }
}
