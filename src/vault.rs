//! Fixed-size, versioned vault. The authenticated header fixes the KDF and layout.
//! Store one seed or raw public-chain key. Never serialize the phrase or password.
use crate::{
    device::{self, DeviceSpec},
    Error, Result,
};
use argon2::{Algorithm, Argon2, Params, Version};
use bip32::{DerivationPath, XPrv};
use bip39::Mnemonic;
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305,
};
use k256::ecdsa::SigningKey;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"ANONKS01";
const PIN_MAGIC: &[u8; 8] = b"ANONKP01";
pub const MIN_PASSWORD_CHARS: usize = 6;
const HEADER: usize = 8 + 16 + 24; // format, salt and nonce
const BODY: usize = 1 + 4 + 64; // key type, account index, padded material
/// Both supported vault formats use the same fixed length.
pub const FILE_SIZE: usize = HEADER + BODY + 16;

pub struct Wallet {
    pub(crate) evm: SigningKey,
    pub(crate) private: Option<Arc<anon_railgun::Wallet>>,
    // Only the hardened 7702 subtree stays available for sibling derivations.
    // Share these keys between scoped accounts during one unlocked session.
    device_prefix: Option<Arc<XPrv>>,
    selected: Option<DeviceSpec>,
    history: Arc<Zeroizing<[u8; 32]>>,
    pub(crate) index: u32,
}
impl Wallet {
    pub(crate) fn address_bytes(&self) -> [u8; 20] {
        let encoded = self.evm.verifying_key().to_encoded_point(false);
        let hash = Keccak256::digest(&encoded.as_bytes()[1..]);
        hash[12..].try_into().expect("20-byte address")
    }
    /// Dedicated activity key for this exact encrypted vault, shared by
    /// scoped review accounts. The vault decryption key is never retained.
    pub fn history_key(&self) -> &[u8; 32] {
        &self.history
    }
    pub fn account_index(&self) -> u32 {
        self.index
    }
    pub fn address(&self) -> String {
        format!("0x{}", hex::encode(self.address_bytes()))
    }
    pub fn display_address(&self) -> String {
        anon_railgun::display::checksum(&self.address_bytes())
    }
    pub(crate) fn matches_address(&self, address: &str) -> bool {
        anon_railgun::display::valid_case(address, &self.address_bytes())
    }
    pub fn private_address(&self) -> Option<String> {
        self.private.as_deref().map(anon_railgun::Wallet::address)
    }
    pub(crate) fn device(&self) -> Option<DeviceSpec> {
        self.selected
    }

    /// Derive one account for this review. The original wallet is unchanged,
    /// and any other authority in the transaction uses this same prefix.
    pub(crate) fn device_account(&self, spec: DeviceSpec) -> Result<Self> {
        let prefix = self
            .device_prefix
            .as_ref()
            .ok_or("A raw EVM key cannot derive stealth or gas accounts.")?;
        Ok(Self {
            evm: spec.key(prefix)?,
            private: self.private.clone(),
            device_prefix: Some(Arc::clone(prefix)),
            selected: Some(spec),
            history: Arc::clone(&self.history),
            index: self.index,
        })
    }

    // Call only with a freshly sealed or authenticated file. Re-encrypting
    // the same account starts a new history, while renaming the file does not.
    fn parse(bytes: &[u8], file: &[u8], key: &[u8; 32]) -> Result<Self> {
        if bytes.len() != BODY {
            return Err("Invalid account record.");
        }
        let mut history = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&Sha256::digest(file)), key)
            .expand(b"inc.anon.signer.history.v1", &mut *history)
            .map_err(|_| "Could not derive the activity key.")?;
        let index = u32::from_be_bytes(bytes[1..5].try_into().unwrap());
        match bytes[0] {
            1 if index < 1 << 31 => {
                let seed: &[u8; 64] = bytes[5..].try_into().unwrap();
                let path: DerivationPath = format!("m/44'/60'/{index}'/0/0")
                    .parse()
                    .map_err(|_| "Invalid account path.")?;
                let key = XPrv::derive_from_path(seed, &path)
                    .map_err(|_| "Could not derive this account.")?;
                let private = anon_railgun::Wallet::from_seed(seed, index)?;
                Ok(Self {
                    evm: key.private_key().clone(),
                    private: Some(Arc::new(private)),
                    device_prefix: Some(Arc::new(device::prefix(seed)?)),
                    selected: None,
                    history: Arc::new(history),
                    index,
                })
            }
            2 if index == 0 && bytes[37..] == [0; 32] => {
                let evm = SigningKey::from_slice(&bytes[5..37])
                    .map_err(|_| "Invalid secp256k1 private key.")?;
                Ok(Self {
                    evm,
                    private: None,
                    device_prefix: None,
                    selected: None,
                    history: Arc::new(history),
                    index,
                })
            }
            _ => Err("Unsupported account record."),
        }
    }
}

pub enum Import<'a> {
    Phrase {
        words: &'a str,
        passphrase: &'a str,
        index: u32,
    },
    PublicChainKey(&'a str),
}

fn fill(out: &mut [u8]) -> Result<()> {
    getrandom::getrandom(out).map_err(|_| "Operating system randomness unavailable.")
}
pub fn fresh_phrase() -> Result<Zeroizing<String>> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    fill(&mut *entropy)?;
    let words = Mnemonic::from_entropy(&*entropy).map_err(|_| "Unable to create words.")?;
    Ok(Zeroizing::new(words.to_string()))
}

fn derive_key(
    password: &str,
    salt: &[u8],
    binding: Option<&[u8; 32]>,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| "Invalid password settings.")?;
    let mut memory = Zeroizing::new(vec![argon2::Block::default(); params.block_count()]);
    // A PIN vault has no PIN-only verifier. Argon2's optional secret is a
    // random per-vault key held outside the file by this installation.
    let kdf = match binding {
        Some(key) => Argon2::new_with_secret(key, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|_| "Invalid device binding.")?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
    };
    kdf.hash_password_into_with_memory(password.as_bytes(), salt, &mut *key, &mut *memory)
        .map_err(|_| "Key derivation failed.")?;
    Ok(key)
}

/// Verify the derived account before writing anything to disk.
pub fn seal(input: Import, password: &str) -> Result<(Wallet, Vec<u8>)> {
    validate_secret(password)?;
    seal_record(input, password, None)
}

pub const MIN_PIN_DIGITS: usize = 4;
pub const MAX_PIN_DIGITS: usize = 32;

/// Only explicit PIN flows accept short numeric secrets. Keep leading zeros.
pub fn check_pin(pin: &str) -> Result<()> {
    if !(MIN_PIN_DIGITS..=MAX_PIN_DIGITS).contains(&pin.len())
        || !pin.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("Use 4 to 32 digits for a vault PIN.");
    }
    Ok(())
}

pub fn seal_with_pin(input: Import, pin: &str, binding: &[u8; 32]) -> Result<(Wallet, Vec<u8>)> {
    check_pin(pin)?;
    seal_record(input, pin, Some(binding))
}

fn seal_record(
    input: Import,
    password: &str,
    binding: Option<&[u8; 32]>,
) -> Result<(Wallet, Vec<u8>)> {
    let mut body = Zeroizing::new([0u8; BODY]);
    match input {
        Import::Phrase {
            words,
            passphrase,
            index,
        } => {
            let mnemonic = Mnemonic::parse_in(bip39::Language::English, words)
                .map_err(|_| "Check the English recovery words and their order.")?;
            let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
            body[0] = 1;
            body[1..5].copy_from_slice(&index.to_be_bytes());
            body[5..].copy_from_slice(&*seed);
        }
        Import::PublicChainKey(raw) => {
            body[0] = 2;
            let raw = raw.trim();
            hex::decode_to_slice(raw.strip_prefix("0x").unwrap_or(raw), &mut body[5..37])
                .map_err(|_| "Enter exactly 32 bytes of hexadecimal EVM key material.")?;
        }
    }
    encrypt(&body, password, binding)
}

fn validate_secret(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_CHARS
        || password.trim().is_empty()
        || password.len() > 1024
    {
        return Err("Use a vault password of at least 6 characters (up to 1024 bytes).");
    }
    Ok(())
}

fn encrypt(
    body: &[u8; BODY],
    password: &str,
    binding: Option<&[u8; 32]>,
) -> Result<(Wallet, Vec<u8>)> {
    let mut out = vec![0; HEADER];
    out[..8].copy_from_slice(if binding.is_some() { PIN_MAGIC } else { MAGIC });
    fill(&mut out[8..])?;
    let key = derive_key(password, &out[8..24], binding)?;
    let encrypted = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            out[24..].into(),
            Payload {
                msg: body.as_slice(),
                aad: &out,
            },
        )
        .map_err(|_| "Could not encrypt the vault.")?;
    out.extend(encrypted);
    let wallet = Wallet::parse(body, &out, &key)?;
    Ok((wallet, out))
}

const BAD: Error = "Wrong password or damaged vault.";

/// Check the file length and format marker before prompting for a secret.
/// Only a successful unlock authenticates the contents.
pub fn validate_file(data: &[u8]) -> Result<()> {
    if data.len() != FILE_SIZE || (!data.starts_with(MAGIC) && !device_bound(data)) {
        return Err("This is not an Anon vault file, or the file is incomplete.");
    }
    Ok(())
}

pub fn device_bound(data: &[u8]) -> bool {
    data.starts_with(PIN_MAGIC)
}

fn file_key(data: &[u8], password: &str) -> Result<Zeroizing<[u8; 32]>> {
    validate_file(data)?;
    if device_bound(data) {
        return Err("Choose PIN on the computer where you saved this file.");
    }
    if password.len() > 1024 {
        return Err(BAD);
    }
    derive_key(password, &data[8..24], None)
}

fn decrypt(data: &[u8], key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    validate_file(data)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            data[24..HEADER].into(),
            Payload {
                msg: &data[HEADER..],
                aad: &data[..HEADER],
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| BAD)
}

pub fn unlock(data: &[u8], password: &str) -> Result<Wallet> {
    let key = file_key(data, password)?;
    unlock_with_key(data, &key)
}

/// A platform credential never substitutes for authenticating the entire file.
pub fn unlock_with_key(data: &[u8], key: &[u8; 32]) -> Result<Wallet> {
    Wallet::parse(&decrypt(data, key)?, data, key)
}

/// Call only after the local PIN store has reserved a durable attempt.
pub fn verified_pin_key(data: &[u8], pin: &str, binding: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    check_pin(pin)?;
    validate_file(data)?;
    if !device_bound(data) {
        return Err("Expected a device-bound PIN vault.");
    }
    let key = derive_key(pin, &data[8..24], Some(binding))?;
    decrypt(data, &key)?;
    Ok(key)
}

/// Only hand a verified file key to the opted-in local credential provider.
pub fn verified_device_key(data: &[u8], password: &str) -> Result<Zeroizing<[u8; 32]>> {
    let key = file_key(data, password)?;
    unlock_with_key(data, &key)?;
    Ok(key)
}

/// Re-encrypt the same authenticated record under a new secret with a fresh
/// salt and nonce. The caller must save a new file, never replace the source.
pub fn protected_copy(data: &[u8], password: &str, new_secret: &str) -> Result<Vec<u8>> {
    validate_secret(new_secret)?;
    let key = file_key(data, password)?;
    reencrypt(data, &key, new_secret, None)
}

/// Start from an already verified key so copying a bound vault goes through
/// exactly the same retry check as opening it or enabling biometrics.
pub fn pin_copy(data: &[u8], key: &[u8; 32], pin: &str, binding: &[u8; 32]) -> Result<Vec<u8>> {
    check_pin(pin)?;
    reencrypt(data, key, pin, Some(binding))
}

fn reencrypt(
    data: &[u8],
    key: &[u8; 32],
    new_secret: &str,
    binding: Option<&[u8; 32]>,
) -> Result<Vec<u8>> {
    let body = decrypt(data, key)?;
    encrypt(
        body.as_slice().try_into().map_err(|_| BAD)?,
        new_secret,
        binding,
    )
    .map(|(_, file)| file)
}

pub fn read_file(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let meta = fs::symlink_metadata(path).map_err(|_| "File unavailable.")?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err("Select a small, regular file.");
    }
    let mut data = Zeroizing::new(Vec::new());
    fs::File::open(path)
        .and_then(|f| f.take((limit + 1) as u64).read_to_end(&mut data))
        .map_err(|_| "Could not read file.")?;
    if data.len() > limit {
        return Err("File too large.");
    }
    Ok(data)
}

/// Always create a fresh file. Refuse overwrites, existing links and partial writes.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| {
        "Choose a new filename in a writable folder. Existing files are never replaced."
    })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "Write failed. Discard the incomplete file.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_four_digit_files_open_but_relabeling_a_bound_copy_cannot_bypass_the_binding() {
        let input = hex::encode([3u8; 32]);
        let (wallet, legacy) = seal_record(Import::PublicChainKey(&input), "0073", None).unwrap();
        let reopened = unlock(&legacy, "0073").unwrap();
        assert_eq!(reopened.address(), wallet.address());
        assert!(reopened.history_key() == wallet.history_key());
        assert!(seal(Import::PublicChainKey(&input), "0073").is_err());
        let key = verified_device_key(&legacy, "0073").unwrap();
        assert!(wallet.history_key() != &*key);
        let mut bound = pin_copy(&legacy, &key, "0073", &[9; 32]).unwrap();
        assert!(unlock(&bound, "0073").is_err());
        let bound_key = verified_pin_key(&bound, "0073", &[9; 32]).unwrap();
        let copied = unlock_with_key(&bound, &bound_key).unwrap();
        assert_eq!(copied.address(), wallet.address());
        assert!(copied.history_key() != wallet.history_key());
        assert!(copied.history_key() != &*bound_key);
        bound[..8].copy_from_slice(MAGIC);
        assert!(unlock(&bound, "0073").is_err());
        assert!(unlock_with_key(&bound, &bound_key).is_err());
    }
}
