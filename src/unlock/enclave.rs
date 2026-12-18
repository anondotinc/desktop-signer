//! Local Mac test package. A separate service stores only sealed credentials.
//! A fresh Secure Enclave operation supplies the wrapping key on every use.
//! This provider cannot read the provisioned Mac provider's registrations.
use super::{id as sha256, FileKey};
use anon_desktop_signer::{vault, Result};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305,
};
use core_foundation::data::CFData;
use security_framework::{
    base::Error,
    item::{ItemAddOptions, ItemAddValue, ItemClass},
    passwords::{delete_generic_password, get_generic_password},
};
use std::{
    io::{Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[cfg(not(test))]
const SERVICE: &str = "inc.anon.signer.dev.touch-id.v1";
#[cfg(test)]
const SERVICE: &str = "inc.anon.signer.test.touch-id.v1";

const INVALID: &str = "Invalid Touch ID registration. Use your password or PIN.";
const MISSING: &str = "Set up Touch ID for this file in this build first.";
const EXISTS: &str = "Touch ID is already set up for this file. Remove it before enrolling again.";
const UNAVAILABLE: &str =
    "Unlock the Mac and open the lid, or connect a Touch ID keyboard. Then try again.";
const AUTH: &str = "Mac authentication cancelled or unavailable. Use your password or PIN.";
const HELPER: &str = "Open the complete Anon Desktop Signer Touch ID app to use this feature.";
const PEER: usize = 65;
const MAX_META: usize = PEER + 4096;
const SEALED: usize = 24 + 32 + 16;

fn fail(error: Error) -> &'static str {
    match error.code() {
        -25300 => MISSING,
        -25299 => EXISTS,
        -128 | -25293 => AUTH,
        _ => "Unlock your Mac keychain or use the vault password or PIN.",
    }
}

fn check_id(id: &str) -> Result<[u8; 32]> {
    let mut digest = [0; 32];
    hex::decode_to_slice(id, &mut digest).map_err(|_| INVALID)?;
    Ok(digest)
}

fn valid_metadata(bytes: &[u8]) -> bool {
    (PEER + 1..=MAX_META).contains(&bytes.len())
        && bytes.first() == Some(&4)
        && p256::PublicKey::from_sec1_bytes(&bytes[..PEER]).is_ok()
}

fn helper() -> Result<PathBuf> {
    let bin = std::env::current_exe().map_err(|_| HELPER)?;
    let contents = bin.parent().and_then(|dir| dir.parent()).ok_or(HELPER)?;
    let path = contents.join("Helpers/Anon Signer Touch ID");
    let expected = option_env!("ANON_SIGNER_TOUCH_ID_SHA256").ok_or(HELPER)?;
    let bytes = vault::read_file(&path, 4 * 1024 * 1024).map_err(|_| HELPER)?;
    if sha256(&bytes) != expected {
        return Err(HELPER);
    }
    Ok(path)
}

const ENCLAVE: &str = "Secure Enclave is unavailable on this Mac. Use your vault password or PIN.";
const ENROLL_FIRST: &str =
    "Add a fingerprint in System Settings → Touch ID & Password, then retry.";
const LOCKOUT: &str = "Unlock this Mac with your Mac password to re-enable Touch ID.";
const STOPPED: &str = "Touch ID was cancelled. Your vault is still locked.";
const TIMEOUT: &str = "The Touch ID prompt expired. Try again.";

fn availability(code: i32) -> Option<&'static str> {
    match code {
        10 => Some(ENCLAVE),
        11 => Some(UNAVAILABLE),
        15 => Some(ENROLL_FIRST),
        16 => Some(LOCKOUT),
        _ => None,
    }
}

// A closed channel means the app has locked, hidden the window, cancelled,
// or discarded the request. Terminate only the child created by this job.
fn wait_for_helper(child: &mut Child, active: &Receiver<()>, limit: Duration) -> Result<i32> {
    let started = Instant::now();
    let reason = loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().ok_or(AUTH),
            Ok(None) => (),
            Err(_) => break HELPER,
        }
        if started.elapsed() >= limit {
            break TIMEOUT;
        }
        if !matches!(
            active.recv_timeout(Duration::from_millis(40)),
            Err(RecvTimeoutError::Timeout)
        ) {
            break STOPPED;
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(reason)
}

// No vault data, path or entered secret crosses this boundary. Read the
// bounded reply concurrently so a full output pipe cannot stall cancellation.
fn exchange(
    path: &std::path::Path,
    request: &[u8],
    active: &Receiver<()>,
) -> Result<(i32, Zeroizing<Vec<u8>>)> {
    if !matches!(active.try_recv(), Err(TryRecvError::Empty)) {
        return Err(STOPPED);
    }
    let mut child = Command::new(path)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| HELPER)?;
    let mut input = child.stdin.take().ok_or(HELPER)?;
    let output = child.stdout.take().ok_or(HELPER)?;
    std::thread::scope(|scope| {
        let io = scope.spawn(move || {
            let sent = input.write_all(request);
            drop(input);
            let cap = 32 + MAX_META + 1;
            let mut response = Zeroizing::new(Vec::with_capacity(cap));
            output
                .take(cap as u64)
                .read_to_end(&mut response)
                .map_err(|_| AUTH)?;
            if response.len() >= cap {
                return Err(INVALID);
            }
            Ok((sent, response))
        });
        let code = wait_for_helper(&mut child, active, Duration::from_secs(90))?;
        let (sent, response) = io.join().map_err(|_| HELPER)??;
        if code == 0 {
            sent.map_err(|_| AUTH)?;
        }
        Ok((code, response))
    })
}

// Exercise the real helper and both private pipes with a deliberately short
// request. Never send an enrollment frame or access the Keychain in this check.
pub(crate) fn check_package() -> Result<&'static str> {
    let path = helper()?;
    let (_keep_alive, active) = std::sync::mpsc::channel();
    let (code, output) = exchange(&path, &[0; 31], &active)?;
    if code != 12 || !output.is_empty() {
        return Err(HELPER);
    }
    let status = Command::new(path)
        .arg("--check")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| HELPER)?
        .code()
        .ok_or(HELPER)?;
    if status == 0 {
        return Ok("Touch ID is available.");
    }
    availability(status).ok_or(HELPER)
}

fn agreement(id: &str, metadata: &[u8], active: &Receiver<()>) -> Result<(FileKey, Vec<u8>)> {
    let digest = check_id(id)?;
    if !metadata.is_empty() && !valid_metadata(metadata) {
        return Err(INVALID);
    }
    let request = [digest.as_slice(), metadata].concat();
    let (code, response) = exchange(&helper()?, &request, active)?;
    match code {
        0 => (),
        12 => return Err(INVALID),
        14 => return Err(HELPER),
        17 => return Err(STOPPED),
        _ => return Err(availability(code).unwrap_or(AUTH)),
    }
    parse_reply(&response, metadata.is_empty())
}

fn parse_reply(response: &[u8], enrolling: bool) -> Result<(FileKey, Vec<u8>)> {
    let material = response.get(32..).ok_or(INVALID)?;
    if (enrolling && !valid_metadata(material)) || (!enrolling && !material.is_empty()) {
        return Err(INVALID);
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&response[..32]);
    Ok((key, material.to_vec()))
}

// Nonce and authenticated file key precede the public peer and the opaque
// Enclave key representation. Bind the full metadata and vault ID to the tag.
pub(super) struct Registration {
    id: String,
    wrapping: FileKey,
    metadata: Vec<u8>,
}

impl Registration {
    fn aad(&self) -> Vec<u8> {
        [SERVICE.as_bytes(), self.id.as_bytes(), &self.metadata].concat()
    }

    fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        check_id(&self.id)?;
        if !valid_metadata(&self.metadata) {
            return Err(INVALID);
        }
        let mut bytes = vec![0; 24];
        getrandom::getrandom(&mut bytes).map_err(|_| "System randomness unavailable.")?;
        let encrypted = XChaCha20Poly1305::new((&*self.wrapping).into())
            .encrypt(
                bytes.as_slice().into(),
                Payload {
                    msg: key,
                    aad: &self.aad(),
                },
            )
            .map_err(|_| INVALID)?;
        bytes.extend(encrypted);
        bytes.extend(&self.metadata);
        Ok(bytes)
    }

    fn open(&self, bytes: &[u8]) -> Result<FileKey> {
        if bytes.get(SEALED..) != Some(self.metadata.as_slice()) {
            return Err(INVALID);
        }
        let raw = Zeroizing::new(
            XChaCha20Poly1305::new((&*self.wrapping).into())
                .decrypt(
                    bytes[..24].into(),
                    Payload {
                        msg: &bytes[24..SEALED],
                        aad: &self.aad(),
                    },
                )
                .map_err(|_| INVALID)?,
        );
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&raw);
        Ok(key)
    }
}

pub(super) fn prepare(id: &str, active: &Receiver<()>) -> Result<Registration> {
    check_id(id)?;
    match get_generic_password(SERVICE, id) {
        Err(error) if error.code() == -25300 => (),
        Err(error) => return Err(fail(error)),
        Ok(_) => return Err(EXISTS),
    }
    let (wrapping, metadata) = agreement(id, &[], active)?;
    Ok(Registration {
        id: id.to_owned(),
        wrapping,
        metadata,
    })
}

pub(super) fn enroll(registration: Registration, key: &[u8; 32]) -> Result<()> {
    let bytes = registration.seal(key)?;
    ItemAddOptions::new(ItemAddValue::Data {
        class: ItemClass::generic_password(),
        data: CFData::from_buffer(&bytes),
    })
    .set_service(SERVICE)
    .set_account_name(&registration.id)
    .set_label("Anon Desktop Signer · Secure Enclave")
    .add()
    .map_err(fail)
}

pub(super) fn retrieve(id: &str, active: &Receiver<()>) -> Result<FileKey> {
    check_id(id)?;
    let data = get_generic_password(SERVICE, id).map_err(fail)?;
    let metadata = data
        .get(SEALED..)
        .filter(|m| valid_metadata(m))
        .ok_or(INVALID)?;
    let (wrapping, _) = agreement(id, metadata, active)?;
    Registration {
        id: id.to_owned(),
        wrapping,
        metadata: metadata.to_vec(),
    }
    .open(&data)
}

pub(super) fn remove(id: &str) -> Result<()> {
    check_id(id)?;
    delete_generic_password(SERVICE, id).map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Registration {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let peer = p256::SecretKey::from_slice(&[7; 32]).unwrap().public_key();
        let mut metadata = peer.to_encoded_point(false).as_bytes().to_vec();
        metadata.extend_from_slice(&[2; 32]);
        Registration {
            id: "f".repeat(64),
            wrapping: Zeroizing::new([5; 32]),
            metadata,
        }
    }

    #[test]
    fn enclave_seal_authenticates_vault_handle_and_key() {
        let mut r = fixture();
        let bytes = r.seal(&[8; 32]).unwrap();
        assert!(*r.open(&bytes).unwrap() == [8; 32]);
        for at in [0, 24, 56, SEALED, bytes.len() - 1] {
            let mut damaged = bytes.clone();
            damaged[at] ^= 1;
            assert!(r.open(&damaged).is_err());
        }
        assert!(r.open(&bytes[..20]).is_err());
        r.id = "0".repeat(64);
        assert!(r.open(&bytes).is_err());
        r.id = fixture().id;
        r.wrapping[0] ^= 1;
        assert!(r.open(&bytes).is_err());
    }

    #[test]
    #[ignore = "creates and removes one encrypted synthetic record in the Mac login keychain"]
    fn temporary_enclave_record_round_trip() -> Result<()> {
        if std::env::var("ANON_SIGNER_TEST_ENCLAVE_STORE").as_deref() != Ok("1") {
            return Err("Set ANON_SIGNER_TEST_ENCLAVE_STORE=1 to allow a temporary record.");
        }
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = remove(&self.0);
            }
        }
        // Test the record transport independently of the user-presence test.
        let id = sha256(&crate::unlock::new_binding()?[..]);
        let mut reg = fixture();
        reg.id = id.clone();
        reg.wrapping = crate::unlock::new_binding()?;
        let duplicate = || Registration {
            id: reg.id.clone(),
            metadata: reg.metadata.clone(),
            wrapping: reg.wrapping.clone(),
        };
        let key = crate::unlock::new_binding()?;
        enroll(duplicate(), &key)?;
        let cleanup = Cleanup(id.clone());
        if enroll(duplicate(), &[0; 32]) != Err(EXISTS) {
            return Err("Expected a duplicate registration error.");
        }
        let data = get_generic_password(SERVICE, &id).map_err(fail)?;
        if reg.open(&data)?[..] != key[..] {
            return Err(INVALID);
        }
        drop(cleanup);
        if !matches!(get_generic_password(SERVICE,&id), Err(error) if error.code() == -25300) {
            return Err("Temporary test item still present.");
        }
        Ok(())
    }

    #[test]
    fn protocol_requires_a_complete_key_and_only_enrollment_returns_metadata() {
        let reg = fixture();
        let key = [8u8; 32];
        let response = [key.as_slice(), &reg.metadata].concat();
        let (wrapped, metadata) = parse_reply(&response, true).unwrap();
        assert!(*wrapped == key);
        assert_eq!(metadata, reg.metadata);
        let (wrapped, metadata) = parse_reply(&key, false).unwrap();
        assert!(*wrapped == key && metadata.is_empty());
        for malformed in [&[][..], &key[..31], &response[..33]] {
            assert!(parse_reply(malformed, true).is_err());
            assert!(parse_reply(malformed, false).is_err());
        }
        assert!(parse_reply(&key, true).is_err());
        assert!(parse_reply(&response, false).is_err());
    }

    #[test]
    fn a_dropped_request_and_a_timeout_stop_their_own_helper() {
        for (limit, expected) in [(Duration::ZERO, TIMEOUT), (Duration::from_secs(3), STOPPED)] {
            let (live, active) = std::sync::mpsc::channel();
            // No biometrics or Keychain access. Stand in for a pending OS prompt.
            let mut child = Command::new("/bin/sleep").arg("15").spawn().unwrap();
            if expected == STOPPED {
                drop(live);
            }
            assert_eq!(wait_for_helper(&mut child, &active, limit), Err(expected));
            assert!(child.try_wait().unwrap().is_some());
        }
    }

    #[test]
    fn helper_pipes_handle_response_bounds_and_disconnected_requests() {
        let (live, active) = std::sync::mpsc::channel();
        let path = std::path::Path::new("/bin/cat");
        let valid = vec![0; 32 + MAX_META];
        let (code, reply) = exchange(path, &valid, &active).unwrap();
        assert_eq!(code, 0);
        assert!(reply.as_slice() == valid);
        assert_eq!(
            exchange(path, &[0; 32 + MAX_META + 1], &active).err(),
            Some(INVALID)
        );
        drop(live);
        assert_eq!(exchange(path, &valid, &active).err(), Some(STOPPED));
    }

    #[test]
    fn rejects_invalid_requests_before_system_access() {
        let (_live, active) = std::sync::mpsc::channel();
        assert!(prepare("wrong", &active).is_err());
        assert!(retrieve("", &active).is_err());
        assert!(remove("not a file ID").is_err());
        for bad in [vec![4; PEER], vec![0; PEER + 1], vec![4; MAX_META + 1]] {
            assert_eq!(agreement(&fixture().id, &bad, &active).err(), Some(INVALID));
        }
    }
}
