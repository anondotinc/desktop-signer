//! macOS device unlock. The item name is the encrypted vault's SHA-256,
//! so the keychain never needs a file path, address or account name.
use anon_desktop_signer::Result;
use core_foundation::{base::TCFType, data::CFData, dictionary::CFMutableDictionary};
use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    base::Error,
    item::{ItemAddOptions, ItemAddValue, ItemClass},
    passwords::{
        delete_generic_password_options, generic_password, AccessControlOptions, PasswordOptions,
    },
};
use zeroize::Zeroizing;

#[cfg(not(test))]
const SERVICE: &str = "inc.anon.signer.device-unlock.v1";
// Even an explicitly provisioned test executable must never use real records.
#[cfg(test)]
const SERVICE: &str = "inc.anon.signer.device-unlock.test.v1";

const DUPLICATE: &str =
    "Mac unlock is already set up for this vault. Remove it before enrolling again.";
const ABSENT: &str = "Set up device unlock for this vault on this Mac first.";
const INVALID: &str = "Invalid Mac unlock record. Use your vault password or PIN.";

// Use the same narrow query for all operations. Never retry against the
// file-based login keychain if this app lacks a provisioning entitlement.
fn item(id: &str) -> Result<PasswordOptions> {
    scoped_item(SERVICE, id)
}

fn scoped_item(service: &str, id: &str) -> Result<PasswordOptions> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid vault identifier.");
    }
    let mut options = PasswordOptions::new_generic_password(service, &id.to_ascii_lowercase());
    options.use_protected_keychain();
    options.set_access_synchronized(Some(false));
    Ok(options)
}

// OSStatus values from Security/SecBase.h. Keep native error details out
// of the UI, including any information about the item being accessed.
fn failure(error: Error) -> &'static str {
    match error.code() {
        -34018 => "This build lacks protected Keychain access. Use your vault password or PIN.",
        -25299 => DUPLICATE,
        -25300 => ABSENT,
        -128 => "Mac authentication cancelled.",
        -25293 => "Mac authentication failed. Try again or use your vault password or PIN.",
        -25308 | -25315 => "Unlock this Mac and try again, or use your vault password or PIN.",
        -26275 => INVALID,
        _ => "The protected Mac Keychain is unavailable. Use your vault password or PIN.",
    }
}

// The 3.7 PasswordOptions setter performs an unconditional update on
// duplicate. Its add-only builder cannot specify access control. Combine
// their attributes for a single atomic SecItemAdd, with no update path.
#[allow(deprecated)]
fn add_once(options: PasswordOptions, key: &[u8; 32]) -> Result<()> {
    let data = ItemAddOptions::new(ItemAddValue::Data {
        class: ItemClass::generic_password(),
        data: CFData::from_buffer(key),
    });
    let mut attributes = CFMutableDictionary::from(&data.to_dictionary());
    for (name, value) in &options.query {
        attributes.set(name.as_CFTypeRef(), value.as_CFTypeRef());
    }
    security_framework::item::add_item(attributes.to_immutable()).map_err(failure)
}

pub(super) struct Registration {
    id: String,
    control: SecAccessControl,
}

// Set up the access policy on the worker. The OS enforces user presence
// when releasing the key. Creating this policy does not authenticate anyone.
pub(super) fn prepare(id: &str) -> Result<Registration> {
    let control = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
        AccessControlOptions::USER_PRESENCE.bits(),
    )
    .map_err(failure)?;
    Ok(Registration {
        id: id.to_owned(),
        control,
    })
}

pub(super) fn enroll(registration: Registration, key: &[u8; 32]) -> Result<()> {
    let mut options = item(&registration.id)?;
    // Keep the display label out of lookup/delete queries for older items.
    options.set_label("Anon Desktop Signer vault unlock");
    options.set_access_control(registration.control);
    add_once(options, key)
}

pub(super) fn retrieve(id: &str) -> Result<Zeroizing<[u8; 32]>> {
    // With no reusable LAContext, each read requests fresh user presence.
    let data = Zeroizing::new(generic_password(item(id)?).map_err(failure)?);
    let mut key = Zeroizing::new([0u8; 32]);
    if data.len() != key.len() {
        return Err(INVALID);
    }
    key.copy_from_slice(&data);
    Ok(key)
}

pub(super) fn remove(id: &str) -> Result<()> {
    delete_generic_password_options(item(id)?).map_err(failure)
}

#[cfg(not(feature = "provisioned-macos"))]
pub(crate) fn check_package() -> Result<&'static str> {
    Err("This Mac build does not include device unlock.")
}

#[cfg(feature = "provisioned-macos")]
const MARKER: &[u8; 32] = b"Desktop Signer test query marker";

#[cfg(feature = "provisioned-macos")]
#[derive(Clone, Copy)]
enum Probe {
    UserPresence,
    QueryControl,
}

// Run only on explicit --check-touch-id. Never use a vault identifier or the
// production Keychain service. The marker is public and has no signing value.
#[cfg(feature = "provisioned-macos")]
pub(crate) fn check_package() -> Result<&'static str> {
    use security_framework::item::ItemSearchOptions;

    let id = hex::encode(super::new_binding()?.as_slice());
    let service = format!("inc.anon.signer.device-unlock.check.{id}");

    // Only after the protected marker passes and its deletion is confirmed,
    // prove that the identical query finds a marker without a presence rule.
    // Otherwise an incorrect query could look like a correctly refused read.
    for probe in [Probe::UserPresence, Probe::QueryControl] {
        let add = || {
            let mut options = scoped_item(&service, &id)?;
            options.set_label("Temporary Desktop Signer verification");
            options.set_access_control(match probe {
                Probe::UserPresence => prepare(&id)?.control,
                Probe::QueryControl => SecAccessControl::create_with_protection(
                    Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
                    0,
                )
                .map_err(failure)?,
            });
            add_once(options, MARKER)
        };
        let verify_read = || {
            // kSecUseAuthenticationUISkip excludes anything requiring a prompt,
            // including the attributes of some protected records.
            let result = ItemSearchOptions::new()
                .class(ItemClass::generic_password())
                .ignore_legacy_keychains()
                .cloud_sync(Some(false))
                .service(&service)
                .account(&id)
                .skip_authenticated_items(true)
                .load_data(true)
                .search();
            check_read(probe, result)
        };
        check_storage(add, verify_read, || {
            delete_generic_password_options(scoped_item(&service, &id)?).map_err(failure)
        })?;
    }
    Ok("Protected Mac Keychain verified. No fingerprint was requested.")
}

#[cfg(feature = "provisioned-macos")]
fn check_read(
    probe: Probe,
    result: security_framework::base::Result<Vec<security_framework::item::SearchResult>>,
) -> Result<()> {
    use security_framework::item::SearchResult;
    match (probe, result) {
        // errSecItemNotFound (skipped) or errSecInteractionNotAllowed.
        (Probe::UserPresence, Err(error)) if matches!(error.code(), -25300 | -25308) => Ok(()),
        (Probe::UserPresence, Ok(_)) => {
            Err("The protected Keychain allowed a read without authentication.")
        }
        (Probe::UserPresence, Err(_)) => Err("The protected Keychain verification query failed."),
        (Probe::QueryControl, Ok(items)) if matches!(items.as_slice(), [SearchResult::Data(bytes)] if bytes == MARKER) => {
            Ok(())
        }
        (Probe::QueryControl, _) => Err("Could not verify the temporary Keychain marker."),
    }
}

#[cfg(feature = "provisioned-macos")]
fn check_storage(
    mut add: impl FnMut() -> Result<()>,
    verify_read: impl FnOnce() -> Result<()>,
    mut delete: impl FnMut() -> Result<()>,
) -> Result<()> {
    // Never delete a record unless our initial insert succeeded. Duplicate
    // refusal and a successful delete bracket the read and prove the record
    // existed even when the system hides all its metadata.
    add().map_err(|_| "Could not create a temporary protected Keychain record.")?;
    let result = if add() == Err(DUPLICATE) {
        verify_read()
    } else {
        Err("Could not verify duplicate refusal in the protected Keychain.")
    };
    // A second delete of this exact random service and account must find
    // nothing. A UI-suppressed read alone cannot confirm deletion.
    let removed = delete().is_ok();
    if delete() != Err(ABSENT) || !removed {
        return Err("Could not confirm removal of the temporary Keychain record.");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "provisioned-macos"))]
    #[test]
    fn package_check_rejects_a_build_without_device_unlock() {
        assert!(check_package().is_err());
    }

    #[cfg(feature = "provisioned-macos")]
    #[test]
    fn diagnostic_requires_both_denied_access_and_a_readable_control() {
        use security_framework::item::SearchResult;
        let marker = || SearchResult::Data(MARKER.to_vec());
        for code in [-25300, -25308, -34018, -25293, -128] {
            let denied = Err(Error::from_code(code));
            assert_eq!(
                check_read(Probe::UserPresence, denied).is_ok(),
                matches!(code, -25300 | -25308)
            );
            assert!(check_read(Probe::QueryControl, Err(Error::from_code(code))).is_err());
        }
        assert!(check_read(Probe::UserPresence, Ok(vec![marker()])).is_err());
        assert!(check_read(Probe::QueryControl, Ok(vec![marker()])).is_ok());
        for invalid in [
            vec![],
            vec![marker(), marker()],
            vec![SearchResult::Data(vec![0; 32])],
        ] {
            assert!(check_read(Probe::QueryControl, Ok(invalid)).is_err());
        }
    }

    #[cfg(feature = "provisioned-macos")]
    #[test]
    fn diagnostic_never_reads_or_removes_an_existing_record() {
        for error in [DUPLICATE, "not authorized"] {
            let result = check_storage(
                || Err(error),
                || panic!("unexpected read"),
                || panic!("unexpected delete"),
            );
            assert!(result.is_err());
            assert_ne!(result, Err(error));
        }
    }

    #[cfg(feature = "provisioned-macos")]
    #[test]
    fn diagnostic_requires_a_present_but_unreadable_record_and_confirmed_cleanup() {
        let duplicate = Err(DUPLICATE);
        let missing = Err(ABSENT);
        let failed = Err("storage error");
        for (second_add, read, removal, recheck, pass) in [
            (duplicate, Ok(()), Ok(()), missing, true),
            (Ok(()), Ok(()), Ok(()), missing, false),
            (failed, Ok(()), Ok(()), missing, false),
            (duplicate, Err("readable"), Ok(()), missing, false),
            (duplicate, failed, Ok(()), missing, false),
            (duplicate, Ok(()), missing, missing, false),
            (duplicate, Ok(()), failed, Ok(()), false),
            (duplicate, Ok(()), Ok(()), Ok(()), false),
            (duplicate, Ok(()), Ok(()), failed, false),
        ] {
            let mut adds = [Ok(()), second_add].into_iter();
            let mut deletes = [removal, recheck].into_iter();
            let mut queried = false;
            let result = check_storage(
                || adds.next().unwrap(),
                || {
                    queried = true;
                    read
                },
                || deletes.next().unwrap(),
            );
            assert_eq!(queried, second_add == duplicate);
            assert_eq!(adds.len(), 0);
            assert_eq!(deletes.len(), 0);
            assert_eq!(result.is_ok(), pass);
        }
    }

    #[test]
    fn invalid_account_is_rejected_before_keychain_access() {
        for id in [
            "",
            "vault",
            &"0".repeat(63),
            &"k".repeat(64),
            &"f".repeat(65),
        ] {
            assert!(item(id).is_err());
        }
    }

    #[test]
    fn native_policy_can_be_created_on_the_worker_without_enrolling() {
        // Exercise Security.framework without reading or writing a credential.
        let id = "d".repeat(64);
        let registration = std::thread::spawn(move || prepare(&id))
            .join()
            .unwrap()
            .unwrap();
        let mut options = item(&registration.id).unwrap();
        options.set_access_control(registration.control);
    }

    // Arm only after a successful add. An existing item must never be deleted.
    struct Cleanup<'a>(Option<&'a str>);

    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            if let Some(id) = self.0 {
                if remove(id).is_err() {
                    eprintln!("Failed to remove the temporary Mac unlock test record.");
                }
            }
        }
    }

    // Provision the test executable itself in a separate, private Mac test
    // bundle. A normal ad hoc cargo test binary lacks protected Keychain access.
    // With ANON_SIGNER_TEST_MACOS_KEYCHAIN=1, run that executable with
    // --ignored --exact unlock::native::tests::protected_keychain_round_trip
    // Verify a separate OS prompt on each read. Repeat with cancellation to
    // exercise the failure path. The OS decides whether to offer Touch ID.
    #[test]
    #[ignore = "creates a temporary protected Keychain item and requests Mac authentication twice"]
    fn protected_keychain_round_trip() -> Result<()> {
        if std::env::var("ANON_SIGNER_TEST_MACOS_KEYCHAIN").as_deref() != Ok("1") {
            return Err("Set ANON_SIGNER_TEST_MACOS_KEYCHAIN=1 to allow real Mac prompts.");
        }
        let mut account = [0u8; 32];
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut account).map_err(|_| "Unable to create a test identifier.")?;
        getrandom::getrandom(key.as_mut()).map_err(|_| "Unable to create a test key.")?;
        let id = hex::encode(account);
        enroll(prepare(&id)?, &key)?;
        let mut cleanup = Cleanup(Some(&id));
        if enroll(prepare(&id)?, &[0; 32]) != Err(DUPLICATE) {
            return Err("Duplicate enrollment must fail without replacing the test key.");
        }
        for _ in 0..2 {
            // A failed equality assertion must never print the key bytes.
            if retrieve(&id)?[..] != key[..] {
                return Err("Mac authentication returned a different test key.");
            }
        }
        remove(&id)?;
        cleanup.0 = None;
        if !matches!(retrieve(&id), Err(ABSENT)) {
            return Err("Expected a missing item after removing Mac unlock.");
        }
        Ok(())
    }
}
