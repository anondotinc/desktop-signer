//! One schedule per installation profile, shared by all locked windows.
//! Only public signed metadata and a local preference with its last check
//! survive a restart. No vault, account, archive path or device ID is used.
use super::{canonical, protect_pending, verify_only, Release, MAX_BYTES};
use crate::{local_storage as storage, vault, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

const STATE: &str = "schedule.json";
const LOCK: &str = "schedule.lock";
const CACHE: &str = "pending.json";
const LEGACY: &str = "check-at-launch";
const OPT_IN: &[u8] = b"check-stable-at-startup-v1\n";
const STORAGE: &str = "Couldn't access the local Updates folder. Check its files and permissions.";
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Last {
    Never,
    Attempt(u64),
    Verified(u64),
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    enabled: bool,
    last: Last,
}

fn valid_time(at: u64) -> bool {
    // Through the last Unix second representable by a four-digit year.
    (1..=253_402_300_799).contains(&at)
}

impl State {
    fn initial(enabled: bool) -> Self {
        Self {
            version: 1,
            enabled,
            last: Last::Never,
        }
    }

    fn due(self, now: u64) -> bool {
        if !self.enabled || !valid_time(now) {
            return false;
        }
        // A clock rollback cannot make a check due. A manual check can
        // establish a fresh baseline once the machine's clock is corrected.
        match self.last {
            Last::Never => true,
            Last::Attempt(at) => now.saturating_sub(at) >= DAY,
            Last::Verified(at) => now.saturating_sub(at) >= WEEK,
        }
    }

    fn load(dir: &Path, fresh: bool) -> Result<Self> {
        let path = dir.join(STATE);
        if storage::file_exists(&path).map_err(|_| STORAGE)? {
            let state: Self = canonical(&vault::read_file(&path, 128)?).map_err(|_| STORAGE)?;
            if state.version != 1
                || match state.last {
                    Last::Never => false,
                    Last::Attempt(at) | Last::Verified(at) => !valid_time(at),
                }
            {
                return Err(STORAGE);
            }
            return Ok(state);
        }
        // The old app removed its marker when a user opted out. An existing
        // empty folder therefore stays off. Never default an unreadable or
        // malformed legacy file to enabled.
        Ok(Self::initial(legacy_opt_in(dir)? || fresh))
    }
}

fn legacy_opt_in(dir: &Path) -> Result<bool> {
    let path = dir.join(LEGACY);
    if !storage::file_exists(&path).map_err(|_| STORAGE)? {
        return Ok(false);
    }
    if *vault::read_file(&path, OPT_IN.len())? != OPT_IN {
        return Err(STORAGE);
    }
    Ok(true)
}

fn folder() -> Result<PathBuf> {
    storage::folder("Updates").ok_or(STORAGE)
}

fn read() -> Result<State> {
    let dir = folder()?;
    if !storage::directory_exists(&dir).map_err(|_| STORAGE)? {
        return Ok(State::initial(true));
    }
    storage::file_exists(&dir.join(LOCK)).map_err(|_| STORAGE)?;
    State::load(&dir, false)
}

pub(crate) fn enabled() -> bool {
    read().is_ok_and(|s| s.enabled)
}

pub(crate) fn due(now: u64) -> bool {
    read().is_ok_and(|s| s.due(now))
}

// Serialize writers across windows. The lock file remains in place while
// state and cache files are atomically replaced under it.
struct Writer {
    dir: PathBuf,
    _lock: File,
    state: State,
}

impl Writer {
    fn open() -> Result<Self> {
        let dir = folder()?;
        let fresh = !storage::directory_exists(&dir).map_err(|_| STORAGE)?;
        storage::ensure_directory(&dir).map_err(|_| STORAGE)?;
        let path = dir.join(LOCK);
        let present = storage::file_exists(&path).map_err(|_| STORAGE)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(!present);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(&path).map_err(|_| STORAGE)?;
        if !storage::file_exists(&path).map_err(|_| STORAGE)? {
            return Err(STORAGE);
        }
        lock.try_lock().map_err(|_| STORAGE)?;
        let state = State::load(&dir, fresh)?;
        Ok(Self {
            dir,
            _lock: lock,
            state,
        })
    }

    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        let path = self.dir.join(name);
        storage::file_exists(&path).map_err(|_| STORAGE)?;
        let mut temp = tempfile::NamedTempFile::new_in(&self.dir).map_err(|_| STORAGE)?;
        temp.write_all(data)
            .and_then(|()| temp.as_file().sync_all())
            .map_err(|_| STORAGE)?;
        temp.persist(&path).map_err(|_| STORAGE)?;
        #[cfg(unix)]
        File::open(&self.dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| STORAGE)?;
        Ok(())
    }

    fn save(&self) -> Result<()> {
        self.write(
            STATE,
            &serde_json::to_vec(&self.state).map_err(|_| STORAGE)?,
        )?;
        // Older versions only understand this opt-in. Remove a valid marker
        // after migration so an older copy cannot resurrect automatic checks.
        if legacy_opt_in(&self.dir) == Ok(true) {
            std::fs::remove_file(self.dir.join(LEGACY)).map_err(|_| STORAGE)?;
        }
        Ok(())
    }
}

pub(crate) fn set_enabled(enabled: bool) -> Result<()> {
    let mut writer = Writer::open()?;
    if writer.state.enabled != enabled {
        writer.state = State::initial(enabled);
    }
    writer.save()
}

/// Reserve an attempt *before* creating the helper. Only Ok(true) permits an
/// automatic check. A manual check can always proceed even on a storage error.
pub(crate) fn attempt(now: u64, manual: bool) -> Result<bool> {
    if !valid_time(now) {
        return Ok(manual);
    }
    let mut writer = Writer::open()?;
    if !writer.state.enabled || (!manual && !writer.state.due(now)) {
        return Ok(manual);
    }
    writer.state.last = Last::Attempt(now);
    writer.save()?;
    Ok(true)
}

/// Only a verified network response advances the schedule to one week.
/// An offline import, cancellation, timeout or invalid response cannot.
pub(crate) fn succeeded(now: u64) -> Result<()> {
    if !matches!(read()?.last, Last::Attempt(_)) {
        return Ok(());
    }
    let mut writer = Writer::open()?;
    if let Last::Attempt(at) = writer.state.last {
        if writer.state.enabled && valid_time(now) && now >= at {
            writer.state.last = Last::Verified(now);
            writer.save()?;
        }
    }
    Ok(())
}

fn cached(check: &impl Fn(&[u8]) -> Result<Option<Release>>) -> Option<Release> {
    let dir = folder().ok()?;
    let path = dir.join(CACHE);
    if !storage::directory_exists(&dir).ok()? || !storage::file_exists(&path).ok()? {
        return None;
    }
    let data = vault::read_file(&path, MAX_BYTES).ok()?;
    // A signature, current platform and version are required on every read.
    // Upgrading the app automatically makes older announcements ineligible.
    check(&data).ok().flatten()
}

pub(crate) fn pending() -> Option<Release> {
    cached(&verify_only)
}

pub(super) fn accept(
    bytes: &[u8],
    check: impl Fn(&[u8]) -> Result<Option<Release>>,
) -> Result<Option<Release>> {
    let offered = check(bytes)?;
    let writer = offered.as_ref().and_then(|_| Writer::open().ok());
    let previous = cached(&check);
    let accepted = protect_pending(previous.as_ref(), Ok(offered))?;
    // A missing or read-only user profile must not break explicit checks.
    if let Some(writer) = writer {
        if previous != accepted {
            // An import can be the very first use of the Updates directory.
            // Persist its preference before the folder looks like an opt-out.
            let ready = match storage::file_exists(&writer.dir.join(STATE)) {
                Ok(true) => true,
                Ok(false) => writer.save().is_ok(),
                Err(_) => false,
            };
            if ready {
                let _ = writer.write(CACHE, bytes);
            }
        }
    }
    Ok(accepted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::updates::{verify_with, Asset, Envelope, Feed, BASE64, MAC, SCHEMA, TARGETS};
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use std::fs;

    const T: u64 = 1_800_000_000;

    #[test]
    fn fresh_install_reserves_a_day_then_a_verified_check_reserves_a_week() {
        let dir = folder().unwrap();
        assert!(enabled() && due(T) && pending().is_none());
        assert!(!dir.exists());
        assert!(!due(0) && !due(u64::MAX));
        assert!(!attempt(0, false).unwrap());
        succeeded(T).unwrap(); // No reservation, so no success.
        assert!(!dir.exists());

        assert!(attempt(T, false).unwrap());
        assert!(!due(T) && !due(T + DAY - 1));
        assert!(!attempt(T, false).unwrap());
        assert!(due(T + DAY));
        let t = T + DAY;
        assert!(attempt(t, false).unwrap());
        succeeded(t + 3).unwrap();
        assert!(!due(t + WEEK + 2));
        assert!(due(t + WEEK + 3));
        assert!(attempt(t + 4, true).unwrap());
        assert!(due(t + 4 + DAY)); // A failed manual check can retry tomorrow.
    }

    #[test]
    fn rollback_and_concurrent_windows_cannot_trigger_an_extra_automatic_check() {
        assert!(attempt(T, false).unwrap());
        succeeded(T).unwrap();
        assert!(!due(T - 1));
        assert!(!attempt(T - WEEK, false).unwrap());
        let guard = Writer::open().unwrap();
        assert!(attempt(T + WEEK, false).is_err());
        drop(guard);
        assert!(attempt(T - WEEK, true).unwrap());
        succeeded(T - WEEK).unwrap();
        assert!(due(T));
        assert!(attempt(T, false).unwrap());
        assert!(!attempt(T, false).unwrap());
    }

    #[test]
    fn explicit_opt_out_survives_manual_checks_late_success_and_stale_legacy_marker() {
        assert!(attempt(T, false).unwrap());
        set_enabled(false).unwrap();
        let dir = folder().unwrap();
        vault::write_new(&dir.join(LEGACY), OPT_IN).unwrap();
        succeeded(T + 2).unwrap();
        assert!(!enabled() && !due(T + WEEK));
        assert!(!attempt(T + WEEK, false).unwrap());
        assert!(attempt(T + WEEK, true).unwrap());
        succeeded(T + WEEK + 3).unwrap();
        assert!(!enabled() && !due(T + 2 * WEEK));
        set_enabled(true).unwrap();
        assert!(enabled() && due(T));
        assert!(!dir.join(LEGACY).exists());
    }

    #[test]
    fn absence_in_an_old_folder_means_opt_out_and_only_the_exact_marker_opts_in() {
        let dir = folder().unwrap();
        storage::ensure_directory(&dir).unwrap();
        assert!(!enabled() && !due(T));
        let marker = dir.join(LEGACY);
        vault::write_new(&marker, b"bad").unwrap();
        assert!(!enabled());
        assert!(attempt(T, false).is_err());
        assert_eq!(fs::read(&marker).unwrap(), b"bad");
        fs::write(&marker, OPT_IN).unwrap();
        assert!(enabled() && due(T));
        assert!(attempt(T, false).unwrap());
        assert!(!marker.exists());
        assert!(!due(T));
    }

    #[test]
    fn invalid_schedule_never_falls_back_to_an_old_opt_in_or_defaults() {
        set_enabled(false).unwrap();
        let dir = folder().unwrap();
        vault::write_new(&dir.join(LEGACY), OPT_IN).unwrap();
        let state = dir.join(STATE);
        for malformed in [
            b"".as_slice(),
            &[b'x'; 129],
            br#"{"version":1,"enabled":true,"last":{"attempt":0}}"#,
            br#"{"version":1,"enabled":true,"last":{"verified":18446744073709551615}}"#,
            br#"{"version":2,"enabled":true,"last":"never"}"#,
            br#"{"version":1,"enabled":true,"last":"never","extra":1}"#,
        ] {
            fs::write(&state, malformed).unwrap();
            assert!(!enabled() && !due(T));
            assert!(attempt(T, false).is_err());
            assert!(set_enabled(true).is_err());
            assert_eq!(fs::read(&state).unwrap(), malformed);
        }
    }

    #[cfg(unix)]
    #[test]
    fn redirected_and_shared_data_cannot_authorize_checks_or_be_overwritten() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        set_enabled(true).unwrap();
        let dir = folder().unwrap();
        let original = dir.with_extension("original");
        fs::rename(&dir, &original).unwrap();
        symlink(&original, &dir).unwrap();
        assert!(!enabled() && !due(T));
        assert!(attempt(T, false).is_err());
        fs::remove_file(&dir).unwrap();
        fs::rename(&original, &dir).unwrap();
        for name in [LOCK, STATE] {
            let target = dir.join(name);
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!enabled() && !due(T));
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
            let other = target.with_extension("other");
            fs::hard_link(&target, &other).unwrap();
            assert!(attempt(T, false).is_err());
            fs::remove_file(&target).unwrap();
            symlink(&other, &target).unwrap();
            assert!(!enabled() && !due(T));
            assert!(attempt(T, false).is_err());
            assert!(target.is_symlink());
            fs::remove_file(&target).unwrap();
            fs::rename(&other, &target).unwrap();
        }
    }

    #[test]
    fn one_signed_announcement_is_rechecked_and_cannot_be_replaced_by_an_older_one() {
        let generated = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(generated.as_ref()).unwrap();
        let key = signer.public_key().as_ref().try_into().unwrap();
        let sign = |version: &str, title: &str| {
            let bytes = serde_json::to_vec(&Feed {
                schema: SCHEMA.into(),
                version: version.into(),
                commit: "ab".repeat(20),
                published: "2027-01-01".into(),
                highlights: vec![title.into()],
                assets: TARGETS.map(|target| Asset {
                    name: format!("anon-desktop-signer-v{version}-{target}"),
                    size: 42,
                    sha256: "cd".repeat(32),
                }),
            })
            .unwrap();
            serde_json::to_vec(&Envelope {
                payload: BASE64.encode(&bytes),
                signature: BASE64.encode(signer.sign(&bytes).as_ref()),
            })
            .unwrap()
        };
        let check = |bytes: &[u8]| verify_with(bytes, key, "1.0.0", MAC);
        let dir = folder().unwrap();
        let path = dir.join(CACHE);
        assert!(accept(b"unsigned", check).is_err());
        assert!(!dir.exists());
        let signed = sign("1.10.0", "First");
        let verified = accept(&signed, check).unwrap().unwrap();
        assert!(enabled() && due(T)); // Offline import leaves the cadence alone.
        assert_eq!(fs::read(&path).unwrap(), signed);
        assert_eq!(cached(&check), Some(verified.clone()));
        assert!(pending().is_none()); // The production key rejects our test key.
        for stale in [
            sign("1.0.0", "Current"),
            sign("1.9.0", "Old"),
            sign("1.10.0", "Changed"),
        ] {
            assert!(accept(&stale, check).is_err());
            assert_eq!(cached(&check), Some(verified.clone()));
        }
        set_enabled(false).unwrap();
        let newer = sign("2.0.0", "Second");
        assert_eq!(accept(&newer, check).unwrap().unwrap().version, "2.0.0");
        assert!(!enabled());
        assert_eq!(fs::read(&path).unwrap(), newer);
        assert!(cached(&|bytes| verify_with(bytes, key, "2.0.0", MAC)).is_none());
        assert!(cached(&|bytes| verify_with(bytes, key, "2.0.1", MAC)).is_none());
        fs::write(&path, b"bad").unwrap();
        assert!(cached(&check).is_none());
        fs::write(&path, vec![0; MAX_BYTES + 1]).unwrap();
        assert!(cached(&check).is_none());
        #[cfg(unix)]
        {
            let other = dir.join("another");
            fs::write(&path, &newer).unwrap();
            fs::rename(&path, &other).unwrap();
            std::os::unix::fs::symlink(&other, &path).unwrap();
            assert!(cached(&check).is_none());
            assert_eq!(accept(&signed, check).unwrap(), Some(verified));
            assert!(path.is_symlink());
            assert_eq!(fs::read(other).unwrap(), newer);
        }
    }
}
