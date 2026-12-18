//! Real vaults and local files, simulated OS store and wall clock. No prompts.
use super::*;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const PIN: &str = "0073";

#[derive(Clone, Default)]
struct Memory(Arc<Mutex<Backend>>);

#[derive(Default)]
struct Backend {
    item: Option<(String, Vec<u8>)>,
    ignore_write: bool,
}

impl Credentials for Memory {
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let state = self.0.lock().unwrap();
        Ok(state
            .item
            .as_ref()
            .filter(|(n, _)| n == name)
            .map(|(_, b)| b.clone()))
    }
    fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        if !state.ignore_write {
            state.item = Some((name.to_owned(), bytes.to_vec()));
        }
        Ok(())
    }
    fn delete(&self, name: &str) {
        let mut state = self.0.lock().unwrap();
        if state.item.as_ref().is_some_and(|(n, _)| n == name) {
            state.item = None;
        }
    }
}

struct Fixture {
    root: TempDir,
    store: Memory,
    data: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let raw = hex::encode([4; 32]);
        let (_, data) =
            vault::seal_with_pin(vault::Import::PublicChainKey(&raw), PIN, &[7; 32]).unwrap();
        Self {
            root: tempfile::tempdir().unwrap(),
            store: Memory::default(),
            data,
        }
    }
    fn dir(&self) -> PathBuf {
        self.root.path().join("pin-v1")
    }
    fn anchor(&self) -> PathBuf {
        self.dir().join(id(&self.data))
    }
    fn file(&self) -> PathBuf {
        self.root.path().join("sample.anonvault")
    }
    fn stage(&self) -> Result<Registration> {
        Registration::with_store(
            self.dir(),
            Box::new(self.store.clone()),
            &id(&self.data),
            Zeroizing::new([7; 32]),
        )
    }
    fn enroll(&self) {
        self.stage()
            .unwrap()
            .commit(&self.file(), &self.data)
            .unwrap();
    }
    fn check(&self, input: &str, clock: u64) -> Result<Attempt> {
        let data = fs::read(self.file()).unwrap();
        let pin = Arc::new(Zeroizing::new(input.to_owned()));
        verify(
            &self.dir(),
            &self.store,
            &data,
            Arc::downgrade(&pin),
            || clock,
        )
    }
    fn state(&self) -> State {
        let mut anchor = File::open(self.anchor()).unwrap();
        read_record(&mut anchor, &id(&self.data))
            .unwrap()
            .load(&self.store)
            .unwrap()
    }
}

#[test]
fn delays_survive_reopening_and_copies_then_reset_on_success() {
    let f = Fixture::new();
    f.enroll();
    for n in 1..=4 {
        let outcome = f.check("0000", 1000).unwrap();
        assert!(outcome.key.is_err());
        assert_eq!(outcome.retry_at, 0);
        assert_eq!(f.state().failures, n);
    }
    let fifth = f.check("0000", 1000).unwrap();
    assert_eq!(fifth.key.err(), Some(WAIT));
    assert_eq!(fifth.retry_at, 1060);
    let copy = f.root.path().join("renamed.anonvault");
    fs::copy(f.file(), &copy).unwrap();
    let bytes = fs::read(copy).unwrap();
    let pin = Arc::new(Zeroizing::new(PIN.to_owned()));
    let paused = verify(&f.dir(), &f.store, &bytes, Arc::downgrade(&pin), || 1059).unwrap();
    assert_eq!(paused.key.err(), Some(WAIT));
    assert_eq!(paused.retry_at, 1060);
    assert_eq!(f.state().failures, 5);
    let sixth = f.check("0000", 1060).unwrap();
    assert_eq!(sixth.retry_at, 1360);
    assert_eq!(f.check(PIN, 1359).unwrap().key.err(), Some(WAIT));
    let valid = f.check(PIN, 1360).unwrap();
    assert_eq!(valid.retry_at, 0);
    let key = valid.key.unwrap();
    assert!(vault::unlock_with_key(&bytes, &key).is_ok());
    assert_eq!(f.state().failures, 0);
    assert_eq!(f.state().retry_at, 0);
    assert_eq!(f.check("0000", 1361).unwrap().retry_at, 0);
    assert_eq!(f.state().failures, 1);
    assert_eq!(
        [pause(7), pause(8), pause(9), pause(255)],
        [900, 3600, 86400, 86400]
    );
}

#[test]
fn neither_store_alone_can_open_the_vault_or_replace_a_lost_record() {
    let f = Fixture::new();
    f.enroll();
    let other = tempfile::tempdir().unwrap();
    let pin = Arc::new(Zeroizing::new(PIN.to_owned()));
    let check = |dir: &Path, store: &Memory, data: &[u8]| {
        verify(dir, store, data, Arc::downgrade(&pin), || 1)
    };
    assert!(check(other.path(), &f.store, &f.data).is_err());
    assert_eq!(
        check(&f.dir(), &Memory::default(), &f.data).err(),
        Some(MISSING)
    );
    let mut tampered = f.data.clone();
    tampered[50] ^= 1;
    assert_eq!(check(&f.dir(), &f.store, &tampered).err(), Some(MISSING));
    f.store.0.lock().unwrap().item.as_mut().unwrap().1[30] ^= 1;
    assert_eq!(f.check(PIN, 1).err(), Some(DAMAGED));
    f.store.0.lock().unwrap().item = None;
    assert_eq!(f.check(PIN, 1).err(), Some(MISSING));
    assert!(f.store.0.lock().unwrap().item.is_none());
}

#[test]
fn concurrent_cancelled_and_unrecorded_guesses_fail_closed() {
    let f = Fixture::new();
    f.enroll();
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(f.anchor())
        .unwrap();
    lock.try_lock().unwrap();
    assert_eq!(f.check(PIN, 100).err(), Some(BUSY));
    drop(lock);
    assert!(verify(&f.dir(), &f.store, &f.data, Weak::new(), || 100).is_err());
    assert_eq!(f.state().failures, 0);
    f.store.0.lock().unwrap().ignore_write = true;
    assert_eq!(f.check(PIN, 100).err(), Some(STORAGE));
    assert_eq!(f.state().failures, 0);
}

#[test]
fn cancelled_and_failed_registrations_do_not_publish_a_weak_file() {
    let f = Fixture::new();
    drop(f.stage().unwrap());
    assert!(f.store.0.lock().unwrap().item.is_none());
    assert!(!f.anchor().exists());
    assert!(!f.file().exists());
    f.store.0.lock().unwrap().ignore_write = true;
    assert!(f.stage().is_err());
    assert!(!f.file().exists());
    f.store.0.lock().unwrap().ignore_write = false;
    assert!(f.stage().unwrap().commit(&f.file(), b"changed").is_err());
    assert!(!f.file().exists());
    fs::write(f.file(), b"previous file").unwrap();
    assert!(f.stage().unwrap().commit(&f.file(), &f.data).is_err());
    assert_eq!(fs::read(f.file()).unwrap(), b"previous file");
    assert!(!f.anchor().exists());
    assert!(f.store.0.lock().unwrap().item.is_none());
}

#[cfg(unix)]
#[test]
fn refuses_shared_anchor_and_linked_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    f.enroll();
    fs::set_permissions(f.anchor(), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(f.check(PIN, 1).err(), Some(STORAGE));
    fs::set_permissions(f.anchor(), fs::Permissions::from_mode(0o600)).unwrap();
    let copy = f.root.path().join("moved");
    fs::rename(f.anchor(), &copy).unwrap();
    symlink(&copy, f.anchor()).unwrap();
    assert_eq!(f.check(PIN, 1).err(), Some(STORAGE));
}

#[test]
#[ignore = "writes one random temporary record to the OS credential store"]
fn temporary_os_store_round_trip() -> Result<()> {
    if std::env::var("ANON_SIGNER_TEST_PIN_STORE").as_deref() != Ok("1") {
        return Err("Set ANON_SIGNER_TEST_PIN_STORE=1 to allow the temporary OS record.");
    }
    // This service and randomly named credential are exclusive to tests.
    // Only remove a credential once this test has successfully created it.
    struct Clean(String);
    impl Drop for Clean {
        fn drop(&mut self) {
            System.delete(&self.0);
        }
    }
    let f = Fixture::new();
    let staged = Registration::with_store(
        f.dir(),
        Box::new(System),
        &id(&f.data),
        Zeroizing::new([7; 32]),
    )?;
    let name = staged.name.clone();
    staged.commit(&f.file(), &f.data)?;
    let cleanup = Clean(name.clone());
    let check = |value: &str| {
        let input = Arc::new(Zeroizing::new(value.to_owned()));
        verify(&f.dir(), &System, &f.data, Arc::downgrade(&input), || 1000)
    };
    if check("9999")?.key.is_ok() {
        return Err("Wrong test PIN accepted.");
    }
    let key = check(PIN)?.key?;
    vault::unlock_with_key(&f.data, &key)?;
    drop(cleanup);
    if System.read(&name)?.is_some() {
        return Err("Temporary PIN test item still present.");
    }
    Ok(())
}
