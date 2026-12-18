use super::*;
use std::fs;

const KEY: [u8; 32] = [12; 32];

#[test]
fn first_open_is_read_only_and_each_update_starts_from_the_latest_snapshot() {
    let target = path(&KEY).unwrap();
    let empty = load(&KEY).unwrap();
    assert!(!empty.paused && empty.entries.is_empty());
    assert!(!target.parent().unwrap().exists());

    update(&KEY, |log| log.paused = true).unwrap();
    let first = fs::read(&target).unwrap();
    assert!(first.starts_with(MAGIC));
    assert!(!first.windows(6).any(|bytes| bytes == b"paused"));
    let next = update(&KEY, |log| assert!(log.paused)).unwrap();
    assert!(next.paused && load(&KEY).unwrap().paused);
    assert!(first == fs::read(&target).unwrap());
    update(&KEY, |log| log.paused = false).unwrap();
    let second = fs::read(&target).unwrap();
    assert_ne!(&first[MAGIC.len()..HEADER], &second[MAGIC.len()..HEADER]);
    assert_eq!(fs::read_dir(target.parent().unwrap()).unwrap().count(), 2);
}

#[test]
fn untrusted_or_incomplete_snapshots_never_run_a_mutation() {
    let target = path(&KEY).unwrap();
    update(&KEY, |log| log.paused = true).unwrap();
    let original = fs::read(&target).unwrap();
    let reject = |bytes: &[u8]| {
        fs::write(&target, bytes).unwrap();
        assert!(load(&KEY).is_err());
        assert!(update(&KEY, |_| panic!("unverified history was used")).is_err());
        assert_eq!(fs::read(&target).unwrap(), bytes);
    };
    for i in [0, MAGIC.len(), HEADER, original.len() - 1] {
        let mut damaged = original.clone();
        damaged[i] ^= 1;
        reject(&damaged);
    }
    reject(&[]);
    reject(&original[..HEADER + TAG]);
    reject(&vec![0; MAX_BYTES + 1]);
}

#[test]
fn rejected_updates_preserve_the_old_file_and_release_the_lock() {
    use crate::history::{Entry, Outcome, Route};

    update(&KEY, |log| log.paused = true).unwrap();
    let entry = Entry {
        at: 1,
        route: Route::File,
        outcome: Outcome::Blocked,
        kind: None,
        title: "Test entry".into(),
        network: None,
        client: None,
        fingerprint: None,
        transaction_hash: None,
        step_count: 0,
        steps: Vec::new(),
        private: false,
    };
    let before = fs::read(path(&KEY).unwrap()).unwrap();
    let many = update(&KEY, |log| log.entries = vec![entry.clone(); LIMIT + 1]);
    assert_eq!(many.err(), Some(TOO_LARGE));
    let large = update(&KEY, |log| {
        log.entries.push(Entry {
            title: "x".repeat(MAX_BYTES),
            ..entry
        });
    });
    assert_eq!(large.err(), Some(TOO_LARGE));
    assert!(before == fs::read(path(&KEY).unwrap()).unwrap());
    assert!(!update(&KEY, |log| log.paused = false).unwrap().paused);
}

#[test]
fn a_different_vault_cannot_use_a_copied_snapshot() {
    let other = [13; 32];
    update(&KEY, |log| log.paused = true).unwrap();
    assert!(!load(&other).unwrap().paused);
    let copy = path(&other).unwrap();
    fs::copy(path(&KEY).unwrap(), &copy).unwrap();
    assert!(load(&other).is_err());
    assert!(update(&other, |_| panic!("wrong-key mutation")).is_err());
    assert!(load(&KEY).unwrap().paused);
}

#[test]
fn separate_lock_survives_replacement_and_does_not_block_another_vault() {
    update(&KEY, |log| log.paused = true).unwrap();
    let guard = lock(&path(&KEY).unwrap()).unwrap();
    assert_eq!(
        update(&KEY, |_| panic!("concurrent mutation")).err(),
        Some(BUSY)
    );
    update(&[14; 32], |log| log.paused = true).unwrap();
    drop(guard);
    assert!(!update(&KEY, |log| log.paused = false).unwrap().paused);
}

#[cfg(unix)]
#[test]
fn rejects_shared_files_and_redirected_lock_or_snapshot() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    update(&KEY, |log| log.paused = true).unwrap();
    let target = path(&KEY).unwrap();
    let guard = target.with_extension("lock");
    let dir = target.parent().unwrap();
    for path in [&guard, &target] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let copy = path.with_extension("moved");
        fs::rename(path, &copy).unwrap();
        symlink(&copy, path).unwrap();
        assert!(update(&KEY, |_| panic!("redirected path")).is_err());
        fs::remove_file(path).unwrap();
        fs::rename(copy, path).unwrap();
    }
    assert_eq!(
        fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let alias = target.with_extension("link");
    fs::hard_link(&target, &alias).unwrap();
    assert!(load(&KEY).is_err());
    fs::remove_file(alias).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(&KEY).is_err());
    assert!(update(&KEY, |_| panic!("shared file")).is_err());
}
