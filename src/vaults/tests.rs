//! Synthetic files only. local_storage uses a private temporary profile per test.
use super::*;

const PASSWORD: &str = "synthetic vault password";

fn sample() -> Vec<u8> {
    vault::seal(Import::PublicChainKey(&hex::encode([8; 32])), PASSWORD)
        .unwrap()
        .1
}

fn form(app: &mut App) -> &mut Setup {
    let Screen::Setup(s) = &mut app.screen else {
        panic!("Expected a locked vault")
    };
    s
}

#[test]
fn discovery_is_read_only_nonrecursive_and_sorted_by_filename() {
    let dir = folder().unwrap();
    let empty = List::load();
    assert!(empty.paths.is_empty() && empty.warning.is_none());
    assert!(!dir.exists());

    assert_eq!(directory().unwrap(), dir);
    let a = dir.join("alpha.ANONVAULT");
    let b = dir.join("Beta.anonvault");
    let nested = dir.join("subdir.anonvault");
    fs::create_dir(&nested).unwrap();
    // The scan uses metadata only. A correct length does not prove authenticity.
    let malformed = [0; vault::FILE_SIZE];
    for path in [
        b.clone(),
        nested.join("nested.anonvault"),
        a.clone(),
        dir.join("readme.txt"),
        dir.join("fake\u{202e}.anonvault"),
    ] {
        vault::write_new(&path, &malformed).unwrap();
    }
    vault::write_new(&dir.join("empty.anonvault"), &[]).unwrap();
    vault::write_new(&dir.join("large.anonvault"), &[0; 1025]).unwrap();
    let list = List::load();
    assert_eq!(list.paths, [a.clone(), b]);
    assert!(list.warning.is_none());
    let mut app = App::default();
    assert!(app.dispatch(Event::SelectVault(Some(a))).is_err());
    assert!(app.path.is_none() && app.selected_digest.is_none());
    assert!(form(&mut app).is_blank());
}

#[test]
fn unavailable_default_folder_or_suggestion_still_allows_manual_save() {
    assert!(suggestion(Err(UNAVAILABLE), "wallet").is_none());
    let dir = directory().unwrap();
    assert_eq!(
        suggestion(Ok(dir.clone()), "wallet"),
        Some((dir.clone(), "wallet.anonvault".to_owned()))
    );
    assert!(suggestion(Ok(dir.join("removed")), "wallet").is_none());
    let file = dir.join("not-a-directory");
    vault::write_new(&file, b"unavailable").unwrap();
    assert!(suggestion(Ok(file), "wallet").is_none());
}

#[test]
fn save_suggestions_keep_the_extension_and_never_replace_existing_files() {
    let dir = directory().unwrap();
    let first = available(&dir, "wallet", None).unwrap();
    assert_eq!(destination(dir.join("wallet")).unwrap(), first);
    assert!(destination(dir.join("wallet.txt")).is_err());
    assert!(destination(dir.join("file\u{2067}.anonvault")).is_err());
    let custom = tempfile::tempdir().unwrap();
    let other = custom.path().join("my.anonvault");
    assert_eq!(destination(other.clone()).unwrap(), other);
    vault::write_new(&first, b"existing file").unwrap();
    let second = available(&dir, "wallet", None).unwrap();
    assert_eq!(second, dir.join("wallet 2.anonvault"));
    vault::write_new(&second, b"another save won the race").unwrap();
    assert!(vault::write_new(&second, b"new save").is_err());
    assert_eq!(fs::read(second).unwrap(), b"another save won the race");
    assert_eq!(fs::read(first).unwrap(), b"existing file");
}

#[test]
fn native_case_aliases_do_not_offer_to_copy_a_local_file_onto_itself() {
    let dir = directory().unwrap();
    let data = sample();
    let path = dir.join("Personal.anonvault");
    vault::write_new(&path, &data).unwrap();
    let alias = dir.with_file_name("vAuLtS");
    let mut app = App::default();
    if alias.exists() {
        app.choose_vault(Some(alias.join("Personal.anonvault")))
            .unwrap();
        assert_eq!(app.path.as_ref(), Some(&path));
        assert!(!can_copy(app.path.as_ref().unwrap()));
        assert!(destination(alias.join("bad.txt")).is_err());
        let copy = add_copy(&alias.join("PERSONAL.anonvault"), &data).unwrap();
        assert_eq!(fs::read(copy).unwrap(), data);
        assert_eq!(List::load().paths, [path]);
    } else {
        fs::create_dir(&alias).unwrap();
        let other = alias.join("Personal.anonvault");
        vault::write_new(&other, &data).unwrap();
        app.choose_vault(Some(other.clone())).unwrap();
        assert_eq!(app.path.as_ref(), Some(&other));
        assert!(can_copy(&other));
    }
}

#[test]
fn selecting_a_pin_file_only_suggests_the_method_and_changing_files_clears_input() {
    let dir = directory().unwrap();
    let path = dir.join("PIN.anonvault");
    let (_, data) = vault::seal_with_pin(
        Import::PublicChainKey(&hex::encode([5; 32])),
        "0073",
        &[6; 32],
    )
    .unwrap();
    vault::write_new(&path, &data).unwrap();
    let mut app = App::default();
    app.dispatch(Event::SelectVault(Some(path.clone())))
        .unwrap();
    assert_eq!(app.path.as_ref(), Some(&path));
    assert_eq!(form(&mut app).choice, unlock::Choice::Pin);
    assert!(!app.pending_auth());
    form(&mut app).password.push_str("0073");
    app.dispatch(Event::SelectVault(None)).unwrap();
    assert!(app.path.is_none() && app.selected_digest.is_none());
    assert_eq!(form(&mut app).choice, unlock::Choice::Password);
    assert!(form(&mut app).is_blank());
    app.dispatch(Event::Mode(Mode::Create)).unwrap();
    assert!(app.dispatch(Event::SelectVault(Some(path))).is_err());
    assert_eq!(form(&mut app).mode, Mode::Create);
}

#[test]
fn a_moved_or_replaced_file_requires_explicit_reselection_even_with_the_same_password() {
    let path = directory().unwrap().join("Personal.anonvault");
    vault::write_new(&path, &sample()).unwrap();
    let mut app = App::default();
    app.dispatch(Event::SelectVault(Some(path.clone())))
        .unwrap();
    fs::remove_file(&path).unwrap();
    for replacement in [false, true] {
        if replacement {
            vault::write_new(&path, &sample()).unwrap();
        }
        form(&mut app).password.push_str(PASSWORD);
        assert_eq!(app.dispatch(Event::Open), Err(CHANGED));
        assert!(form(&mut app).is_blank());
        assert!(!app.pending_auth());
    }
    app.dispatch(Event::SelectVault(None)).unwrap();
    app.dispatch(Event::SelectVault(Some(path))).unwrap();
    form(&mut app).password.push_str(PASSWORD);
    app.dispatch(Event::Open).unwrap();
    assert!(matches!(app.screen, Screen::Ready(..)));
    assert!(app.dispatch(Event::SelectVault(None)).is_err());
}

#[test]
fn external_files_stay_external_until_opt_in_and_successful_authentication() {
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("Savings.anonvault");
    let data = sample();
    vault::write_new(&path, &data).unwrap();
    let mut app = App::default();
    app.choose_vault(Some(path.clone())).unwrap();
    assert!(!form(&mut app).save_copy);
    form(&mut app).password.push_str(PASSWORD);
    app.dispatch(Event::Open).unwrap();
    assert!(matches!(app.screen, Screen::Ready(..)));
    assert!(!folder().unwrap().exists());
    app.dispatch(Event::Lock).unwrap();
    form(&mut app).save_copy = true;
    form(&mut app).password.push_str("incorrect");
    assert!(app.dispatch(Event::Open).is_err());
    assert!(!folder().unwrap().exists());
    let existing = directory().unwrap().join("Savings.anonvault");
    vault::write_new(&existing, b"another file").unwrap();
    form(&mut app).password.push_str(PASSWORD);
    app.dispatch(Event::Open).unwrap();
    let copy = folder().unwrap().join("Savings 2.anonvault");
    assert_eq!(app.path.as_ref(), Some(&copy));
    assert!(matches!(app.screen, Screen::Ready(..)));
    assert_eq!(fs::read(&existing).unwrap(), b"another file");
    assert_eq!(fs::read(&path).unwrap(), data);
    assert_eq!(fs::read(&copy).unwrap(), data);
    assert_eq!(add_copy(&path, &data).unwrap(), copy);
    assert_eq!(List::load().paths, std::slice::from_ref(&copy));
    assert!(!can_copy(&copy));
    app.dispatch(Event::Lock).unwrap();
    assert!(!form(&mut app).save_copy);
    let mut restart = App::default();
    assert!(restart.path.is_none() && restart.selected_digest.is_none());
    restart.dispatch(Event::SelectVault(Some(copy))).unwrap();
    form(&mut restart).password.push_str(PASSWORD);
    restart.dispatch(Event::Open).unwrap();
    assert!(matches!(restart.screen, Screen::Ready(..)));
}

#[cfg(unix)]
#[test]
fn links_and_redirected_or_nonprivate_folders_do_not_become_managed_vaults() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let outside = tempfile::tempdir().unwrap();
    let path = outside.path().join("sample.anonvault");
    let data = sample();
    vault::write_new(&path, &data).unwrap();
    let dir = directory().unwrap();
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let copy = add_copy(&path, &data).unwrap();
    assert_eq!(
        fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
        0o600
    );
    symlink(&path, dir.join("link.anonvault")).unwrap();
    fs::hard_link(&path, dir.join("hard.anonvault")).unwrap();
    assert_eq!(List::load().paths, std::slice::from_ref(&copy));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(List::load().warning, Some(UNAVAILABLE));
    assert!(read(&copy, None).is_err());
    assert!(check_destination(&copy).is_err());
    fs::rename(&dir, dir.with_file_name("old")).unwrap();
    symlink(outside.path(), &dir).unwrap();
    assert_eq!(List::load().warning, Some(UNAVAILABLE));
    assert!(read(&copy, None).is_err());
    assert!(directory().is_err());
    let mut app = App::default();
    app.choose_vault(Some(path.clone())).unwrap();
    form(&mut app).save_copy = true;
    form(&mut app).password.push_str(PASSWORD);
    app.dispatch(Event::Open).unwrap();
    assert!(matches!(app.screen, Screen::Ready(..)));
    assert!(matches!(app.note, Some((_, Tone::Caution))));
    assert_eq!(app.path, Some(path));
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
}
