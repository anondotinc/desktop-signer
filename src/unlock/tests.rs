//! Synthetic files and worker replies only. No platform credential operations.
use super::*;

const PASSWORD: &str = "synthetic test vault";
const PIN: &str = "0073";

fn fixture() -> (tempfile::TempDir, App, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.anonvault");
    let (_, data) = vault::seal(Import::PublicChainKey(&hex::encode([4u8; 32])), PASSWORD).unwrap();
    vault::write_new(&path, &data).unwrap();
    let app = App {
        path: Some(path),
        ..Default::default()
    };
    (dir, app, data)
}

fn form(app: &mut App) -> &mut Setup {
    let Screen::Setup(s) = &mut app.screen else {
        panic!("Expected a locked vault")
    };
    s
}

fn wait_for_device(app: &mut App, data: &[u8]) -> mpsc::Sender<Result<Response>> {
    let (send, answer) = mpsc::channel();
    app.dispatch(Event::Choice(Choice::Device)).unwrap();
    form(app).pending = Some(Box::new(Pending {
        id: id(data),
        key: None,
        answer,
        started: Instant::now(),
        save: None,
        submitted_pin: None,
        #[cfg(all(target_os = "macos", feature = "local-touch-id"))]
        prompt: None,
    }));
    send
}

#[test]
fn numeric_secret_policy_applies_to_setup_and_open() {
    for pin in [
        "",
        "123",
        "12a3",
        "1234567890123 ",
        "12345678901a",
        "０１２３４５６７８９０１",
        &"0".repeat(33),
    ] {
        assert!(vault::check_pin(pin).is_err());
    }
    for length in 4..=32 {
        assert!(vault::check_pin(&"1".repeat(length)).is_ok());
    }
    let mut form = Setup {
        mode: Mode::KeyPassword,
        choice: Choice::Pin,
        ..Default::default()
    };
    form.password.push_str("not a valid pin");
    form.repeat.clone_from(&form.password);
    assert!(form.checked_input().is_err());
    form.password = Zeroizing::new(PIN.into());
    assert!(form.checked_input().is_err());
    form.repeat.clone_from(&form.password);
    assert!(form.checked_input().is_ok());

    let (dir, mut app, data) = fixture();
    // Numeric secrets from the portable format must remain readable.
    let pin_copy = vault::protected_copy(&data, PASSWORD, "007312").unwrap();
    let path = dir.path().join("copy.anonvault");
    vault::write_new(&path, &pin_copy).unwrap();
    app.path = Some(path);
    app.dispatch(Event::Choice(Choice::Pin)).unwrap();
    let Screen::Setup(s) = &mut app.screen else {
        unreachable!()
    };
    s.password.push_str(&PIN[1..]);
    assert!(app.dispatch(Event::Open).is_err());
    let Screen::Setup(s) = &mut app.screen else {
        unreachable!()
    };
    assert!(s.password.is_empty());
    s.password.push_str("007312");
    app.dispatch(Event::Open).unwrap();
    assert!(matches!(app.note, Some((_, Tone::Caution))));
    let Screen::Ready(w, _) = app.screen else {
        panic!("PIN did not open its file")
    };
    assert_eq!(
        w.address(),
        vault::unlock(&data, PASSWORD).unwrap().address()
    );
}

#[test]
fn four_digit_pin_seals_new_and_imported_vaults_without_shortening_passwords() {
    let words = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 32]).unwrap().to_string());
    for mode in [
        Mode::CreatePassword,
        Mode::PhrasePassword,
        Mode::KeyPassword,
    ] {
        let mut setup = Setup {
            mode,
            choice: Choice::Pin,
            words: if mode == Mode::KeyPassword {
                Zeroizing::new(hex::encode([4u8; 32]))
            } else {
                words.clone()
            },
            generated: words.clone(),
            password: Zeroizing::new(PIN.into()),
            repeat: Zeroizing::new(PIN.into()),
            ..Default::default()
        };
        let sealed = setup.seal().unwrap();
        let binding = sealed.binding.unwrap();
        let data = sealed.data;
        assert!(vault::device_bound(&data));
        assert!(vault::unlock(&data, PIN).is_err());
        assert!(vault::verified_device_key(&data, PIN).is_err());
        assert!(vault::verified_pin_key(&data, PIN, &[0; 32]).is_err());
        assert!(vault::verified_pin_key(&data, "0074", &binding).is_err());
        assert!(vault::verified_pin_key(&data, "73", &binding).is_err());
        let key = vault::verified_pin_key(&data, PIN, &binding).unwrap();
        assert_eq!(
            sealed.wallet.address(),
            vault::unlock_with_key(&data, &key).unwrap().address()
        );
        for choice in [Choice::Password, Choice::Device] {
            setup.choice = choice;
            assert!(setup.seal().is_err());
        }
        setup.choice = Choice::Pin;
        setup.password.pop();
        setup.repeat.pop();
        assert!(setup.seal().is_err());
    }
}

#[test]
fn copies_preserve_both_addresses_and_do_not_inherit_device_authority() {
    let words = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    let (original, data) = vault::seal(
        Import::Phrase {
            words: &words,
            passphrase: "test",
            index: 7,
        },
        PASSWORD,
    )
    .unwrap();
    let key = vault::verified_device_key(&data, PASSWORD).unwrap();
    let binding = [9u8; 32];
    assert!(vault::pin_copy(&data, &[0; 32], PIN, &binding).is_err());
    assert!(vault::pin_copy(&data, &key, "073", &binding).is_err());
    assert!(vault::pin_copy(&data, &key, "007x", &binding).is_err());
    assert!(vault::protected_copy(&data, PASSWORD, "12345").is_err());
    let copy = vault::pin_copy(&data, &key, PIN, &binding).unwrap();
    assert_ne!(id(&copy), id(&data));
    assert_ne!(copy[8..24], data[8..24]);
    assert_ne!(copy[24..48], data[24..48]);
    let pin_key = vault::verified_pin_key(&copy, PIN, &binding).unwrap();
    let restored = vault::unlock_with_key(&copy, &pin_key).unwrap();
    assert_eq!(restored.private_address(), original.private_address());
    assert_eq!(restored.account_index(), 7);
    assert_eq!(restored.address(), original.address());
    assert!(vault::unlock(&copy, PASSWORD).is_err());
    assert!(vault::unlock_with_key(&copy, &key).is_err());
    let mut damaged = data.clone();
    damaged[70] ^= 1;
    for file in [&damaged[..], &data[..48], &data[..0]] {
        assert!(vault::unlock_with_key(file, &key).is_err());
        assert!(vault::verified_device_key(file, PASSWORD).is_err());
    }
    assert_eq!(
        vault::unlock_with_key(&data, &key)
            .unwrap()
            .private_address(),
        original.private_address()
    );
}

#[test]
fn wrong_credentials_never_enroll_or_remove_and_switching_clears_every_field() {
    let (_dir, mut app, _) = fixture();
    for method in [Choice::Enroll, Choice::Remove] {
        app.dispatch(Event::Choice(method)).unwrap();
        form(&mut app).password.push_str("wrong");
        assert!(app.dispatch(Event::Open).is_err());
        assert!(!app.pending_auth());
        assert!(form(&mut app).password.is_empty());
    }
    for event in [Event::Choice(Choice::Pin), Event::About] {
        let s = form(&mut app);
        s.password.push_str("old");
        s.repeat.push_str("old");
        s.current.push_str("old");
        app.dispatch(event).unwrap();
        let s = form(&mut app);
        assert!(s.password.is_empty() && s.repeat.is_empty() && s.current.is_empty());
    }
}

#[test]
fn a_device_response_requires_a_live_request_and_the_same_authenticated_file() {
    let (dir, mut app, data) = fixture();
    let key = vault::verified_device_key(&data, PASSWORD).unwrap();
    let send = wait_for_device(&mut app, &data);
    assert!(app.dispatch(Event::About).is_err());
    assert!(app.dispatch(Event::Open).is_err());
    app.dispatch(Event::Lock).unwrap();
    assert!(send.send(Ok(Response::Key(key.clone()))).is_err());
    let send = wait_for_device(&mut app, &data);
    form(&mut app).pending.as_mut().unwrap().started -= IDLE;
    send.send(Ok(Response::Key(key.clone()))).unwrap();
    assert!(app.poll_auth().is_err());
    let send = wait_for_device(&mut app, &data);
    send.send(Err("Cancelled")).unwrap();
    assert!(app.poll_auth().is_err());
    let send = wait_for_device(&mut app, &data);
    send.send(Ok(Response::Key(Zeroizing::new([0; 32]))))
        .unwrap();
    assert!(app.poll_auth().is_err());
    let send = wait_for_device(&mut app, &data);
    let other = dir.path().join("other.anonvault");
    let different = vault::protected_copy(&data, PASSWORD, "six123").unwrap();
    vault::write_new(&other, &different).unwrap();
    let original = app.path.replace(other);
    // Even the right key for the replacement cannot unlock the wrong selection.
    let changed = vault::verified_device_key(&different, "six123").unwrap();
    send.send(Ok(Response::Key(changed))).unwrap();
    assert!(app.poll_auth().is_err());
    app.path = original;
    let send = wait_for_device(&mut app, &data);
    send.send(Ok(Response::Key(key))).unwrap();
    app.poll_auth().unwrap();
    assert!(matches!(app.screen, Screen::Ready(..)));
    app.dispatch(Event::Lock).unwrap();
    assert_eq!(form(&mut app).choice, Choice::Device);
    assert!(!app.pending_auth());
    assert_eq!(form(&mut App::default()).choice, Choice::Password);
}

#[test]
fn an_opted_in_external_copy_waits_for_a_successful_device_response() {
    let (_dir, mut app, data) = fixture();
    let source = app.path.take().unwrap();
    app.choose_vault(Some(source.clone())).unwrap();
    form(&mut app).save_copy = true;
    let send = wait_for_device(&mut app, &data);
    assert!(app.dispatch(Event::SelectVault(None)).is_err());
    send.send(Err("Cancelled")).unwrap();
    assert!(app.poll_auth().is_err());
    assert!(!vaults::folder().unwrap().exists());
    let send = wait_for_device(&mut app, &data);
    let key = vault::verified_device_key(&data, PASSWORD).unwrap();
    send.send(Ok(Response::Key(key))).unwrap();
    app.poll_auth().unwrap();
    assert!(matches!(app.screen, Screen::Ready(..)));
    assert_eq!(
        app.path,
        Some(vaults::folder().unwrap().join("sample.anonvault"))
    );
    assert_eq!(std::fs::read(source).unwrap(), data);
    assert_eq!(std::fs::read(app.path.unwrap()).unwrap(), data);
}

#[test]
fn hide_or_idle_drops_the_pending_response_before_it_can_unlock() {
    let (_dir, mut app, data) = fixture();
    for hide in [true, false] {
        let send = wait_for_device(&mut app, &data);
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut input = egui::RawInput::default();
        if hide {
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .minimized = Some(true);
        } else {
            app.last -= IDLE;
        }
        let _ = ctx.run(input, |ctx| app.draw(ctx));
        assert!(!app.pending_auth());
        assert!(matches!(app.screen, Screen::Setup(_)));
        assert!(send.send(Err("late")).is_err());
    }
}

#[test]
fn six_characters_work_for_both_password_choices_and_unicode_counts_once() {
    for choice in [Choice::Password, Choice::Device] {
        let mut s = Setup {
            mode: Mode::KeyPassword,
            choice,
            words: Zeroizing::new(hex::encode([7u8; 32])),
            ..Default::default()
        };
        for invalid in ["abcde", "ééééé", "      "] {
            s.password = Zeroizing::new(invalid.to_owned());
            s.repeat.clone_from(&s.password);
            assert!(s.seal().is_err());
        }
        s.password = Zeroizing::new("ébcdef".to_owned());
        s.repeat.clone_from(&s.password);
        let sealed = s.seal().unwrap();
        assert!(sealed.binding.is_none());
        assert_eq!(file_method(&sealed.data), Choice::Password);
        assert_eq!(
            vault::unlock(&sealed.data, &s.password).unwrap().address(),
            sealed.wallet.address()
        );
    }
}

#[test]
fn every_text_entry_uses_the_same_pin_gate_and_never_opens_during_a_pause() {
    let (dir, mut app, _) = fixture();
    let (wallet, data) = vault::seal_with_pin(
        Import::PublicChainKey(&hex::encode([4u8; 32])),
        PIN,
        &[6; 32],
    )
    .unwrap();
    let path = dir.path().join("bound.anonvault");
    vault::write_new(&path, &data).unwrap();
    app.path = Some(path);
    assert_eq!(file_method(&data), Choice::Pin);
    let until = now() + 60;
    for choice in [
        Choice::Pin,
        Choice::Password,
        Choice::Enroll,
        Choice::Remove,
        Choice::PinCopy,
    ] {
        app.dispatch(Event::Choice(choice)).unwrap();
        let s = form(&mut app);
        if choice == Choice::PinCopy {
            s.current.push_str(PIN);
            s.password.push_str("5555");
            s.repeat.clone_from(&s.password);
        } else {
            s.password.push_str(PIN);
        }
        app.open_with_pin(|file, input| {
            assert_eq!(id(&file), id(&data));
            assert!(input.as_str() == PIN);
            Ok(pin_response(
                &file,
                pin::Attempt {
                    key: Err("paused"),
                    retry_at: until,
                },
            ))
        })
        .unwrap();
        assert!(app.pending_auth());
        app.poll_auth().unwrap();
        assert_eq!(form(&mut app).retry_at, until);
        assert!(!app.pending_auth());
    }
    app.dispatch(Event::Lock).unwrap();
    app.dispatch(Event::Choice(Choice::Pin)).unwrap();
    form(&mut app).password.push_str(PIN);
    app.open_with_pin(|file, input| {
        let key = vault::verified_pin_key(&file, &input, &[6; 32]);
        Ok(pin_response(&file, pin::Attempt { key, retry_at: 0 }))
    })
    .unwrap();
    app.poll_auth().unwrap();
    assert!(matches!(&app.screen,Screen::Ready(w, _) if w.address()==wallet.address()));
    app.dispatch(Event::Lock).unwrap();
    assert_eq!(form(&mut app).choice, Choice::Pin);
    assert!(!app.pending_auth());
}

fn pin_response(data: &[u8], attempt: pin::Attempt) -> Box<Pending> {
    let (send, answer) = mpsc::channel();
    send.send(Ok(Response::Pin(attempt))).unwrap();
    Box::new(Pending {
        id: id(data),
        key: None,
        answer,
        started: Instant::now(),
        save: None,
        submitted_pin: None,
        #[cfg(all(target_os = "macos", feature = "local-touch-id"))]
        prompt: None,
    })
}

#[test]
fn a_late_pin_check_cannot_unlock_a_replaced_file_or_a_new_session() {
    let (dir, mut app, data) = fixture();
    let first = app.path.clone().unwrap();
    let second = dir.path().join("second.anonvault");
    let replacement = vault::protected_copy(&data, PASSWORD, "another").unwrap();
    vault::write_new(&second, &replacement).unwrap();
    let key = vault::verified_device_key(&replacement, "another").unwrap();
    form(&mut app).pending = Some(pin_response(
        &data,
        pin::Attempt {
            key: Ok(key),
            retry_at: 0,
        },
    ));
    app.path = Some(second);
    assert!(app.poll_auth().is_err());
    app.path = Some(first);
    let key = vault::verified_device_key(&data, PASSWORD).unwrap();
    let mut pending = pin_response(
        &data,
        pin::Attempt {
            key: Ok(key),
            retry_at: 0,
        },
    );
    let input = Arc::new(Zeroizing::new(PIN.to_owned()));
    let weak = Arc::downgrade(&input);
    pending.submitted_pin = Some(input);
    form(&mut app).pending = Some(pending);
    app.dispatch(Event::Lock).unwrap();
    assert!(weak.upgrade().is_none());
    app.poll_auth().unwrap();
    assert!(matches!(app.screen, Screen::Setup(_)));
}

#[test]
fn a_newly_saved_file_keeps_the_enrollment_error_and_password_recovery() {
    let (_dir, mut app, data) = fixture();
    let send = wait_for_device(&mut app, &data);
    let setup = form(&mut app);
    setup.saved = true;
    setup.choice = Choice::Enroll;
    send.send(Err("Sensor unavailable.")).unwrap();
    assert_eq!(app.poll_auth(), Err("Sensor unavailable."));
    assert!(form(&mut app).saved);
    assert!(!app.pending_auth());
    app.dispatch(Event::Choice(Choice::Password)).unwrap();
    assert!(!form(&mut app).saved);
    form(&mut app).password.push_str(PASSWORD);
    app.dispatch(Event::Open).unwrap();
    assert!(matches!(app.screen, Screen::Ready(..)));
}

#[cfg(all(target_os = "macos", feature = "local-touch-id"))]
#[test]
fn locking_disconnects_the_prompt_before_any_worker_can_reply() {
    let (_dir, mut app, data) = fixture();
    let send = wait_for_device(&mut app, &data);
    let (live, active) = mpsc::channel();
    form(&mut app).pending.as_mut().unwrap().prompt = Some(live);
    app.dispatch(Event::Lock).unwrap();
    assert!(matches!(active.try_recv(), Err(TryRecvError::Disconnected)));
    assert!(send.send(Err("late")).is_err());
}
