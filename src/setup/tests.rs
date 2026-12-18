use super::*;

// No file dialogs. Exercise the same final input check as Event::Create.
fn at(mode: Mode) -> Setup {
    Setup {
        mode,
        ..Default::default()
    }
}

#[test]
fn only_entry_steps_can_be_selected_directly() {
    let mut app = App::default();
    for mode in [
        Mode::Words,
        Mode::Check,
        Mode::CreatePassword,
        Mode::Account,
        Mode::PhrasePassword,
        Mode::KeyPassword,
    ] {
        assert!(app.dispatch(Event::Mode(mode)).is_err());
        assert!(matches!(&app.screen, Screen::Setup(s) if s.mode == Mode::Open));
    }
}

#[test]
fn backup_must_match_in_order_at_check_and_again_at_save() {
    let mut s = at(Mode::Words);
    assert!(s.advance().is_err());
    // Deliberately invalid words, with distinct endpoints to catch reordering.
    s.generated = Zeroizing::new(format!("first {}last", "placeholder ".repeat(22)));
    assert!(s.checked_input().is_err());
    s.advance().unwrap();
    assert_eq!(s.mode, Mode::Check);
    s.words = Zeroizing::new(format!("last {}first", "placeholder ".repeat(22)));
    assert!(s.advance().is_err());
    assert_eq!(s.mode, Mode::Check);
    assert!(s.checked_input().is_err());

    s.words = Zeroizing::new(s.generated.replace(' ', "  \n"));
    s.advance().unwrap();
    assert_eq!(s.mode, Mode::CreatePassword);
    s.password.push_str("test input only");
    s.repeat.clone_from(&s.password);
    assert!(matches!(s.checked_input(), Ok(Import::Phrase { .. })));
    s.words.push_str(" extra");
    assert!(s.checked_input().is_err());
}

#[test]
fn only_displaying_words_extends_idle_and_discard_never_redisplays_them() {
    for mode in [Mode::Words, Mode::Check, Mode::CreatePassword] {
        let mut s = at(mode);
        s.generated.push_str("synthetic backup");
        s.words.push_str("typed input");
        s.password.push_str("test input only");
        s.repeat.clone_from(&s.password);
        let mut app = App {
            screen: Screen::Setup(s),
            ..Default::default()
        };
        let limit = if mode == Mode::Words {
            BACKUP_IDLE
        } else {
            IDLE
        };
        assert_eq!(app.idle_limit(), limit);
        app.dispatch(Event::Previous).unwrap();
        assert_eq!(app.idle_limit(), IDLE);
        let Screen::Setup(s) = &app.screen else {
            panic!("Expected the unlock screen");
        };
        assert_eq!(s.mode, Mode::Open);
        assert!(s.generated.is_empty() && s.words.is_empty());
        assert!(s.password.is_empty() && s.repeat.is_empty());
        assert!(app.dispatch(Event::Next).is_err());
    }
}

#[test]
fn phrase_import_preserves_only_the_settings_for_the_return_step() {
    let mut s = at(Mode::Phrase);
    s.words.push_str("invalid phrase");
    assert!(s.advance().is_err());
    assert_eq!(s.mode, Mode::Phrase);

    // Fixed test entropy produces a valid 12-word import, distinct from a new backup.
    s.words = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    s.advance().unwrap();
    assert_eq!(s.mode, Mode::Account);
    s.passphrase.push_str("fixture");
    s.index = 9;
    assert!(s.checked_input().is_err());
    s.advance().unwrap();
    assert_eq!(s.mode, Mode::PhrasePassword);
    s.password.push_str("test input only");
    s.repeat.clone_from(&s.password);
    assert!(matches!(
        s.checked_input(),
        Ok(Import::Phrase {
            index: 9,
            passphrase: "fixture",
            ..
        })
    ));
    s.previous();
    assert_eq!(s.mode, Mode::Account);
    assert!(s.password.is_empty() && s.repeat.is_empty());
    assert_eq!(s.index, 9);
    assert!(!s.passphrase.is_empty());
    s.previous();
    assert_eq!(s.mode, Mode::Phrase);
    assert!(s.passphrase.is_empty());
    assert_eq!(s.index, 0);
    s.advance().unwrap();
    assert_eq!(s.mode, Mode::Account);
}

#[test]
fn key_import_checks_encoding_and_scalar_before_password() {
    let mut s = at(Mode::Key);
    for raw in [
        "01".repeat(31),
        "zz".repeat(32),
        "00".repeat(32),
        "ff".repeat(32),
    ] {
        s.words = Zeroizing::new(raw);
        assert!(s.advance().is_err());
        assert_eq!(s.mode, Mode::Key);
    }
    for prefix in ["", "0x"] {
        s.words = Zeroizing::new(format!(" {prefix}{} ", "01".repeat(32)));
        s.advance().unwrap();
        assert_eq!(s.mode, Mode::KeyPassword);
        s.password.push_str("test input only");
        s.repeat.push_str("different input");
        assert!(s.checked_input().is_err());
        s.repeat.clone_from(&s.password);
        assert!(matches!(s.checked_input(), Ok(Import::PublicChainKey(_))));
        s.previous();
        assert_eq!(s.mode, Mode::Key);
        assert!(s.password.is_empty() && s.repeat.is_empty());
        assert!(!s.words.is_empty());
    }
    s.previous();
    assert_eq!(s.mode, Mode::Open);
    assert!(s.words.is_empty());
}

#[test]
fn password_status_counts_characters_for_minimum_and_bytes_for_maximum() {
    let mut s = at(Mode::PhrasePassword);
    for (input, expected) in [
        ("é".repeat(5), Tone::Neutral),
        (" ".repeat(6), Tone::Problem),
        ("é".repeat(6), Tone::Positive),
        ("é".repeat(512), Tone::Positive),
        ("é".repeat(513), Tone::Problem),
    ] {
        s.password = Zeroizing::new(input);
        assert_eq!(password_status(&s).0, expected);
    }
}

#[test]
fn minimize_discards_unsaved_secrets_but_an_os_prompt_does_not() {
    let ctx = egui::Context::default();
    theme(&ctx);
    for mode in [
        Mode::Open,
        Mode::Words,
        Mode::Key,
        Mode::Account,
        Mode::CreatePassword,
    ] {
        let mut setup = at(mode);
        for field in [
            &mut setup.words,
            &mut setup.generated,
            &mut setup.passphrase,
            &mut setup.current,
            &mut setup.password,
            &mut setup.repeat,
        ] {
            field.push_str("synthetic");
        }
        let mut app = App {
            screen: Screen::Setup(setup),
            ..Default::default()
        };
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::WindowFocused(false));
        let _ = ctx.run(input, |ctx| app.draw(ctx));
        assert!(matches!(&app.screen, Screen::Setup(s) if !s.is_blank()));
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .minimized = Some(true);
        let _ = ctx.run(input, |ctx| app.draw(ctx));
        assert!(matches!(&app.screen, Screen::Setup(s) if s.is_blank()));
    }
}

#[test]
fn unsupported_device_actions_stop_before_file_or_credential_access() {
    if unlock::SUPPORTED {
        return;
    }
    let mut app = App::default();
    for choice in [
        unlock::Choice::Device,
        unlock::Choice::Enroll,
        unlock::Choice::Remove,
    ] {
        app.dispatch(Event::Choice(choice)).unwrap();
        assert_eq!(app.dispatch(Event::Open), Err(unlock::UNAVAILABLE));
        assert!(!app.pending_auth());
    }
    let mut s = at(Mode::KeyPassword);
    s.choice = unlock::Choice::Device;
    app.screen = Screen::Setup(s);
    assert_eq!(app.dispatch(Event::Create), Err(unlock::UNAVAILABLE));
}
