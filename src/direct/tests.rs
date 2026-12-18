use super::*;
use serde_json::json;

const PASSWORD: &str = "synthetic vault only";

fn fixture() -> (Wallet, Vec<u8>) {
    let phrase = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    vault::seal(
        Import::Phrase {
            words: &phrase,
            passphrase: "",
            index: 1,
        },
        PASSWORD,
    )
    .unwrap()
}

fn session(clock: u64) -> Session {
    Session::new(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51824),
        Zeroizing::new([7; 32]),
        clock,
    )
}

fn sample(name: &str, client: &str) -> (App, Message, Message) {
    let (app, text) = screens::client_request(name, Some(client));
    let Screen::Ready(wallet, _) = &app.screen else {
        panic!()
    };
    let binding = account(wallet).unwrap();
    let msg = |op, text| Message {
        op,
        text,
        id: "ab".repeat(16),
        account: binding.clone(),
    };
    (
        app,
        msg(Operation::Status, None),
        msg(Operation::Submit, Some(String::from_utf8(text).unwrap())),
    )
}

#[test]
#[ignore = "write synthetic direct connection screens to target/flows"]
fn render_direct_screens() {
    use screens::{render_to, CLOCK};
    let dir = std::path::Path::new("target/flows");
    std::fs::create_dir_all(dir).unwrap();
    let mut app = App {
        path: Some("Personal.anonvault".into()),
        link: Some(Link {
            server: None,
            session: session(CLOCK),
        }),
        ..Default::default()
    };
    let render_status = |app: &mut App, stage: &str| {
        for (prefix, host) in [
            ("direct-mobile", Ipv4Addr::new(192, 168, 1, 20)),
            ("direct", Ipv4Addr::LOCALHOST),
        ] {
            app.link.as_mut().unwrap().session.address.set_ip(host);
            render_to(app, dir, &format!("{prefix}-{stage}"));
        }
    };
    render_status(&mut app, "pair");
    let (wallet, status, _) = sample("payment", "web");
    let mut link = app.link.take().unwrap();
    assert_eq!(link.session.handle(&mut app, &status, CLOCK), State::Locked);
    app.link = Some(link);
    render_status(&mut app, "locked");
    app.screen = wallet.screen;
    render_status(&mut app, "checking");
    let mut link = app.link.take().unwrap();
    assert_eq!(link.session.handle(&mut app, &status, CLOCK), State::Ready);
    app.link = Some(link);
    render_status(&mut app, "ready");
    for source in ["web", "extension", "mobile"] {
        for name in [
            "gateway-paymaster",
            "payment",
            "unshield",
            "stealth-fee",
            "gateway-withdrawal",
        ] {
            let (mut app, status, submit) = sample(name, source);
            let mut session = session(CLOCK);
            assert_eq!(session.handle(&mut app, &status, CLOCK), State::Ready);
            assert_eq!(session.handle(&mut app, &submit, CLOCK), State::Review);
            app.link = Some(Link {
                server: None,
                session,
            });
            render_to(&mut app, dir, &format!("direct-{source}-{name}"));
            if matches!(name, "payment" | "unshield" | "gateway-paymaster") {
                let Screen::Review(_, request, consent) = &mut app.screen else {
                    unreachable!()
                };
                *consent = Consent::simulated_consent(request);
                render_to(&mut app, dir, &format!("direct-{source}-{name}-checked"));
            }
            if source == "web" && name == "payment" {
                app.dispatch(Event::Reject).unwrap();
                render_status(&mut app, "rejected");
            } else if source == "mobile" && name == "payment" {
                let Screen::Review(wallet, request, _) =
                    std::mem::replace(&mut app.screen, Screen::Setup(Setup::default()))
                else {
                    panic!()
                };
                app.link
                    .as_mut()
                    .unwrap()
                    .approve(*request, &wallet, CLOCK)
                    .unwrap();
                drop(wallet);
                render_status(&mut app, "approved");
                let mut link = app.link.take().unwrap();
                let mut ack = status;
                ack.op = Operation::Ack;
                assert_eq!(link.session.handle(&mut app, &ack, CLOCK), State::Expired);
                app.link = Some(link);
                render_status(&mut app, "delivered");
            }
        }
    }
}

#[test]
fn authenticated_status_is_nonce_bound_and_single_use() {
    let mut app = App::default();
    let clock = now();
    let mut link = session(clock);
    let cipher = Aes256Gcm::new((&*link.key).into());
    let seal = |value: serde_json::Value, nonce: [u8; 12], aad: &[u8]| {
        let bytes = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &serde_json::to_vec(&value).unwrap(),
                    aad,
                },
            )
            .unwrap();
        format!(
            "anon-link-v1.{}.{}",
            hex::encode(nonce),
            BASE64URL_NOPAD.encode(&bytes)
        )
    };
    let status = json!({"op":"status","id":"12".repeat(16),"account":"af".repeat(32)});
    let wire = seal(status.clone(), [0xab; 12], b"anon-link/v1/request");
    for invalid in [
        seal(status.clone(), [0xab; 12], b"anon-link/v1/reply"),
        wire.replace("ababab", "ABABAB"),
        wire.replace("anon-link-v1", "anon-request-v1"),
        seal(
            json!({"op":"status","id":"12".repeat(16),"account":"af".repeat(32),"text":null}),
            [0x10; 12],
            b"anon-link/v1/request",
        ),
    ] {
        assert!(link.exchange(&mut app, invalid.as_bytes(), clock).is_none());
    }
    assert!(!link.paired);
    let answer = link.exchange(&mut app, wire.as_bytes(), clock).unwrap();
    assert!(link.exchange(&mut app, wire.as_bytes(), clock).is_none());
    let (nonce, body) = answer
        .strip_prefix("anon-link-v1.")
        .unwrap()
        .split_once('.')
        .unwrap();
    let iv: [u8; 12] = hex::decode(nonce).unwrap().try_into().unwrap();
    let decode = |request_nonce: &str| {
        cipher.decrypt(
            (&iv).into(),
            Payload {
                msg: &BASE64URL_NOPAD.decode(body.as_bytes()).unwrap(),
                aad: format!("anon-link/v1/reply/{request_nonce}").as_bytes(),
            },
        )
    };
    assert!(decode(&"cd".repeat(12)).is_err());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&decode(&"ab".repeat(12)).unwrap()).unwrap(),
        json!({"id":"12".repeat(16),"state":"locked"})
    );
    let another = seal(status, [0x06; 12], b"anon-link/v1/request");
    assert!(link
        .exchange(&mut app, another.as_bytes(), clock + 600)
        .is_none());
}

#[test]
fn out_of_order_submit_preserves_pairing_and_pending_unlock() {
    use screens::CLOCK;
    let (mut unlocked, status, mut submit) = sample("payment", "web");
    let mut app = App::default();
    let mut link = session(CLOCK);
    for screen in [&mut app, &mut unlocked] {
        assert_eq!(link.handle(screen, &submit, CLOCK), State::Invalid);
        assert!(!link.paired);
        assert!(link.waiting.is_none());
    }
    assert_eq!(link.handle(&mut app, &status, CLOCK), State::Locked);
    submit.id = "ac".repeat(16);
    assert_eq!(link.handle(&mut app, &submit, CLOCK), State::Invalid);
    assert_eq!(link.waiting.as_ref(), Some(&status.id));
    app.screen = unlocked.screen;
    assert_eq!(link.handle(&mut app, &submit, CLOCK), State::Invalid);
    assert_eq!(link.waiting.as_ref(), Some(&status.id));
    assert_eq!(link.handle(&mut app, &status, CLOCK), State::Ready);
    assert_eq!(link.handle(&mut app, &submit, CLOCK), State::Invalid);
    submit.id.clone_from(&status.id);
    assert_eq!(link.handle(&mut app, &submit, CLOCK), State::Review);
}

#[test]
fn require_ready_bound_account_and_matching_private_id() {
    use screens::CLOCK;
    let (mut app, mut status, mut submit) = sample("payment", "web");
    let mut link = session(CLOCK);
    assert_eq!(link.handle(&mut app, &submit, CLOCK), State::Invalid);
    assert_eq!(link.handle(&mut app, &status, CLOCK), State::Ready);
    let mut changed = "00".repeat(32);
    std::mem::swap(&mut status.account, &mut changed);
    assert_eq!(link.handle(&mut app, &status, CLOCK), State::Mismatch);
    submit.id = "de".repeat(16);
    assert_eq!(link.handle(&mut app, &submit, CLOCK), State::Invalid);
    status.id.clone_from(&submit.id);
    status.account = changed;
    assert_eq!(link.handle(&mut app, &status, CLOCK), State::Ready);
    assert_eq!(link.handle(&mut app, &submit, CLOCK), State::Invalid);
    assert!(matches!(app.screen, Screen::Setup(_)));
    let (mut app, status, submit) = sample("account", "mobile");
    assert_eq!(link.handle(&mut app, &status, CLOCK), State::Ready);
    assert_eq!(link.handle(&mut app, &submit, CLOCK), State::Invalid);
    assert!(matches!(app.screen, Screen::Setup(_)));
    assert!(link.request.is_none());
}

#[test]
fn review_cannot_be_replaced_and_all_terminal_states_drop_the_wallet() {
    use screens::CLOCK;
    for action in ["cancel", "reject", "expire"] {
        let (mut app, mut status, mut submit) = sample("payment", "web");
        let mut session = session(CLOCK);
        assert_eq!(session.handle(&mut app, &status, CLOCK), State::Ready);
        assert_eq!(session.handle(&mut app, &submit, CLOCK), State::Review);
        assert_eq!(session.handle(&mut app, &submit, CLOCK), State::Review);
        submit.text.as_mut().unwrap().push(' ');
        assert_eq!(session.handle(&mut app, &submit, CLOCK), State::Invalid);
        submit.id = "cd".repeat(16);
        assert_eq!(session.handle(&mut app, &submit, CLOCK), State::Busy);
        app.link = Some(Link {
            server: None,
            session,
        });
        assert!(app.dispatch(Event::Approve).is_err());
        assert!(app
            .link
            .as_ref()
            .unwrap()
            .session
            .request
            .as_ref()
            .unwrap()
            .reply
            .is_none());
        if action == "reject" {
            app.dispatch(Event::Reject).unwrap();
        } else if action == "expire" {
            app.poll_link(CLOCK + 272);
        } else {
            status.op = Operation::Cancel;
        }
        let mut link = app.link.take().unwrap();
        let terminal = if action == "expire" {
            State::Expired
        } else {
            State::Rejected
        };
        assert_eq!(link.session.handle(&mut app, &status, CLOCK), terminal);
        assert!(matches!(app.screen, Screen::Setup(_)));
        status.op = Operation::Status;
        assert_eq!(link.session.handle(&mut app, &status, CLOCK), terminal);
        assert!(link.session.request.is_none());
    }
}

#[test]
fn signature_is_available_for_one_proof_until_ack_then_another_unlock_is_needed() {
    let clock = now();
    let (mut app, mut status, mut submit) = sample("unshield", "extension");
    let mut value: serde_json::Value = serde_json::from_str(submit.text.as_ref().unwrap()).unwrap();
    value["expiresAt"] = json!(clock + 180);
    submit.text = Some(serde_json::to_string(&value).unwrap());
    let mut session = session(clock);
    assert_eq!(session.handle(&mut app, &status, clock), State::Ready);
    assert_eq!(session.handle(&mut app, &submit, clock), State::Review);
    app.link = Some(Link {
        server: None,
        session,
    });
    let Screen::Review(w, r, c) = &mut app.screen else {
        panic!()
    };
    let activity_key = *w.history_key();
    *c = Consent::simulated_consent(r);
    let until = r.expires_at();
    app.dispatch(Event::Approve).unwrap();
    assert!(matches!(app.screen, Screen::Setup(_)));
    history::assert_single(&activity_key, Route::Computer, Decision::Approved);
    let deadline = app.deadline(clock).unwrap();
    assert_eq!(deadline.label, Some("Reply"));
    assert_eq!(deadline.seconds, until - clock);
    let mut link = app.link.take().unwrap();
    assert_eq!(
        link.session.handle(&mut app, &status, clock),
        State::Approved
    );
    assert_eq!(
        link.session.handle(&mut app, &status, clock),
        State::Approved
    );
    status.op = Operation::Ack;
    assert_eq!(
        link.session.handle(&mut app, &status, clock),
        State::Expired
    );
    assert!(link.session.request.is_none());
    assert!(link.collection_deadline().is_none());
    assert!(matches!(link.session.outcome, Some(Outcome::Delivered)));
    assert_eq!(
        link.session.handle(&mut app, &submit, clock),
        State::Expired
    );
    status.id = "bc".repeat(16);
    status.op = Operation::Status;
    assert_eq!(link.session.handle(&mut app, &status, clock), State::Locked);
    app.link = Some(link);
    app.poll_link(clock + 600);
    assert!(app.link.is_none());
}

#[test]
fn cancelling_during_unlock_or_send_discards_secrets_and_late_submits() {
    use screens::CLOCK;
    for phase in ["locked", "ready", "approved"] {
        let (mut app, mut status, submit) = sample("payment", "web");
        let mut session = session(CLOCK);
        if phase == "locked" {
            app.screen = Screen::Setup(Setup {
                password: Zeroizing::new(PASSWORD.to_owned()),
                ..Default::default()
            });
            assert_eq!(session.handle(&mut app, &status, CLOCK), State::Locked);
        } else {
            assert_eq!(session.handle(&mut app, &status, CLOCK), State::Ready);
        }
        let mut link = Link {
            server: None,
            session,
        };
        if phase == "approved" {
            assert_eq!(link.session.handle(&mut app, &submit, CLOCK), State::Review);
            let Screen::Review(wallet, r, _) =
                std::mem::replace(&mut app.screen, Screen::Setup(Setup::default()))
            else {
                panic!()
            };
            link.approve(*r, &wallet, CLOCK).unwrap();
        }
        status.op = Operation::Cancel;
        assert_eq!(
            link.session.handle(&mut app, &status, CLOCK),
            State::Rejected
        );
        assert!(matches!(&app.screen,Screen::Setup(s) if s.password.is_empty()));
        assert!(link.session.request.is_none());
        assert_eq!(
            link.session.handle(&mut app, &submit, CLOCK),
            State::Rejected
        );
        assert!(app.dispatch(Event::Approve).is_err());
    }
}

#[test]
fn late_cancel_never_clears_another_review() {
    use screens::CLOCK;
    let (mut app, mut status, submit) = sample("payment", "mobile");
    let mut session = session(CLOCK);
    let mut stale = "ee".repeat(16);
    std::mem::swap(&mut stale, &mut status.id);
    assert_eq!(session.handle(&mut app, &status, CLOCK), State::Ready);
    std::mem::swap(&mut stale, &mut status.id);
    assert_eq!(session.handle(&mut app, &status, CLOCK), State::Ready);
    assert_eq!(session.handle(&mut app, &submit, CLOCK), State::Review);
    status.op = Operation::Cancel;
    status.id = stale;
    assert_eq!(session.handle(&mut app, &status, CLOCK), State::Rejected);
    status.op = Operation::Status;
    assert_eq!(session.handle(&mut app, &status, CLOCK), State::Rejected);
    assert_eq!(session.handle(&mut app, &submit, CLOCK), State::Review);
    assert!(matches!(app.screen, Screen::Review(..)));
}

#[test]
fn idle_or_minimize_drops_the_link_and_prevents_approval() {
    use screens::CLOCK;
    for minimized in [false, true] {
        let (mut app, status, submit) = sample("payment", "web");
        let mut session = session(CLOCK);
        assert_eq!(session.handle(&mut app, &status, CLOCK), State::Ready);
        assert_eq!(session.handle(&mut app, &submit, CLOCK), State::Review);
        app.link = Some(Link {
            server: None,
            session,
        });
        let mut input = egui::RawInput::default();
        if minimized {
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .minimized = Some(true);
        } else {
            app.last = Instant::now() - IDLE;
        }
        let ctx = egui::Context::default();
        theme(&ctx);
        let _ = ctx.run(input, |ctx| app.draw_at(ctx, CLOCK));
        assert!(app.link.is_none());
        assert!(matches!(app.screen, Screen::Setup(_)));
        assert!(app.dispatch(Event::Approve).is_err());
    }
}

#[test]
fn a_live_link_cannot_import_an_external_vault_when_unlocking() {
    let (_wallet, data) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("External.anonvault");
    vault::write_new(&path, &data).unwrap();
    let mut app = App {
        link: Some(Link {
            server: None,
            session: session(screens::CLOCK),
        }),
        ..Default::default()
    };
    app.choose_vault(Some(path.clone())).unwrap();
    let Screen::Setup(s) = &mut app.screen else {
        panic!()
    };
    s.save_copy = true; // Even stale consent cannot authorize a copy during a link.
    s.password.push_str(PASSWORD);
    app.dispatch(Event::Open).unwrap();
    assert!(matches!(app.screen, Screen::Ready(..)));
    assert_eq!(app.path, Some(path));
    assert!(!vaults::folder().unwrap().exists());
}

#[test]
fn guide_cannot_hide_a_live_link() {
    for mut app in [App::default(), sample("payment", "web").0] {
        app.link = Some(Link {
            server: None,
            session: session(screens::CLOCK),
        });
        assert!(!app.can_show_about());
        assert!(app.dispatch(Event::About).is_err());
        assert!(app.about.is_none() && app.link.is_some());
    }
}

#[test]
fn copying_the_link_code_keeps_the_link_open() {
    let mut app = App {
        link: Some(Link {
            server: None,
            session: session(screens::CLOCK),
        }),
        ..App::default()
    };
    app.dispatch(Event::CopiedCode).unwrap();
    assert!(app.link.is_some());
    assert!(matches!(app.screen, Screen::Setup(_)));
    assert_eq!(
        app.note.map(|note| note.0),
        Some("Code copied. Clear your clipboard after pasting.")
    );
}
