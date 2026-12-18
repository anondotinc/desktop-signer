use super::*;
use crate::screens::{client_request, sample, CLOCK};

fn review_key(app: &App) -> [u8; 32] {
    match &app.screen {
        Screen::Ready(w, _) | Screen::Review(w, ..) => *w.history_key(),
        _ => panic!("Expected an unlocked fixture"),
    }
}

fn consent(app: &mut App) {
    let Screen::Review(_, r, c) = &mut app.screen else {
        panic!()
    };
    *c = Consent::simulated_consent(r);
}

fn current_send() -> (App, String) {
    let (app, bytes) = client_request("send", None);
    let mut data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    data["expiresAt"] = serde_json::json!(now() + 180);
    (app, data.to_string())
}

#[test]
fn pasted_payment_is_saved_once_only_after_consent_and_contains_reviewed_public_facts() {
    let (mut app, input) = current_send();
    let key = review_key(&app);
    app.dispatch(Event::Paste).unwrap();
    let Screen::Paste(_, text) = &mut app.screen else {
        panic!()
    };
    text.push_str(&input);
    app.dispatch(Event::ReadText).unwrap();
    let Screen::Review(_, r, _) = &app.screen else {
        panic!()
    };
    let hash = r.request_hash().to_owned();
    assert!(app.dispatch(Event::History).is_err());
    assert!(app.dispatch(Event::Approve).is_err());
    assert!(storage::load(&key).unwrap().entries.is_empty());
    consent(&mut app);
    app.dispatch(Event::Approve).unwrap();
    let Screen::Reply(reply) = &app.screen else {
        panic!()
    };
    let data: serde_json::Value = serde_json::from_slice(&reply.bytes).unwrap();
    let raw = data["result"]["signedTransaction"].as_str().unwrap();
    let tx = hex::decode(raw.strip_prefix("0x").unwrap()).unwrap();
    let expected = format!(
        "0x{}",
        hex::encode(<sha3::Keccak256 as sha3::Digest>::digest(&tx))
    );
    assert_ne!(expected, hash);
    app.dispatch(Event::Copied).unwrap();
    app.dispatch(Event::Done).unwrap();
    app.dispatch(Event::Lock).unwrap();
    let log = storage::load(&key).unwrap();
    assert_eq!(log.entries.len(), 1);
    let entry = &log.entries[0];
    assert_eq!(entry.outcome_label(), "Signed");
    assert_eq!(entry.transaction_hash.as_ref(), Some(&expected));
    assert_eq!(data["result"]["transactionHash"], expected);
    assert_eq!(entry.route, Route::Paste);
    assert_eq!(entry.network.as_deref(), Some("Ethereum · Chain 1"));
    assert_eq!(entry.fingerprint.as_ref(), Some(&hash));
    assert_eq!(entry.client.as_deref(), Some("Extension"));
    assert_eq!(entry.steps[0].amount.as_deref(), Some("125.5 USDC"));
    let fields = &entry.steps[0].fields;
    for wanted in ["From", "To", "Token contract", "Max execution fee", "Nonce"] {
        assert!(fields.iter().any(|(name, _)| name == wanted), "{wanted}");
    }
    assert!(!fields.iter().any(|(name, _)| name.contains("digest")));
    let encoded = serde_json::to_string(&log).unwrap();
    assert!(
        !encoded.contains(raw)
            && !encoded.contains("signedTransaction")
            && !encoded.contains("signature")
    );
}

#[test]
fn sensitive_actions_never_persist_message_text_addresses_or_private_review_fields() {
    for name in [
        "message", "view", "sign-in", "account", "setup", "private", "payment", "unshield",
        "side-a",
    ] {
        let app = sample(name);
        let Screen::Review(w, r, _) = &app.screen else {
            panic!("{name}")
        };
        let entry = Entry::reviewed(r, app.route, Outcome::Approved, CLOCK);
        assert!(entry.steps.is_empty());
        assert!(entry.transaction_hash.is_none());
        assert_eq!(entry.private, r.is_private());
        assert_eq!(entry.fingerprint.as_deref(), Some(r.request_hash()));
        let encoded = serde_json::to_string(&entry).unwrap();
        for value in [
            w.address(),
            w.private_address().unwrap(),
            "Confirm this wallet".into(),
            "USDC".into(),
            "0x04".into(),
        ] {
            assert!(!encoded.contains(&value), "{name}");
        }
        if name == "setup" {
            assert_eq!(entry.route, Route::Secure);
            assert_eq!(entry.outcome_label(), "Authorized");
        }
    }
}

#[test]
fn exit_expiry_denial_and_validation_block_are_distinct_final_outcomes() {
    for (name, outcome) in [
        ("send", Outcome::Cancelled),
        ("setup", Outcome::Rejected),
        ("message", Outcome::Expired),
    ] {
        let mut app = sample(name);
        let key = review_key(&app);
        match outcome {
            Outcome::Expired => {
                let ctx = egui::Context::default();
                theme(&ctx);
                let _ = ctx.run(Default::default(), |ctx| app.draw_at(ctx, CLOCK + 600));
            }
            Outcome::Rejected => app.dispatch(Event::Reject).unwrap(),
            _ => app.dispatch(Event::Lock).unwrap(),
        }
        assert!(matches!(app.screen, Screen::Setup(_)));
        assert!(app.reply_key.is_none());
        app.dispatch(Event::Lock).unwrap();
        let log = storage::load(&key).unwrap();
        assert_eq!(log.entries.len(), 1);
        assert_eq!(log.entries[0].outcome, outcome);
        assert_eq!(
            log.entries[0].route,
            if name == "setup" {
                Route::Secure
            } else {
                Route::File
            }
        );
    }
    for route in [Route::File, Route::Secure] {
        let (mut app, _) = current_send();
        let key = review_key(&app);
        if route == Route::Secure {
            app.dispatch(Event::Secure).unwrap();
        }
        app.load_request(b"no raw input should be recorded", now());
        assert!(matches!(app.screen, Screen::Blocked(..)));
        let log = storage::load(&key).unwrap();
        let entry = &log.entries[0];
        assert_eq!(entry.outcome, Outcome::Blocked);
        assert_eq!(entry.route, route);
        assert!(entry.fingerprint.is_none() && entry.network.is_none() && entry.steps.is_empty());
        assert!(!serde_json::to_string(entry).unwrap().contains("raw input"));
    }
}

#[test]
fn failing_approval_is_recorded_as_failed_and_storage_failure_never_invalidates_a_signature() {
    let mut app = sample("send");
    let key = review_key(&app);
    consent(&mut app);
    assert!(app
        .approve_with::<()>(|_, _, _, _| Err("Synthetic approval failure"))
        .is_err());
    assert_eq!(
        storage::load(&key).unwrap().entries[0].outcome,
        Outcome::Failed
    );

    let (mut app, input) = current_send();
    let key = review_key(&app);
    storage::update(&key, |log| log.paused = true).unwrap();
    let dir = local_storage::folder("history-v1").unwrap();
    let damaged = dir.join(format!(
        "{}.bin",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(key))
    ));
    std::fs::write(&damaged, b"damaged").unwrap();
    app.load_request(input.as_bytes(), now());
    consent(&mut app);
    app.dispatch(Event::Approve).unwrap();
    assert!(matches!(app.screen, Screen::Reply(_)));
    assert!(app.missed_activity);
    assert!(storage::load(&key).is_err());
    assert_eq!(std::fs::read(damaged).unwrap(), b"damaged");
}

#[test]
fn device_reopen_matches_original_file_and_new_copy_starts_separate() {
    let password = "synthetic vault only";
    let raw = hex::encode([3u8; 32]);
    let (w, data) = vault::seal(Import::PublicChainKey(&raw), password).unwrap();
    Record::blocked(&w, Route::Paste, CLOCK).save().unwrap();
    drop(w);
    let device_key = vault::verified_device_key(&data, password).unwrap();
    for w in [
        vault::unlock_with_key(&data, &device_key).unwrap(),
        vault::unlock(&data, password).unwrap(),
    ] {
        let key = w.history_key();
        assert_eq!(storage::load(key).unwrap().entries.len(), 1);
        storage::update(key, |log| log.paused = true).unwrap();
        Record::blocked(&w, Route::File, CLOCK + 1).save().unwrap();
        assert_eq!(storage::load(key).unwrap().entries.len(), 1);
    }
    let binding = [9; 32];
    let copy = vault::pin_copy(&data, &device_key, "0526", &binding).unwrap();
    let pin_key = vault::verified_pin_key(&copy, "0526", &binding).unwrap();
    let w = vault::unlock_with_key(&copy, &pin_key).unwrap();
    let log = storage::load(w.history_key()).unwrap();
    assert!(log.entries.is_empty() && !log.paused);
    Record::blocked(&w, Route::File, CLOCK + 2).save().unwrap();
    drop(w);
    let reopened = vault::unlock_with_key(&copy, &pin_key).unwrap();
    assert_eq!(
        storage::load(reopened.history_key()).unwrap().entries[0].at,
        CLOCK + 2
    );
}

#[test]
fn retention_keeps_newest_first_and_omits_excess_steps_whole() {
    let Screen::Review(_, r, _) = sample("multicall").screen else {
        panic!()
    };
    let mut record = Entry::reviewed(&r, Route::File, Outcome::Approved, CLOCK);
    assert!(record.steps.len() > 1);
    let step = &mut record.steps[0];
    step.fields = vec![("From".into(), "1".repeat(128)); 8];
    record.steps = vec![step.clone(); STEP_LIMIT];
    record.step_count = STEP_LIMIT + 5;
    let mut log = Log::default();
    log.append(record);
    let entry = &log.entries[0];
    assert!(entry.steps.len() < STEP_LIMIT && !entry.steps.is_empty());
    assert_eq!(entry.step_count, STEP_LIMIT + 5);
    assert!(serde_json::to_vec(entry).unwrap().len() <= 8192);
    for n in 1..=LIMIT + 1 {
        log.append(Entry::reviewed(
            &r,
            Route::File,
            Outcome::Approved,
            n as u64,
        ));
    }
    assert_eq!(log.entries.len(), LIMIT);
    assert_eq!(log.entries.first().unwrap().at, LIMIT as u64 + 1);
    assert_eq!(log.entries.last().unwrap().at, 2);
}

#[test]
fn recent_preview_never_opens_a_replacement_decision_or_treats_corruption_as_an_empty_history() {
    let mut home = sample("send");
    let Screen::Review(w, r, _) = home.screen else {
        panic!()
    };
    let key = *w.history_key();
    let entry = Entry::reviewed(&r, Route::File, Outcome::Rejected, CLOCK);
    storage::update(&key, |log| log.append(entry)).unwrap();
    home.screen = Screen::Ready(w, None);
    let ctx = egui::Context::default();
    theme(&ctx);
    let draw = |home: &mut App| {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(680., 1800.),
            )),
            ..Default::default()
        };
        ctx.run(input, |ctx| home.draw_at(ctx, CLOCK))
            .shapes
            .into_iter()
            .filter_map(|s| match s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert!(draw(&mut home).contains("125.5 USDC"));
    // Same request fingerprint, route and second but a different outcome.
    storage::update(&key, |log| log.entries[0].outcome = Outcome::Cancelled).unwrap();
    home.dispatch(Event::Recent(0)).unwrap();
    let activity = draw(&mut home);
    assert!(activity.contains("Showing the full list") && activity.contains("CANCELLED"));
    assert!(!activity.contains("Request fingerprint"));
    home.dispatch(Event::Back).unwrap();
    assert!(draw(&mut home).contains("CANCELLED"));
    storage::update(&key, |log| log.entries.clear()).unwrap();
    home.dispatch(Event::Recent(0)).unwrap();
    let cleared = draw(&mut home);
    assert!(cleared.contains("No activity yet") && !cleared.contains("125.5 USDC"));
    home.dispatch(Event::Back).unwrap();
    let dir = local_storage::folder("history-v1").unwrap();
    let damaged = dir.join(format!(
        "{}.bin",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(key))
    ));
    std::fs::write(&damaged, b"damaged").unwrap();
    let problem = draw(&mut home);
    assert!(
        problem.contains("Activity unavailable") && !problem.contains("No transaction reviews")
    );
    assert_eq!(std::fs::read(damaged).unwrap(), b"damaged");
    home.dispatch(Event::Paste).unwrap();
    assert!(matches!(home.screen, Screen::Paste(..)));
}
