//! Inspect what egui actually painted, including wrapped values and repeated
//! warnings. The layout job alone still contains the original text after elision.
use super::*;

fn visible_text(out: &egui::FullOutput) -> Vec<&str> {
    out.shapes
        .iter()
        .filter_map(|clipped| {
            let egui::Shape::Text(t) = &clipped.shape else {
                return None;
            };
            let bounds = t.galley.rect.translate(t.pos.to_vec2());
            (!t.galley.elided && clipped.clip_rect.contains_rect(bounds)).then(|| t.galley.text())
        })
        .collect()
}

#[test]
fn review_values_warnings_and_fingerprint_precede_approval_at_every_width() {
    for name in [
        "large",
        "long-message",
        "view",
        "private",
        "maker",
        "approval-batch",
        "details",
    ] {
        let mut app = sample(name);
        for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
            let ctx = egui::Context::default();
            theme(&ctx);
            // All obligatory content must appear with disclosures closed.
            // Exercise the optional technical values separately on "details".
            let details = name == "details";
            ctx.memory_mut(|m| m.set_everything_is_visible(details));
            for i in 0..3 {
                frame(&mut app, &ctx, size, i as f64);
            }
            let initial = frame(&mut app, &ctx, size, 3.);
            let (content, viewport) = extent(&ctx);
            assert!(
                content.x <= viewport.width() + 1.,
                "{name} / {size:?}: {content:?}"
            );
            if name == "approval-batch" {
                let Screen::Review(_, r, _) = &app.screen else {
                    unreachable!()
                };
                assert!(
                    !visible_text(&initial).contains(&r.hold_label()),
                    "Pinned hold on {size:?}"
                );
            }

            // Keep the same wrapping width, but let the whole scroll area paint.
            let tall = vec2(size.x, size.y + content.y);
            frame(&mut app, &ctx, tall, 4.);
            let out = frame(&mut app, &ctx, tall, 5.);
            let Screen::Review(_, r, _) = &app.screen else {
                unreachable!()
            };
            let mut text = visible_text(&out);
            let action = text
                .iter()
                .position(|&value| value == r.hold_label())
                .unwrap_or_else(|| panic!("{name} / {size:?}: missing hold"));
            text.truncate(action);
            // The fingerprint can change its line breaks and group spacing.
            let hash_text: String = text.concat().split_whitespace().collect();
            assert!(
                hash_text.contains(r.request_hash()),
                "{name} / {size:?}: incomplete fingerprint"
            );

            // Consume one occurrence per fact so duplicate warnings or amounts
            // in a bundle cannot pass on the strength of a single visible row.
            let mut require = |kind: &str, expected: &str| {
                let i = text
                    .iter()
                    .position(|&v| v == expected)
                    .unwrap_or_else(|| panic!("{name} / {size:?}: missing or clipped {kind}"));
                text.swap_remove(i);
            };
            for section in r.sections() {
                if let Some(value) = &section.amount {
                    require("amount", value);
                }
                if let Some((_, credit)) = &section.receive {
                    require("credit", credit);
                }
                for warning in &section.notices {
                    require("warning", warning);
                }
                if let Some(label) = section.caution {
                    require("acknowledgement", label);
                }
                let extra = section.details.iter().filter(|_| details);
                for &(label, ref value) in section.rows.iter().chain(extra) {
                    if label == "Message text" {
                        require(label, &serde_json::to_string(value).unwrap());
                    } else {
                        require(label, value);
                    }
                }
            }
        }
    }
}

#[test]
fn withdrawing_a_required_acknowledgement_clears_fingerprint_consent() {
    let mut app = sample("unlimited");
    let Screen::Review(_, r, _) = &app.screen else {
        unreachable!()
    };
    let warning = r.sections()[0].caution.unwrap();
    let ctx = egui::Context::default();
    theme(&ctx);
    let mut atlas = Atlas::default();
    let mut toggle = |app: &mut App, time| {
        press(app, &ctx, vec2(680., 2000.), &mut atlas, warning, time);
    };
    toggle(&mut app, 0.);
    let Screen::Review(_, r, consent) = &mut app.screen else {
        unreachable!()
    };
    assert!(consent.ready(r));
    assert!(!consent.checked);
    consent.checked = true;
    toggle(&mut app, 1.);
    let Screen::Review(_, r, consent) = &app.screen else {
        unreachable!()
    };
    assert!(!consent.ready(r));
    assert!(!consent.checked && !consent.complete);
    // Restoring a missing step cannot restore the prior fingerprint consent.
    toggle(&mut app, 2.);
    let Screen::Review(_, r, consent) = &app.screen else {
        unreachable!()
    };
    assert!(consent.ready(r));
    assert!(!consent.checked && !consent.complete);
}

#[test]
fn compact_secure_transfer_shows_the_warning_and_complete_code() {
    let mut app = app();
    let Screen::Ready(wallet, _) = app.screen else {
        unreachable!()
    };
    app.screen = Screen::Secure(
        wallet,
        secure::Pairing::new(CLOCK).unwrap(),
        Zeroizing::default(),
    );
    for scale in [1., 1.25, 1.5, 2.] {
        let ctx = egui::Context::default();
        theme(&ctx);
        ctx.set_pixels_per_point(scale);
        let size = vec2(440., 500.);
        for i in 0..3 {
            frame(&mut app, &ctx, size, i as f64);
        }
        let out = frame(&mut app, &ctx, size, 3.);
        let qr = ctx
            .data(|d| d.get_temp::<Rect>(egui::Id::new("qr-bounds")))
            .unwrap();
        let (_, view) = extent(&ctx);
        assert!(view.contains_rect(qr), "{scale}: {qr:?} / {view:?}");
        assert!(visible_text(&out).contains(&"Never share this code or send it with the request."));
    }
}

#[test]
fn switching_unlock_tabs_is_local_and_never_prompts() {
    for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
        let mut app = App {
            path: Some("Personal.anonvault".into()),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let mut atlas = Atlas::default();
        theme(&ctx);
        for (i, (label, expected)) in [
            ("PIN", unlock::Choice::Pin),
            ("Device", unlock::Choice::Device),
            ("Password", unlock::Choice::Password),
        ]
        .into_iter()
        .enumerate()
        {
            press(&mut app, &ctx, size, &mut atlas, label, i as f64);
            let Screen::Setup(s) = &app.screen else {
                unreachable!()
            };
            assert_eq!(s.choice, expected);
            assert!(!app.pending_auth());
            if expected != unlock::Choice::Device {
                let out = frame(&mut app, &ctx, size, i as f64 + 0.6);
                assert_control_visible(&out, "Unlock vault", 44.);
            }
        }
    }
}
