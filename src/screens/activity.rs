mod export_tests;
mod recent_tests;
mod search_tests;
use super::*;

fn populated() -> App {
    let mut home = app();
    let Screen::Ready(w, _) = &home.screen else {
        unreachable!()
    };
    for (name, route, outcome, age) in [
        ("account", Route::Paste, Decision::Approved, 170_000),
        ("multicall", Route::File, Decision::Expired, 92_000),
        ("message", Route::Paste, Decision::Approved, 86_000),
        ("payment", Route::Secure, Decision::Approved, 12_000),
        ("approval", Route::File, Decision::Rejected, 6_000),
        ("send", Route::File, Decision::Approved, 1_200),
    ] {
        let Screen::Review(_, r, _) = sample(name).screen else {
            panic!("{name}")
        };
        let mut record = Record::review(w, &r, route, outcome, CLOCK - age);
        if name == "send" {
            let (_, hash) = r.approve_with_hash(w, CLOCK).unwrap();
            record = record.approved(hash);
        }
        record.save().unwrap();
    }
    home.dispatch(Event::History).unwrap();
    home
}

#[test]
#[ignore = "render the Activity walkthrough using synthetic requests"]
fn render_activity() {
    let dir = Path::new("target/activity");
    fs::create_dir_all(dir).unwrap();
    let mut home = populated();
    home.dispatch(Event::Back).unwrap();
    render_to(&mut home, dir, "home");
    for (name, size) in [
        ("small", vec2(440., 500.)),
        ("standard", vec2(680., 780.)),
        ("wide", vec2(1280., 800.)),
    ] {
        let mut atlas = Atlas::default();
        let ctx = egui::Context::default();
        theme(&ctx);
        ctx.set_pixels_per_point(1.5);
        for i in 0..3 {
            let out = frame(&mut home, &ctx, size, i as f64);
            atlas.apply(&out.textures_delta);
            if i == 2 {
                atlas.render(&ctx, out, size, &dir.join(format!("{name}.png")));
            }
        }
    }
    home.dispatch(Event::About).unwrap();
    render_to(&mut home, dir, "about");
    home.dispatch(Event::About).unwrap();
    home.dispatch(Event::History).unwrap();
    let mut activity = home;
    let mut empty = app();
    render_to(&mut empty, dir, "home-empty");
    empty.dispatch(Event::History).unwrap();
    render_to(&mut empty, dir, "empty");
    render_to(&mut activity, dir, "activity");
    let ctx = egui::Context::default();
    theme(&ctx);
    press(
        &mut activity,
        &ctx,
        vec2(720., 840.),
        &mut Atlas::default(),
        "Send",
        0.,
    );
    render_to(&mut activity, dir, "activity-detail");
    search_tests::render(activity, dir);
    export_tests::render(populated(), dir);
}

#[test]
fn activity_requires_an_unlocked_home_and_has_no_signing_path() {
    assert!(App::default().dispatch(Event::History).is_err());
    let mut home = app();
    for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut atlas = Atlas::default();
        press(&mut home, &ctx, size, &mut atlas, "Activity", 0.);
        assert!(matches!(home.screen, Screen::History(..)));
        for event in [
            Event::About,
            Event::Approve,
            Event::Paste,
            Event::LoadRequest,
            Event::Secure,
        ] {
            assert!(home.dispatch(event).is_err());
        }
        press(&mut home, &ctx, size, &mut atlas, "Back", 1.);
        assert!(matches!(home.screen, Screen::Ready(..)));
    }
    home.dispatch(Event::History).unwrap();
    home.dispatch(Event::Lock).unwrap();
    assert!(matches!(home.screen, Screen::Setup(_)));
    assert!(home.dispatch(Event::History).is_err());
}

fn contains(out: &egui::FullOutput, text: &str) -> bool {
    out.shapes
        .iter()
        .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.job.text.contains(text)))
}

#[test]
fn activity_details_filters_pause_and_confirmed_clear_work_at_minimum_width() {
    let mut activity = populated();
    let ctx = egui::Context::default();
    theme(&ctx);
    let size = vec2(440., 3200.);
    let mut atlas = Atlas::default();
    let mut time = 0.;
    let mut click = |label: &str| {
        press(&mut activity, &ctx, size, &mut atlas, label, time);
        time += 1.;
        let out = frame(&mut activity, &ctx, size, time - 0.2);
        atlas.apply(&out.textures_delta);
        let (content, viewport) = extent(&ctx);
        assert!(content.x <= viewport.width() + 1., "{label} {content:?}");
        out
    };
    let open = click("Send");
    assert!(contains(&open, "Max execution fee"));
    assert!(contains(&open, "Token contract"));
    assert!(contains(&open, "Signed transaction hash"));
    assert!(contains(&open, "Request fingerprint"));
    click("All statuses");
    let rejected = click("Rejected");
    assert!(contains(&rejected, "Token allowance"));
    assert!(!contains(&rejected, "125.5 USDC"));
    assert!(!contains(
        &click("Token allowance"),
        "Signed transaction hash"
    ));
    click("Rejected");
    let expired = click("Expired");
    assert!(contains(&expired, "Transaction bundle"));
    click("Expired");
    let approved = click("Approved");
    assert!(contains(&approved, "Private transaction") && !contains(&approved, "Token allowance"));
    let private = click("Private transaction");
    assert!(contains(&private, "Private amounts"));
    assert!(contains(&click("Pause"), "Resume"));
    assert!(contains(&click("Refresh"), "Resume"));
    assert!(contains(&click("Clear history"), "Confirm clear"));
    assert!(contains(&click("Cancel"), "Send"));
    click("Clear history");
    assert!(contains(&click("Confirm clear"), "Activity is paused"));
    assert!(contains(&click("Resume"), "No activity yet"));
    assert!(contains(&click("Refresh"), "No activity yet"));
}

#[test]
fn activity_closes_on_idle_or_hidden_window() {
    for hide in [true, false] {
        let mut home = app();
        home.dispatch(Event::History).unwrap();
        let mut input = egui::RawInput::default();
        if hide {
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .minimized = Some(true);
        } else {
            home.last = Instant::now() - IDLE;
        }
        let ctx = egui::Context::default();
        theme(&ctx);
        let _ = ctx.run(input, |ctx| home.draw_at(ctx, CLOCK));
        assert!(matches!(home.screen, Screen::Setup(_)));
    }
}
