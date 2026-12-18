use super::*;

impl View {
    pub(crate) fn example() -> Self {
        Self {
            open: true,
            automatic: true,
            release: Some(Release {
                version: "0.1.1".into(),
                published: "2026-12-18".into(),
                commit: "49".repeat(20),
                notes: vec![
                    "Example release for this walkthrough.".into(),
                    "See changes before downloading the new version.".into(),
                    "Verify the downloaded archive on your offline computer.".into(),
                ],
                sha256: "e6729d5a".repeat(8),
                size: 15_766_277,
                url: "https://example.invalid/synthetic.zip".into(),
            }),
            ..Self::default()
        }
    }
}

fn updates(action: Action) -> Event {
    Event::Updates(action)
}

fn pending(open: bool, result: Option<Feed>, cancellable: bool) -> App {
    App {
        updates: View {
            open,
            automatic: true,
            check: Some(Pending::Simulated {
                result,
                cancellable,
            }),
            ..View::default()
        },
        ..App::default()
    }
}

#[test]
#[ignore = "render synthetic update screens without any network requests"]
fn render_update_states() {
    let dir = std::path::Path::new("target/updates");
    std::fs::create_dir_all(dir).unwrap();
    let mut app = App::default();
    app.dispatch(updates(Action::Open)).unwrap();
    screens::render_to(&mut app, dir, "installed");
    app.dispatch(updates(Action::Automatic(false))).unwrap();
    screens::render_to(&mut app, dir, "weekly-off");
    app.dispatch(updates(Action::Automatic(true))).unwrap();
    app = pending(true, None, true);
    screens::render_to(&mut app, dir, "checking");
    app = pending(true, Some(Ok(None)), true);
    screens::render_to(&mut app, dir, "current");
    app = pending(true, Some(Err("Couldn’t reach the update server.")), true);
    screens::render_to(&mut app, dir, "offline");
    app.updates = View::example();
    screens::render_to(&mut app, dir, "available");
    app.updates.from_file = true;
    app.updates.archive = Some(Ok(()));
    screens::render_to(&mut app, dir, "verified");
    app.dispatch(updates(Action::Back)).unwrap();
    screens::render_to(&mut app, dir, "prompt");
}

#[test]
fn weekly_checks_default_on_and_can_be_disabled_without_losing_manual_checks() {
    assert!(installed().is_some());
    let mut app = App {
        updates: View::startup(),
        ..App::default()
    };
    assert!(app.updates.automatic && !app.updates.checking());
    assert!(app.dispatch(updates(Action::Automatic(false))).is_err());
    app.dispatch(updates(Action::Open)).unwrap();
    app.dispatch(updates(Action::Automatic(false))).unwrap();
    assert!(!app.updates.automatic && !View::startup().automatic);
    app.dispatch(updates(Action::Check)).unwrap();
    assert!(app.updates.checking());
    app.dispatch(updates(Action::Cancel)).unwrap();
    assert!(!app.updates.checking() && !View::startup().automatic);
    app.dispatch(updates(Action::Automatic(true))).unwrap();
    assert!(app.updates.automatic && View::startup().automatic);
    assert!(!app.updates.checking());
}

#[test]
fn weekly_failures_stay_quiet_and_manual_failures_preserve_verified_results() {
    let ctx = egui::Context::default();
    let mut app = pending(false, Some(Err("Unavailable")), true);
    assert!(!app.updates.poll(&ctx));
    assert!(app.updates.status.is_none() && app.note.is_none());
    assert!(app.updates.available().is_none());
    app.updates = View::example();
    let verified = app.updates.release.clone();
    for from_file in [false, true] {
        app.updates.receive(Err("Bad signature"), from_file);
        assert_eq!(app.updates.status, Some(Err("Bad signature")));
        assert_eq!(app.updates.release, verified);
        app.updates.receive(Ok(None), from_file);
        assert!(matches!(app.updates.status, Some(Err(_))));
        assert_eq!(app.updates.release, verified);
    }
}

#[test]
fn import_does_not_postpone_the_next_weekly_check() {
    let mut view = View::startup();
    assert!(schedule::due(now()));
    view.receive(Ok(None), true);
    assert!(schedule::due(now()));
    assert!(schedule::attempt(now(), false).unwrap());
    view.receive(Ok(None), false);
    assert!(schedule::enabled());
    assert!(!schedule::due(now()));
}

#[test]
fn viewing_updates_drops_typed_input_and_blocks_setup_and_signing() {
    let mut app = App {
        path: Some("Sample.anonvault".into()),
        note: Some(("Sample hint", Tone::Neutral)),
        ..App::default()
    };
    let Screen::Setup(s) = &mut app.screen else {
        unreachable!()
    };
    s.password.push_str("example only");
    s.repeat.push_str("example only");
    s.current.push_str("example only");
    s.save_copy = true;
    app.dispatch(updates(Action::Open)).unwrap();
    assert!(matches!(&app.screen,Screen::Setup(s) if s.is_blank()));
    assert!(app.updates.open && !app.updates.checking());
    for event in [
        Event::Open,
        Event::Next,
        Event::Mode(Mode::Create),
        Event::About,
        Event::Approve,
    ] {
        assert!(app.dispatch(event).is_err());
        assert!(app.updates.open);
    }
    app.dispatch(updates(Action::Back)).unwrap();
    assert!(!app.updates.open);
    assert!(app.path.is_some() && app.note.is_some());
}

#[test]
fn update_actions_require_a_locked_vault_and_cannot_interrupt_an_open_request() {
    let (mut app, request) = screens::client_request("send", None);
    app.dispatch(Event::About).unwrap();
    for action in [
        Action::Open,
        Action::Check,
        Action::Import,
        Action::Verify,
        Action::Automatic(true),
    ] {
        assert!(app.dispatch(updates(action)).is_err());
        assert!(!app.updates.open && !app.updates.checking());
    }
    app.dispatch(updates(Action::LockAndOpen)).unwrap();
    assert!(app.updates.open);
    assert!(matches!(app.screen, Screen::Setup(_)));
    assert!(app.about.is_none());
    app.dispatch(updates(Action::Back)).unwrap();
    app.dispatch(Event::Mode(Mode::Create)).unwrap();
    assert!(app.dispatch(updates(Action::Open)).is_err());
    let (mut review, _) = screens::client_request("send", None);
    review.load_request(&request, screens::CLOCK);
    assert!(matches!(review.screen, Screen::Review(..)));
    for action in [Action::Open, Action::Check, Action::LockAndOpen] {
        assert!(review.dispatch(updates(action)).is_err());
        assert!(matches!(review.screen, Screen::Review(..)));
        assert!(!review.updates.checking());
    }
}

fn draw(app: &mut App, ctx: &egui::Context, time: f64, focused: bool, minimized: bool) {
    let mut input = egui::RawInput {
        focused,
        time: Some(time),
        ..Default::default()
    };
    input
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .minimized = Some(minimized);
    let _ = ctx.run(input, |ctx| app.draw_at(ctx, screens::CLOCK));
}

#[test]
fn weekly_check_waits_for_a_quiet_focused_unlock_screen_and_stops_on_focus_loss() {
    let ctx = egui::Context::default();
    theme(&ctx);
    let mut app = App {
        updates: View::startup(),
        ..App::default()
    };
    for (time, focused, minimized) in [
        (0., true, false),
        (4., true, false),
        (6., true, true),
        (35., false, false),
        (70., true, false),
        (74.9, true, false),
    ] {
        draw(&mut app, &ctx, time, focused, minimized);
        assert!(!app.updates.checking());
    }
    draw(&mut app, &ctx, 75., true, false);
    assert!(app.updates.checking());
    assert!(!schedule::due(now()));
    draw(&mut app, &ctx, 76., false, false);
    assert!(!app.updates.checking() && app.note.is_none());
    // Restarting and waiting five more seconds must respect the attempt.
    app.updates = View::startup();
    draw(&mut app, &ctx, 77., true, false);
    draw(&mut app, &ctx, 83., true, false);
    assert!(!app.updates.checking());
}

#[test]
fn due_check_waits_for_lock_and_rechecks_the_preference_just_before_starting() {
    let ctx = egui::Context::default();
    theme(&ctx);
    let (mut app, _) = screens::client_request("send", None);
    app.updates = View::startup();
    draw(&mut app, &ctx, 0., true, false);
    draw(&mut app, &ctx, 6., true, false);
    assert!(schedule::due(now()) && !app.updates.checking());
    app.dispatch(Event::Lock).unwrap();
    draw(&mut app, &ctx, 8., true, false);
    // A second window turned the weekly preference off.
    schedule::set_enabled(false).unwrap();
    draw(&mut app, &ctx, 14., true, false);
    assert!(!app.updates.checking());
    schedule::set_enabled(true).unwrap();
    app.dispatch(Event::Mode(Mode::Create)).unwrap();
    draw(&mut app, &ctx, 18., true, false);
    draw(&mut app, &ctx, 24., true, false);
    assert!(schedule::due(now()) && !app.updates.checking());
    app.dispatch(Event::Lock).unwrap();
    draw(&mut app, &ctx, 25., true, false);
    draw(&mut app, &ctx, 31., true, false);
    assert!(app.updates.checking());
}

#[test]
fn a_weekly_check_never_steals_focus_or_runs_through_credential_entry() {
    for typing in [true, false] {
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut app = pending(false, None, true);
        app.path = Some("Example.anonvault".into());
        let frame = |app: &mut App, events| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(680., 780.),
                )),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| app.draw_at(ctx, screens::CLOCK))
        };
        let _ = frame(&mut app, vec![]);
        let out = frame(&mut app, vec![]);
        let focused = ctx.memory(|m| m.focused()).expect("password field focused");
        assert!(out
            .shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.job.text == "Checking")));
        assert!(!out
            .shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.job.text == "Offline")));
        if let Some(Pending::Simulated { result, .. }) = &mut app.updates.check {
            *result = Some(Ok(View::example().release));
        }
        let events = if typing {
            vec![egui::Event::Text("example".into())]
        } else {
            vec![]
        };
        let _ = frame(&mut app, events);
        assert!(!app.updates.checking() && !app.updates.open);
        assert_eq!(app.updates.available().is_none(), typing);
        assert_eq!(ctx.memory(|m| m.focused()), Some(focused));
    }
}

#[test]
fn weekly_check_stops_before_setup_and_stays_guarded_on_cancel_failure() {
    let mut app = pending(false, None, true);
    app.dispatch(Event::Mode(Mode::Phrase)).unwrap();
    assert!(!app.updates.checking());
    assert!(matches!(app.screen, Screen::Setup(s) if s.mode==Mode::Phrase));
    let mut app = pending(false, None, false);
    for action in [Event::Open, Event::Mode(Mode::Create), Event::About] {
        assert!(app.dispatch(action).is_err());
        assert!(app.updates.checking());
        assert!(matches!(&app.screen,Screen::Setup(s) if s.is_blank()));
    }
    app.dispatch(Event::Lock).unwrap();
    assert!(app.updates.open && app.updates.checking());
}

#[test]
fn a_stuck_helper_blocks_the_credential_field_before_text_is_delivered() {
    let ctx = egui::Context::default();
    theme(&ctx);
    let mut app = pending(false, None, false);
    app.path = Some("Example.anonvault".into());
    draw(&mut app, &ctx, 0., true, false);
    let input = egui::RawInput {
        events: vec![egui::Event::Text("example".into())],
        ..Default::default()
    };
    let _ = ctx.run(input, |ctx| app.draw_at(ctx, screens::CLOCK));
    assert!(app.updates.open && app.updates.checking());
    assert!(matches!(&app.screen, Screen::Setup(s) if s.is_blank()));
}

#[test]
fn back_escape_and_minimizing_stop_the_check_and_clear_transient_results() {
    for trigger in 0..3 {
        let mut app = pending(true, None, true);
        if trigger == 0 {
            app.dispatch(updates(Action::Back)).unwrap();
        } else {
            let ctx = egui::Context::default();
            theme(&ctx);
            let mut input = egui::RawInput::default();
            if trigger == 1 {
                input.events.push(egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                });
            } else {
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .minimized = Some(true);
            }
            let _ = ctx.run(input, |ctx| app.draw_at(ctx, screens::CLOCK));
        }
        assert!(!app.updates.checking() && !app.updates.open);
        assert!(matches!(&app.screen,Screen::Setup(s) if s.is_blank()));
    }
}

#[test]
fn only_a_new_verified_version_can_offer_a_download_or_archive_check() {
    let ctx = egui::Context::default();
    for result in [Err("Invalid update"), Ok(None)] {
        let mut app = pending(true, Some(result), true);
        assert!(app.updates.poll(&ctx));
        assert!(app
            .dispatch(updates(Action::Download(ctx.clone())))
            .is_err());
        assert!(app.dispatch(updates(Action::Verify)).is_err());
        assert!(app.updates.available().is_none());
    }
    let mut app = pending(false, Some(Ok(View::example().release)), true);
    assert!(!app.updates.poll(&ctx));
    assert!(app.updates.available().is_some());
    assert!(app
        .dispatch(updates(Action::Download(ctx.clone())))
        .is_err());
    app.dispatch(updates(Action::Open)).unwrap();
    let out = ctx.run(Default::default(), |ctx| {
        app.dispatch(updates(Action::Download(ctx.clone())))
            .unwrap();
    });
    assert!(out.platform_output.commands.iter().any(|cmd| matches!(cmd,egui::OutputCommand::OpenUrl(url) if url.new_tab && url.url=="https://example.invalid/synthetic.zip")));
}
