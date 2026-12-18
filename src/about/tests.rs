use super::Topic;
use crate::{egui, screens, theme, App, Event, Mode, Screen, Tone, IDLE};
use std::time::Instant;

fn assert_locked(app: &App) {
    assert!(app.about.is_none());
    assert!(
        matches!(&app.screen, Screen::Setup(s) if s.mode == Mode::Open && s.password.is_empty())
    );
}

#[test]
fn about_on_unlock_preserves_the_selected_file_and_notice_but_drops_typed_input() {
    let mut app = App {
        path: Some("Sample.anonvault".into()),
        note: Some(("Sample unlock notice", Tone::Problem)),
        ..App::default()
    };
    let Screen::Setup(s) = &mut app.screen else {
        unreachable!()
    };
    s.password.push_str("placeholder");
    let note = app.note;
    let path = app.path.clone();
    app.dispatch(Event::About).unwrap();
    assert!(app.about.is_some());
    assert!(matches!(&app.screen, Screen::Setup(s) if s.password.is_empty()));
    app.dispatch(Event::About).unwrap();
    assert_locked(&app);
    assert_eq!(app.path, path);
    assert_eq!(app.note, note);
}

#[test]
fn about_on_home_returns_to_the_same_wallet_and_honors_lock() {
    let (mut app, _) = screens::client_request("send", None);
    let Screen::Ready(wallet, _) = &app.screen else {
        unreachable!()
    };
    let address = wallet.display_address();
    let note = Some(("Sample save notice", Tone::Positive));
    app.note = note;
    app.dispatch(Event::About).unwrap();
    assert!(matches!(&app.about, Some(Topic::Overview)));
    app.dispatch(Event::Topic(Topic::AirGap)).unwrap();
    assert!(matches!(&app.about, Some(Topic::AirGap)));
    app.dispatch(Event::Topic(Topic::Audit)).unwrap();
    assert!(matches!(&app.about, Some(Topic::Audit)));
    assert_eq!(app.idle_limit(), IDLE);
    assert!(app.dispatch(Event::Paste).is_err());
    app.dispatch(Event::About).unwrap();
    assert!(app.about.is_none());
    assert!(matches!(&app.screen, Screen::Ready(w, _) if w.display_address() == address));
    assert_eq!(app.note, note);

    app.dispatch(Event::About).unwrap();
    assert!(matches!(&app.about, Some(Topic::Overview)));
    app.dispatch(Event::Lock).unwrap();
    assert_locked(&app);
}

#[test]
fn escape_minimize_and_inactivity_close_about_and_lock_the_wallet() {
    enum Trigger {
        Escape,
        Minimize,
        Idle,
    }
    for trigger in [Trigger::Escape, Trigger::Minimize, Trigger::Idle] {
        let (mut app, _) = screens::client_request("send", None);
        app.dispatch(Event::About).unwrap();
        app.dispatch(Event::Topic(Topic::Audit)).unwrap();
        assert!(app.about.is_some());
        let mut input = egui::RawInput::default();
        match trigger {
            Trigger::Escape => input.events.push(egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }),
            Trigger::Minimize => {
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .minimized = Some(true)
            }
            Trigger::Idle => app.last = Instant::now() - IDLE,
        }
        let ctx = egui::Context::default();
        theme(&ctx);
        let _ = ctx.run(input, |ctx| app.draw_at(ctx, screens::CLOCK));
        assert_locked(&app);
    }
}

#[test]
fn about_cannot_interrupt_setup_or_a_request_review() {
    let mut setup = App::default();
    setup.dispatch(Event::Mode(Mode::Key)).unwrap();
    assert!(setup.dispatch(Event::About).is_err());
    assert!(setup.about.is_none());
    assert!(matches!(&setup.screen, Screen::Setup(s) if s.mode == Mode::Key));

    let (mut app, request) = screens::client_request("send", None);
    app.load_request(&request, screens::CLOCK);
    assert!(matches!(app.screen, Screen::Review(..)));
    assert!(app.dispatch(Event::About).is_err());
    let _ = app.dispatch(Event::Topic(Topic::Audit));
    assert!(app.about.is_none());
    assert!(matches!(app.screen, Screen::Review(..)));
}
