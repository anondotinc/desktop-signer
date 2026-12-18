use super::*;
use crate::screens::{sample, CLOCK};

impl App {
    fn save_activity_with(
        &mut self,
        clock: u64,
        choose: impl FnOnce(Format) -> Option<PathBuf>,
    ) -> Result<()> {
        self.begin_activity_save(clock, |format| std::future::ready(choose(format)))?;
        self.poll_activity_save(&egui::Context::default());
        Ok(())
    }
}

fn activity() -> App {
    let mut app = sample("send");
    let Screen::Review(wallet, review, _) = app.screen else {
        panic!()
    };
    storage::update(wallet.history_key(), |log| {
        for n in 0..12 {
            let outcome = if n % 6 == 0 {
                Outcome::Rejected
            } else {
                Outcome::Approved
            };
            log.append(Entry::reviewed(
                &review,
                Route::File,
                outcome,
                CLOCK - 12 + n,
            ));
        }
        log.paused = true;
    })
    .unwrap();
    app.screen = Screen::Ready(wallet, None);
    app.dispatch(Event::History).unwrap();
    app
}

fn panel(app: &mut App, format: Format, filtered: bool) -> &mut View {
    let Screen::History(_, view) = &mut app.screen else {
        panic!()
    };
    view.export = Some(export_ui::Options { format, filtered });
    view.filters.query = "Send".into();
    view.filters.status = Some(Outcome::Approved);
    view.filters.date = search::Period::Today;
    view.page = 1;
    view
}

#[test]
fn export_uses_all_matching_pages_and_preserves_the_paused_snapshot() {
    let mut app = activity();
    let dir = tempfile::tempdir().unwrap();
    let Screen::History(w, _) = &app.screen else {
        panic!()
    };
    let key = *w.history_key();
    let original = storage::load(&key).unwrap();
    for (format, filtered) in [
        (Format::Csv, true),
        (Format::Json, true),
        (Format::Csv, false),
        (Format::Json, false),
    ] {
        panel(&mut app, format, filtered);
        let path = dir
            .path()
            .join(if filtered { "selected" } else { "everything" });
        app.save_activity_with(CLOCK, |f| {
            assert_eq!(f, format);
            Some(path.clone())
        })
        .unwrap();
        let count = if filtered { 10 } else { 12 };
        let target = path.with_extension(format.extension());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(target.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        let bytes = std::fs::read_to_string(target).unwrap();
        assert_eq!(bytes.contains("Rejected"), !filtered);
        if format == Format::Csv {
            assert_eq!(bytes.lines().count(), count + 1);
        } else {
            let rows: Vec<serde_json::Value> = serde_json::from_str(&bytes).unwrap();
            assert_eq!(rows.len(), count);
            assert_eq!(rows[0]["amount"], "125.5 USDC");
            assert_eq!(rows[0]["timestamp_utc"], "2027-01-15T07:59:59Z");
            assert!(rows
                .windows(2)
                .all(|w| w[0]["timestamp_utc"].as_str() > w[1]["timestamp_utc"].as_str()));
        }
        let Screen::History(_, view) = &app.screen else {
            panic!()
        };
        assert!(
            matches!(&view.feedback, Some((Tone::Positive, text)) if text.contains(&count.to_string()))
        );
        assert!(view.export.is_none());
        assert_eq!(view.page, 1);
        assert_eq!(view.filters.query, "Send");
        assert!(storage::load(&key).unwrap() == original);
    }
}

#[test]
fn export_refuses_overwrite_wrong_extension_and_stale_snapshot() {
    let mut app = activity();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.csv");
    std::fs::write(&file, "original").unwrap();
    panel(&mut app, Format::Csv, false);
    app.save_activity_with(CLOCK, |_| None).unwrap();
    app.save_activity_with(CLOCK, |_| Some(file.clone()))
        .unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "original");
    let wrong = dir.path().join("test.json");
    app.save_activity_with(CLOCK, |_| Some(wrong.clone()))
        .unwrap();
    assert!(!wrong.exists());
    let Screen::History(w, view) = &app.screen else {
        panic!()
    };
    assert!(view.export.is_some());
    let key = *w.history_key();
    let path = dir.path().join("changed.CSV");
    app.save_activity_with(CLOCK, |_| {
        storage::update(&key, |log| log.entries.clear()).unwrap();
        Some(path.clone())
    })
    .unwrap();
    assert!(!path.exists());
    let Screen::History(_, view) = &app.screen else {
        panic!()
    };
    assert!(matches!(&view.feedback, Some((Tone::Problem, text)) if text.contains("Refresh")));
}

#[test]
fn export_requires_unlocked_activity_a_visible_form_valid_selection_and_fresh_session() {
    let mut locked = App::default();
    assert!(locked.dispatch(Event::SaveActivity(CLOCK)).is_err());
    let mut app = activity();
    assert!(app.dispatch(Event::SaveActivity(CLOCK)).is_err());
    let view = panel(&mut app, Format::Csv, true);
    view.filters.query = "no match".into();
    assert!(app.save_activity_with(CLOCK, |_| panic!()).is_err());
    let view = panel(&mut app, Format::Json, true);
    view.filters.date = search::Period::Custom;
    view.filters.from = "invalid".into();
    assert!(app.save_activity_with(CLOCK, |_| panic!()).is_err());
    panel(&mut app, Format::Csv, false);
    app.last = Instant::now() - IDLE;
    app.save_activity_with(CLOCK, |_| panic!()).unwrap();
    assert!(matches!(app.screen, Screen::Setup(_)));
}

#[test]
fn native_dialog_result_is_discarded_on_timeout_minimize_and_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("late.csv");
    for exit in ["idle", "minimize", "back", "lock"] {
        let mut app = activity();
        panel(&mut app, Format::Csv, true);
        let (tx, rx) = std::sync::mpsc::channel();
        app.begin_activity_save(CLOCK, |_| {
            std::future::poll_fn(move |_| rx.try_recv().map_or(Poll::Pending, Poll::Ready))
        })
        .unwrap();
        let ctx = egui::Context::default();
        theme(&ctx);
        let _ = ctx.run(Default::default(), |ctx| app.draw_at(ctx, CLOCK));
        let mut input = egui::RawInput::default();
        tx.send(Some(path.clone())).unwrap();
        match exit {
            "idle" => app.last = Instant::now() - IDLE,
            "minimize" => {
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .minimized = Some(true)
            }
            "back" => app.dispatch(Event::Back).unwrap(),
            _ => app.dispatch(Event::Lock).unwrap(),
        }
        let _ = ctx.run(input, |ctx| app.draw_at(ctx, CLOCK));
        assert!(!matches!(app.screen, Screen::History(..)));
        assert!(!path.exists());
    }
}

#[test]
fn failed_write_does_not_leave_a_plaintext_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partial.csv");
    assert!(save_new(&path, |file| {
        file.write_all(b"partial")?;
        Err(std::io::Error::other("simulated storage failure"))
    })
    .is_err());
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    #[cfg(unix)]
    {
        let other = dir.path().join("target");
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(save_new(&path, |file| file.write_all(b"test")).is_err());
        assert!(path.is_symlink() && !other.exists());
    }
}
