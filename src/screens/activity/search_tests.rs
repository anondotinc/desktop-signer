use super::*;

pub(super) const SEARCH: &str = "Search address, hash or date";

// Keep one egui context across edits and navigation, including its undo state.
pub(super) struct Activity {
    pub(super) app: App,
    pub(super) ctx: egui::Context,
    pub(super) size: Vec2,
    atlas: Atlas,
    time: f64,
}

impl Activity {
    pub(super) fn new(app: App, width: f32) -> Self {
        let ctx = egui::Context::default();
        theme(&ctx);
        Self {
            app,
            ctx,
            size: vec2(width, 2600.),
            atlas: Atlas::default(),
            time: 0.,
        }
    }

    pub(super) fn input(&mut self, events: Vec<egui::Event>) -> egui::FullOutput {
        self.time += 1.;
        let out = frame_with(&mut self.app, &self.ctx, self.size, self.time, events);
        self.atlas.apply(&out.textures_delta);
        let (content, view) = extent(&self.ctx);
        assert!(
            content.x <= view.width() + 1.,
            "{:?}: {content:?}",
            self.size
        );
        out
    }

    pub(super) fn click(&mut self, label: &str) -> egui::FullOutput {
        press(
            &mut self.app,
            &self.ctx,
            self.size,
            &mut self.atlas,
            label,
            self.time,
        );
        self.input(vec![])
    }

    pub(super) fn search(&mut self, text: &str) -> egui::FullOutput {
        self.click(SEARCH);
        self.input(vec![egui::Event::Text(text.to_owned())]);
        self.input(vec![])
    }
}

#[test]
fn address_and_signed_hash_search_combine_with_status_at_minimum_width() {
    let mut ui = Activity::new(populated(), 440.);
    let details = ui.click("Send");
    let hash = details
        .shapes
        .iter()
        .find_map(|s| {
            let egui::Shape::Text(t) = &s.shape else {
                return None;
            };
            let value = t.galley.text();
            (value.starts_with("0x") && value.len() == 66).then_some(value)
        })
        .expect("full signed transaction hash");

    // This middle portion is absent from both abbreviated row previews.
    let address = ui.search(&TO[8..28].to_ascii_uppercase());
    assert!(
        contains(&address, "Matched · Recipient address")
            && contains(&address, "Matched · Spender")
    );
    assert!(contains(&address, "Send") && contains(&address, "Token allowance"));
    assert!(
        !contains(&address, "Private transaction") && !contains(&address, "Request fingerprint")
    );
    ui.click("All statuses");
    let narrowed = ui.click("Rejected");
    assert!(contains(&narrowed, "Token allowance") && !contains(&narrowed, "Send"));
    assert!(contains(&ui.click("Refresh"), "Token allowance"));

    for query in [hash.to_owned(), hash[2..].to_ascii_uppercase()] {
        ui.click("Reset");
        let signed = ui.search(&query);
        assert!(contains(&signed, "Matched · Signed transaction hash"));
        assert!(contains(&signed, "125.5 USDC") && !contains(&signed, "Token allowance"));
    }
    ui.click("Reset");
    let Screen::Review(_, review, _) = sample("payment").screen else {
        panic!()
    };
    let groups = review
        .request_hash()
        .as_bytes()
        .chunks(8)
        .map(|g| std::str::from_utf8(g).unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    let private = ui.search(&groups);
    assert!(
        contains(&private, "Matched · Request fingerprint")
            && contains(&private, "Private transaction")
    );
    assert!(!contains(&private, "USDC"));
    ui.click("All statuses");
    assert!(contains(&ui.click("Rejected"), "No matching requests"));
    let reset = ui.click("Reset");
    for label in [
        SEARCH,
        "All statuses",
        "Any date",
        "Send",
        "Token allowance",
    ] {
        assert!(contains(&reset, label), "{label}");
    }
}

#[test]
fn search_covers_every_page_and_dates_use_the_signer_clock() {
    let mut home = sample("send");
    let Screen::Review(w, r, _) = home.screen else {
        panic!()
    };
    let old = CLOCK - 9 * 86_400;
    Record::review(&w, &r, Route::File, Decision::Rejected, old)
        .save()
        .unwrap();
    for age in (0..8).rev() {
        Record::blocked(&w, Route::Paste, CLOCK - age)
            .save()
            .unwrap();
    }
    home.screen = Screen::Ready(w, None);
    home.dispatch(Event::History).unwrap();
    let mut ui = Activity::new(home, 680.);
    assert!(contains(&ui.click("Older"), "Send"));
    let date = ::time::OffsetDateTime::from_unix_timestamp(old as i64)
        .unwrap()
        .date()
        .to_string();
    for query in ["sEnD", "rEjEcTeD", &date] {
        let found = ui.search(query);
        assert!(contains(&found, "125.5 USDC") && !contains(&found, "Older"));
        assert!(contains(&ui.click("Reset"), "Blocked request"));
    }
    ui.click("Any date");
    let today = ui.click("Today");
    assert!(contains(&today, "Blocked request") && !contains(&today, "Older"));
    assert!(contains(&ui.search("send"), "No matching requests"));
    ui.click("Today");
    assert!(contains(&ui.click("Last 30 days"), "125.5 USDC"));
}

#[test]
fn undo_cannot_restore_an_activity_query_after_back_or_lock() {
    let ready = || {
        let app = app();
        let Screen::Ready(w, _) = &app.screen else {
            panic!()
        };
        Record::blocked(w, Route::File, CLOCK).save().unwrap();
        app
    };
    let mut ui = Activity::new(ready(), 1280.);
    for exit in ["Back", "Lock"] {
        ui.click("Activity");
        assert!(contains(
            &ui.search("previous-query"),
            "No matching requests"
        ));
        ui.click(exit);
        if exit == "Lock" {
            assert!(matches!(ui.app.screen, Screen::Setup(_)));
            ui.app.screen = ready().screen; // Fresh synthetic vault in the same window.
        }
        ui.click("Activity");
        ui.click(SEARCH);
        let undo = |pressed| egui::Event::Key {
            key: egui::Key::Z,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        };
        let after = ui.input(vec![undo(true), undo(false)]);
        assert!(!contains(&after, "previous-query") && contains(&after, SEARCH));
        assert!(contains(&after, "Blocked request"));
        ui.click("Back");
    }
}

pub(super) fn render(app: App, dir: &Path) {
    let mut ui = Activity::new(app, 720.);
    ui.search("0x8E7B94f6");
    ui.click("All statuses");
    ui.click("Approved");
    ui.click("Any date");
    let filtered = ui.click("Today");
    assert!(contains(&filtered, "1 of 6 requests") && contains(&filtered, "125.5 USDC"));
    render_to(&mut ui.app, dir, "activity-search");
}

#[test]
fn custom_range_is_inclusive_and_reset_never_deletes_hidden_entries() {
    let mut ui = Activity::new(populated(), 440.);
    ui.click("Any date");
    ui.click("Custom range");
    ui.click("YYYY-MM-DD");
    let from = ui.input(vec![egui::Event::Paste("2027-01-15".into())]);
    assert!(contains(&from, "3 of 6 requests"));
    ui.click("YYYY-MM-DD");
    let invalid = ui.input(vec![egui::Event::Text("2027-01-14".into())]);
    assert!(contains(&invalid, "From must be on or before Through."));
    assert!(!contains(&invalid, "125.5 USDC"));
    let reset = ui.click("Reset");
    assert!(contains(&reset, "Share account") && contains(&reset, "6 saved"));

    ui.click("Any date");
    ui.click("Custom range");
    for _ in 0..2 {
        ui.click("YYYY-MM-DD");
        ui.input(vec![egui::Event::Text("2027-01-14".into())]);
    }
    let day = ui.input(vec![]);
    assert!(contains(&day, "2 of 6 requests") && contains(&day, "Message"));
    assert!(contains(&day, "Transaction bundle") && !contains(&day, "Send"));
    let confirm = ui.click("Clear history");
    assert!(contains(&confirm, "includes hidden requests"));
    assert!(contains(&ui.click("Cancel"), "2 of 6 requests"));
    assert!(contains(&ui.click("Reset"), "6 saved"));
}

#[test]
fn search_shortcut_selects_the_query_and_the_small_window_can_reach_every_option() {
    let mut ui = Activity::new(populated(), 440.);
    ui.size.y = 500.;
    let menu = ui.click("All statuses");
    for label in [
        "Approved",
        "Rejected",
        "Cancelled",
        "Expired",
        "Failed",
        "Blocked",
    ] {
        assert_control_visible(&menu, label, 14.);
    }
    ui.click("Blocked");
    let dates = ui.click("Any date");
    for label in ["Today", "Last 7 days", "Last 30 days", "Custom range"] {
        assert_control_visible(&dates, label, 14.);
    }
    ui.click("Today");
    ui.search("no such request");
    // The × shares the search field's border. Verify the pointer reaches
    // the button, and that clearing text leaves both selected filters on.
    let input = ui.ctx.memory(|m| m.focused()).unwrap();
    let pos = ui
        .ctx
        .read_response(input.with("clear"))
        .unwrap()
        .rect
        .center();
    let button = |pressed| egui::Event::PointerButton {
        pos,
        pressed,
        button: egui::PointerButton::Primary,
        modifiers: Default::default(),
    };
    ui.input(vec![
        egui::Event::PointerMoved(pos),
        button(true),
        button(false),
    ]);
    let clear = ui.input(vec![]);
    for text in [SEARCH, "Today", "Blocked", "0 of 6 requests"] {
        assert!(contains(&clear, text), "{text}");
    }
    ui.click("Reset");
    ui.search("replace me");
    let key = |pressed| egui::Event::Key {
        key: egui::Key::F,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: egui::Modifiers::COMMAND,
    };
    ui.input(vec![key(true), key(false)]);
    let replaced = ui.input(vec![egui::Event::Paste("Expired".into())]);
    assert!(contains(&replaced, "1 of 6 requests"));
    assert!(!contains(&replaced, "replace me"));
}

#[test]
fn activity_search_and_selectors_align_at_all_window_sizes() {
    let mut ui = Activity::new(populated(), 440.);
    for size in [
        vec2(440., 500.),
        vec2(668., 780.),
        vec2(680., 780.),
        vec2(1280., 800.),
    ] {
        ui.size = size;
        for scale in [1., 1.5, 2.] {
            ui.ctx.set_pixels_per_point(scale);
            ui.input(vec![]);
            ui.input(vec![]);
            let page = ui.input(vec![]);
            let center = |label| {
                assert_control_visible(&page, label, 16.);
                page.shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        egui::Shape::Text(t) if t.galley.text() == label => {
                            Some(t.galley.rect.translate(t.pos.to_vec2()).center().y)
                        }
                        _ => None,
                    })
                    .unwrap()
            };
            let status = center("All statuses");
            assert!((status - center("Any date")).abs() < 1.);
            let search = center(SEARCH);
            if size.x < 668. {
                assert!(search + ui::CONTROL <= status);
            } else {
                assert!(
                    (status - search).abs() < 3.,
                    "{size:?} {scale} / {status} vs {search}"
                );
            }
        }
    }
}
