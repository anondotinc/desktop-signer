use super::{
    search_tests::{Activity, SEARCH},
    *,
};

const ADDRESS: &str = "0x8E7B94f6";

pub(super) fn render(app: App, dir: &Path) {
    let mut ui = Activity::new(app, 720.);
    ui.search(ADDRESS);
    ui.click("Export");
    let panel = ui.click("JSON");
    assert_control_visible(&panel, "3 requests", 14.);
    assert!(contains(&panel, "Save JSON"));
    render_to(&mut ui.app, dir, "activity-export");
}

// Inspect the actual hit target without ever pressing Save or invoking the OS.
fn clickable(ui: &mut Activity, label: &str) -> bool {
    let page = ui.input(vec![]);
    assert_control_visible(&page, label, 14.);
    let center = page
        .shapes
        .iter()
        .find_map(|item| match &item.shape {
            egui::Shape::Text(t) if t.galley.text() == label => {
                Some(t.galley.rect.translate(t.pos.to_vec2()).center())
            }
            _ => None,
        })
        .unwrap();
    ui.input(vec![egui::Event::PointerMoved(center)]);
    let hits = ui
        .ctx
        .interaction_snapshot(|state| state.contains_pointer.clone());
    let enabled = hits
        .into_iter()
        .filter_map(|id| ui.ctx.read_response(id))
        .any(|r| r.enabled() && r.sense.senses_click() && r.interact_rect.contains(center));
    ui.input(vec![egui::Event::PointerGone]);
    enabled
}

#[test]
fn export_switches_format_and_scope_and_cancel_preserves_the_search() {
    let mut ui = Activity::new(populated(), 440.);
    let all = ui.click("Export");
    assert!(contains(&all, "unencrypted"));
    assert_control_visible(&all, "6 requests", 14.);
    assert!(!clickable(&mut ui, "Filtered results"));
    assert!(clickable(&mut ui, "Save CSV"));
    assert!(contains(&ui.click("Cancel"), SEARCH));

    // The same address appears in a payment, allowance and a bundle step.
    ui.search(ADDRESS);
    assert_control_visible(&ui.click("Export"), "3 requests", 14.);
    assert!(clickable(&mut ui, "Filtered results"));
    assert!(contains(&ui.click("JSON"), "Save JSON"));
    assert_control_visible(&ui.click("All activity"), "6 requests", 14.);
    assert_control_visible(&ui.click("Filtered results"), "3 requests", 14.);
    assert!(contains(&ui.click("CSV"), "Save CSV"));
    let restored = ui.click("Cancel");
    assert!(!contains(&restored, "Export activity"));
    assert!(contains(&restored, ADDRESS) && contains(&restored, "3 of 6 requests"));
    assert!(contains(&restored, "Token allowance") && !contains(&restored, "Private transaction"));
}

#[test]
fn empty_activity_has_no_export_and_zero_matches_never_default_to_all() {
    let mut home = app();
    home.dispatch(Event::History).unwrap();
    let mut ui = Activity::new(home, 680.);
    let empty = ui.input(vec![]);
    assert!(contains(&empty, "No activity yet") && !contains(&empty, "Export"));

    let Screen::History(wallet, _) = &ui.app.screen else {
        unreachable!()
    };
    Record::blocked(wallet, Route::File, CLOCK).save().unwrap();
    ui.click("Refresh");
    ui.search("absent-query");
    assert_control_visible(&ui.click("Export"), "0 requests", 14.);
    assert!(!clickable(&mut ui, "Filtered results"));
    assert!(!clickable(&mut ui, "Save CSV"));
    ui.click("JSON");
    assert!(!clickable(&mut ui, "Save JSON"));
    assert_control_visible(&ui.click("All activity"), "1 request", 14.);
    assert!(clickable(&mut ui, "Save JSON"));
    assert!(contains(&ui.click("Cancel"), "No matching requests"));
}

#[test]
fn export_panel_fits_each_width_and_closes_on_lock_or_minimize() {
    for hide in [false, true] {
        let mut home = app();
        let Screen::Ready(wallet, _) = &home.screen else {
            unreachable!()
        };
        Record::blocked(wallet, Route::File, CLOCK).save().unwrap();
        home.dispatch(Event::History).unwrap();
        let mut ui = Activity::new(home, 440.);
        ui.size.y = 500.;
        ui.click("Export");
        for width in [440., 680., 1280.] {
            ui.size = vec2(width, 1600.);
            ui.input(vec![]);
            let panel = ui.input(vec![]);
            for label in [
                "Export activity",
                "CSV",
                "JSON",
                "All activity",
                "Filtered results",
                "Cancel",
                "Save CSV",
            ] {
                assert_control_visible(&panel, label, 14.);
            }
        }
        if hide {
            let mut input = egui::RawInput::default();
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .minimized = Some(true);
            let _ = ui.ctx.run(input, |ctx| ui.app.draw_at(ctx, CLOCK));
        } else {
            ui.click("Lock");
        }
        assert!(matches!(ui.app.screen, Screen::Setup(_)));
    }
}
