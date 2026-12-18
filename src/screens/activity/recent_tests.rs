use super::*;

const ROWS: [&str; 3] = ["Send", "Token allowance", "Private transaction"];

// Use the native controls and let the entire scroll area paint, including
// the last row and any expanded detail at the minimum window width.
fn clicks(app: &mut App, width: f32) -> impl FnMut(&str) -> egui::FullOutput + '_ {
    let ctx = egui::Context::default();
    theme(&ctx);
    let size = vec2(width, 3200.);
    let mut atlas = Atlas::default();
    let mut time = 0.;
    move |label| {
        press(app, &ctx, size, &mut atlas, label, time);
        time += 1.;
        let out = frame(app, &ctx, size, time - 0.2);
        atlas.apply(&out.textures_delta);
        let (content, view) = extent(&ctx);
        assert!(content.x <= view.width() + 1., "{label}: {content:?}");
        out
    }
}

fn occurrences(out: &egui::FullOutput, label: &str) -> usize {
    out.shapes
        .iter()
        .filter(|shape| matches!(&shape.shape, egui::Shape::Text(t) if t.galley.text() == label))
        .count()
}

fn check_widget(out: &egui::FullOutput) {
    assert_eq!(occurrences(out, "SIGNED"), 2);
    assert_eq!(occurrences(out, "REJECTED"), 1);
    for label in ["Activity", "Recent activity", "View all"] {
        assert_control_visible(out, label, 16.);
    }
    for hidden in [
        "Message",
        "Share account",
        "Blocked request",
        "Transaction bundle",
    ] {
        assert!(!contains(out, hidden), "Unexpected Home row: {hidden}");
    }
    let mut bottom = 0.;
    let mut top = 0.;
    for title in ROWS {
        let mut bounds = out.shapes.iter().filter_map(|shape| {
            let egui::Shape::Text(t) = &shape.shape else {
                return None;
            };
            if t.galley.text() != title {
                return None;
            }
            let rect = t.galley.rect.translate(t.pos.to_vec2());
            assert!(
                !t.galley.elided && shape.clip_rect.contains_rect(rect),
                "{title}"
            );
            Some(rect)
        });
        let rect = bounds.next().unwrap_or_else(|| panic!("Missing {title}"));
        assert!(bounds.next().is_none(), "Duplicate {title}");
        assert!(rect.top() >= bottom, "Incorrect row order for {title}");
        top = rect.top();
        bottom = rect.bottom();
    }
    // The public allowance and private payment both use 250 USDC. The last
    // row may never show the private amount, change, fee or recipient.
    for shape in &out.shapes {
        if let egui::Shape::Text(t) = &shape.shape {
            if t.pos.y + t.galley.size().y > top {
                let text = t.galley.text();
                assert!(!text.contains("USDC") && !text.contains("0zk1qyp2tljg"));
            }
        }
    }
}

#[test]
fn recent_transactions_fit_each_width_and_open_the_matching_decision() {
    let mut home = populated();
    let Screen::History(wallet, _) = &home.screen else {
        unreachable!()
    };
    // The newest stored decision is not a transaction. It must neither
    // displace the third row nor shift which detail opens when clicked.
    Record::blocked(wallet, Route::Paste, CLOCK).save().unwrap();
    {
        let mut click = clicks(&mut home, 440.);
        assert!(contains(&click("Refresh"), "Blocked request"));
        check_widget(&click("Back"));
    }
    assert!(matches!(home.screen, Screen::Ready(..)));
    for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
        let ctx = egui::Context::default();
        theme(&ctx);
        for i in 0..3 {
            frame(&mut home, &ctx, size, i as f64);
        }
        let (content, view) = extent(&ctx);
        assert!(content.x <= view.width() + 1., "{size:?}: {content:?}");
        let settled = frame(&mut home, &ctx, size, 2.5);
        if size.x >= 680. {
            check_widget(&settled);
            assert_control_visible(&settled, "125.5 USDC", 16.);
            assert_control_visible(&settled, "250 USDC", 16.);
            assert!(contains(&settled, "Ethereum · Chain 1"));
        }
        for label in ["Open request file", "Paste request", "Secure transfer"] {
            assert_control_visible(&settled, label, ui::CONTROL);
        }
        let tall = vec2(size.x, 2400.);
        frame(&mut home, &ctx, tall, 3.);
        check_widget(&frame(&mut home, &ctx, tall, 4.));
    }

    let mut click = clicks(&mut home, 440.);
    for (row, detail) in [
        ("Send", "Signed transaction hash"),
        ("Token allowance", "You rejected this request."),
        ("Private transaction", "Private amounts and addresses"),
    ] {
        let open = click(row);
        assert!(contains(&open, detail), "Wrong detail for {row}");
        assert_eq!(occurrences(&open, "Request fingerprint"), 1);
        assert!(contains(&click("Back"), "Recent activity"));
    }
    let all = click("View all");
    for label in [
        "Message",
        "Share account",
        "Transaction bundle",
        "Blocked request",
    ] {
        assert!(contains(&all, label), "Missing history row: {label}");
    }
    assert!(!contains(&all, "Request fingerprint"));
}

#[test]
fn home_tracks_pausing_clearing_and_resuming_in_activity() {
    let mut home = populated();
    let mut click = clicks(&mut home, 680.);
    click("Pause");
    let paused = click("Back");
    assert!(contains(&paused, "PAUSED"));
    check_widget(&paused);

    click("Activity");
    click("Clear history");
    click("Confirm clear");
    let cleared = click("Back");
    assert!(contains(&cleared, "PAUSED"));
    assert!(contains(&cleared, "Resume in Activity"));
    for row in ROWS {
        assert!(!contains(&cleared, row));
    }
    assert!(contains(&click("View all"), "Resume"));
    click("Resume");
    let resumed = click("Back");
    assert!(contains(&resumed, "No transaction reviews yet"));
    assert!(!contains(&resumed, "PAUSED"));
}

// Activity can be cleared or extended by another window while Home is open.
// The preview comes from one snapshot and selection uses the latest snapshot.
#[test]
fn recent_click_finds_a_transaction_after_newer_messages_move_it_to_another_page() {
    let mut home = populated();
    home.dispatch(Event::Back).unwrap();
    let ctx = egui::Context::default();
    theme(&ctx);
    let size = vec2(680., 780.);
    let mut atlas = Atlas::default();
    for i in 0..3 {
        let out = frame(&mut home, &ctx, size, i as f64);
        atlas.apply(&out.textures_delta);
    }
    let Screen::Ready(w, Some(_)) = &home.screen else {
        panic!()
    };
    let Screen::Review(_, r, _) = sample("message").screen else {
        panic!()
    };
    for n in 0..13 {
        Record::review(w, &r, Route::Paste, Decision::Approved, CLOCK + n)
            .save()
            .unwrap();
    }
    press(&mut home, &ctx, size, &mut atlas, "Send", 3.);
    // "Send" now sits below five newer messages on the second page.
    for i in 4..8 {
        frame(&mut home, &ctx, size, i as f64);
    }
    let out = frame(&mut home, &ctx, size, 8.);
    assert_control_visible(&out, "Send", 16.);
    assert_control_visible(&out, "Signed transaction hash", 16.);
}

#[test]
fn recent_preview_refreshes_on_focus_and_drops_with_the_vault() {
    let mut home = app();
    let ctx = egui::Context::default();
    theme(&ctx);
    let size = vec2(680., 780.);
    for i in 0..3 {
        frame(&mut home, &ctx, size, i as f64 * 0.1);
    }
    let empty = frame(&mut home, &ctx, size, 0.5);
    assert_control_visible(&empty, "Recent activity", 22.);
    assert_control_visible(&empty, "No transaction reviews yet.", 18.);
    assert_control_visible(&empty, "Connect on this computer", ui::CONTROL);
    assert_control_visible(&empty, PHONE, ui::CONTROL);
    let Screen::Ready(w, Some(_)) = &home.screen else {
        panic!()
    };
    let Screen::Review(_, r, _) = sample("send").screen else {
        panic!()
    };
    Record::review(w, &r, Route::File, Decision::Rejected, CLOCK)
        .save()
        .unwrap();
    // Ordinary repaints reuse the preview. Regaining focus reads another
    // window's decisions without creating a polling loop.
    assert!(!contains(&frame(&mut home, &ctx, size, 1.), "125.5 USDC"));
    let refreshed = frame_with(
        &mut home,
        &ctx,
        size,
        2.,
        vec![egui::Event::WindowFocused(true)],
    );
    assert!(contains(&refreshed, "125.5 USDC"));
    home.dispatch(Event::About).unwrap();
    assert!(matches!(home.screen, Screen::Ready(_, None)));
    home.dispatch(Event::About).unwrap();
    assert!(contains(&frame(&mut home, &ctx, size, 3.), "125.5 USDC"));
    home.dispatch(Event::Lock).unwrap();
    let locked = frame(&mut home, &ctx, size, 4.);
    assert!(!contains(&locked, "Recent activity") && !contains(&locked, "125.5 USDC"));
    // Same account and filename, independently encrypted synthetic vault.
    home.screen = app().screen;
    let fresh = frame(&mut home, &ctx, size, 5.);
    assert!(contains(&fresh, "No transaction reviews yet") && !contains(&fresh, "125.5 USDC"));
}
