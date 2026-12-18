//! Compact Home preview. The parent supplies a snapshot of this vault’s
//! recent transaction reviews. Opening a row goes to the full local record.
use super::*;
use egui::{vec2, Align, Layout, Sense, StrokeKind};

pub(super) fn show(ui: &mut Ui, recent: &Recent) -> Option<Event> {
    egui::Frame::new()
        .fill(ui::SURFACE)
        .stroke((1., surface::BORDER))
        .corner_radius(14)
        .inner_margin(vec2(ui::M, ui::XS))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.;
            let all = ui
                .allocate_ui_with_layout(
                    vec2(ui.available_width(), ui::SMALL),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui::label(ui, Role::Heading, "Recent activity");
                        if recent.paused && recent.entries.is_ok() {
                            ui::tag(ui, "Paused", Tone::Caution);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui::button_sized(ui, Kind::Quiet, "View all", true, vec2(0., ui::SMALL))
                                .clicked()
                        })
                        .inner
                    },
                )
                .inner;
            let mut event = all.then_some(Event::History);
            ui.add_space(ui::XS);
            match &recent.entries {
                Ok(entries) if !entries.is_empty() => {
                    for (index, entry) in entries.iter().enumerate() {
                        ui::rule(ui);
                        if row(ui, entry, index) {
                            event = Some(Event::Recent(index));
                        }
                    }
                }
                state => {
                    ui::rule(ui);
                    ui.add_space(ui::S);
                    let (tone, text) = match state {
                        Err(_) => (
                            Tone::Problem,
                            "Activity unavailable. Select View all to try again.",
                        ),
                        Ok(_) if recent.paused => {
                            (Tone::Neutral, "Resume in Activity to save new requests.")
                        }
                        Ok(_) => (Tone::Neutral, "No transaction reviews yet."),
                    };
                    ui::status(ui, tone, text);
                    ui.add_space(ui::XS);
                }
            }
            event
        })
        .inner
}

fn row(ui: &mut Ui, entry: &Entry, index: usize) -> bool {
    let bg = ui.painter().add(egui::Shape::Noop);
    let frame = egui::Frame::new()
        .inner_margin(vec2(0., ui::S))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = ui::M;
                view::icon(ui, entry);
                let width = ui.available_width() - ui::M - ui::S;
                ui.vertical(|ui| {
                    ui.set_width(width);
                    let status = entry.outcome_label();
                    let title_width = width - ui::width(ui, Role::Tag, status) - 3. * ui::S;
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = ui::S;
                        ui.vertical(|ui| {
                            ui.set_width(title_width);
                            ui::label(ui, Role::Button, &entry.title);
                        });
                        ui::tag(ui, status, entry.outcome.tone());
                    });
                    metadata(ui, entry);
                });
                let (arrow, _) = ui.allocate_exact_size(vec2(ui::S, 40.), Sense::hover());
                let c = arrow.center();
                ui.painter().line(
                    vec![c - vec2(2., 4.), c + vec2(2., 0.), c + vec2(-2., 4.)],
                    (1.6, surface::MUTED),
                );
            });
        });
    let rect = frame.response.rect.expand2(vec2(ui::S, 0.));
    let response = ui.interact(
        rect,
        ui.make_persistent_id(("recent", index)),
        Sense::click(),
    );
    if response.hovered() {
        ui.painter()
            .set(bg, egui::Shape::rect_filled(rect, 8, surface::SAND));
    }
    if response.has_focus() {
        ui.painter()
            .rect_stroke(rect, 8, (2., surface::TEXT), StrokeKind::Inside);
    }
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &entry.title));
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn metadata(ui: &mut Ui, entry: &Entry) {
    let time = view::timestamp(entry.at, false);
    // A single amount must never stand in for a whole multi-step request.
    let amount = if !entry.private && entry.step_count == 1 {
        entry.steps.first().and_then(|step| step.amount.as_deref())
    } else {
        None
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = ui::S;
        let time_width = ui::width(ui, Role::Caption, &time);
        let available = ui.available_width() - time_width - ui::S;
        let amount = amount.filter(|v| ui::width(ui, Role::Value, v) <= available);
        let reserved = amount.map_or(0., |v| ui::width(ui, Role::Value, v));
        let meta = entry
            .network
            .as_ref()
            .map(|network| format!("{time}  ·  {network}"))
            .filter(|text| {
                ui::width(ui, Role::Caption, text) + reserved + ui::S <= ui.available_width()
            })
            .unwrap_or(time);
        ui::label(ui, Role::Caption, &meta);
        if let Some(amount) = amount {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui::label(ui, Role::Value, amount);
            });
        }
    });
}
