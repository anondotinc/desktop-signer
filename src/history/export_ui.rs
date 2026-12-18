//! Inline export choices. A scope changes only on an explicit selection.
use super::{export::Format, *};
use egui::{vec2, Align, Align2, Layout, Sense, Stroke, StrokeKind, WidgetInfo, WidgetType};

#[derive(Clone, Copy)]
pub(super) struct Options {
    pub(super) format: Format,
    pub(super) filtered: bool,
}

pub(super) enum Action {
    Cancel,
    Save,
}

pub(super) fn button(ui: &mut Ui) -> bool {
    let (r, response) = ui.allocate_exact_size(vec2(94., ui::CONTROL), Sense::click());
    let p = ui.painter();
    let bg = if response.hovered() {
        Color::from_rgb(0x46, 0x38, 0x30)
    } else {
        surface::TEXT
    };
    p.rect_filled(r, 9, bg);
    let c = r.left_center() + vec2(20., 0.);
    let pen = Stroke::new(1.8, surface::ORANGE);
    p.line_segment([c - vec2(0., 8.), c + vec2(0., 2.)], pen);
    p.line(
        vec![c - vec2(4., 1.), c + vec2(0., 3.), c + vec2(4., -1.)],
        pen,
    );
    p.line(
        vec![
            c + vec2(-7., 3.),
            c + vec2(-7., 7.),
            c + vec2(7., 7.),
            c + vec2(7., 3.),
        ],
        pen,
    );
    p.text(
        c + vec2(16., 0.),
        Align2::LEFT_CENTER,
        "Export",
        Role::Button.font(),
        Color::WHITE,
    );
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, "Export"));
    clicked(ui, response)
}

pub(super) fn show(
    ui: &mut Ui,
    options: &mut Options,
    total: usize,
    matches: Option<usize>,
) -> Option<Action> {
    let filtered = matches.unwrap_or(0);
    let count = if options.filtered { filtered } else { total };
    review_ui::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui::label(ui, Role::Heading, "Export activity");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let noun = if count == 1 { "request" } else { "requests" };
                ui::label(ui, Role::Help, &format!("{count} {noun}"));
            });
        });
        ui.spacing_mut().item_spacing.x = ui::S;
        let width = (ui.available_width() - ui::S) * 0.5;
        ui.horizontal(|ui| {
            for format in [Format::Csv, Format::Json] {
                if choice(
                    ui,
                    width,
                    format.label(),
                    Detail::File(format),
                    options.format == format,
                ) {
                    options.format = format;
                }
            }
        });
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = ui::XS;
            ui.horizontal(|ui| {
                for (only_matches, label, n) in [
                    (false, "All activity", total),
                    (true, "Filtered results", filtered),
                ] {
                    if choice(
                        ui,
                        width,
                        label,
                        Detail::Count(n),
                        options.filtered == only_matches,
                    ) {
                        options.filtered = only_matches;
                    }
                }
            });
            if filtered == 0 {
                let help = if matches.is_some() {
                    "No matching requests. Adjust your filters."
                } else {
                    "Apply a filter to export matching results."
                };
                ui::label(ui, Role::Help, help);
            }
        });
        ui::notice(
            ui,
            Tone::Caution,
            "Exports are unencrypted and contain sensitive transaction details.",
        );
        let save = match options.format {
            Format::Csv => "Save CSV",
            Format::Json => "Save JSON",
        };
        ui.horizontal(|ui| {
            let cancel = (ui.available_width() - ui::S) / 3.;
            if ui::button_sized(
                ui,
                Kind::Secondary,
                "Cancel",
                true,
                vec2(cancel, ui::CONTROL),
            )
            .clicked()
            {
                return Some(Action::Cancel);
            }
            ui::button_sized(
                ui,
                Kind::Primary,
                save,
                count > 0,
                vec2(f32::INFINITY, ui::CONTROL),
            )
            .clicked()
            .then_some(Action::Save)
        })
        .inner
    })
}

enum Detail {
    File(Format),
    Count(usize),
}

fn choice(ui: &mut Ui, width: f32, label: &str, detail: Detail, selected: bool) -> bool {
    let enabled = !matches!(detail, Detail::Count(0));
    let height = if matches!(detail, Detail::File(_)) {
        52.
    } else {
        ui::CONTROL
    };
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (r, response) = ui.allocate_exact_size(vec2(width, height), sense);
    let p = ui.painter();
    let accent = Color::from_rgb(0x99, 0x42, 0x19);
    let (fill, edge, ink) = if !enabled {
        (ui::SUNKEN, Color::TRANSPARENT, ui::INK2)
    } else if selected {
        (Color::from_rgb(0xff, 0xed, 0xdf), accent, surface::TEXT)
    } else if response.hovered() {
        (surface::SAND, surface::TEXT, surface::TEXT)
    } else {
        (Color::WHITE, ui::EDGE, surface::TEXT)
    };
    p.rect(r, 10, fill, (1., edge), StrokeKind::Inside);
    let left = r.left_center();
    let right = r.right_center();
    let check = match detail {
        Detail::File(format) => {
            file_icon(p, left + vec2(25., 0.), format);
            p.text(
                left + vec2(48., 0.),
                Align2::LEFT_CENTER,
                label,
                Role::Heading.font(),
                ink,
            );
            right - vec2(20., 0.)
        }
        Detail::Count(n) => {
            p.text(
                left + vec2(32., 0.),
                Align2::LEFT_CENTER,
                label,
                Role::Label.font(),
                ink,
            );
            p.text(
                right - vec2(ui::M, 0.),
                Align2::RIGHT_CENTER,
                n,
                Role::Tag.font(),
                ink,
            );
            left + vec2(16., 0.)
        }
    };
    if selected {
        p.circle_filled(check, 8., if enabled { accent } else { ui::INK2 });
        p.line(
            vec![
                check - vec2(4., 0.),
                check + vec2(-1., 3.),
                check + vec2(4., -3.),
            ],
            (1.7, Color::WHITE),
        );
    } else {
        p.circle_stroke(check, 7.5, (1.3, ui::EDGE));
    }
    response
        .widget_info(|| WidgetInfo::selected(WidgetType::RadioButton, enabled, selected, label));
    enabled && clicked(ui, response)
}

fn clicked(ui: &Ui, response: egui::Response) -> bool {
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.expand(2.),
            12,
            (2., surface::TEXT),
            StrokeKind::Outside,
        );
    }
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn file_icon(p: &egui::Painter, c: egui::Pos2, format: Format) {
    let at = |x, y| c + vec2(x, y);
    let tile = egui::Rect::from_center_size(c, vec2(32., 32.));
    match format {
        Format::Csv => {
            let pen = Stroke::new(1.55, Color::from_rgb(0x1c, 0x61, 0x48));
            p.rect_filled(tile, 9, Color::from_rgb(210, 241, 225));
            p.rect_stroke(tile.shrink2(vec2(7., 8.)), 2, pen, StrokeKind::Middle);
            for y in [-3., 2.5] {
                p.line_segment([at(-9., y), at(9., y)], pen);
            }
            p.line_segment([at(-2.5, -3.), at(-2.5, 8.)], pen);
        }
        Format::Json => {
            let pen = Stroke::new(1.75, Color::from_rgb(0x5a, 0x3d, 0x90));
            p.rect_filled(tile, 9, Color::from_rgb(232, 224, 252));
            for x in [-1., 1.] {
                p.line(
                    vec![
                        at(3. * x, -8.),
                        at(6. * x, -7.),
                        at(6. * x, -2.),
                        at(9. * x, 0.),
                        at(6. * x, 2.),
                        at(6. * x, 7.),
                        at(3. * x, 8.),
                    ],
                    pen,
                );
            }
        }
    }
}
