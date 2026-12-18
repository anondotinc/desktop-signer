//! One unlocked vault, its local activity and the available review routes.
use super::*;
use crate::surface::{self, Layout, Picture, BORDER, MUTED, PAPER, TEXT};
use egui::{pos2, vec2, Align2, Rect, Sense, Stroke, StrokeKind};
use std::path::Path;

pub(super) fn show(
    ui: &mut Ui,
    view: f32,
    wallet: &Wallet,
    path: Option<&Path>,
    lan: &mut String,
    recent: &history::Recent,
) -> Option<Event> {
    let private = wallet.private_address();
    let file = path
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy());
    let kind = if private.is_some() {
        format!("Phrase vault · Account index {}", wallet.account_index())
    } else {
        "EVM key vault · Public only".into()
    };
    surface::layout(
        ui,
        view,
        |ui, l| {
            // Save vertical space for the preview in the default single column.
            surface::column(
                ui,
                if l.wide { view } else { 0. },
                if l.wide { ui::XL } else { ui::M },
                if l.wide { 464. } else { ui::COLUMN },
                |ui| {
                    ui.spacing_mut().item_spacing.y = if l.wide { 14. } else { ui::S };
                    identity(ui, l, file.as_deref().unwrap_or("Unlocked vault"), &kind);
                    addresses(ui, &wallet.display_address(), private.as_deref(), !l.wide);
                },
            );
        },
        |ui, l| {
            if !l.wide {
                ui.spacing_mut().item_spacing.y = ui::M;
            }
            ui::message(ui);
            let history = ui
                .horizontal(|ui| {
                    ui::label(
                        ui,
                        if l.compact {
                            Role::Heading
                        } else {
                            Role::Title
                        },
                        "Review a request",
                    );
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        activity_button,
                    )
                    .inner
                })
                .inner;
            let mut event = history.or(routes(ui, private.is_some()));
            ui::label(
                ui,
                Role::Help,
                "To share this account for the first time, use a file or paste.",
            );
            // On a stacked Home bring recent transactions into view just
            // below the request routes. Keep the link controls together.
            if !l.wide {
                event = event.or(recent.show(ui));
            }
            if private.is_some() {
                event = event.or(direct::entry(
                    ui,
                    lan,
                    "For private transactions after you share this account.",
                ));
            }
            if l.wide {
                event = event.or(recent.show(ui));
            }
            event
        },
    )
}

// A clock with a return arrow distinguishes past decisions from new requests.
fn activity_button(ui: &mut Ui) -> Option<Event> {
    let width = ui::width(ui, Role::Button, "Activity") + 48.;
    let (rect, response) = ui.allocate_exact_size(vec2(width, ui::SMALL), Sense::click());
    let p = ui.painter();
    let ink = if response.hovered() { INK } else { TEXT };
    let border = if response.has_focus() {
        Stroke::new(2., INK)
    } else {
        Stroke::new(1., BORDER)
    };
    p.rect(
        rect,
        9,
        if response.hovered() {
            surface::SAND
        } else {
            Color::WHITE
        },
        border,
        StrokeKind::Inside,
    );
    let c = rect.left_center() + vec2(19., 0.);
    let pen = Stroke::new(1.55, ink);
    p.line(
        (0..=26)
            .map(|i| c + 7. * egui::Vec2::angled(-2.85 + 0.21 * i as f32))
            .collect(),
        pen,
    );
    p.line(
        vec![
            c + vec2(-7., -6.),
            c + vec2(-7., -1.5),
            c + vec2(-2.5, -1.5),
        ],
        pen,
    );
    p.line(vec![c + vec2(0., -4.), c, c + vec2(3., 1.8)], pen);
    p.text(
        rect.left_center() + vec2(34., 0.),
        Align2::LEFT_CENTER,
        "Activity",
        Role::Button.font(),
        ink,
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Activity"));
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text("View, pause or clear the encrypted history of decisions for this vault on this computer.")
        .clicked().then_some(Event::History)
}

fn identity(ui: &mut Ui, l: Layout, name: &str, kind: &str) {
    let width = ui.available_width();
    let art = if l.wide {
        0.
    } else if l.compact {
        96.
    } else {
        164.
    };
    if l.wide {
        let height = (l.view * 0.30).clamp(128., 244.);
        let (r, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
        surface::decorated(ui, Picture::Open, r.expand(16.), r, true);
    }
    let row = ui
        .scope(|ui| {
            ui.set_width(width - art);
            ui.spacing_mut().item_spacing.y = if l.compact { 2. } else { 5. };
            if !l.compact {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.;
                    let (r, _) = ui.allocate_exact_size(vec2(10., 16.), Sense::hover());
                    ui.painter()
                        .circle_filled(r.center(), 4., Color::from_rgb(0x22, 0x80, 0x5d));
                    ui.label(
                        ui::text("Unlocked", Role::Tag).color(Color::from_rgb(0x19, 0x60, 0x46)),
                    );
                });
            }
            // The file name is untrusted display text. Keep the extension and wrap
            // long names in place without changing the address column.
            let mut font = Role::Title.font();
            font.size = if l.compact { 21. } else { 28. };
            let mut job = egui::text::LayoutJob::single_section(
                name.to_owned(),
                egui::TextFormat {
                    font_id: font,
                    color: TEXT,
                    ..Default::default()
                },
            );
            job.wrap.break_anywhere = true;
            ui.add(egui::Label::new(job).wrap());
            ui::label(ui, Role::Help, kind);
        })
        .response
        .rect;
    if !l.wide {
        let full = Rect::from_min_size(row.min, vec2(width, row.height()));
        let h = if l.compact { 58. } else { 102. };
        let region =
            Rect::from_center_size(pos2(full.right() - art / 2., full.center().y), vec2(art, h));
        surface::decorated(ui, Picture::Open, full.expand(10.), region, false);
    }
}

fn address_label(ui: &mut Ui, private: bool) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.;
        let (r, _) = ui.allocate_exact_size(vec2(16., 20.), Sense::hover());
        let c = r.center();
        let at = |x, y| c + vec2(x, y);
        let p = ui.painter();
        let color = if private {
            Color::from_rgb(0x40, 0x53, 0xb0)
        } else {
            Color::from_rgb(0x9c, 0x4c, 0x0f)
        };
        let stroke = Stroke::new(1.45, color);
        if private {
            p.line(
                vec![
                    at(0., -7.),
                    at(6., -5.),
                    at(6., 0.),
                    at(4., 4.),
                    at(0., 7.),
                    at(-4., 4.),
                    at(-6., 0.),
                    at(-6., -5.),
                    at(0., -7.),
                ],
                stroke,
            );
            p.line(vec![at(-2.5, 0.), at(-0.5, 2.), at(3., -2.)], stroke);
        } else {
            p.circle_stroke(c, 6.5, stroke);
            p.add(egui::epaint::EllipseShape::stroke(
                c,
                vec2(2.8, 6.5),
                Stroke::new(1.1, color),
            ));
            p.hline(c.x - 6.0..=c.x + 6., c.y, stroke);
        }
        let label = if private {
            "Private address"
        } else {
            "Public address"
        };
        ui.label(ui::text(label, Role::Label).color(color));
    });
}

pub(super) fn addresses(ui: &mut Ui, public: &str, private: Option<&str>, compact: bool) {
    let pad = if compact { 10. } else { 16. };
    egui::Frame::new()
        .fill(PAPER)
        .stroke((1., BORDER))
        .corner_radius(14)
        .inner_margin(pad)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = if compact { 4. } else { 10. };
            let side = ui.available_width() >= ui::width(ui, Role::Value, public) + 152.;
            for (is_private, address) in [(false, Some(public)), (true, private)] {
                let Some(address) = address else { continue };
                if is_private {
                    ui::rule(ui);
                }
                if side {
                    ui.horizontal_top(|ui| {
                        ui.allocate_ui_with_layout(
                            vec2(140., 20.),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_width(140.);
                                address_label(ui, is_private);
                            },
                        );
                        ui.vertical(|ui| ui::value(ui, Role::Value, address));
                    });
                } else {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = if compact { 0. } else { 4. };
                        address_label(ui, is_private);
                        ui::value(ui, Role::Value, address);
                    });
                }
            }
        });
}

fn routes(ui: &mut Ui, private: bool) -> Option<Event> {
    let mut event = None;
    let compact = ui::narrow(ui);
    let gap = if compact { 8. } else { 12. };
    let width = (ui.available_width() - gap * 2.) / 3.;
    let height = if compact {
        76.
    } else if ui.ctx().screen_rect().width() >= 960. {
        164.
    } else {
        116.
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (image, label, note, fill, edge, route) in [
            (
                Picture::File,
                "Open request file",
                "From your wallet",
                Color::from_rgb(0xff, 0xe6, 0xcf),
                Color::from_rgb(0xf3, 0xc2, 0x99),
                Event::LoadRequest,
            ),
            (
                Picture::Paste,
                "Paste request",
                "Copied text",
                Color::from_rgb(0xf0, 0xe9, 0xfe),
                Color::from_rgb(0xda, 0xcd, 0xf7),
                Event::Paste,
            ),
            (
                Picture::Shield,
                "Secure transfer",
                if private {
                    "One-use code"
                } else {
                    "Sign-in requests"
                },
                Color::from_rgb(0xe0, 0xf3, 0xe9),
                Color::from_rgb(0xb5, 0xdf, 0xcf),
                Event::Secure,
            ),
        ] {
            let (r, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());
            let p = ui.painter();
            let pad = if compact {
                8.
            } else if width < 165. {
                11.
            } else {
                15.
            };
            let hover = response.hovered();
            p.rect(
                r,
                14,
                fill,
                (
                    if hover { 1.5 } else { 1. },
                    if hover { TEXT } else { edge },
                ),
                StrokeKind::Inside,
            );
            let title = r.left_bottom() + vec2(pad, if compact { -28. } else { -56. });
            let icon_height = title.y - r.top() - pad;
            let icon = Rect::from_min_size(
                r.min + vec2(pad - 5., pad - 3.),
                vec2(icon_height * 1.26, icon_height),
            );
            surface::illustration(ui, image, icon);
            let c = r.right_top() + vec2(-pad - 7., pad + 7.);
            p.circle_filled(
                c,
                11.,
                if hover {
                    TEXT
                } else {
                    Color::from_white_alpha(170)
                },
            );
            let pen = Stroke::new(1.5, if hover { Color::WHITE } else { TEXT });
            p.line_segment([c - vec2(4., 0.), c + vec2(4., 0.)], pen);
            p.line(
                vec![c + vec2(0., -4.), c + vec2(4., 0.), c + vec2(0., 4.)],
                pen,
            );
            let role = if compact {
                Role::Label
            } else if width < 165. {
                Role::Button
            } else {
                Role::Heading
            };
            p.text(title, Align2::LEFT_TOP, label, role.font(), TEXT);
            if !compact {
                p.text(
                    title + vec2(0., 23.),
                    Align2::LEFT_TOP,
                    note,
                    Role::Help.font(),
                    MUTED,
                );
            }
            if response.has_focus() {
                p.rect_stroke(r.expand(2.), 16, (2., TEXT), StrokeKind::Outside);
            }
            response.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::WidgetType::Button,
                    true,
                    format!("{label}. {note}"),
                )
            });
            if response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                event = Some(route);
            }
        }
    });
    event
}
