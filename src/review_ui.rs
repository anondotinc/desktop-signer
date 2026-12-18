//! Local review surface shared by the app and the deterministic screen tests.
use super::*;
use anon_railgun::display::{AccountRole, Section};
use egui::{pos2, vec2, Align2, FontId, Rect, Sense, Shape, Stroke};

const HOLD_SECONDS: f64 = 1.25;
/// Asset discs are 40 across. Their drawings were made at 50.
const K: f32 = 0.8;

/// Keep the link state, deadline and actions visible before adding the product name and version.
pub(super) fn header(
    ui: &mut Ui,
    locked: bool,
    direct: bool,
    deadline: Option<Deadline>,
    navigation: Option<(&str, Event)>,
    updates: &updates_ui::View,
) -> Option<Event> {
    let mut event = None;
    let wide = !ui::narrow(ui);
    ui.horizontal_centered(|ui| {
        ui.spacing_mut().item_spacing.x = ui::S;
        // Pixel mark on the same five-by-five grid as Anon mobile.
        let (r, _) = ui.allocate_exact_size(vec2(20., 20.), Sense::hover());
        for (y, bits) in [0b01110, 0b11111, 0b01010, 0b01101, 0b00110]
            .iter()
            .enumerate()
        {
            for x in (0..5).filter(|x| bits & (16 >> x) != 0) {
                let cell = Rect::from_min_size(r.min + vec2(4. * x as f32, 4. * y as f32), vec2(4., 4.));
                ui.painter().rect_filled(cell, 0, ui::PRIMARY);
            }
        }
        ui::label(ui, Role::Heading, "Anon");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = ui::M;
            // Keep the action slot stable during a review or live session.
            if !locked || navigation.is_none() {
                let slot = vec2(ui::width(ui, Role::Button, "End link") + 2. * ui::M, ui::SMALL);
                ui.allocate_ui_with_layout(slot, egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (label, tip) = if direct {
                        ("End link", "End the link to your wallet and lock the vault. Esc does the same.")
                    } else {
                        ("Lock", "Lock the vault and drop any open request. Esc does the same.")
                    };
                    if (direct || !locked)
                        && ui::button_sized(ui, Kind::Secondary, label, true, vec2(0., ui::SMALL))
                            .on_hover_text(tip)
                            .clicked()
                    {
                        event = Some(Event::Lock);
                    }
                });
            }
            if let Some(Deadline { seconds, label, tip }) = deadline {
                let time = format!("{}:{:02}", seconds / 60, seconds % 60);
                let time = match (wide, label) {
                    (true, Some(label)) => format!("{label} {time}"),
                    (true, None) => format!("{time} left"),
                    _ => time,
                };
                let tone = if seconds <= 30 { Tone::Caution } else { Tone::Neutral };
                ui::tag(ui, &time, tone).on_hover_text(tip);
            }
            let (state, tone, tip) = if updates.checking() {
                ("Checking", Tone::Neutral, "Checking downloads.anon.inc for a signed release. The vault is locked.")
            } else if direct {
                ("Link open", Tone::Positive, "The signer is listening for your wallet on an encrypted link. Requests arrive over it for review here.")
            } else {
                ("Offline", Tone::Neutral, "No live link or online update check is active. The signer cannot tell if this computer is connected to a network.")
            };
            ui.spacing_mut().item_spacing.x = ui::S;
            let text = ui::text(state, Role::Help).color(tone.text());
            ui.add(egui::Label::new(text).extend()).on_hover_text(tip);
            let (dot, _) = ui.allocate_exact_size(vec2(8., 8.), Sense::hover());
            ui.painter().circle_filled(dot.center(), 4., tone.text());
            if let Some((label, action)) = navigation {
                if guide_button(ui, label) {event=Some(action);}
                if locked && label == "About" && updates.shortcut(ui) {
                    event = Some(Event::Updates(updates_ui::Action::Open));
                }
            }
            // The room left between the name and the link state.
            let rest = ui.available_rect_before_wrap();
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(rest)
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
                |ui| {
                    ui.spacing_mut().item_spacing.x = ui::M;
                    let version = concat!("v", env!("CARGO_PKG_VERSION"));
                    let subtitle = "/ Desktop signer";
                    let room = ui.available_width() - ui::S;
                    let chip = ui::width(ui, Role::Tag, version) + 2. * ui::S;
                    if wide && ui::width(ui, Role::Tag, subtitle) + ui::M + chip <= room {
                        ui.label(ui::text(subtitle, Role::Tag).color(ui::INK2));
                    }
                    if chip <= room {
                        ui::tag(ui, version, Tone::Neutral)
                            .on_hover_text(concat!("Anon Desktop Signer v", env!("CARGO_PKG_VERSION")));
                    }
                },
            );
        });
    });
    event
}

fn guide_button(ui: &mut Ui, label: &str) -> bool {
    let (r, response) = ui.allocate_exact_size(vec2(72., ui::SMALL), Sense::click());
    let p = ui.painter();
    let c = r.left_center() + vec2(12., 0.);
    let ink = if response.hovered() { INK } else { ui::INK2 };
    let pen = Stroke::new(1.5, ink);
    if response.hovered() {
        p.rect_filled(r, 8, crate::surface::SAND);
    }
    if label == "About" {
        p.circle_stroke(c, 7.5, pen);
        p.circle_filled(c - vec2(0., 3.), 1., ink);
        p.line_segment([c - vec2(0., 0.5), c + vec2(0., 4.)], pen);
    } else {
        p.line_segment([c - vec2(7., 0.), c + vec2(7., 0.)], pen);
        p.line(
            vec![c - vec2(1., 6.), c - vec2(7., 0.), c + vec2(-1., 6.)],
            pen,
        );
    }
    p.text(
        r.left_center() + vec2(26., 0.),
        Align2::LEFT_CENTER,
        label,
        Role::Button.font(),
        ink,
    );
    if response.has_focus() {
        p.rect_stroke(r, 8, (2., INK), egui::StrokeKind::Outside);
    }
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(if label == "About" {
            "About Desktop Signer, air gaps and source code"
        } else {
            "Return to the signer"
        })
        .clicked()
}

/// A single reading column for the request, its decision and its handoff.
/// No independent scrolling region or floating approve button.
pub(super) fn sheet<R>(
    ui: &mut Ui,
    title: &str,
    picture: surface::Picture,
    lead: impl FnOnce(&mut Ui),
    body: impl FnOnce(&mut Ui) -> R,
) -> R {
    const MAX: f32 = 820.;
    let compact = ui::narrow(ui);
    let pad = if compact { 16. } else { 24. };
    ui.spacing_mut().item_spacing.y = 0.;
    let banner = egui::Frame::new().fill(surface::SAND).show(ui, |ui| {
        ui.set_width(ui.available_width());
        surface::column(ui, 0., pad, MAX, |ui| {
            let full = ui.available_width();
            let start = ui.cursor().min;
            let art = if full >= 540. { 130. } else { 0. };
            let copy = ui.scope(|ui| {
                ui.set_width(full - art);
                ui.spacing_mut().item_spacing.y = ui::XS;
                ui.label(
                    ui::text(title, Role::Title)
                        .size(if compact { 24. } else { 28. })
                        .line_height(Some(if compact { 30. } else { 36. }))
                        .color(surface::TEXT),
                );
                lead(ui);
            });
            if art > 0. {
                let center = start + vec2(full - art * 0.5, copy.response.rect.height() * 0.5);
                let area = Rect::from_center_size(center, vec2(art, 96.));
                surface::decorated(ui, picture, area.expand2(vec2(28., 4.)), area, false);
            }
        });
    });
    let edge = banner.response.rect;
    ui.painter()
        .hline(edge.x_range(), edge.bottom(), (1., surface::BORDER));
    surface::column(ui, 0., pad, MAX, |ui| {
        ui.spacing_mut().item_spacing.y = if compact { 12. } else { 16. };
        ui::message(ui);
        body(ui)
    })
}

pub(super) fn card<R>(ui: &mut Ui, body: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(ui::SURFACE)
        .stroke((1., surface::BORDER))
        .corner_radius(14)
        .inner_margin(if ui::narrow(ui) { 16. } else { 20. })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = ui::M;
            body(ui)
        })
        .inner
}

// These badges identify locally derived keys. An asset symbol, when
// present, keeps priority on the amount card.
fn account_icon(ui: &mut Ui, role: AccountRole) {
    let (rect, _) = ui.allocate_exact_size(vec2(40., 40.), Sense::hover());
    let c = rect.center();
    let at = |x: f32, y: f32| c + vec2(x, y) * K;
    let p = ui.painter();
    let stroke = Stroke::new(1.6, Color::WHITE);
    match role {
        AccountRole::Gas => {
            p.circle_filled(c, 20., Color::from_rgb(203, 78, 26));
            let body = Rect::from_center_size(at(-3., 0.), vec2(14., 22.) * K);
            p.rect_stroke(body, 2, stroke, egui::StrokeKind::Middle);
            let window = Rect::from_center_size(at(-3., -4.), vec2(8., 6.) * K);
            p.rect_filled(window, 1, Color::WHITE);
            p.line_segment([at(-13., 11.), at(7., 11.)], stroke);
            let hose = [
                (4., 0.),
                (8., 0.),
                (8., 6.),
                (10., 8.),
                (13., 6.),
                (13., -5.),
                (8., -10.),
            ];
            p.add(Shape::line(hose.map(|(x, y)| at(x, y)).to_vec(), stroke));
        }
        AccountRole::Stealth => {
            let purple = Color::from_rgb(100, 76, 180);
            p.circle_filled(c, 20., purple);
            for side in [-1., 1.] {
                let points = (0..=32)
                    .map(|x| {
                        let t = x as f32 / 16. - 1.;
                        at(14. * t, side * 9. * (1. - t * t))
                    })
                    .collect();
                p.add(Shape::line(points, stroke));
            }
            p.circle_stroke(c, 4. * K, stroke);
            let slash = [at(-12., -12.), at(12., 12.)];
            p.line_segment(slash, Stroke::new(5., purple));
            p.line_segment(slash, stroke);
        }
    }
}

fn icon(ui: &mut Ui, asset: Option<&str>) {
    let (rect, _) = ui.allocate_exact_size(vec2(40., 40.), Sense::hover());
    let c = rect.center();
    let at = |x: f32, y: f32| c + vec2(x, y) * K;
    let color = match asset {
        Some("USDC") => Color::from_rgb(39, 117, 202),
        Some("ETH" | "WETH") => Color::from_rgb(87, 105, 195),
        Some("USDT0") => Color::from_rgb(23, 147, 115),
        Some("DAI" | "BNB" | "WBNB") => Color::from_rgb(181, 118, 0),
        Some("POL" | "WPOL") => Color::from_rgb(120, 62, 203),
        _ => INK,
    };
    let p = ui.painter();
    p.circle_filled(c, 20., color);
    match asset {
        Some("USDC") => {
            for shift in [0., std::f32::consts::PI] {
                let points = (0..=24)
                    .map(|i| c + egui::Vec2::angled(shift - 1.13 + i as f32 * 2.26 / 24.) * 16. * K)
                    .collect();
                p.add(Shape::line(points, Stroke::new(1.5, Color::WHITE)));
            }
            p.text(
                c,
                Align2::CENTER_CENTER,
                "$",
                Role::Title.font(),
                Color::WHITE,
            );
        }
        Some("ETH" | "WETH") => {
            for side in [-1., 1.] {
                let shade = if side < 0. {
                    Color::WHITE
                } else {
                    Color::from_rgb(193, 205, 255)
                };
                for (a, b, d) in [(-16., 0., 5.), (8., 3., 16.)] {
                    let points = vec![at(0., a), at(side * 10., b), at(0., d)];
                    p.add(Shape::convex_polygon(points, shade, Stroke::NONE));
                }
            }
        }
        Some(token) => {
            // The symbol shrinks to stay inside the disc.
            let size = (32. / (0.6 * token.len() as f32)).min(13.);
            p.text(
                c,
                Align2::CENTER_CENTER,
                token,
                FontId::monospace(size),
                Color::WHITE,
            );
        }
        // A plain request sheet. A padlock here would read as a safety mark.
        None => {
            p.rect_filled(
                Rect::from_center_size(c, vec2(20., 26.) * K),
                3,
                Color::WHITE,
            );
            for y in [-6., 0., 6.] {
                p.line_segment([at(-5., y), at(5., y)], (2., INK));
            }
        }
    }
}

/// The small capitals line over an amount.
fn over(ui: &mut Ui, s: &str) {
    ui.label(ui::text(s, Role::Tag).color(ui::INK2));
}
/// An amount in the amount type, or the code type when it cannot fit one line.
fn amount(ui: &mut Ui, v: &str) {
    let fits = ui::width(ui, Role::Amount, v) <= ui.available_width();
    ui::value(ui, if fits { Role::Amount } else { Role::Code }, v);
}

// Label decoration only. Facts always come from the ordered review model,
// including repeated transfers and payments on different networks.
fn fact_label(ui: &mut Ui, name: &str) {
    let party = matches!(
        name,
        "To" | "Recipient" | "Spender" | "Fee paid to" | "Recipient gets" | "Total"
    );
    let ink = if party {
        Color::from_rgb(0x9d, 0x3d, 0x18)
    } else {
        surface::MUTED
    };
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = ui::S;
        let (rect, _) = ui.allocate_exact_size(vec2(16., 20.), Sense::hover());
        let p = ui.painter();
        let c = rect.center();
        let pen = Stroke::new(1.4, ink);
        let at = |x, y| c + vec2(x, y);
        let line = |points: &[(f32, f32)]| {
            p.line(points.iter().map(|&(x, y)| at(x, y)).collect(), pen);
        };
        match name {
            "Network" | "Chain" => {
                p.circle_stroke(c, 6.5, pen);
                p.add(egui::epaint::EllipseShape::stroke(c, vec2(2.7, 6.5), pen));
                line(&[(-6., 0.), (6., 0.)]);
            }
            "From" | "Sender" | "Account" | "Signer" | "Public address" | "Private address" => {
                p.circle_stroke(at(0., -3.5), 2.8, pen);
                line(&[
                    (-6., 6.),
                    (-5., 3.),
                    (-2., 1.5),
                    (2., 1.5),
                    (5., 3.),
                    (6., 6.),
                ]);
            }
            "To" | "Spender" | "Recipient" | "Fee paid to" => {
                line(&[(-6., -4.), (-6., 2.), (6., 2.)]);
                line(&[(2., -2.), (6., 2.), (2., 6.)]);
            }
            "Recipient gets" | "Total" | "Token amount" | "Amount" => {
                p.circle_stroke(c, 6.5, pen);
                p.circle_stroke(c, 2.5, pen);
            }
            "Contract" | "Token contract" | "Delegate" | "Expected delegate" => {
                line(&[(-4., -3.), (-7., 0.), (-4., 3.)]);
                line(&[(4., -3.), (7., 0.), (4., 3.)]);
                line(&[(1.5, -5.), (-1.5, 5.)]);
            }
            _ if name.contains("fee") || name.starts_with("Fee") || name.starts_with("Gas") => {
                line(&[
                    (-5., 6.),
                    (-5., -6.),
                    (5., -6.),
                    (5., 6.),
                    (2., 4.),
                    (0., 6.),
                    (-2., 4.),
                    (-5., 6.),
                ]);
                line(&[(-2., -2.5), (2., -2.5)]);
                line(&[(-2., 0.5), (1., 0.5)]);
            }
            _ => {
                line(&[(-5., -3.), (5., -3.)]);
                line(&[(-5., 0.), (5., 0.)]);
                line(&[(-5., 3.), (1., 3.)]);
            }
        }
        ui.add(egui::Label::new(ui::text(name, Role::Label).color(ink)).wrap());
    });
}

fn fact(ui: &mut Ui, name: &str, value: &str) {
    egui::Frame::new()
        .inner_margin(vec2(0., 10.))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if ui.available_width() < 470. {
                ui.spacing_mut().item_spacing.y = ui::XS;
                fact_label(ui, name);
                ui::value(ui, Role::Value, value);
            } else {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = ui::M;
                    let width = (ui.available_width() * 0.28).clamp(132., 176.);
                    ui.allocate_ui_with_layout(
                        vec2(width, 20.),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(width);
                            fact_label(ui, name);
                        },
                    );
                    ui.vertical(|ui| ui::value(ui, Role::Value, value));
                });
            }
        });
}

pub(super) fn row(ui: &mut Ui, name: &str, value: &str) {
    if name != "Message text" {
        return fact(ui, name, value);
    }
    // Quoting preserves every newline, trailing space and backslash,
    // including text that might otherwise imitate a label or action.
    let quoted = serde_json::to_string(value).expect("JSON string");
    egui::Frame::new()
        .inner_margin(vec2(0., 10.))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = ui::S;
            over(ui, "Requester message / quoted text");
            ui::inset(ui, |ui| {
                ui.set_width(ui.available_width());
                ui::value(ui, Role::Value, &quoted);
            });
        });
}

fn swap_leg(ui: &mut Ui, asset: &str, label: &str, value: &str) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = ui::M;
        icon(ui, Some(asset));
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            over(ui, label);
            amount(ui, value);
        });
    });
}

fn swap_header(ui: &mut Ui, title: &str, give: &str, value: &str, receive: &str, credit: &str) {
    over(ui, title);
    let leg = (ui.available_width() - 32. - 2. * ui::M) / 2.;
    let fits = |v: &str| 40. + ui::M + ui::width(ui, Role::Amount, v) <= leg;
    if fits(value) && fits(credit) {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = ui::M;
            ui.allocate_ui(vec2(leg, 40.), |ui| swap_leg(ui, give, "You send", value));
            let (r, _) = ui.allocate_exact_size(vec2(32., 40.), Sense::hover());
            let tip = r.center() - vec2(11., 0.);
            ui.painter().arrow(tip, vec2(22., 0.), (2., ui::INK2));
            ui.allocate_ui(vec2(leg, 40.), |ui| {
                swap_leg(ui, receive, "You receive", credit)
            });
        });
    } else {
        swap_leg(ui, give, "You send", value);
        swap_leg(ui, receive, "You receive", credit);
    }
}

/// One step: the asset and amount, the step's warnings directly under it,
/// the facts in their order, Technical details, then `last` (the step's tick
/// box). A heading that only repeats the page title `page` is left out.
pub(super) fn section(
    ui: &mut Ui,
    s: &Section,
    index: usize,
    page: &str,
    last: impl FnOnce(&mut Ui),
) {
    if let (Some(give), Some(value), Some((receive, credit))) = (s.asset, &s.amount, &s.receive) {
        swap_header(ui, s.title, give, value, receive, credit);
    } else if s.amount.is_some() || s.title != page {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = ui::M;
            match (s.asset, s.account_role) {
                (None, Some(role)) => account_icon(ui, role),
                _ => icon(ui, s.asset),
            }
            match &s.amount {
                Some(v) => {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.;
                        over(ui, s.title);
                        amount(ui, v);
                    });
                }
                None => {
                    ui::label(ui, Role::Heading, s.title);
                }
            }
        });
    }
    for warning in &s.notices {
        ui::notice(ui, Tone::Caution, warning);
    }
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.;
        for (name, value) in &s.rows {
            ui::rule(ui);
            row(ui, name, value);
        }
        if !s.details.is_empty() {
            ui::rule(ui);
            ui.add_space(ui::M);
            ui::disclosure(ui, ("details", index), "Technical details", |ui| {
                ui.add_space(ui::XS);
                for (index, (name, value)) in s.details.iter().enumerate() {
                    if index > 0 {
                        ui::rule(ui);
                    }
                    row(ui, name, value);
                }
            });
            ui.add_space(ui::XS);
        }
        last(ui);
    });
}

#[derive(Default)]
pub(super) struct Consent {
    pub checked: bool,
    acknowledged: Vec<bool>,
    started: Option<f64>,
    pub complete: bool,
}
impl Consent {
    #[cfg(test)]
    pub(super) fn simulated_consent(r: &Review) -> Self {
        Self {
            checked: true,
            complete: true,
            acknowledged: vec![true; Self::required(r)],
            ..Self::default()
        }
    }
    fn required(r: &Review) -> usize {
        let steps = r.sections();
        if steps.len() > 1 || steps.iter().any(|step| step.caution.is_some()) {
            steps.len()
        } else {
            0
        }
    }

    pub(super) fn ready(&self, r: &Review) -> bool {
        self.acknowledged.len() == Self::required(r) && self.acknowledged.iter().all(|ack| *ack)
    }

    fn update(&mut self, time: f64, pressed: bool, active: bool) -> f32 {
        if !active || !self.checked {
            self.started = None;
        } else if pressed {
            self.started = Some(time);
        }
        let progress = self
            .started
            .map_or(0., |start| ((time - start) / HOLD_SECONDS).clamp(0., 1.));
        self.complete = progress >= 1.;
        if self.complete {
            self.started = None;
        }
        progress as f32
    }
}

/// Reject and the hold button, then one help line that changes with state.
pub(super) fn actions(ui: &mut Ui, r: &Review, c: &mut Consent) -> Option<Event> {
    ui.scope(|ui| hold(ui, r, c)).inner
}
fn hold(ui: &mut Ui, r: &Review, c: &mut Consent) -> Option<Event> {
    let mut event = None;
    ui.spacing_mut().item_spacing.y = ui::XS;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = ui::M;
        let third = ((ui.available_width() - ui::M) / 3.).floor();
        let size = vec2(third, ui::APPROVE);
        if ui::button_sized(ui, Kind::Secondary, "REJECT", true, size).clicked() {
            event = Some(Event::Reject);
        }
        let (rect, response) = ui.allocate_exact_size(
            vec2(ui.available_width(), ui::APPROVE),
            Sense::click_and_drag(),
        );
        let (time, pressed, down, focused) = ui.input(|i| {
            (
                i.time,
                i.pointer.primary_pressed(),
                i.pointer.primary_down(),
                i.focused,
            )
        });
        let active = focused
            && down
            && response.is_pointer_button_down_on()
            && response.contains_pointer()
            && ui.clip_rect().contains_rect(rect);
        let progress = c.update(time, pressed, active);
        if c.started.is_some() {
            ui.ctx().request_repaint();
        }
        // Sunken and neutral until every box is ticked, so before consent the
        // only strong colours on the page are the warnings.
        let (bg, fg) = if c.checked {
            (ui::PRIMARY, INK)
        } else {
            (ui::SUNKEN, ui::INK2)
        };
        ui.painter().rect_filled(rect, 8, bg);
        if progress > 0. {
            let clip = Rect::from_min_max(
                rect.min,
                pos2(rect.left() + rect.width() * progress, rect.bottom()),
            );
            ui.painter()
                .with_clip_rect(clip)
                .rect_filled(rect, 8, ui::HOLD);
        }
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            r.hold_label(),
            Role::Approve.font(),
            fg,
        );
        if c.checked {
            response.on_hover_cursor(egui::CursorIcon::PointingHand);
        }
        if c.complete {
            event = Some(Event::Approve);
        }
    });
    let help = if c.checked {
        format!(
            "Keep {} pressed for {HOLD_SECONDS} seconds. Letting go cancels.",
            r.hold_label()
        )
    } else if c.acknowledged.iter().all(|ack| *ack) {
        "Tick the box above first.".to_owned()
    } else {
        // The line under the final box already says which step boxes are open.
        String::new()
    };
    if !help.is_empty() {
        ui::label(ui, Role::Help, &help);
    }
    event
}

fn fingerprint_badge(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(28., 28.), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 8, surface::SAND);
    let pen = Stroke::new(1.6, surface::TEXT);
    for d in [-3., 3.] {
        let c = rect.center();
        p.line_segment([c + vec2(d + 1., -7.), c + vec2(d - 1., 7.)], pen);
        p.hline(c.x - 7. ..=c.x + 7., c.y + d, pen);
    }
}

pub(super) fn fingerprint(ui: &mut Ui, hash: &str) {
    // Equal lanes keep every eight-character group anchored as the window
    // changes width. Use ordinary labels so none of the digest is elided.
    egui::Frame::new()
        .inner_margin(ui::M)
        .corner_radius(9)
        .fill(surface::PAPER)
        .stroke((1., surface::BORDER))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let group = ui::width(ui, Role::Code, "00000000");
            let room = ui.available_width();
            let per_row = [4, 2, 1]
                .into_iter()
                .find(|n| *n as f32 * group + (n - 1) as f32 * ui::M <= room)
                .unwrap_or(1);
            ui.spacing_mut().item_spacing.y = ui::XS;
            let chars: Vec<char> = hash.chars().collect();
            for row in chars.chunks(per_row * 8) {
                ui.columns(per_row, |cols| {
                    for (col, block) in cols.iter_mut().zip(row.chunks(8)) {
                        col.vertical_centered(|ui| {
                            ui.label(ui::text(String::from_iter(block), Role::Code))
                        });
                    }
                });
            }
        });
}

pub(super) fn payment(ui: &mut Ui, r: &Review, c: &mut Consent) -> Option<Event> {
    let count = r.sections().len();
    sheet(
        ui,
        r.label(),
        surface::Picture::Paste,
        |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = ui::S;
                ui.label(ui::text("Claimed source:", Role::Help));
                ui.label(ui::text(r.claimed_client(), Role::Label));
                ui::tag(ui, "UNVERIFIED", Tone::Caution);
            });
            ui::label(
                ui,
                Role::Help,
                "The signer cannot confirm who sent this request.",
            );
        },
        |ui| {
            c.acknowledged.resize(Consent::required(r), false);
            for (index, s) in r.sections().iter().enumerate() {
                let ack = c.acknowledged.get_mut(index);
                card(ui, |ui| {
                    if count > 1 {
                        ui.horizontal(|ui| {
                            ui::tag(ui, &format!("Step {} of {count}", index + 1), Tone::Neutral);
                            let width = ((ui.available_width() - 4. * (count - 1) as f32)
                                / count as f32)
                                .min(24.);
                            if width >= 3. {
                                ui.spacing_mut().item_spacing.x = 4.;
                                for n in 0..count {
                                    let (rect, _) =
                                        ui.allocate_exact_size(vec2(width, 4.), Sense::hover());
                                    ui.painter().rect_filled(
                                        rect,
                                        2,
                                        if n == index {
                                            surface::TEXT
                                        } else {
                                            surface::BORDER
                                        },
                                    );
                                }
                            }
                        });
                    }
                    section(ui, s, index, r.label(), |ui| {
                        let Some(ack) = ack else { return };
                        ui::rule(ui);
                        ui.add_space(ui::M);
                        match s.caution {
                            // A risky step's own acknowledgement keeps the caution style.
                            Some(caution) => {
                                ui::tinted(ui, Tone::Caution, |ui| ui::tick(ui, ack, caution, true))
                            }
                            None => {
                                let wording = format!("I reviewed step {} of {count}.", index + 1);
                                ui::tick(ui, ack, &wording, true)
                            }
                        };
                    });
                });
            }
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    fingerprint_badge(ui);
                    ui::label(ui, Role::Heading, "Request fingerprint");
                    ui::tag(ui, "SHA-256", Tone::Neutral);
                });
                ui::label(
                    ui,
                    Role::Help,
                    "Match every character with your wallet. If any differ, press Reject.",
                );
                fingerprint(ui, r.request_hash());
            });

            let missing: Vec<String> = (c.acknowledged.iter().enumerate())
                .filter(|(_, ack)| !**ack)
                .map(|(index, _)| (index + 1).to_string())
                .collect();
            let status = match (count, missing.len()) {
                (0 | 1, 0) => None,
                (1, _) => Some((
                    Tone::Neutral,
                    "Tick the box under the details first.".to_owned(),
                )),
                (_, 0) => Some((Tone::Positive, format!("All {count} steps ticked."))),
                (_, n) => Some((
                    Tone::Neutral,
                    format!(
                        "Tick every step first. Still to tick: step{} {}.",
                        if n > 1 { "s" } else { "" },
                        missing.join(", ")
                    ),
                )),
            };
            let check = if r.sensitive_export() {
                "I checked the fingerprint and approve permanent viewing access."
            } else {
                "I checked every detail and matched the fingerprint on the requesting device."
            };
            let ready = c.ready(r);
            c.checked &= ready;
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = ui::XS;
                ui::tick(ui, &mut c.checked, check, ready);
                if let Some((tone, text)) = status {
                    ui::status(ui, tone, &text);
                }
            });
            actions(ui, r, c)
        },
    )
}

pub(super) fn blocked(ui: &mut Ui, why: &str, facts: Option<&Section>) -> Option<Event> {
    sheet(
        ui,
        "Request refused",
        surface::Picture::File,
        |ui| {
            ui::label(
                ui,
                Role::Body,
                "Nothing was signed and no reply was created. The vault is locked.",
            );
        },
        |ui| {
            ui::notice(ui, Tone::Problem, why);
            ui::label(ui, Role::Body, "Check the request in the wallet that sent it, and start a new one there if you still want it.");
            let back = ui::button(ui, Kind::Primary, "Back to vault", true).clicked();
            if let Some(refused) = facts {
                card(ui, |ui| {
                    ui::label(ui, Role::Heading, "Refused call");
                    section(ui, refused, 0, refused.title, |_| ());
                });
            }
            back.then_some(Event::Lock)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn consent_requires_a_new_continuous_hold_after_interruption() {
        let mut c = Consent::default();
        c.update(0., true, true);
        c.checked = true;
        c.update(2., false, true);
        assert!(!c.complete);
        c.update(3., true, true);
        assert!((c.update(3.625, false, true) - 0.5).abs() < 0.001);
        c.update(4., false, false);
        c.update(5., false, true);
        assert!(!c.complete);
        c.update(6., true, true);
        c.update(7.25, false, true);
        assert!(c.complete);
        c.update(8., false, true);
        assert!(!c.complete);
    }
}
