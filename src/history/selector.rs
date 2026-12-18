//! Status and date pickers. egui owns only popup visibility and focus.
//! The unlocked Activity view owns both choices.
use super::{
    search::{Filters, Period},
    *,
};
use egui::{vec2, AboveOrBelow, Align2, Sense, Stroke, StrokeKind, WidgetInfo, WidgetType};

#[derive(Clone, Copy)]
enum Icon {
    Status,
    Calendar,
}

pub(super) fn show(ui: &mut Ui, filters: &mut Filters) -> bool {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = ui::S;
        ui.spacing_mut().menu_margin = egui::Margin::same(4);
        ui.visuals_mut().menu_corner_radius = egui::CornerRadius::same(12);
        ui.visuals_mut().window_stroke = Stroke::new(1., surface::BORDER);
        let width = ((ui.available_width() - ui::S) * 0.5).floor();
        let status = picker(
            ui,
            width,
            Icon::Status,
            &mut filters.status,
            &[
                (None, "All statuses"),
                (Some(Outcome::Approved), "Approved"),
                (Some(Outcome::Rejected), "Rejected"),
                (Some(Outcome::Cancelled), "Cancelled"),
                (Some(Outcome::Expired), "Expired"),
                (Some(Outcome::Failed), "Failed"),
                (Some(Outcome::Blocked), "Blocked"),
            ],
        );
        let date = picker(
            ui,
            width,
            Icon::Calendar,
            &mut filters.date,
            &[
                (Period::Any, "Any date"),
                (Period::Today, "Today"),
                (Period::Week, "Last 7 days"),
                (Period::Month, "Last 30 days"),
                (Period::Custom, "Custom range"),
            ],
        );
        status || date
    })
    .inner
}

fn picker<T: Copy + Eq>(
    ui: &mut Ui,
    width: f32,
    icon: Icon,
    current: &mut T,
    choices: &[(T, &str)],
) -> bool {
    let (rect, button) = ui.allocate_exact_size(vec2(width, ui::CONTROL), Sense::click());
    let popup = button.id.with("choices");
    if button.clicked() {
        ui.memory_mut(|m| m.toggle_popup(popup));
    }
    let open = ui.memory(|m| m.is_popup_open(popup));
    let active = *current != choices[0].0;
    let label = choices.iter().find(|(v, _)| v == current).unwrap().1;
    button.widget_info(|| WidgetInfo::labeled(WidgetType::ComboBox, true, label));
    let button = button.on_hover_cursor(egui::CursorIcon::PointingHand);
    let p = ui.painter();
    let accent = Color::from_rgb(0x99, 0x42, 0x19);
    let (fill, edge) = if active {
        (Color::from_rgb(0xff, 0xed, 0xdf), accent)
    } else if open || button.hovered() {
        (surface::SAND, surface::TEXT)
    } else {
        (Color::WHITE, ui::EDGE)
    };
    p.rect(rect, 9, fill, (1., edge), StrokeKind::Inside);
    if button.has_focus() && !open {
        p.rect_stroke(
            rect.expand(2.),
            11,
            (2., surface::TEXT),
            StrokeKind::Outside,
        );
    }
    let pad = if width < 174. { ui::S } else { ui::M };
    symbol(
        p,
        rect.left_center() + vec2(pad + 8., 0.),
        icon,
        if active { accent } else { surface::MUTED },
    );
    p.text(
        rect.left_center() + vec2(pad + 24., 0.),
        Align2::LEFT_CENTER,
        label,
        Role::Button.font(),
        surface::TEXT,
    );
    let c = rect.right_center() - vec2(pad + 5., 0.);
    let y = if open { -2. } else { 2. };
    p.line(
        vec![c - vec2(4., y), c + vec2(0., y), c + vec2(4., -y)],
        (1.6, surface::TEXT),
    );
    if !open {
        return false;
    }
    if !ui.is_rect_visible(rect) {
        ui.memory_mut(|m| m.close_popup());
        return false;
    }

    // Fit the whole list in the visible scroll viewport. Reserve the popup
    // frame's padding and border before sizing individual options.
    let clip = ui.clip_rect().intersect(ui.ctx().screen_rect());
    let below = clip.bottom() - rect.bottom();
    let above = rect.top() - clip.top();
    let n = choices.len() as f32;
    let margin = egui::Frame::popup(ui.style()).total_margin().sum().y;
    let side = if below >= 36. * n + margin || below >= above {
        AboveOrBelow::Below
    } else {
        AboveOrBelow::Above
    };
    let height = ((below.max(above) - margin) / n).floor().clamp(24., 36.);
    let picked = egui::popup::popup_above_or_below_widget(
        ui,
        popup,
        &button,
        side,
        egui::popup::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            let mut picked = None;
            for &(value, text) in choices {
                let selected = value == *current;
                let option = option(ui, text, selected, height);
                if selected && button.clicked() && button.has_focus() {
                    option.request_focus();
                }
                if option.clicked() {
                    if !option.clicked_by(egui::PointerButton::Primary) {
                        button.request_focus();
                    }
                    picked = Some(value);
                }
            }
            picked
        },
    )
    .flatten();
    let Some(value) = picked else { return false };
    ui.memory_mut(|m| m.close_popup());
    let changed = *current != value;
    *current = value;
    changed
}

fn option(ui: &mut Ui, label: &str, selected: bool, height: f32) -> egui::Response {
    let (r, response) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    let p = ui.painter();
    if selected || response.hovered() {
        p.rect_filled(r, 7, if selected { surface::SAND } else { ui::SUNKEN });
    }
    if response.has_focus() {
        p.rect_stroke(r, 7, (2., surface::TEXT), StrokeKind::Inside);
    }
    p.text(
        r.left_center() + vec2(10., 0.),
        Align2::LEFT_CENTER,
        label,
        Role::Button.font(),
        surface::TEXT,
    );
    if selected {
        let c = r.right_center() - vec2(15., 0.);
        p.line(
            vec![c - vec2(5., 0.), c + vec2(-1.5, 3.5), c + vec2(5., -4.)],
            (1.8, surface::TEXT),
        );
    }
    response
        .widget_info(|| WidgetInfo::selected(WidgetType::SelectableLabel, true, selected, label));
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn symbol(p: &egui::Painter, c: egui::Pos2, icon: Icon, ink: Color) {
    let pen = Stroke::new(1.55, ink);
    let at = |x, y| c + vec2(x, y);
    match icon {
        Icon::Status => {
            for (x, y) in [(-3., -4.), (3., 4.)] {
                p.line_segment([at(-8., y), at(x - 2.4, y)], pen);
                p.circle_stroke(at(x, y), 2.4, pen);
                p.line_segment([at(x + 2.4, y), at(8., y)], pen);
            }
        }
        Icon::Calendar => {
            p.rect_stroke(
                egui::Rect::from_min_max(at(-7.5, -6.), at(7.5, 7.5)),
                2,
                pen,
                StrokeKind::Middle,
            );
            p.line_segment([at(-7.5, -2.), at(7.5, -2.)], pen);
            for x in [-3.5, 3.5] {
                p.line_segment([at(x, -8.), at(x, -4.)], pen);
            }
            p.circle_filled(at(-3., 2.), 1.35, ink);
        }
    }
}
