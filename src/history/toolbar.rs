//! Keep the query and dates in the unlocked Activity view. No saved searches.
use super::{
    search::{Filters, Hit, Period},
    *,
};
use egui::{vec2, Align, Align2, Layout, Sense, TextEdit};

const HINT: &str = "Search address, hash or date";

pub(super) fn show<'a>(
    ui: &mut Ui,
    filters: &mut Filters,
    log: &'a Log,
    clock: u64,
) -> (bool, Result<Vec<Hit<'a>>>) {
    ui.vertical(|ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing = vec2(ui::S, ui::S);
        let id = ui.make_persistent_id("activity-search");
        let mut changed = if ui.available_width() >= 620. {
            ui.horizontal_top(|ui| {
                let width = ui.available_width() - 360. - ui::S;
                let query = ui
                    .allocate_ui_with_layout(
                        vec2(width, ui::CONTROL),
                        Layout::top_down(Align::Min),
                        |ui| search(ui, id, &mut filters.query),
                    )
                    .inner;
                selector::show(ui, filters) || query
            })
            .inner
        } else {
            let query = search(ui, id, &mut filters.query);
            selector::show(ui, filters) || query
        };
        if filters.date == Period::Custom {
            changed |= ui.columns_const(|[left, right]| {
                let from = date(left, "From (UTC)", &mut filters.from);
                date(right, "Through (UTC)", &mut filters.through) || from
            });
        }
        let entries = filters.matches(log, clock);
        if filters.active() {
            let reset = ui
                .allocate_ui_with_layout(
                    vec2(ui.available_width(), ui::SMALL),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        if let Ok(matches) = &entries {
                            let total = log.entries.len();
                            let label = if total == 1 { "request" } else { "requests" };
                            ui::label(
                                ui,
                                Role::Label,
                                &format!("{} of {total} {label}", matches.len()),
                            );
                        } else {
                            ui::label(ui, Role::Label, "Check date range");
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui::button_sized(ui, Kind::Quiet, "Reset", true, vec2(0., ui::SMALL))
                                .on_hover_text("Reset search, status and date")
                                .clicked()
                        })
                        .inner
                    },
                )
                .inner;
            if reset {
                *filters = Filters::default();
                ui.ctx().request_repaint();
                return (true, filters.matches(log, clock));
            }
        }
        (changed, entries)
    })
    .inner
}

fn search(ui: &mut Ui, id: egui::Id, query: &mut String) -> bool {
    let find = ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F));
    let shortcut = if cfg!(target_os = "macos") {
        "⌘ F"
    } else {
        "Ctrl F"
    };
    let hint = query.is_empty() && ui.available_width() >= 300.;
    // Position decorations against the complete field, even when partly scrolled.
    let margin = egui::Margin {
        left: 40,
        right: match (hint, query.is_empty()) {
            (true, _) => 64,
            (false, true) => 12,
            _ => 40,
        },
        top: 8,
        bottom: 8,
    };
    let mut edit = field(query, HINT).id(id).margin(margin).show(ui);
    if find {
        edit.response.request_focus();
        edit.response
            .scroll_to_me_animation(Some(Align::Min), egui::style::ScrollAnimation::none());
        edit.state
            .cursor
            .set_range(Some(egui::text::CursorRange::select_all(&edit.galley)));
    }
    // egui stores the editor's undo buffer beyond the lifetime of this screen.
    edit.state.clear_undoer();
    edit.state.store(ui.ctx(), id);
    let rect = edit.response.rect + margin;
    let c = rect.left_center() + vec2(19., -1.);
    let pen = (1.7, ui::INK2);
    ui.painter().circle_stroke(c, 6., pen);
    ui.painter()
        .line_segment([c + vec2(4., 4.), c + vec2(9., 9.)], pen);
    if !query.is_empty() {
        let center = rect.right_center() - vec2(20., 0.);
        let button = egui::Rect::from_center_size(center, vec2(ui::SMALL, ui::SMALL));
        let response = ui
            .interact(button, id.with("clear"), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text("Clear search");
        response.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Clear search")
        });
        if response.hovered() || response.has_focus() {
            ui.painter().circle_filled(center, 12., surface::SAND);
        }
        for dy in [4., -4.] {
            ui.painter()
                .line_segment([center - vec2(4., dy), center + vec2(4., dy)], pen);
        }
        if response.clicked() {
            query.clear();
            edit.response.request_focus();
            return true;
        }
    } else if hint && !edit.response.has_focus() {
        let center = rect.right_center() - vec2(32., 0.);
        let key = egui::Rect::from_center_size(center, vec2(44., 24.));
        ui.painter().rect_filled(key, 6, surface::SAND);
        ui.painter().text(
            center,
            Align2::CENTER_CENTER,
            shortcut,
            Role::Caption.font(),
            ui::INK2,
        );
    }
    edit.response.changed()
}

fn field<'a>(text: &'a mut String, hint: &str) -> TextEdit<'a> {
    TextEdit::singleline(text)
        .hint_text(ui::text(hint, Role::Help))
        .char_limit(256)
        .font(Role::Value.font())
        .desired_width(f32::INFINITY)
        .min_size(vec2(0., ui::CONTROL))
        .vertical_align(Align::Center)
}

fn date(ui: &mut Ui, label: &str, value: &mut String) -> bool {
    ui.spacing_mut().item_spacing.y = ui::XS;
    let label = ui::label(ui, Role::Label, label);
    let mut edit = field(value, "YYYY-MM-DD")
        .margin(vec2(ui::M, ui::S))
        .show(ui);
    edit.state.clear_undoer();
    edit.state.store(ui.ctx(), edit.response.id);
    edit.response.labelled_by(label.id).changed()
}
