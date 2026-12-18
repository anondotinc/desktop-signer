//! Activity is scoped to the unlocked vault. Keep selections in this view
//! so locking drops both the decoded entries and the open detail panel.
use super::*;
use crate::{
    review_ui,
    surface::{self, Picture},
};
use egui::{vec2, Align, Layout, Sense, Stroke, StrokeKind};

mod save;

const PAGE_SIZE: usize = 8;

enum Action {
    Export,
    Save,
    Refresh,
    Pause(bool),
    Clear,
}

enum Landing {
    Top,
    Selected,
    Changed,
}

pub(crate) struct View {
    landing: Landing,
    log: crate::Result<Log>,
    filters: search::Filters,
    page: usize,
    expanded: Option<usize>,
    confirming: bool,
    export: Option<export_ui::Options>,
    pending: Option<save::Pending>,
    reveal_feedback: bool,
    feedback: Option<(Tone, String)>,
}

impl View {
    pub(super) fn new(log: crate::Result<Log>) -> Self {
        Self {
            log,
            filters: search::Filters::default(),
            landing: Landing::Top,
            page: 0,
            expanded: None,
            confirming: false,
            export: None,
            pending: None,
            reveal_feedback: false,
            feedback: None,
        }
    }

    pub(super) fn reveal(&mut self, target: &Entry) {
        let Ok(log) = &self.log else { return };
        // A fingerprint can recur, including with different decisions. Only
        // select the exact row and only if the current log identifies it uniquely.
        let mut matches = log
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| *entry == target);
        if let (Some((index, _)), None) = (matches.next(), matches.next()) {
            self.page = index / PAGE_SIZE;
            self.expanded = Some(index);
            self.landing = Landing::Selected;
        } else {
            self.landing = Landing::Changed;
        }
    }

    pub(crate) fn show(&mut self, ui: &mut Ui, clock: u64, wallet: &Wallet) -> Option<Event> {
        let action = review_ui::sheet(
            ui,
            "Activity",
            Picture::Paste,
            |ui| {
                ui::value(ui, Role::Value, &wallet.display_address());
                ui::label(
                    ui,
                    Role::Help,
                    "Encrypted on this computer. Times in UTC. No blockchain status.",
                );
            },
            |ui| self.content(ui, clock),
        );
        if let Some(action) = action {
            // Mutate only the requested setting on the latest stored log.
            let key = wallet.history_key();
            let result = match action {
                Action::Save => return Some(Event::SaveActivity(clock)),
                Action::Export => unreachable!("Handled inline"),
                Action::Refresh => storage::load(key),
                Action::Pause(paused) => storage::update(key, |log| log.paused = paused),
                Action::Clear => storage::update(key, |log| log.entries.clear()),
            };
            // A reload can reorder entries. Keep the current search, but never
            // carry a page or an expanded index over to the replacement log.
            let mut next = Self::new(result);
            if next.log.as_ref().is_ok_and(|log| !log.entries.is_empty()) {
                next.filters = std::mem::take(&mut self.filters);
            }
            *self = next;
            ui.ctx().request_repaint();
        }
        None
    }

    fn content(&mut self, ui: &mut Ui, clock: u64) -> Option<Action> {
        let log = match &self.log {
            Ok(log) => log,
            Err(error) => {
                ui::notice(ui, Tone::Problem, error);
                return ui::button(ui, Kind::Secondary, "Refresh", true)
                    .clicked()
                    .then_some(Action::Refresh);
            }
        };
        if self.pending.is_some() {
            ui::notice(
                ui,
                Tone::Neutral,
                "Choose where to save the unencrypted activity file. Locking cancels the export.",
            );
            return None;
        }
        if matches!(self.landing, Landing::Changed) {
            ui::notice(
                ui,
                Tone::Neutral,
                "Couldn’t identify that review in the latest activity. Showing the full list.",
            );
        }
        let opened = match controls(ui, log, &mut self.confirming) {
            Some(Action::Export) => {
                self.feedback = None;
                let opened = self.export.is_none();
                self.export = opened.then(|| export_ui::Options {
                    format: export::Format::Csv,
                    filtered: self.filters.active(),
                });
                opened
            }
            Some(action) => return Some(action),
            None => false,
        };
        if self.confirming {
            self.export = None;
            self.feedback = None;
        }
        if log.entries.is_empty() {
            if log.paused {
                empty(
                    ui,
                    "Activity is paused",
                    "Resume to save new requests on this computer.",
                );
            } else {
                empty(
                    ui,
                    "No activity yet",
                    &format!("This computer saves up to {LIMIT} request summaries for this vault."),
                );
            }
            return None;
        }
        let top = ui.cursor().min;
        let (changed, entries) = toolbar::show(ui, &mut self.filters, log, clock);
        if changed {
            self.landing = Landing::Top;
            self.page = 0;
            self.expanded = None;
            self.confirming = false;
            self.feedback = None;
            // Never widen a pending export by clearing the last search criterion.
            if !self.filters.active() {
                self.export = None;
            } else if let Some(options) = &mut self.export {
                options.filtered = true;
            }
        }
        if let Some((tone, text)) = &self.feedback {
            let notice = ui.scope(|ui| ui::notice(ui, *tone, text));
            if std::mem::take(&mut self.reveal_feedback) {
                notice.response.scroll_to_me(None);
            }
        }
        if let Some(options) = &mut self.export {
            let matches = self
                .filters
                .active()
                .then(|| entries.as_ref().map_or(0, Vec::len));
            let panel = ui.scope(|ui| export_ui::show(ui, options, log.entries.len(), matches));
            if opened {
                panel.response.scroll_to_me(None);
            }
            match panel.inner {
                Some(export_ui::Action::Save) => return Some(Action::Save),
                Some(export_ui::Action::Cancel) => {
                    self.export = None;
                    self.feedback = None;
                }
                None => {}
            }
        }
        let entries = match entries {
            Err(error) => {
                ui::status(ui, Tone::Problem, error);
                return None;
            }
            Ok(entries) if entries.is_empty() => {
                empty(
                    ui,
                    "No matching requests",
                    "Try another search or reset the filters to see all activity.",
                );
                return None;
            }
            Ok(entries) => entries,
        };
        // A rolling UTC date filter can change at midnight without any input.
        self.page = self.page.min((entries.len() - 1) / PAGE_SIZE);
        let start = self.page * PAGE_SIZE;
        for &search::Hit { index, detail } in entries.iter().skip(start).take(PAGE_SIZE) {
            let entry = &log.entries[index];
            let open = self.expanded == Some(index);
            if open && matches!(self.landing, Landing::Selected) {
                ui.scroll_to_cursor_animation(
                    Some(Align::Min),
                    egui::style::ScrollAnimation::none(),
                );
                self.landing = Landing::Top;
            }
            if request(ui, index, entry, open, detail) {
                self.landing = Landing::Top;
                self.expanded = (!open).then_some(index);
                self.confirming = false;
            }
        }
        if entries.len() > PAGE_SIZE {
            let end = (start + PAGE_SIZE).min(entries.len());
            let old = self.page;
            ui.horizontal(|ui| {
                if ui::button(ui, Kind::Secondary, "Newer", start > 0).clicked() {
                    self.page -= 1;
                }
                ui::label(
                    ui,
                    Role::Help,
                    &format!("{}–{end} of {}", start + 1, entries.len()),
                );
                if ui::button(ui, Kind::Secondary, "Older", end < entries.len()).clicked() {
                    self.page += 1;
                }
            });
            if self.page != old {
                self.expanded = None;
                self.confirming = false;
                ui.scroll_to_rect(
                    egui::Rect::from_min_size(top, vec2(1., 1.)),
                    Some(Align::Min),
                );
            }
        }
        None
    }
}

fn controls(ui: &mut Ui, log: &Log, confirming: &mut bool) -> Option<Action> {
    let count = log.entries.len();
    if *confirming {
        ui::notice(
            ui,
            Tone::Caution,
            "Clear all activity for this vault?\nThis includes hidden requests. Clearing the list cannot revoke a signature.",
        );
        return ui
            .horizontal(|ui| {
                if ui::button(ui, Kind::Secondary, "Cancel", true).clicked() {
                    *confirming = false;
                }
                ui::button(ui, Kind::Secondary, "Confirm clear", true)
                    .clicked()
                    .then_some(Action::Clear)
            })
            .inner;
    }
    let summary = |ui: &mut Ui| {
        if log.paused {
            ui::tag(ui, "Paused", Tone::Caution);
        } else if count == 0 {
            ui::label(ui, Role::Heading, "Recording on");
        } else {
            ui::label(ui, Role::Heading, &format!("{count} saved"));
            if ui.available_width() > 520. {
                ui::label(ui, Role::Help, &format!("Up to {LIMIT} per vault"));
            }
        }
    };
    // A display scale change can briefly shrink the viewport below 440.
    let split = ui.available_width() < 400. && count > 0;
    if split
        && ui
            .horizontal(|ui| {
                summary(ui);
                ui.with_layout(Layout::right_to_left(Align::Center), export_ui::button)
                    .inner
            })
            .inner
    {
        return Some(Action::Export);
    }
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), ui::CONTROL),
        Layout::left_to_right(Align::Center),
        |ui| {
            if !split {
                summary(ui);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let compact = ui.available_width() < 400.;
                ui.spacing_mut().item_spacing.x = if compact { ui::S } else { ui::L };
                if !split && count > 0 && export_ui::button(ui) {
                    return Some(Action::Export);
                }
                if count > 0 && ui::button(ui, Kind::Quiet, "Clear history", true).clicked() {
                    *confirming = true;
                }
                let label = if log.paused { "Resume" } else { "Pause" };
                if ui::button(
                    ui,
                    if compact {
                        Kind::Quiet
                    } else {
                        Kind::Secondary
                    },
                    label,
                    true,
                )
                .clicked()
                {
                    return Some(Action::Pause(!log.paused));
                }
                ui::button(ui, Kind::Quiet, "Refresh", true)
                    .clicked()
                    .then_some(Action::Refresh)
            })
            .inner
        },
    )
    .inner
}

fn empty(ui: &mut Ui, title: &str, hint: &str) {
    review_ui::card(ui, |ui| {
        ui.vertical_centered(|ui| {
            ui.spacing_mut().item_spacing.y = ui::S;
            ui.add_space(ui::S);
            let (r, _) = ui.allocate_exact_size(vec2(52., 52.), Sense::hover());
            let c = r.center();
            let p = ui.painter();
            p.circle_filled(c, 26., surface::SAND);
            let pen = Stroke::new(1.8, surface::TEXT);
            p.circle_stroke(c, 12., pen);
            p.line(vec![c - vec2(0., 7.), c, c + vec2(6., 3.)], pen);
            p.circle_filled(c, 2.5, surface::ORANGE);
            ui::label(ui, Role::Heading, title);
            ui::label(ui, Role::Help, hint);
            ui.add_space(ui::S);
        });
    });
}

pub(super) fn timestamp(at: u64, seconds: bool) -> String {
    let Some(t) = i64::try_from(at)
        .ok()
        .and_then(|at| ::time::OffsetDateTime::from_unix_timestamp(at).ok())
    else {
        return "Time unavailable".to_owned();
    };
    if !seconds {
        return format!("{}  {:02}:{:02} UTC", t.date(), t.hour(), t.minute());
    }
    format!(
        "{}  {:02}:{:02}:{:02} UTC",
        t.date(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

// Show a short destination only in the list. The expanded card always
// renders the full original field and never shortens an amount.
fn amount_line(ui: &mut Ui, step: &Step, preview: bool) {
    let Some(amount) = &step.amount else { return };
    let recipient = step
        .fields
        .iter()
        .find(|(name, _)| matches!(name.as_str(), "To" | "Spender"));
    if let Some((label, value)) = recipient.filter(|(_, value)| {
        preview
            && value.len() == 42
            && value.starts_with("0x")
            && value.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit)
    }) {
        let short = format!("{}…{}", &value[..6], &value[38..]);
        let label = if label == "To" { "to" } else { "Spender" };
        let width = ui::width(ui, Role::Code, amount)
            + ui::width(ui, Role::Help, label)
            + ui::width(ui, Role::Value, &short)
            + 2. * ui::S;
        if width <= ui.available_width() {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = ui::S;
                ui::label(ui, Role::Code, amount);
                ui::label(ui, Role::Help, label);
                ui.label(ui::text(short, Role::Value).color(surface::MUTED));
            });
            return;
        }
    }
    ui::value(ui, Role::Code, amount);
}

fn request(ui: &mut Ui, index: usize, e: &Entry, open: bool, matched: Option<&str>) -> bool {
    review_ui::card(ui, |ui| {
        let row = ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = ui::M;
            icon(ui, e);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = ui::XS;
                let status = e.outcome_label();
                let tone = e.outcome.tone();
                let width = ui.available_width()
                    - ui::width(ui, Role::Tag, status)
                    - 2. * ui::S
                    - 2. * ui::M
                    - 16.;
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        ui::label(ui, Role::Heading, &e.title);
                    });
                    ui::tag(ui, status, tone);
                    let (r, _) = ui.allocate_exact_size(vec2(16., 22.), Sense::hover());
                    let c = r.center();
                    let dy = if open { -2. } else { 2. };
                    ui.painter().line(
                        vec![c - vec2(5., dy), c + vec2(0., dy), c + vec2(5., -dy)],
                        (1.7, surface::MUTED),
                    );
                });
                if e.step_count > 1 {
                    ui::label(ui, Role::Label, &format!("{} steps", e.step_count));
                } else if let Some(step) = e.steps.first().filter(|_| !e.private) {
                    amount_line(ui, step, !open);
                }
                if let Some(name) = matched {
                    ui::label(ui, Role::Label, &format!("Matched · {name}"));
                }
                let when = timestamp(e.at, true);
                let mut route = e.route.label().to_owned();
                if let Some(network) = &e.network {
                    route.push_str("  ·  ");
                    route.push_str(network);
                }
                let meta = format!("{when}  ·  {route}");
                if ui::width(ui, Role::Help, &meta) <= ui.available_width() {
                    ui::label(ui, Role::Help, &meta);
                } else {
                    ui::label(ui, Role::Help, &format!("{when}\n{route}"));
                }
            });
        });
        let inset = if ui::narrow(ui) { 16. } else { 20. };
        let rect = row.response.rect.expand(if open { ui::S } else { inset });
        let id = ui.make_persistent_id(("request", index));
        let r = ui
            .interact(rect, id, Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        r.widget_info(|| {
            egui::WidgetInfo::selected(egui::WidgetType::CollapsingHeader, true, open, &e.title)
        });
        if r.has_focus() || (r.hovered() && !open) {
            let pen = if r.has_focus() {
                (2., surface::TEXT)
            } else {
                (1., surface::BORDER)
            };
            ui.painter().rect_stroke(rect, 13, pen, StrokeKind::Inside);
        }
        if open {
            details(ui, e);
        }
        r.clicked()
    })
}

fn details(ui: &mut Ui, e: &Entry) {
    ui::rule(ui);
    let decision = match e.outcome {
        Outcome::Approved => {
            "The signer created a reply. Check your wallet for delivery or payment status."
        }
        Outcome::Rejected => "You rejected this request.",
        Outcome::Cancelled => "Review ended before you made a decision.",
        Outcome::Expired => "The request expired before approval.",
        Outcome::Blocked => "The signer refused this request before review.",
        Outcome::Failed => "The signer could not complete approval.",
    };
    ui::label(ui, Role::Help, decision);
    if let Some(client) = &e.client {
        ui.horizontal_wrapped(|ui| {
            ui::label(ui, Role::Help, "Claimed source");
            ui::label(ui, Role::Label, client);
            ui::tag(ui, "Unverified", Tone::Caution);
        });
    }
    if e.private {
        ui::label(
            ui,
            Role::Help,
            "Private amounts and addresses are omitted from activity.",
        );
    } else {
        if matches!(
            e.kind,
            Some(ReviewKind::Transaction | ReviewKind::Delegation | ReviewKind::Bundle)
        ) && e.steps.len() < e.step_count
        {
            let saved = e.steps.len();
            let total = e.step_count;
            ui::status(
                ui,
                Tone::Caution,
                &format!("Only {saved} of {total} steps were saved."),
            );
        }
        for (i, step) in e.steps.iter().enumerate() {
            if e.step_count > 1 {
                ui::tag(
                    ui,
                    &format!("Step {} of {}", i + 1, e.step_count),
                    Tone::Neutral,
                );
            }
            if step.title != e.title || e.step_count > 1 {
                ui::label(ui, Role::Heading, &step.title);
            }
            if let Some(amount) = step.amount.as_deref().filter(|_| e.step_count > 1) {
                ui::value(ui, Role::Code, amount);
            }
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.y = 0.;
                for (name, value) in &step.fields {
                    ui::rule(ui);
                    review_ui::row(ui, name, value);
                }
            });
        }
    }
    if let Some(hash) = &e.transaction_hash {
        ui::label(ui, Role::Heading, "Signed transaction hash");
        ui::inset(ui, |ui| {
            ui.set_width(ui.available_width());
            ui::value(ui, Role::Value, hash);
        });
    }
    if let Some(hash) = &e.fingerprint {
        ui::label(ui, Role::Heading, "Request fingerprint");
        review_ui::fingerprint(ui, hash);
    }
}

pub(super) fn icon(ui: &mut Ui, e: &Entry) {
    let (r, _) = ui.allocate_exact_size(vec2(40., 40.), Sense::hover());
    let c = r.center();
    let p = ui.painter();
    let at = |x, y| c + vec2(x, y);
    let pen = Stroke::new(1.7, surface::TEXT);
    let line = |pts: &[(f32, f32)]| p.line(pts.iter().map(|&(x, y)| at(x, y)).collect(), pen);
    if e.private {
        p.rect_filled(r, 12, Color::from_rgb(210, 241, 225));
        line(&[
            (0., -9.),
            (8., -6.),
            (7., 2.),
            (4., 7.),
            (0., 10.),
            (-4., 7.),
            (-7., 2.),
            (-8., -6.),
            (0., -9.),
        ]);
        p.circle_filled(at(0., -1.), 2., surface::TEXT);
        p.vline(c.x, c.y..=c.y + 4., pen);
    } else if e.kind == Some(ReviewKind::Bundle) {
        p.rect_filled(r, 12, Color::from_rgb(232, 224, 252));
        line(&[(-9., -4.), (0., -9.), (9., -4.), (0., 1.), (-9., -4.)]);
        for y in [0., 4.] {
            line(&[(-9., y), (0., y + 5.), (9., y)]);
        }
    } else if e.kind == Some(ReviewKind::Account) {
        p.rect_filled(r, 12, Color::from_rgb(214, 238, 240));
        line(&[(4., -6.), (-6., 0.), (4., 6.)]);
        for dot in [at(5., -6.), at(-6., 0.), at(5., 6.)] {
            p.circle_filled(dot, 3., surface::TEXT);
        }
    } else if e
        .steps
        .first()
        .is_some_and(|s| s.fields.iter().any(|(name, _)| name == "Spender"))
    {
        p.rect_filled(r, 12, Color::from_rgb(255, 234, 182));
        for (x, y) in [(-3., -4.), (3., 4.)] {
            line(&[(-9., y), (9., y)]);
            p.circle(at(x, y), 2.7, Color::WHITE, pen);
        }
    } else if e.kind == Some(ReviewKind::Transaction) {
        p.rect_filled(r, 12, Color::from_rgb(255, 224, 200));
        line(&[(-7., 7.), (7., -7.)]);
        line(&[(-5., -7.), (7., -7.), (7., 5.)]);
    } else if matches!(
        e.kind,
        Some(
            ReviewKind::Setup
                | ReviewKind::SignIn
                | ReviewKind::ViewingKey
                | ReviewKind::Delegation
        )
    ) {
        p.rect_filled(r, 12, surface::SAND);
        p.circle_stroke(at(4., -4.), 5., pen);
        line(&[(0., 0.), (-8., 8.), (-4., 8.)]);
        line(&[(-5., 5.), (-2., 5.)]);
    } else {
        p.rect_filled(r, 12, Color::from_rgb(220, 234, 251));
        p.rect_stroke(r.shrink2(vec2(13., 11.)), 2, pen, StrokeKind::Middle);
        line(&[(-3., -3.), (3., -3.)]);
        line(&[(-3., 1.), (3., 1.)]);
        line(&[(-3., 5.), (0., 5.)]);
    }
}
