//! Onboarding-only components. The review surface continues to use the shared kit.
use super::*;
use egui::{pos2, vec2, Align2, Painter, Pos2, Rect, Sense, Stroke, StrokeKind};

use crate::surface::{self, BORDER, MUTED, ORANGE, SAND, TEXT};

pub(super) struct Story {
    pub picture: Picture,
    pub title: &'static str,
    pub lead: &'static str,
    pub sequence: &'static [&'static str],
    pub at: usize,
}

pub(super) fn page(
    ui: &mut Ui,
    view: f32,
    story: Story,
    exit: Option<&str>,
    body: impl FnOnce(&mut Ui) -> Option<Event>,
) -> Option<Event> {
    let compact_form =
        matches!((story.sequence.len(), story.at), (4, 0)) || (exit.is_none() && story.at == 1);
    surface::layout(
        ui,
        view,
        |ui, layout| {
            let small = layout.compact && compact_form;
            surface::hero(ui, layout, story.picture, story.title, story.lead, small);
        },
        |ui, layout| {
            if layout.compact && compact_form {
                ui.spacing_mut().item_spacing.y = 8.;
            }
            let back = progress(ui, &story, exit);
            ui::message(ui);
            let event = body(ui);
            if back {
                Some(Event::Previous)
            } else {
                event
            }
        },
    )
}

fn progress(ui: &mut Ui, story: &Story, exit: Option<&str>) -> bool {
    let clicked = ui
        .horizontal(|ui| {
            let auxiliary = exit.unwrap_or("What is a vault?");
            let back_width = ui::width(ui, Role::Button, auxiliary) + 34.;
            let w = ui.available_width() - back_width;
            let (r, _) = ui.allocate_exact_size(vec2(w, 32.), Sense::hover());
            let p = ui.painter();
            let words = story.sequence;
            let labels = words
                .iter()
                .map(|s| ui::width(ui, Role::Label, s))
                .sum::<f32>();
            let n = words.len() as f32;
            let short = w < labels + n * 30. + (n - 1.) * 16.;
            let mut x = r.left();
            let y = r.center().y;
            for (i, label) in words.iter().enumerate() {
                let current = i == story.at;
                let done = i < story.at;
                let c = pos2(x + 11., y);
                let bg = if done {
                    TEXT
                } else if current {
                    ORANGE
                } else {
                    SAND
                };
                p.circle_filled(c, 11., bg);
                if done {
                    Icon::Check.paint(p, c, Color::WHITE);
                } else {
                    p.text(
                        c,
                        Align2::CENTER_CENTER,
                        i + 1,
                        Role::Label.font(),
                        if current { TEXT } else { MUTED },
                    );
                }
                x += 22.;
                if !short {
                    x += 7.;
                    let text = p.text(
                        pos2(x, y),
                        Align2::LEFT_CENTER,
                        label,
                        Role::Label.font(),
                        if current { TEXT } else { MUTED },
                    );
                    x = text.right();
                }
                if i + 1 < words.len() {
                    let gap = if short {
                        14.
                    } else {
                        ((w - labels - 29. * n) / (n - 1.)).min(84.)
                    };
                    p.hline(
                        x + 4.0..=x + gap - 4.,
                        y,
                        (1., if done { TEXT } else { BORDER }),
                    );
                    x += gap;
                }
            }
            if short {
                p.text(
                    pos2(x + 10., y),
                    Align2::LEFT_CENTER,
                    words[story.at],
                    Role::Label.font(),
                    TEXT,
                );
            }
            ui.add_space(34. - ui.spacing().item_spacing.x);
            ui::button_sized(ui, Kind::Quiet, auxiliary, true, vec2(0., ui::SMALL)).clicked()
        })
        .inner;
    if exit.is_some() {
        return clicked;
    }
    let id = ui.make_persistent_id("about-vault");
    let mut help =
        egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false);
    if clicked {
        help.toggle(ui);
    }
    help.show_body_unindented(ui, |ui| {
        ui::label(ui, Role::Help, "One encrypted .anonvault file holds one account. Save it in Vaults to see it here each time you open the signer. You can also choose a file from another folder.");
        if let Some(dir) = vaults::folder() {
            ui::label(ui, Role::Label, "Vaults folder");
            ui::value(ui, Role::Value, &dir.to_string_lossy());
        }
    });
    false
}

#[derive(Clone, Copy)]
pub(super) enum Icon {
    Folder,
    Plus,
    Lock,
    Write,
    Check,
    Key,
    Arrow,
    Phrase,
}
impl Icon {
    fn paint(self, p: &Painter, c: Pos2, ink: Color) {
        let pen = Stroke::new(1.7, ink);
        let at = |x, y| c + vec2(x, y);
        let line = |points: &[(f32, f32)]| {
            p.line(points.iter().map(|&(x, y)| at(x, y)).collect(), pen);
        };
        match self {
            Self::Folder => {
                line(&[
                    (-8., 6.),
                    (-8., -6.),
                    (-2., -6.),
                    (0., -4.),
                    (7., -4.),
                    (7., -1.),
                ]);
                line(&[(-8., 6.), (-5., -1.), (9., -1.), (6., 6.), (-8., 6.)]);
            }
            Self::Plus => {
                line(&[(-6., 0.), (6., 0.)]);
                line(&[(0., -6.), (0., 6.)]);
            }
            Self::Check => line(&[(-5., 0.), (-1., 4.), (6., -4.)]),
            Self::Arrow => {
                line(&[(-7., 0.), (7., 0.)]);
                line(&[(1., -6.), (7., 0.), (1., 6.)]);
            }
            Self::Lock => {
                p.rect_stroke(
                    Rect::from_min_max(at(-7., -1.), at(7., 8.)),
                    2,
                    pen,
                    StrokeKind::Middle,
                );
                line(&[
                    (-4., -1.),
                    (-4., -5.),
                    (-2., -8.),
                    (2., -8.),
                    (4., -5.),
                    (4., -1.),
                ]);
                line(&[(0., 2.), (0., 5.)]);
            }
            Self::Key => {
                p.circle_stroke(at(3., -3.), 4.5, pen);
                line(&[(0., 0.), (-7., 7.), (-4., 7.), (-4., 4.), (-1., 4.)]);
            }
            Self::Write => {
                line(&[
                    (-7., 7.),
                    (-6., 3.),
                    (4., -7.),
                    (7., -4.),
                    (-3., 6.),
                    (-7., 7.),
                ]);
                line(&[(1., -4.), (4., -1.)]);
                line(&[(0., 7.), (8., 7.)]);
            }
            Self::Phrase => {
                for y in [-5., 0., 5.] {
                    p.circle_filled(at(-6., y), 1.25, ink);
                    line(&[(-2., y), (7., y)]);
                }
            }
        }
    }

    fn badge(self, p: &Painter, c: Pos2) {
        let (fill, ink) = match self {
            Self::Key | Self::Lock => (
                Color::from_rgb(0xd7, 0xed, 0xe3),
                Color::from_rgb(0x1b, 0x5b, 0x4e),
            ),
            Self::Check | Self::Phrase => (
                Color::from_rgb(0xe7, 0xe1, 0xfb),
                Color::from_rgb(0x58, 0x3f, 0x99),
            ),
            _ => (
                Color::from_rgb(0xff, 0xe1, 0xcd),
                Color::from_rgb(0x93, 0x3c, 0x14),
            ),
        };
        p.rect_filled(Rect::from_center_size(c, vec2(32., 32.)), 9, fill);
        self.paint(p, c, ink);
    }
}

fn button(
    ui: &mut Ui,
    size: egui::Vec2,
    label: &str,
    enabled: bool,
    primary: bool,
) -> egui::Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    let hover = enabled && response.hovered();
    let fill = if !enabled {
        ui::SUNKEN
    } else if !primary {
        Color::WHITE
    } else if hover {
        Color::from_rgb(0xff, 0x91, 0x58)
    } else {
        ORANGE
    };
    let edge = if primary {
        Stroke::NONE
    } else {
        Stroke::new(1., if hover { TEXT } else { BORDER })
    };
    ui.painter().rect(rect, 11, fill, edge, StrokeKind::Inside);
    if response.has_focus() {
        ui.painter()
            .rect_stroke(rect.expand(2.), 13, (2., TEXT), StrokeKind::Outside);
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

pub(super) fn action(ui: &mut Ui, icon: Icon, label: &str, enabled: bool) -> bool {
    let size = vec2(ui.available_width(), if ui::narrow(ui) { 44. } else { 48. });
    let r = button(ui, size, label, enabled, true);
    let ink = if enabled { TEXT } else { ui::INK2 };
    let c = r.rect.center();
    let w = ui::width(ui, Role::Heading, label);
    icon.paint(ui.painter(), c - vec2(w / 2. + 9., 0.), ink);
    ui.painter().text(
        c + vec2(14., 0.),
        Align2::CENTER_CENTER,
        label,
        Role::Heading.font(),
        ink,
    );
    enabled && r.clicked()
}

pub(super) fn choices(ui: &mut Ui, first: bool) -> Option<Event> {
    let compact = ui.available_width() < 476.;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing = vec2(if compact { 7. } else { 10. }, 10.);
        if first {
            ui::label(ui, Role::Heading, "No vault yet?");
        }
        ui.horizontal(|ui| {
            let width = (ui.available_width() - ui.spacing().item_spacing.x * 2.) / 3.;
            let mut event = None;
            for (icon, label, detail, mode) in [
                (Icon::Plus, "New wallet", "24 new words", Mode::Create),
                (
                    Icon::Phrase,
                    "Import phrase",
                    "Recovery words",
                    Mode::Phrase,
                ),
                (Icon::Key, "Import EVM key", "Public only", Mode::Key),
            ] {
                let response = button(
                    ui,
                    vec2(width, if compact { 78. } else { 112. }),
                    label,
                    true,
                    false,
                );
                let p = ui.painter();
                let r = response.rect;
                let pad = if compact { 8. } else { 14. };
                icon.badge(p, r.min + vec2(pad + 16., pad + 16.));
                let end = r.right_top() + vec2(-pad - 5., pad + 16.);
                p.line(
                    vec![end - vec2(2., 4.), end + vec2(2., 0.), end + vec2(-2., 4.)],
                    (1.6, MUTED),
                );
                let role = if compact { Role::Label } else { Role::Button };
                let start = r.min + vec2(pad, pad + 42.);
                p.text(start, Align2::LEFT_TOP, label, role.font(), TEXT);
                if !compact {
                    p.text(
                        start + vec2(0., 23.),
                        Align2::LEFT_TOP,
                        detail,
                        Role::Help.font(),
                        MUTED,
                    );
                }
                if response.clicked() {
                    event = Some(Event::Mode(mode));
                }
            }
            event
        })
        .inner
    })
    .inner
}

pub(super) fn tip(ui: &mut Ui, icon: Icon, title: &str, body: &str) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 12.;
        let (r, _) = ui.allocate_exact_size(vec2(32., 32.), Sense::hover());
        icon.badge(ui.painter(), r.center());
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 3.;
            ui::label(ui, Role::Heading, title);
            ui::label(ui, Role::Help, body);
        });
    });
}

fn vault_row(ui: &mut Ui, name: &str) -> bool {
    let width = ui.available_width();
    let mut job = egui::text::LayoutJob::simple(
        name.to_owned(),
        Role::Value.font(),
        TEXT,
        (width - 88.).max(1.),
    );
    job.wrap.break_anywhere = true;
    let galley = ui.fonts(|fonts| fonts.layout_job(job));
    let size = vec2(width, galley.size().y.max(32.) + 16.);
    let response = button(ui, size, name, true, false);
    let left = response.rect.left_center();
    let p = ui.painter();
    Icon::Lock.badge(p, left + vec2(28., 0.));
    p.galley(left + vec2(56., -galley.size().y / 2.), galley, TEXT);
    Icon::Arrow.paint(p, response.rect.right_center() - vec2(19., 0.), MUTED);
    response.clicked()
}

pub(super) fn vault_list(ui: &mut Ui, list: &mut vaults::List) -> Option<Event> {
    if let Some(warning) = list.warning {
        ui::notice(ui, Tone::Caution, warning);
    }
    if list.paths.is_empty() {
        return action(ui, Icon::Folder, "Choose vault file", true).then_some(Event::PickVault);
    }
    let mut event = None;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = ui::S;
        let heading = if ui.available_width() < 400. {
            "Saved vaults"
        } else {
            "Vaults on this computer"
        };
        ui.horizontal(|ui| {
            ui.set_height(ui::SMALL);
            ui::label(ui, Role::Heading, heading);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let size = vec2(0., ui::SMALL);
                if ui::button_sized(ui, Kind::Secondary, "Choose vault file", true, size).clicked()
                {
                    event = Some(Event::PickVault);
                }
                if ui::button_sized(ui, Kind::Quiet, "Refresh", true, size).clicked() {
                    *list = vaults::List::load();
                }
            });
        });
        // At the minimum height, leave room for navigation below the filenames.
        let count = if ui.ctx().screen_rect().height() < 580. && list.paths.len() > 3 {
            2
        } else {
            4
        };
        let pages = list.paths.len().div_ceil(count);
        list.page = list.page.min(pages.saturating_sub(1));
        for path in list.paths.iter().skip(list.page * count).take(count) {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if ui.push_id(path, |ui| vault_row(ui, &name)).inner {
                event = Some(Event::SelectVault(Some(path.clone())));
            }
        }
        if pages > 1 {
            ui.horizontal(|ui| {
                let size = vec2(0., ui::SMALL);
                if ui::button_sized(ui, Kind::Secondary, "Previous", list.page > 0, size).clicked()
                {
                    list.page = list.page.saturating_sub(1);
                }
                ui::label(ui, Role::Help, &format!("{} of {pages}", list.page + 1));
                if ui::button_sized(ui, Kind::Secondary, "Next", list.page + 1 < pages, size)
                    .clicked()
                {
                    list.page += 1;
                }
            });
        }
    });
    event
}

pub(super) fn selected_file(ui: &mut Ui, name: &str, copy: Option<&mut bool>) -> bool {
    let compact = copy.is_some() && ui::narrow(ui);
    egui::Frame::new()
        .fill(Color::WHITE)
        .stroke((1., BORDER))
        .corner_radius(10)
        .inner_margin(egui::Margin::symmetric(10, if compact { 4 } else { 10 }))
        .show(ui, |ui| {
            let change = ui
                .horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(32., 32.), Sense::hover());
                    Icon::Folder.badge(ui.painter(), r.center());
                    let rest =
                        ui::width(ui, Role::Button, "Change file") + ui.spacing().item_spacing.x;
                    ui.allocate_ui_with_layout(
                        vec2(ui.available_width() - rest, 32.),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_width(ui.available_width());
                            ui::value(ui, Role::Value, name);
                        },
                    );
                    ui::button_sized(ui, Kind::Quiet, "Change file", true, vec2(0., ui::SMALL))
                        .clicked()
                })
                .inner;
            if let Some(save) = copy {
                ui::tick(ui, save, "Save a copy in Vaults after unlock", true);
            }
            change
        })
        .inner
}

pub(super) fn word_grid(ui: &mut Ui, words: &str) {
    // English BIP39 words fit in eight monospace characters. Paint directly
    // so neither numbers nor words acquire selection or clipboard actions.
    let gap = 6.;
    let cols = if ui.available_width() >= 470. { 4 } else { 3 };
    let cell = (ui.available_width() + gap) / cols as f32;
    let height = if cols == 3 { 35. } else { 39. };
    let (r, _) = ui.allocate_exact_size(
        vec2(ui.available_width(), (24 / cols) as f32 * height - gap),
        Sense::hover(),
    );
    let p = ui.painter();
    for (i, word) in words.split_whitespace().enumerate() {
        let start = r.min + vec2((i % cols) as f32 * cell, (i / cols) as f32 * height);
        let tile = Rect::from_min_size(start, vec2(cell - gap, height - gap));
        p.rect(tile, 6, Color::WHITE, (1., BORDER), StrokeKind::Inside);
        p.text(
            tile.left_center() + vec2(6., 0.),
            Align2::LEFT_CENTER,
            format!("{:02}", i + 1),
            Role::Tag.font(),
            MUTED,
        );
        p.text(
            tile.left_center() + vec2(29., 0.),
            Align2::LEFT_CENTER,
            word,
            Role::Code.font(),
            TEXT,
        );
    }
}

pub(super) fn word_count(ui: &mut Ui, count: usize, check: bool) {
    if check {
        let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 5.), Sense::hover());
        let step = (r.width() + 3.) / 24.;
        for i in 0..24 {
            let bar = Rect::from_min_size(r.min + vec2(i as f32 * step, 0.), vec2(step - 3., 5.));
            ui.painter()
                .rect_filled(bar, 2, if i < count { ORANGE } else { BORDER });
        }
        if count > 24 {
            ui::status(ui, Tone::Problem, "Too many words. Enter exactly 24.");
        } else {
            ui::label(ui, Role::Help, &format!("{count} of 24 words entered"));
        }
    } else {
        let noun = if count == 1 { "word" } else { "words" };
        ui::label(ui, Role::Help, &format!("{count} {noun} entered"));
    }
}
