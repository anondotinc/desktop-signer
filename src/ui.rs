//! The kit every screen is built from. docs/ui.md is the reference: a screen
//! picks a role here and never sets its own colours, text sizes or gaps.
use eframe::egui::{
    self, collapsing_header::CollapsingState, text::LayoutJob, vec2, Align, Color32 as Color,
    FontFamily, FontId, Id, Painter, Pos2, Rect, Response, RichText, Sense, Stroke, StrokeKind,
    TextEdit, TextFormat, TextStyle, TextWrapMode, Ui, Vec2, WidgetInfo, WidgetText, WidgetType,
};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const BG: Color = Color::from_rgb(0xF5, 0xF4, 0xF0);
pub const SURFACE: Color = Color::WHITE;
pub const SUNKEN: Color = Color::from_rgb(0xEC, 0xE9, 0xE3);
/// Panel edges and hairlines. Decoration only, never the edge of a control.
pub const LINE: Color = Color::from_rgb(0xDE, 0xDB, 0xD4);
/// Edges of fields, secondary buttons and tick boxes.
pub const EDGE: Color = Color::from_rgb(0x8A, 0x84, 0x7A);
pub const INK: Color = Color::from_rgb(0x1B, 0x1A, 0x18);
pub const INK2: Color = Color::from_rgb(0x5E, 0x5A, 0x53);
pub const PRIMARY: Color = Color::from_rgb(0xFD, 0x61, 0x31);
const PRIMARY_HOVER: Color = Color::from_rgb(0xF2, 0x54, 0x24);
pub const HOLD: Color = Color::from_rgb(0xFF, 0x9A, 0x66);

/// Spacing steps. No other gaps.
pub const XS: f32 = 4.;
pub const S: f32 = 8.;
pub const M: f32 = 12.;
pub const L: f32 = 16.;
pub const XL: f32 = 24.;
/// Heights of a button or field, a small button, the approve pair and the top bar.
pub const CONTROL: f32 = 40.;
pub const SMALL: f32 = 32.;
pub const APPROVE: f32 = 52.;
pub const BAR: f32 = 52.;
pub const COLUMN: f32 = 600.;
const NARROW: f32 = 560.;

/// How a notice, tag or status line reads. Caution and problem mean a warning
/// or an error and nothing else.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Neutral,
    Positive,
    Caution,
    Problem,
}
impl Tone {
    pub const fn text(self) -> Color {
        match self {
            Self::Neutral => INK2,
            Self::Positive => Color::from_rgb(0x1F, 0x6B, 0x38),
            Self::Caution => Color::from_rgb(0x7A, 0x44, 0x00),
            Self::Problem => Color::from_rgb(0xA6, 0x20, 0x16),
        }
    }
    const fn tint(self) -> Color {
        match self {
            Self::Neutral => SUNKEN,
            Self::Positive => Color::from_rgb(0xE7, 0xF3, 0xEB),
            Self::Caution => Color::from_rgb(0xFF, 0xF4, 0xDB),
            Self::Problem => Color::from_rgb(0xFD, 0xEC, 0xEA),
        }
    }
    const fn edge(self) -> Option<Color> {
        match self {
            Self::Caution => Some(Color::from_rgb(0xC9, 0x8A, 0x12)),
            Self::Problem => Some(Color::from_rgb(0xD6, 0x45, 0x38)),
            _ => None,
        }
    }
    const fn mark(self) -> Color {
        match self {
            Self::Caution => Color::from_rgb(0xB2, 0x68, 0x00),
            tone => tone.text(),
        }
    }
}

const REGULAR: &[u8] = include_bytes!("../assets/fonts/Geist-Regular.ttf");
const MEDIUM: &[u8] = include_bytes!("../assets/fonts/Geist-Medium.ttf");
const SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Geist-SemiBold.ttf");
const GEIST_MONO: &[u8] = include_bytes!("../assets/fonts/GeistMono-Regular.ttf");
/// The face for values and codes. "Hack", egui's own, swaps it back.
pub const MONO: &str = "Geist Mono";

fn family(name: &str) -> FontFamily {
    FontFamily::Name(name.into())
}

/// Geist with egui's default fonts behind it, so symbols such as → · ✓ still render.
pub fn fonts() -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    for (name, data, family) in [
        ("Geist", REGULAR, FontFamily::Proportional),
        ("Geist Medium", MEDIUM, family("medium")),
        ("Geist SemiBold", SEMIBOLD, family("semibold")),
        ("Geist Mono", GEIST_MONO, FontFamily::Monospace),
    ] {
        let data = egui::FontData::from_static(data);
        fonts.font_data.insert(name.into(), Arc::new(data));
        if family != FontFamily::Monospace {
            let faces = std::iter::once(name.to_owned()).chain(fallback.iter().cloned());
            fonts.families.insert(family, faces.collect());
        }
    }
    let mono = fonts.families.entry(FontFamily::Monospace).or_default();
    mono.retain(|face| face != MONO);
    mono.insert(0, MONO.into());
    fonts
}

/// Type roles: size, line height, weight and colour come only from here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Title,
    Heading,
    Body,
    Help,
    Label,
    Caption,
    Value,
    Code,
    Amount,
    Tag,
    Button,
    Approve,
}
impl Role {
    #[cfg(test)]
    pub const ALL: [Self; 12] = [
        Self::Title,
        Self::Heading,
        Self::Body,
        Self::Help,
        Self::Label,
        Self::Caption,
        Self::Value,
        Self::Code,
        Self::Amount,
        Self::Tag,
        Self::Button,
        Self::Approve,
    ];
    pub fn font(self) -> FontId {
        use FontFamily::{Monospace as Mono, Proportional as Regular};
        let (size, family) = match self {
            Self::Title => (24., family("semibold")),
            Self::Heading => (16., family("semibold")),
            Self::Body => (15., Regular),
            Self::Help => (14., Regular),
            Self::Label => (14., family("medium")),
            Self::Caption => (13., Regular),
            Self::Value => (14., Mono),
            Self::Code => (16., Mono),
            Self::Amount => (28., Mono),
            Self::Tag => (13., Mono),
            Self::Button => (15., family("medium")),
            Self::Approve => (16., family("medium")),
        };
        FontId::new(size, family)
    }
    pub fn line(self) -> f32 {
        match self {
            Self::Title => 30.,
            Self::Amount => 34.,
            Self::Code => 24.,
            Self::Heading | Self::Body | Self::Approve => 22.,
            Self::Caption => 18.,
            Self::Tag => 16.,
            _ => 20.,
        }
    }
    pub fn color(self) -> Color {
        match self {
            Self::Help | Self::Caption => INK2,
            _ => INK,
        }
    }
    fn format(self, color: Color) -> TextFormat {
        TextFormat {
            font_id: self.font(),
            color,
            line_height: Some(self.line()),
            ..Default::default()
        }
    }
}

/// Text in a role. Tags are always capitals.
pub fn text(s: impl Into<String>, role: Role) -> RichText {
    let s = s.into();
    let s = if role == Role::Tag {
        s.to_uppercase()
    } else {
        s
    };
    RichText::new(s)
        .font(role.font())
        .color(role.color())
        .line_height(Some(role.line()))
}
/// A wrapping line of text in a role.
pub fn label(ui: &mut Ui, role: Role, s: &str) -> Response {
    ui.add(egui::Label::new(text(s, role)).wrap())
}
/// A compared value: complete, monospace and wrapping at any character.
pub fn value(ui: &mut Ui, role: Role, s: &str) -> Response {
    let mut job = LayoutJob::single_section(s.into(), role.format(role.color()));
    job.wrap.break_anywhere = true;
    ui.add(egui::Label::new(job).wrap())
}
/// The width of one line of text in a role.
pub fn width(ui: &Ui, role: Role, s: &str) -> f32 {
    galley(ui, s, role, INK).size().x
}
fn galley(ui: &Ui, s: &str, role: Role, color: Color) -> Arc<egui::Galley> {
    WidgetText::from(text(s, role).color(color)).into_galley(
        ui,
        Some(TextWrapMode::Extend),
        f32::INFINITY,
        TextStyle::Body,
    )
}

pub fn narrow(ui: &Ui) -> bool {
    ui.ctx().screen_rect().width() < NARROW
}
pub fn gutter(ctx: &egui::Context) -> f32 {
    if ctx.screen_rect().width() < NARROW {
        L
    } else {
        XL
    }
}
/// The 24 gap above a block, whatever the item spacing.
pub fn gap(ui: &mut Ui) {
    ui.add_space(XL - ui.spacing().item_spacing.y);
}

const MESSAGE: &str = "ui-message";

/// The frame's message (a wrong password, a lock reason).
pub fn set_message(ctx: &egui::Context, message: Option<(&'static str, Tone)>) {
    ctx.data_mut(|d| d.insert_temp(Id::new(MESSAGE), message));
}
pub fn message(ui: &mut Ui) {
    let message = ui.data_mut(|d| d.remove_temp::<Option<(&'static str, Tone)>>(Id::new(MESSAGE)));
    if let Some((text, tone)) = message.flatten() {
        ui.add_space(XS);
        notice(ui, tone, text);
    }
}

/// An unframed secondary block: a heading over a hairline.
pub fn group<R>(ui: &mut Ui, heading: &str, body: impl FnOnce(&mut Ui) -> R) -> R {
    if !narrow(ui) {
        gap(ui);
    }
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = S;
        label(ui, Role::Heading, heading);
        if !narrow(ui) {
            rule(ui);
        }
    });
    body(ui)
}
/// A sunken box for codes, recovery words and the fingerprint, as wide as its content.
pub fn inset<R>(ui: &mut Ui, body: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(SUNKEN)
        .corner_radius(8)
        .inner_margin(M)
        .show(ui, body)
        .inner
}
pub fn rule(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.), Sense::hover());
    ui.painter()
        .hline(rect.x_range(), rect.center().y, (1., LINE));
}

/// A box in a tone's tint, with an edge for caution and problem.
pub fn tinted<R>(ui: &mut Ui, tone: Tone, body: impl FnOnce(&mut Ui) -> R) -> R {
    let mut frame = egui::Frame::new()
        .fill(tone.tint())
        .corner_radius(8)
        .inner_margin(vec2(M, 10.));
    if let Some(edge) = tone.edge() {
        frame = frame.stroke((1., edge));
    }
    let inner = frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        body(ui)
    });
    inner.inner
}
/// A tinted box with a mark. Caution and problem have an edge and a bold first
/// sentence, or a bold first line when the text has a line break.
pub fn notice(ui: &mut Ui, tone: Tone, s: &str) {
    let split = match tone.edge() {
        Some(_) => (s.find('\n').or_else(|| s.find(". ").map(|end| end + 1))).unwrap_or(s.len()),
        None => 0,
    };
    let mut job = LayoutJob::default();
    let bold = TextFormat {
        font_id: FontId::new(15., family("semibold")),
        ..Role::Body.format(INK)
    };
    job.append(&s[..split], 0., bold);
    job.append(&s[split..], 0., Role::Body.format(INK));
    tinted(ui, tone, |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = S;
            let (rect, _) = ui.allocate_exact_size(vec2(16., Role::Body.line()), Sense::hover());
            mark(ui.painter(), rect.center(), tone, 8.);
            ui.add(egui::Label::new(job).wrap());
        });
    });
}
/// One help line. Any tone but neutral adds a mark, so it never rests on colour alone.
pub fn status(ui: &mut Ui, tone: Tone, s: &str) {
    if tone == Tone::Neutral {
        label(ui, Role::Help, s);
        return;
    }
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = S;
        let (rect, _) = ui.allocate_exact_size(vec2(14., Role::Help.line()), Sense::hover());
        mark(ui.painter(), rect.center(), tone, 7.);
        ui.add(egui::Label::new(text(s, Role::Help).color(tone.text())).wrap());
    });
}
/// Tick for positive, "i" for neutral, "!" in a triangle for caution and in a disc for a problem.
pub fn mark(p: &Painter, c: Pos2, tone: Tone, r: f32) {
    let white = Stroke::new(if r < 8. { 1.5 } else { 2. }, Color::WHITE);
    let at = |x: f32, y: f32| c + vec2(x, y) * r;
    if tone == Tone::Caution {
        let corners = vec![at(0., -1.05), at(1.1, 0.9), at(-1.1, 0.9)];
        p.add(egui::Shape::convex_polygon(
            corners,
            tone.mark(),
            Stroke::NONE,
        ));
    } else {
        p.circle_filled(c, r, tone.mark());
    }
    let (dot, line) = match tone {
        Tone::Positive => {
            p.line(vec![at(-0.45, 0.), at(-0.12, 0.35), at(0.45, -0.35)], white);
            return;
        }
        Tone::Neutral => (-0.5, [-0.12, 0.55]),
        Tone::Caution => (0.55, [-0.45, 0.2]),
        Tone::Problem => (0.5, [-0.55, 0.15]),
    };
    p.circle_filled(at(0., dot), r * 0.15, Color::WHITE);
    p.line_segment(line.map(|y| at(0., y)), white);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Primary,
    Secondary,
    Quiet,
}
/// A 40-tall button fitted to its label.
pub fn button(ui: &mut Ui, kind: Kind, label: &str, enabled: bool) -> Response {
    button_sized(ui, kind, label, enabled, vec2(0., CONTROL))
}
/// `size.x` 0 fits the label and infinity fills the width. A 52-tall button
/// uses the approve type. Disabled is sunken with ink-2 text for every kind.
/// Quiet is text only, so it lines up with the text around it.
pub fn button_sized(ui: &mut Ui, kind: Kind, label: &str, enabled: bool, size: Vec2) -> Response {
    let quiet = kind == Kind::Quiet && enabled;
    let role = if size.y >= APPROVE {
        Role::Approve
    } else {
        Role::Button
    };
    let pad = match (quiet, size.y < CONTROL) {
        (true, _) => 0.,
        (_, true) => M,
        _ => L,
    };
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let width = galley(ui, label, role, INK).size().x;
    let width = match size.x {
        x if x.is_infinite() => ui.available_width(),
        x => x.max(width + 2. * pad),
    };
    let (rect, response) = ui.allocate_exact_size(vec2(width, size.y), sense);
    let hover = enabled && response.hovered();
    let ink = match (enabled, quiet) {
        (true, true) if !hover => INK2,
        (true, _) => INK,
        (false, _) => INK2,
    };
    let (fill, edge) = match (enabled, kind) {
        (false, _) => (SUNKEN, None),
        (true, Kind::Primary) => (if hover { PRIMARY_HOVER } else { PRIMARY }, None),
        (true, Kind::Secondary) => (SURFACE, Some(if hover { INK } else { EDGE })),
        (true, Kind::Quiet) => (Color::TRANSPARENT, None),
    };
    let galley = galley(ui, label, role, ink);
    let p = ui.painter();
    let edge = edge.map_or(Stroke::NONE, |c| Stroke::new(1., c));
    p.rect(rect, 8, fill, edge, StrokeKind::Inside);
    if response.has_focus() {
        p.rect_stroke(rect.expand(2.), 10, (2., INK), StrokeKind::Outside);
    }
    let at = rect.center() - galley.size() / 2.;
    if quiet && hover {
        let y = at.y + galley.size().y - 2.;
        p.hline(at.x..=at.x + galley.size().x, y, (1., INK));
    }
    p.galley(at, galley, ink);
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, label));
    response
}
/// A status, not a control: filled, never outlined, never split across lines.
pub fn tag(ui: &mut Ui, s: &str, tone: Tone) -> Response {
    let color = if tone == Tone::Neutral {
        INK
    } else {
        tone.text()
    };
    let galley = galley(ui, s, Role::Tag, color);
    let (rect, response) =
        ui.allocate_exact_size(vec2(galley.size().x + 2. * S, 22.), Sense::hover());
    ui.painter().rect_filled(rect, 4, tone.tint());
    ui.painter()
        .galley(rect.center() - galley.size() / 2., galley, color);
    response
}
/// A masked field: label, a 40-tall box and at most one help line. The value
/// cannot be selected or copied and keeps no undo history.
pub fn secret(
    ui: &mut Ui,
    label: &str,
    v: &mut Zeroizing<String>,
    help: Option<(Tone, &str)>,
) -> Response {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 0.;
        self::label(ui, Role::Label, label);
        ui.add_space(S);
        let response = ui.add(
            TextEdit::singleline(&mut **v)
                .password(true)
                .char_limit(1024)
                .font(Role::Body.font())
                .desired_width(f32::INFINITY)
                .min_size(vec2(0., CONTROL))
                .vertical_align(Align::Center)
                .margin(vec2(M, S)),
        );
        if let Some(mut state) = TextEdit::load_state(ui.ctx(), response.id) {
            state.clear_undoer();
            state.store(ui.ctx(), response.id);
        }
        // The help line is worked out before the edit: draw it again at once.
        if response.changed() {
            ui.ctx().request_repaint();
        }
        if let Some((tone, s)) = help {
            ui.add_space(XS);
            match s {
                "" => ui.add_space(Role::Help.line()),
                s => status(ui, tone, s),
            }
        }
        response
    })
    .inner
}
/// A tick box with its label. One that cannot be ticked yet is sunken with an ink-2 label.
pub fn tick(ui: &mut Ui, on: &mut bool, label: &str, enabled: bool) -> Response {
    let ink = if enabled { INK } else { INK2 };
    let width = ui.available_width();
    let galley = WidgetText::from(text(label, Role::Body).color(ink)).into_galley(
        ui,
        Some(TextWrapMode::Wrap),
        width - 20. - M,
        TextStyle::Body,
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let size = vec2(width, galley.size().y.max(Role::Body.line()));
    let (rect, mut response) = ui.allocate_exact_size(size, sense);
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let p = ui.painter();
    let mark = Rect::from_min_size(rect.min + vec2(0., 1.), vec2(20., 20.));
    let (fill, edge) = match (enabled, *on) {
        (false, _) => (SUNKEN, LINE),
        (true, true) => (INK, INK),
        (true, false) => (SURFACE, if response.hovered() { INK } else { EDGE }),
    };
    p.rect(mark, 4, fill, (1., edge), StrokeKind::Inside);
    if *on {
        let at = |x: f32, y: f32| mark.center() + vec2(x, y);
        let color = if enabled { Color::WHITE } else { INK2 };
        p.line(vec![at(-5., 0.), at(-1.5, 3.5), at(5., -3.5)], (2., color));
    }
    if response.has_focus() {
        p.rect_stroke(mark.expand(2.), 6, (2., INK), StrokeKind::Outside);
    }
    p.galley(rect.min + vec2(20. + M, 0.), galley, ink);
    let checked = *on;
    response.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, enabled, checked, label));
    response
}
/// A quiet line that opens longer explanation. Never holds a warning or a fact.
pub fn disclosure<R>(
    ui: &mut Ui,
    id: impl std::hash::Hash,
    label: &str,
    body: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    let id = ui.make_persistent_id(id);
    let mut state = CollapsingState::load_with_default_open(ui.ctx(), id, false);
    let ink = |hover: bool| if hover { INK } else { INK2 };
    let galley = galley(ui, label, Role::Help, INK2);
    let size = vec2(L + galley.size().x, Role::Help.line());
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    if response.clicked() {
        state.toggle(ui);
    }
    let turn = state.openness(ui.ctx()) * std::f32::consts::FRAC_PI_2;
    let c = rect.left_center() + vec2(5., 0.);
    let point =
        |x: f32, y: f32| c + egui::Vec2::angled(turn) * x + egui::Vec2::angled(turn).rot90() * y;
    let color = ink(response.hovered());
    let p = ui.painter();
    p.line(
        vec![point(-2., -4.), point(2., 0.), point(-2., 4.)],
        (1.5, color),
    );
    p.galley(rect.min + vec2(L, 0.), galley, color);
    if response.has_focus() {
        p.rect_stroke(rect.expand(2.), 4, (2., INK), StrokeKind::Outside);
    }
    response.widget_info(|| WidgetInfo::labeled(WidgetType::CollapsingHeader, true, label));
    state
        .show_body_unindented(ui, body)
        .map(|inner| inner.inner)
}

/// Install the fonts, type styles, spacing and colours.
pub fn theme(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    ctx.style_mut(|style| {
        style.text_styles = [
            (TextStyle::Heading, Role::Title.font()),
            (TextStyle::Body, Role::Body.font()),
            (TextStyle::Monospace, Role::Value.font()),
            (TextStyle::Button, Role::Button.font()),
            (TextStyle::Small, Role::Caption.font()),
        ]
        .into();
        let spacing = &mut style.spacing;
        spacing.item_spacing = vec2(S, M);
        spacing.button_padding = vec2(M, S);
        spacing.icon_width = 20.;
        spacing.icon_width_inner = 12.;
        spacing.icon_spacing = M;
        let mut v = egui::Visuals::light();
        v.panel_fill = BG;
        v.window_fill = SURFACE;
        v.window_stroke = Stroke::new(1., LINE);
        v.extreme_bg_color = SURFACE;
        v.faint_bg_color = SUNKEN;
        v.code_bg_color = SUNKEN;
        v.hyperlink_color = INK;
        v.warn_fg_color = Tone::Caution.text();
        v.error_fg_color = Tone::Problem.text();
        v.text_cursor.stroke = Stroke::new(2., INK);
        v.selection.bg_fill = Color::from_rgb(0xFF, 0xD8, 0xC7);
        // The edge of the field being typed in.
        v.selection.stroke = Stroke::new(2., INK);
        let w = &mut v.widgets;
        for (state, fill, edge) in [
            (&mut w.noninteractive, SUNKEN, LINE),
            (&mut w.inactive, SURFACE, EDGE),
            (&mut w.hovered, SURFACE, INK),
            (&mut w.active, SUNKEN, INK),
            (&mut w.open, SUNKEN, INK),
        ] {
            // Ink text everywhere. Set per state rather than with
            // override_text_color, which would paint placeholders as typed text.
            state.fg_stroke.color = INK;
            state.bg_fill = fill;
            state.weak_bg_fill = fill;
            state.bg_stroke = Stroke::new(1., edge);
            state.corner_radius = egui::CornerRadius::same(8);
            state.expansion = 0.;
        }
        // Disabled widgets fade towards this, so they stay readable.
        w.noninteractive.weak_bg_fill = SUNKEN;
        w.noninteractive.bg_fill = SURFACE;
        style.visuals = v;
    });
}
