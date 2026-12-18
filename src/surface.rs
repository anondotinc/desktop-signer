//! The unlocked dashboard, first run and About share the window itself.
//! The illustration touches the top bar and edges. Only the content has gutters.
use crate::{egui, ui, Color, Role, Ui};
use egui::{pos2, vec2, Rect, Sense, UiBuilder};

pub const PAPER: Color = Color::from_rgb(0xff, 0xfc, 0xf6);
pub const SAND: Color = Color::from_rgb(0xf5, 0xec, 0xdf);
pub const BORDER: Color = Color::from_rgb(0xdd, 0xd2, 0xc4);
pub const TEXT: Color = Color::from_rgb(0x24, 0x1d, 0x18);
pub const ORANGE: Color = Color::from_rgb(0xff, 0x7e, 0x3f);
pub const MUTED: Color = Color::from_rgb(0x68, 0x5d, 0x53);

#[derive(Clone, Copy)]
pub enum Picture {
    Vault,
    Paper,
    Check,
    Lock,
    Open,
    File,
    Paste,
    Shield,
}

// Both transparent sheets are embedded in the binary. Cache one handle per
// sheet in the egui context, never the selected filename or address.
pub fn illustration(ui: &Ui, picture: Picture, area: Rect) {
    let (key, bytes) = match picture {
        Picture::Vault | Picture::Paper | Picture::Check | Picture::Lock => {
            ("setup", include_bytes!("../assets/setup.png").as_slice())
        }
        _ => (
            "dashboard",
            include_bytes!("../assets/dashboard.png").as_slice(),
        ),
    };
    let id = egui::Id::new(("art", key));
    let handle = ui
        .data(|d| d.get_temp::<egui::TextureHandle>(id))
        .unwrap_or_else(|| {
            let sheet = eframe::icon_data::from_png_bytes(bytes).expect("bundled illustrations");
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [sheet.width as usize, sheet.height as usize],
                &sheet.rgba,
            );
            let handle = ui
                .ctx()
                .load_texture(key, image, egui::TextureOptions::LINEAR);
            ui.data_mut(|d| d.insert_temp(id, handle.clone()));
            handle
        });
    let (x, y) = match picture {
        Picture::Vault | Picture::Open => (0., 0.),
        Picture::Paper | Picture::File => (0.5, 0.),
        Picture::Check | Picture::Paste => (0., 0.5),
        Picture::Lock | Picture::Shield => (0.5, 0.5),
    };
    let uv = Rect::from_min_size(pos2(x + 0.04, y), vec2(0.42, 0.5));
    let size = vec2(1.26, 1.) * area.height().min(area.width() / 1.26);
    ui.painter().image(
        handle.id(),
        Rect::from_center_size(area.center(), size),
        uv,
        Color::WHITE,
    );
}

#[derive(Clone, Copy)]
pub struct Layout {
    pub wide: bool,
    pub compact: bool,
    pub view: f32,
}

// Keep long forms and filenames in the same scroll area. Measure the actual
// height on desktop so short controls can sit level with the artwork.
pub fn column<R>(
    ui: &mut Ui,
    height: f32,
    pad: f32,
    max_width: f32,
    body: impl FnOnce(&mut Ui) -> R,
) -> R {
    let key = ui.make_persistent_id("content-height");
    let full = ui.available_width();
    let width = (full - 2. * pad).min(max_width);
    let last = ui.data(|d| d.get_temp::<f32>(key));
    let extra = (height - last.unwrap_or(height) - 2. * pad).max(0.);
    let start = ui.cursor().min + vec2((full - width) / 2., pad + extra * 0.45);
    let rect = Rect::from_min_size(start, vec2(width, f32::INFINITY));
    let measured = ui.scope_builder(UiBuilder::new().max_rect(rect), |ui| {
        ui.set_width(width);
        body(ui)
    });
    let h = measured.response.rect.height();
    if height > 0. && last.is_none_or(|prev| (h - prev).abs() > 0.5) {
        ui.data_mut(|d| d.insert_temp(key, h));
        ui.ctx().request_discard("align desktop columns");
    }
    ui.add_space(pad - ui.spacing().item_spacing.y);
    measured.inner
}

pub fn layout<R>(
    ui: &mut Ui,
    view: f32,
    intro: impl FnOnce(&mut Ui, Layout),
    body: impl FnOnce(&mut Ui, Layout) -> R,
) -> R {
    let width = ui.available_width();
    let wide = width >= 960.;
    let compact = ui::narrow(ui);
    let layout = Layout {
        wide,
        compact,
        view,
    };
    let left = if wide { (width * 0.43).round() } else { width };
    let origin = ui.cursor().min;
    ui.spacing_mut().item_spacing.y = 0.;
    // Each column needs a distinct height cache, even though they share a parent.
    let block =
        |start, w| UiBuilder::new().max_rect(Rect::from_min_size(start, vec2(w, f32::INFINITY)));
    let background = ui.painter().add(egui::Shape::Noop);
    let banner = ui
        .scope_builder(block(origin, left).id_salt("identity"), |ui| {
            ui.set_width(left);
            intro(ui, layout);
        })
        .response
        .rect;
    let (start, w) = if wide {
        (origin + vec2(left, 0.), width - left)
    } else {
        (banner.left_bottom(), width)
    };
    let pad = if compact {
        16.
    } else if wide {
        32.
    } else {
        24.
    };
    let form = ui.scope_builder(block(start, w).id_salt("actions"), |ui| {
        ui.set_width(w);
        column(ui, if wide { view } else { 0. }, pad, ui::COLUMN, |ui| {
            ui.spacing_mut().item_spacing.y = if compact { 12. } else { 16. };
            body(ui, layout)
        })
    });
    let mut area = banner;
    if wide {
        area.max.y = area
            .bottom()
            .max(form.response.rect.bottom())
            .max(origin.y + view);
    }
    ui.painter()
        .set(background, egui::Shape::rect_filled(area, 0, SAND));
    if wide {
        ui.painter()
            .vline(area.right(), area.y_range(), (1., BORDER));
    } else {
        ui.painter()
            .hline(area.x_range(), area.bottom(), (1., BORDER));
    }
    form.inner
}

pub fn decorated(ui: &Ui, picture: Picture, rect: Rect, art: Rect, wide: bool) {
    let p = ui.painter();
    for row in 1..(rect.height() / 15.) as i32 {
        for col in 1..(rect.width() / 15.) as i32 {
            let point = rect.min + vec2(col as f32, row as f32) * 15.;
            let fade = if wide {
                (art.bottom() + 12. - point.y) / 80.
            } else {
                (point.x - art.left() + 95.) / 110.
            };
            if fade > 0. {
                p.circle_filled(
                    point,
                    1.,
                    Color::from_black_alpha((fade.min(1.) * 34.) as u8),
                );
            }
        }
    }
    for t in [vec2(0.08, 0.24), vec2(0.93, 0.74)] {
        let c = art.min + art.size() * t;
        p.hline(c.x - 4.0..=c.x + 4., c.y, (1., MUTED));
        p.vline(c.x, c.y - 4.0..=c.y + 4., (1., MUTED));
    }
    illustration(ui, picture, art);
}

pub fn hero(ui: &mut Ui, l: Layout, picture: Picture, title: &str, lead: &str, small: bool) {
    let height = if l.wide {
        l.view.max(420.)
    } else if small {
        100.
    } else if l.compact {
        122.
    } else {
        184.
    };
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let (pad, size, art_width) = if l.wide {
        (36., 36., 0.)
    } else if l.compact {
        (16., 23., 124.)
    } else {
        (32., 31., 208.)
    };
    let width = (rect.width() - 2. * pad - art_width).min(if l.wide { 410. } else { 500. });
    let mut font = Role::Title.font();
    font.size = size;
    let p = ui.painter();
    let title = p.layout(title.into(), font, TEXT, width);
    let lead = p.layout(
        lead.into(),
        if l.compact { Role::Help } else { Role::Body }.font(),
        MUTED,
        width,
    );
    let text_height = title.size().y + 6. + lead.size().y;
    let x = rect.center().x - (width + art_width) / 2.;
    let (at, art) = if l.wide {
        let h = (height - text_height - 112.).clamp(140., 320.);
        let top = rect.center().y - (text_height + h + 32.) / 2.;
        (
            pos2(x, top + h + 32.),
            Rect::from_min_size(pos2(x, top), vec2(width, h)),
        )
    } else {
        (
            pos2(x, rect.center().y - text_height / 2.),
            Rect::from_min_size(
                pos2(x + width + 8., rect.top() + 8.),
                vec2(art_width, height - 16.),
            ),
        )
    };
    decorated(ui, picture, rect, art, l.wide);
    p.galley(at + vec2(0., title.size().y + 6.), lead, MUTED);
    p.galley(at, title, TEXT);
}
