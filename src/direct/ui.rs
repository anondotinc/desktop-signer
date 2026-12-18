use super::*;
// `ui` here is this module, so the kit is `kit`.
use crate::{surface::Picture, ui as kit};

fn device_icon(p: &egui::Painter, center: egui::Pos2, phone: bool) {
    let pen = egui::Stroke::new(1.6, crate::surface::TEXT);
    let at = |x, y| center + egui::vec2(x, y);
    if phone {
        p.rect_stroke(
            egui::Rect::from_min_max(at(-6., -10.), at(6., 10.)),
            3,
            pen,
            egui::StrokeKind::Middle,
        );
        p.line_segment([at(-2., 7.), at(2., 7.)], pen);
    } else {
        p.rect_stroke(
            egui::Rect::from_min_max(at(-10., -8.), at(10., 5.)),
            2,
            pen,
            egui::StrokeKind::Middle,
        );
        p.line_segment([at(0., 5.), at(0., 9.)], pen);
        p.line_segment([at(-5., 9.), at(5., 9.)], pen);
    }
}

/// The label names are also used in the wallet walkthroughs.
fn device_button(ui: &mut Ui, label: &str, width: f32, phone: bool, expanded: bool) -> bool {
    let (r, response) = ui.allocate_exact_size(egui::vec2(width, 52.), egui::Sense::click());
    let p = ui.painter();
    let at = |x, y| r.left_center() + egui::vec2(x, y);
    let ink = crate::surface::TEXT;
    let border = if response.hovered() || expanded {
        ink
    } else {
        crate::surface::BORDER
    };
    p.rect(
        r,
        12,
        if expanded {
            crate::surface::SAND
        } else {
            Color::WHITE
        },
        (1., border),
        egui::StrokeKind::Inside,
    );
    let pen = egui::Stroke::new(1.6, ink);
    device_icon(p, at(23., 0.), phone);
    p.text(
        at(44., 0.),
        egui::Align2::LEFT_CENTER,
        label,
        Role::Button.font(),
        ink,
    );
    let end = r.right_center() - egui::vec2(18., 0.);
    let v = if !phone {
        egui::vec2(1., 0.)
    } else if expanded {
        egui::vec2(0., -1.)
    } else {
        egui::vec2(0., 1.)
    };
    p.line(
        vec![
            end - v * 2. - v.rot90() * 4.,
            end + v * 2.,
            end - v * 2. + v.rot90() * 4.,
        ],
        pen,
    );
    if response.has_focus() {
        p.rect_stroke(r.expand(2.), 14, (2., ink), egui::StrokeKind::Outside);
    }
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

pub(crate) fn entry(ui: &mut Ui, address: &mut String, help: &str) -> Option<Event> {
    let mut event = None;
    kit::group(ui, "Connect a wallet for private signing", |ui| {
        kit::label(ui, Role::Help, help);
        let id = ui.make_persistent_id("phone");
        let mut phone =
            egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false);
        // Side by side in equal halves when both labels fit, else stacked.
        let labels = ["Connect on this computer", "Connect a phone over Wi-Fi"];
        let half = (ui.available_width() - kit::M) / 2.;
        let side = labels
            .iter()
            .all(|label| kit::width(ui, Role::Button, label) + 78. <= half);
        let width = if side { half } else { ui.available_width() };
        let buttons = |ui: &mut Ui| {
            ui.spacing_mut().item_spacing.x = kit::M;
            [
                device_button(ui, labels[0], width, false, false),
                device_button(ui, labels[1], width, true, phone.is_open()),
            ]
        };
        let [local, wifi] = if side {
            ui.horizontal(buttons).inner
        } else {
            ui.vertical(buttons).inner
        };
        if local {
            event = Some(Event::Link(Ipv4Addr::LOCALHOST));
        }
        let scroll = id.with("scroll");
        if wifi {
            phone.toggle(ui);
            ui.data_mut(|d| d.insert_temp(scroll, phone.is_open()));
        }
        let form = phone.show_body_unindented(ui, |ui| {
            kit::notice(ui, Tone::Caution, "Use trusted Wi-Fi only. Enter this computer’s private IPv4 address to listen on that network for up to 10 minutes.");
            let host = address.parse::<Ipv4Addr>().ok().filter(Ipv4Addr::is_private);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(kit::M, kit::M);
                ui.add(
                    egui::TextEdit::singleline(address)
                        .char_limit(15)
                        .hint_text("192.168.1.20")
                        .font(Role::Value.font())
                        .desired_width(140.)
                        .min_size(egui::vec2(0., kit::CONTROL))
                        .vertical_align(egui::Align::Center)
                        .margin(egui::vec2(kit::M, kit::S)),
                );
                let start = kit::button(ui, Kind::Secondary, "Start local network link", host.is_some());
                if start.clicked() {
                    event = host.map(Event::Link);
                }
            });
            if !address.is_empty() && host.is_none() {
                kit::status(ui, Tone::Problem, "Use a private address, such as 192.168.x.x or 10.x.x.x.");
            }
        });
        // Keep the form in view while it opens.
        if let Some(form) = form {
            if ui.data(|d| d.get_temp::<bool>(scroll)) == Some(true) {
                ui.scroll_to_rect(form.response.rect, None);
                if phone.openness(ui.ctx()) >= 1. {
                    ui.data_mut(|d| d.remove::<bool>(scroll));
                }
            }
        }
    });
    event
}

/// The code in groups, never selectable. With `copy`, a button puts the whole
/// code on the clipboard; returns whether it was pressed.
fn manual_code(ui: &mut Ui, code: &str, copy: bool) -> bool {
    let Some((prefix, key)) = code.rsplit_once(':') else {
        return false;
    };
    kit::inset(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.;
        let room = ui.available_width();
        let fits = |n: usize| kit::width(ui, Role::Code, &["00000000"; 4][..n].join("  ")) <= room;
        let per_row = [4, 2, 1].into_iter().find(|n| fits(*n)).unwrap_or(1);
        let line = |ui: &mut Ui, text: String| {
            ui.add(egui::Label::new(kit::text(text, Role::Code)).selectable(false));
        };
        line(ui, format!("{prefix}:"));
        for row in key.as_bytes().chunks(8 * per_row) {
            let groups = row.chunks(8);
            line(
                ui,
                (groups.map(|part| std::str::from_utf8(part).unwrap_or_default()))
                    .collect::<Vec<_>>()
                    .join("  "),
            );
        }
    });
    if !copy {
        kit::label(ui, Role::Help, "Type it without the spaces.");
        return false;
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = kit::M;
        let size = egui::vec2(0., kit::SMALL);
        let copied = kit::button_sized(ui, Kind::Secondary, "Copy code", true, size).clicked();
        kit::label(ui, Role::Help, "Or type it without the spaces.");
        copied
    })
    .inner
}

// Only a wallet acknowledgement earns a delivery check. Pending states
// share one quiet activity indicator, including the collection interval.
fn activity(ui: &Ui, c: egui::Pos2, radius: f32) {
    let angle = ui.input(|i| i.time) as f32 * 4.;
    ui.painter()
        .circle_stroke(c, radius, (2., crate::surface::BORDER));
    ui.painter().circle_filled(
        c + egui::Vec2::angled(angle) * radius,
        3.,
        crate::surface::MUTED,
    );
}

fn status(ui: &mut Ui, outcome: Option<&Outcome>, title: &str, instruction: &str) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = kit::M;
        let (r, _) = ui.allocate_exact_size(egui::Vec2::splat(40.), egui::Sense::hover());
        let c = r.center();
        let p = ui.painter();
        match outcome {
            Some(Outcome::Delivered) => {
                p.circle_filled(c, 20., Color::from_rgb(0xe0, 0xf3, 0xe9));
                kit::mark(p, c, Tone::Positive, 11.);
            }
            Some(Outcome::Rejected) => {
                p.circle_filled(c, 20., kit::SUNKEN);
                for y in [-6., 6.] {
                    let d = egui::vec2(6., y);
                    p.line_segment([c - d, c + d], (2., kit::INK2));
                }
            }
            None => {
                p.circle_filled(c, 20., crate::surface::SAND);
                activity(ui, c, 10.);
            }
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = kit::XS;
            kit::label(ui, Role::Heading, title);
            kit::label(ui, Role::Body, instruction);
        });
    });
}

// One frame for the link. A request can skip unlock, repeat, or be cancelled,
// so show the next action instead of claiming a fixed number of steps.
fn pair(ui: &mut Ui, local: bool, code: &str) -> Option<Event> {
    let (title, lead) = if local {
        (
            "Enter this code in your wallet",
            "In the Anon extension or Portal, open Settings, then Connect desktop signer.",
        )
    } else {
        (
            "Scan this code with Anon Mobile",
            "Your phone must be on the same Wi-Fi network as this computer.",
        )
    };
    kit::label(ui, Role::Heading, title);
    kit::label(ui, Role::Help, lead);
    kit::notice(ui, Tone::Caution, "Anyone with this code can send requests and receive approved signatures during this session. Use it only in your Anon wallet.");
    let mut event = None;
    if local {
        if manual_code(ui, code, true) {
            ui.ctx().copy_text(code.to_owned());
            event = Some(Event::CopiedCode);
        }
    } else {
        if let Ok(qr) = qrcode::QrCode::new(code.as_bytes()) {
            handoff::draw_qr(ui, &qr, 204.);
        }
        kit::disclosure(ui, "manual-code", "Enter code manually", |ui| {
            manual_code(ui, code, false);
        });
    }
    kit::rule(ui);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = kit::S;
        let (r, _) = ui.allocate_exact_size(egui::Vec2::splat(20.), egui::Sense::hover());
        activity(ui, r.center(), 6.);
        kit::label(ui, Role::Help, "Waiting for your wallet to connect.");
    });
    event
}

impl Link {
    pub(crate) fn waiting(
        &self,
        ui: &mut Ui,
        screen: &mut Screen,
        path: Option<&std::path::Path>,
        _clock: u64,
    ) -> Option<Event> {
        let session = &self.session;
        let local = session.address.ip().is_loopback();
        let route = if local {
            "This computer"
        } else {
            "Phone over Wi-Fi"
        };
        let vault = if matches!(screen, Screen::Ready(..)) {
            "Vault unlocked"
        } else {
            "Vault locked"
        };
        let collecting = self.collection_deadline().is_some();
        let picture = if !session.paired {
            Picture::Shield
        } else if collecting {
            Picture::File
        } else if matches!(screen, Screen::Ready(..)) {
            Picture::Open
        } else if matches!(session.outcome, Some(Outcome::Delivered)) {
            Picture::Check
        } else {
            Picture::Lock
        };
        crate::review_ui::sheet(
            ui,
            "Private signing",
            picture,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = kit::S;
                    let (r, _) =
                        ui.allocate_exact_size(egui::Vec2::splat(22.), egui::Sense::hover());
                    device_icon(ui.painter(), r.center(), !local);
                    kit::label(ui, Role::Label, route);
                    kit::tag(ui, vault, Tone::Neutral);
                });
            },
            |ui| {
                crate::review_ui::card(ui, |ui| {
                    if !session.paired {
                        let code = session.code();
                        #[cfg(test)]
                        let code = if _clock == screens::CLOCK {
                            Zeroizing::new(format!(
                                "anon-link-v1:{}:{}",
                                session.address,
                                "xxxxxxxx".repeat(8)
                            ))
                        } else {
                            code
                        };
                        return pair(ui, local, &code);
                    }
                    if collecting {
                        let help = "Keep this window open. Your wallet must collect the signature before time runs out.";
                        status(ui, None, "Signature approved", help);
                        return None;
                    }
                    match screen {
                        Screen::Setup(_) if session.waiting.is_none() => {
                            let title = match session.outcome {
                                Some(Outcome::Delivered) => "Signature delivered",
                                Some(Outcome::Rejected) => "Request rejected",
                                None => "Waiting for your wallet",
                            };
                            let next =
                                "Send a private transaction from your wallet, or end the link.";
                            if matches!(session.outcome, Some(Outcome::Rejected)) {
                                status(
                                    ui,
                                    session.outcome.as_ref(),
                                    title,
                                    "No signature was created.",
                                );
                                kit::label(ui, Role::Body, next);
                            } else {
                                status(ui, session.outcome.as_ref(), title, next);
                            }
                            kit::rule(ui);
                            kit::label(
                                ui,
                                Role::Help,
                                "Each new request needs a fresh unlock and review.",
                            );
                        }
                        Screen::Setup(s) => {
                            kit::label(ui, Role::Heading, "Unlock to review");
                            kit::label(
                                ui,
                                Role::Help,
                                "Choose the vault for the account your wallet is using.",
                            );
                            kit::rule(ui);
                            return setup::vault_form(ui, s, path, true);
                        }
                        Screen::Ready(..) => {
                            let (title, next) = if session.ready.is_some() {
                                (
                                "Waiting for the transaction",
                                "Your request will appear here for review when the wallet sends it.",
                            )
                            } else {
                                (
                                    "Checking account",
                                    "Waiting for your wallet to confirm which account it needs.",
                                )
                            };
                            status(ui, None, title, next);
                        }
                        _ => {}
                    }
                    None
                })
            },
        )
    }
}
