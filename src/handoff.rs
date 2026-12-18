use super::*;
use qrcode::{Color as Module, EcLevel, QrCode};

pub(super) struct Reply {
    pub bytes: Zeroizing<Vec<u8>>,
    pub until: u64,
    pub label: &'static str,
    pub qr: Option<QrCode>,
    pub show_qr: bool,
    pub addresses: Option<(String, Option<String>)>,
}
impl Reply {
    pub fn new(bytes: Zeroizing<Vec<u8>>, until: u64, label: &'static str) -> Self {
        let qr = if bytes.len() <= 2200 {
            QrCode::with_error_correction_level(&bytes[..], EcLevel::M).ok()
        } else {
            None
        };
        // Only read back the released fields. A device reply must not
        // expose the private identity of the vault it was derived from.
        let addresses = if bytes.len() <= 2048 {
            serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|data| {
                    let a = &data["result"]["account"];
                    let public: [u8; 20] =
                        hex::decode(a["evmAddress"].as_str()?.strip_prefix("0x")?)
                            .ok()?
                            .try_into()
                            .ok()?;
                    Some((
                        anon_railgun::display::checksum(&public),
                        a["railgunAddress"].as_str().map(str::to_owned),
                    ))
                })
        } else {
            None
        };
        Self {
            addresses,
            bytes,
            until,
            label,
            show_qr: false,
            qr,
        }
    }
}
const REQUEST: &str = "anon-request-v1.";
/// QR sides. A reply can hold far more data than a pairing code, so it gets more room.
const CODE_QR: f32 = 192.;
const REPLY_QR: f32 = 360.;

/// A multiline field that keeps no undo history, so pasted text is not kept there.
/// `help` draws under it with the text as it is after this frame's typing.
fn field(
    ui: &mut Ui,
    label: Option<&str>,
    text: &mut String,
    (rows, limit): (usize, usize),
    hint: &str,
    help: impl FnOnce(&mut Ui, &str),
) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.;
        if let Some(label) = label {
            ui::label(ui, Role::Label, label);
            ui.add_space(ui::S);
        }
        let edit = egui::TextEdit::multiline(text)
            .font(Role::Value.font())
            .desired_rows(rows)
            .desired_width(f32::INFINITY)
            .char_limit(limit)
            .hint_text(hint)
            .margin(egui::vec2(ui::M, ui::S));
        let id = ui.add(edit).id;
        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), id) {
            state.clear_undoer();
            state.store(ui.ctx(), id);
        }
        ui.add_space(ui::XS);
        ui.spacing_mut().item_spacing.y = ui::XS;
        help(ui, text);
    });
}

pub(super) fn paste(ui: &mut Ui, text: &mut String) -> Option<Event> {
    review_ui::sheet(
        ui,
        "Paste request",
        surface::Picture::Paste,
        |ui| {
            ui::label(ui, Role::Help, "Review every detail here before signing.");
        },
        |ui| {
            review_ui::card(ui, |ui| {
                let label = "Request text from your wallet";
                let hint = "Paste request text here";
                field(
                    ui,
                    Some(label),
                    text,
                    (5, MAX_BYTES + 1),
                    hint,
                    |ui, text| {
                        if text.len() > MAX_BYTES {
                            ui::status(ui, Tone::Problem, "Request exceeds 192 KiB.");
                        }
                        let caution = "Never paste a recovery phrase, private key or password.";
                        ui::status(ui, Tone::Caution, caution);
                    },
                );
                let ready = !text.trim().is_empty() && text.len() <= MAX_BYTES;
                let mut event = None;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = ui::M;
                    if ui::button(ui, Kind::Primary, "Review request", ready).clicked() {
                        event = Some(Event::ReadText);
                    }
                    if ui::button(ui, Kind::Quiet, "Back", true).clicked() {
                        event = Some(Event::Back);
                    }
                });
                event
            })
        },
    )
}
pub(super) fn receive(ui: &mut Ui, code: &str, text: &mut String) -> Option<Event> {
    review_ui::sheet(
        ui,
        "Secure transfer",
        surface::Picture::Shield,
        |ui| {
            if !ui::narrow(ui) {
                ui::label(
                    ui,
                    Role::Help,
                    "Use this one-time code to encrypt a request and its reply.",
                );
            }
        },
        |ui| {
            review_ui::card(ui, |ui| {
                ui::label(
                    ui,
                    Role::Heading,
                    "1. Scan with Anon Mobile or enter the code",
                );
                ui::notice(
                    ui,
                    Tone::Caution,
                    "Never share this code or send it with the request.",
                );
                if let Ok(qr) = QrCode::new(code) {
                    draw_qr(ui, &qr, if ui::narrow(ui) { 174. } else { CODE_QR });
                }
                ui::disclosure(ui, "code", "Enter code manually", |ui| {
                    let Some(key) = code.strip_prefix("anon-pair-v1:") else {
                        return;
                    };
                    let instruction = "In your browser wallet, choose Protect this request and type all 64 characters.";
                    ui::label(ui, Role::Help, instruction);

                    ui::inset(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.;
                        for row in key.as_bytes().chunks(32) {
                            let row = (row.chunks(8))
                                .map(|group| std::str::from_utf8(group).unwrap_or_default())
                                .collect::<Vec<_>>()
                                .join(" ");
                            ui.add(egui::Label::new(ui::text(row, Role::Code)).selectable(false));
                        }
                    });
                });
            });
            let event = review_ui::card(ui, |ui| {
                ui::label(ui, Role::Heading, "2. Bring back the encrypted request");
                ui::label(
            ui,
            Role::Help,
            "Any attempt uses up the code, even a wrong file. Finish review before it expires.",
        );
                let hint = "Paste the encrypted request here";
                field(
                    ui,
                    None,
                    text,
                    (2, secure::MAX_TEXT + 1),
                    hint,
                    |ui, text| {
                        if !text.is_empty() && !text.trim().starts_with(REQUEST) {
                            let only = "Use only the encrypted request from the wallet.";
                            ui::status(ui, Tone::Caution, only);
                        }
                    },
                );
                let pasted = !text.trim().is_empty();
                let ready = text.len() <= secure::MAX_TEXT && text.trim().starts_with(REQUEST);
                let mut event = None;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = ui::M;
                    let open = if pasted {
                        Kind::Secondary
                    } else {
                        Kind::Primary
                    };
                    if ui::button(ui, open, "Open request file", true).clicked() {
                        event = Some(Event::LoadRequest);
                    }
                    if ui::button(ui, Kind::Primary, "Review request", ready).clicked() {
                        event = Some(Event::ReadText);
                    }
                });
                event
            });
            let cancel = ui::button(ui, Kind::Secondary, "Cancel and lock", true).clicked();
            ui::disclosure(ui, "how", "How this works", |ui| {
                ui::label(ui, Role::Help, "Your wallet encrypts one request with a code from this screen, so no one can read or change it on the way. The reply goes back encrypted too.");
            });
            event.or(cancel.then_some(Event::Back))
        },
    )
}

pub(super) fn draw_qr(ui: &mut Ui, qr: &QrCode, width: f32) {
    // Four light modules on every edge. Align modules to physical pixels.
    let scale = ui.ctx().pixels_per_point();
    let n = qr.width();
    let step = (ui.available_width().min(width) * scale / (n + 8) as f32)
        .floor()
        .max(1.)
        / scale;
    let side = step * (n + 8) as f32;
    // A code to point a camera at, not text to read: centred in the panel.
    let (row, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().max(side), side),
        egui::Sense::hover(),
    );
    let area = egui::Rect::from_center_size(row.center(), egui::Vec2::splat(side));
    #[cfg(test)]
    ui.data_mut(|d| d.insert_temp(egui::Id::new("qr-bounds"), area));
    let start = (area.min.to_vec2() * scale).round() / scale + egui::vec2(4., 4.) * step;
    let painter = ui.painter();
    // The border sits on the light edge, so the code lines up with the text above it.
    painter.rect(
        area,
        8,
        ui::SURFACE,
        (1., ui::LINE),
        egui::StrokeKind::Inside,
    );
    for y in 0..n {
        let mut x = 0;
        while x < n {
            if qr[(x, y)] == Module::Light {
                x += 1;
                continue;
            }
            let left = x;
            while x < n && qr[(x, y)] == Module::Dark {
                x += 1;
            }
            let min = (start + egui::vec2(left as f32, y as f32) * step).to_pos2();
            painter.rect_filled(
                egui::Rect::from_min_size(min, egui::vec2((x - left) as f32, 1.) * step),
                0.,
                ui::INK,
            );
        }
    }
}
pub(super) fn approved(ui: &mut Ui, reply: &mut Reply, _clock: u64) -> Option<Event> {
    use crate::surface::Picture;
    review_ui::sheet(
        ui,
        "Reply ready",
        Picture::File,
        |ui| {
            ui::label(
                ui,
                Role::Help,
                "Your vault is locked. Return this reply to the wallet that made the request.",
            );
        },
        |ui| {
            let mut action = None;
            review_ui::card(ui, |ui| {
                ui::label(ui, Role::Heading, reply.label);
                let caution = if let Some((public, private)) = &reply.addresses {
                    let (compare, caution) = if private.is_some() {
                        (
                            "Load the reply in your wallet and compare both addresses before connecting.",
                            "Clear the clipboard after use. Files and clipboard history can link these addresses.",
                        )
                    } else {
                        (
                            "Load the reply in your wallet and compare the public address before connecting.",
                            "Clear the clipboard after use. Files and clipboard history can expose this address.",
                        )
                    };
                    ui::label(ui, Role::Help, compare);
                    // Reuse Home's layout, only with fields released in this reply.
                    let compact = ui::narrow(ui);
                    home::addresses(ui, public, private.as_deref(), compact);
                    caution
                } else if reply.label.starts_with("Encrypted") {
                    "Return only the encrypted reply. Clear any saved copies after import."
                } else {
                    "Treat signatures as private. Clear saved files and clipboard history after use."
                };
                ui::notice(ui, Tone::Caution, caution);
                // Divide the spare room after accounting for each label. Keep
                // the row steady when Show QR changes to Hide QR.
                ui.horizontal_wrapped(|ui| {
                    let gap = if ui::narrow(ui) { ui::S } else { ui::M };
                    ui.spacing_mut().item_spacing = egui::Vec2::splat(gap);
                    let min = |label| ui::width(ui, Role::Button, label) + 2. * ui::L;
                    let save = min("Save reply file");
                    let copy = min("Copy reply");
                    let qr = min("Show QR").max(min("Hide QR"));
                    let mut free = ui.available_width() - save - copy - gap;
                    let count = if reply.qr.is_some() {
                        free -= qr + gap;
                        3.
                    } else {
                        2.
                    };
                    let size = |w| egui::vec2(w + (free / count).floor().max(0.), 44.);
                    if ui::button_sized(ui, Kind::Primary, "Save reply file", true, size(save))
                        .clicked()
                    {
                        action = Some(Event::SaveReply);
                    }
                    if ui::button_sized(ui, Kind::Secondary, "Copy reply", true, size(copy))
                        .clicked()
                    {
                        if let Ok(json) = std::str::from_utf8(&reply.bytes) {
                            ui.ctx().copy_text(json.to_owned());
                            action = Some(Event::Copied);
                        }
                    }
                    if reply.qr.is_some() {
                        let label = if reply.show_qr { "Hide QR" } else { "Show QR" };
                        if ui::button_sized(ui, Kind::Secondary, label, true, size(qr)).clicked() {
                            reply.show_qr = !reply.show_qr;
                        }
                    }
                });
                if let (true, Some(code)) = (reply.show_qr, &reply.qr) {
                    ui::rule(ui);
                    ui::notice(
                        ui,
                        Tone::Caution,
                        "Scan it with Anon Mobile. Keep this code private.",
                    );
                    draw_qr(ui, code, REPLY_QR);
                }
            });
            let done = ui
                .horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = ui::M;
                    let done = ui::button(ui, Kind::Secondary, "Done", true).clicked();
                    ui::label(ui, Role::Help, "Clears the reply from this window.");
                    done
                })
                .inner;
            action.or(done.then_some(Event::Done))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn application() -> App {
        let (w, _) = vault::seal(
            Import::PublicChainKey(&hex::encode([4u8; 32])),
            "synthetic vault only",
        )
        .unwrap();
        App {
            screen: Screen::Ready(Box::new(w), None),
            ..Default::default()
        }
    }
    fn request() -> String {
        json!({"version":1,"id":"b1".repeat(16),"expiresAt":now()+60,"client":"mobile","method":"anon_requestAccount","params":[{}]}).to_string()
    }
    #[test]
    fn pasted_and_file_requests_are_identical_and_require_consent() {
        let mut app = application();
        let data = request();
        let Screen::Ready(w, _) = &app.screen else {
            panic!()
        };
        let expected = review(w, data.as_bytes(), now())
            .unwrap()
            .request_hash()
            .to_owned();
        app.dispatch(Event::Paste).unwrap();
        let Screen::Paste(_, text) = &mut app.screen else {
            panic!()
        };
        text.push_str(&format!("\n{data}\n"));
        app.dispatch(Event::ReadText).unwrap();
        assert!(app.dispatch(Event::Approve).is_err());
        let Screen::Review(_, r, consent) = &mut app.screen else {
            panic!()
        };
        assert_eq!(r.request_hash(), expected);
        consent.checked = true;
        consent.complete = true;
        app.dispatch(Event::Approve).unwrap();
        let Screen::Reply(reply) = &app.screen else {
            panic!()
        };
        let data: serde_json::Value = serde_json::from_slice(&reply.bytes).unwrap();
        assert_eq!(data["requestHash"], expected);
        let (address, private) = reply.addresses.as_ref().unwrap();
        assert_eq!(
            address.to_lowercase(),
            data["result"]["account"]["evmAddress"]
        );
        assert!(private.is_none());
        assert!(reply.qr.is_some());
        assert!(!reply.show_qr);
        assert!(app.dispatch(Event::Approve).is_err());
        app.dispatch(Event::Done).unwrap();
        assert!(matches!(app.screen, Screen::Setup(_)));
    }
    #[test]
    fn sealed_sign_in_ends_on_an_encrypted_reply() {
        use aes_gcm::{
            aead::{Aead, Payload},
            Aes256Gcm, KeyInit,
        };
        // A vault with only a public key can still sign in through the secure transfer.
        let mut app = application();
        let Screen::Ready(w, _) = &app.screen else {
            panic!()
        };
        // The public P-256 generator stands in for a device key.
        let device = concat!(
            "0x04",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        );
        let clear =
            json!({"version":1,"id":"b2".repeat(16),"expiresAt":now()+60,"client":"extension",
            "method":"anon_authorizeSignIn",
            "params":[{"account":w.address(),"devicePublicKey":device,"timestampMs":now()*1000}]})
            .to_string();
        app.dispatch(Event::Secure).unwrap();
        let Screen::Secure(_, pair, text) = &mut app.screen else {
            panic!()
        };
        let key = Zeroizing::new(
            hex::decode(pair.code().strip_prefix("anon-pair-v1:").unwrap()).unwrap(),
        );
        let iv = [1; 12];
        let sealed = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(
                (&iv).into(),
                Payload {
                    msg: clear.as_bytes(),
                    aad: b"anon-transfer/v1/request",
                },
            )
            .unwrap();
        text.push_str(&format!(
            "anon-request-v1.{}.{}",
            hex::encode(iv),
            data_encoding::BASE64URL_NOPAD.encode(&sealed)
        ));
        app.dispatch(Event::ReadText).unwrap();
        let Screen::Review(_, r, consent) = &mut app.screen else {
            panic!()
        };
        assert_eq!(r.label(), "Authorize sign-in");
        *consent = Consent::simulated_consent(r);
        app.dispatch(Event::Approve).unwrap();
        let Screen::Reply(reply) = &app.screen else {
            panic!()
        };
        assert_eq!(reply.label, "Encrypted sign-in approval");
        assert!(reply.bytes.starts_with(b"anon-reply-v1."));
        assert!(reply.addresses.is_none());
        assert!(app.reply_key.is_none());
    }
    #[test]
    fn leaving_or_timing_out_drops_the_one_use_code() {
        for cancel in [true, false] {
            let mut app = application();
            app.dispatch(Event::Secure).unwrap();
            assert!(matches!(app.screen, Screen::Secure(..)));
            if cancel {
                app.dispatch(Event::Back).unwrap();
            } else {
                let ctx = egui::Context::default();
                theme(&ctx);
                let _ = ctx.run(egui::RawInput::default(), |ctx| {
                    app.draw_at(ctx, now() + 121)
                });
            }
            assert!(matches!(app.screen, Screen::Setup(_)));
            assert!(app.reply_key.is_none());
        }
    }
    #[test]
    fn paste_back_reject_and_reply_timeout_drop_pending_material() {
        let mut app = application();
        app.dispatch(Event::Paste).unwrap();
        app.dispatch(Event::Back).unwrap();
        app.dispatch(Event::Paste).unwrap();
        let Screen::Paste(_, text) = &mut app.screen else {
            panic!()
        };
        assert!(text.is_empty());
        text.push_str("{}");
        app.dispatch(Event::ReadText).unwrap();
        assert!(matches!(app.screen, Screen::Blocked(..)));
        let oversized = Reply::new(
            Zeroizing::new(vec![1; 2201]),
            now() - 1,
            "Signed transaction",
        );
        assert!(oversized.qr.is_none());
        app.screen = Screen::Reply(oversized);
        let ctx = egui::Context::default();
        theme(&ctx);
        let _ = ctx.run(egui::RawInput::default(), |ctx| app.draw(ctx));
        assert!(matches!(app.screen, Screen::Setup(_)));
    }
}
