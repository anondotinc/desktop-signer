//! Credential selection for file, setup and live-link unlock. The selected
//! method is local to this form. No keychain access until explicit submission.
use super::*;
use crate::unlock::{self, Choice};
use egui::{vec2, Sense, Stroke};

fn fingerprint(p: &egui::Painter, c: egui::Pos2, pen: Stroke) {
    let ridge = |points: &[(f32, f32)]| {
        p.line(points.iter().map(|&(x, y)| c + vec2(x, y)).collect(), pen);
    };
    ridge(&[(-5., -6.), (-2., -7.5), (1., -7.5), (4., -6.5)]);
    ridge(&[
        (-7., 2.),
        (-6.5, -1.5),
        (-5., -3.),
        (-3., -4.5),
        (0., -5.),
        (3., -4.5),
        (5., -3.),
        (6.5, -1.),
        (7., 2.),
    ]);
    ridge(&[
        (-5., 5.),
        (-4., 2.),
        (-3.5, 0.),
        (-2., -1.5),
        (0., -2.),
        (2., -1.5),
        (3.5, 0.),
        (4., 3.),
        (5., 5.),
    ]);
    ridge(&[(-2.5, 7.), (-0.5, 4.), (0., 1.)]);
    ridge(&[(2.5, 7.), (1.5, 5.)]);
}

fn methods(ui: &mut Ui, selected: Choice) -> Option<Event> {
    use Choice::*;
    let current = match selected {
        Enroll | Remove => Device,
        PinCopy => Pin,
        other => other,
    };
    let mut event = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.;
        let width = ((ui.available_width() - 12.) / 3.).floor();
        for (method, label) in [(Password, "Password"), (Pin, "PIN"), (Device, "Device")] {
            let active = current == method;
            let (r, response) = ui.allocate_exact_size(vec2(width, 40.), Sense::click());
            let p = ui.painter();
            let ink = if active { Color::WHITE } else { surface::TEXT };
            let bg = if active {
                surface::TEXT
            } else if response.hovered() {
                surface::SAND
            } else {
                Color::WHITE
            };
            p.rect(
                r,
                10,
                bg,
                (1., if active { bg } else { surface::BORDER }),
                egui::StrokeKind::Inside,
            );
            if response.has_focus() {
                p.rect_stroke(
                    r.expand(2.),
                    12,
                    (2., surface::TEXT),
                    egui::StrokeKind::Outside,
                );
            }
            let mut center = r.center();
            if width >= 124. {
                let c = center - vec2(ui::width(ui, Role::Button, label) * 0.5 + 4., 0.);
                let pen = Stroke::new(1.5, ink);
                match method {
                    Password => {
                        p.circle_stroke(c - vec2(4., 0.), 3.5, pen);
                        p.hline(c.x..=c.x + 7., c.y, pen);
                        p.vline(c.x + 6., c.y..=c.y + 3., pen);
                    }
                    Pin => {
                        for y in [-4., 0., 4.] {
                            for x in [-4., 0., 4.] {
                                p.circle_filled(c + vec2(x, y), 1.2, ink);
                            }
                        }
                    }
                    Device if unlock::SUPPORTED => fingerprint(p, c, pen),
                    _ => {
                        p.rect_stroke(
                            egui::Rect::from_center_size(c, vec2(15., 10.)),
                            2,
                            pen,
                            egui::StrokeKind::Middle,
                        );
                        p.hline(c.x - 4. ..=c.x + 4., c.y + 7.5, pen);
                    }
                }
                center.x += 11.;
            }
            p.text(
                center,
                egui::Align2::CENTER_CENTER,
                label,
                Role::Button.font(),
                ink,
            );
            response.widget_info(|| {
                egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, active, label)
            });
            if response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
                && method != selected
            {
                event = Some(Event::Choice(method));
            }
        }
    });
    event
}

fn pin_info(ui: &mut Ui) {
    widgets::tip(
        ui,
        Icon::Lock,
        "Only on this computer",
        "Use the same user account. Keep your recovery words or original key offline. The file and PIN alone can’t restore this wallet.",
    );
    ui::label(
        ui,
        Role::Help,
        "After 5 wrong PINs, wait 1 minute. Further mistakes extend the wait up to 24 hours.",
    );
}

fn pin_fields(ui: &mut Ui, s: &mut Setup) -> bool {
    let status = if s.password.is_empty() {
        (
            Tone::Neutral,
            "Use 4 to 32 digits. Choose a long, random PIN.",
        )
    } else if !s.password.bytes().all(|b| b.is_ascii_digit())
        || s.password.len() > vault::MAX_PIN_DIGITS
    {
        (Tone::Problem, "Use only the digits 0–9, up to 32 digits.")
    } else if s.password.len() < vault::MIN_PIN_DIGITS {
        (Tone::Neutral, "Use at least 4 digits.")
    } else {
        (
            Tone::Neutral,
            "Use random digits. Avoid birthdays and patterns.",
        )
    };
    ui::secret(ui, "New vault PIN", &mut s.password, Some(status));
    let repeat = if s.repeat.len() < s.password.len() || s.repeat.is_empty() {
        (Tone::Neutral, "")
    } else if s.repeat != s.password {
        (Tone::Problem, "PINs differ.")
    } else {
        (Tone::Positive, "Both PINs match.")
    };
    ui::secret(ui, "Repeat vault PIN", &mut s.repeat, Some(repeat));
    vault::check_pin(&s.password).is_ok() && s.password == s.repeat
}

fn device_info(ui: &mut Ui) {
    if !unlock::SUPPORTED {
        ui::notice(ui, Tone::Neutral, unlock::UNAVAILABLE);
    } else {
        let (title, body) = if cfg!(all(target_os = "macos", feature = "local-touch-id")) {
            (
                "Use Touch ID on this Mac",
                "Set up once with your fingerprint. Your Mac’s Secure Enclave protects access. macOS may ask for your Mac password.",
            )
        } else if cfg!(target_os = "macos") {
            (
                "Use Touch ID when available",
                "Set up once for this vault. macOS can ask for your fingerprint or Mac password.",
            )
        } else {
            (
                "Unlock with Windows Hello",
                "On compatible PCs, Windows decides when to offer your fingerprint, face or Windows PIN.",
            )
        };
        widgets::tip(ui, Icon::Key, title, body);
        ui::status(
            ui,
            Tone::Caution,
            "Anyone who passes the system prompt for your user account can open this vault.",
        );
    }
}

pub(super) fn protect(ui: &mut Ui, s: &mut Setup) -> Option<Event> {
    if let Some(event) = methods(ui, s.choice) {
        return Some(event);
    }
    let ready = if s.choice == Choice::Pin {
        pin_info(ui);
        pin_fields(ui, s)
    } else {
        let device = s.choice == Choice::Device;
        if device {
            device_info(ui);
            if !unlock::SUPPORTED {
                return None;
            }
            ui::label(
                ui,
                Role::Label,
                "We’ll save the vault with your password first. Use it on other computers or if device setup fails.",
            );
        }
        let (tone, status) = password_status(s);
        ui::secret(
            ui,
            "New vault password",
            &mut s.password,
            Some((tone, &status)),
        );
        let help = repeat_status(s);
        ui::secret(ui, "Repeat vault password", &mut s.repeat, Some(help));
        password_status(s).0 == Tone::Positive && s.password == s.repeat
    };
    let create = action(
        ui,
        Icon::Lock,
        if s.choice == Choice::Device {
            "Save and set up device"
        } else {
            "Save encrypted vault"
        },
        ready,
    );
    if s.choice == Choice::Password {
        widgets::tip(
            ui,
            Icon::Folder,
            "Where to save your vault",
            "Save in Vaults to find this file here next time, or choose a private folder that doesn’t sync online.",
        );
    } else {
        ui::label(
            ui,
            Role::Help,
            "Save in Vaults to see this file here next time, or choose a private folder.",
        );
    }
    create.then_some(Event::Create)
}

pub(crate) fn credentials(ui: &mut Ui, s: &mut Setup, link: bool) -> Option<Event> {
    use Choice::*;
    if let Some(pending) = &s.pending {
        if s.choice == Remove && !pending.checking_pin() {
            ui::label(
                ui,
                Role::Help,
                "Removing device access. Locking won’t cancel removal.",
            );
            return ui::button(ui, Kind::Secondary, "Lock", true)
                .clicked()
                .then_some(Event::Lock);
        }
        ui.horizontal(|ui| {
            ui.spinner();
            let message = if pending.is_registration() {
                "Saving PIN protection…"
            } else if pending.checking_pin() {
                "Checking PIN…"
            } else if cfg!(all(target_os = "macos", feature = "local-touch-id")) {
                "Follow the Touch ID prompt on your Mac…"
            } else {
                "Waiting for device authentication…"
            };
            ui::label(ui, Role::Label, message);
        });
        return ui::button(ui, Kind::Secondary, "Cancel and lock", true)
            .clicked()
            .then_some(Event::Lock);
    }
    if s.choice == Enroll && s.saved {
        if action(ui, Icon::Key, "Use vault password", true) {
            return Some(Event::Choice(Password));
        }
        return ui::button(ui, Kind::Secondary, "Retry device setup", true)
            .clicked()
            .then_some(Event::Choice(Enroll));
    }
    if let Some(event) = methods(ui, s.choice) {
        return Some(event);
    }
    if s.choice == Device {
        device_info(ui);
        if !unlock::SUPPORTED {
            return None;
        }
        if action(ui, Icon::Lock, &format!("Use {}", unlock::DEVICE), true) {
            return Some(Event::Open);
        }
        if link {
            ui::label(
                ui,
                Role::Help,
                "Set up device unlock before opening a link.",
            );
        } else {
            ui::label(
                ui,
                Role::Help,
                "After you unlock, this tab stays selected when you lock again. After a restart, select the file and choose Device.",
            );
            return ui
                .horizontal_wrapped(|ui| {
                    if ui::button(ui, Kind::Secondary, "Set up device unlock", true).clicked() {
                        Some(Event::Choice(Enroll))
                    } else if ui::button(ui, Kind::Quiet, "Remove device unlock", true).clicked() {
                        Some(Event::Choice(Remove))
                    } else {
                        None
                    }
                })
                .inner;
        }
        return None;
    }
    // Any of the following forms can submit a current PIN, including Password.
    // The dispatcher enforces the wait. The app repaints once per second.
    let remaining = s.retry_at.saturating_sub(now());
    #[cfg(test)]
    let remaining = if s.retry_at == u64::MAX {
        60
    } else {
        remaining
    };
    if remaining > 0 {
        let time = if remaining >= 3600 {
            format!(
                "{}:{:02}:{:02}",
                remaining / 3600,
                remaining / 60 % 60,
                remaining % 60
            )
        } else {
            format!("{}:{:02}", remaining / 60, remaining % 60)
        };
        let help = if unlock::SUPPORTED {
            "Too many incorrect PINs. Wait for the timer or choose Device if you’ve already set it up."
        } else {
            "Too many incorrect PINs. You can try again when the timer ends."
        };
        widgets::tip(
            ui,
            Icon::Lock,
            &format!("PIN paused · Try again in {time}"),
            help,
        );
        return None;
    }
    if s.choice == PinCopy {
        pin_info(ui);
        ui::notice(
            ui,
            Tone::Caution,
            "The original file still opens this account. New protection applies only to this copy. Anyone with an older portable PIN file can still try PINs offline.",
        );
        ui::secret(ui, "Current password or PIN", &mut s.current, None);
        let ready = pin_fields(ui, s) && !s.current.is_empty();
        ui::label(
            ui,
            Role::Help,
            "Save in Vaults to see the new file here next time.",
        );
        if action(ui, Icon::Folder, "Save PIN-protected copy", ready) {
            return Some(Event::Open);
        }
        return ui::button(ui, Kind::Quiet, "Cancel", true)
            .clicked()
            .then_some(Event::Choice(Pin));
    }
    let managing = matches!(s.choice, Enroll | Remove);
    if managing {
        if s.choice == Enroll {
            device_info(ui);
            ui::label(
                ui,
                Role::Help,
                "Enabling this saves a protected key on this device for this file and identical copies. Keep your original password or PIN.",
            );
        } else {
            ui::notice(
                ui,
                Tone::Caution,
                "Confirming removes device unlock for this file and all identical copies. Keep your password or PIN.",
            );
        }
    }
    let label = match s.choice {
        Pin => "Vault PIN (4 to 32 digits)",
        Enroll | Remove => "Current password or PIN",
        _ => "Vault password",
    };
    let invalid_pin = s.choice == Pin
        && (!s.password.bytes().all(|b| b.is_ascii_digit())
            || s.password.len() > vault::MAX_PIN_DIGITS);
    let field = ui::secret(
        ui,
        label,
        &mut s.password,
        invalid_pin.then_some((Tone::Problem, "Use only digits 0–9, up to 32 digits.")),
    );
    let key = egui::Id::new("unlock-field");
    let first = ui.is_visible()
        && ui.data_mut(|d| {
            let new = d.get_temp::<egui::Id>(key) != Some(field.id);
            d.insert_temp(key, field.id);
            new
        });
    if first {
        field.request_focus();
    }
    let ready =
        !s.password.is_empty() && (s.choice != Pin || vault::check_pin(&s.password).is_ok());
    let enter = !managing && field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    let verb = match s.choice {
        Enroll => "Enable device unlock",
        Remove => "Confirm removal",
        _ => "Unlock vault",
    };
    if action(ui, Icon::Lock, verb, ready) || (enter && ready) {
        return Some(Event::Open);
    }
    if managing && ui::button(ui, Kind::Quiet, "Cancel", true).clicked() {
        return Some(Event::Choice(Device));
    }
    if !link && s.choice == Pin {
        ui::label(
            ui,
            Role::Help,
            "Older PINs work under Password or PIN. New PIN copies require this computer and your user account.",
        );
        if ui::button(ui, Kind::Quiet, "Create a PIN-protected copy", true).clicked() {
            return Some(Event::Choice(PinCopy));
        }
    }
    None
}
