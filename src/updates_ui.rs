//! Update controls live on the locked side of the application. The helper gets
//! no vault, request, app state or user-supplied URL. Only a signed release
//! announcement and its check schedule can survive a restart.
use super::*;
use crate::updates::{schedule, Release, INSTALLED, PLATFORM};
use egui::{vec2, Align2, Sense, Stroke, StrokeKind};
use std::sync::OnceLock;

#[cfg(test)]
mod tests;

const QUIET_SECONDS: f64 = 5.;
const RECHECK_SECONDS: f64 = 3600.;
const PREF_ERROR: &str =
    "Couldn’t save the weekly check setting. Check the local Updates folder and try again.";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Installed {
    version: String,
    highlights: Vec<String>,
}

fn installed() -> Option<&'static Installed> {
    static NOTES: OnceLock<Option<Installed>> = OnceLock::new();
    NOTES
        .get_or_init(|| {
            serde_json::from_str::<Installed>(include_str!("../assets/updates.json"))
                .ok()
                .filter(|notes| notes.version == INSTALLED && !notes.highlights.is_empty())
        })
        .as_ref()
}

pub(super) enum Action {
    Open,
    LockAndOpen,
    Back,
    Check,
    Cancel,
    Import,
    Download(egui::Context),
    Verify,
    Automatic(bool),
}

type Feed = Result<Option<Release>>;

enum Pending {
    Online(updates::Check),
    #[cfg(test)]
    Simulated {
        result: Option<Feed>,
        cancellable: bool,
    },
}

impl Pending {
    fn start() -> Result<Self> {
        // Never spawn a process from an egui test or the screenshot renderer.
        #[cfg(test)]
        if cfg!(test) {
            return Ok(Self::Simulated {
                result: None,
                cancellable: true,
            });
        }
        updates::Check::start().map(Self::Online)
    }
}

#[derive(Default)]
pub(super) struct View {
    pub(super) open: bool,
    automatic: bool,
    next_probe: Option<f64>,
    check: Option<Pending>,
    release: Option<Release>,
    status: Option<Result<()>>,
    from_file: bool,
    archive: Option<Result<()>>,
    preference_failed: bool,
}

impl View {
    // Startup re-verifies any cached announcement locally. A network check
    // must wait for a quiet, foreground Unlock screen.
    pub(super) fn startup() -> Self {
        Self {
            automatic: schedule::enabled(),
            release: schedule::pending(),
            ..Self::default()
        }
    }

    fn start(&mut self, manual: bool) {
        // Reserve the attempt before launching a process. A storage problem
        // suppresses only automatic checks. Manual checks stay available.
        if !matches!(schedule::attempt(now(), manual), Ok(true)) && !manual {
            return;
        }
        self.archive = None;
        self.status = None;
        match Pending::start() {
            Ok(check) => self.check = Some(check),
            Err(reason) if manual => self.status = Some(Err(reason)),
            Err(_) => {}
        }
    }

    fn receive(&mut self, result: Feed, from_file: bool) {
        match updates::protect_pending(self.release.as_ref(), result) {
            Ok(release) => {
                if !from_file {
                    let _ = schedule::succeeded(now());
                }
                self.from_file = from_file;
                self.release = release;
                self.status = Some(Ok(()));
            }
            // Only explicit actions show errors. Keep the last verified
            // announcement when the network or an imported file fails.
            Err(reason) if self.open => self.status = Some(Err(reason)),
            Err(_) => {}
        }
    }

    pub(super) fn checking(&self) -> bool {
        self.check.is_some()
    }

    pub(super) fn pause_timer(&mut self) {
        self.next_probe = None;
    }

    pub(super) fn poll(&mut self, ctx: &egui::Context) -> bool {
        let Some(check) = &mut self.check else {
            return false;
        };
        let result = match check {
            Pending::Online(check) => check.poll(),
            #[cfg(test)]
            Pending::Simulated { result, .. } => result.take(),
        };
        if let Some(result) = result {
            self.check = None;
            self.receive(result, false);
            return self.open;
        }
        ctx.request_repaint_after(Duration::from_millis(100));
        false
    }

    pub(super) fn cancel(&mut self) -> Result<()> {
        self.next_probe = None;
        if let Some(check) = &mut self.check {
            // Keep the guard in place on failure. Never allow unlocking before
            // the helper has actually stopped.
            match check {
                Pending::Online(check) => check.cancel()?,
                #[cfg(test)]
                Pending::Simulated { cancellable, .. } => {
                    if !*cancellable {
                        return Err("Pending check");
                    }
                }
            }
            self.check = None;
        }
        Ok(())
    }

    pub(super) fn close(&mut self) {
        self.open = self.cancel().is_err();
        self.archive = None;
        self.preference_failed = false;
    }

    fn available(&self) -> Option<&Release> {
        self.release.as_ref()
    }
}

impl App {
    // Called only after minimize, Escape and idle handling. Re-entering
    // Unlock starts another quiet period. No background timer runs in a
    // vault, a setup flow or a live link.
    pub(super) fn poll_updates(&mut self, ctx: &egui::Context) {
        let (focused, input, time) = ctx.input(|i| {
            (
                i.focused && i.viewport().focused != Some(false),
                i.pointer.any_down()
                    || !i.keys_down.is_empty()
                    || i.events.iter().any(|event| {
                        matches!(
                            event,
                            egui::Event::Key { .. }
                                | egui::Event::PointerButton { .. }
                                | egui::Event::MouseWheel { .. }
                                | egui::Event::Text(_)
                                | egui::Event::Paste(_)
                                | egui::Event::Ime(_)
                        )
                    }),
                i.time,
            )
        });
        let safe = focused
            && self.link.is_none()
            && matches!(&self.screen, Screen::Setup(s) if s.is_blank());
        let idle_unlock = safe && !input && self.about.is_none() && !self.updates.open;
        if !safe || (!self.updates.open && !idle_unlock) {
            if let Err(reason) = self.updates.cancel() {
                // A helper that could not be reaped must never overlap
                // credential entry, even for a single input frame.
                self.lock(reason);
            }
        } else if idle_unlock && self.updates.automatic && !self.updates.checking() {
            let probe = self.updates.next_probe.get_or_insert(time + QUIET_SECONDS);
            if time >= *probe {
                *probe = time + RECHECK_SECONDS;
                if schedule::due(now()) {
                    self.updates.start(false);
                }
            }
        }
        if self.updates.poll(ctx) {
            self.page += 1;
        }
    }

    pub(super) fn update_action(&mut self, action: Action) -> Result<()> {
        if !self.can_show_about() {
            return Err("Updates are available from Unlock.");
        }
        if matches!(action, Action::LockAndOpen) {
            if !matches!(self.screen, Screen::Ready(..)) || self.about.is_none() {
                return Err("Open About first.");
            }
            self.lock("Vault locked to view updates.");
        }
        let Screen::Setup(setup) = &mut self.screen else {
            return Err("Lock the vault to view updates.");
        };
        match action {
            Action::Open | Action::LockAndOpen => {
                setup.choose(setup.choice)?;
                setup.save_copy = false;
                self.updates.cancel()?;
                self.updates.automatic = schedule::enabled();
                self.updates.open = true;
            }
            _ if !self.updates.open || !setup.is_blank() => {
                return Err("Open Updates from the locked screen first.");
            }
            Action::Back => self.updates.close(),
            Action::Cancel => self.updates.cancel()?,
            _ if self.updates.checking() => return Err("Cancel the current check first."),
            Action::Check => self.updates.start(true),
            Action::Automatic(on) => {
                self.updates.preference_failed = schedule::set_enabled(on).is_err();
                self.updates.automatic = schedule::enabled();
                return Ok(());
            }
            Action::Import | Action::Verify => {
                self.updates.archive = None;
                let archive = matches!(action, Action::Verify);
                let picker = if archive {
                    if self.updates.available().is_none() {
                        return Err("Check for a signed update first.");
                    }
                    FileDialog::new().set_title("Verify a downloaded Desktop Signer archive")
                } else {
                    FileDialog::new()
                        .set_title("Open a signed update file")
                        .add_filter("Signed update file", &["json"])
                };
                let Some(path) = picker.pick_file() else {
                    return Ok(());
                };
                if self.idle() {
                    self.lock("Session timed out.");
                    return Ok(());
                }
                if archive {
                    let release = self
                        .updates
                        .available()
                        .ok_or("Check for a signed update first.")?;
                    self.updates.archive = Some(updates::verify_archive(&path, release));
                    return Ok(());
                }
                self.updates.receive(updates::import(&path), true);
            }
            Action::Download(ctx) => {
                // Only the verifier constructs this URL. Neither the signed
                // highlights nor a caller can supply a download destination.
                let release = self
                    .updates
                    .available()
                    .ok_or("Check for a signed update first.")?;
                ctx.open_url(egui::OpenUrl::new_tab(release.url.clone()));
                self.updates.archive = None;
                return Ok(());
            }
        }
        self.page += 1;
        Ok(())
    }
}

impl View {
    pub(super) fn shortcut(&self, ui: &mut Ui) -> bool {
        let available = self.available().is_some();
        let label = if available {
            "Update available"
        } else {
            "Updates"
        };
        let width = ui::width(ui, Role::Button, label) + 36.;
        let (r, response) = ui.allocate_exact_size(vec2(width, ui::SMALL), Sense::click());
        let p = ui.painter();
        let ink = if available || response.hovered() {
            INK
        } else {
            ui::INK2
        };
        if available || response.hovered() {
            let fill = if available {
                Color::from_rgb(0xff, 0xe2, 0xc8)
            } else {
                surface::SAND
            };
            p.rect_filled(r, 8, fill);
        }
        let c = r.left_center() + vec2(14., 0.);
        let pen = Stroke::new(1.6, ink);
        p.line_segment([c - vec2(0., 7.), c + vec2(0., 2.)], pen);
        p.line(
            vec![c - vec2(4., 2.), c + vec2(0., 2.), c + vec2(4., -2.)],
            pen,
        );
        p.line(
            vec![
                c + vec2(-7., 2.),
                c + vec2(-7., 6.),
                c + vec2(7., 6.),
                c + vec2(7., 2.),
            ],
            pen,
        );
        p.text(
            r.left_center() + vec2(27., 0.),
            Align2::LEFT_CENTER,
            label,
            Role::Button.font(),
            ink,
        );
        if response.has_focus() {
            p.rect_stroke(r.expand(2.), 10, (2., INK), StrokeKind::Outside);
        }
        response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
        response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text("See what’s new and check for Desktop Signer updates")
            .clicked()
    }

    pub(super) fn show(&self, ui: &mut Ui) -> Option<Event> {
        let mut action = None;
        let checking = self.checking();
        let available = self.available().filter(|_| !checking);
        let title = if available.is_some() {
            "Update available"
        } else {
            "Desktop Signer updates"
        };
        review_ui::sheet(
            ui,
            title,
            surface::Picture::Check,
            |ui| {
                ui::label(
                    ui,
                    Role::Help,
                    &format!("Installed v{INSTALLED}  ·  {PLATFORM}"),
                );
                ui::label(
                    ui,
                    Role::Help,
                    "Your vault stays locked. You choose what to install.",
                );
            },
            |ui| {
                if let Some(Err(message)) = self.status {
                    ui::notice(ui, Tone::Problem, message);
                    if available.is_some() {
                        ui::label(ui, Role::Help, "Showing the previously verified update.");
                    }
                }
                if let Some(release) = available {
                    self.release(ui, release, &mut action);
                }
                review_ui::card(ui, |ui| {
                    if checking {
                        ui.horizontal(|ui| {
                            ui.add(egui::Spinner::new().size(18.).color(surface::ORANGE));
                            ui::label(ui, Role::Heading, "Checking for a signed update…");
                        });
                        if ui::button(ui, Kind::Secondary, "Cancel check", true).clicked() {
                            action = Some(Action::Cancel);
                        }
                        return;
                    }
                    if available.is_some() {
                        ui::label(ui, Role::Heading, "Update preferences");
                    } else if matches!(self.status, Some(Ok(()))) {
                        ui::status(
                            ui,
                            Tone::Positive,
                            if self.from_file {
                                "This signed file matches your installed version."
                            } else {
                                "You’re up to date with the published version."
                            },
                        );
                    } else {
                        ui::label(ui, Role::Heading, "Check for a new version");
                    }
                    let active = available.is_none();
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = ui::S;
                        let size = vec2((ui.available_width() - ui::S) * 0.5, ui::CONTROL);
                        if ui::button_sized(
                            ui,
                            if active {
                                Kind::Primary
                            } else {
                                Kind::Secondary
                            },
                            "Check for updates",
                            true,
                            size,
                        )
                        .clicked()
                        {
                            action = Some(Action::Check);
                        }
                        if ui::button_sized(ui, Kind::Secondary, "Open update file", true, size)
                            .clicked()
                        {
                            action = Some(Action::Import);
                        }
                    });
                    let mut automatic = self.automatic;
                    if ui::tick(ui, &mut automatic, "Check for updates weekly", true).changed() {
                        action = Some(Action::Automatic(automatic));
                    }
                    ui::label(
                        ui,
                        Role::Help,
                        if automatic {
                            "On by default. Checks run only while the vault is locked. Turn this off for an air gap."
                        } else {
                            "Weekly checks are off. You can still check manually or open a signed update file."
                        },
                    );
                    if self.preference_failed {
                        ui::notice(ui, Tone::Problem, PREF_ERROR);
                    }
                    ui::disclosure(ui, "offline-update", "How to update offline", |ui| {
                        ui::label(ui,Role::Body,"Turn off weekly checks. Use a connected computer to get the signed update file and the archive for this computer.");
                        ui::value(ui, Role::Value, updates::FEED_URL);
                        ui::label(ui,Role::Body,"Bring both files here and open stable.json. For a newer version, choose Verify archive and select the downloaded file before installing it.");
                    });
                });
                review_ui::card(ui, |ui| {
                    ui::disclosure(
                        ui,
                        "installed-notes",
                        &format!("What’s new in v{INSTALLED}"),
                        |ui| {
                            if let Some(notes) = installed() {
                                highlights(ui, &notes.highlights);
                            } else {
                                ui::status(
                                    ui,
                                    Tone::Neutral,
                                    "No release notes were bundled with this build.",
                                );
                            }
                        },
                    );
                });
                action.map(Event::Updates)
            },
        )
    }

    fn release(&self, ui: &mut Ui, release: &Release, action: &mut Option<Action>) {
        review_ui::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui::label(
                    ui,
                    Role::Heading,
                    &format!("What’s new in v{}", release.version),
                );
                ui::tag(
                    ui,
                    if self.from_file {
                        "Signed file"
                    } else {
                        "Signed release info"
                    },
                    Tone::Positive,
                );
            });
            highlights(ui, &release.notes);
            ui::rule(ui);
            ui::label(
                ui,
                Role::Help,
                &format!(
                    "{PLATFORM}  ·  {:.1} MB  ·  {}",
                    release.size as f64 / 1_000_000.,
                    release.published
                ),
            );
            ui::label(ui, Role::Label, "Archive SHA-256");
            ui::value(ui, Role::Value, &release.sha256);
            if let Some(outcome) = self.archive {
                match outcome {
                    Ok(()) => ui::notice(
                        ui,
                        Tone::Positive,
                        "Archive verified. The size and SHA-256 match this signed release.",
                    ),
                    Err(message) => ui::notice(ui, Tone::Problem, message),
                }
            }
            ui::label(
                ui,
                Role::Help,
                if self.archive == Some(Ok(())) {
                    "Install only the archive you verified. Download opens downloads.anon.inc in your browser."
                } else {
                    "Download opens downloads.anon.inc in your browser. Verify the saved archive here before installing."
                },
            );
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = ui::S;
                let size = vec2((ui.available_width() - ui::S) * 0.5, ui::CONTROL);
                if ui::button_sized(ui, Kind::Primary, "Download", true, size).clicked() {
                    *action = Some(Action::Download(ui.ctx().clone()));
                }
                if ui::button_sized(ui, Kind::Secondary, "Verify archive", true, size).clicked() {
                    *action = Some(Action::Verify);
                }
            });
            ui::disclosure(ui, "update-details", "Source and download details", |ui| {
                ui::label(ui, Role::Label, "Source commit");
                ui::value(ui, Role::Value, &release.commit);
                ui::label(ui, Role::Label, "Download URL");
                ui::value(ui, Role::Value, &release.url);
            });
        });
    }
}

fn highlights(ui: &mut Ui, notes: &[String]) {
    for note in notes {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = ui::S;
            let (rect, _) = ui.allocate_exact_size(vec2(16., Role::Body.line()), Sense::hover());
            let c = rect.center();
            let p = ui.painter();
            p.circle_filled(c, 7., Color::from_rgb(0xff, 0xe2, 0xc8));
            let pen = Stroke::new(1.6, Color::from_rgb(0x86, 0x3b, 0x16));
            p.line_segment([c - vec2(3., 0.), c + vec2(3., 0.)], pen);
            p.line_segment([c - vec2(0., 3.), c + vec2(0., 3.)], pen);
            ui::label(ui, Role::Body, note);
        });
    }
}
