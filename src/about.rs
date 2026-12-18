//! Local product guide. Source references are inert text, including the
//! repository location. Nothing in this view opens a browser or a listener.
use super::*;
use crate::surface::{self, Picture, BORDER, SAND, TEXT};
use egui::{vec2, Align2, Sense, StrokeKind};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Topic {
    Overview,
    AirGap,
    Audit,
}

pub(super) fn show(ui: &mut Ui, view: f32, topic: Topic, locked: bool) -> Option<Event> {
    use Topic::*;
    let (art, title, lead) = match topic {
        Overview => (
            Picture::Vault,
            "Desktop Signer",
            "Review and sign wallet requests offline. You decide when to use your keys.",
        ),
        AirGap => (
            Picture::Shield,
            "Air-gapped signing",
            "Use a separate, disconnected computer to keep your signing keys offline.",
        ),
        Audit => (
            Picture::Check,
            "Audit the source",
            "Inspect the code that handles your keys, reviews requests and returns replies.",
        ),
    };
    surface::layout(
        ui,
        view,
        |ui, l| surface::hero(ui, l, art, title, lead, false),
        |ui, _| {
            let mut event = None;
            let width = (ui.available_width() - 12.) / 3.;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.;
                for (tab, label) in [
                    (Overview, "Overview"),
                    (AirGap, "Air gap"),
                    (Audit, "Source & audit"),
                ] {
                    let (r, response) = ui.allocate_exact_size(vec2(width, 40.), Sense::click());
                    let active = tab == topic;
                    let ink = if active { Color::WHITE } else { TEXT };
                    let fill = if active {
                        TEXT
                    } else if response.hovered() {
                        SAND
                    } else {
                        Color::WHITE
                    };
                    let outline = if active { TEXT } else { BORDER };
                    ui.painter()
                        .rect(r, 10, fill, (1., outline), StrokeKind::Inside);
                    ui.painter().text(
                        r.center(),
                        Align2::CENTER_CENTER,
                        label,
                        Role::Button.font(),
                        ink,
                    );
                    if response.has_focus() {
                        ui.painter()
                            .rect_stroke(r.expand(2.), 12, (2., TEXT), StrokeKind::Outside);
                    }
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::SelectableLabel,
                            true,
                            active,
                            label,
                        )
                    });
                    if response
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                        && !active
                    {
                        event = Some(Event::Topic(tab));
                    }
                }
            });
            if matches!(topic, Overview | Audit) {
                let (label, action) = if locked {
                    ("Updates and release notes", updates_ui::Action::Open)
                } else {
                    ("Lock and view updates", updates_ui::Action::LockAndOpen)
                };
                if ui::button_sized(
                    ui,
                    Kind::Secondary,
                    label,
                    true,
                    vec2(f32::INFINITY, ui::CONTROL),
                )
                .clicked()
                {
                    event = Some(Event::Updates(action));
                }
            }
            match topic {
                Overview => {
                    step(ui,1,"Keep your keys in a local vault","Choose a saved vault or open a file. Password vaults are portable. A PIN or device unlock also needs protected data on this computer. Replies never include recovery words or spending keys.");
                    step(ui,2,"Check what your wallet is asking","Your wallet prepares a request. The signer decodes it here. Check each detail and compare the full fingerprint. The sender’s name is unverified.");
                    step(ui,3,"Approve or reject","Reject anything unexpected. To approve, tick every check and hold the button. The vault locks either way. Only your wallet submits the transaction.");
                    step(ui,4,"Check your decisions","Activity saves up to 200 encrypted summaries for this vault on this computer. It cannot confirm a payment. After unlocking, open Activity to see, pause or clear the list.");
                    ui::rule(ui);
                    ui::label(ui, Role::Help,"Viewing access is a separate approval. It can reveal past and future private activity, even after you disconnect.");
                }
                AirGap => {
                    step(ui,1,"Separate the devices","Keep the wallet on one device. Run the signer on a trusted computer disconnected from all networks. Malware on that computer could still read secrets or change the review.");
                    step(ui,2,"Move files by hand","Bring only the request to the signer on removable media. Check it here and return only the reply. Keep the vault and backup on the offline side.");
                    step(ui,3,"Leave live links closed","Same-computer and Wi-Fi links let a wallet send private signing requests directly. Neither provides an air gap.");
                    step(ui,4,"Check updates offline","Weekly checks are on by default. In Updates, turn off Check for updates weekly. Bring stable.json and the app archive from a connected computer and verify them here.");
                    ui::rule(ui);
                    ui::label(ui,Role::Help,"Offline means no live link or update check is active. The signer cannot tell whether this computer is connected to a network.");
                }
                Audit => {
                    ui::label(
                        ui,
                        Role::Heading,
                        concat!("Desktop Signer v", env!("CARGO_PKG_VERSION")),
                    );
                    ui::value(ui, Role::Value, "github.com/anondotinc/desktop-signer");
                    ui::label(
                        ui,
                        Role::Body,
                        "On a separate computer, compare the archive with SHA256SUMS. Use the commit in release.json to inspect the matching source. See README.md for build and test instructions.",
                    );
                    source(
                        ui,
                        "Key storage and viewing access",
                        "src/vault.rs · src/unlock.rs · src/export.rs",
                    );
                    source(
                        ui,
                        "Request checks and approval",
                        "src/protocol.rs · src/review_ui.rs · src/main.rs",
                    );
                    source(
                        ui,
                        "Private transaction engine",
                        "docs/transaction-engine.md · railgun/src/lib.rs",
                    );
                    source(
                        ui,
                        "Live links and encrypted transfers",
                        "src/direct.rs · src/secure.rs",
                    );
                    source(
                        ui,
                        "Update verification and consent",
                        "src/updates.rs · src/updates_ui.rs",
                    );
                    source(
                        ui,
                        "Security limits and test results",
                        "docs/security.md · docs/verification.md",
                    );
                }
            }
            event
        },
    )
}
fn source(ui: &mut Ui, label: &str, files: &str) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.;
        ui::label(ui, Role::Label, label);
        ui::value(ui, Role::Value, files);
    });
}

fn step(ui: &mut Ui, n: usize, title: &str, text: &str) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 12.;
        let (r, _) = ui.allocate_exact_size(vec2(28., 28.), Sense::hover());
        ui.painter().circle_filled(r.center(), 14., surface::ORANGE);
        ui.painter().text(
            r.center(),
            Align2::CENTER_CENTER,
            n,
            Role::Heading.font(),
            TEXT,
        );
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.;
            ui::label(ui, Role::Heading, title);
            ui::label(ui, Role::Body, text);
        });
    });
}
