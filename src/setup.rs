//! First-run pages. The step is local to this launch. Only the vault module seals or opens files.
use super::*;
use std::path::Path;

mod access;
#[cfg(test)]
mod tests;
mod widgets;
use crate::surface::Picture;
use access::credentials;
use widgets::{action, Icon, Story};

#[derive(Default, PartialEq, Eq, Copy, Clone, Debug)]
pub(super) enum Mode {
    #[default]
    Open,
    Create,
    Words,
    Check,
    CreatePassword,
    Phrase,
    Account,
    PhrasePassword,
    Key,
    KeyPassword,
}

#[derive(Default)]
pub(super) struct Setup {
    pub mode: Mode,
    pub choice: unlock::Choice,
    pub pending: Option<Box<unlock::Pending>>,
    pub vaults: Option<Box<vaults::List>>,
    pub save_copy: bool,
    pub saved: bool,
    pub retry_at: u64,
    pub current: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub repeat: Zeroizing<String>,
    pub words: Zeroizing<String>,
    pub passphrase: Zeroizing<String>,
    pub index: u32,
    pub generated: Zeroizing<String>,
}

pub(super) struct Sealed {
    pub wallet: Wallet,
    pub data: Vec<u8>,
    pub binding: Option<unlock::FileKey>,
}

impl Setup {
    pub(super) fn is_blank(&self) -> bool {
        self.mode == Mode::Open
            && self.pending.is_none()
            && !self.save_copy
            && !self.saved
            && self.current.is_empty()
            && self.password.is_empty()
            && self.repeat.is_empty()
            && self.words.is_empty()
            && self.passphrase.is_empty()
            && self.generated.is_empty()
    }

    fn check_backup(&self) -> Result<()> {
        if self.generated.is_empty()
            || !self
                .words
                .split_whitespace()
                .eq(self.generated.split_whitespace())
        {
            return Err("Backup check failed. Check the words or start again.");
        }
        Ok(())
    }

    pub fn advance(&mut self) -> Result<()> {
        use Mode::*;
        self.mode = match self.mode {
            Create => {
                self.generated = vault::fresh_phrase()?;
                Words
            }
            Words if !self.generated.is_empty() => Check,
            Check => {
                self.check_backup()?;
                CreatePassword
            }
            Phrase => {
                bip39::Mnemonic::parse_in(bip39::Language::English, self.words.as_str())
                    .map_err(|_| "Check the English recovery words and their order.")?;
                Account
            }
            Account => PhrasePassword,
            Key => {
                let key = self.words.trim();
                let mut bytes = Zeroizing::new([0u8; 32]);
                hex::decode_to_slice(key.strip_prefix("0x").unwrap_or(key), &mut *bytes)
                    .map_err(|_| "Enter 64 hexadecimal characters, with or without 0x.")?;
                k256::SecretKey::from_slice(&*bytes)
                    .map_err(|_| "Invalid secp256k1 private key.")?;
                KeyPassword
            }
            _ => return Err("Choose how to start."),
        };
        Ok(())
    }

    pub fn previous(&mut self) {
        // Leaving a new wallet clears the whole setup. No route goes back to
        // the one-time display of generated words.
        let previous = match self.mode {
            Mode::PhrasePassword => Mode::Account,
            Mode::Account => Mode::Phrase,
            Mode::KeyPassword => Mode::Key,
            _ => {
                *self = Self::default();
                return;
            }
        };
        self.mode = previous;
        self.choice = unlock::Choice::Password;
        self.password = Default::default();
        self.repeat = Default::default();
        if previous == Mode::Phrase {
            self.passphrase = Default::default();
            self.index = 0;
        }
    }

    pub(super) fn seal(&self) -> Result<Sealed> {
        let input = self.checked_input()?;
        let binding = (self.choice == unlock::Choice::Pin)
            .then(unlock::new_binding)
            .transpose()?;
        let (wallet, data) = match &binding {
            Some(key) => vault::seal_with_pin(input, &self.password, key)?,
            None => vault::seal(input, &self.password)?,
        };
        Ok(Sealed {
            wallet,
            data,
            binding,
        })
    }

    pub fn checked_input(&self) -> Result<Import<'_>> {
        match self.choice {
            unlock::Choice::Pin => vault::check_pin(&self.password)?,
            unlock::Choice::Password | unlock::Choice::Device => (),
            _ => return Err("Choose a vault protection method."),
        }
        if self.password != self.repeat {
            return Err(if self.choice == unlock::Choice::Pin {
                "Vault PINs differ."
            } else {
                "Vault passwords differ."
            });
        }
        match self.mode {
            Mode::CreatePassword | Mode::PhrasePassword => {
                if self.mode == Mode::CreatePassword {
                    self.check_backup()?;
                }
                Ok(Import::Phrase {
                    words: &self.words,
                    passphrase: &self.passphrase,
                    index: self.index,
                })
            }
            Mode::KeyPassword => Ok(Import::PublicChainKey(&self.words)),
            _ => Err("Finish setup before saving."),
        }
    }
}

fn story(mode: Mode, selected: bool) -> Story {
    use Mode::*;
    const OPEN: &[&str] = &["Vault file", "Unlock"];
    const NEW: &[&str] = &["Prepare", "Back up", "Check", "Protect"];
    const IMPORT: &[&str] = &["Phrase", "Account", "Protect"];
    const EVM: &[&str] = &["Key", "Protect"];
    let (picture, title, lead, sequence, at) = match mode {
        Open if !selected => (
            Picture::Vault,
            "Unlock your vault",
            "One .anonvault file holds the encrypted keys to one account.",
            OPEN,
            0,
        ),
        Open => (
            Picture::Lock,
            "Unlock your vault",
            "Choose how to unlock the selected file.",
            OPEN,
            1,
        ),
        Create => (
            Picture::Vault,
            "Create a new wallet",
            "Have a pen and paper ready for your backup.",
            NEW,
            0,
        ),
        Words => (
            Picture::Paper,
            "Write down 24 words",
            "Copy each row from left to right, starting at 01.",
            NEW,
            1,
        ),
        Check => (
            Picture::Check,
            "Check your backup",
            "Type the words from your paper copy in order, separated by spaces.",
            NEW,
            2,
        ),
        Phrase => (
            Picture::Paper,
            "Import phrase",
            "Restore an account using your existing recovery words.",
            IMPORT,
            0,
        ),
        Account => (
            Picture::Check,
            "Choose your account",
            "Match the settings from your original wallet.",
            IMPORT,
            1,
        ),
        Key => (
            Picture::Vault,
            "Import EVM key",
            "A single EVM key restores a public account only.",
            EVM,
            0,
        ),
        CreatePassword | PhrasePassword | KeyPassword => {
            let steps = match mode {
                CreatePassword => NEW,
                PhrasePassword => IMPORT,
                _ => EVM,
            };
            (
                Picture::Lock,
                "Protect your vault",
                "Choose how to protect this file on your computer.",
                steps,
                steps.len() - 1,
            )
        }
    };
    Story {
        picture,
        title,
        lead,
        sequence,
        at,
    }
}

pub(super) fn show(
    ui: &mut Ui,
    view: f32,
    s: &mut Setup,
    path: Option<&Path>,
    lan: &mut String,
) -> Option<Event> {
    use Mode::*;
    let mut story = story(s.mode, path.is_some());
    if s.saved && s.pending.is_none() {
        story.title = "Your vault is saved";
        story.lead = "Open with your password or retry device setup.";
    }
    if s.pending.is_some() && s.mode != Open {
        return widgets::page(ui, view, story, None, |ui| credentials(ui, s, false));
    }
    let exit = match s.mode {
        Open => None,
        Words | Check | CreatePassword => Some("Discard setup"),
        _ => Some("Back"),
    };
    widgets::page(ui, view, story, exit, |ui| match s.mode {
        Open => unlock(ui, s, path, lan),
        Create => {
            widgets::tip(ui, Icon::Write, "Write down 24 recovery words", "You’ll see them once. They’re the only way to recover your wallet if you lose access to the file.");
            widgets::tip(
                ui,
                Icon::Check,
                "Check your paper copy",
                "You’ll type the words back in the same order.",
            );
            widgets::tip(
                ui,
                Icon::Lock,
                "Save your vault",
                "Choose an unlock method and a private folder.",
            );
            action(ui, Icon::Plus, "Generate recovery phrase", true).then_some(Event::Next)
        }
        Words => {
            ui::notice(ui, Tone::Caution, "Keep this screen private. You’ll see these words only once. The screen clears after 10 minutes without input.");
            widgets::word_grid(ui, &s.generated);
            action(ui, Icon::Check, "Hide words and verify backup", true).then_some(Event::Next)
        }
        Check | Phrase => {
            let check = s.mode == Check;
            let label = if check {
                "Re-enter your 24 words"
            } else {
                "English recovery phrase"
            };
            ui::secret(ui, label, &mut s.words, None);
            let count = s.words.split_whitespace().count();
            widgets::word_count(ui, count, check);
            if !check {
                widgets::tip(
                    ui,
                    Icon::Lock,
                    "Keep your words private",
                    "Use spaces between words. Your recovery phrase stays on this computer.",
                );
            }
            let (cta, ready) = if check {
                ("Check backup", count == 24)
            } else {
                ("Continue", count > 0)
            };
            action(ui, Icon::Arrow, cta, ready).then_some(Event::Next)
        }
        Account => {
            ui::secret(
                ui,
                "Original BIP39 passphrase (if used)",
                &mut s.passphrase,
                None,
            );
            ui::notice(ui, Tone::Caution, "A different passphrase opens a different wallet. Check both addresses after import.");
            ui::label(ui, Role::Label, "Anon account index");
            ui.horizontal(|ui| {
                ui.spacing_mut().interact_size = egui::vec2(96., ui::CONTROL);
                ui.style_mut().override_font_id = Some(Role::Value.font());
                ui.add(egui::DragValue::new(&mut s.index).range(0..=2147483647));
                ui::label(ui, Role::Help, "Use the number from your Anon wallet.");
            });
            action(ui, Icon::Arrow, "Continue", true).then_some(Event::Next)
        }
        Key => {
            let help = "64 hexadecimal characters, with or without 0x.";
            ui::secret(
                ui,
                "32-byte EVM private key",
                &mut s.words,
                Some((Tone::Neutral, help)),
            );
            widgets::tip(
                ui,
                Icon::Key,
                "Public signing only",
                "An EVM key cannot restore a private RAILGUN account.",
            );
            action(ui, Icon::Arrow, "Continue", !s.words.trim().is_empty()).then_some(Event::Next)
        }
        CreatePassword | PhrasePassword | KeyPassword => access::protect(ui, s),
    })
}

/// The same explicit selection and credential checks apply during a live link.
/// Adding a copy is available only for a normal, local unlock.
pub(crate) fn vault_form(
    ui: &mut Ui,
    s: &mut Setup,
    path: Option<&Path>,
    link: bool,
) -> Option<Event> {
    if s.pending.is_some() {
        return credentials(ui, s, link);
    }
    let Some(file) = path else {
        if ui.input(|i| i.events.contains(&egui::Event::WindowFocused(true))) {
            s.vaults = None;
        }
        let list = s
            .vaults
            .get_or_insert_with(|| Box::new(vaults::List::load()));
        return widgets::vault_list(ui, list);
    };
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let offer_copy = !link
        && !s.saved
        && vaults::can_copy(file)
        && matches!(
            s.choice,
            unlock::Choice::Password | unlock::Choice::Pin | unlock::Choice::Device
        );
    if offer_copy && ui::narrow(ui) {
        ui.spacing_mut().item_spacing.y = ui::XS;
    }
    let change = widgets::selected_file(ui, &name, offer_copy.then_some(&mut s.save_copy));
    let event = change
        .then_some(Event::SelectVault(None))
        .or(credentials(ui, s, link));
    if offer_copy && s.save_copy {
        ui::label(
            ui,
            Role::Help,
            "The encrypted copy will appear on this computer. Your original file stays usable.",
        );
    }
    event
}

fn unlock(ui: &mut Ui, s: &mut Setup, path: Option<&Path>, lan: &mut String) -> Option<Event> {
    let mut event = vault_form(ui, s, path, false);
    if s.pending.is_some() {
        return event;
    }
    let setup = if path.is_some() || s.vaults.as_ref().is_some_and(|list| !list.paths.is_empty()) {
        ui::disclosure(ui, "alternate", "Create or import another wallet", |ui| {
            widgets::choices(ui, false)
        })
        .flatten()
    } else {
        widgets::choices(ui, true)
    };
    event = event.or(setup);
    event.or(direct::entry(
        ui,
        lan,
        "For private transactions with an account you’ve already shared.",
    ))
}

/// Display only: the same rules `vault::seal` and `dispatch` apply on save.
fn password_status(s: &Setup) -> (Tone, String) {
    let min = vault::MIN_PASSWORD_CHARS;
    let count = s.password.chars().count();
    if s.password.is_empty() {
        (
            Tone::Neutral,
            format!("At least {min} characters. Longer passwords are harder to guess."),
        )
    } else if count < min {
        (Tone::Neutral, format!("{} more needed.", min - count))
    } else if s.password.trim().is_empty() {
        (Tone::Problem, "Spaces alone are not accepted.".into())
    } else if s.password.len() > 1024 {
        (Tone::Problem, "Too long. Use at most 1024 bytes.".into())
    } else {
        let label = if s.password.bytes().all(|b| b.is_ascii_digit()) {
            "This is a portable password. Choose PIN to require this computer."
        } else {
            "Minimum length met."
        };
        (Tone::Positive, label.into())
    }
}
fn repeat_status(s: &Setup) -> (Tone, &'static str) {
    // Judge the repeat only once it is as long as the password. Until then
    // the line stays empty, so nothing below it moves while typing.
    if s.repeat.is_empty() || s.repeat.len() < s.password.len() {
        (Tone::Neutral, "")
    } else if s.repeat == s.password {
        (Tone::Positive, "Both passwords match.")
    } else {
        (Tone::Problem, "Does not match the password above.")
    }
}
