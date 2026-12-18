#![forbid(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod about;
mod direct;
mod handoff;
mod history;
mod home;
mod local_storage;
mod review_ui;
#[cfg(test)]
mod screens;
mod setup;
mod surface;
mod ui;
mod unlock;
mod updates;
mod updates_ui;
mod vaults;
#[cfg(target_os = "macos")]
mod visibility;
use history::{Outcome as Decision, Record, Route};
use review_ui::Consent;
use setup::{Mode, Setup};
use ui::{theme, Kind, Role, Tone, INK};

use anon_desktop_signer::{
    review, secure,
    vault::{self, Import, Wallet},
    Result, Review, MAX_BYTES,
};
use eframe::egui::{self, Color32 as Color, Ui};
use rfd::FileDialog;
use std::{
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const IDLE: Duration = Duration::from_secs(120);
// Copying 24 words by hand takes longer than the normal idle window.
const BACKUP_IDLE: Duration = Duration::from_secs(600);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

enum Screen {
    Setup(Setup),
    // Load the preview lazily, only if this vault actually reaches Home.
    Ready(Box<Wallet>, Option<history::Recent>),
    History(Box<Wallet>, Box<history::View>),
    Paste(Box<Wallet>, Zeroizing<String>),
    Secure(Box<Wallet>, secure::Pairing, Zeroizing<String>),
    Reply(handoff::Reply),
    Review(Box<Wallet>, Box<Review>, Consent),
    Blocked(&'static str, Option<Box<anon_railgun::display::Section>>),
}
struct App {
    #[cfg(target_os = "macos")]
    visibility: Option<visibility::Watch>,
    screen: Screen,
    route: Route,
    missed_activity: bool,
    about: Option<about::Topic>,
    updates: updates_ui::View,
    reply_key: Option<secure::ReplyKey>,
    link: Option<direct::Link>,
    lan: String,
    path: Option<PathBuf>,
    // Current launch only. Never submit credentials to a different vault
    // silently substituted at the same filename after selection.
    selected_digest: Option<[u8; 32]>,
    // A tab preference for the current selection only, never a credential.
    last_method: unlock::Choice,
    note: Option<(&'static str, Tone)>,
    last: Instant,
    last_wall: u64,
    page: u64,
}
impl Default for App {
    fn default() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            visibility: None,
            about: None,
            updates: updates_ui::View::default(),
            route: Route::File,
            missed_activity: false,
            screen: Screen::Setup(Setup::default()),
            path: None,
            selected_digest: None,
            last_method: unlock::Choice::Password,
            reply_key: None,
            link: None,
            lan: String::new(),
            note: None,
            last: Instant::now(),
            last_wall: now(),
            page: 0,
        }
    }
}
enum Event {
    History,
    SaveActivity(u64),
    Recent(usize),
    About,
    Topic(about::Topic),
    Updates(updates_ui::Action),
    Mode(Mode),
    Choice(unlock::Choice),
    Next,
    Previous,
    PickVault,
    SelectVault(Option<PathBuf>),
    Open,
    Create,
    Secure,
    Link(std::net::Ipv4Addr),
    LoadRequest,
    Paste,
    ReadText,
    Back,
    Copied,
    CopiedCode,
    SaveReply,
    Done,
    Approve,
    Reject,
    Lock,
}

impl App {
    fn record(&mut self, record: Record) {
        // A disk problem must never turn an approval into a retry or suppress
        // a rejection. Keep a visible warning until Activity is opened.
        if record.save().is_err() {
            self.missed_activity = true;
        }
    }

    fn load_request(&mut self, bytes: &[u8], clock: u64) {
        self.read_request(bytes, clock, Route::File);
    }

    fn read_request(&mut self, bytes: &[u8], clock: u64, route: Route) {
        if matches!(self.screen, Screen::Secure(..)) {
            self.route = Route::Secure;
            if let Screen::Secure(w, pairing, _) =
                std::mem::replace(&mut self.screen, Screen::Setup(Setup::default()))
            {
                self.screen = match pairing.open(&w, bytes, clock) {
                    Ok((r, key)) => {
                        self.reply_key = Some(key);
                        Screen::Review(w, Box::new(r), Consent::default())
                    }
                    Err(reason) => {
                        let record = Record::blocked(&w, self.route, clock);
                        drop(w);
                        self.record(record);
                        Screen::Blocked(reason, None)
                    }
                };
            }
            return;
        }
        if let Screen::Ready(w, _) =
            std::mem::replace(&mut self.screen, Screen::Setup(Setup::default()))
        {
            self.route = route;
            self.screen = match review(&w, bytes, clock) {
                Ok(r) => Screen::Review(w, Box::new(r), Consent::default()),
                Err(reason) => {
                    let record = Record::blocked(&w, self.route, clock);
                    drop(w);
                    self.record(record);
                    Screen::Blocked(
                        reason,
                        anon_desktop_signer::rejected_call(bytes, clock).map(Box::new),
                    )
                }
            };
        }
    }
    fn lock(&mut self, msg: &'static str) {
        self.link = None;
        self.clear_vault(msg);
    }
    fn locked_screen(&self) -> Screen {
        Screen::Setup(Setup {
            choice: self.last_method,
            ..Default::default()
        })
    }
    fn clear_vault(&mut self, msg: &'static str) {
        self.end_review(msg, Decision::Cancelled);
    }
    fn end_review(&mut self, msg: &'static str, outcome: Decision) {
        let record = match &self.screen {
            Screen::Review(w, r, _) => Some(Record::review(w, r, self.route, outcome, now())),
            _ => None,
        };
        let msg = if matches!(&self.screen,Screen::Setup(s) if s.saved) {
            "Vault saved and locked. Use your password to unlock it."
        } else {
            msg
        };
        self.about = None;
        self.updates.close();
        self.screen = self.locked_screen();
        self.reply_key = None;
        self.lan.clear();
        self.note = Some((msg, Tone::Neutral));
        self.page += 1;
        if let Some(record) = record {
            self.record(record);
        }
    }

    /// One path for all three transports, after consent and any file dialog.
    /// Only a successfully created reply counts as an approval.
    fn approve_with<T>(
        &mut self,
        approve: impl FnOnce(&mut Self, Review, &Wallet, u64) -> Result<(T, Option<String>)>,
    ) -> Result<T> {
        let Screen::Review(w, r, _) =
            std::mem::replace(&mut self.screen, Screen::Setup(Setup::default()))
        else {
            return Err("Review every item first.");
        };
        let clock = now();
        let failure = if clock >= r.expires_at() {
            Decision::Expired
        } else {
            Decision::Failed
        };
        let record = Record::review(&w, &r, self.route, failure, clock);
        let result = approve(self, *r, &w, clock);
        drop(w);
        match result {
            Ok((reply, hash)) => {
                self.record(record.approved(hash));
                Ok(reply)
            }
            Err(reason) => {
                self.record(record);
                Err(reason)
            }
        }
    }
    fn idle_limit(&self) -> Duration {
        match &self.screen {
            Screen::Setup(s) if s.mode == Mode::Words => BACKUP_IDLE,
            _ => IDLE,
        }
    }
    fn idle(&self) -> bool {
        // A modal file dialog can run a nested AppKit loop between frames.
        #[cfg(target_os = "macos")]
        if self
            .visibility
            .as_ref()
            .is_some_and(visibility::Watch::interrupted)
        {
            return true;
        }
        let limit = self.idle_limit();
        self.last.elapsed() >= limit || now().abs_diff(self.last_wall) >= limit.as_secs()
    }
    fn touch(&mut self) {
        self.last = Instant::now();
        self.last_wall = now();
    }
    fn can_show_about(&self) -> bool {
        !self.pending_auth()
            && self.link.is_none()
            && matches!(
                &self.screen,
                Screen::Ready(..)
                    | Screen::Setup(Setup {
                        mode: Mode::Open,
                        ..
                    })
            )
    }

    fn dispatch(&mut self, event: Event) -> Result<()> {
        // Stop and reap a scheduled update check before accepting a vault,
        // starting setup or leaving the initial locked screen for any reason.
        if !matches!(event, Event::Lock | Event::Updates(_)) {
            if self.updates.open {
                return Err("Close Updates first.");
            }
            self.updates.cancel()?;
        }
        if self.pending_auth() && !matches!(event, Event::Lock) {
            return Err("Finish authentication or cancel first.");
        }
        if matches!(self.screen, Screen::History(..))
            && !matches!(event, Event::Back | Event::Lock | Event::SaveActivity(_))
        {
            return Err("Close Activity first.");
        }
        // About is a reading view, never an alternate wallet state. Keep the
        // vault under the ordinary idle, minimize and lock rules while reading.
        if self.about.is_some()
            && !matches!(
                event,
                Event::About | Event::Topic(_) | Event::Lock | Event::Updates(_)
            )
        {
            return Err("Close About first.");
        }
        if !matches!(event, Event::SaveActivity(_) | Event::Updates(_)) {
            self.page += 1;
        }
        if !matches!(event, Event::About | Event::Topic(_) | Event::Updates(_)) {
            self.note = None;
        }
        match event {
            Event::Updates(action) => return self.update_action(action),
            Event::SaveActivity(clock) => return self.save_activity(clock),
            Event::History | Event::Recent(_) => {
                if self.link.is_some() || !matches!(self.screen, Screen::Ready(..)) {
                    return Err("Open Activity from an unlocked vault.");
                }
                if let Screen::Ready(w, recent) =
                    std::mem::replace(&mut self.screen, Screen::Setup(Setup::default()))
                {
                    let selection = match event {
                        Event::Recent(slot) => recent.as_ref().map(|preview| (preview, slot)),
                        _ => None,
                    };
                    let activity = history::open(&w, selection);
                    self.screen = Screen::History(w, activity);
                    self.missed_activity = false;
                }
            }
            Event::Back if matches!(self.screen, Screen::History(..)) => {
                if let Screen::History(w, _) =
                    std::mem::replace(&mut self.screen, Screen::Setup(Setup::default()))
                {
                    self.screen = Screen::Ready(w, None);
                }
            }
            Event::About => {
                if !self.can_show_about() {
                    return Err("About is unavailable during this step.");
                }
                if self.about.take().is_none() {
                    if let Screen::Setup(s) = &mut self.screen {
                        s.choose(s.choice)?;
                    }
                    if let Screen::Ready(_, recent) = &mut self.screen {
                        *recent = None;
                    }
                    self.about = Some(about::Topic::Overview);
                }
            }
            Event::Topic(topic) => {
                if self.about.is_none() || !self.can_show_about() {
                    return Err("Open About first.");
                }
                self.about = Some(topic);
            }
            Event::Lock if self.link.is_some() => self.lock("Link ended. Vault locked."),
            Event::Lock => self.lock("Locked. Pending requests and key material were dropped."),
            Event::Mode(mode) => {
                if !matches!(mode, Mode::Open | Mode::Create | Mode::Phrase | Mode::Key) {
                    return Err("Choose how to start.");
                }
                self.screen = Screen::Setup(Setup {
                    mode,
                    ..Default::default()
                });
            }
            Event::Next | Event::Previous => {
                if let Screen::Setup(s) = &mut self.screen {
                    if matches!(event, Event::Next) {
                        s.advance()?;
                    } else {
                        s.previous();
                    }
                }
            }
            Event::PickVault => {
                if !matches!(&self.screen, Screen::Setup(s) if s.mode == Mode::Open) {
                    return Err("Choose a vault from Unlock.");
                }
                if let Some(p) = FileDialog::new()
                    .add_filter("Anon vault", &["anonvault"])
                    .pick_file()
                {
                    if self.idle() {
                        self.lock("Session timed out.");
                        return Ok(());
                    }
                    self.choose_vault(Some(p))?;
                }
            }
            Event::SelectVault(path) => self.choose_vault(path)?,
            Event::Choice(choice) => {
                if self.link.is_some()
                    && matches!(
                        choice,
                        unlock::Choice::Enroll | unlock::Choice::Remove | unlock::Choice::PinCopy
                    )
                {
                    return Err("End the link before changing unlock options.");
                }
                if let Screen::Setup(s) = &mut self.screen {
                    s.choose(choice)?;
                }
            }
            Event::Open => self.open_vault()?,
            Event::Create => {
                if let Screen::Setup(s) = &mut self.screen {
                    let device = s.choice == unlock::Choice::Device;
                    if device && !unlock::SUPPORTED {
                        return Err(unlock::UNAVAILABLE);
                    }
                    let setup::Sealed {
                        wallet,
                        data: encrypted,
                        binding,
                    } = s.seal()?;
                    if let Some(path) = vaults::save_dialog("wallet")? {
                        if self.idle() {
                            self.lock("Session timed out.");
                            return Ok(());
                        }
                        if let Some(binding) = binding {
                            return self.stage_pin(
                                path,
                                encrypted,
                                Some(Box::new(wallet)),
                                binding,
                            );
                        }
                        vault::write_new(&path, &encrypted)?;
                        self.set_vault(path, &encrypted);
                        if device {
                            drop(wallet);
                            return self.enroll_saved(&encrypted);
                        }
                        let message = if wallet.private_address().is_some() {
                            "Vault saved. Check both addresses."
                        } else {
                            "Vault saved. Check the public address."
                        };
                        self.screen = Screen::Ready(Box::new(wallet), None);
                        self.note = Some((message, Tone::Positive));
                    }
                }
            }
            Event::Link(host) => {
                if self.link.is_some()
                    || !matches!(
                        &self.screen,
                        Screen::Setup(Setup {
                            mode: Mode::Open,
                            ..
                        }) | Screen::Ready(..)
                    )
                {
                    return Err("Close the current request first.");
                }
                let link = direct::Link::start(host, now())?;
                if matches!(self.screen, Screen::Setup(..)) {
                    self.screen = self.locked_screen();
                }
                if let Screen::Ready(_, recent) = &mut self.screen {
                    *recent = None;
                }
                self.link = Some(link);
                self.lan.clear();
            }
            Event::Secure => {
                if let Screen::Ready(w, _) =
                    std::mem::replace(&mut self.screen, Screen::Setup(Setup::default()))
                {
                    self.screen = Screen::Secure(
                        w,
                        secure::Pairing::new(now())?,
                        Zeroizing::new(String::new()),
                    );
                }
            }
            Event::Paste => {
                if let Screen::Ready(w, _) =
                    std::mem::replace(&mut self.screen, Screen::Setup(Setup::default()))
                {
                    self.screen = Screen::Paste(w, Zeroizing::new(String::new()));
                }
            }
            Event::ReadText | Event::Back => {
                if let Screen::Secure(_, _, text) = &mut self.screen {
                    let input = std::mem::take(text);
                    if matches!(event, Event::ReadText) {
                        self.load_request(input.as_bytes(), now());
                    } else {
                        self.lock("Transfer cancelled. Code cleared.");
                    }
                    return Ok(());
                }
                if let Screen::Paste(w, text) =
                    std::mem::replace(&mut self.screen, Screen::Setup(Setup::default()))
                {
                    self.screen = Screen::Ready(w, None);
                    if matches!(event, Event::ReadText) {
                        let input = text.trim();
                        if text.len() > MAX_BYTES {
                            self.lock("Request exceeds 192 KiB.");
                        } else {
                            self.read_request(input.as_bytes(), now(), Route::Paste);
                        }
                    }
                }
            }
            Event::Copied => {
                self.note = Some((
                    "Reply copied. Clear your clipboard after pasting.",
                    Tone::Positive,
                ))
            }
            Event::CopiedCode => {
                self.note = Some((
                    "Code copied. Clear your clipboard after pasting.",
                    Tone::Positive,
                ))
            }
            Event::Done => self.lock("Reply cleared."),
            Event::SaveReply => {
                if let Some(path) = FileDialog::new()
                    .set_file_name("approved.anonreply")
                    .save_file()
                {
                    if let Screen::Reply(reply) = &self.screen {
                        if self.idle() || now() >= reply.until {
                            self.lock("Session timed out.");
                        } else {
                            vault::write_new(&path, &reply.bytes)?;
                            if reply.addresses.is_some() {
                                self.note = Some((
                                    "Reply saved. Check the addresses before connecting.",
                                    Tone::Positive,
                                ));
                            } else {
                                self.lock("Reply saved. Return it to the requesting wallet.");
                            }
                        }
                    }
                }
            }
            Event::LoadRequest => {
                if let Some(path) = FileDialog::new()
                    .add_filter("Wallet request", &["anonrequest", "json"])
                    .pick_file()
                {
                    if self.idle() {
                        self.lock("Session timed out.");
                        return Ok(());
                    }
                    match vault::read_file(
                        &path,
                        if matches!(self.screen, Screen::Secure(..)) {
                            secure::MAX_TEXT
                        } else {
                            MAX_BYTES
                        },
                    ) {
                        Ok(bytes) => self.load_request(&bytes, now()),
                        Err(reason) => self.screen = Screen::Blocked(reason, None),
                    }
                }
            }
            Event::Reject => {
                if let Some(link) = &mut self.link {
                    link.reject();
                }
                self.end_review("Rejected. No reply was created.", Decision::Rejected);
            }
            Event::Approve => {
                let Screen::Review(_, r, consent) = &mut self.screen else {
                    return Err("Review every item first.");
                };
                if !consent.checked || !consent.complete || !consent.ready(r) {
                    return Err("Compare the request fingerprint and hold to approve.");
                }
                *consent = Consent::default();
                if self.link.is_some() {
                    if self.idle() {
                        self.lock("Session timed out.");
                        return Ok(());
                    }
                    if let Err(e) = self.approve_with(|app, r, w, clock| {
                        app.link
                            .as_mut()
                            .expect("direct connection")
                            .approve(r, w, clock)
                            .map(|()| ((), None))
                    }) {
                        self.lock("Direct approval failed. Vault locked.");
                        return Err(e);
                    }
                    return Ok(());
                }
                let until = r.expires_at();
                let label = if self.reply_key.is_some() {
                    // Always a sealed reply here, never the plain file path below.
                    Some(r.protected_reply_label().unwrap_or("Encrypted approval"))
                } else {
                    r.transfer_reply_label()
                };
                if let Some(label) = label {
                    if self.idle() {
                        self.lock("Session timed out.");
                        return Ok(());
                    }
                    let reply =
                        self.approve_with(|app, r, w, clock| match app.reply_key.take() {
                            Some(key) => key.approve(r, w, clock).map(|reply| (reply, None)),
                            None => r.approve_with_hash(w, clock),
                        })?;
                    self.screen = Screen::Reply(handoff::Reply::new(reply, until, label));
                    return Ok(());
                }
                let Some(path) = FileDialog::new()
                    .set_file_name("approved.anonreply")
                    .save_file()
                else {
                    return Ok(());
                };
                if self.idle() {
                    self.lock("Session timed out.");
                    return Ok(());
                }
                let reply = self.approve_with(|_, r, w, clock| r.approve_with_hash(w, clock))?;
                vault::write_new(&path, &reply)?;
                self.lock("Reply saved and vault locked. Return the file to the requesting app.");
            }
        }
        Ok(())
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.draw(ctx)
    }
}
struct Deadline {
    seconds: u64,
    label: Option<&'static str>,
    tip: &'static str,
}
impl App {
    fn draw(&mut self, ctx: &egui::Context) {
        self.draw_at(ctx, now());
    }
    /// The earliest running deadline for the top bar, and what happens at zero.
    fn deadline(&self, clock: u64) -> Option<Deadline> {
        let link = self.link.as_ref().map(|link| {
            // Fixed in test renders, like the link page's own clock.
            #[cfg(test)]
            if clock == screens::CLOCK {
                return 540;
            }
            link.seconds_left(clock)
        });
        Some(match &self.screen {
            Screen::Review(_, r, _) => {
                let mut seconds = r.expires_at().saturating_sub(clock);
                if let Some(key) = &self.reply_key {
                    seconds = seconds.min(key.seconds_left(clock));
                }
                let seconds = seconds.min(link.unwrap_or(u64::MAX));
                Deadline {
                    seconds,
                    label: None,
                    tip: "At zero the request is dropped and the vault locks.",
                }
            }
            Screen::Reply(reply) => Deadline {
                seconds: reply.until.saturating_sub(clock),
                label: Some("Reply"),
                tip: "At zero the reply is cleared.",
            },
            Screen::Secure(_, key, _) => {
                let seconds = key.seconds_left(clock);
                #[cfg(test)]
                let seconds = if clock == screens::CLOCK {
                    120
                } else {
                    seconds
                };
                Deadline {
                    seconds,
                    label: Some("Code"),
                    tip: "At zero the code stops working and the vault locks.",
                }
            }
            _ => {
                let left = link?;
                match self.link.as_ref()?.collection_deadline() {
                    Some(until) if until.saturating_sub(clock) < left => Deadline {
                        seconds: until.saturating_sub(clock),
                        label: Some("Reply"),
                        tip: "At zero the signature is no longer available for collection.",
                    },
                    _ => Deadline {
                        seconds: left,
                        label: Some("Link"),
                        tip: "At zero the link ends and the vault locks.",
                    },
                }
            }
        })
    }
    /// What can reach the signer and what locks it, for the footer.
    fn footer(&self, locked: bool) -> String {
        if self.updates.checking() {
            return "Vault locked · Checking downloads.anon.inc · Esc stops the check".into();
        }
        let minutes = self.idle_limit().as_secs() / 60;
        match &self.link {
            Some(link) => format!(
                "{} · Esc, minimizing or {minutes} min without input here ends the link",
                link.address()
            ),
            None if locked => format!(
                "Vault locked · No live link · Esc or {minutes} min without input clears this screen"
            ),
            None => format!(
                "No live link · Esc locks the vault · Locks after {minutes} min without input"
            ),
        }
    }
    fn content(&mut self, ui: &mut Ui, clock: u64, view: f32) -> Option<Event> {
        ui.push_id(self.page, |ui| {
            ui.set_width(ui.available_width());
            if self.updates.open {
                return self.updates.show(ui);
            }
            if let Some(topic) = self.about {
                return about::show(ui, view, topic, matches!(self.screen, Screen::Setup(_)));
            }
            match &mut self.screen {
                screen @ (Screen::Setup(_) | Screen::Ready(..)) if self.link.is_some() => self
                    .link
                    .as_ref()
                    .expect("active link")
                    .waiting(ui, screen, self.path.as_deref(), clock),
                Screen::Setup(s) => setup::show(ui, view, s, self.path.as_deref(), &mut self.lan),
                Screen::History(w, view_state) => view_state.show(ui, clock, w),
                Screen::Ready(w, recent) => {
                    // A second window may have paused, cleared or extended Activity.
                    if ui.input(|input| input.events.contains(&egui::Event::WindowFocused(true))) {
                        *recent = None;
                    }
                    home::show(
                        ui,
                        view,
                        w,
                        self.path.as_deref(),
                        &mut self.lan,
                        recent.get_or_insert_with(|| history::Recent::load(w)),
                    )
                }
                Screen::Secure(_, key, text) => {
                    // Never capture a usable secret in the test screenshot gallery.
                    #[cfg(test)]
                    if clock == screens::CLOCK {
                        let example = format!("anon-pair-v1:{}", "x".repeat(64));
                        return handoff::receive(ui, &example, text);
                    }
                    handoff::receive(ui, &key.code(), text)
                }
                Screen::Paste(_, text) => handoff::paste(ui, text),
                Screen::Reply(reply) => handoff::approved(ui, reply, clock),
                Screen::Review(_, r, c) => review_ui::payment(ui, r, c),
                Screen::Blocked(why, facts) => review_ui::blocked(ui, why, facts.as_deref()),
            }
        })
        .inner
    }
    fn draw_at(&mut self, ctx: &egui::Context, clock: u64) {
        ctx.request_repaint_after(Duration::from_secs(1));
        let hidden =
            ctx.input(|i| i.viewport().minimized == Some(true) || i.viewport().close_requested());
        #[cfg(target_os = "macos")]
        let hidden = hidden
            || self
                .visibility
                .as_ref()
                .is_some_and(visibility::Watch::take);
        if hidden {
            self.updates.pause_timer();
            // Clear typed credentials and recovery words as well as active sessions.
            // Never process a pending worker, picker or input from a hidden frame.
            if self.link.is_some() {
                self.lock("Direct connection closed. Vault locked.");
            } else if !matches!(&self.screen, Screen::Setup(s) if s.is_blank())
                || self.about.is_some()
                || self.updates.open
                || self.updates.checking()
            {
                self.lock("Locked when the window was hidden.");
            }
            return;
        }
        if self.idle() {
            self.lock(if self.link.is_some() {
                "Link ended and vault locked after 2 minutes without input here."
            } else {
                "Locked after inactivity."
            });
            self.touch();
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.lock(if self.link.is_some() {
                "Link ended. Vault locked."
            } else {
                "Locked."
            });
        }
        if self.link.is_some() {
            self.poll_link(clock);
            ctx.request_repaint_after(Duration::from_millis(50));
        }
        self.poll_updates(ctx);
        if matches!(&self.screen, Screen::Secure(_, key, _) if key.expired(clock))
            || self.reply_key.as_ref().is_some_and(|k| k.expired(clock))
        {
            self.end_review(
                "Secure transfer expired. Use a new code.",
                Decision::Expired,
            );
        }
        if matches!(&self.screen,Screen::Reply(r) if clock>=r.until) {
            self.lock("Review window closed. Reply cleared.");
        }
        if matches!(&self.screen, Screen::Review(_, r, _) if clock >= r.expires_at()) {
            self.link = None;
            self.end_review("Request expired. No reply was created.", Decision::Expired);
        }
        if self.pending_auth() {
            ctx.request_repaint_after(Duration::from_millis(100));
            if let Err(reason) = self.poll_auth() {
                self.note = Some((reason, Tone::Problem));
            }
        }
        if ctx.input(|i| {
            i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::Key { .. }
                        | egui::Event::PointerButton { .. }
                        | egui::Event::MouseWheel { .. }
                        | egui::Event::Text(_)
                )
            })
        }) {
            self.touch();
        }
        let locked = matches!(
            self.screen,
            Screen::Setup(_) | Screen::Blocked(..) | Screen::Reply(_)
        );
        let paper = surface::PAPER;
        let navigation = if self.updates.open {
            Some(("Back", Event::Updates(updates_ui::Action::Back)))
        } else if matches!(self.screen, Screen::History(..)) {
            Some(("Back", Event::Back))
        } else {
            self.can_show_about().then_some((
                if self.about.is_some() {
                    "Back"
                } else {
                    "About"
                },
                Event::About,
            ))
        };
        let gutter = ui::gutter(ctx);
        let deadline = self.deadline(clock);
        let mut event = egui::TopBottomPanel::top("header")
            .exact_height(ui::BAR)
            .frame(
                egui::Frame::new()
                    .fill(paper)
                    .inner_margin(egui::vec2(gutter, 0.)),
            )
            .show(ctx, |ui| {
                review_ui::header(
                    ui,
                    locked,
                    self.link.is_some(),
                    deadline,
                    navigation,
                    &self.updates,
                )
            })
            .inner;
        let footer = self.footer(locked);
        egui::TopBottomPanel::bottom("footer")
            .frame(
                egui::Frame::new()
                    .fill(paper)
                    .inner_margin(egui::vec2(gutter, 9.)),
            )
            .show(ctx, |ui| {
                if self.missed_activity {
                    ui::notice(
                        ui,
                        Tone::Caution,
                        "A decision couldn’t be saved. Check Activity after unlock.",
                    );
                }
                ui.vertical_centered(|ui| ui::label(ui, Role::Caption, &footer));
            });
        ui::set_message(
            ctx,
            if self.about.is_some() || self.updates.open {
                None
            } else {
                self.note
            },
        );
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(paper))
            .show(ctx, |ui| {
                let view = ui.available_height();
                let scroll = egui::ScrollArea::vertical()
                    .id_salt(self.page)
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.content(ui, clock, view));
                event = event.take().or(scroll.inner);
                #[cfg(test)]
                {
                    let size = scroll.content_size;
                    ctx.data_mut(|d| {
                        d.insert_temp(egui::Id::new("screen-size"), (size, scroll.inner_rect))
                    });
                }
            });
        if let Some(event) = event {
            if let Err(e) = self.dispatch(event) {
                self.note = Some((e, Tone::Problem));
            }
        }
        self.poll_activity_save(ctx);
    }
}
fn main() -> eframe::Result<()> {
    updates::helper();
    #[cfg(target_os = "macos")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--check-touch-id")) {
        if std::env::args_os().len() != 2 {
            eprintln!("Use --check-touch-id without other arguments.");
            std::process::exit(1);
        }
        match unlock::check_package() {
            #[cfg(feature = "local-touch-id")]
            Ok(status) => println!("Touch ID helper verified. {status}"),
            #[cfg(not(feature = "local-touch-id"))]
            Ok(status) => println!("{status}"),
            Err(reason) => {
                eprintln!("{reason}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!(
                    "../assets/icon/AnonDesktopSigner.png"
                ))
                .expect("bundled Desktop Signer icon"),
            )
            .with_inner_size([680., 780.])
            .with_min_inner_size([440., 500.])
            .with_drag_and_drop(false),
        ..Default::default()
    };
    eframe::run_native(
        if cfg!(all(target_os = "macos", feature = "local-touch-id")) {
            "Anon Desktop Signer · Touch ID test"
        } else {
            "Anon Desktop Signer"
        },
        options,
        Box::new(|cc| {
            theme(&cc.egui_ctx);
            // Keep the phrase, codes and reviews out of screenshots, recordings and
            // screen sharing where the system allows it (macOS and Windows).
            cc.egui_ctx
                .send_viewport_cmd(egui::ViewportCommand::ContentProtected(true));
            Ok(Box::new(App {
                updates: updates_ui::View::startup(),
                #[cfg(target_os = "macos")]
                visibility: Some(visibility::Watch::new(&cc.egui_ctx)),
                ..Default::default()
            }))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reviewing() -> App {
        let (w, _) = vault::seal(
            Import::PublicChainKey(&hex::encode([4u8; 32])),
            "test vault passphrase",
        )
        .unwrap();
        let data = serde_json::to_vec(&serde_json::json!({"version":1,"id":"07".repeat(16),
            "expiresAt":now()+60,"client":"web","method":"anon_requestAccount","params":[{}]}))
        .unwrap();
        let req = review(&w, &data, now()).unwrap();
        App {
            screen: Screen::Review(Box::new(w), Box::new(req), Consent::default()),
            ..Default::default()
        }
    }
    fn render(app: &mut App) {
        let ctx = egui::Context::default();
        theme(&ctx);
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(440., 500.),
                )),
                ..Default::default()
            },
            |ctx| app.draw(ctx),
        );
        assert!(!out.shapes.is_empty());
    }
    #[test]
    fn reject_and_idle_discard_reviews() {
        let mut app = reviewing();
        render(&mut app);
        assert!(app.dispatch(Event::Approve).is_err());
        app.dispatch(Event::Reject).unwrap();
        assert!(matches!(app.screen, Screen::Setup(_)));
        let mut app = reviewing();
        app.last = Instant::now() - IDLE;
        render(&mut app);
        assert!(matches!(app.screen, Screen::Setup(_)));
    }
    #[test]
    fn new_wallet_requires_backup_before_save() {
        let mut app = App::default();
        render(&mut app);
        app.dispatch(Event::Mode(Mode::Create)).unwrap();
        app.dispatch(Event::Next).unwrap();
        render(&mut app);
        assert!(app.dispatch(Event::Create).is_err());
        app.dispatch(Event::Lock).unwrap();
        let Screen::Setup(s) = app.screen else {
            panic!()
        };
        assert!(s.generated.is_empty() && s.words.is_empty());
    }
}
