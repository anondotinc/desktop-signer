//! Offline vault unlock. Selecting a tab never reads a credential. The only
//! persistent opt-in is bound to the complete encrypted vault, never a path.
mod pin;
use super::*;
use sha2::{Digest, Sha256};
use std::sync::{
    mpsc::{self, Receiver, TryRecvError},
    Arc,
};

#[cfg(all(target_os = "macos", feature = "local-touch-id"))]
#[path = "unlock/enclave.rs"]
mod native;
#[cfg(all(target_os = "macos", not(feature = "local-touch-id")))]
#[path = "unlock/macos.rs"]
mod native;
#[cfg(target_os = "windows")]
#[path = "unlock/windows.rs"]
mod native;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod native {
    use super::*;
    const NO: &str = "Device unlock is unavailable here. Use your vault password or PIN.";
    pub(super) struct Registration;
    pub(super) fn prepare(_: &str) -> Result<Registration> {
        Err(NO)
    }
    pub(super) fn enroll(_: Registration, _: &[u8; 32]) -> Result<()> {
        Err(NO)
    }
    pub(super) fn retrieve(_: &str) -> Result<Zeroizing<[u8; 32]>> {
        Err(NO)
    }
    pub(super) fn remove(_: &str) -> Result<()> {
        Err(NO)
    }
}

#[cfg(target_os = "macos")]
pub(super) use native::check_package;

pub(super) const SUPPORTED: bool = cfg!(any(
    target_os = "windows",
    all(
        target_os = "macos",
        any(feature = "provisioned-macos", feature = "local-touch-id")
    )
));
pub(super) const UNAVAILABLE: &str = if cfg!(target_os = "macos") {
    "This Mac build supports Password and PIN. For Touch ID, use the notarized Mac release of Desktop Signer."
} else {
    "Device unlock is unavailable on this platform. Choose Password or PIN."
};
pub(super) const DEVICE: &str = if cfg!(all(target_os = "macos", feature = "local-touch-id")) {
    "Touch ID"
} else if cfg!(target_os = "macos") {
    "Mac authentication"
} else if cfg!(target_os = "windows") {
    "Windows Hello"
} else {
    "Device authentication"
};

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) enum Choice {
    #[default]
    Password,
    Pin,
    Device,
    PinCopy,
    Enroll,
    Remove,
}

pub(super) fn file_method(data: &[u8]) -> Choice {
    if vault::device_bound(data) {
        Choice::Pin
    } else {
        Choice::Password
    }
}

pub(super) type FileKey = Zeroizing<[u8; 32]>;

pub(super) fn new_binding() -> Result<FileKey> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *key).map_err(|_| "System randomness unavailable.")?;
    Ok(key)
}

struct SavePin {
    path: PathBuf,
    data: Vec<u8>,
    wallet: Option<Box<Wallet>>,
}
enum Response {
    Pin(pin::Attempt),
    Registered(pin::Registration),
    Key(FileKey),
    Prepared(native::Registration),
    Removed,
}

pub(super) struct Pending {
    id: String,
    key: Option<FileKey>,
    answer: Receiver<Result<Response>>,
    started: Instant,
    save: Option<Box<SavePin>>,
    submitted_pin: Option<Arc<Zeroizing<String>>>,
    // The helper may run only while this foreground request is alive.
    #[cfg(all(target_os = "macos", feature = "local-touch-id"))]
    prompt: Option<mpsc::Sender<()>>,
}

fn id(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

impl Pending {
    pub(super) fn checking_pin(&self) -> bool {
        self.submitted_pin.is_some()
    }

    pub(super) fn is_registration(&self) -> bool {
        self.save.is_some()
    }

    fn spawn(
        digest: String,
        key: Option<FileKey>,
        work: impl FnOnce(&str) -> Result<Response> + Send + 'static,
    ) -> Result<Box<Self>> {
        let name = digest.clone();
        let (send, answer) = mpsc::channel();
        std::thread::Builder::new()
            .name("vault-auth".into())
            .spawn(move || {
                let _ = send.send(work(&name));
            })
            .map_err(|_| "Unable to start local authentication.")?;
        Ok(Box::new(Self {
            id: digest,
            key,
            answer,
            started: Instant::now(),
            save: None,
            submitted_pin: None,
            #[cfg(all(target_os = "macos", feature = "local-touch-id"))]
            prompt: None,
        }))
    }

    #[cfg(all(target_os = "macos", feature = "local-touch-id"))]
    fn start(operation: Choice, data: &[u8], key: Option<FileKey>) -> Result<Box<Self>> {
        let (prompt, active) = mpsc::channel();
        let mut job = Self::spawn(id(data), key, move |name| match operation {
            Choice::Device => native::retrieve(name, &active).map(Response::Key),
            Choice::Enroll => native::prepare(name, &active).map(Response::Prepared),
            Choice::Remove => native::remove(name).map(|_| Response::Removed),
            _ => Err("Choose a device operation."),
        })?;
        job.prompt = Some(prompt);
        Ok(job)
    }

    #[cfg(not(all(target_os = "macos", feature = "local-touch-id")))]
    fn start(operation: Choice, data: &[u8], key: Option<FileKey>) -> Result<Box<Self>> {
        // The native device worker never receives an enrollment key.
        Self::spawn(id(data), key, move |name| match operation {
            Choice::Device => native::retrieve(name).map(Response::Key),
            Choice::Enroll => native::prepare(name).map(Response::Prepared),
            Choice::Remove => native::remove(name).map(|_| Response::Removed),
            _ => Err("Choose a device operation."),
        })
    }

    fn pin(data: Zeroizing<Vec<u8>>, pin: Zeroizing<String>) -> Result<Box<Self>> {
        vault::check_pin(&pin)?;
        let input = Arc::new(pin);
        let weak = Arc::downgrade(&input);
        let mut pending = Self::spawn(id(&data), None, move |_| {
            pin::attempt(&data, weak).map(Response::Pin)
        })?;
        pending.submitted_pin = Some(input);
        Ok(pending)
    }

    fn register(save: SavePin, binding: FileKey) -> Result<Box<Self>> {
        let mut pending = Self::spawn(id(&save.data), None, move |digest| {
            pin::Registration::prepare(digest, binding).map(Response::Registered)
        })?;
        pending.save = Some(Box::new(save));
        Ok(pending)
    }

    fn finish(self, response: Response, data: &[u8]) -> Result<Option<Wallet>> {
        if self.id != id(data) || self.started.elapsed() >= IDLE {
            return Err("Vault changed or authentication expired. Try again.");
        }
        match response {
            Response::Key(key) => vault::unlock_with_key(data, &key)
                .map(Some)
                .map_err(|_| "Device unlock failed. Use the vault password or PIN."),
            Response::Prepared(registration) => {
                let key = self.key.ok_or("Confirm the vault password or PIN first.")?;
                native::enroll(registration, &key)?;
                Ok(None)
            }
            _ => Err("Unexpected credential response."),
        }
    }
}

impl Setup {
    pub(super) fn choose(&mut self, choice: Choice) -> Result<()> {
        let allowed = match self.mode {
            Mode::Open => true,
            Mode::CreatePassword | Mode::PhrasePassword | Mode::KeyPassword => {
                matches!(choice, Choice::Password | Choice::Pin | Choice::Device)
            }
            _ => false,
        };
        if !allowed {
            return Err("Choose a vault first.");
        }
        self.password = Default::default();
        self.repeat = Default::default();
        self.current = Default::default();
        self.pending = None;
        self.saved = false;
        if matches!(choice, Choice::PinCopy | Choice::Enroll | Choice::Remove) {
            self.save_copy = false;
        }
        self.choice = choice;
        Ok(())
    }
}

impl App {
    pub(super) fn pending_auth(&self) -> bool {
        matches!(&self.screen, Screen::Setup(s) if s.pending.is_some())
    }

    pub(super) fn open_vault(&mut self) -> Result<()> {
        if let Screen::Setup(s) = &mut self.screen {
            if !SUPPORTED && matches!(s.choice, Choice::Device | Choice::Enroll | Choice::Remove) {
                s.choose(Choice::Device)?;
                return Err(UNAVAILABLE);
            }
        }
        self.open_with_pin(Pending::pin)
    }

    fn open_with_pin(
        &mut self,
        submit: impl FnOnce(Zeroizing<Vec<u8>>, Zeroizing<String>) -> Result<Box<Pending>>,
    ) -> Result<()> {
        let Screen::Setup(s) = &mut self.screen else {
            return Err("Choose a vault first.");
        };
        if s.mode != Mode::Open || s.pending.is_some() {
            return Err("Finish the current step first.");
        }
        if self.link.is_some()
            && matches!(s.choice, Choice::PinCopy | Choice::Enroll | Choice::Remove)
        {
            return Err("End the link before changing unlock options.");
        }
        let data = match vaults::read(
            self.path.as_deref().ok_or("Choose a vault file.")?,
            self.selected_digest,
        ) {
            Ok(data) => data,
            Err(error) => {
                s.choose(s.choice)?;
                return Err(error);
            }
        };
        if s.choice == Choice::Device {
            s.pending = Some(Pending::start(Choice::Device, &data, None)?);
            return Ok(());
        }
        let secret = if s.choice == Choice::PinCopy {
            vault::check_pin(&s.password)?;
            if s.password != s.repeat {
                return Err("Vault PINs differ.");
            }
            std::mem::take(&mut s.current)
        } else {
            std::mem::take(&mut s.password)
        };

        // Inspect the authenticated format, not just the tab. Enrollment,
        // removal, copying, links and either text field share the same gate.
        if vault::device_bound(&data) {
            s.pending = Some(submit(data, secret)?);
            return Ok(());
        }
        if s.choice == Choice::Pin {
            vault::check_pin(&secret)?;
        }
        let key = vault::verified_device_key(&data, &secret)?;
        if matches!(s.choice, Choice::Pin | Choice::Password) && vault::check_pin(&secret).is_ok() {
            self.note = Some((
                "This file still uses a portable numeric secret. Lock and choose PIN to create a device-bound copy. Old copies remain usable.",
                Tone::Caution,
            ));
        }
        self.authorized(&data, key)
    }

    fn authorized(&mut self, data: &[u8], key: FileKey) -> Result<()> {
        let Screen::Setup(s) = &mut self.screen else {
            return Err("Choose a vault first.");
        };
        s.retry_at = 0;
        match s.choice {
            Choice::Password | Choice::Pin => {
                let wallet = vault::unlock_with_key(data, &key)?;
                self.last_method = if s.choice == Choice::Pin {
                    Choice::Pin
                } else {
                    file_method(data)
                };
                self.vault_opened(wallet, data);
            }
            Choice::PinCopy if self.link.is_none() => {
                vault::check_pin(&s.password)?;
                if s.password != s.repeat {
                    return Err("Vault PINs differ.");
                }
                let binding = new_binding()?;
                let copy = vault::pin_copy(data, &key, &s.password, &binding)?;
                drop(key);
                if let Some(path) = vaults::save_dialog("wallet-pin")? {
                    if self.idle() {
                        self.lock("Session timed out.");
                        return Ok(());
                    }
                    self.stage_pin(path, copy, None, binding)?;
                }
            }
            Choice::Enroll | Choice::Remove if self.link.is_none() => {
                s.pending = Some(Pending::start(
                    s.choice,
                    data,
                    (s.choice == Choice::Enroll).then_some(key),
                )?);
            }
            _ => return Err("End the link before changing unlock options."),
        }
        Ok(())
    }

    pub(super) fn stage_pin(
        &mut self,
        path: PathBuf,
        data: Vec<u8>,
        wallet: Option<Box<Wallet>>,
        binding: FileKey,
    ) -> Result<()> {
        if self.link.is_some() {
            return Err("End the link first.");
        }
        let Screen::Setup(s) = &mut self.screen else {
            return Err("Choose a vault first.");
        };
        if path
            .try_exists()
            .map_err(|_| "Choose a writable vault location.")?
        {
            return Err("Choose a new filename. Existing files are never replaced.");
        }
        s.pending = Some(Pending::register(SavePin { path, data, wallet }, binding)?);
        Ok(())
    }

    // Saving the portable vault is always complete before opting in to local
    // storage. A failed registration cannot orphan a newly created wallet.
    pub(super) fn enroll_saved(&mut self, data: &[u8]) -> Result<()> {
        let Screen::Setup(s) = &mut self.screen else {
            return Err("Choose a vault first.");
        };
        let password = std::mem::take(&mut s.password);
        *s = Setup {
            choice: Choice::Enroll,
            saved: true,
            ..Default::default()
        };
        self.note = Some((
            "Vault saved. Keep the password for recovery.",
            Tone::Positive,
        ));
        let key = vault::verified_device_key(data, &password)?;
        s.pending = Some(Pending::start(Choice::Enroll, data, Some(key))?);
        Ok(())
    }

    pub(super) fn poll_auth(&mut self) -> Result<()> {
        let Screen::Setup(s) = &mut self.screen else {
            return Ok(());
        };
        let Some(pending) = &s.pending else {
            return Ok(());
        };
        let answer = if pending.started.elapsed() >= IDLE {
            Err("Authentication expired. Please try again.")
        } else {
            match pending.answer.try_recv() {
                Ok(answer) => answer,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => Err("Authentication interrupted."),
            }
        };
        let pending = s.pending.take().expect("active authentication");
        self.page += 1;
        let answer = answer?;
        if let Response::Registered(registration) = answer {
            let save = pending.save.ok_or("Unexpected PIN registration.")?;
            vaults::check_destination(&save.path)?;
            registration.commit(&save.path, &save.data)?;
            self.set_vault(save.path, &save.data);
            if let Some(wallet) = save.wallet {
                self.screen = Screen::Ready(wallet, None);
                self.note = Some((
                    "PIN vault saved on this computer. Check the account before use.",
                    Tone::Positive,
                ));
            } else {
                self.screen = Screen::Setup(Setup {
                    choice: Choice::Pin,
                    ..Default::default()
                });
                self.note = Some((
                    "Device-bound copy saved. The original file still works.",
                    Tone::Positive,
                ));
            }
            return Ok(());
        }
        // Removal was authorized by the explicit confirmation and password.
        // It never opens a file and cannot be cancelled after confirmation.
        if matches!(answer, Response::Removed) {
            self.last_method = vaults::read(
                self.path.as_deref().ok_or("Choose a vault file.")?,
                self.selected_digest,
            )
            .map_or(Choice::Password, |data| file_method(&data));
            s.choice = self.last_method;
            self.note = Some((
                "Device unlock removed. The vault file is unchanged.",
                Tone::Positive,
            ));
            return Ok(());
        }
        let data = vaults::read(
            self.path.as_deref().ok_or("Choose a vault file.")?,
            self.selected_digest,
        )?;
        if let Response::Pin(attempt) = answer {
            if pending.id != id(&data) {
                return Err("Vault changed. Try again.");
            }
            s.retry_at = attempt.retry_at;
            // The live countdown replaces a static error that would linger
            // beyond the pause. Only a successful response may authorize.
            if attempt.retry_at > 0 {
                self.note = None;
                return Ok(());
            }
            let key = attempt.key?;
            drop(pending);
            return self.authorized(&data, key);
        }
        if let Some(wallet) = pending.finish(answer, &data)? {
            self.note = None;
            self.vault_opened(wallet, &data);
        } else {
            s.saved = false;
            s.choice = Choice::Device;
            self.note = Some((
                "Device unlock enabled. Unlock to check the account.",
                Tone::Positive,
            ));
        }
        self.last_method = Choice::Device;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
