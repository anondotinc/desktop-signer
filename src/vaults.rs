//! The encrypted vault files themselves are the list. No recent-path index,
//! home-directory search, file contents or Keychain reads during discovery.
use super::*;
use sha2::{Digest, Sha256};
use std::{fs, io::ErrorKind, path::Path};

const UNAVAILABLE: &str =
    "Can’t open the local Vaults folder. Check its permissions or choose another file.";
const CHANGED: &str = "This vault changed or moved. Choose the file again.";
const EXT: &str = "anonvault";

pub(crate) fn folder() -> Option<PathBuf> {
    local_storage::folder("Vaults")
}

fn managed(path: &Path) -> bool {
    folder().is_some_and(|dir| path.parent() == Some(dir.as_path()))
}

// Resolve a directory alias only when accepting a path, never on every frame.
// On a case-sensitive volume, "Vaults" and "vaults" may really be different.
// Never canonicalize the file itself: a file symlink must still be rejected.
fn normalize_parent(path: PathBuf) -> PathBuf {
    let (Some(dir), Some(parent), Some(name)) = (folder(), path.parent(), path.file_name()) else {
        return path;
    };
    if parent == dir || !matches!(local_storage::directory_exists(&dir), Ok(true)) {
        return path;
    }
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        matches!(
            (fs::metadata(&dir), fs::metadata(parent)),
            (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino())
        )
    };
    #[cfg(not(unix))]
    let same = matches!(
        (fs::canonicalize(&dir), fs::canonicalize(parent)),
        (Ok(a), Ok(b)) if a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
    );
    if same {
        dir.join(name)
    } else {
        path
    }
}

pub(crate) fn can_copy(path: &Path) -> bool {
    path.is_absolute() && !managed(path)
}

fn extension(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case(EXT))
}

fn visible(name: &str) -> bool {
    !name.chars().any(|c| {
        c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

fn readable_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(visible)
}

fn candidate(path: &Path) -> bool {
    if !extension(path) || !readable_name(path) {
        return false;
    }
    let Ok(Some(meta)) = local_storage::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return false;
        }
    }
    meta.is_file() && meta.len() == vault::FILE_SIZE as u64
}

#[derive(Default)]
pub(crate) struct List {
    pub paths: Vec<PathBuf>,
    pub page: usize,
    pub warning: Option<&'static str>,
}

impl List {
    pub fn load() -> Self {
        let mut list = Self::default();
        if let Err(reason) = list.scan() {
            list.warning = Some(reason);
        }
        list
    }

    fn scan(&mut self) -> Result<()> {
        let dir = folder().ok_or(UNAVAILABLE)?;
        if !local_storage::directory_exists(&dir).map_err(|_| UNAVAILABLE)? {
            return Ok(());
        }
        for item in fs::read_dir(dir).map_err(|_| UNAVAILABLE)? {
            match item {
                Ok(entry) => {
                    let path = entry.path();
                    if candidate(&path) {
                        self.paths.push(path);
                    }
                }
                Err(_) => {
                    self.warning =
                        Some("Some files couldn’t be listed. Check the folder or choose a file.")
                }
            }
        }
        self.paths.sort_by_cached_key(|p| {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            (name.to_lowercase(), name.into_owned())
        });
        Ok(())
    }
}

fn directory() -> Result<PathBuf> {
    let dir = folder().ok_or(UNAVAILABLE)?;
    local_storage::ensure_directory(&dir).map_err(|_| UNAVAILABLE)?;
    Ok(dir)
}

// Use the original name when safe. Never replace another file, including
// a symlink, even if two saves race after the dialog opens.
fn available(dir: &Path, stem: &str, copy: Option<&[u8]>) -> Result<PathBuf> {
    for n in 1..=10_000 {
        let file = if n == 1 {
            format!("{stem}.{EXT}")
        } else {
            format!("{stem} {n}.{EXT}")
        };
        let path = dir.join(file);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Windows also reports NotFound when the parent disappeared
                // or became a file after the folder was first checked.
                return match local_storage::directory_exists(dir) {
                    Ok(true) => Ok(path),
                    _ => Err(UNAVAILABLE),
                };
            }
            Err(_) => return Err(UNAVAILABLE),
            Ok(_)
                if copy.is_some_and(|bytes| {
                    candidate(&path) && read(&path, None).is_ok_and(|data| data.as_slice() == bytes)
                }) =>
            {
                return Ok(path)
            }
            _ => (),
        }
    }
    Err(UNAVAILABLE)
}

// Both a missing folder and a failed filename suggestion must leave the
// native dialog available so the user can still save somewhere else.
fn suggestion(dir: Result<PathBuf>, stem: &str) -> Option<(PathBuf, String)> {
    let dir = dir.ok()?;
    let file = available(&dir, stem, None).ok()?;
    Some((dir, file.file_name()?.to_str()?.to_owned()))
}

pub(crate) fn save_dialog(stem: &str) -> Result<Option<PathBuf>> {
    let dialog = FileDialog::new().add_filter("Anon vault", &[EXT]);
    let selection = match suggestion(directory(), stem) {
        Some((dir, name)) => {
            #[cfg(target_os = "macos")]
            {
                mac_save(&dir, &name)?
            }
            #[cfg(not(target_os = "macos"))]
            {
                dialog.set_directory(dir).set_file_name(name).save_file()
            }
        }
        None => dialog
            .set_title("Vaults folder unavailable. Choose a private folder.")
            .set_file_name(format!("{stem}.{EXT}"))
            .save_file(),
    };
    selection.map(destination).transpose()
}

// rfd 0.15.4 combines the folder and filename before passing them to
// setDirectoryURL on macOS. Pass the existing directory and name separately.
#[cfg(target_os = "macos")]
fn mac_save(dir: &Path, name: &str) -> Result<Option<PathBuf>> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSModalResponseCancel, NSModalResponseOK, NSSavePanel};
    use objc2_foundation::{NSArray, NSString, NSURL};

    let main = MainThreadMarker::new().ok_or(UNAVAILABLE)?;
    let panel = NSSavePanel::savePanel(main);
    let url = NSURL::from_directory_path(dir).ok_or(UNAVAILABLE)?;
    // Match the extension filter used by the other native file dialogs.
    #[allow(deprecated)]
    panel.setAllowedFileTypes(Some(&NSArray::from_retained_slice(&[NSString::from_str(
        EXT,
    )])));
    panel.setDirectoryURL(Some(&url));
    panel.setNameFieldStringValue(&NSString::from_str(name));
    match panel.runModal() {
        status if status == NSModalResponseCancel => Ok(None),
        status if status == NSModalResponseOK => panel
            .URL()
            .filter(|url| url.isFileURL())
            .and_then(|url| url.to_file_path())
            .map(Some)
            .ok_or(UNAVAILABLE),
        _ => Err(UNAVAILABLE),
    }
}

fn destination(path: PathBuf) -> Result<PathBuf> {
    let mut path = normalize_parent(path);
    if path.extension().is_none() {
        path.set_extension(EXT);
    }
    check_destination(&path)?;
    Ok(path)
}

pub(crate) fn check_destination(path: &Path) -> Result<()> {
    if !readable_name(path) {
        return Err("Choose a readable filename for this vault.");
    }
    if managed(path) {
        if !extension(path) {
            return Err("Choose a readable filename ending in .anonvault.");
        }
        require_folder()?;
    }
    Ok(())
}

fn require_folder() -> Result<()> {
    let dir = folder().ok_or(UNAVAILABLE)?;
    if !local_storage::directory_exists(&dir).map_err(|_| UNAVAILABLE)? {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

fn add_copy(source: &Path, data: &[u8]) -> Result<PathBuf> {
    // Only invoked with the exact ciphertext that just authenticated successfully.
    let dir = directory()?;
    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|name| visible(name) && !name.starts_with('.') && name.len() <= 200)
        .unwrap_or("wallet");
    let target = available(&dir, stem, Some(data))?;
    check_destination(&target)?;
    if !candidate(&target) || read(&target, None)?.as_slice() != data {
        vault::write_new(&target, data)?;
    }
    Ok(target)
}

pub(crate) fn read(path: &Path, expected: Option<[u8; 32]>) -> Result<Zeroizing<Vec<u8>>> {
    if !readable_name(path) {
        return Err("Choose a vault with a readable filename.");
    }
    if managed(path) {
        require_folder()?;
        if !candidate(path) {
            return Err(CHANGED);
        }
    }
    let data = vault::read_file(path, vault::FILE_SIZE)?;
    if expected.is_some_and(|sha| sha != <[u8; 32]>::from(Sha256::digest(&data))) {
        return Err(CHANGED);
    }
    vault::validate_file(&data)?;
    Ok(data)
}

impl App {
    pub(crate) fn set_vault(&mut self, path: PathBuf, data: &[u8]) {
        self.path = Some(path);
        self.selected_digest = Some(Sha256::digest(data).into());
        self.last_method = unlock::file_method(data);
    }

    pub(crate) fn choose_vault(&mut self, path: Option<PathBuf>) -> Result<()> {
        if !matches!(&self.screen, Screen::Setup(s) if s.mode == Mode::Open && s.pending.is_none())
        {
            return Err("Finish the current step first.");
        }
        self.path = None;
        self.selected_digest = None;
        self.last_method = unlock::Choice::Password;
        self.screen = self.locked_screen();
        if let Some(path) = path {
            let path = normalize_parent(path);
            let data = read(&path, None)?;
            self.set_vault(path, &data);
            self.screen = self.locked_screen();
        }
        Ok(())
    }

    pub(crate) fn vault_opened(&mut self, wallet: Wallet, data: &[u8]) {
        if self.link.is_none() && matches!(&self.screen, Screen::Setup(s) if s.save_copy) {
            if let Some(source) = self.path.as_deref().filter(|p| can_copy(p)) {
                match add_copy(source, data) {
                    Ok(path) => {
                        self.path = Some(path);
                        self.note.get_or_insert((
                            "Encrypted copy saved in Vaults. The original still works.",
                            Tone::Positive,
                        ));
                    }
                    Err(_) => {
                        self.note = Some((
                            "Vault unlocked. The local copy couldn’t be saved. Keep the original file.",
                            Tone::Caution,
                        ));
                    }
                }
            }
        }
        self.screen = Screen::Ready(Box::new(wallet), None);
    }
}

#[cfg(test)]
mod tests;
