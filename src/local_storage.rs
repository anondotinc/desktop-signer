//! Private per-user storage for the signer's local files. Treat an absent
//! path separately from an unreadable file, redirected path or unsafe mode.
use std::{
    fs,
    io::{self, ErrorKind},
    path::{Component, Path, PathBuf},
};

#[cfg(test)]
fn base() -> Option<PathBuf> {
    // Tests cannot select the real user profile or share state across tests.
    thread_local! {
        static ROOT: tempfile::TempDir = tempfile::tempdir().expect("temporary profile");
    }
    Some(ROOT.with(|root| root.path().to_owned()))
}

#[cfg(all(not(test), windows))]
fn base() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?))
}

#[cfg(all(not(test), not(windows)))]
fn base() -> Option<PathBuf> {
    Some(std::env::home_dir()?.join(if cfg!(target_os = "macos") {
        "Library/Application Support"
    } else {
        ".local/share"
    }))
}

pub(crate) fn folder(name: &str) -> Option<PathBuf> {
    let base = base()?;
    #[cfg(windows)]
    if !matches!(base.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_)))
    {
        return None;
    }
    if !base.is_absolute()
        || base.components().any(|c| c == Component::ParentDir)
        || Path::new(name).file_name() != Some(std::ffi::OsStr::new(name))
    {
        return None;
    }
    Some(base.join("AnonDesktopSigner").join(name))
}

pub(crate) fn metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x400 != 0 {
                    return Err(ErrorKind::PermissionDenied.into());
                }
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn private(meta: &fs::Metadata) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 || (meta.is_file() && meta.nlink() != 1) {
            return Err(ErrorKind::PermissionDenied.into());
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    Ok(())
}

// Check parents before children. Never traverse a symlink in either app
// directory, or a Windows junction leading to another profile or share.
pub(crate) fn directory_exists(dir: &Path) -> io::Result<bool> {
    #[cfg(windows)]
    let ancestors = dir.ancestors().collect::<Vec<_>>();
    #[cfg(not(windows))]
    let ancestors = dir.ancestors().take(2).collect::<Vec<_>>();
    for path in ancestors.into_iter().rev() {
        let Some(meta) = metadata(path)? else {
            return Ok(false);
        };
        if !meta.is_dir() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if path == dir {
            private(&meta)?;
        }
    }
    Ok(true)
}

pub(crate) fn ensure_directory(dir: &Path) -> io::Result<()> {
    if directory_exists(dir)? {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    if !directory_exists(dir)? {
        return Err(ErrorKind::NotFound.into());
    }
    Ok(())
}

pub(crate) fn file_exists(path: &Path) -> io::Result<bool> {
    let Some(meta) = metadata(path)? else {
        return Ok(false);
    };
    if !meta.is_file() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    private(&meta)?;
    Ok(true)
}
