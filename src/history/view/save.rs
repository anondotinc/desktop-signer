//! A picker belongs to this specific Activity view. Lock, minimize or Back
//! drops its future. No wallet or history data goes to the native dialog.
use super::*;
use export::Format;
use std::{
    future::Future,
    io::Write,
    path::Path,
    pin::Pin,
    task::{Context, Poll, Waker},
};
#[cfg(test)]
mod tests;

pub(super) struct Pending {
    location: Pin<Box<dyn Future<Output = Option<PathBuf>> + Send>>,
    indices: Vec<usize>,
    format: Format,
}

impl App {
    pub(crate) fn save_activity(&mut self, clock: u64) -> Result<()> {
        self.begin_activity_save(clock, |format| async move {
            let ext = format.extension();
            rfd::AsyncFileDialog::new()
                .set_title("Export activity")
                .add_filter(format.label(), &[ext])
                .set_file_name(format!("anon-activity-{clock}.{ext}"))
                .save_file()
                .await
                .map(|file| file.path().to_owned())
        })
    }

    fn begin_activity_save<F: Future<Output = Option<PathBuf>> + Send + 'static>(
        &mut self,
        clock: u64,
        choose: impl FnOnce(Format) -> F,
    ) -> Result<()> {
        if self.idle() {
            self.lock("Session timed out. Activity was not exported.");
            return Ok(());
        }
        let Screen::History(_, view) = &mut self.screen else {
            return Err("Open Activity to export reviews.");
        };
        if view.pending.is_some() {
            return Err("Finish choosing a file first.");
        }
        let options = view
            .export
            .ok_or("Choose an export format and scope first.")?;
        let log = view.log.as_ref().map_err(|e| *e)?;
        // Freeze the complete result set at the moment of the click. The
        // user can take the dialog across midnight on a relative date filter.
        let indices: Vec<_> = if options.filtered {
            if !view.filters.active() {
                return Err("Apply a filter first.");
            }
            view.filters
                .matches(log, clock)?
                .iter()
                .map(|hit| hit.index)
                .collect()
        } else {
            (0..log.entries.len()).collect()
        };
        if indices.is_empty() {
            return Err("No requests to export.");
        }
        view.feedback = None;
        view.pending = Some(Pending {
            location: Box::pin(choose(options.format)),
            indices,
            format: options.format,
        });
        Ok(())
    }

    // Called after this frame's navigation. A simultaneous Lock wins.
    pub(crate) fn poll_activity_save(&mut self, ctx: &egui::Context) {
        let Screen::History(_, view) = &mut self.screen else {
            return;
        };
        let Some(mut pending) = view.pending.take() else {
            return;
        };
        let result = pending
            .location
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        if self.idle() {
            self.lock("Session timed out. Activity was not exported.");
            return;
        }
        let Screen::History(wallet, view) = &mut self.screen else {
            return;
        };
        let path = match result {
            Poll::Pending => {
                view.pending = Some(pending);
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Poll::Ready(path) => path,
        };
        ctx.request_repaint();
        let Some(path) = path else { return };
        let Ok(log) = &view.log else { return };
        let count = pending.indices.len();
        let format = pending.format;
        view.feedback = Some(match pending.write(path, log, wallet) {
            Ok(()) => {
                view.export = None;
                let noun = if count == 1 { "request" } else { "requests" };
                (
                    Tone::Positive,
                    format!(
                        "Saved {count} {noun} as {}. Keep the file private.",
                        format.label()
                    ),
                )
            }
            Err(reason) => (Tone::Problem, reason.to_owned()),
        });
        view.reveal_feedback = true;
    }
}

impl Pending {
    fn write(self, mut path: PathBuf, log: &Log, wallet: &Wallet) -> Result<()> {
        let ext = self.format.extension();
        if path.extension().is_none() {
            path.set_extension(ext);
        }
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case(ext))
        {
            return Err("Choose a filename with the selected format’s extension.");
        }
        if storage::load(wallet.history_key())?.entries != log.entries {
            return Err("Activity changed. Refresh and check the list before exporting.");
        }
        let bytes = export::encode(
            self.format,
            self.indices.iter().map(|&index| &log.entries[index]),
        )?;
        save_new(&path, |file| file.write_all(&bytes))
    }
}

// Use a private temporary file in the chosen folder. Publish the completed
// copy only after sync and never replace a pre-existing file or symlink.
fn save_new(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    const FAILED: &str = "Couldn’t save activity. Choose a new filename in a writable folder.";
    let mut temp =
        tempfile::NamedTempFile::new_in(path.parent().ok_or(FAILED)?).map_err(|_| FAILED)?;
    write(temp.as_file_mut())
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|_| FAILED)?;
    temp.persist_noclobber(path).map_err(|_| FAILED)?;
    Ok(())
}
