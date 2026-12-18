//! egui-winit 0.31 only populates the minimized flag at startup on macOS.
//! Sample AppKit on its main queue even when rendering is suspended. Remember
//! a hide across restoration and file dialogs without treating focus changes
//! (the system auth prompt, another app, a file picker) as a lock request.
use dispatch2::{DispatchQueue, DispatchTime};
use eframe::egui;
use objc2::MainThreadMarker;
use objc2_app_kit::NSApplication;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
    time::Duration,
};

pub(super) struct Watch(Arc<AtomicBool>);

fn hidden() -> bool {
    let main = MainThreadMarker::new().expect("AppKit runs on the main thread");
    let app = NSApplication::sharedApplication(main);
    app.isHidden() || app.windows().iter().any(|window| window.isMiniaturized())
}

fn sample(active: Weak<AtomicBool>, ctx: egui::Context) {
    let next = DispatchTime::try_from(Duration::from_millis(100)).expect("bounded interval");
    DispatchQueue::main()
        .after(next, move || {
            let Some(flag) = active.upgrade() else { return };
            if hidden() && !flag.swap(true, Ordering::Relaxed) {
                ctx.request_repaint();
            }
            sample(active, ctx);
        })
        .expect("schedule window visibility check");
}

impl Watch {
    pub(super) fn new(ctx: &egui::Context) -> Self {
        let watch = Self(Arc::default());
        sample(Arc::downgrade(&watch.0), ctx.clone());
        watch
    }

    pub(super) fn interrupted(&self) -> bool {
        self.0.load(Ordering::Relaxed) || hidden()
    }

    pub(super) fn take(&self) -> bool {
        hidden() || self.0.swap(false, Ordering::Relaxed)
    }
}
