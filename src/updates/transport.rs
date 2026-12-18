//! Short-lived fetch helper. The app kills and reaps it before accepting
//! credentials, so a blocked DNS lookup or TLS read never follows an unlock.
use super::{verify, Release, FEED_URL, INVALID, MAX_BYTES};
use anon_desktop_signer::Result;
use std::{
    env,
    io::{self, Read, Write},
    process::{self, Child, Command, Stdio},
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant},
};

const ARG: &str = "--fetch-signed-update-feed";
const NETWORK: &str = "Could not reach the update service. Try again or open a signed update file.";
const START: &str = "Could not start the update check. Try opening a signed update file.";
const CANCEL: &str = "Waiting for the update check to stop. Try again.";
const DEADLINE: Duration = Duration::from_secs(10);

fn config() -> ureq::config::Config {
    // No cookies, compression, proxies, redirects or identifying user-agent.
    // Rustls verifies the server certificate against the bundled WebPKI roots.
    ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .user_agent("")
        .accept("application/json")
        .accept_encoding("identity")
        .max_response_header_size(16 * 1024)
        .timeout_global(Some(Duration::from_secs(8)))
        .timeout_resolve(Some(Duration::from_secs(2)))
        .timeout_connect(Some(Duration::from_secs(3)))
        .build()
}

fn bounded(input: impl Read) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    input
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| NETWORK)?;
    if data.is_empty() || data.len() > MAX_BYTES {
        return Err(INVALID);
    }
    Ok(data)
}

fn fetch() -> Result<Vec<u8>> {
    let agent = ureq::Agent::new_with_config(config());
    let mut response = agent.get(FEED_URL).call().map_err(|_| NETWORK)?;
    if response.status() != 200 {
        return Err(NETWORK);
    }
    bounded(response.body_mut().as_reader())
}

// A pipe opened only by Check is the lifetime of the request. The first byte
// allows the fetch. EOF also terminates a helper whose parent exited abruptly.
fn serve(fetch: fn() -> Result<Vec<u8>>) -> Result<()> {
    enum Event {
        Begin,
        Stop,
        Done(Result<Vec<u8>>),
    }
    let (tx, rx) = mpsc::channel();
    let control = tx.clone();
    thread::Builder::new()
        .spawn(move || {
            let mut input = io::stdin().lock();
            let mut byte = [0];
            if input.read_exact(&mut byte).is_ok() && byte == [1] {
                let _ = control.send(Event::Begin);
                let _ = input.read(&mut byte);
            }
            let _ = control.send(Event::Stop);
        })
        .map_err(|_| START)?;
    if !matches!(rx.recv_timeout(Duration::from_secs(2)), Ok(Event::Begin)) {
        return Err(START);
    }
    thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(Event::Done(fetch()));
        })
        .map_err(|_| START)?;
    let Ok(Event::Done(bytes)) = rx.recv_timeout(Duration::from_secs(9)) else {
        return Err(NETWORK);
    };
    let mut out = io::stdout().lock();
    out.write_all(&bytes?)
        .and_then(|()| out.flush())
        .map_err(|_| NETWORK)
}

/// Dispatch before constructing any app or vault state. No URLs, file paths
/// or private data are accepted from command-line arguments.
pub(crate) fn helper() {
    let mut args = env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new(ARG)) {
        let success = args.next().is_none() && serve(fetch).is_ok();
        process::exit(if success { 0 } else { 1 });
    }
}

pub(crate) struct Check {
    child: Child,
    output: Receiver<Result<Vec<u8>>>,
    started: Instant,
}

impl Check {
    pub(crate) fn start() -> Result<Self> {
        let executable = env::current_exe().map_err(|_| START)?;
        let mut cmd = Command::new(executable);
        cmd.arg(ARG).env_clear();
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        Self::launch(cmd)
    }

    fn launch(mut cmd: Command) -> Result<Self> {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| START)?;
        let (tx, output) = mpsc::channel();
        let pipe = child.stdout.take();
        let mut check = Self {
            child,
            output,
            started: Instant::now(),
        };
        let pipe = pipe.ok_or(START)?;
        // Drain while the helper runs. Even a legitimate response can be
        // larger than the platform's pipe buffer.
        thread::Builder::new()
            .spawn(move || {
                let _ = tx.send(bounded(pipe));
            })
            .map_err(|_| START)?;
        check
            .child
            .stdin
            .as_mut()
            .ok_or(START)?
            .write_all(&[1])
            .map_err(|_| START)?;
        Ok(check)
    }

    pub(crate) fn poll(&mut self) -> Option<Result<Option<Release>>> {
        if self.started.elapsed() >= DEADLINE {
            // Never report completion while a helper could still be active.
            return self.cancel().ok().map(|()| Err(NETWORK));
        }
        match self.child.try_wait() {
            Ok(None) => return None,
            Err(_) => return self.cancel().ok().map(|()| Err(NETWORK)),
            Ok(Some(status)) if !status.success() => return Some(Err(NETWORK)),
            Ok(Some(_)) => (),
        }
        match self.output.try_recv() {
            Ok(result) => Some(result.and_then(|bytes| verify(&bytes))),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(NETWORK)),
        }
    }

    pub(crate) fn cancel(&mut self) -> Result<()> {
        // Closing the control pipe also asks the helper to exit if an OS
        // policy prevents sending it a kill signal.
        drop(self.child.stdin.take());
        if self.child.try_wait().map_err(|_| CANCEL)?.is_none() {
            match self.child.kill() {
                Ok(()) => {
                    self.child.wait().map_err(|_| CANCEL)?;
                }
                Err(_) if self.child.try_wait().map_err(|_| CANCEL)?.is_some() => (),
                Err(_) => return Err(CANCEL),
            }
        }
        Ok(())
    }
}

impl Drop for Check {
    fn drop(&mut self) {
        let _ = self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_https_endpoint_has_deadlines_and_no_redirects_or_proxy() {
        let options = config();
        assert_eq!(
            FEED_URL,
            "https://downloads.anon.inc/desktop-signer/updates/stable.json"
        );
        assert!(options.https_only());
        assert_eq!(options.max_redirects(), 0);
        assert!(options.proxy().is_none());
        assert!(matches!(
            options.user_agent(),
            ureq::config::AutoHeaderValue::None
        ));
        assert!(!options.tls_config().disable_verification());
        assert_eq!(options.timeouts().global, Some(Duration::from_secs(8)));
        assert_eq!(options.timeouts().resolve, Some(Duration::from_secs(2)));
        assert_eq!(options.timeouts().connect, Some(Duration::from_secs(3)));
        assert_eq!(bounded(&[][..]), Err(INVALID));
        assert_eq!(bounded(io::repeat(0)), Err(INVALID));
        assert_eq!(
            bounded(io::repeat(0).take(MAX_BYTES as u64)).unwrap().len(),
            MAX_BYTES
        );
    }

    // Spawn only this test in the same executable with a blocked stand-in
    // for HTTP. Closing the control pipe must also work without a kill.
    #[test]
    fn cancellation_reaps_the_helper_and_parent_exit_stops_it() {
        const CHILD: &str = "ANON_TEST_UPDATE_PIPE";
        if env::var_os(CHILD).is_some() {
            let result = serve(|| {
                thread::sleep(Duration::from_secs(15));
                Err(NETWORK)
            });
            process::exit(if result == Err(NETWORK) { 0 } else { 1 });
        }
        let start = || {
            let mut cmd = Command::new(env::current_exe().unwrap());
            cmd.env_clear().env(CHILD, "1").args([
                "--exact",
                "updates::transport::tests::cancellation_reaps_the_helper_and_parent_exit_stops_it",
            ]);
            Check::launch(cmd).unwrap()
        };
        let mut check = start();
        check.cancel().unwrap();
        assert!(check.child.try_wait().unwrap().is_some());
        check.cancel().unwrap();

        let mut timed = start();
        timed.started -= DEADLINE;
        assert_eq!(timed.poll(), Some(Err(NETWORK)));
        assert!(timed.child.try_wait().unwrap().is_some());

        let mut orphaned = start();
        drop(orphaned.child.stdin.take());
        let end = Instant::now() + Duration::from_secs(6);
        loop {
            if let Some(status) = orphaned.child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < end, "helper ignored closed control pipe");
            thread::sleep(Duration::from_millis(10));
        }
    }
}
