//! One opt-in link per foreground window. Keep signing entirely in the native
//! approval path. The wire handler can present a review and collect its result.
mod http;
mod ui;
pub(super) use ui::entry;
#[cfg(test)]
mod tests;

use super::*;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddrV4},
};
use zeroize::Zeroize;

const LIFETIME: Duration = Duration::from_secs(600);
const MAX_WIRE: usize = 512 * 1024;
const MAX_NONCES: usize = 8192;
const REFUSED: &str = "Direct connection unavailable. Start a new link.";

#[derive(Deserialize, PartialEq, Eq, Copy, Clone)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Status,
    Submit,
    Cancel,
    Ack,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    op: Operation,
    id: String,
    account: String,
    #[serde(default, deserialize_with = "required_text")]
    text: Option<String>,
}

fn required_text<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl Drop for Message {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

#[derive(Serialize, PartialEq, Eq, Copy, Clone, Debug)]
#[serde(rename_all = "lowercase")]
enum State {
    Locked,
    Ready,
    Review,
    Approved,
    Rejected,
    Expired,
    Busy,
    Invalid,
    Mismatch,
}

#[derive(Serialize)]
struct Answer<'a> {
    id: &'a str,
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply: Option<&'a str>,
}

struct Request {
    id: String,
    hash: String,
    until: u64,
    reply: Option<Zeroizing<Vec<u8>>>,
}

pub(super) struct Link {
    server: Option<http::Server>,
    session: Session,
}

enum Outcome {
    Delivered,
    Rejected,
}

struct Session {
    address: SocketAddrV4,
    key: Zeroizing<[u8; 32]>,
    wall: u64,
    start: Instant,
    nonces: HashSet<[u8; 12]>,
    outcome: Option<Outcome>,
    paired: bool,
    waiting: Option<String>,
    bound: Option<String>,
    ready: Option<String>,
    request: Option<Request>,
    finished: HashMap<String, State>,
}

fn account(wallet: &Wallet) -> Option<String> {
    let value = format!(
        "anon-link/v1/account/{}/{}/{}",
        wallet.address(),
        wallet.private_address()?,
        wallet.account_index()
    );
    Some(hex::encode(Sha256::digest(value.as_bytes())))
}

fn lower_hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

impl Session {
    fn new(address: SocketAddrV4, key: Zeroizing<[u8; 32]>, wall: u64) -> Self {
        Self {
            address,
            key,
            wall,
            start: Instant::now(),
            nonces: HashSet::new(),
            outcome: None,
            paired: false,
            waiting: None,
            bound: None,
            ready: None,
            request: None,
            finished: HashMap::new(),
        }
    }

    fn lifetime(&self, clock: u64) -> u64 {
        LIFETIME.as_secs().saturating_sub(
            self.start
                .elapsed()
                .as_secs()
                .max(self.wall.abs_diff(clock)),
        )
    }

    fn expired(&self, clock: u64) -> bool {
        self.lifetime(clock) == 0 || self.nonces.len() >= MAX_NONCES
    }

    fn code(&self) -> Zeroizing<String> {
        let mut value = Zeroizing::new(String::with_capacity(105));
        value.push_str(&format!("anon-link-v1:{}:", self.address));
        value.push_str(&Zeroizing::new(hex::encode(self.key.as_slice())));
        value
    }

    fn exchange(&mut self, app: &mut App, wire: &[u8], clock: u64) -> Option<String> {
        if self.expired(clock) || wire.len() > MAX_WIRE {
            return None;
        }
        let (nonce, body) = std::str::from_utf8(wire)
            .ok()?
            .strip_prefix("anon-link-v1.")?
            .split_once('.')?;
        if !lower_hex(nonce, 24) {
            return None;
        }
        let mut iv = [0u8; 12];
        hex::decode_to_slice(nonce, &mut iv).ok()?;
        if self.nonces.contains(&iv) {
            return None;
        }
        let cipher = Aes256Gcm::new((&*self.key).into());
        let raw = BASE64URL_NOPAD.decode(body.as_bytes()).ok()?;
        let clear = Zeroizing::new(
            cipher
                .decrypt(
                    (&iv).into(),
                    Payload {
                        msg: &raw,
                        aad: b"anon-link/v1/request",
                    },
                )
                .ok()?,
        );
        self.nonces.insert(iv);
        let message: Message = serde_json::from_slice(&clear).ok()?;
        if !lower_hex(&message.id, 32)
            || !lower_hex(&message.account, 64)
            || message.text.is_some() != (message.op == Operation::Submit)
        {
            return None;
        }
        let state = self.handle(app, &message, clock);
        let reply = if state == State::Approved {
            Some(std::str::from_utf8(self.request.as_ref()?.reply.as_deref()?).ok()?)
        } else {
            None
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(256 + reply.map_or(0, str::len) * 2));
        serde_json::to_writer(
            &mut *bytes,
            &Answer {
                id: &message.id,
                state,
                reply,
            },
        )
        .ok()?;
        getrandom::getrandom(&mut iv).ok()?;
        if !self.nonces.insert(iv) {
            return None;
        }
        let aad = format!("anon-link/v1/reply/{nonce}");
        let raw = cipher
            .encrypt(
                (&iv).into(),
                Payload {
                    msg: &bytes,
                    aad: aad.as_bytes(),
                },
            )
            .ok()?;
        let response = format!(
            "anon-link-v1.{}.{}",
            hex::encode(iv),
            BASE64URL_NOPAD.encode(&raw)
        );
        (response.len() <= MAX_WIRE).then_some(response)
    }

    fn finish(&mut self, state: State) {
        self.waiting = None;
        self.ready = None;
        if let Some(r) = self.request.take() {
            self.finished.insert(r.id, state);
        }
    }

    fn handle(&mut self, app: &mut App, m: &Message, clock: u64) -> State {
        if self.bound.as_ref().is_some_and(|a| a != &m.account) {
            return State::Mismatch;
        }
        if let Some(result) = self.finished.get(&m.id) {
            return *result;
        }
        // Cancellation can overtake status or submit on a different socket.
        // Remember even an unseen id, without touching a newer review.
        if m.op == Operation::Cancel {
            let active = self.request.as_ref().is_some_and(|r| r.id == m.id)
                || self.waiting.as_ref() == Some(&m.id)
                || self.ready.as_ref() == Some(&m.id);
            if active {
                self.finish(State::Rejected);
                app.clear_vault("Wallet cancelled the request. Vault locked.");
            }
            self.finished.insert(m.id.clone(), State::Rejected);
            return State::Rejected;
        }
        if let Some(r) = self.request.as_ref() {
            if r.id != m.id {
                return State::Busy;
            }
            if r.until <= clock {
                self.finish(State::Expired);
                app.end_review("Request expired. Vault locked.", Decision::Expired);
                return State::Expired;
            }
            match m.op {
                Operation::Ack if r.reply.is_some() => {
                    self.finish(State::Expired);
                    self.outcome = Some(Outcome::Delivered);
                    return State::Expired;
                }
                Operation::Ack => return State::Invalid,
                Operation::Submit
                    if m.text.as_ref().is_none_or(|text| {
                        hex::encode(Sha256::digest(text.as_bytes())) != r.hash
                    }) =>
                {
                    return State::Invalid
                }
                _ => {}
            }
            return if r.reply.is_some() {
                State::Approved
            } else {
                State::Review
            };
        }
        // A submit may arrive out of order on a different socket. Only a
        // status check can pair a wallet or change which unlock is pending.
        if m.op == Operation::Ack
            || (m.op == Operation::Submit
                && (self.ready.as_ref() != Some(&m.id)
                    || self.bound.as_ref() != Some(&m.account)
                    || !matches!(app.screen, Screen::Ready(..))))
        {
            return State::Invalid;
        }
        self.paired = true;
        self.outcome = None;
        let Screen::Ready(wallet, _) = &app.screen else {
            self.waiting = Some(m.id.clone());
            return State::Locked;
        };
        self.waiting = None;
        if account(wallet).as_ref() != Some(&m.account) {
            app.clear_vault(
                "This vault does not match the wallet. Check the account and try again.",
            );
            return State::Mismatch;
        }
        if m.op == Operation::Status {
            self.bound = Some(m.account.clone());
            self.ready = Some(m.id.clone());
            return State::Ready;
        }
        let Some(text) = m.text.as_ref().filter(|s| s.len() <= MAX_BYTES) else {
            return State::Invalid;
        };
        let review = match review(wallet, text.as_bytes(), clock) {
            Ok(r) if r.is_private() && r.request_id() == m.id => r,
            _ => {
                self.ready = None;
                self.finished.insert(m.id.clone(), State::Invalid);
                app.clear_vault("Invalid private request. No signature created.");
                return State::Invalid;
            }
        };
        let Screen::Ready(wallet, _) =
            std::mem::replace(&mut app.screen, Screen::Setup(Setup::default()))
        else {
            return State::Invalid;
        };
        self.request = Some(Request {
            id: m.id.clone(),
            hash: review.request_hash().to_owned(),
            until: review.expires_at(),
            reply: None,
        });
        self.ready = None;
        app.page += 1;
        app.note = None;
        app.route = if self.address.ip().is_loopback() {
            Route::Computer
        } else {
            Route::Phone
        };
        app.screen = Screen::Review(wallet, Box::new(review), Consent::default());
        State::Review
    }
}

impl Link {
    pub(super) fn start(host: Ipv4Addr, clock: u64) -> Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        getrandom::getrandom(key.as_mut()).map_err(|_| REFUSED)?;
        let (server, address) = http::Server::bind(host).map_err(|_| {
            "Choose this computer or a local private IPv4 address on this computer."
        })?;
        Ok(Self {
            server: Some(server),
            session: Session::new(address, key, clock),
        })
    }

    // Called only after the same native consent and hold checks as file mode.
    pub(super) fn approve(&mut self, r: Review, wallet: &Wallet, clock: u64) -> Result<()> {
        let session = &mut self.session;
        if session.expired(clock)
            || !r.is_private()
            || session.bound.is_none()
            || session.bound != account(wallet)
        {
            return Err(REFUSED);
        }
        let request = session.request.as_mut().ok_or(REFUSED)?;
        if request.until <= clock
            || request.reply.is_some()
            || request.id != r.request_id()
            || request.hash != r.request_hash()
        {
            return Err(REFUSED);
        }
        let bytes = r.approve(wallet, clock)?;
        if bytes.len() > MAX_BYTES {
            return Err(REFUSED);
        }
        request.reply = Some(bytes);
        Ok(())
    }

    pub(super) fn seconds_left(&self, clock: u64) -> u64 {
        self.session.lifetime(clock)
    }

    /// The signature can expire before the link. This only informs the display.
    pub(super) fn collection_deadline(&self) -> Option<u64> {
        let request = self.session.request.as_ref()?;
        request.reply.as_ref().map(|_| request.until)
    }

    pub(super) fn address(&self) -> SocketAddrV4 {
        self.session.address
    }

    pub(super) fn reject(&mut self) {
        self.session.finish(State::Rejected);
        self.session.outcome = Some(Outcome::Rejected);
    }
}

impl App {
    pub(super) fn poll_link(&mut self, clock: u64) {
        let Some(mut link) = self.link.take() else {
            return;
        };
        let session = &mut link.session;
        if session.expired(clock) {
            self.end_review(
                "Direct connection expired. Vault locked.",
                Decision::Expired,
            );
            return;
        }
        if session.request.as_ref().is_some_and(|r| clock >= r.until) {
            session.finish(State::Expired);
            self.end_review("Request expired. Vault locked.", Decision::Expired);
        }
        if let Some(server) = &mut link.server {
            server.poll(session.address, |bytes| {
                session.exchange(self, bytes, clock)
            });
        }
        self.link = Some(link);
    }
}
