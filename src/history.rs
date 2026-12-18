//! Local records of decisions the signer can observe. A generated reply
//! says nothing about its delivery, broadcast or execution.
use crate::*;
use anon_desktop_signer::ReviewKind;
use anon_railgun::display::Section;
use serde::{Deserialize, Serialize};

mod export;
mod export_ui;
mod recent;
mod search;
mod selector;
mod storage;
#[cfg(test)]
mod tests;
mod toolbar;
mod view;
pub(super) use view::View;

const LIMIT: usize = 200;
const STEP_LIMIT: usize = 8;

#[derive(Default, PartialEq, Serialize, Deserialize)]
struct Log {
    entries: Vec<Entry>,
    paused: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Route {
    File,
    Paste,
    Secure,
    Computer,
    Phone,
}

impl Route {
    fn label(self) -> &'static str {
        match self {
            Self::File => "Request file",
            Self::Paste => "Pasted request",
            Self::Secure => "Secure transfer",
            Self::Computer => "Live link · This computer",
            Self::Phone => "Live link · Phone",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Outcome {
    Approved,
    Rejected,
    Cancelled,
    Expired,
    Failed,
    Blocked,
}

impl Outcome {
    fn tone(self) -> Tone {
        match self {
            Self::Approved => Tone::Positive,
            Self::Failed | Self::Blocked => Tone::Problem,
            Self::Expired => Tone::Caution,
            Self::Rejected | Self::Cancelled => Tone::Neutral,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Cancelled => "Cancelled",
            Self::Expired => "Expired",
            Self::Failed => "Failed",
            Self::Blocked => "Blocked",
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Entry {
    at: u64,
    route: Route,
    outcome: Outcome,
    kind: Option<ReviewKind>,
    title: String,
    network: Option<String>,
    client: Option<String>,
    fingerprint: Option<String>,
    transaction_hash: Option<String>,
    step_count: usize,
    steps: Vec<Step>,
    private: bool,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Step {
    title: String,
    amount: Option<String>,
    fields: Vec<(String, String)>,
}

// Keep whole values or omit them. A truncated address or amount is misleading.
fn bounded(value: &str) -> Option<String> {
    (value.len() <= 128 && !value.chars().any(char::is_control)).then(|| value.to_owned())
}

// Some headings introduce an inline amount in the review. Give them a
// self-contained title when the amount moves to a separate history row.
fn step_title(card: &Section) -> &'static str {
    match card.title {
        "Set allowance to" => "Token allowance",
        title => title,
    }
}

fn public_field(name: &str) -> bool {
    matches!(
        name,
        "From"
            | "To"
            | "Spender"
            | "Operator"
            | "Collection"
            | "Token contract"
            | "Max execution fee"
            | "Value + max fee"
            | "Nonce"
            | "Receive"
            | "Account"
            | "Delegate to"
            | "Authorization nonce"
            | "Expected delegate"
            | "Bundle nonce"
            | "Calls"
            | "Amount or NFT ID"
            | "Bundle account"
    )
}

impl Step {
    fn public(card: &Section) -> Self {
        // Allowlist decoded public fields. Never persist arbitrary review rows,
        // request text, calldata, private fee details, proofs or signing bytes.
        let fields = card
            .rows
            .iter()
            .chain(&card.details)
            .filter(|(name, _)| public_field(name))
            .filter_map(|(name, value)| Some((name.to_string(), bounded(value)?)))
            .take(8)
            .collect();
        Self {
            title: step_title(card).into(),
            amount: card.amount.as_deref().and_then(bounded),
            fields,
        }
    }
}

impl Entry {
    fn reviewed(r: &Review, route: Route, outcome: Outcome, at: u64) -> Self {
        let kind = r.kind();
        let cards = r.sections();
        let network = cards
            .iter()
            .flat_map(|card| &card.rows)
            .find(|(label, _)| *label == "Network")
            .and_then(|(_, value)| bounded(value));
        let first = cards.first().map(step_title);
        let title = match kind {
            ReviewKind::Transaction => first.unwrap_or("Public transaction"),
            ReviewKind::Delegation => first.unwrap_or("Account delegation"),
            ReviewKind::Private => "Private transaction",
            ReviewKind::Bundle => "Transaction bundle",
            ReviewKind::Message => "Message",
            ReviewKind::ViewingKey => "Viewing key export",
            ReviewKind::Account => "Share account",
            ReviewKind::Setup => "Account setup",
            ReviewKind::SignIn => "Sign-in",
        };
        let steps = match kind {
            ReviewKind::Transaction | ReviewKind::Bundle | ReviewKind::Delegation => {
                cards.iter().take(STEP_LIMIT).map(Step::public).collect()
            }
            _ => Vec::new(),
        };
        Self {
            at,
            route,
            outcome,
            kind: Some(kind),
            title: title.into(),
            network,
            client: Some(r.claimed_client().into()),
            fingerprint: Some(r.request_hash().into()),
            transaction_hash: None,
            step_count: cards.len(),
            steps,
            private: r.is_private(),
        }
    }

    fn outcome_label(&self) -> &'static str {
        if self.outcome != Outcome::Approved {
            return self.outcome.label();
        }
        match self.kind {
            Some(ReviewKind::Account) => "Shared",
            Some(ReviewKind::ViewingKey) => "Exported",
            Some(ReviewKind::SignIn | ReviewKind::Setup) => "Authorized",
            _ => "Signed",
        }
    }
}

impl Log {
    fn append(&mut self, mut entry: Entry) {
        if self.paused {
            return;
        }
        // Keep the snapshot bounded even for multi-action requests. Preserve
        // the real step count so detail can disclose any missing actions.
        let mut scratch = Zeroizing::new([0u8; 8192]);
        while !entry.steps.is_empty()
            && serde_json::to_writer(&mut &mut scratch[..], &entry).is_err()
        {
            entry.steps.pop();
        }
        self.entries.insert(0, entry);
        self.entries.truncate(LIMIT);
    }
}

/// A snapshot for one unlocked Home screen. Never cache the full log, the
/// decryption key or any activity in egui's persistent widget memory.
pub(super) struct Recent {
    entries: Result<Vec<Entry>>,
    paused: bool,
}

impl Recent {
    pub(super) fn load(wallet: &Wallet) -> Self {
        let log = storage::load(wallet.history_key());
        Self {
            paused: log.as_ref().is_ok_and(|log| log.paused),
            entries: log.map(|log| {
                // Preserve append order even if the system clock moved backwards.
                log.entries
                    .into_iter()
                    .filter(|entry| {
                        matches!(
                            entry.kind,
                            Some(
                                ReviewKind::Transaction
                                    | ReviewKind::Private
                                    | ReviewKind::Bundle
                                    | ReviewKind::Delegation
                            )
                        )
                    })
                    .take(3)
                    .collect()
            }),
        }
    }

    pub(super) fn show(&self, ui: &mut Ui) -> Option<Event> {
        recent::show(ui, self)
    }
}

pub(super) fn open(wallet: &Wallet, selection: Option<(&Recent, usize)>) -> Box<View> {
    // Reload on click. Another window may have recorded a decision or cleared
    // history, and the widget omits non-transaction requests.
    let mut view = View::new(storage::load(wallet.history_key()));
    if let Some((recent, slot)) = selection {
        if let Some(entry) = recent
            .entries
            .as_ref()
            .ok()
            .and_then(|items| items.get(slot))
        {
            view.reveal(entry);
        }
    }
    Box::new(view)
}

/// Capture only redacted fields and the independent storage key before
/// approval consumes the review. Drop signing keys before touching disk.
pub(super) struct Record {
    key: Zeroizing<[u8; 32]>,
    entry: Entry,
}

impl Record {
    pub(super) fn review(
        wallet: &Wallet,
        r: &Review,
        route: Route,
        outcome: Outcome,
        at: u64,
    ) -> Self {
        Self {
            key: Zeroizing::new(*wallet.history_key()),
            entry: Entry::reviewed(r, route, outcome, at),
        }
    }

    pub(super) fn blocked(wallet: &Wallet, route: Route, at: u64) -> Self {
        Self {
            key: Zeroizing::new(*wallet.history_key()),
            entry: Entry {
                at,
                route,
                outcome: Outcome::Blocked,
                kind: None,
                title: "Blocked request".into(),
                network: None,
                client: None,
                fingerprint: None,
                transaction_hash: None,
                step_count: 0,
                steps: Vec::new(),
                private: false,
            },
        }
    }

    pub(super) fn approved(mut self, hash: Option<String>) -> Self {
        self.entry.outcome = Outcome::Approved;
        if self.entry.kind == Some(ReviewKind::Transaction) {
            self.entry.transaction_hash = hash;
        }
        self
    }

    pub(super) fn save(self) -> Result<()> {
        storage::update(&self.key, |log| log.append(self.entry)).map(|_| ())
    }
}

#[cfg(test)]
pub(super) fn assert_single(key: &[u8; 32], route: Route, outcome: Outcome) {
    let log = storage::load(key).unwrap();
    assert_eq!(log.entries.len(), 1);
    assert_eq!(log.entries[0].route, route);
    assert_eq!(log.entries[0].outcome, outcome);
    assert!(log.entries[0].steps.is_empty());
}
