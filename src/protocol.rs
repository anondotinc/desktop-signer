//! Offline transport. File metadata and source claims are never proof of origin.
use crate::{bundles, device::DeviceSpec, evm, message, vault::Wallet, Result};
use anon_railgun::display::{network, Section};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

// Hex doubles the wire length of up to 65,535 calldata bytes. Reserve
// bounded space for the envelope, authorization list and proof openings.
pub const MAX_BYTES: usize = 192 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    version: u8,
    id: String,
    expires_at: u64,
    client: Client,
    method: String,
    params: Vec<Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Client {
    Web,
    Extension,
    Mobile,
    Cli,
}
impl Client {
    fn description(&self) -> &'static str {
        match self {
            Self::Web => "Web Dashboard",
            Self::Extension => "Extension",
            Self::Mobile => "Mobile",
            Self::Cli => "CLI",
        }
    }
}

enum Action {
    Account,
    View(crate::export::Recipient),
    Send(Box<evm::Transaction>),
    Bundle(Box<bundles::Approval>),
    Private(anon_railgun::Review),
    Enroll(evm::Authorization),
    Message(message::Message),
}
/// Classifies only locally decoded actions. Never infer disclosure policy from
/// a requester-supplied label or the presentation text of a review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
pub enum ReviewKind {
    Account,
    ViewingKey,
    Transaction,
    Bundle,
    Delegation,
    Private,
    Setup,
    SignIn,
    Message,
}

pub struct Review {
    id: String,
    source: String,
    account: String,
    device: Option<DeviceSpec>,
    private: Option<String>,
    expires: u64,
    hash: String,
    lines: Vec<String>,
    sections: Vec<Section>,
    action: Action,
    client: Client,
    method: String,
}
impl Review {
    pub fn kind(&self) -> ReviewKind {
        match self.action {
            Action::Account => ReviewKind::Account,
            Action::View(_) => ReviewKind::ViewingKey,
            Action::Send(_) => ReviewKind::Transaction,
            Action::Bundle(_) if self.method == "anon_signAuthorization" => ReviewKind::Delegation,
            Action::Bundle(_) => ReviewKind::Bundle,
            Action::Private(_) => ReviewKind::Private,
            Action::Enroll(_) if self.is_setup() => ReviewKind::Setup,
            Action::Enroll(_) => ReviewKind::SignIn,
            Action::Message(_) => ReviewKind::Message,
        }
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }
    pub fn hold_label(&self) -> &'static str {
        match self.action {
            Action::Account => "HOLD TO SHARE",
            Action::Message(_) => "HOLD TO SIGN",
            Action::View(_) => "HOLD TO EXPORT",
            Action::Send(_) | Action::Private(_) | Action::Bundle(_) => "HOLD TO SIGN",
            Action::Enroll(_) => "HOLD TO AUTHORIZE",
        }
    }
    pub fn lines(&self) -> &[String] {
        &self.lines
    }
    pub fn expires_at(&self) -> u64 {
        self.expires
    }
    pub fn request_id(&self) -> &str {
        &self.id
    }
    pub fn request_hash(&self) -> &str {
        &self.hash
    }
    pub fn claimed_client(&self) -> &str {
        self.client.description()
    }
    pub fn label(&self) -> &'static str {
        match self.action {
            Action::Account if self.device.is_some() => "Share account address",
            Action::Account => "Share account addresses",
            Action::Message(_) => "Review message",
            Action::View(_) => "Export viewing key",
            Action::Send(_) => "Sign public transaction",
            Action::Bundle(_) if self.method == "anon_signAuthorization" => "EIP-7702 delegation",
            Action::Bundle(_) => "Review bundle",
            Action::Private(_) => "Sign private transaction",
            Action::Enroll(_) if self.is_setup() => "Authorize account setup",
            Action::Enroll(_) => "Authorize sign-in",
        }
    }
    pub fn is_setup(&self) -> bool {
        self.method == "anon_authorizeSetup"
    }
    pub fn is_private(&self) -> bool {
        matches!(self.action, Action::Private(_))
    }
    /// Private signatures require a protected reply or an explicit offline file.
    pub fn transfer_reply_label(&self) -> Option<&'static str> {
        match self.action {
            Action::Account => Some("Account details"),
            Action::Send(_) => Some("Signed transaction"),
            Action::View(_) => Some("Encrypted viewing access"),
            Action::Enroll(_) => Some("Sign-in approval"),
            Action::Message(_) => Some("Signed message"),
            _ => None,
        }
    }
    /// What the secure transfer carries, and the name of its sealed reply.
    /// Everything else is refused there.
    pub fn protected_reply_label(&self) -> Option<&'static str> {
        match self.action {
            Action::Private(_) => Some("Encrypted private approval"),
            Action::View(_) => Some("Encrypted viewing access"),
            Action::Enroll(_) if self.is_setup() => Some("Encrypted setup approval"),
            Action::Enroll(_) => Some("Encrypted sign-in approval"),
            _ => None,
        }
    }
    pub fn sensitive_export(&self) -> bool {
        matches!(self.action, Action::View(_))
    }
    /// Single-use by construction. The desktop UI is the only consent surface.
    pub fn approve(self, wallet: &Wallet, now: u64) -> Result<Zeroizing<Vec<u8>>> {
        self.approve_with_hash(wallet, now).map(|(reply, _)| reply)
    }

    /// The hash of a signed public transaction can be matched against the
    /// wallet later. It is independent of the fingerprint of the request.
    pub fn approve_with_hash(
        self,
        wallet: &Wallet,
        now: u64,
    ) -> Result<(Zeroizing<Vec<u8>>, Option<String>)> {
        if now >= self.expires || self.expires - now > 600 {
            return Err("Request expired. Start a fresh review.");
        }
        if wallet.address() != self.source || wallet.private_address() != self.private {
            return Err("Wallet changed. Review cancelled.");
        }
        // Keep only the selector between review and approval. Re-derive from
        // the same unlocked vault, never from input supplied at approval time.
        let scoped = self
            .device
            .map(|spec| wallet.device_account(spec))
            .transpose()?;
        let wallet = scoped.as_ref().unwrap_or(wallet);
        if wallet.address() != self.account {
            return Err("Signing account changed. Review cancelled.");
        }
        let mut transaction_hash = None;
        let result = match self.action {
            Action::Account if self.device.is_some() => {
                let spec = self.device.ok_or("Missing device selector.")?;
                json!({"account":{"evmAddress":self.account,"railgunAddress":null,
                    "device":spec,"accountIndex":spec.index,"kind":"external","vendor":"anon-desktop"},
                    "methods":["anon_requestAccount","anon_signTransaction","anon_signAuthorization","anon_signBundle","anon_signMessage","anon_signPrivate"]})
            }
            Action::Account => {
                let mut methods = vec![
                    "anon_requestAccount",
                    "anon_authorizeSignIn",
                    "anon_signMessage",
                    "anon_signTransaction",
                    "anon_signAuthorization",
                    "anon_signBundle",
                ];
                if self.private.is_some() {
                    methods.extend([
                        "anon_exportViewingKey",
                        "anon_signPrivate",
                        "anon_authorizeSetup",
                    ]);
                }
                json!({"account":{"evmAddress":self.account,"railgunAddress":self.private,"accountIndex":wallet.index,
                        "kind":"external","vendor":"anon-desktop"},"methods":methods})
            }
            Action::View(recipient) => {
                let viewing = Zeroizing::new(
                    wallet
                        .private
                        .as_ref()
                        .ok_or("No private account.")?
                        .viewing_key()?,
                );
                recipient.seal(viewing, &self.hash)?
            }
            Action::Send(tx) => {
                let signed = tx.sign(wallet)?;
                transaction_hash = signed["transactionHash"].as_str().map(str::to_owned);
                signed
            }
            Action::Message(text) => text.sign(&wallet.evm)?,
            Action::Bundle(approval) => approval.sign(&wallet.evm)?,
            Action::Private(r) => {
                let mut signed = wallet
                    .private
                    .as_ref()
                    .ok_or("No private account.")?
                    .sign(r)?;
                bundles::seal_receipts(&wallet.evm, &mut signed)?;
                signed
            }
            Action::Enroll(auth) => auth.sign(&wallet.evm, now)?,
        };
        let mut reply =
            json!({"version":1,"id":self.id,"method":self.method,"requestHash":self.hash});
        reply["result"] = result;
        let mut out = Zeroizing::new(Vec::with_capacity(2048));
        let write = serde_json::to_writer(&mut *out, &reply);
        write.map_err(|_| "Could not encode response.")?;
        Ok((out, transaction_hash))
    }
}

fn request(bytes: &[u8], now: u64) -> Result<Request> {
    if bytes.len() > MAX_BYTES {
        return Err("Request exceeds 192 KiB.");
    }
    let Strict(value) = serde_json::from_slice(bytes)
        .map_err(|_| "Invalid JSON, duplicate field or non-integer number.")?;
    if !value.is_object() {
        return Err("Expected a request object.");
    }
    let r = Request::deserialize(value).map_err(|_| "Invalid request fields.")?;
    if r.version != 1
        || r.id.len() != 32
        || !r
            .id
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        return Err("Unsupported version or request ID.");
    }
    if r.expires_at <= now || r.expires_at - now > 600 {
        return Err("Expired request or deadline over ten minutes away.");
    }
    if r.params.len() != 1 || !r.params[0].is_object() {
        return Err("Expected one parameter object.");
    }
    Ok(r)
}

/// Safe diagnostics after dropping the wallet. This has no action or signing capability.
pub fn rejected_call(bytes: &[u8], now: u64) -> Option<Section> {
    let mut r = request(bytes, now).ok()?;
    if r.method != "anon_signTransaction" {
        return None;
    }
    r.params[0].as_object_mut()?.remove("device");
    evm::rejected_call(&r.params[0])
}

pub fn review(wallet: &Wallet, bytes: &[u8], now: u64) -> Result<Review> {
    review_input(wallet, bytes, now, false)
}
pub(crate) fn review_input(
    wallet: &Wallet,
    bytes: &[u8],
    now: u64,
    protected: bool,
) -> Result<Review> {
    let mut r = request(bytes, now)?;
    let source = wallet.address();
    let device = r.params[0]
        .as_object_mut()
        .ok_or("Missing request object.")?
        .remove("device")
        .map(DeviceSpec::try_from)
        .transpose()?;
    let p = &r.params[0];
    if device.is_some()
        && matches!(
            r.method.as_str(),
            "anon_exportViewingKey" | "anon_authorizeSignIn" | "anon_authorizeSetup"
        )
    {
        return Err("Viewing access and enrollment use the main account only.");
    }
    let scoped = device.map(|spec| wallet.device_account(spec)).transpose()?;
    let wallet = scoped.as_ref().unwrap_or(wallet);
    let account = wallet.address();
    let private = wallet.private_address();
    let mut expires = r.expires_at;
    let (action, mut sections) = match r.method.as_str() {
        "anon_requestAccount" if device.is_some() && p == &json!({}) => {
            let spec = device.ok_or("Missing device selector.")?;
            let card = Section {
                title: spec.label(),
                rows: vec![
                    ("Public address", wallet.display_address()),
                    ("Account index", spec.index.to_string()),
                ],
                notices: vec!["The requester can link this address to your session. This shares only the selected public address and its account details."],
                ..Default::default()
            };
            (Action::Account, vec![card])
        }
        "anon_signMessage" => {
            let (text, card) = message::review(wallet, p)?;
            (Action::Message(text), vec![card])
        }
        "anon_requestAccount" if p == &json!({}) => {
            let mut card = Section {
                title: "Share addresses",
                rows: vec![
                    ("Public address", wallet.display_address()),
                    ("Account index", wallet.index.to_string()),
                ],
                ..Default::default()
            };
            if let Some(addr) = private.as_ref() {
                card.rows.push(("Private address", addr.clone()));
                card.notices.push("This links your public and private addresses. Your viewing and spending keys stay here.");
            }
            (Action::Account, vec![card])
        }
        "anon_exportViewingKey" => {
            let addr = private
                .as_deref()
                .ok_or("This account has no viewing key.")?;
            let recipient = crate::export::Recipient::parse(p, addr)?;
            let card = Section {
                title: "Export viewing key",
                rows: vec![
                    ("Private address",addr.into()),
                    ("Access", "Past and future private activity".into()),
                    ("Duration", "Continues after you disconnect".into()),
                    ("Spending access", "None".into()),
                ],
                notices: vec!["Anyone with the receiving key can read your history indefinitely. Compare the request fingerprint on the receiving device before exporting."],
                details: vec![("Encryption key", recipient.public_key())],
                ..Default::default()
            };
            (Action::View(recipient), vec![card])
        }
        "anon_signTransaction" => {
            let (tx, cards) = evm::review(wallet, p)?;
            (Action::Send(Box::new(tx)), cards)
        }
        "anon_signBundle" | "anon_signAuthorization" => {
            let (approval, cards) = bundles::review(wallet, &r.method, p)?;
            (Action::Bundle(Box::new(approval)), cards)
        }
        "anon_signPrivate" => {
            let req = wallet
                .private
                .as_ref()
                .ok_or("This vault has only a public-chain key.")?
                .review(p)?;
            if let Some(account) = p["requests"][0].get("bundleAccount") {
                if account.as_str() != Some(&wallet.address()) {
                    return Err("Bundle fee must be for this account.");
                }
            } else if device.is_some() {
                return Err(
                    "A device selector on a private request requires a matching bundle fee.",
                );
            }
            if let Some(deadline) = req.valid_until() {
                if deadline <= now {
                    return Err("The payment or swap deadline has passed.");
                }
                expires = expires.min(deadline);
            }
            let sections = req.sections().to_vec();
            (Action::Private(req), sections)
        }
        "anon_authorizeSetup" => {
            if !protected {
                return Err("Use secure transfer for account setup.");
            }
            let (auth, card) = evm::setup::review(wallet, p, now)?;
            expires = expires.min(auth.expires_at());
            (Action::Enroll(auth), vec![card])
        }
        "anon_authorizeSignIn" => {
            let (auth, card) = evm::enroll(wallet, p, now)?;
            expires = expires.min(auth.expires_at());
            (Action::Enroll(auth), vec![card])
        }
        _ => return Err("Unsupported operation, parameters or account. No blind signing."),
    };
    let first = sections.first_mut().ok_or("Missing review details.")?;
    if let Some(spec) = device {
        first.account_role = Some(spec.role());
        let chain = u64::from(spec.chain_id);
        let mut identity = vec![];
        if !matches!(action, Action::Account) {
            identity.push((
                if matches!(action, Action::Private(_)) {
                    "Bundle fee for"
                } else {
                    "Signing account"
                },
                format!("{} · Index {}", spec.label(), spec.index),
            ));
        }
        identity.push(("Key purpose", spec.purpose_name().into()));
        identity.push(("Key network", format!("{} · Chain {chain}", network(chain))));
        identity.append(&mut first.rows);
        first.rows = identity;
        first.details.push(("Key path", spec.path()));
        if let Action::Private(_) = action {
            first.notices.push("This private account pays the fee. The selected device account authenticates the receipt for its bundle.");
        }
        let execution = p["chainId"].as_u64().or_else(|| {
            let hex = p["requests"][0]["boundParams"]["chainId"]
                .as_str()?
                .strip_prefix("0x")?;
            u64::from_str_radix(hex, 16).ok()
        });
        if execution.is_some_and(|execution| execution != chain) {
            first
                .notices
                .push("The execution network differs from the key network. Check both networks.");
        }
    }
    if matches!(action, Action::Send(_))
        && p["authorizationList"]
            .as_array()
            .is_some_and(|a| a.len() > 1)
    {
        first.caution.get_or_insert("I reviewed both accounts and understand that each delegation can take effect independently.");
    }
    Ok(Review {
        id: r.id,
        source,
        device,
        method: r.method,
        account,
        private,
        expires,
        action,
        lines: sections.iter().flat_map(Section::lines).collect(),
        sections,
        client: r.client,
        hash: hex::encode(Sha256::digest(bytes)),
    })
}

// Reject duplicate keys even inside a nested proof. Never allow a second
// parser to interpret the same transported bytes as a different transaction.
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}
struct StrictVisitor;
impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unambiguous request data")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Strict, E> {
        Ok(Strict(Value::Bool(v)))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Strict, E> {
        Ok(Strict(Value::Number(v.into())))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Strict, E> {
        Ok(Strict(Value::String(v.to_owned())))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Strict, A::Error> {
        let mut a = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            a.push(item);
        }
        Ok(Strict(Value::Array(a)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Strict, A::Error> {
        let mut obj = serde_json::Map::new();
        while let Some((key, Strict(value))) = map.next_entry::<String, Strict>()? {
            if obj.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate field"));
            }
        }
        Ok(Strict(Value::Object(obj)))
    }
}
