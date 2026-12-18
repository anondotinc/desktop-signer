//! Ledger SIGN_MESSAGE clear-text subset. The supplied string is data only.
//! Keep fixed enrollment separate so this route cannot hide lasting access.
use crate::{evm, vault::Wallet, Result};
use anon_railgun::display::Section;
use k256::ecdsa::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    account: String,
    message: String,
}

pub(crate) struct Message(Vec<u8>);

const AUTHORITY: &str =
    "This text can change who signs in to an Anon account. It is never signed as a plain message.";
// Every text the Anon service accepts as account authority when the main key
// signs it. A new service template must be added here before it ships.
const RESERVED: [(&str, &str); 6] = [
    ("anon account setup", "Use the secure account setup review."),
    (
        "anon sign-in key",
        "Use the dedicated Anon sign-in review for device enrollment.",
    ),
    ("revoke all anon sign-in keys", AUTHORITY),
    ("login to anon.buzz", AUTHORITY),
    ("authorize new passkey", AUTHORITY),
    ("reset all passkeys", AUTHORITY),
];

pub(crate) fn review(wallet: &Wallet, param: &Value) -> Result<(Message, Section)> {
    let request = Request::deserialize(param).map_err(|_| "Invalid personal message.")?;
    if !wallet.matches_address(&request.account) {
        return Err("Wrong account for this message.");
    }
    let text = request.message;
    if !(1..=1024).contains(&text.len())
        || !text
            .bytes()
            .all(|b| b == b'\n' || (b' '..=b'~').contains(&b))
        || text.trim().is_empty()
    {
        return Err(
            "Expected a visible message of up to 1,024 printable ASCII bytes and line feeds.",
        );
    }
    let start = text.trim_start().to_ascii_lowercase();
    if let Some((_, reason)) = RESERVED
        .iter()
        .find(|(prefix, _)| start.starts_with(prefix))
    {
        return Err(reason);
    }
    let mut bytes = format!("\x19Ethereum Signed Message:\n{}", text.len()).into_bytes();
    bytes.extend_from_slice(text.as_bytes());
    let card = Section {
        title: "Sign a message",
        rows: vec![
            ("Account", wallet.display_address()),
            ("Valid on", "Every network".into()),
            ("Message size", format!("{} bytes", text.len())),
            ("Message text", text),
        ],
        notices: vec!["This text comes from the requester. A signature can sign you in or authorize an action. Check the complete message and its intended use."],
        caution: Some("I understand what this message authorizes on every network."),
        details: vec![
            ("Standard", "EIP-191 · personal_sign".into()),
            ("Signing digest", format!("0x{}",hex::encode(Keccak256::digest(&bytes)))),
        ],
        ..Default::default()
    };
    Ok((Message(bytes), card))
}

impl Message {
    pub(crate) fn sign(self, key: &SigningKey) -> Result<Value> {
        let (sig, parity) = evm::sign(key, &self.0)?;
        let mut bytes = sig.to_vec();
        bytes.push(27 + parity);
        Ok(json!({"signature":format!("0x{}",hex::encode(bytes))}))
    }
}
