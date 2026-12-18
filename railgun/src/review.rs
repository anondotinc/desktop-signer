//! Decode a bounded, typed request before displaying any approval.
use std::collections::HashSet;

use ark_bn254::Fr;
use ark_ff::{PrimeField, Zero};
use bech32::{FromBase32, ToBase32, Variant};
use curve25519_dalek::{edwards::CompressedEdwardsY, traits::IsIdentity};
use serde::Deserialize;
use serde_json::Value;

use crate::{display, hex0x, keys::be, Recipient, Result, Wallet};

pub struct Review {
    lines: Vec<String>,
    sections: Vec<display::Section>,
    pub(super) owner: String,
    pub(super) payments: Vec<Payment>,
}

impl Review {
    pub fn sections(&self) -> &[display::Section] {
        &self.sections
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }
}

pub(super) struct Payment {
    pub root: Fr,
    pub nullifiers: Vec<Fr>,
    pub tree: u16,
    pub chain: u64,
    pub min_gas_price: u64,
    pub unshield: u8,
    pub adapt_contract: [u8; 20],
    pub adapt_params: [u8; 32],
    pub swap: Option<Value>,
    pub schedule: Option<Value>,
    pub bundle_account: Option<[u8; 20]>,
    pub outputs: Vec<Output>,
    pub wallet_source: [u8; 15],
}

pub(super) struct Output {
    pub token: [u8; 32],
    pub value: u128,
    pub destination: Destination,
}

pub(super) enum Destination {
    Broadcaster(Recipient),
    Change,
    Transfer(Recipient, u64),
    Npk(Recipient, u64, [u8; 16]),
    Unshield([u8; 20]),
}

impl Destination {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Broadcaster(_) => "broadcaster",
            Self::Change => "change",
            Self::Transfer(..) | Self::Npk(..) => "transfer",
            Self::Unshield(_) => "unshield",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    account: String,
    requests: Vec<RawRequest>,
    #[serde(default, deserialize_with = "optional_object")]
    gateway: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawRequest {
    merkle_root: String,
    nullifiers: Vec<String>,
    bound_params: Bound,
    outputs: Vec<RawOutput>,
    #[serde(default, deserialize_with = "optional_text")]
    wallet_source: Option<String>,
    #[serde(default, deserialize_with = "optional_object")]
    swap: Option<Value>,
    #[serde(default, deserialize_with = "optional_object")]
    schedule: Option<Value>,
    #[serde(default, deserialize_with = "optional_text")]
    bundle_account: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Bound {
    tree_number: u16,
    min_gas_price: String,
    unshield: u8,
    chain_id: String,
    #[serde(default, deserialize_with = "optional_text")]
    adapt_contract: Option<String>,
    #[serde(default, deserialize_with = "optional_text")]
    adapt_params: Option<String>,
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    deny_unknown_fields,
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum RawOutput {
    Broadcaster {
        token_hash: String,
        value: String,
        recipient_master_public_key: String,
        recipient_viewing_public_key: String,
    },
    Change {
        token_hash: String,
        value: String,
    },
    Transfer {
        token_hash: String,
        value: String,
        recipient0zk: String,
        #[serde(default)]
        output_type: u8,
        #[serde(default, deserialize_with = "optional_text")]
        memo: Option<String>,
    },
    Npk {
        token_hash: String,
        value: String,
        recipient0zk: String,
        random: String,
    },
    Unshield {
        token_hash: String,
        value: String,
        recipient_address: String,
    },
}

// Missing fields may default, but an explicit null is malformed.
fn optional_text<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn optional_object<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Value>, D::Error> {
    let v = Value::deserialize(d)?;
    if !v.is_object() {
        return Err(serde::de::Error::custom("Expected an object."));
    }
    Ok(Some(v))
}

pub(super) fn fixed<const N: usize>(text: &str) -> Result<[u8; N]> {
    let encoded = text.strip_prefix("0x").ok_or("Expected prefixed hex.")?;
    let mut out = [0; N];
    hex::decode_to_slice(encoded, &mut out).map_err(|_| "Incorrect hex value or width.")?;
    Ok(out)
}

pub(super) fn number(s: &str) -> Result<u128> {
    let digits = s.strip_prefix("0x").ok_or("Expected a hex integer.")?;
    if digits.is_empty() || digits.len() > 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid hex integer.");
    }
    u128::from_str_radix(digits, 16).map_err(|_| "Integer out of range.")
}

pub(super) fn field(bytes: [u8; 32]) -> Result<Fr> {
    let n = Fr::from_be_bytes_mod_order(&bytes);
    if n.is_zero() || be(n) != bytes {
        return Err("Expected a nonzero canonical field element.");
    }
    Ok(n)
}

const MASK: [u8; 8] = *b"railgun\0";

impl Recipient {
    fn new(master: [u8; 32], key: [u8; 32]) -> Result<Self> {
        let master = field(master)?;
        let viewing = CompressedEdwardsY(key)
            .decompress()
            .ok_or("Invalid viewing public key.")?;
        if viewing.compress().to_bytes() != key
            || viewing.is_identity()
            || !viewing.is_torsion_free()
        {
            return Err("Invalid viewing public key.");
        }
        Ok(Self { master, viewing })
    }

    pub(super) fn address(&self) -> String {
        self.address_for(u64::MAX)
    }

    pub(super) fn address_for(&self, network: u64) -> String {
        let mut payload = [0u8; 73];
        payload[0] = 1;
        payload[1..33].copy_from_slice(&be(self.master));
        payload[33..41].copy_from_slice(&(u64::from_be_bytes(MASK) ^ network).to_be_bytes());
        payload[41..].copy_from_slice(self.viewing.compress().as_bytes());
        bech32::encode("0zk", payload.to_base32(), Variant::Bech32m)
            .expect("0zk is a valid constant HRP")
    }

    fn decode(text: &str, chain: u64) -> Result<(Self, u64)> {
        const ERR: &str = "Invalid private address.";
        if text.len() != 127 || !text.is_ascii() || !text.starts_with("0zk1") {
            return Err(ERR);
        }
        let (hrp, words, variant) = bech32::decode(text).map_err(|_| ERR)?;
        let payload = Vec::<u8>::from_base32(&words).map_err(|_| ERR)?;
        if variant != Variant::Bech32m || hrp != "0zk" || payload.len() != 73 || payload[0] != 1 {
            return Err(ERR);
        }
        let network = u64::from_be_bytes(payload[33..41].try_into().map_err(|_| ERR)?)
            ^ u64::from_be_bytes(MASK);
        if network != u64::MAX && network != chain {
            return Err("Recipient is for a different network.");
        }
        let recipient = Self::new(
            payload[1..33].try_into().map_err(|_| ERR)?,
            payload[41..].try_into().map_err(|_| ERR)?,
        )?;
        // Review the canonical address for exactly the keys used for signing.
        // Keep any network restriction visible, including its checksum.
        if recipient.address_for(network) != text {
            return Err(ERR);
        }
        Ok((recipient, network))
    }
}

/// Bind the public shield note to the supplied network-specific 0zk address.
pub fn shield_npk(recipient: &str, chain: u64, random: [u8; 16]) -> Result<[u8; 32]> {
    let (to, _) = Recipient::decode(recipient, chain)?;
    Ok(be(crate::keys::poseidon(&[
        to.master,
        Fr::from_be_bytes_mod_order(&random),
    ])?))
}

pub fn unshield_commitment(
    recipient: &[u8; 20],
    token: &[u8; 20],
    value: u128,
) -> Result<[u8; 32]> {
    Ok(be(crate::keys::poseidon(&[
        Fr::from_be_bytes_mod_order(recipient),
        Fr::from_be_bytes_mod_order(token),
        Fr::from(value),
    ])?))
}

/// Only the desktop host adds the keyed receipt. Never authenticate fee data
/// supplied by the requesting app. All fields here are from the signed proof.
pub(super) fn fee_info(payment: &Payment, commitments: &[Fr], bound: [u8; 32]) -> Result<Value> {
    use sha3::{Digest, Keccak256};
    let account = payment.bundle_account.ok_or("Missing fee account.")?;
    let out = &payment.outputs[0];
    let Destination::Broadcaster(recipient) = &out.destination else {
        return Err("Missing broadcaster output.");
    };
    let mut fingerprint = Keccak256::new();
    fingerprint.update(be(payment.root));
    for item in payment.nullifiers.iter().chain(commitments) {
        fingerprint.update(be(*item));
    }
    Ok(serde_json::json!({
        "chainId":payment.chain, "account":hex0x(&account), "fingerprint":hex0x(&fingerprint.finalize()),
        "boundHash":hex0x(&bound),"contract":hex0x(&out.token[12..]),"value":out.value.to_string(),"recipient":recipient.address()
    }))
}

fn output(raw: RawOutput, chain: u64) -> Result<Output> {
    let (token, value, destination) = match raw {
        RawOutput::Broadcaster {
            token_hash,
            value,
            recipient_master_public_key,
            recipient_viewing_public_key,
        } => (
            token_hash,
            value,
            Destination::Broadcaster(Recipient::new(
                fixed(&recipient_master_public_key)?,
                fixed(&recipient_viewing_public_key)?,
            )?),
        ),
        RawOutput::Change { token_hash, value } => (token_hash, value, Destination::Change),
        RawOutput::Transfer {
            token_hash,
            value,
            recipient0zk,
            output_type,
            memo,
        } => {
            if output_type != 0 || memo.is_some_and(|text| text != "0x") {
                return Err("Only plain private transfers without memos are supported.");
            }
            let (recipient, network) = Recipient::decode(&recipient0zk, chain)?;
            (token_hash, value, Destination::Transfer(recipient, network))
        }
        RawOutput::Npk {
            token_hash,
            value,
            recipient0zk,
            random,
        } => {
            let (recipient, network) = Recipient::decode(&recipient0zk, chain)?;
            (
                token_hash,
                value,
                Destination::Npk(recipient, network, fixed(&random)?),
            )
        }
        RawOutput::Unshield {
            token_hash,
            value,
            recipient_address,
        } => {
            let address = fixed(&recipient_address)?;
            if !display::valid_case(&recipient_address, &address) {
                return Err("Incorrect unshield address checksum.");
            }
            if address == [0; 20] {
                return Err("Unshield to the zero address refused.");
            }
            (token_hash, value, Destination::Unshield(address))
        }
    };
    let token = fixed::<32>(&token)?;
    if token[..12] != [0; 12] || token == [0; 32] {
        return Err("Expected a nonzero ERC-20 token address.");
    }
    let value = number(&value)?;
    if value == 0 && !matches!(destination, Destination::Change) {
        return Err("Zero payment refused.");
    }
    // A private note holds a uint120. A larger value can be shown but never proved.
    if value >= 1u128 << 120 {
        return Err("Amount exceeds the private note limit.");
    }
    Ok(Output {
        token,
        value,
        destination,
    })
}

fn payment(raw: RawRequest, seen: &mut HashSet<[u8; 32]>) -> Result<Payment> {
    let n = raw.nullifiers.len();
    let m = raw.outputs.len();
    let bound = raw.bound_params;
    let adapt_contract = bound
        .adapt_contract
        .as_deref()
        .map(fixed::<20>)
        .transpose()?
        .unwrap_or_default();
    let adapt_params = bound
        .adapt_params
        .as_deref()
        .map(fixed::<32>)
        .transpose()?
        .unwrap_or_default();
    let bundle_account = raw.bundle_account.as_deref().map(fixed::<20>).transpose()?;
    if bound.unshield > 2 || (bound.unshield == 2 && raw.swap.is_none() && raw.schedule.is_none()) {
        return Err("Unrecognized withdrawal mode.");
    }
    let chain = number(&bound.chain_id)?;
    let gas = number(&bound.min_gas_price)?;
    if chain == 0 || chain > 9_007_199_254_740_991 || gas >= 1 << 48 {
        return Err("Invalid EVM chain ID or minimum gas price.");
    }
    let chain = chain as u64;
    let mut nullifiers = Vec::with_capacity(n);
    for input in raw.nullifiers {
        let bytes = fixed(&input)?;
        if !seen.insert(bytes) {
            return Err("Duplicate nullifier.");
        }
        nullifiers.push(field(bytes)?);
    }
    let outputs = raw
        .outputs
        .into_iter()
        .map(|item| output(item, chain))
        .collect::<Result<Vec<_>>>()?;
    let mut unshield = false;
    let mut rank = 0;
    for (i, out) in outputs.iter().enumerate() {
        if out.token != outputs[0].token {
            return Err("A proof must use one token.");
        }
        rank = match out.destination {
            Destination::Broadcaster(_) if rank == 0 => 1,
            Destination::Change if rank < 2 => 2,
            Destination::Transfer(..) => 3,
            Destination::Npk(..) if raw.swap.is_some() => 3,
            Destination::Unshield(_) if i + 1 == m => {
                unshield = true;
                3
            }
            _ => return Err("Invalid or repeated output role."),
        };
    }
    if unshield != (bound.unshield != 0) {
        return Err("The unshield flag and outputs disagree.");
    }
    Ok(Payment {
        root: field(fixed(&raw.merkle_root)?)?,
        nullifiers,
        tree: bound.tree_number,
        chain,
        min_gas_price: gas as u64,
        unshield: bound.unshield,
        adapt_contract,
        adapt_params,
        swap: raw.swap,
        schedule: raw.schedule,
        bundle_account,
        outputs,
        wallet_source: raw
            .wallet_source
            .as_deref()
            .map(fixed)
            .transpose()?
            .unwrap_or_default(),
    })
}

pub(super) fn parse(wallet: &Wallet, params: &Value) -> Result<Review> {
    const MALFORMED: &str = "Malformed private request or unsupported fields.";
    // Serde accepts positional arrays for structs. Require explicit names and
    // reject oversized lists before allocating per-group buffers.
    let groups = params["requests"].as_array().ok_or(MALFORMED)?;
    let count = groups.len();
    if !(1..=8).contains(&count) {
        return Err("Expected one to eight private proof groups.");
    }
    for group in groups {
        let inputs = group["nullifiers"].as_array().ok_or(MALFORMED)?;
        let outputs = group["outputs"].as_array().ok_or(MALFORMED)?;
        let (n, m) = (inputs.len(), outputs.len());
        if !(1..=4).contains(&n) || !(1..=3).contains(&m) || n + m > 5 {
            return Err("Unsupported V2 input or output count.");
        }
        if !group["boundParams"].is_object() || !outputs.iter().all(Value::is_object) {
            return Err(MALFORMED);
        }
    }
    let input = Params::deserialize(params).map_err(|_| MALFORMED)?;
    if input.account != wallet.address() {
        return Err("Private account mismatch.");
    }
    let mut seen = HashSet::new();
    let payments = input
        .requests
        .into_iter()
        .map(|raw| payment(raw, &mut seen))
        .collect::<Result<Vec<_>>>()?;
    let chain = payments[0].chain;
    let gateway = input
        .gateway
        .as_ref()
        .map(|value| crate::gateway::validate(value, &payments))
        .transpose()?;
    let mut sections = Vec::with_capacity(count);
    for (i, payment) in payments.iter().enumerate() {
        if chain != payment.chain {
            return Err("Mixed networks in one request.");
        }
        if payment.schedule.is_some() {
            if count != 1
                || gateway.is_some()
                || payment.bundle_account.is_some()
                || payment.swap.is_some()
            {
                return Err("A scheduled payment must be reviewed on its own.");
            }
            let mut card = crate::schedule::review(wallet, payment)?;
            card.rows.push(("From", input.account.clone()));
            proof_details(&mut card, payment);
            sections.push(card);
            continue;
        }
        if payment.swap.is_some() {
            if count != 1 || gateway.is_some() || payment.bundle_account.is_some() {
                return Err("A swap must be reviewed on its own.");
            }
            let mut card = crate::swaps::review(wallet, payment)?;
            card.rows.push(("From", input.account.clone()));
            proof_details(&mut card, payment);
            sections.push(card);
            continue;
        }
        if let Some(account) = payment.bundle_account {
            if count != 1
                || gateway.is_some()
                || account == [0; 20]
                || payment.adapt_contract != account
                || payment.adapt_params != [0; 32]
                || payment.unshield != 0
                || !matches!(payment.outputs[0].destination, Destination::Broadcaster(_))
                || payment
                    .outputs
                    .iter()
                    .skip(1)
                    .any(|o| !matches!(o.destination, Destination::Change))
                || !matches!(chain, 1 | 56 | 137 | 8453 | 42161)
            {
                return Err("Invalid private fee for a delegated bundle.");
            }
        } else if gateway.is_none()
            && (payment.adapt_contract != [0; 20] || payment.adapt_params != [0; 32])
        {
            return Err("Unknown or missing private adapter binding.");
        }
        let token: [u8; 20] = payment.outputs[0].token[12..]
            .try_into()
            .expect("20-byte token");
        let address = display::checksum(&token);
        let metadata = display::metadata(chain, &address);
        let mut payouts = payment.outputs.iter().filter(|o| {
            matches!(
                o.destination,
                Destination::Transfer(..) | Destination::Unshield(_)
            )
        });
        let single = payouts.next().filter(|_| payouts.next().is_none());
        let mut card = display::Section {
            title: match single.map(|o| &o.destination) {
                Some(Destination::Transfer(..)) => "Private transfer",
                Some(Destination::Unshield(_)) => "Public unshield",
                _ if payment
                    .outputs
                    .iter()
                    .any(|o| matches!(o.destination, Destination::Transfer(..))) =>
                {
                    "Multiple payouts"
                }
                _ if matches!(payment.outputs[0].destination, Destination::Broadcaster(_)) => {
                    "Broadcaster payment"
                }
                _ => "Private change",
            },
            asset: metadata.map(|(name, _)| name),
            amount: single.map(|o| display::quantity(o.value, metadata)),
            rows: vec![
                (
                    "Network",
                    format!("{} · Chain {chain}", display::network(chain)),
                ),
                ("Proof", format!("RAILGUN V2 · {} of {count}", i + 1)),
                ("From", input.account.clone()),
                (
                    "Inputs / outputs",
                    format!("{} / {}", payment.nullifiers.len(), payment.outputs.len()),
                ),
            ],
            ..Default::default()
        };
        if let Some(account) = payment.bundle_account {
            card.title = "Bundle network fee";
            card.rows
                .push(("Bundle account", display::checksum(&account)));
            card.notices.push("This authorizes a fee. Review the bundle calls and match this fee separately before signing the bundle.");
        }
        if count > 1 && i == 0 && gateway.is_none() {
            card.notices
                .push("Each proof can execute separately. Check every payment before signing.");
        }
        if metadata.is_none() {
            card.notices
                .push("Unknown token. Check the contract and base units independently.");
        }
        // Keep signed output order, even for multiple recipients or fee-only groups.
        for out in &payment.outputs {
            let amount = display::quantity(out.value, metadata);
            let raw = format!("{} base units", out.value);
            match &out.destination {
                Destination::Broadcaster(to) => {
                    card.rows.push(("Broadcaster fee", amount));
                    card.rows.push(("Fee paid to", to.address()));
                    card.details.push(("Fee payment", raw));
                    card.notices.push("The broadcaster address is unverified. Check the fee recipient independently.");
                }
                Destination::Change => {
                    card.rows.push(("Change to you", amount));
                    card.details.push(("Change", raw));
                    card.details.push(("Change address", input.account.clone()));
                }
                Destination::Transfer(to, network) => {
                    card.rows.push(("Recipient gets", amount));
                    card.rows.push(("To", to.address_for(*network)));
                    card.details.push(("Private transfer", raw));
                }
                Destination::Npk(..) => return Err("Swap output outside a swap."),
                Destination::Unshield(_) if gateway.is_some() => {}
                Destination::Unshield(to) => {
                    card.rows.push(("Before pool fee", amount));
                    card.rows.push(("Public recipient", display::checksum(to)));
                    card.details.push(("Public unshield", raw));
                    let pool = crate::gateway::fee(out.value, 25);
                    card.rows
                        .push(("Pool fee (0.25%)", display::quantity(pool, metadata)));
                    card.rows.push((
                        "Estimated payout",
                        display::quantity(out.value - pool, metadata),
                    ));
                    card.notices.push("This payout is public.");
                }
            }
        }
        if let Some(gateway) = &gateway {
            gateway.describe(&mut card, payment)?;
        }
        card.rows.push(("Token contract", address));
        // A debit is the sum of non-change outputs of this single-asset proof.
        // The host supplies nullifiers, never a trusted input balance.
        let debit = payment
            .outputs
            .iter()
            .filter(|o| !matches!(o.destination, Destination::Change))
            .try_fold(0u128, |sum, o| sum.checked_add(o.value))
            .ok_or("Proof debit exceeds the review range.")?;
        card.rows
            .push(("Debit excluding change", display::quantity(debit, metadata)));
        proof_details(&mut card, payment);
        sections.push(card);
    }
    Ok(Review {
        owner: input.account,
        payments,
        lines: sections.iter().flat_map(display::Section::lines).collect(),
        sections,
    })
}

fn proof_details(card: &mut display::Section, payment: &Payment) {
    if payment.adapt_contract != [0; 20] {
        card.details.extend([
            ("Adapt contract", display::checksum(&payment.adapt_contract)),
            ("Adapt parameters", hex0x(&payment.adapt_params)),
        ]);
    }
    card.details
        .push(("Input amounts", "Unavailable from nullifiers".into()));
    card.details.extend([
        ("Tree", payment.tree.to_string()),
        ("Min gas price", format!("{} wei", payment.min_gas_price)),
        ("Wallet source", hex0x(&payment.wallet_source)),
        ("Merkle root", hex0x(&be(payment.root))),
    ]);
    for nf in &payment.nullifiers {
        card.details.push(("Nullifier", hex0x(&be(*nf))));
    }
}
