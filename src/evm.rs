//! Reconstruct the type-2 or type-4 transaction from exactly the fields used for review.
//! No input for a remote summary, token symbol, hash, arbitrary message or ABI.
pub(crate) mod setup;
use crate::{bundles, shields, vault::Wallet, Result};
use anon_railgun::display::{checksum, metadata, network, valid_case, Section};
use k256::ecdsa::{SigningKey, VerifyingKey};
use rlp::RlpStream;
use ruint::aliases::U256;
use serde::Deserialize;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Wire {
    account: String,
    chain_id: u64,
    nonce: String,
    max_priority_fee_per_gas: String,
    max_fee_per_gas: String,
    gas_limit: String,
    to: String,
    value: String,
    data: String,
    #[serde(default, rename = "authorizationList")]
    _authorization_list: Option<Value>,
    #[serde(default, rename = "related")]
    _related: Option<Value>,
    #[serde(default, rename = "shield")]
    _shield: Option<Value>,
    #[serde(default, rename = "bundle")]
    _bundle: Option<Value>,
}

pub(crate) struct Transaction {
    chain: u64,
    nonce: u64,
    tip: u128,
    cap: u128,
    gas: u64,
    to: [u8; 20],
    value: U256,
    data: Vec<u8>,
    auth: bundles::AuthList,
}

pub(crate) fn decimal(n: &str) -> Result<U256> {
    if n.is_empty()
        || n.len() > 78
        || n.len() > 1 && n.starts_with('0')
        || !n.bytes().all(|c| c.is_ascii_digit())
    {
        return Err("Use canonical decimal strings for transaction quantities.");
    }
    U256::from_str_radix(n, 10).map_err(|_| "Transaction number too large.")
}
fn bytes(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.strip_prefix("0x").ok_or("Expected 0x-prefixed bytes.")?)
        .map_err(|_| "Invalid hexadecimal bytes.")
}
fn calldata(s: &str) -> Result<Vec<u8>> {
    // Allow 65,535 bytes and the mandatory 0x prefix.
    if s.len() > 2 + 65_535 * 2 {
        return Err("Public transaction calldata exceeds 65,535 bytes.");
    }
    bytes(s)
}
pub(crate) fn units(value: U256, precision: usize, symbol: &str) -> String {
    let mut digits = value.to_string();
    if digits.len() <= precision {
        digits = format!("{}{}", "0".repeat(precision + 1 - digits.len()), digits);
    }
    digits.insert(digits.len() - precision, '.');
    format!(
        "{} {symbol}",
        digits.trim_end_matches('0').trim_end_matches('.')
    )
}

/// Only expose canonical, bounded facts. Never label an unknown selector as a
/// function, interpret unknown arguments, or display arbitrary caller text.
pub(crate) fn rejected_call(p: &Value) -> Option<Section> {
    let wire = Wire::deserialize(p).ok()?;
    let target: [u8; 20] = bytes(&wire.to).ok()?.try_into().ok()?;
    let data = calldata(&wire.data).ok()?;
    let mut card = Section {
        title: "Rejected call",
        rows: vec![
            (
                "Network",
                format!("{} · Chain {}", network(wire.chain_id), wire.chain_id),
            ),
            ("Target", checksum(&target)),
            (
                "Native value",
                format!("{} wei", decimal(&wire.value).ok()?),
            ),
            ("Calldata size", format!("{} bytes", data.len())),
        ],
        ..Default::default()
    };
    if let Some(selector) = data.get(..4) {
        card.rows
            .push(("Selector", format!("0x{}", hex::encode(selector))));
    }
    if data.len() <= 256 {
        card.details
            .push(("Calldata", format!("0x{}", hex::encode(&data))));
    } else {
        card.details.push((
            "Calldata Keccak-256",
            format!("0x{}", hex::encode(Keccak256::digest(&data))),
        ));
    }
    Some(card)
}

pub(crate) fn review(wallet: &Wallet, p: &Value) -> Result<(Transaction, Vec<Section>)> {
    const RANGE: &str = "Fee, gas or nonce out of range.";
    let w = Wire::deserialize(p).map_err(|_| {
        "Expected a type 2 or type 4 transaction with an empty access list (omit the list)."
    })?;
    if !wallet.matches_address(&w.account) {
        return Err("Wrong public account.");
    }
    let symbol = native_symbol(w.chain_id)?;
    let nonce = decimal(&w.nonce)?.try_into().map_err(|_| RANGE)?;
    let (auth, auth_cards) =
        bundles::AuthList::review(wallet, p.get("authorizationList"), w.chain_id, nonce)?;
    let tx = Transaction {
        chain: w.chain_id,
        nonce,
        tip: decimal(&w.max_priority_fee_per_gas)?
            .try_into()
            .map_err(|_| RANGE)?,
        cap: decimal(&w.max_fee_per_gas)?.try_into().map_err(|_| RANGE)?,
        gas: decimal(&w.gas_limit)?.try_into().map_err(|_| RANGE)?,
        to: bytes(&w.to)?
            .try_into()
            .map_err(|_| "Expected a 20-byte destination.")?,
        value: decimal(&w.value)?,
        data: calldata(&w.data)?,
        auth,
    };
    if tx.tip > tx.cap || tx.cap == 0 || tx.gas < 21000 || tx.nonce == u64::MAX || tx.to == [0; 20]
    {
        return Err("Invalid fee, gas, nonce or recipient.");
    }
    let fee = U256::from(tx.gas) * U256::from(tx.cap);
    let total = tx.value.checked_add(fee).ok_or(RANGE)?;
    if !valid_case(&w.to, &tx.to) {
        return Err("Incorrect destination checksum.");
    }
    let type4 = !tx.auth.is_empty();
    if type4 {
        let intrinsic = 21000
            + 25000 * tx.auth.len() as u64
            + tx.data
                .iter()
                .map(|b| if *b == 0 { 4u64 } else { 16 })
                .sum::<u64>();
        if tx.gas < intrinsic {
            return Err("Gas limit below type 4 intrinsic cost.");
        }
    }
    let shield = p.get("shield").map(shields::Shield::parse).transpose()?;
    let mut sections = if let Some(result) =
        bundles::review_call(wallet, tx.chain, &tx.to, tx.value, &tx.data, &tx.auth, p)
    {
        if shield.is_some() {
            return Err("Unexpected outer shield opening.");
        }
        result?
    } else {
        vec![review_leaf(
            tx.chain,
            &tx.to,
            tx.value,
            &tx.data,
            shield.as_ref(),
            wallet.private.as_deref(),
        )?]
    };
    let card = sections.first_mut().ok_or("Empty public review.")?;
    let mut header = vec![
        (
            "Network",
            format!("{} · Chain {}", network(tx.chain), tx.chain),
        ),
        ("From", wallet.display_address()),
    ];
    if p.get("related").is_none() && tx.auth.links_accounts(wallet) {
        card.notices
            .push("This transaction publicly links the sender and the sponsored accounts.");
    }
    if tx.auth.len() == 2 {
        header.push(("Authorizations", "EIP-7702 · 2 accounts".into()));
        card.notices.push("Each authorization is processed independently. One can take effect even if the other is skipped or this transaction reverts.");
    } else if type4 {
        header.push(("Authorization", "EIP-7702 · Review delegation below".into()));
    }
    header.append(&mut card.rows);
    card.rows = header;
    let envelope = if type4 { "EIP-7702" } else { "EIP-1559" };
    let mut details = vec![
        ("Envelope", format!("{envelope} · Empty access list")),
        ("Nonce", tx.nonce.to_string()),
        ("Gas limit", tx.gas.to_string()),
        ("Max fee per gas", format!("{} wei", tx.cap)),
        ("Max priority fee", format!("{} wei per gas", tx.tip)),
        ("Native value", format!("{} wei", tx.value)),
    ];
    details.append(&mut card.details);
    card.details = details;
    card.rows
        .push(("Max execution fee", units(fee, 18, symbol)));
    if !tx.value.is_zero() {
        card.rows
            .push(("Value + max fee", units(total, 18, symbol)));
    }
    if matches!(tx.chain, 10 | 42161 | 8453) {
        card.notices
            .push("Rollup data fees may be additional. The signer cannot quote them offline.");
    }
    if tx.auth.pending() {
        card.details.push((
            "Signing digest",
            "Computed after the approved authorizations are signed.".into(),
        ));
    } else {
        card.details.push((
            "Signing digest",
            format!("0x{}", hex::encode(Keccak256::digest(tx.encode(None)?))),
        ));
    }
    sections.extend(auth_cards);
    Ok((tx, sections))
}

pub(crate) fn native_symbol(chain: u64) -> Result<&'static str> {
    match chain {
        1 | 10 | 42161 | 8453 | 11155111 => Ok("ETH"),
        56 => Ok("BNB"),
        137 => Ok("POL"),
        _ => Err("This public network is unsupported."),
    }
}

/// Every inner call goes through the same decoder as a top-level payment.
/// Never drop an unrecognized child or accept arbitrary nested wrappers.
pub(crate) fn review_leaf(
    chain: u64,
    to: &[u8; 20],
    value: U256,
    data: &[u8],
    shield: Option<&shields::Shield>,
    private: Option<&anon_railgun::Wallet>,
) -> Result<Section> {
    let symbol = native_symbol(chain)?;
    if *to == [0; 20] {
        return Err("Zero destination refused.");
    }
    if let Some(result) = shields::review(chain, to, value, data, shield, private) {
        let mut card = result?;
        card.details.push((
            "Calldata hash",
            format!("0x{}", hex::encode(Keccak256::digest(data))),
        ));
        return Ok(card);
    }
    if shield.is_some() {
        return Err("Unrelated shield opening refused.");
    }
    if let Some(card) = crate::extra_calls::review(chain, to, value, data) {
        return card;
    }
    let target = checksum(to);
    let pinned = metadata(chain, &target);
    let mut card = Section::default();
    if data.is_empty() {
        if value.is_zero() {
            return Err("Empty payment refused.");
        }
        if pinned.is_some() {
            return Err(
                "Native payment to a known token contract. Request an explicit supported call.",
            );
        }
        card.title = "Send";
        card.amount = Some(units(value, 18, symbol));
        card.asset = Some(symbol);
        card.rows.push(("To", target));
        card.notices
            .push("Empty calldata. The recipient could be a contract and run code when paid.");
        card.details
            .push(("Call", "Native transfer · No calldata".into()));
    } else {
        let (token, precision) =
            pinned.ok_or("Unrecognized contract. The selector alone cannot identify this call.")?;
        // Only chain/address pairs also recognized as WrappedNative deployments
        // by the SDK. A Token.deposit ABI match is insufficient.
        let wrapped = matches!(
            (chain, target.to_ascii_lowercase().as_str()),
            (1, "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2")
                | (8453, "0x4200000000000000000000000000000000000006")
                | (42161, "0x82af49447d8a07e3bd95bd0d56f35241523fbab1")
                | (137, "0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270")
                | (56, "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c")
                | (11155111, "0xfff9976782d46cc05630d1f6ebab18b2324d6b14")
        );
        card.asset = Some(token);
        match data {
            [0xd0, 0xe3, 0x0d, 0xb0] if wrapped && !value.is_zero() => {
                card.title = "Wrap";
                card.asset = Some(symbol);
                card.amount = Some(units(value, 18, symbol));
                card.rows.push(("Receive", units(value, precision, token)));
                card.details.push(("Call", "deposit()".into()));
            }
            [0x2e, 0x1a, 0x7d, 0x4d, word @ ..]
                if wrapped && word.len() == 32 && value.is_zero() =>
            {
                let amount = U256::from_be_slice(word);
                if amount.is_zero() {
                    return Err("Empty withdrawal refused.");
                }
                card.title = "Unwrap";
                card.amount = Some(units(amount, precision, token));
                card.rows.push(("Receive", units(amount, 18, symbol)));
                card.details.push(("Call", "withdraw(uint256)".into()));
                card.details
                    .push(("Token amount", format!("{amount} base units")));
            }
            [_, _, _, _, args @ ..] if args.len() == 64 && value.is_zero() => {
                if args[..12] != [0; 12] || args[12..32] == [0; 20] {
                    return Err("Invalid address padding or zero recipient.");
                }
                let recipient = checksum(args[12..32].try_into().unwrap());
                let amount = U256::from_be_slice(&args[32..]);
                card.amount = Some(units(amount, precision, token));
                match &data[..4] {
                    [0xa9, 0x05, 0x9c, 0xbb] if !amount.is_zero() => {
                        card.title = "Send";
                        card.rows.push(("To", recipient));
                        card.details
                            .push(("Call", "transfer(address,uint256)".into()));
                    }
                    [0x09, 0x5e, 0xa7, 0xb3] => {
                        if amount.is_zero() {
                            card.title = "Revoke token allowance";
                        } else {
                            card.title = "Set allowance to";
                            card.notices.push("The spender can take up to this amount without asking again. They could also use an existing allowance before this change takes effect.");
                        }
                        card.rows.push(("Spender", recipient));
                        card.details
                            .push(("Call", "approve(address,uint256)".into()));
                    }
                    _ => return Err("Unsupported token action or empty transfer."),
                }
                card.details
                    .push(("Token amount", format!("{amount} base units")));
            }
            _ => {
                return Err("Unsupported call, noncanonical encoding or unexpected attached funds.")
            }
        }
        card.rows.push(("Token contract", target));
        card.details
            .push(("Selector", format!("0x{}", hex::encode(&data[..4]))));
        card.details
            .push(("Calldata", format!("0x{}", hex::encode(data))));
    }
    Ok(card)
}

fn add_number(stream: &mut RlpStream, n: &[u8]) {
    let start = n.iter().position(|b| *b != 0).unwrap_or(n.len());
    stream.append(&&n[start..]);
}
impl Transaction {
    fn encode(&self, signature: Option<([u8; 64], u8)>) -> Result<Vec<u8>> {
        let mut r = RlpStream::new_list(
            9 + usize::from(!self.auth.is_empty()) + if signature.is_some() { 3 } else { 0 },
        );
        r.append(&self.chain).append(&self.nonce);
        add_number(&mut r, &self.tip.to_be_bytes());
        add_number(&mut r, &self.cap.to_be_bytes());
        r.append(&self.gas).append(&self.to.as_slice());
        add_number(&mut r, &self.value.to_be_bytes::<32>());
        r.append(&self.data.as_slice()).begin_list(0);
        self.auth.append(&mut r)?;
        if let Some((sig, parity)) = signature {
            r.append(&parity);
            add_number(&mut r, &sig[..32]);
            add_number(&mut r, &sig[32..]);
        }
        let mut encoded = vec![if self.auth.is_empty() { 2u8 } else { 4u8 }];
        encoded.extend_from_slice(&r.out());
        Ok(encoded)
    }
    pub(crate) fn sign(mut self, wallet: &Wallet) -> Result<Value> {
        self.auth.complete(wallet)?;
        let signature = sign(&wallet.evm, &self.encode(None)?)?;
        let raw = self.encode(Some(signature))?;
        Ok(
            json!({"signedTransaction":format!("0x{}",hex::encode(&raw)),
                  "transactionHash":format!("0x{}",hex::encode(Keccak256::digest(&raw)))}),
        )
    }
}
pub(crate) fn sign(key: &SigningKey, preimage: &[u8]) -> Result<([u8; 64], u8)> {
    let hash = Keccak256::new_with_prefix(preimage);
    let (signature, rec) = key
        .sign_digest_recoverable(hash.clone())
        .map_err(|_| "Signing failed.")?;
    if rec.to_byte() > 1
        || VerifyingKey::recover_from_digest(hash, &signature, rec)
            .ok()
            .as_ref()
            != Some(key.verifying_key())
    {
        return Err("Signature verification failed.");
    }
    Ok((signature.to_bytes().into(), rec.to_byte()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Enrollment {
    account: String,
    device_public_key: String,
    timestamp_ms: u64,
}
pub(crate) struct Authorization {
    message: String,
    issued: u64,
}
fn key_fingerprint(public: &[u8]) -> Result<String> {
    if public.len() != 65 || public[0] != 4 || p256::PublicKey::from_sec1_bytes(public).is_err() {
        return Err("Expected an uncompressed P-256 public key.");
    }
    let encoded = data_encoding::BASE32_NOPAD.encode(&sha2::Sha256::digest(public));
    Ok((0..25)
        .step_by(5)
        .map(|i| &encoded[i..i + 5])
        .collect::<Vec<_>>()
        .join("-"))
}
fn issued_at(milliseconds: u64, now: u64) -> Result<(u64, String)> {
    let issued = milliseconds / 1000;
    if now.abs_diff(issued) > 90 {
        return Err("Device enrollment time differs from this clock.");
    }
    let utc =
        time::OffsetDateTime::from_unix_timestamp(issued.try_into().map_err(|_| "Invalid date.")?)
            .map_err(|_| "Invalid date.")?
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| "Invalid date.")?;
    Ok((issued, utc))
}
pub(crate) fn enroll(wallet: &Wallet, param: &Value, now: u64) -> Result<(Authorization, Section)> {
    let req = Enrollment::deserialize(param).map_err(|_| "Invalid enrollment fields.")?;
    let address = wallet.address();
    if !wallet.matches_address(&req.account) {
        return Err("Wrong account for sign-in.");
    }
    let public = bytes(&req.device_public_key)?;
    let fingerprint = key_fingerprint(&public)?;
    let (issued, utc) = issued_at(req.timestamp_ms, now)?;
    let message=format!("Anon sign-in key v1\nAllow this device to sign in to the Anon account of this address.\nAddress: {address}\nKey: {fingerprint}\nIssued: {utc}");
    let card = Section {
        title: "Authorize sign-in",
        rows: vec![("Account", wallet.display_address()), ("Device fingerprint",fingerprint), ("Issued",utc)],
        notices: vec!["Compare the request fingerprint. This device can start new sessions and change your payment addresses. Only approve your own device."],
        details: vec![("Sign-in message", message.clone()), ("Device key", format!("0x{}",hex::encode(public)))],
        ..Default::default()
    };
    Ok((Authorization { message, issued }, card))
}
impl Authorization {
    pub(crate) fn expires_at(&self) -> u64 {
        self.issued + 91
    }
    pub(crate) fn sign(self, key: &SigningKey, now: u64) -> Result<Value> {
        if self.issued.abs_diff(now) > 90 {
            return Err("Expired enrollment. Request a new one.");
        }
        let input = format!(
            "\x19Ethereum Signed Message:\n{}{}",
            self.message.len(),
            self.message
        );
        let (sig, parity) = sign(key, input.as_bytes())?;
        let mut result = sig.to_vec();
        result.push(27 + parity);
        Ok(json!({"walletSignature":format!("0x{}",hex::encode(result))}))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn public_calldata_limit_counts_decoded_bytes() {
        let mut raw = format!("0x{}", "cd".repeat(65_535));
        assert_eq!(super::calldata(&raw).unwrap().len(), 65_535);
        raw.push_str("00");
        assert!(super::calldata(&raw).is_err());
    }
}
