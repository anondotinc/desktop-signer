//! Cross-file equivalent of Ledger's private-fee tie. The tag is local to
//! this signer and domain and is never a valid EVM or RAILGUN signature.
use super::*;
use abi::Cursor;
use anon_railgun::display::metadata;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use zeroize::Zeroizing;

const BAD: &str = "Execute requires exactly the private fee approved by this account.";
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Fee {
    chain_id: u64,
    account: String,
    fingerprint: String,
    bound_hash: String,
    contract: String,
    value: String,
    recipient: String,
}
fn mac(key: &SigningKey, fee: &Fee) -> Result<Hmac<Sha256>> {
    let mut secret = Zeroizing::new([0u8; 32]);
    let seed = Zeroizing::new(key.to_bytes());
    hkdf::Hkdf::<Sha256>::new(None, seed.as_ref())
        .expand(
            b"anon-desktop/relay-adapt-7702/approved-private-fee/v1",
            secret.as_mut(),
        )
        .map_err(|_| BAD)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_ref()).map_err(|_| BAD)?;
    mac.update(&serde_json::to_vec(fee).map_err(|_| BAD)?);
    Ok(mac)
}
/// Called exclusively on trusted, freshly produced private signing output.
pub(crate) fn seal_receipts(key: &SigningKey, result: &mut Value) -> Result<()> {
    for signature in result
        .get_mut("signatures")
        .and_then(Value::as_array_mut)
        .ok_or(BAD)?
    {
        let clear = signature
            .get_mut("clearSign")
            .and_then(Value::as_object_mut)
            .ok_or(BAD)?;
        if let Some(mut info) = clear.remove("feeInfo") {
            let fee = Fee::deserialize(&info).map_err(|_| BAD)?;
            let tag = mac(key, &fee)?.finalize().into_bytes();
            info["tag"] = json!(hex0x(&tag));
            clear.insert("feeReceipt".into(), info);
        }
    }
    Ok(())
}

fn validate_receipt(key: &SigningKey, v: &Value) -> Result<Fee> {
    let mut data = v.clone();
    let tag = data
        .as_object_mut()
        .and_then(|obj| obj.remove("tag"))
        .ok_or(BAD)?;
    let tag = fixed::<32>(tag.as_str().ok_or(BAD)?)?;
    let fee = Fee::deserialize(data).map_err(|_| BAD)?;
    mac(key, &fee)?.verify_slice(&tag).map_err(|_| BAD)?;
    Ok(fee)
}

/// Parse a single V2 Transaction tuple body, as in RelayAdapt7702.execute.
/// The proof coordinates are covered by the EIP-712 signature. The verifier
/// contract checks the SNARK. The offline signer checks all payment terms.
fn validate_proof(chain: u64, account: &Address, fee: &Fee, proof: &[u8]) -> Result<()> {
    let mut c = Cursor(proof);
    c.take(8 * 32)?; // Groth16 proof
    let root = c.take(32)?;
    c.expect(17 * 32)?;
    let commitments_offset = c.small()?;
    let bound_offset = c.small()?;
    // Unshield NONE still carries a preimage. Permit only empty data or the
    // fee token's ERC-20 address as emitted by the SDK.
    if c.take(64)? != [0; 64] {
        return Err(BAD);
    }
    let token = c.addr()?;
    if (token != [0; 20] && token != address(&fee.contract)?) || c.take(64)? != [0; 64] {
        return Err(BAD);
    }
    let n = c.small()?;
    if !(1..=4).contains(&n) {
        return Err(BAD);
    }
    let nullifiers = c.take(n * 32)?;
    if commitments_offset != proof.len() - c.0.len() {
        return Err(BAD);
    }
    let m = c.small()?;
    if !(1..=2).contains(&m) || n + m > 5 {
        return Err(BAD);
    }
    let commitments = c.take(m * 32)?;
    if bound_offset != proof.len() - c.0.len() {
        return Err(BAD);
    }
    let mut fingerprint = Keccak256::new();
    fingerprint.update(root);
    fingerprint.update(nullifiers);
    fingerprint.update(commitments);
    if fixed::<32>(&fee.fingerprint)? != <[u8; 32]>::from(fingerprint.finalize()) {
        return Err(BAD);
    }
    let mut bound = Keccak256::new();
    bound.update(abi::word(32));
    bound.update(c.0);
    if fixed::<32>(&fee.bound_hash)? != <[u8; 32]>::from(bound.finalize()) {
        return Err(BAD);
    }
    c.take(2 * 32)?; // authenticated tree and minimum gas price
    c.expect(0)?; // unshield NONE
    if c.number()? != U256::from(chain) || c.addr()? != *account || c.take(32)? != [0; 32] {
        return Err(BAD);
    }
    c.expect(7 * 32)?;
    c.expect(m)?; // number of ciphertexts == number of commitments
                  // The local, authenticated fee and change outputs have no memo or annotation.
    for i in 0..m {
        c.expect(m * 32 + i * 320)?;
    }
    for _ in 0..m {
        c.take(6 * 32)?;
        c.expect(256)?;
        c.expect(288)?;
        c.expect(0)?;
        c.expect(0)?;
    }
    if !c.0.is_empty() {
        return Err(BAD);
    }
    Ok(())
}
pub(super) fn validate(
    wallet: &Wallet,
    chain: u64,
    exec: &Execute,
    card: &mut Section,
) -> Result<()> {
    let fee = validate_receipt(&wallet.evm, &exec.receipt)?;
    if fee.chain_id != chain || !wallet.matches_address(&fee.account) {
        return Err(BAD);
    }
    validate_proof(chain, &address(&fee.account)?, &fee, &exec.proof)?;
    let amount = match metadata(chain, &fee.contract) {
        Some((ticker, decimals)) => evm::units(evm::decimal(&fee.value)?, decimals, ticker),
        None => {
            card.notices
                .push("Unknown fee token. Verify its contract and base units.");
            format!("{} base units", fee.value)
        }
    };
    card.rows.extend([
        ("Private fee", amount),
        ("Fee paid to", fee.recipient),
        ("Fee token", checksum(&address(&fee.contract)?)),
        ("Minimum gas limit", exec.min_gas.to_string()),
    ]);
    card.details.extend([
        ("Fee proof fingerprint", fee.fingerprint),
        ("Bound parameters hash", fee.bound_hash),
    ]);
    card.notices.push(
        "The fee matches a prior approval on this signer. Proof verification occurs on chain.",
    );
    Ok(())
}
