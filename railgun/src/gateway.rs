//! AnonRailgunGateway v3 normal withdrawals. Bind the payee and fee choices to
//! every proof in the ordered call, including separate broadcaster-fee proofs.
use crate::{
    display::{self, Section},
    keys::be,
    review::{fixed, Destination, Payment},
    Result,
};
use serde::Deserialize;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;

pub(super) const GATEWAY: [u8; 20] = [
    0xb2, 0x50, 0x58, 0xcc, 0xb4, 0x5e, 0x0c, 0xd7, 0xd5, 0x88, 0xe1, 0x8e, 0x23, 0xa1, 0xe0, 0x2b,
    0x85, 0xf5, 0x9f, 0x54,
];
pub(super) const REGISTRY: [u8; 20] = [
    0x68, 0xc4, 0x6f, 0x36, 0xd0, 0x27, 0x67, 0x1b, 0x43, 0x4a, 0x81, 0xb3, 0xc4, 0x96, 0xfd, 0x1d,
    0x74, 0x94, 0x69, 0xcf,
];

pub(super) fn word(n: u64) -> [u8; 32] {
    let mut buf = [0; 32];
    buf[24..].copy_from_slice(&n.to_be_bytes());
    buf
}
pub(super) fn address(a: &[u8; 20]) -> [u8; 32] {
    let mut buf = [0; 32];
    buf[12..].copy_from_slice(a);
    buf
}

/// Solidity abi.encode(bytes32,uint256,uint256,address,bytes32[][],uint256,
/// (address,uint16,address,bool,bool,bytes)). The NFT flag and data are empty.
pub fn gateway_hash(
    chain: u64,
    nullifiers: &[Vec<[u8; 32]>],
    recipient: &[u8; 20],
    integrator_fee_bp: u16,
    integrator: &[u8; 20],
    unwrap_native: bool,
) -> [u8; 32] {
    let mut hash = Keccak256::new();
    hash.update(Keccak256::digest(b"AnonRailgunGateway.normal-unshield.v3"));
    let n = nullifiers.len() as u64;
    let words = 1 + 2 * n + nullifiers.iter().map(|v| v.len() as u64).sum::<u64>();
    for field in [
        word(3),
        word(chain),
        address(&GATEWAY),
        word(7 * 32),
        word(n),
        word((7 + words) * 32),
        word(n),
    ] {
        hash.update(field);
    }
    let mut offset = n * 32;
    for tx in nullifiers {
        hash.update(word(offset));
        offset += (1 + tx.len() as u64) * 32;
    }
    for tx in nullifiers {
        hash.update(word(tx.len() as u64));
        for item in tx {
            hash.update(item);
        }
    }
    for field in [
        address(recipient),
        word(integrator_fee_bp.into()),
        address(integrator),
        word(unwrap_native.into()),
        word(0),
        word(6 * 32),
        word(0),
    ] {
        hash.update(field);
    }
    hash.finalize().into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Wire {
    recipient: String,
    #[serde(rename = "integratorFeeBP")]
    integrator_fee_bp: u16,
    integrator_fee_recipient: String,
    unwrap_native: bool,
}

pub(super) struct Gateway {
    recipient: [u8; 20],
    fee: u16,
    integrator: [u8; 20],
    unwrap: bool,
    // Pool fee rounds down on each proof. Gateway and integrator fees are
    // charged on the aggregate balance for each token, not on each proof.
    totals: BTreeMap<[u8; 32], (u128, u128, usize)>,
}

pub(super) fn fee(amount: u128, bp: u16) -> u128 {
    let bp = bp as u128;
    amount / 10_000 * bp + (amount % 10_000) * bp / 10_000
}
fn native(chain: u64, token: &[u8; 32]) -> Option<&'static str> {
    match (chain, hex::encode(&token[12..]).as_str()) {
        (1, "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2")
        | (8453, "4200000000000000000000000000000000000006")
        | (42161, "82af49447d8a07e3bd95bd0d56f35241523fbab1") => Some("ETH"),
        (137, "0d500b1d8e8ef31e21c99d1db9a6444d3adf1270") => Some("POL"),
        (56, "bb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c") => Some("BNB"),
        _ => None,
    }
}

pub(super) fn validate(value: &serde_json::Value, payments: &[Payment]) -> Result<Gateway> {
    let data = Wire::deserialize(value).map_err(|_| "Invalid gateway withdrawal parameters.")?;
    let chain = payments[0].chain;
    let recipient = fixed(&data.recipient)?;
    let integrator = fixed(&data.integrator_fee_recipient)?;
    if !matches!(chain, 1 | 56 | 137 | 8453 | 42161)
        || !display::valid_case(&data.recipient, &recipient)
        || !display::valid_case(&data.integrator_fee_recipient, &integrator)
        || [[0; 20], GATEWAY, REGISTRY].contains(&recipient)
        || integrator == GATEWAY
        || data.integrator_fee_bp > 40
        || (data.integrator_fee_bp == 0) != (integrator == [0; 20])
    {
        return Err("Unsupported gateway network, recipient or integrator fee.");
    }
    let nullifiers = payments
        .iter()
        .map(|p| p.nullifiers.iter().map(|n| be(*n)).collect())
        .collect::<Vec<_>>();
    let expected = gateway_hash(
        chain,
        &nullifiers,
        &recipient,
        data.integrator_fee_bp,
        &integrator,
        data.unwrap_native,
    );
    let mut totals = BTreeMap::new();
    for payment in payments {
        if payment.chain != chain
            || payment.adapt_contract != GATEWAY
            || payment.adapt_params != expected
            || payment.bundle_account.is_some()
            || payment.swap.is_some()
        {
            return Err("Gateway recipient, fees or proof order do not match the signed binding.");
        }
        let mut has_fee = false;
        for out in &payment.outputs {
            match out.destination {
                Destination::Broadcaster(_) => has_fee = true,
                Destination::Change => {}
                Destination::Unshield(to)
                    if to == GATEWAY && payment.unshield == 1 && out.value < (1u128 << 120) =>
                {
                    let (gross, net, count) =
                        totals.entry(out.token).or_insert((0u128, 0u128, 0usize));
                    *gross += out.value;
                    *net += out.value - fee(out.value, 25);
                    *count += 1;
                }
                _ => return Err("Gateway proof contains an unrelated payment."),
            }
        }
        if payment.unshield == 0 && !has_fee {
            return Err("Missing gateway fee or unshield output.");
        }
    }
    if totals.is_empty() || data.unwrap_native && !totals.keys().any(|t| native(chain, t).is_some())
    {
        return Err("Missing gateway withdrawal or wrapped-native asset.");
    }
    Ok(Gateway {
        recipient,
        fee: data.integrator_fee_bp,
        integrator,
        unwrap: data.unwrap_native,
        totals,
    })
}

impl Gateway {
    pub(super) fn describe(&self, card: &mut Section, p: &Payment) -> Result<()> {
        let token = &p.outputs[0].token;
        let meta = display::metadata(p.chain, &crate::hex0x(&token[12..]));
        let show = |amount| display::quantity(amount, meta);
        card.rows.push(("Gateway v3", display::checksum(&GATEWAY)));
        card.rows
            .push(("Payout recipient", display::checksum(&self.recipient)));
        if p.unshield == 0 {
            card.title = "Gateway network fee";
            card.notices.push(
                "This proof pays the broadcaster for the gateway withdrawal in this request.",
            );
            return Ok(());
        }
        card.title = "Gateway withdrawal";
        let amount = p.outputs.last().ok_or("Missing unshield.")?.value;
        let &(gross, net, count) = self.totals.get(token).ok_or("Missing payout totals.")?;
        let base = fee(net, 13);
        let integrator = fee(net, self.fee);
        let payout = net - base - integrator;
        let asset = self.unwrap.then(|| native(p.chain, token)).flatten();
        let received = display::quantity(payout, asset.map(|s| (s, 18)).or(meta));
        if count > 1 {
            card.rows.push(("Gross across proofs", show(gross)));
            card.notices.push("The estimated payout and fees combine all withdrawals of this token. Count the payout only once.");
        }
        card.rows.push(("Est. pool fee · 0.25%", show(gross - net)));
        card.rows.push(("Est. gateway fee · 0.13%", show(base)));
        if self.fee != 0 {
            card.rows.push((
                "Est. integrator fee",
                format!("{} · {} bp", show(integrator), self.fee),
            ));
            card.rows
                .push(("Integrator", display::checksum(&self.integrator)));
        }
        card.rows.push(("Est. recipient gets", received));
        card.details
            .push(("Gross withdrawal", format!("{amount} base units")));
        card.notices.push("This payout is public.");
        Ok(())
    }
}
