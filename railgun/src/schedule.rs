//! ScheduledPaymentAdapt v2, matching Ledger's SCHEDULE_DATA path for a
//! single RAILGUN proof. The adapter binds an execution window and a payee.
use crate::{
    display::{self, checksum, quantity, Section},
    gateway::{address, fee, word, GATEWAY, REGISTRY},
    keys::be,
    review::{fixed, Destination, Payment},
    Result, Wallet,
};
use serde::Deserialize;
use sha3::{Digest, Keccak256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const SCHEDULER: [u8; 20] = [
    0x85, 0x90, 0xcc, 0x12, 0x5e, 0xff, 0xf3, 0x2e, 0x03, 0x48, 0x34, 0x88, 0x73, 0xa9, 0xe9, 0x48,
    0x4c, 0xd7, 0x3b, 0x7c,
];
const INVALID: &str = "Invalid scheduled payment authorization.";
const WINDOW: &str = "Invalid scheduled payment window.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Authorization {
    random: String,
    execute_after: u64,
    execute_before: u64,
    recipient_address: String,
}

fn timestamp(seconds: u64) -> Result<String> {
    OffsetDateTime::from_unix_timestamp(seconds.try_into().map_err(|_| WINDOW)?)
        .map_err(|_| WINDOW)?
        .format(&Rfc3339)
        .map_err(|_| WINDOW)
}

fn binding(
    chain: u64,
    nullifiers: &[ark_bn254::Fr],
    authorization: &Authorization,
    recipient: &[u8; 20],
) -> Result<[u8; 32]> {
    // bytes31 is left aligned. The four words of the static Authorization
    // tuple are inline. The only dynamic member is bytes32[][] nullifiers.
    let mut nonce = [0; 32];
    nonce[..31].copy_from_slice(&fixed::<31>(&authorization.random)?);
    let mut hash = Keccak256::new();
    hash.update(Keccak256::digest(b"ScheduledPaymentAdapt.v2.private"));
    for item in [
        word(2),
        word(chain),
        address(&SCHEDULER),
        word(10 * 32),
        word(1),
        nonce,
        word(authorization.execute_after),
        word(authorization.execute_before),
        address(recipient),
        word(1),
        word(32),
        word(nullifiers.len() as u64),
    ] {
        hash.update(item);
    }
    for n in nullifiers {
        hash.update(be(*n));
    }
    Ok(hash.finalize().into())
}

pub(super) fn review(wallet: &Wallet, p: &Payment) -> Result<Section> {
    let raw = p
        .schedule
        .as_ref()
        .filter(|v| v.is_object())
        .ok_or(INVALID)?;
    let auth = Authorization::deserialize(raw).map_err(|_| INVALID)?;
    if !matches!(p.chain, 1 | 56 | 137 | 8453 | 42161) || p.adapt_contract != SCHEDULER {
        return Err("Unrecognized scheduled payment deployment.");
    }
    if auth.execute_before != 0 && auth.execute_before < auth.execute_after {
        return Err(WINDOW);
    }
    let after = if auth.execute_after == 0 {
        "Any time".to_owned()
    } else {
        timestamp(auth.execute_after)?
    };
    let before = if auth.execute_before == 0 {
        "Never".to_owned()
    } else {
        timestamp(auth.execute_before)?
    };
    let recipient = fixed(&auth.recipient_address)?;
    let public = recipient != [0; 20];
    if !display::valid_case(&auth.recipient_address, &recipient)
        || [GATEWAY, REGISTRY, SCHEDULER].contains(&recipient)
    {
        return Err("Invalid scheduled payment recipient.");
    }
    if binding(p.chain, &p.nullifiers, &auth, &recipient)? != p.adapt_params {
        return Err("Payment window, recipient or proof does not match the signed authorization.");
    }
    let (payment, extras) = p.outputs.split_last().ok_or(INVALID)?;
    let to = match &payment.destination {
        Destination::Unshield(address) if public && *address == SCHEDULER && p.unshield == 2 => {
            checksum(&recipient)
        }
        Destination::Transfer(payee, chain) if !public && p.unshield == 0 => {
            payee.address_for(*chain)
        }
        _ => return Err("Scheduled payout does not match the authorized route."),
    };
    if payment.value == 0 || p.outputs.iter().any(|o| o.value >= (1u128 << 120)) {
        return Err(INVALID);
    }
    let token = checksum(payment.token[12..].try_into().unwrap());
    let meta = display::metadata(p.chain, &token);
    let amount = |value| quantity(value, meta);
    let mut card = Section {
        title: if public {
            "Scheduled public payment"
        } else {
            "Scheduled private payment"
        },
        amount: Some(amount(payment.value)),
        asset: meta.map(|m| m.0),
        rows: vec![
            (
                "Network",
                format!("{} · Chain {}", display::network(p.chain), p.chain),
            ),
            ("Runs", "Once in the authorized window".into()),
            ("Not before", after),
            ("Expires", before),
            ("To", to),
            ("Token contract", token),
        ],
        details: vec![("Payment", format!("{} base units", payment.value))],
        ..Default::default()
    };
    if public {
        let pool = fee(payment.value, 25);
        let anon = fee(payment.value - pool, 13);
        let net = payment.value - pool - anon;
        if net == 0 {
            return Err("Empty scheduled payout.");
        }
        card.rows.push(("Pool fee (0.25%)", amount(pool)));
        card.rows.push(("Anon fee (0.13%)", amount(anon)));
        card.rows.push(("Estimated recipient payout", amount(net)));
        card.notices.push("The withdrawal is public.");
    } else {
        card.rows.push(("Recipient gets", amount(payment.value)));
    }
    let mut total = payment.value;
    // The shared parser enforces one asset, at most one broadcaster and one
    // change output in order. Never silently allow a second payment.
    for extra in extras {
        match &extra.destination {
            Destination::Broadcaster(to) => {
                total += extra.value;
                card.rows.push(("Broadcaster fee", amount(extra.value)));
                card.rows.push(("Fee paid to", to.address()));
                card.notices
                    .push("Verify the broadcaster address independently.");
            }
            Destination::Change => {
                card.rows.push(("Change to you", amount(extra.value)));
                card.details.push(("Change address", wallet.address()));
            }
            _ => return Err("A scheduled proof must contain exactly one payment."),
        }
    }
    card.rows.push(("Total spent", amount(total)));
    card.rows.push(("Anon scheduler", checksum(&SCHEDULER)));
    if meta.is_none() {
        card.notices
            .push("Unknown token. Check the full contract and base units.");
    }
    card.notices.push(if auth.execute_before==0 {
        "This payment has no expiry. A broadcaster can submit it after the start time without another approval."
    }else{
        "Signing authorizes one later submission. A broadcaster can execute it during this window without another approval."
    });
    Ok(card)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use zeroize::Zeroizing;
    fn wallet() -> Wallet {
        let words = bip39::Mnemonic::from_entropy(&[0; 16]).unwrap();
        let seed = Zeroizing::new(words.to_seed(""));
        Wallet::from_seed(&seed, 1).unwrap()
    }
    fn fixture(public: bool) -> Value {
        serde_json::from_str(if public {
            include_str!("../../tests/fixtures/schedule/public.json")
        } else {
            include_str!("../../tests/fixtures/schedule/private.json")
        })
        .unwrap()
    }
    #[test]
    fn private_and_redirect_match_sdk_schedule_params() {
        let w = wallet();
        for public in [true, false] {
            let reviewed = w.review(&fixture(public)).unwrap();
            let card = &reviewed.sections()[0];
            assert_eq!(reviewed.valid_until(), Some(1800172800));
            assert!(card.rows.contains(&("Total spent", "125.4 USDC".into())));
            assert!(card.rows.contains(&("Change to you", "24.6 USDC".into())));
            assert!(card.rows.contains(&if public {
                ("Estimated recipient payout", "124.525407 USDC".into())
            } else {
                ("Recipient gets", "125 USDC".into())
            }));
            assert!(w.sign(reviewed).is_ok());
        }
    }
    #[test]
    fn rejects_invalid_schedule_windows_payees_and_outputs() {
        let w = wallet();
        for (path, replacement) in [
            ("/schedule/executeBefore", json!(1800000000)),
            ("/schedule/executeAfter", json!(1800086401)),
            ("/schedule/executeBefore", json!(253402300800u64)),
            ("/schedule/random", json!("0xab")),
            ("/schedule/recipientAddress", json!(checksum(&GATEWAY))),
            ("/schedule/recipientAddress", json!(checksum(&REGISTRY))),
            ("/schedule/recipientAddress", json!(checksum(&[1; 20]))),
            ("/boundParams/unshield", json!(1)),
            ("/boundParams/chainId", json!("0xa")),
            ("/outputs/2/recipientAddress", json!(checksum(&[3; 20]))),
            ("/nullifiers/0", json!(crate::hex0x(&[4; 32]))),
        ] {
            let mut req = fixture(true);
            *req["requests"][0].pointer_mut(path).unwrap() = replacement;
            assert!(w.review(&req).is_err(), "{path}");
        }
        let mut req = fixture(false);
        let outputs = &mut req["requests"][0]["outputs"];
        outputs[1] = outputs[2].clone();
        assert!(w.review(&req).is_err());
    }
    #[test]
    fn open_ended_schedule_can_only_be_reviewed_with_explicit_warning() {
        let w = wallet();
        let mut req = fixture(false);
        let r = &mut req["requests"][0];
        r["schedule"]["executeBefore"] = json!(0);
        let auth = Authorization::deserialize(&r["schedule"]).unwrap();
        let nullifier = crate::review::field([5; 32]).unwrap();
        r["boundParams"]["adaptParams"] = json!(crate::hex0x(
            &binding(1, &[nullifier], &auth, &[0; 20]).unwrap()
        ));
        let reviewed = w.review(&req).unwrap();
        assert_eq!(reviewed.valid_until(), None);
        assert!(reviewed.sections()[0]
            .notices
            .iter()
            .any(|n| n.contains("no expiry")));
    }
}
