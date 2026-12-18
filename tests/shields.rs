//! Synthetic ABI fixtures for shield and withdrawal review.
//! None of these requests are broadcast.
use anon_desktop_signer::{
    review,
    vault::{self, Import, Wallet},
    Result, Review,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const CLOCK: u64 = 1_800_000_000;
const SHIELD: &str = include_str!("fixtures/shields/shield.json");
const SHIELD_FEE: &str = include_str!("fixtures/shields/shield-fee.json");
const SELF: &str = include_str!("fixtures/shields/self.json");
const GATEWAY: &str = include_str!("fixtures/shields/gateway.json");
const TRANSFER: &str = include_str!("fixtures/shields/transact.json");
const DIRECT: &str = include_str!("fixtures/shields/direct.json");

fn wallet(index: u32) -> Wallet {
    let phrase = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    vault::seal(
        Import::Phrase {
            words: &phrase,
            passphrase: "",
            index,
        },
        "synthetic test password",
    )
    .unwrap()
    .0
}
fn fixture(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn inspect(w: &Wallet, mut p: Value) -> Result<Review> {
    p["account"] = json!(w.address());
    let wire = json!({"version":1,"id":"ab".repeat(16),"expiresAt":CLOCK+300,"client":"web","method":"anon_signTransaction","params":[p]});
    review(w, &serde_json::to_vec(&wire).unwrap(), CLOCK)
}
fn change(p: &mut Value, index: usize, replacement: u128) {
    let mut hex = p["data"].as_str().unwrap().to_string();
    let start = 10 + 64 * index;
    hex.replace_range(start..start + 64, &format!("{replacement:064x}"));
    p["data"] = json!(hex);
}

#[test]
fn sdk_encoded_public_calls_are_reviewed_and_signed() {
    let w = wallet(1);
    for (input, expected) in [
        (
            SHIELD,
            vec![
                "Shield 250 USDC",
                "Estimated arrival 249.050813 USDC",
                "Private recipient 0zk1",
                "Encrypted delivery cannot be verified",
            ],
        ),
        (
            SHIELD_FEE,
            vec!["Integrator fee 0.10%", "Estimated arrival 248.801438 USDC"],
        ),
        (
            SELF,
            vec![
                "Delivery Verified for this wallet",
                "Estimated arrival 249.375 USDC",
            ],
        ),
        (
            GATEWAY,
            vec![
                "Public recipient 0x8E7B",
                "Integrator fee 0.10%",
                "Estimated payout 99.520575 USDC",
                "Network fee only",
            ],
        ),
        (
            TRANSFER,
            vec!["Submit private proof", "RAILGUN V2", "Network fee only"],
        ),
        (
            DIRECT,
            vec![
                "Gross withdrawal 100 USDC",
                "Estimated payout 99.75 USDC",
                "Public recipient 0x8E7B",
            ],
        ),
    ] {
        let request = fixture(input);
        let r = inspect(&w, request.clone()).unwrap();
        let text = r.lines().join("\n");
        for wanted in expected {
            assert!(text.contains(wanted), "Missing {wanted}");
        }
        let reply: Value = serde_json::from_slice(&r.approve(&w, CLOCK).unwrap()).unwrap();
        let raw =
            hex::decode(&reply["result"]["signedTransaction"].as_str().unwrap()[2..]).unwrap();
        assert_eq!(raw[0], 2);
        let tx = rlp::Rlp::new(&raw[1..]);
        let data: Vec<u8> = tx.val_at(7).unwrap();
        assert_eq!(format!("0x{}", hex::encode(data)), request["data"]);
    }
}

#[test]
fn shield_binds_recipient_and_rejects_bad_self_ciphertexts() {
    let w = wallet(1);
    let mut supplied = fixture(SELF);
    supplied["shield"] = fixture(SHIELD)["shield"].clone();
    supplied["shield"]["recipient0zk"] = json!(w.private_address());
    assert!(inspect(&w, supplied.clone()).is_ok());
    for mut p in [fixture(SELF), supplied] {
        change(&mut p, 7, 1);
        assert!(inspect(&w, p).is_err());
    }
    assert!(inspect(&wallet(2), fixture(SELF)).is_err());
    let mut wrong = fixture(SHIELD);
    wrong["shield"]["recipient0zk"] = json!(w.private_address());
    assert!(inspect(&w, wrong).is_err());
    for invalid in [
        json!(null),
        json!([]),
        json!({}),
        json!({"recipient0zk":w.private_address(),"randoms":["0x00"]}),
    ] {
        let mut p = fixture(SHIELD);
        p["shield"] = invalid;
        assert!(inspect(&w, p).is_err());
    }
    let mut p = fixture(SHIELD);
    p["shield"]["randoms"][0] = json!(format!("0x{}", "33".repeat(16)));
    assert!(inspect(&w, p).is_err());
    let mut p = fixture(SHIELD);
    p.as_object_mut().unwrap().remove("shield");
    assert!(inspect(&w, p).is_err());
}

#[test]
fn gateway_whole_balance_native_value_and_route_are_distinct() {
    let w = wallet(1);
    let mut p = fixture(SHIELD);
    change(&mut p, 6, 0);
    let review = inspect(&w, p.clone()).unwrap();
    assert_eq!(review.sections()[0].amount.as_deref(), Some("All USDC"));
    assert!(!review.lines().join(" ").contains("Estimated arrival"));
    let mut direct = p.clone();
    direct["to"] = fixture(SELF)["to"].clone();
    assert!(inspect(&w, direct).is_err());
    change(&mut p, 4, 0);
    assert!(inspect(&w, p.clone()).is_err());
    p["value"] = json!("1000000000000000000");
    let native = inspect(&w, p.clone()).unwrap();
    assert_eq!(native.sections()[0].amount.as_deref(), Some("1 ETH"));
    assert!(native
        .lines()
        .contains(&"Estimated arrival 0.99620325 WETH".to_string()));
    change(&mut p, 6, 10);
    assert!(inspect(&w, p).is_err());
    for field in ["to", "chainId", "value"] {
        let mut p = fixture(SHIELD);
        p[field] = match field {
            "to" => json!("0x1111111111111111111111111111111111111111"),
            "chainId" => json!(10),
            _ => json!("1"),
        };
        assert!(inspect(&w, p).is_err());
    }
}

#[test]
fn malformed_offsets_payouts_nullifiers_and_hidden_tails_are_refused() {
    let w = wallet(1);
    for (input, edits) in [
        (
            SHIELD,
            vec![
                (0, 64),
                (1, 2),
                (2, 1),
                (3, 1),
                (5, 1),
                (6, 1u128 << 120),
                (10, 0),
            ],
        ),
        (SHIELD_FEE, vec![(1, 41), (1, 0), (2, 0)]),
        (
            GATEWAY,
            vec![
                (0, 32),
                (1, 64),
                (2, 0),
                (3, 64),
                (13, 32),
                (16, 1),
                (17, 1),
                (18, 1),
                (19, 1),
                (20, 100),
                (22, 4),
                (24, 3),
                (27, 2),
                (28, 2),
                (29, 0),
                (30, 1),
                (32, 5),
                (33, 3),
                (34, 20),
                (35, 1),
                (36, 1),
                (37, 1),
                (38, 64),
                (39, 1),
            ],
        ),
        (
            TRANSFER,
            vec![
                (19, 1),
                (27, 2),
                (31, 0),
                (32, 64),
                (39, 288),
                (40, 256),
                (41, u32::MAX as u128),
                (42, 1),
                (43, 1),
            ],
        ),
    ] {
        for (index, value) in edits {
            let mut p = fixture(input);
            change(&mut p, index, value);
            assert!(
                inspect(&w, p).is_err(),
                "Unexpectedly accepted word {index}"
            );
        }
        let mut p = fixture(input);
        let data = p["data"].as_str().unwrap().to_string();
        p["data"] = json!(format!("{data}{}", "00".repeat(32)));
        assert!(inspect(&w, p.clone()).is_err());
        p["data"] = json!(&data[..data.len() - 2]);
        assert!(inspect(&w, p).is_err());
    }
    for input in [GATEWAY, TRANSFER, DIRECT] {
        let mut p = fixture(input);
        p["value"] = json!("1");
        assert!(inspect(&w, p).is_err());
    }
}

#[test]
fn gateway_aggregates_by_token_after_per_note_pool_fee_and_binds_every_proof() {
    let w = wallet(1);
    let p = fixture(include_str!("fixtures/shields/aggregate.json"));
    let review = inspect(&w, p.clone()).unwrap();
    let lines = review.lines();
    assert_eq!(
        lines
            .iter()
            .filter(|s| s.starts_with("Estimated payout"))
            .count(),
        1
    );
    assert!(lines.contains(&"Gross withdrawal 200.000782 USDC".to_owned()));
    assert!(lines.contains(&"Estimated payout 199.041931 USDC".to_owned()));
    for (index, value) in [
        (4, 64),
        (23, 4),
        (52, 3),
        (31, 0),
        (60, 0),
        (65, 1),
        (66, 1),
    ] {
        let mut invalid = p.clone();
        change(&mut invalid, index, value);
        assert!(
            inspect(&w, invalid).is_err(),
            "Unexpectedly accepted word {index}"
        );
    }
    let p = fixture(include_str!("fixtures/shields/unwrapped.json"));
    let review = inspect(&w, p).unwrap();
    assert!(review
        .lines()
        .contains(&"Gross withdrawal 1 WETH".to_owned()));
    assert!(review
        .lines()
        .contains(&"Estimated payout 0.99520575 ETH".to_owned()));
}

#[test]
fn multi_asset_shields_check_every_opening_and_restrict_native_legs() {
    let w = wallet(1);
    let mut p = fixture(SHIELD);
    let recipient = p["shield"]["recipient0zk"].as_str().unwrap().to_owned();
    // A second private note, a native leg. Verify output order, the amount
    // and the wrapped asset. The public fixture uses synthetic ciphertext.
    let opening = [0x36; 16];
    let npk = anon_railgun::shield_npk(&recipient, 1, opening).unwrap();
    let input = p["data"].as_str().unwrap().to_string();
    let mut next = hex::decode(&input[10 + 64 * 2..]).unwrap();
    next[..32].copy_from_slice(&npk);
    p["data"] = json!(format!("{input}{}", hex::encode(next)));
    p["shield"]["randoms"]
        .as_array_mut()
        .unwrap()
        .push(json!(format!("0x{}", hex::encode(opening))));
    change(&mut p, 1, 2);
    change(&mut p, 13, 0);
    change(&mut p, 15, 0);
    p["value"] = json!("1000000000000000000");
    let r = inspect(&w, p.clone()).unwrap();
    let assets = r.sections()[0]
        .rows
        .iter()
        .filter_map(|(name, v)| (*name == "Shield").then_some(v.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(assets, ["250 USDC", "1 ETH"]);
    assert!(r.sections()[0].amount.is_none());
    let mut wrong = p.clone();
    wrong["shield"]["randoms"].as_array_mut().unwrap().reverse();
    assert!(inspect(&w, wrong).is_err());
    change(&mut p, 4, 0);
    change(&mut p, 6, 0);
    assert!(inspect(&w, p).is_err());
}
