//! Synthetic calls with known transaction digests for independent verification.
//! The signer uses its own deterministic test account.
use anon_desktop_signer::{
    review,
    vault::{seal, Import, Wallet},
    Result, Review,
};
use anon_railgun::display::metadata;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const CLOCK: u64 = 1_800_000_000;
const TX: &str = "anon_signTransaction";
const BUNDLE: &str = "anon_signBundle";
const SEND: &str = include_str!("fixtures/extra/unlisted-transfer.json");
const APPROVE: &str = include_str!("fixtures/extra/unlisted-approval.json");
const MAXIMUM: &str = include_str!("fixtures/extra/unlimited.json");
const GRANT: &str = include_str!("fixtures/extra/operator-grant.json");
const REVOKE: &str = include_str!("fixtures/extra/operator-revoke.json");
const BATCH: &str = include_str!("fixtures/extra/approval-batch.json");

fn wallet() -> Wallet {
    let words = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    seal(
        Import::Phrase {
            words: &words,
            passphrase: "",
            index: 1,
        },
        "synthetic test vault",
    )
    .unwrap()
    .0
}
fn params(data: &str) -> Value {
    serde_json::from_str(data).unwrap()
}

fn inspect(w: &Wallet, method: &str, payload: &Value) -> Result<Review> {
    let body = json!({"version":1, "id":"ab".repeat(16), "expiresAt":CLOCK+300, "method":method, "client":"web", "params":[payload]});
    review(w, &serde_json::to_vec(&body).unwrap(), CLOCK)
}

#[test]
fn reviewed_fields_match_ledger_digests_and_signed_transaction() {
    let w = wallet();
    for (fixture, title, field, digest) in [
        (
            SEND,
            "Unverified transfer",
            "12345678 base units",
            "0x60f53b3eec34e35a6ba82bf4dcae4b2b926e4af61c7ecdaf4bd986b5db58d2e1",
        ),
        (
            APPROVE,
            "Unverified approval",
            "Amount or NFT ID 42",
            "0xf2eacde65d4adf2b8facced30f2f6f51157e5e54f5498215570fe264a2551f2f",
        ),
        (
            MAXIMUM,
            "Unlimited approval",
            "Unlimited USDC",
            "0x8ea514bfd6cc3a6d7664a9aaee37cce35370a1bbd4a3712da57ea222c2d54a9b",
        ),
        (
            GRANT,
            "Grant operator access",
            "Allowed Yes",
            "setApprovalForAll(address,bool)",
        ),
        (
            REVOKE,
            "Revoke operator access",
            "Allowed No",
            "setApprovalForAll(address,bool)",
        ),
    ] {
        let p = params(fixture);
        let r = inspect(&w, TX, &p).unwrap();
        let card = &r.sections()[0];
        assert_eq!(card.title, title);
        let lines = card.lines().join(" ");
        assert!(lines.contains(field));
        assert!(lines.contains(digest));
        assert!(lines.contains(p["to"].as_str().unwrap()));
        assert!(lines.contains(if fixture == SEND {
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        } else {
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"
        }));
        assert!(card.caution.unwrap().starts_with("I understand"));
        assert!(!card.notices.is_empty());
        assert_eq!(
            lines.contains("Only the call format matches"),
            fixture != MAXIMUM
        );
        let reply: Value = serde_json::from_slice(&r.approve(&w, CLOCK).unwrap()).unwrap();
        let raw =
            hex::decode(&reply["result"]["signedTransaction"].as_str().unwrap()[2..]).unwrap();
        assert_eq!(raw[0], 2);
        let decoded = rlp::Rlp::new(&raw[1..]);
        for (index, key) in [(5, "to"), (7, "data")] {
            let bytes = decoded.at(index).unwrap().data().unwrap();
            assert_eq!(bytes, hex::decode(&p[key].as_str().unwrap()[2..]).unwrap());
        }
    }
}

#[test]
fn unlisted_approval_retains_ambiguity_even_at_zero_and_maximum() {
    let w = wallet();
    let mut p = params(APPROVE);
    let prefix = p["data"].as_str().unwrap()[..74].to_owned();
    for amount in [ruint::aliases::U256::ZERO, ruint::aliases::U256::MAX] {
        p["data"] = json!(format!("{prefix}{amount:064x}"));
        let r = inspect(&w, TX, &p).unwrap();
        let card = &r.sections()[0];
        assert!(card
            .rows
            .contains(&("Amount or NFT ID", amount.to_string())));
        assert_eq!(card.title, "Unverified approval");
        assert_eq!(
            card.caution.unwrap().contains("unlimited"),
            !amount.is_zero()
        );
    }
}

#[test]
fn extra_calls_require_canonical_words_and_no_hidden_payments() {
    let w = wallet();
    for sample in [GRANT, REVOKE, APPROVE, SEND, MAXIMUM] {
        let p = params(sample);
        let data = p["data"].as_str().unwrap();
        for (key, value) in [
            ("value", json!("1")),
            ("data", json!(format!("{data}00"))),
            ("data", json!(&data[..data.len() - 2])),
            ("data", json!(format!("{}01{}", &data[..10], &data[12..]))),
            ("data", json!(format!("0xdeadbeef{}", &data[10..]))),
            ("symbol", json!("USDC")),
            ("shield", json!({})),
        ] {
            let mut bad = p.clone();
            bad[key] = value;
            assert!(inspect(&w, TX, &bad).is_err());
        }
    }
    let mut grant = params(GRANT);
    let data = grant["data"].as_str().unwrap().to_owned();
    for invalid in [
        format!("{}02", &data[..136]),
        format!("{}01{}", &data[..74], &data[76..]),
        format!("{}{}{}", &data[..10], "00".repeat(32), &data[74..]),
    ] {
        grant["data"] = json!(invalid);
        assert!(inspect(&w, TX, &grant).is_err());
    }
    grant["data"] = json!(data);
    grant["to"] = params(MAXIMUM)["to"].clone();
    assert!(inspect(&w, TX, &grant).is_err());
}

#[test]
fn ledger_approval_batch_keeps_both_cautions_and_rejects_corrupted_children() {
    let w = wallet();
    let p = params(BATCH);
    let review = inspect(&w, BUNDLE, &p).unwrap();
    let sections = review.sections();
    assert_eq!(sections.len(), 5);
    assert_eq!(sections[1].title, "Wrap");
    assert_eq!(sections[2].amount.as_deref(), Some("Unlimited WETH"));
    assert_eq!(sections[3].title, "Grant operator access");
    assert_eq!(sections[4].title, "Send");
    assert!(sections[2].caution.is_some() && sections[3].caution.is_some());
    assert!(review.approve(&w, CLOCK).is_ok());
    for (ptr, val) in [
        ("/calls/1/value", json!("1")),
        ("/calls/2/data", json!("0xa22cb465")),
        ("/calls/2/value", json!("1")),
    ] {
        let mut bad = p.clone();
        *bad.pointer_mut(ptr).unwrap() = val;
        assert!(inspect(&w, BUNDLE, &bad).is_err());
    }
}

#[test]
fn ledger_metadata_is_pinned_to_each_network() {
    for (chain, address, symbol, decimals) in [
        (1, "0xe76c6c83af64e4c60245d8c7de953df673a7a33d", "RAIL", 18),
        (
            56,
            "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d",
            "USDC.e",
            18,
        ),
        (56, "0xe9e7cea3dedca5984780bafc599bd69add087d56", "BUSD", 18),
        (
            137,
            "0x2791bca1f2de4661ed88a30c99a7a9449aa84174",
            "USDC.e",
            6,
        ),
        (
            42161,
            "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8",
            "USDC.e",
            6,
        ),
        (
            8453,
            "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf",
            "cbBTC",
            8,
        ),
        (
            8453,
            "0x0555e30da8f98308edb960aa94c0db47230d2b9c",
            "WBTC",
            8,
        ),
        (
            11155111,
            "0xfff9976782d46cc05630d1f6ebab18b2324d6b14",
            "WETH",
            18,
        ),
    ] {
        assert_eq!(metadata(chain, address), Some((symbol, decimals)));
        assert_eq!(metadata(10, address), None);
    }
}

#[test]
fn anon_registry_approves_a_receipt_id_on_listed_networks_only() {
    let w = wallet();
    let mut p = params(APPROVE);
    let registry = json!("0x68c46f36d027671b434a81B3c496Fd1D749469cF");
    p["to"] = registry.clone();
    for chain in [1, 56, 137, 8453, 42161] {
        p["chainId"] = json!(chain);
        let r = inspect(&w, TX, &p).unwrap();
        let card = &r.sections()[0];
        assert_eq!(card.title, "Approve one receipt");
        assert!(card.rows.contains(&("Receipt ID", "42".into())));
        assert!(!r.lines().join(" ").contains("Token amount"));
    }
    p["chainId"] = json!(10);
    assert_eq!(
        inspect(&w, TX, &p).unwrap().sections()[0].title,
        "Unverified approval"
    );
    p["chainId"] = json!(1);
    p["data"] = json!(format!("0x095ea7b3{}{}", "00".repeat(32), "ff".repeat(32)));
    let clear = inspect(&w, TX, &p).unwrap();
    assert_eq!(clear.sections()[0].title, "Clear receipt approval");
    assert!(!clear.lines().join(" ").contains("Unlimited"));
    p["data"] = params(SEND)["data"].clone();
    assert!(inspect(&w, TX, &p).is_err());
    p["data"] = params(GRANT)["data"].clone();
    let grant = inspect(&w, TX, &p).unwrap();
    assert!(grant.lines().join(" ").contains("Anon ERC-1155 receipts"));
    assert_eq!(grant.sections()[0].title, "Grant operator access");
}
