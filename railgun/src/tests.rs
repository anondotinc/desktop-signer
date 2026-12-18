use super::*;
use sha2::{Digest, Sha256};

// Public outputs only. Derived independently by @railgun-community/engine
// 9.9.1 from 64 zero bytes, using account indices 0, 1 and 7.
const OWNER: &str = "0zk1qyq0dpl8mqj7spkxs0y775zwudv3ck46096uxmnp6zvjxudas4089rv7j6fe3z53ludhde3ph0cfuhpfl72xd02ugp0wlq4nn6kjpmz8eaqapdncecepsl9hfn7";
const RECIPIENT: &str = "0zk1qyp2tljgv6rxep5399l0w0fk4ewmwg6c2wgapecksk6qphthxdzarrv7j6fe3z53l7jy2mg2gkqz95lcxg08wxnt5la9u0rmfyhwgdrgmcp7hpqjwzsl7guk8my";
const TOKEN: &str = "0x000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";

fn wallet() -> Wallet {
    Wallet::from_seed(&[0; 64], 0).unwrap()
}

fn bip39_wallet() -> Wallet {
    let mnemonic = bip39::Mnemonic::from_entropy(&[0; 16]).unwrap();
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    Wallet::from_seed(&seed, 1).unwrap()
}

fn params() -> Value {
    json!({
        "account": OWNER,
        "requests": [{
            "merkleRoot": hex0x(&[1; 32]),
            "nullifiers": [hex0x(&[2; 32]), hex0x(&[3; 32])],
            "boundParams": {"treeNumber": 3, "minGasPrice": "0x0", "chainId": "0x1", "unshield": 0},
            "walletSource": "0x00000000000000000000000009048c",
            "outputs": [
                {
                    "kind": "broadcaster", "tokenHash": TOKEN, "value": "0x2710",
                    "recipientMasterPublicKey": "0x0e51e149c6a4c05ae75fcd5118bd60817759a48571a3ac50cc16790e719ef55c",
                    "recipientViewingPublicKey": "0x1232fd0abd1e1033b10a4778691dcbf3b671265bc48b60d39fcc7c2f89474b4f"
                },
                {"kind": "change", "tokenHash": TOKEN, "value": "0xb"},
                {"kind": "transfer", "recipient0zk": RECIPIENT, "tokenHash": TOKEN, "value": "0xf4240"}
            ]
        },{
            "merkleRoot": hex0x(&[1; 32]),
            "nullifiers": [hex0x(&[4; 32])],
            "boundParams": {"treeNumber": 0, "minGasPrice": "0x10", "chainId": "0x1", "unshield": 1},
            "outputs": [
                {"kind": "change", "tokenHash": TOKEN, "value": "0x3"},
                {"kind": "unshield", "recipientAddress": hex0x(&[0x58; 20]), "tokenHash": TOKEN, "value": "0x4c4b40"}
            ]
        }]
    })
}

#[test]
fn matches_engine_keys_and_eddsa() {
    let wallet = wallet();
    assert_eq!(wallet.address(), OWNER);
    assert_eq!(Wallet::from_seed(&[0; 64], 1).unwrap().address(), RECIPIENT);
    assert!(Wallet::from_seed(&[0; 64], 1 << 31).is_err());
    assert_eq!(
        hex::encode(Sha256::digest(wallet.viewing_key().unwrap())),
        "f8c4c35b9785aea6d974c7860315c38e7e5da3f4e95e801538fbbbcdf191520b"
    );
    let (r8, s) = keys::sign(&wallet.spending, wallet.public, Fr::from(123u8)).unwrap();
    let encoded = hex::encode([be(r8[0]), be(r8[1]), s].concat());
    assert_eq!(
        hex::encode(Sha256::digest(encoded)),
        "691f93cb0e706386b7fefbedd6eaf7ff8118fd44eab6e3df86c1016db09bebc2"
    );
}

#[test]
fn matches_anon_software_account_one() {
    // From the patched JS engine's deriveNodes, independently of our paths.
    assert_eq!(bip39_wallet().address(), "0zk1qyshnlgrjhycpzkj7zum9tdx6xump9p40y6ky2gq4qwsuflj7c5j4rv7j6fe3z53lu4vzeqppnnkaqfsv0w4rjlpgmvcc8zyjgmwx6gnamztknd94ah52jp72g9");
}

#[test]
fn rejects_ambiguous_or_unsupported_requests() {
    let wallet = wallet();
    let invalid = [
        ("/account", json!(RECIPIENT)),
        ("/requests/0/walletSource", Value::Null),
        ("/requests/0/merkleRoot", json!(hex0x(&[255; 32]))),
        ("/requests/0/nullifiers", json!([])),
        ("/requests/0/boundParams/treeNumber", json!(3.0)),
        ("/requests/0/boundParams/treeNumber", json!("3")),
        ("/requests/0/boundParams/unshield", json!(false)),
        ("/requests/0/boundParams/chainId", json!("0x20000000000000")),
        ("/requests/0/boundParams/chainId", json!("0x0")),
        ("/requests/0/outputs/1/value", json!(11)),
        ("/requests/0/outputs/1/value", json!("0x+b")),
        ("/requests/1/nullifiers/0", json!(hex0x(&[2; 32]))),
        ("/requests/1/boundParams/unshield", json!(2)),
        ("/requests/1/boundParams/unshield", json!(0)),
        ("/requests/1/boundParams/chainId", json!("0xa")),
        (
            "/requests/0/boundParams/minGasPrice",
            json!("0x1000000000000"),
        ),
        (
            "/requests/0/outputs/0/recipientViewingPublicKey",
            json!(hex0x(&[0; 32])),
        ),
        ("/requests/0/outputs/0/tokenHash", json!(hex0x(&[1; 32]))),
        (
            "/requests/0/outputs/1/value",
            json!("0x100000000000000000000000000000000"),
        ),
        (
            "/requests/0/outputs/2/recipient0zk",
            json!(format!("{}a", &RECIPIENT[..126])),
        ),
        (
            "/requests/1/outputs/1/recipientAddress",
            json!(hex0x(&[0; 20])),
        ),
    ];
    for (pointer, value) in invalid {
        let mut data = params();
        *data.pointer_mut(pointer).unwrap() = value;
        assert!(wallet.review(&data).is_err(), "{pointer}");
    }
    assert!(wallet.review(&json!({"hash": hex0x(&[1;32])})).is_err());
    for (pointer, key, value) in [
        ("/requests/0", "msgHash", json!(hex0x(&[1; 32]))),
        (
            "/requests/0/boundParams",
            "adaptContract",
            json!(hex0x(&[1; 20])),
        ),
        (
            "/requests/0/boundParams",
            "adaptParams",
            json!(hex0x(&[1; 32])),
        ),
        ("/requests/0/outputs/2", "outputType", json!(1)),
        ("/requests/0/outputs/2", "memo", json!("0x01")),
        ("/requests/0/outputs/1", "recipient0zk", json!(RECIPIENT)),
        ("/requests/0/outputs/1", "symbol", json!("FAKE")),
    ] {
        let mut data = params();
        data.pointer_mut(pointer).unwrap()[key] = value;
        assert!(wallet.review(&data).is_err(), "{key}");
    }
    let mut data = params();
    data["requests"][0]["outputs"]
        .as_array_mut()
        .unwrap()
        .swap(1, 2);
    assert!(wallet.review(&data).is_err());
}

#[test]
fn rejects_positional_array_encodings() {
    let wallet = wallet();
    let data = params();
    let headers = json!([data["account"], data["requests"]]);
    assert!(wallet.review(&headers).is_err());
    let mut group = data.clone();
    let request = &data["requests"][0];
    group["requests"][0] = json!([
        request["merkleRoot"],
        request["nullifiers"],
        request["boundParams"],
        request["outputs"],
        request["walletSource"]
    ]);
    assert!(wallet.review(&group).is_err());
    let mut bounds = data;
    bounds["requests"][0]["boundParams"] = json!([3, "0x0", 0, "0x1"]);
    assert!(wallet.review(&bounds).is_err());
}

#[test]
fn private_addresses_require_exact_canonical_encoding() {
    let wallet = wallet();
    let (hrp, words, _) = bech32::decode(RECIPIENT).unwrap();
    let malformed = [
        RECIPIENT.to_uppercase(),
        RECIPIENT[..126].to_owned(),
        format!("{RECIPIENT} "),
        format!("{}é", &RECIPIENT[..125]),
        bech32::encode(&hrp, words, bech32::Variant::Bech32).unwrap(),
    ];
    for address in malformed {
        let mut data = params();
        data["requests"][0]["outputs"][2]["recipient0zk"] = json!(address);
        assert!(wallet.review(&data).is_err());
    }
}

#[test]
fn distinct_account_cannot_sign_the_review() {
    let review = wallet().review(&params()).unwrap();
    assert!(Wallet::from_seed(&[0; 64], 1)
        .unwrap()
        .sign(review)
        .is_err());
}

#[test]
fn signature_self_check_refuses_an_inconsistent_account() {
    let mut inconsistent = wallet();
    inconsistent.public = Wallet::from_seed(&[0; 64], 1).unwrap().public;
    let review = inconsistent.review(&params()).unwrap();
    assert!(matches!(
        inconsistent.sign(review),
        Err("Signature self-check failed.")
    ));
}

#[test]
fn review_freezes_all_groups_and_fresh_randomness_is_used() {
    let wallet = wallet();
    let mut data = params();
    let review = wallet.review(&data).unwrap();
    data["requests"][0]["outputs"][2]["recipient0zk"] = json!(OWNER);
    let lines = review.lines().join("\n");
    let broadcaster = Wallet::from_seed(&[0; 64], 7).unwrap().address();
    for text in [
        OWNER,
        RECIPIENT,
        &broadcaster,
        "1000000 base units",
        "5000000 base units",
        "Fee payment",
        "Change",
        "Public unshield",
        "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    ] {
        assert!(lines.contains(text), "Missing {text}");
    }
    let a = wallet.sign(review).unwrap();
    let b = wallet.sign(wallet.review(&params()).unwrap()).unwrap();
    assert_eq!(a["signatures"].as_array().unwrap().len(), 2);
    assert_ne!(
        a["signatures"][0]["clearSign"]["msgHash"],
        b["signatures"][0]["clearSign"]["msgHash"]
    );
    for (group, lengths) in [(0, vec![223, 223, 239]), (1, vec![223, 32])] {
        for (i, len) in lengths.into_iter().enumerate() {
            let response = a["signatures"][group]["clearSign"]["outputs"][i]["response"]
                .as_str()
                .unwrap();
            assert_eq!(response.len(), 2 + len * 2);
        }
    }
}

/// Optional cross-language check against the app's patched JS engine.
// A pure unshield contains no randomly encrypted note. The entire transaction
// must agree byte for byte with the reference engine even without Node installed.
#[test]
fn deterministic_unshield_matches_engine() {
    let wallet = wallet();
    let mut requests = params();
    requests["requests"].as_array_mut().unwrap().remove(0);
    requests["requests"][0]["outputs"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let response = wallet.sign(wallet.review(&requests).unwrap()).unwrap();
    let sig = &response["signatures"][0];
    assert_eq!(
        sig["clearSign"]["msgHash"],
        "0x1ede386725c005265c64bebfe93dd21e708eee47f529515735cd45905af6ea63"
    );
    let encoded = [&sig["R8"][0], &sig["R8"][1], &sig["S"]]
        .map(|v| v.as_str().unwrap())
        .concat();
    assert_eq!(
        hex::encode(Sha256::digest(encoded)),
        "1cbacb252bf7731c1b73b121a7618c50549a8e0197b8f337637348471bed855e"
    );
}

#[test]
fn local_metadata_is_exact_and_chain_scoped() {
    let contract = hex0x(&hex::decode(&TOKEN[26..]).unwrap());
    let usdc = display::metadata(1, &contract);
    assert_eq!(
        display::metadata(1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
        usdc
    );
    assert_eq!(display::metadata(1, &contract[..41]), None);
    assert!(display::metadata(137, &contract).is_none());
    assert_eq!(display::quantity(1, usdc), "0.000001 USDC");
    assert_eq!(display::quantity(1_000_000, usdc), "1 USDC");
    assert_eq!(
        display::quantity(u128::MAX, usdc),
        "340282366920938463463374607431768.211455 USDC"
    );
    assert_eq!(display::quantity(10, None), "10 base units");
}

#[test]
fn forged_or_mismatched_recipient_network_is_rejected() {
    use bech32::{FromBase32, ToBase32};
    let (hrp, words, variant) = bech32::decode(RECIPIENT).unwrap();
    let mut payload = Vec::<u8>::from_base32(&words).unwrap();
    payload[33..41].copy_from_slice(&(u64::from_be_bytes(*b"railgun\0") ^ 137).to_be_bytes());
    let mut data = params();
    let polygon = bech32::encode(&hrp, payload.to_base32(), variant).unwrap();
    data["requests"][0]["outputs"][2]["recipient0zk"] = json!(polygon);
    assert!(wallet().review(&data).is_err());
    for tx in data["requests"].as_array_mut().unwrap() {
        tx["boundParams"]["chainId"] = json!("0x89");
    }
    let approved = wallet().review(&data).unwrap();
    let review = approved.lines().join("\n");
    assert!(review.contains("Unknown token"));
    assert!(review.contains(&polygon));
    assert!(!review.contains(RECIPIENT));
    assert!(!review.contains("USDC"));
}

#[test]
fn proof_review_totals_exclude_change_and_preserve_all_recipients() {
    let mut p = params();
    let w = wallet();
    let review = w.review(&p).unwrap();
    let [send, unshield] = review.sections() else {
        panic!("Expected both proof groups")
    };
    assert!(send
        .rows
        .contains(&("Debit excluding change", "1.01 USDC".into())));
    assert!(send.details.contains(&("Change address", OWNER.into())));
    assert!(unshield
        .rows
        .contains(&("Before pool fee", "5 USDC".into())));
    assert!(unshield
        .rows
        .contains(&("Pool fee (0.25%)", "0.0125 USDC".into())));
    assert!(unshield
        .rows
        .contains(&("Estimated payout", "4.9875 USDC".into())));
    assert_eq!(unshield.notices, ["This payout is public."]);
    assert!(!unshield
        .rows
        .iter()
        .any(|(name, _)| *name == "Recipient gets"));
    let outputs = &mut p["requests"][0]["outputs"];
    outputs[1] = outputs[2].clone();
    outputs[1]["recipient0zk"] = json!(OWNER);
    let multi = w.review(&p).unwrap();
    let group = &multi.sections()[0];
    assert_eq!(group.title, "Multiple payouts");
    assert!(group.amount.is_none());
    assert!(group
        .rows
        .contains(&("Debit excluding change", "2.01 USDC".into())));
    assert_eq!(
        group
            .rows
            .iter()
            .filter(|(name, _)| *name == "To")
            .map(|(_, s)| s.as_str())
            .collect::<Vec<_>>(),
        [OWNER, RECIPIENT]
    );
    p["requests"][0]["outputs"][1]["value"] = json!(format!("0x{:x}", u128::MAX));
    assert!(w.review(&p).is_err());
}

fn gateway_fixture(split: bool) -> Value {
    let bytes = if split {
        include_str!("../../tests/fixtures/gateway/gateway-split.json")
    } else {
        include_str!("../../tests/fixtures/gateway/gateway-withdrawal.json")
    };
    serde_json::from_str(bytes).unwrap()
}

#[test]
fn gateway_binds_payout_fees_and_order() {
    let w = bip39_wallet();
    let data = gateway_fixture(false);
    let review = w.review(&data).unwrap();
    let text = review.lines().join("\n");
    assert!(text.contains("Est. recipient gets 99.520575 USDC"));
    assert!(text.contains("100 USDC") && text.contains("10 bp"));
    let mut split = gateway_fixture(true);
    let r = w.review(&split).unwrap();
    assert_eq!(r.sections().len(), 2);
    // The two pool fee floors differ by a base unit from a single payment.
    for section in r.sections() {
        assert!(section
            .rows
            .contains(&("Est. recipient gets", "99.520576 USDC".into())));
    }
    split["requests"].as_array_mut().unwrap().reverse();
    assert!(w.review(&split).is_err());
    for (path, bad) in [
        ("/gateway/recipient", json!(hex0x(&[0xab; 20]))),
        ("/gateway/unwrapNative", json!(true)),
        ("/gateway/integratorFeeBP", json!(0)),
        ("/gateway/integratorFeeBP", json!(11)),
        ("/gateway/integratorFeeRecipient", json!(hex0x(&[9; 20]))),
        (
            "/requests/0/boundParams/adaptContract",
            json!(hex0x(&[0; 20])),
        ),
        (
            "/requests/0/boundParams/adaptParams",
            json!(hex0x(&[0; 32])),
        ),
        ("/requests/0/boundParams/chainId", json!("0x89")),
        (
            "/requests/0/outputs/0/recipientAddress",
            json!(hex0x(&[1; 20])),
        ),
        ("/gateway", Value::Null),
    ] {
        let mut altered = data.clone();
        *altered.pointer_mut(path).unwrap() = bad;
        assert!(w.review(&altered).is_err(), "{path}");
    }
    let mut removed = data;
    removed.as_object_mut().unwrap().remove("gateway");
    assert!(w.review(&removed).is_err());
}
