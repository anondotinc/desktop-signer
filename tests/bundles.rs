//! Test the same file protocol the desktop app uses. All keys are synthetic.
use anon_desktop_signer::{
    review,
    vault::{seal, Import, Wallet},
    Result, Review,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;
const AUTH: &str = "anon_signAuthorization";
const SEND: &str = "anon_signTransaction";
const BUNDLE: &str = "anon_signBundle";

fn wallet() -> Wallet {
    let phrase = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    seal(
        Import::Phrase {
            words: &phrase,
            passphrase: "",
            index: 1,
        },
        "synthetic test vault",
    )
    .unwrap()
    .0
}
fn fixture(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(format!("tests/fixtures/bundles/{name}.json")).unwrap())
        .unwrap()
}
fn inspect(w: &Wallet, method: &str, p: &Value) -> Result<Review> {
    let file=serde_json::to_vec(&json!({"version":1,"id":"ab".repeat(16),"expiresAt":NOW+300,"client":"extension","method":method,"params":[p]})).unwrap();
    review(w, &file, NOW)
}
fn sign(w: &Wallet, method: &str, p: &Value) -> Value {
    let reply = inspect(w, method, p).unwrap().approve(w, NOW).unwrap();
    let mut reply: Value = serde_json::from_slice(&reply).unwrap();
    reply["result"].take()
}

#[test]
fn only_main_chain_delegates_or_explicit_removal() {
    let w = wallet();
    let p = fixture("delegation");
    let r = inspect(&w, AUTH, &p).unwrap();
    assert_eq!(r.sections()[0].title, "Delegate account");
    assert!(r.lines().iter().any(|line| line.contains("RelayAdapt7702")));
    let removal = fixture("removal");
    assert_eq!(
        inspect(&w, AUTH, &removal).unwrap().sections()[0].title,
        "Remove delegation"
    );
    for (key, value) in [
        (
            "account",
            json!("0x1111111111111111111111111111111111111111"),
        ),
        ("chainId", json!(0)),
        ("chainId", json!(8453)),
        ("chainId", json!(10)),
        (
            "address",
            json!("0x2df3d82c06339387a4532c685daaf39a218cf56e"),
        ),
        ("nonce", json!("18446744073709551615")),
        ("nonce", json!("01")),
        ("label", json!("arbitrary")),
        ("digest", json!("0x01")),
    ] {
        let mut bad = p.clone();
        bad[key] = value;
        assert!(
            inspect(&w, AUTH, &bad).is_err(),
            "Unexpected authorization for {key}"
        );
    }
}
#[test]
fn self_sponsored_type4_binds_authority_nonce_chain_and_signed_calls() {
    let w = wallet();
    let mut p = fixture("type4");
    assert_eq!(
        p["authorizationList"][0],
        sign(&w, AUTH, &fixture("delegation"))["authorization"]
    );
    let signed = sign(&w, SEND, &p);
    assert!(signed["signedTransaction"]
        .as_str()
        .unwrap()
        .starts_with("0x04"));
    let cards = inspect(&w, SEND, &p).unwrap();
    assert_eq!(
        cards.sections().iter().map(|s| s.title).collect::<Vec<_>>(),
        ["Multicall", "Send", "Wrap", "Delegate account"]
    );
    for (ptr, value) in [
        ("/chainId", json!(56)),
        ("/nonce", json!("12")),
        ("/gasLimit", json!("21000")),
        ("/value", json!("1")),
        ("/to", json!("0x1111111111111111111111111111111111111111")),
        ("/authorizationList/0/yParity", json!(2)),
        ("/authorizationList/0/nonce", json!("13")),
        (
            "/authorizationList/0/r",
            json!(format!("0x{}", "ff".repeat(32))),
        ),
        (
            "/authorizationList/0/s",
            json!(format!("0x{}", "ff".repeat(32))),
        ),
        ("/authorizationList/0/chainId", json!(0)),
        ("/authorizationList", json!([])),
        (
            "/authorizationList",
            json!([p["authorizationList"][0], p["authorizationList"][0]]),
        ),
        (
            "/authorizationList",
            json!([sign(&w, AUTH, &fixture("removal"))["authorization"]]),
        ),
    ] {
        let mut bad = p.clone();
        *bad.pointer_mut(ptr).unwrap() = value;
        assert!(
            inspect(&w, SEND, &bad).is_err(),
            "Unexpected acceptance for {ptr}"
        );
    }
    p.as_object_mut().unwrap().remove("authorizationList");
    assert!(sign(&w, SEND, &p)["signedTransaction"]
        .as_str()
        .unwrap()
        .starts_with("0x02"));
    let data = hex::decode(&p["data"].as_str().unwrap()[2..]).unwrap();
    for pos in [
        4,
        35,
        67,
        99,
        131,
        163,
        195,
        227,
        259,
        324,
        372,
        data.len() - 128,
        data.len() - 94,
        data.len() - 32,
        data.len() - 1,
    ] {
        let mut mutated = data.clone();
        mutated[pos] ^= 1;
        p["data"] = json!(format!("0x{}", hex::encode(mutated)));
        assert!(inspect(&w, SEND, &p).is_err(), "Accepted mutation at {pos}");
    }
    p["data"] = json!(format!("0x{}00", hex::encode(data)));
    assert!(inspect(&w, SEND, &p).is_err());
}
#[test]
fn multicall_reviews_all_calls_and_rejects_unreviewed_branches() {
    let w = wallet();
    let p = fixture("multicall");
    let r = inspect(&w, BUNDLE, &p).unwrap();
    assert!(r
        .lines()
        .join(" ")
        .contains("0xb4afcc9c09c37d304572b2b32a03ce41f824724d9e731124e476532e8f8b4a0e"));
    assert_eq!(r.sections()[1].amount.as_deref(), Some("125.5 USDC"));
    assert_eq!(r.sections()[2].amount.as_deref(), Some("0.25 ETH"));
    for (ptr, value) in [
        ("/chainId", json!(0)),
        ("/calls", json!([])),
        ("/calls", json!(vec![p["calls"][0].clone(); 9])),
        ("/calls/1/data", json!("0xdeadbeef")),
        ("/calls/1/data", json!(format!("0x{}", "00".repeat(8193)))),
        ("/calls/0/to", p["account"].clone()),
        (
            "/calls/0/to",
            json!("0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9"),
        ),
        ("/calls/0/data", fixture("type4")["data"].clone()),
        ("/nonce", json!("340282366920938463463374607431768211456")),
        ("/kind", json!("execute")),
    ] {
        let mut bad = p.clone();
        *bad.pointer_mut(ptr).unwrap() = value;
        assert!(
            inspect(&w, BUNDLE, &bad).is_err(),
            "Unexpected acceptance for {ptr}"
        );
    }
    let mut partial = p;
    partial["requireSuccess"] = json!(false);
    partial["feeCall"] = json!(0);
    let r = inspect(&w, BUNDLE, &partial).unwrap();
    assert!(r.lines().join(" ").contains("Other calls still run"));
    assert!(r.sections()[1]
        .notices
        .iter()
        .any(|s| s.contains("network fee")));
    partial["feeCall"] = json!(1);
    assert!(inspect(&w, BUNDLE, &partial).is_err());
}

#[test]
fn execute_tie_binds_private_fee_proof_and_every_receipt_field() {
    let w = wallet();
    let p = fixture("execute");
    let reviewed = inspect(&w, BUNDLE, &p).unwrap();
    assert_eq!(reviewed.sections()[0].title, "Execute with private fee");
    assert!(reviewed.sections()[0]
        .rows
        .contains(&("Private fee", "0.3 USDC".into())));
    assert!(reviewed
        .lines()
        .join(" ")
        .contains(p["feeReceipt"]["recipient"].as_str().unwrap()));
    let proof = hex::decode(&p["feeProof"].as_str().unwrap()[2..]).unwrap();
    // Header, root, offsets, unshield, input, commitment, bound parameters,
    // ciphertext and trailing dynamic data each fail closed.
    for pos in [
        8 * 32,
        9 * 32 + 31,
        11 * 32,
        12 * 32,
        17 * 32 + 31,
        18 * 32,
        20 * 32,
        23 * 32 + 31,
        25 * 32 + 31,
        proof.len() - 75,
        proof.len() - 1,
    ] {
        let mut mutated = proof.clone();
        mutated[pos] ^= 1;
        let mut bad = p.clone();
        bad["feeProof"] = json!(format!("0x{}", hex::encode(mutated)));
        assert!(
            inspect(&w, BUNDLE, &bad).is_err(),
            "Accepted mutation at {pos}"
        );
    }
    for key in [
        "tag",
        "account",
        "recipient",
        "value",
        "fingerprint",
        "boundHash",
        "contract",
        "chainId",
    ] {
        let mut bad = p.clone();
        bad["feeReceipt"][key] = json!("1");
        assert!(inspect(&w, BUNDLE, &bad).is_err(), "Accepted altered {key}");
    }
    let mut different = p.clone();
    different["feeReceipt"] = sign(&w, "anon_signPrivate", &fixture("fee"))["signatures"][0]
        ["clearSign"]["feeReceipt"]
        .take();
    assert!(inspect(&w, BUNDLE, &different).is_err());
    let mut missing = p;
    missing.as_object_mut().unwrap().remove("feeReceipt");
    assert!(inspect(&w, BUNDLE, &missing).is_err());
}

#[test]
fn nested_shield_needs_the_correct_opening() {
    let w = wallet();
    let mut b = fixture("multicall");
    let mut shield: Value =
        serde_json::from_str(include_str!("fixtures/shields/shield.json")).unwrap();
    shield
        .as_object_mut()
        .unwrap()
        .retain(|k, _| matches!(k.as_str(), "to" | "value" | "data" | "shield"));
    b["calls"][1] = shield;
    let cards = inspect(&w, BUNDLE, &b).unwrap();
    assert!(cards.sections()[2].title.to_lowercase().contains("shield"));
    let opening = b["calls"][1]
        .as_object_mut()
        .unwrap()
        .remove("shield")
        .unwrap();
    assert!(inspect(&w, BUNDLE, &b).is_err());
    b["calls"][1]["shield"] = opening;
    b["calls"][1]["shield"]["randoms"][0] = json!(format!("0x{}", "ff".repeat(16)));
    assert!(inspect(&w, BUNDLE, &b).is_err());
}

#[test]
fn dual_authorizations_bind_each_device_and_preserve_order() {
    let w = wallet();
    let mut tx = fixture("dual-delegation");
    let reviewed = inspect(&w, SEND, &tx).unwrap();
    assert_eq!(reviewed.sections().len(), 3);
    let header = &reviewed.sections()[0];
    assert!(header.caution.is_some());
    assert!(header.notices.iter().any(|s| s.contains("independently")));
    assert!(header.notices.iter().any(|s| s.contains("publicly links")));
    for (i, (name, role, nonce)) in [
        ("gas-delegation", "Gas account · Index 0", "8"),
        ("stealth-delegation", "Stealth account · Index 7", "3"),
    ]
    .into_iter()
    .enumerate()
    {
        let card = &reviewed.sections()[i + 1];
        let lines = card.lines().join(" ");
        assert!(lines.contains(role));
        assert!(lines.contains(fixture(name)["account"].as_str().unwrap()));
        assert!(lines.contains(&format!("Authorization nonce {nonce}")));
        assert!(lines.contains("Sign on approval"));
        assert!(lines.contains(&format!("Authorization {} of 2", i + 1)));
    }
    let original = sign(&w, SEND, &tx);
    let local = tx.clone();
    // Explicitly signed, deferred and mixed lists produce identical bytes.
    for (i, name) in ["gas-delegation", "stealth-delegation"]
        .into_iter()
        .enumerate()
    {
        let p = fixture(name);
        let mut existing = sign(&w, AUTH, &p)["authorization"].take();
        existing["device"] = p["device"].clone();
        tx["authorizationList"][i] = existing;
        assert_eq!(sign(&w, SEND, &tx), original);
    }
    let approved = inspect(&w, SEND, &tx).unwrap();
    assert!(approved.sections()[1]
        .lines()
        .join(" ")
        .contains("Already signed and verified"));
    tx["authorizationList"].as_array_mut().unwrap().reverse();
    assert_ne!(sign(&w, SEND, &tx), original);
    let mut reordered = local;
    reordered["authorizationList"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(sign(&w, SEND, &tx), sign(&w, SEND, &reordered));
    // An imported signature must recover the indicated signer.
    tx["authorizationList"][0]["nonce"] = json!("4");
    assert!(inspect(&w, SEND, &tx).is_err());
}

#[test]
fn malformed_or_unbound_device_authorities_fail_before_consent() {
    let w = wallet();
    let p = fixture("dual-delegation");
    let list = &p["authorizationList"];
    for (ptr, value) in [
        ("/authorizationList", json!(null)),
        ("/authorizationList", json!([])),
        ("/authorizationList", json!([list[0], list[1], list[0]])),
        ("/authorizationList/1", list[0].clone()),
        ("/authorizationList/1", json!(["gas", 1, 0])),
        ("/authorizationList/0/nonce", json!("7")),
        ("/authorizationList/1/nonce", json!("18446744073709551615")),
        ("/authorizationList/1/sign", json!(false)),
        (
            "/authorizationList/1/address",
            json!("0x1111111111111111111111111111111111111111"),
        ),
        (
            "/authorizationList/1/authority",
            list[0]["authority"].clone(),
        ),
        ("/authorizationList/1/chainId", json!(56)),
        ("/authorizationList/1/chainId", json!(0)),
        ("/authorizationList/1/device", json!(null)),
        ("/authorizationList/1/device/index", json!(2147483648u64)),
        ("/authorizationList/1/device/purpose", json!("gas")),
        ("/authorizationList/1/device/chainId", json!(56)),
        ("/gasLimit", json!("70999")),
    ] {
        let mut bad = p.clone();
        *bad.pointer_mut(ptr).unwrap() = value;
        assert!(inspect(&w, SEND, &bad).is_err(), "Accepted {ptr}");
    }
    for key in ["r", "s", "yParity", "summary", "path"] {
        let mut bad = p.clone();
        bad["authorizationList"][1][key] = json!("0");
        assert!(inspect(&w, SEND, &bad).is_err(), "Accepted {key}");
    }
    let mut main = fixture("type4");
    main["authorizationList"] = json!([list[0]]);
    assert!(inspect(&w, SEND, &main).is_err());
    main["authorizationList"] = list.clone();
    assert!(inspect(&w, SEND, &main).is_err());
    let mut unsigned = fixture("type4");
    let auth = &mut unsigned["authorizationList"][0];
    for name in ["r", "s", "yParity"] {
        auth.as_object_mut().unwrap().remove(name);
    }
    assert!(inspect(&w, SEND, &unsigned).is_err());
    unsigned["authorizationList"][0]["sign"] = json!(true);
    unsigned["authorizationList"][0]["authority"] = json!(w.address());
    assert_eq!(sign(&w, SEND, &unsigned), sign(&w, SEND, &fixture("type4")));
}

#[test]
fn related_bundle_recovers_the_spender_and_separates_gas() {
    let w = wallet();
    let p = fixture("sponsored-bundle");
    let reviewed = inspect(&w, SEND, &p).unwrap();
    let header = reviewed.sections()[0].lines().join(" ");
    assert!(header.contains("Gas account · Index 0"));
    assert!(header.contains("Stealth account · Index 7"));
    assert!(header.contains("sender pays gas"));
    assert!(header.contains(p["account"].as_str().unwrap()));
    assert!(header.contains(p["to"].as_str().unwrap()));
    assert_eq!(reviewed.sections().len(), 5);
    let already = fixture("related-bundle");
    assert_eq!(inspect(&w, SEND, &already).unwrap().sections().len(), 3);
    assert!(sign(&w, SEND, &already)["signedTransaction"]
        .as_str()
        .unwrap()
        .starts_with("0x02"));
    let mut missing = p.clone();
    missing.as_object_mut().unwrap().remove("related");
    assert!(inspect(&w, SEND, &missing).is_err());
    for (ptr, value) in [
        ("/related", json!(null)),
        ("/related", p["device"].clone()),
        ("/related/index", json!(8)),
        ("/to", p["account"].clone()),
        ("/data", fixture("type4")["data"].clone()),
        ("/data", json!("0x")),
        ("/value", json!("1")),
        (
            "/authorizationList/1/address",
            fixture("removal")["address"].clone(),
        ),
    ] {
        let mut bad = p.clone();
        *bad.pointer_mut(ptr).unwrap() = value;
        assert!(inspect(&w, SEND, &bad).is_err(), "Accepted {ptr}");
    }
    let mut bad = fixture("type4");
    bad["related"] = p["related"].clone();
    bad["data"] = p["data"].clone();
    bad["to"] = p["to"].clone();
    assert!(inspect(&w, SEND, &bad).is_err());
    // A delegation for the spender alone uses that account's nonce.
    let mut one = p.clone();
    one["authorizationList"].as_array_mut().unwrap().remove(0);
    assert_eq!(inspect(&w, SEND, &one).unwrap().sections().len(), 4);
    // Removal for the sender cannot change the bundle target's code.
    let mut removal = p.clone();
    removal["authorizationList"][0]["address"] = fixture("removal")["address"].clone();
    let cards = inspect(&w, SEND, &removal).unwrap();
    assert_eq!(cards.sections()[3].title, "Remove delegation");
}

#[test]
fn device_key_network_and_execution_network_are_both_visible() {
    let w = wallet();
    let mut tx = fixture("dual-delegation");
    tx["chainId"] = json!(56);
    for a in tx["authorizationList"].as_array_mut().unwrap() {
        a["chainId"] = json!(56);
        a["address"] = json!("0x48cf4b897f64d81212c1423d78a05e828d0ce19d");
    }
    let review = inspect(&w, SEND, &tx).unwrap();
    for card in &review.sections()[1..] {
        let lines = card.lines().join(" ");
        assert!(lines.contains("Ethereum · Chain 1"));
        assert!(lines.contains("BNB Chain · Chain 56"));
        assert!(lines.contains("differs"));
    }
    tx.as_object_mut().unwrap().remove("authorizationList");
    tx["chainId"] = json!(11155111);
    tx["to"] = json!("0xfff9976782d46cc05630d1f6ebab18b2324d6b14");
    tx["value"] = json!("1000000000000000000");
    tx["data"] = json!("0xd0e30db0");
    let review = inspect(&w, SEND, &tx).unwrap();
    assert!(review
        .lines()
        .join(" ")
        .contains("Sepolia · Chain 11155111"));
    assert_eq!(review.sections()[0].amount.as_deref(), Some("1 ETH"));
}

#[test]
fn estimate_nonce_requires_a_device_bundle_and_explicit_consent() {
    let w = wallet();
    let mut p = fixture("estimate-bundle");
    let r = inspect(&w, BUNDLE, &p).unwrap();
    let summary = &r.sections()[0];
    assert_eq!(summary.title, "Multicall gas estimate");
    assert!(summary.caution.is_some());
    assert!(summary.rows.contains(&(
        "Bundle nonce",
        "340282366920938463463374607431768211456".into()
    )));
    assert!(summary
        .notices
        .iter()
        .any(|n| n.contains("signature can authorize")));
    assert_eq!(r.sections().len(), 3);
    let mut main = fixture("multicall");
    main["nonce"] = p["nonce"].clone();
    assert!(inspect(&w, BUNDLE, &main).is_err());
    p["nonce"] = json!(u128::MAX.to_string());
    let regular = inspect(&w, BUNDLE, &p).unwrap();
    assert_eq!(regular.sections()[0].title, "Multicall");
    assert!(regular.sections()[0].caution.is_none());
}

#[test]
fn ledger_device_deployments_never_change_main_policy_or_hide_the_actual_target() {
    let w = wallet();
    for (chain, addr, legacy) in [
        (1, "0x2df3d82c06339387a4532c685daaf39a218cf56e", true),
        (1, "0x1f74b4339990db761bc0168f20d294a3a141497e", false),
        (56, "0x6fa84bc1587cc90978dc9535d4d38dc74fa4b522", true),
        (137, "0xa2bfd382c54bb33df6a13f21acd8770dc1e67d4d", false),
        (42161, "0x6fa84bc1587cc90978dc9535d4d38dc74fa4b522", true),
        (
            11155111,
            "0x05ae73c5925d843864ae6f261f3175de2ebcd963",
            false,
        ),
    ] {
        let mut device = fixture("stealth-delegation");
        let mut main = fixture("delegation");
        for request in [&mut device, &mut main] {
            request["chainId"] = json!(chain);
            request["address"] = json!(addr);
        }
        assert!(inspect(&w, AUTH, &main).is_err());
        let review = inspect(&w, AUTH, &device).unwrap();
        assert!(review.sections()[0].caution.is_some());
        assert_eq!(review.lines().join(" ").contains("without a nonce"), legacy);
        assert_eq!(
            sign(&w, AUTH, &device)["authorization"]["address"]
                .as_str()
                .unwrap()
                .to_lowercase(),
            addr
        );
    }
    let mut sponsored = fixture("sponsored-bundle");
    let alternate = "0x1f74b4339990db761bc0168f20d294a3a141497e";
    sponsored["authorizationList"][1]["address"] = json!(alternate);
    let review = inspect(&w, SEND, &sponsored).unwrap();
    assert!(review.sections()[0]
        .rows
        .iter()
        .any(|(field, address)| *field == "Expected delegate"
            && address.eq_ignore_ascii_case(alternate)));
    assert!(review.sections().last().unwrap().caution.is_some());
    for (chain, addr) in [
        (11155111, "0x19702345c059ac86a1f17434ebe0227d62f5965f"),
        (11155111, "0x2df3d82c06339387a4532c685daaf39a218cf56e"),
        (31337, "0x5bf5b11053e734690269c6b9d438f8c9d48f528a"),
        (8453, "0x1f74b4339990db761bc0168f20d294a3a141497e"),
    ] {
        let mut request = fixture("gas-delegation");
        request["chainId"] = json!(chain);
        request["address"] = json!(addr);
        assert!(inspect(&w, AUTH, &request).is_err());
    }
}
