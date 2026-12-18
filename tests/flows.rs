use anon_desktop_signer::{
    review,
    vault::{self, Import, Wallet},
    MAX_BYTES,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;
const PASSWORD: &str = "synthetic test password";
const ADDRESS: &str = "0x1111111111111111111111111111111111111111";
const TOKEN: &str = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
fn fixture() -> (Wallet, Vec<u8>) {
    let phrase = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    vault::seal(
        Import::Phrase {
            words: &phrase,
            passphrase: "",
            index: 1,
        },
        PASSWORD,
    )
    .unwrap()
}
fn file(method: &str, param: Value) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"version":1,"id":"abcd".repeat(8),"expiresAt":NOW+300,
        "client":"web","method":method,"params":[param]}),
    )
    .unwrap()
}
fn tx(w: &Wallet) -> Value {
    json!({"account":w.address(),"chainId":1,"nonce":"3","maxPriorityFeePerGas":"2000000000",
        "maxFeePerGas":"30000000000","gasLimit":"21000","to":ADDRESS,"value":"1234000000000000000","data":"0x"})
}

#[test]
fn vault_round_trip_is_password_bound_and_authenticated() {
    let (wallet, sealed) = fixture();
    let (_, other) = fixture();
    assert_ne!(sealed, other);
    assert!(vault::unlock(&sealed, "wrong").is_err());
    let again = vault::unlock(&sealed, PASSWORD).unwrap();
    assert_eq!(wallet.address(), again.address());
    assert_eq!(wallet.private_address(), again.private_address());
    for at in [0, 10, 27, 55, sealed.len() - 1] {
        let mut corrupt = sealed.clone();
        corrupt[at] ^= 1;
        assert!(vault::unlock(&corrupt, PASSWORD).is_err());
    }
    assert!(vault::unlock(&sealed[1..], PASSWORD).is_err());
}
#[test]
fn key_import_signs_public_only_and_checks_custody() {
    let (wallet, _) = fixture();
    let raw = Zeroizing::new(hex::encode([1u8; 32]));
    let (single, sealed) = vault::seal(Import::PublicChainKey(&raw), PASSWORD).unwrap();
    assert!(single.private_address().is_none());
    assert!(vault::unlock(&sealed, PASSWORD)
        .unwrap()
        .private_address()
        .is_none());
    let request = file("anon_signTransaction", tx(&single));
    assert!(review(&wallet, &request, NOW).is_err());
    assert!(review(&single, &request, NOW)
        .unwrap()
        .approve(&wallet, NOW)
        .is_err());
    assert!(review(&single, &request, NOW)
        .unwrap()
        .approve(&single, NOW)
        .is_ok());
    assert!(review(&single, &file("anon_exportViewingKey", json!({})), NOW).is_err());
    assert!(review(&single, &file("anon_signPrivate", json!({})), NOW).is_err());
}
#[test]
fn input_and_disk_limits() {
    assert!(vault::seal(Import::PublicChainKey("short"), PASSWORD).is_err());
    let words = vault::fresh_phrase().unwrap();
    assert_eq!(words.split_whitespace().count(), 24);
    assert!(vault::seal(
        Import::Phrase {
            words: &words,
            passphrase: "",
            index: 0
        },
        "weak"
    )
    .is_err());
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("wallet.anonvault");
    vault::write_new(&file, b"first").unwrap();
    assert!(vault::write_new(&file, b"second").is_err());
    assert!(vault::read_file(&file, 3).is_err());
    assert_eq!(vault::read_file(&file, 5).unwrap().as_slice(), b"first");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
}
#[test]
fn cli_label_is_displayed_and_bound_to_the_approved_bytes() {
    use sha2::{Digest, Sha256};
    let (wallet, _) = fixture();
    let web = file("anon_requestAccount", json!({}));
    let mut request: Value = serde_json::from_slice(&web).unwrap();
    request["client"] = json!("cli");
    let bytes = serde_json::to_vec(&request).unwrap();
    let cli = review(&wallet, &bytes, NOW).unwrap();
    assert_eq!(cli.claimed_client(), "CLI");
    assert_ne!(
        cli.request_hash(),
        review(&wallet, &web, NOW).unwrap().request_hash()
    );
    let reply: Value = serde_json::from_slice(&cli.approve(&wallet, NOW).unwrap()).unwrap();
    assert_eq!(reply["requestHash"], hex::encode(Sha256::digest(&bytes)));
    assert_eq!(reply["result"]["account"]["vendor"], "anon-desktop");
    for invalid in ["CLI", "cli ", "terminal", ""] {
        request["client"] = json!(invalid);
        assert!(review(&wallet, &serde_json::to_vec(&request).unwrap(), NOW).is_err());
    }
}

#[test]
fn refuses_ambiguous_blind_and_expired_requests() {
    let (w, _) = fixture();
    for method in [
        "eth_sign",
        "personal_sign",
        "anon_connect",
        "anon_signTypedData",
        "anon_signHash",
    ] {
        assert!(review(&w, &file(method, json!({})), NOW).is_err());
    }
    let data = file("anon_requestAccount", json!({}));
    let text = String::from_utf8(data.clone()).unwrap();
    assert!(review(
        &w,
        text.replace("\"client\":", "\"client\":\"mobile\",\"client\":")
            .as_bytes(),
        NOW
    )
    .is_err());
    assert!(review(&w, &[0u8; MAX_BYTES + 1], NOW).is_err());
    assert!(review(&w, &data, NOW - 400).is_err());
    assert!(review(&w, &data, NOW + 300).is_err());
    assert!(review(&w, &data, NOW)
        .unwrap()
        .approve(&w, NOW + 301)
        .is_err());
    let reply = review(&w, &data, NOW).unwrap().approve(&w, NOW).unwrap();
    let parsed: Value = serde_json::from_slice(&reply).unwrap();
    assert!(parsed["result"].get("viewingKey").is_none());
    assert_eq!(parsed["result"]["account"]["evmAddress"], w.address());
    assert!(review(
        &w,
        &file("anon_requestAccount", json!({"viewingKey":1})),
        NOW
    )
    .is_err());
}
#[test]
fn local_review_and_opaque_call_refusals() {
    let (w, _) = fixture();
    let mut payload = tx(&w);
    let mut request = file("anon_signTransaction", payload.clone());
    let frozen = review(&w, &request, NOW).unwrap();
    assert!(frozen.lines().join(" ").contains("1.234 ETH"));
    assert!(frozen.lines().join(" ").contains("0.00063 ETH"));
    request.fill(0);
    assert!(frozen.approve(&w, NOW).is_ok());
    for (key, value) in [
        ("chainId", json!(333)),
        ("account", json!(ADDRESS)),
        ("value", json!("01")),
        ("nonce", json!(1)),
        ("maxFeePerGas", json!("3")),
        ("label", json!("Trust me")),
        ("data", json!("0x00000000")),
        ("digest", json!("untrusted")),
        ("accessList", json!([])),
    ] {
        let mut bad = payload.clone();
        bad[key] = value;
        assert!(review(&w, &file("anon_signTransaction", bad), NOW).is_err());
    }
    payload["value"] = json!("0");
    payload["gasLimit"] = json!("80000");
    payload["to"] = json!(TOKEN);
    for (selector, expected) in [
        ("a9059cbb", "Send 1.25 USDC"),
        ("095ea7b3", "Set allowance to 1.25 USDC"),
    ] {
        payload["data"] = json!(format!(
            "0x{selector}{:0>64}{:064x}",
            &ADDRESS[2..],
            1250000u64
        ));
        let r = review(&w, &file("anon_signTransaction", payload.clone()), NOW).unwrap();
        let display = r.lines().join(" ");
        assert!(
            display.contains(expected)
                && display.contains(ADDRESS)
                && display.contains("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
        );
        for field in ["to", "value", "data"] {
            let mut bad = payload.clone();
            bad[field] = match field {
                "to" => json!(ADDRESS),
                "value" => json!("2"),
                _ => json!(format!("{}00", payload["data"].as_str().unwrap())),
            };
            let result = review(&w, &file("anon_signTransaction", bad), NOW);
            if field == "to" {
                let unlisted = result.unwrap();
                assert!(unlisted.sections()[0].caution.is_some());
                assert!(!unlisted.lines().join(" ").contains("USDC"));
            } else {
                assert!(result.is_err());
            }
        }
    }
    payload["data"] = json!(format!(
        "0x095ea7b3{:0>64}{}",
        &ADDRESS[2..],
        "ff".repeat(32)
    ));
    let unlimited = review(&w, &file("anon_signTransaction", payload), NOW).unwrap();
    assert_eq!(unlimited.sections()[0].title, "Unlimited approval");
    assert!(unlimited.sections()[0].caution.is_some());
}

#[test]
fn private_review_binds_full_destination_amount_and_network() {
    let (w, _) = fixture();
    let param = json!({"account":w.private_address(),"requests":[{
        "merkleRoot":format!("0x{}","01".repeat(32)),"nullifiers":[format!("0x{}","02".repeat(32))],
        "boundParams":{"treeNumber":0,"chainId":"0x1","minGasPrice":"0x1","unshield":1},
        "outputs":[{"kind":"unshield","recipientAddress":ADDRESS,"tokenHash":format!("0x{}{}","00".repeat(12),&TOKEN[2..]),"value":"0xf4240"}]
    }]});
    let r = review(&w, &file("anon_signPrivate", param.clone()), NOW).unwrap();
    let text = r.lines().join(" ");
    assert!(
        text.contains("1 USDC")
            && text.contains("Ethereum")
            && text.contains(ADDRESS)
            && text.contains("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
    );
    let result: Value = serde_json::from_slice(&r.approve(&w, NOW).unwrap()).unwrap();
    assert_eq!(
        result["result"]["signatures"][0]["clearSign"]["outputs"][0]["kind"],
        "unshield"
    );
    let mut redirect = param;
    redirect["requests"][0]["boundParams"]["unshield"] = json!(2);
    assert!(review(&w, &file("anon_signPrivate", redirect), NOW).is_err());
}

const WETH: &str = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
#[test]
fn wraps_require_registered_deployments_and_canonical_abi() {
    let (w, _) = fixture();
    let mut payload = tx(&w);
    payload["to"] = json!(WETH);
    payload["gasLimit"] = json!("85000");
    let check = |p: &Value| review(&w, &file("anon_signTransaction", p.clone()), NOW);
    assert!(check(&payload).is_err()); // no ambiguous empty-data fallback
    payload["data"] = json!("0xd0e30db0");
    let review = check(&payload).unwrap();
    assert_eq!(review.sections()[0].title, "Wrap");
    assert!(review.lines().contains(&"Receive 1.234 WETH".to_owned()));
    for (field, value) in [
        ("data", json!("0xd0e30db000")),
        ("to", json!(TOKEN)),
        ("value", json!("0")),
        ("to", json!("0xC02aaa39b223fe8d0a0e5c4f27ead9083c756cc2")),
        ("data", json!(format!("0x2e1a7d4d{:064x}", 1))),
    ] {
        let mut bad = payload.clone();
        bad[field] = value;
        assert!(check(&bad).is_err());
    }
    payload["data"] = json!(format!("0x2e1a7d4d{:064x}", 1));
    payload["value"] = json!("0");
    let review = check(&payload).unwrap();
    assert_eq!(review.sections()[0].title, "Unwrap");
    assert_eq!(
        review.sections()[0].amount.as_deref(),
        Some("0.000000000000000001 WETH")
    );
    for data in [
        format!("0x2e1a7d4d{:064x}", 0),
        format!("0x2e1a7d4d{:064x}ff", 1),
        format!("0xa9059cbb{:064x}{:064x}", 0, 1),
        format!("0x095ea7b3{}{:064x}", "11".repeat(32), 1),
        format!("0x095ea7b3{:064x}{:064x}", 1, 1)[..134].into(),
        "0xac9650d8".into(),
    ] {
        payload["data"] = json!(data);
        assert!(check(&payload).is_err());
    }
}

#[test]
fn private_deadlines_limit_review_and_approval_even_when_file_is_fresh() {
    let (wallet, _) = fixture();
    for (sample, deadline) in [
        (include_str!("fixtures/swaps/side-a.json"), NOW + 900),
        (include_str!("fixtures/schedule/private.json"), NOW + 172800),
    ] {
        let params = serde_json::from_str(sample).unwrap();
        let mut request: Value = serde_json::from_slice(&file("anon_signPrivate", params)).unwrap();
        request["expiresAt"] = json!(deadline + 90);
        let request = serde_json::to_vec(&request).unwrap();
        let frozen = review(&wallet, &request, deadline - 20).unwrap();
        assert_eq!(frozen.expires_at(), deadline);
        assert!(frozen.approve(&wallet, deadline).is_err());
        assert!(review(&wallet, &request, deadline).is_err());
    }
}

#[test]
fn message_is_fully_disclosed_and_cannot_bypass_enrollment() {
    let (w, _) = fixture();
    let inspect = |v| review(&w, &file("anon_signMessage", v), NOW);
    for text in ["First line\nNext line  ".to_owned(), "x".repeat(1024)] {
        let r = inspect(json!({"account":w.address(),"message":text})).unwrap();
        let card = &r.sections()[0];
        assert!(card.caution.is_some());
        assert!(card.rows.contains(&("Message text", text)));
        assert!(card.rows.contains(&("Valid on", "Every network".into())));
        assert!(r.approve(&w, NOW).is_ok());
    }
    for text in [
        "",
        " \n ",
        "\t",
        "x\r\n",
        "x\u{0}",
        "☞",
        "\u{202e}",
        "Anon sign-in key v1\nAllow this device",
        "Anon account setup v2\nCreate or restore my Anon account",
        "Revoke all Anon sign-in keys\nAddress: 0x00",
        "Login to anon.buzz: alice.anon.buzz at 2026-12-15T10:00:00Z",
        "Authorize new passkey for alice.anon.buzz\nChallenge: AAAA",
        "  authorize NEW passkey for alice.anon.buzz\nChallenge: AAAA",
        "Reset all passkeys for profile 0x00\nTimestamp: 2026-12-15T10:00:00Z",
        &"x".repeat(1025),
    ] {
        assert!(inspect(json!({"account":w.address(),"message":text})).is_err());
    }
    assert!(inspect(json!({"account":ADDRESS,"message":"Hi"})).is_err());
    assert!(inspect(json!({"account":w.address(),"message":"Hi","hash":"0x00"})).is_err());
}
