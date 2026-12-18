//! Synthetic Ledger-compatible device accounts. The host sends only a slot.
use anon_desktop_signer::{
    review,
    vault::{self, Import, Wallet},
    Result, Review,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use zeroize::Zeroizing;

const PASSWORD: &str = "synthetic test vault";
const NOW: u64 = 1_800_000_000;
const ACCOUNT: &str = "anon_requestAccount";
const SEND: &str = "anon_signTransaction";
const PRIVATE: &str = "anon_signPrivate";

fn vault(index: u32) -> (Wallet, Vec<u8>) {
    let words = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    vault::seal(
        Import::Phrase {
            words: &words,
            passphrase: "",
            index,
        },
        PASSWORD,
    )
    .unwrap()
}

fn fixture(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(format!("tests/fixtures/device/{name}.json")).unwrap())
        .unwrap()
}

fn inspect(w: &Wallet, method: &str, params: &Value) -> Result<Review> {
    let file = json!({
        "version":1, "id":"ab".repeat(16), "expiresAt": NOW+300, "client":"extension",
        "method":method, "params":[params]
    });
    review(w, &serde_json::to_vec(&file).unwrap(), NOW)
}
fn sign(w: &Wallet, method: &str, params: &Value) -> Value {
    let reply = inspect(w, method, params).unwrap().approve(w, NOW).unwrap();
    let mut reply: Value = serde_json::from_slice(&reply).unwrap();
    reply["result"].take()
}

#[test]
fn all_sdk_purposes_and_boundaries_share_only_the_requested_address() {
    let (initial, data) = vault(1);
    let w = vault::unlock(&data, PASSWORD).unwrap();
    let mut seen = HashSet::new();
    for row in fixture("addresses").as_array().unwrap() {
        let params = json!({"device":row["device"]});
        let expected = row["address"].as_str().unwrap();
        let inspect = inspect(&w, ACCOUNT, &params).unwrap();
        let lines = inspect.lines().join(" ");
        assert!(lines.contains(expected));
        assert!(lines.contains(row["path"].as_str().unwrap()));
        assert!(lines.contains(if row["purposeId"] == 4 {
            "Gas account"
        } else {
            "Stealth account"
        }));
        assert!(!lines.contains(&w.display_address()));
        assert!(!lines.contains(w.private_address().unwrap().as_str()));
        let result = sign(&w, ACCOUNT, &params);
        let account = &result["account"];
        assert_eq!(account["device"], row["device"]);
        assert_eq!(account["accountIndex"], row["device"]["index"]);
        assert_eq!(
            account["evmAddress"].as_str().unwrap().to_lowercase(),
            expected.to_lowercase()
        );
        assert_eq!(account.get("railgunAddress"), Some(&Value::Null));
        assert!(seen.insert(expected.to_lowercase()));
        let methods = result["methods"].as_array().unwrap();
        for method in [SEND, "anon_signAuthorization", "anon_signBundle"] {
            assert!(methods.contains(&json!(method)));
        }
        assert!(!methods.contains(&json!("anon_exportViewingKey")));
    }
    assert_eq!(seen.len(), 8);
    assert_eq!(w.address(), initial.address());
    assert_eq!(
        sign(&w, ACCOUNT, &json!({}))["account"]["evmAddress"],
        w.address()
    );
}

#[test]
fn no_custom_paths_aliases_or_raw_key_fallback() {
    let (w, _) = vault(1);
    let (raw, _) = vault::seal(Import::PublicChainKey(&"01".repeat(32)), PASSWORD).unwrap();
    assert!(inspect(&raw, ACCOUNT, &fixture("gas")).is_err());
    let mut request = fixture("gas-send");
    request["account"] = json!(raw.address());
    assert!(inspect(&raw, SEND, &request).is_err());
    for malformed in [
        Value::Null,
        json!(["gas", 1, 0]),
        json!({"purpose":"gas","chainId":1}),
        json!({"purpose":"gas","chainId":1,"index":0,"path":"m/0"}),
        json!({"purpose":{"gas":null},"chainId":1,"index":0}),
        json!({"purpose":"gas","chainId":1,"path":0}),
    ] {
        assert!(inspect(&w, ACCOUNT, &json!({"device":malformed})).is_err());
    }
    for (key, value) in [
        ("purpose", json!("stealth")),
        ("purpose", json!(4)),
        ("purpose", json!("Gas")),
        ("chainId", json!(0)),
        ("chainId", json!(1u64 << 31)),
        ("chainId", json!("1")),
        ("index", json!(1u64 << 31)),
        ("index", json!(1u64 << 32)),
        ("index", json!(-1)),
        ("index", json!("0")),
    ] {
        let mut p = fixture("gas");
        p["device"][key] = value;
        assert!(inspect(&w, ACCOUNT, &p).is_err());
    }
    let mut extra = fixture("gas");
    extra["path"] = json!("m/44'/60'/0'/0/0");
    assert!(inspect(&w, ACCOUNT, &extra).is_err());
}

#[test]
fn device_signatures_require_the_reviewed_key_and_vault() {
    let (w, _) = vault(1);
    let (sibling, _) = vault(2);
    let mut p = fixture("gas-send");
    // Device addresses are independent of the parent software account index.
    assert_eq!(
        sign(&w, ACCOUNT, &fixture("gas")),
        sign(&sibling, ACCOUNT, &fixture("gas"))
    );
    assert!(inspect(&w, SEND, &p)
        .unwrap()
        .approve(&sibling, NOW)
        .is_err());
    let frozen = inspect(&w, SEND, &p).unwrap();
    p["device"] = fixture("stealth")["device"].take();
    assert!(inspect(&w, SEND, &p).is_err());
    assert!(frozen.approve(&w, NOW).is_ok());
    p["account"] = json!(w.address());
    assert!(inspect(&w, SEND, &p).is_err());
    p = fixture("gas-send");
    p.as_object_mut().unwrap().remove("device");
    assert!(inspect(&w, SEND, &p).is_err());
}

#[test]
fn private_fee_must_match_this_exact_device() {
    let (w, _) = vault(1);
    let mut fee = fixture("stealth-fee");
    let result = sign(&w, PRIVATE, &fee);
    let receipt = &result["signatures"][0]["clearSign"]["feeReceipt"];
    assert_eq!(receipt["account"], fee["requests"][0]["bundleAccount"]);
    assert_ne!(receipt["account"], w.address());
    assert!(receipt["tag"].is_string());
    fee["device"] = fixture("gas")["device"].take();
    assert!(inspect(&w, PRIVATE, &fee).is_err());
    fee.as_object_mut().unwrap().remove("device");
    assert!(inspect(&w, PRIVATE, &fee).is_err());
    let mut standalone: Value =
        serde_json::from_str(include_str!("fixtures/swaps/side-a.json")).unwrap();
    standalone["device"] = fixture("stealth")["device"].take();
    assert!(inspect(&w, PRIVATE, &standalone).is_err());
}

#[test]
fn device_requests_distinguish_signing_network_and_cannot_borrow_main_identity() {
    let (w, _) = vault(1);
    let mut send = fixture("gas-send");
    send["chainId"] = json!(8453);
    let r = inspect(&w, SEND, &send).unwrap();
    let lines = r.lines().join(" ");
    for term in [
        "Gas account",
        "Ethereum · Chain 1",
        "Base · Chain 8453",
        "differs",
    ] {
        assert!(lines.contains(term));
    }
    let mut fee = fixture("stealth-fee");
    fee["requests"][0]["boundParams"]["chainId"] = json!("0x2105");
    let r = inspect(&w, PRIVATE, &fee).unwrap();
    let lines = r.lines().join(" ");
    for term in [
        "Bundle fee for",
        "Ethereum · Chain 1",
        "Base · Chain 8453",
        "differs",
    ] {
        assert!(lines.contains(term));
    }
    let message =
        json!({"account":send["account"],"device":send["device"],"message":"Verify demo"});
    let result = sign(&w, "anon_signMessage", &message);
    assert_ne!(
        result,
        sign(
            &w,
            "anon_signMessage",
            &json!({"account":w.address(),"message":"Verify demo"})
        )
    );
    assert!(inspect(
        &w,
        "anon_signMessage",
        &json!({"account":w.address(),"device":send["device"],"message":"Verify demo"})
    )
    .is_err());
    for method in ["anon_exportViewingKey", "anon_authorizeSignIn"] {
        assert!(inspect(&w, method, &message).is_err());
    }
}
