//! Rebuild the v2 profile preimage and its exact wallet authorization. Never
//! sign a supplied account-setup string, request hash or display summary.
use super::{bytes, Authorization};
use crate::{vault::Wallet, Result};
use anon_railgun::display::Section;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Setup {
    account: String,
    username: String,
    zk_address: String,
    device_public_key: String,
    session_public_key: String,
    timestamp_ms: u64,
    nonce: String,
    unlisted: bool,
    register_passkey: bool,
}

fn lp(hash: &mut Sha256, data: &[u8]) {
    hash.update((data.len() as u32).to_be_bytes());
    hash.update(data);
}

pub(crate) fn review(wallet: &Wallet, param: &Value, now: u64) -> Result<(Authorization, Section)> {
    let data = Setup::deserialize(param).map_err(|_| "Invalid account setup.")?;
    if !wallet.matches_address(&data.account)
        || wallet.private_address().as_deref() != Some(data.zk_address.as_str())
    {
        return Err("Account setup requires this wallet's public and private addresses.");
    }
    if data.register_passkey {
        return Err("Passkey registration is unavailable during desktop setup.");
    }
    let label = data
        .username
        .strip_suffix(".anon.buzz")
        .ok_or("Invalid account name.")?;
    let private = label.len() == 63
        && label
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    if (private && !data.unlisted)
        || (!private
            && (!(4..=62).contains(&label.len())
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())))
    {
        return Err("Invalid account name or visibility.");
    }
    let nonce = bytes(&data.nonce)?;
    let device = bytes(&data.device_public_key)?;
    let session = bytes(&data.session_public_key)?;
    if nonce.len() != 16 || session == device {
        return Err("Expected a fresh nonce and distinct device and session keys.");
    }
    let (issued, utc) = super::issued_at(data.timestamp_ms, now)?;
    let device_id = super::key_fingerprint(&device)?;
    let session_id = super::key_fingerprint(&session)?;
    let mut hash = Sha256::new();
    hash.update(b"anon-profile-create-v2");
    lp(&mut hash, data.username.as_bytes());
    lp(&mut hash, &wallet.address_bytes());
    lp(&mut hash, data.zk_address.as_bytes());
    lp(&mut hash, &device);
    lp(&mut hash, &session);
    hash.update(data.timestamp_ms.to_be_bytes());
    lp(&mut hash, &nonce);
    hash.update([u8::from(data.unlisted), 0]);
    let digest = format!("0x{}", hex::encode(hash.finalize()));
    let name = if private { "private" } else { &data.username };
    let message = format!(
        "Anon account setup v2\nCreate or restore my Anon account and allow this device to sign in.\nAddress: {}\nAccount: {name}\nKey: {device_id}\nRequest: {digest}\nPasskey: none\nIssued: {utc}",
        wallet.address()
    );
    let card = Section {
        title: "Create or restore account",
        rows: vec![
            ("Account", name.to_owned()),
            ("Visibility", if data.unlisted { "Unlisted" } else { "Listed" }.into()),
            ("Public address", wallet.display_address()),
            ("Private address", data.zk_address),
            ("Device fingerprint", device_id),
            ("First session", session_id),
            ("Passkey", "None".into()),
            ("Issued", utc),
        ],
        notices: vec!["This device can sign in to your account and change your payment addresses. Compare the request fingerprint with your wallet before approving."],
        caution: Some("I authorize this device and its first sign-in."),
        details: vec![
            ("Account identifier",data.username),
            ("Setup message", message.clone()),
            ("Device key", data.device_public_key),
            ("Session key", data.session_public_key),
            ("Nonce", data.nonce),
            ("Issued in milliseconds", data.timestamp_ms.to_string()),
        ],
        ..Default::default()
    };
    Ok((Authorization { message, issued }, card))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{self, Import};
    use serde_json::json;
    use zeroize::Zeroizing;

    #[test]
    fn setup_checks_every_identity_and_refuses_passkeys_expiry_and_generic_messages() {
        let words = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
        let (wallet, _) = vault::seal(
            Import::Phrase {
                words: &words,
                passphrase: "",
                index: 1,
            },
            "synthetic vault only",
        )
        .unwrap();
        let now = 1_800_000_000;
        let key = |value| {
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let point = p256::SecretKey::from_slice(&[value; 32])
                .unwrap()
                .public_key()
                .to_encoded_point(false);
            format!("0x{}", hex::encode(point.as_bytes()))
        };
        let data = json!({
            "account":wallet.address(), "zkAddress":wallet.private_address(), "username":format!("{}.anon.buzz","a".repeat(63)),
            "devicePublicKey":key(1),"sessionPublicKey":key(2),
            "timestampMs":now*1000+321,"nonce":format!("0x{}","12".repeat(16)),
            "unlisted":true,"registerPasskey":false
        });
        let (auth, _) = review(&wallet, &data, now).unwrap();
        let text = json!({"account":wallet.address(),"message":auth.message});
        assert!(crate::message::review(&wallet, &text).is_err());
        assert!(auth.sign(&wallet.evm, now + 91).is_err());
        for (k, v) in [
            ("sessionPublicKey", data["devicePublicKey"].clone()),
            ("devicePublicKey", json!("0x0400")),
            ("timestampMs", json!((now - 91) * 1000)),
            ("unlisted", json!(false)),
            ("registerPasskey", json!(true)),
            ("username", json!("demo.anon.buzz\nPasskey: none")),
            ("nonce", json!("0xff")),
            ("zkAddress", json!("0zk1wrong")),
            (
                "account",
                json!("0x0000000000000000000000000000000000000000"),
            ),
            ("unknown", json!(true)),
        ] {
            let mut changed = data.clone();
            changed[k] = v;
            assert!(review(&wallet, &changed, now).is_err(), "{k}");
        }
    }
}
