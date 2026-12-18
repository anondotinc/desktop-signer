//! A one-use channel for a single private proof, viewing export, sign-in or
//! account setup. The app obtains the secret directly from the signer display
//! before moving any ciphertext.
use crate::{protocol::review_input, vault::Wallet, Result, Review, MAX_BYTES};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use data_encoding::BASE64URL_NOPAD;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MAX_TEXT: usize = 263_168;
const REFUSED: &str = "Invalid or expired secure transfer. Start again with a new code.";
const LIFETIME: Duration = Duration::from_secs(120);

pub struct Pairing {
    key: Zeroizing<[u8; 32]>,
    start: Instant,
    wall: u64,
}

pub struct ReplyKey {
    session: Pairing,
    fingerprint: String,
}

impl Pairing {
    pub fn new(now: u64) -> Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        getrandom::getrandom(key.as_mut()).map_err(|_| REFUSED)?;
        Ok(Self {
            key,
            start: Instant::now(),
            wall: now,
        })
    }

    pub fn expired(&self, now: u64) -> bool {
        self.seconds_left(now) == 0
    }

    pub fn seconds_left(&self, now: u64) -> u64 {
        LIFETIME
            .as_secs()
            .saturating_sub(self.start.elapsed().as_secs().max(now.abs_diff(self.wall)))
    }

    /// Display locally only. Never save or send this with the request.
    pub fn code(&self) -> Zeroizing<String> {
        let mut s = Zeroizing::new(String::with_capacity(77));
        s.push_str("anon-pair-v1:");
        s.push_str(&Zeroizing::new(hex::encode(self.key.as_slice())));
        s
    }

    /// Any attempt consumes the pairing, including malformed or unrelated RPCs.
    pub fn open(self, wallet: &Wallet, bytes: &[u8], now: u64) -> Result<(Review, ReplyKey)> {
        if self.expired(now) || bytes.len() > MAX_TEXT {
            return Err(REFUSED);
        }
        let input = std::str::from_utf8(bytes).map_err(|_| REFUSED)?.trim();
        let (nonce, body) = input
            .strip_prefix("anon-request-v1.")
            .ok_or(REFUSED)?
            .split_once('.')
            .ok_or(REFUSED)?;
        if nonce.len() != 24 || nonce.as_bytes().iter().any(u8::is_ascii_uppercase) {
            return Err(REFUSED);
        }
        let mut iv = [0u8; 12];
        hex::decode_to_slice(nonce, &mut iv).map_err(|_| REFUSED)?;
        let raw = BASE64URL_NOPAD
            .decode(body.as_bytes())
            .map_err(|_| REFUSED)?;
        if !(17..=MAX_BYTES + 16).contains(&raw.len()) {
            return Err(REFUSED);
        }
        let clear = Zeroizing::new(
            Aes256Gcm::new((&*self.key).into())
                .decrypt(
                    (&iv).into(),
                    Payload {
                        msg: &raw,
                        aad: b"anon-transfer/v1/request",
                    },
                )
                .map_err(|_| REFUSED)?,
        );
        let request = review_input(wallet, &clear, now, true)?;
        if request.protected_reply_label().is_none() {
            return Err("Secure transfer carries a private transaction, viewing access, sign-in or account setup.");
        }
        let fingerprint = request.request_hash().to_owned();
        Ok((
            request,
            ReplyKey {
                session: self,
                fingerprint,
            },
        ))
    }
}

impl ReplyKey {
    pub fn expired(&self, now: u64) -> bool {
        self.session.expired(now)
    }

    pub fn seconds_left(&self, now: u64) -> u64 {
        self.session.seconds_left(now)
    }

    /// A protected request cannot produce a plaintext reply through this path.
    pub fn approve(self, request: Review, wallet: &Wallet, now: u64) -> Result<Zeroizing<Vec<u8>>> {
        if self.expired(now)
            || self.fingerprint != request.request_hash()
            || request.protected_reply_label().is_none()
        {
            return Err(REFUSED);
        }
        let clear = request.approve(wallet, now)?;
        if clear.len() > MAX_BYTES {
            return Err(REFUSED);
        }
        let mut iv = [0u8; 12];
        getrandom::getrandom(&mut iv).map_err(|_| REFUSED)?;
        let aad = format!("anon-transfer/v1/reply/{}", self.fingerprint);
        let raw = Aes256Gcm::new((&*self.session.key).into())
            .encrypt(
                (&iv).into(),
                Payload {
                    msg: &clear,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| REFUSED)?;
        Ok(Zeroizing::new(
            format!(
                "anon-reply-v1.{}.{}",
                hex::encode(iv),
                BASE64URL_NOPAD.encode(&raw)
            )
            .into_bytes(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::review;
    use crate::vault::{self, Import};
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;
    fn fixture() -> Wallet {
        let words = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
        vault::seal(
            Import::Phrase {
                words: &words,
                passphrase: "",
                index: 1,
            },
            "synthetic vault only",
        )
        .unwrap()
        .0
    }

    fn request(wallet: &Wallet, id: u8) -> Vec<u8> {
        let mut data: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/bundles/fee.json")).unwrap();
        data["account"] = json!(wallet.private_address());
        serde_json::to_vec(&json!({"version":1,"id":hex::encode([id;16]),"expiresAt":NOW+300,"client":"mobile","method":"anon_signPrivate","params":[data]})).unwrap()
    }

    fn protect(pair: &Pairing, msg: &[u8], aad: &[u8]) -> Vec<u8> {
        let iv = [9; 12];
        let sealed = Aes256Gcm::new((&*pair.key).into())
            .encrypt((&iv).into(), Payload { msg, aad })
            .unwrap();
        format!(
            "anon-request-v1.{}.{}",
            hex::encode(iv),
            BASE64URL_NOPAD.encode(&sealed)
        )
        .into_bytes()
    }

    #[test]
    fn pair_consumed_on_malformed_misdirected_or_late_request() {
        let wallet = fixture();
        let clear = request(&wallet, 1);
        let context = b"anon-transfer/v1/request";
        for case in 0..8 {
            let pair = Pairing::new(NOW).unwrap();
            let mut data = protect(&pair, &clear, context);
            let mut time = NOW;
            match case {
                0 => data = clear.clone(),
                1 => data[39] ^= 1,
                2 => data.extend_from_slice(b"="),
                3 => time += 120,
                4 => data = protect(&Pairing::new(NOW).unwrap(), &clear, context),
                5 => data = protect(&pair, &clear, b"anon-transfer/v1/reply/"),
                6 => data = vec![0; MAX_TEXT+1],
                _ => data = protect(&pair, &serde_json::to_vec(&json!({"version":1,"id":"12".repeat(16),"expiresAt":NOW+30,"client":"mobile","method":"anon_requestAccount","params":[{}]})).unwrap(), context),
            }
            assert!(pair.open(&wallet, &data, time).is_err());
        }
    }

    #[test]
    fn viewing_export_and_sign_in_travel_sealed() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let wallet = fixture();
        let context = b"anon-transfer/v1/request";
        let envelope = |method: &str, params: serde_json::Value| {
            serde_json::to_vec(&json!({"version":1,"id":"34".repeat(16),"expiresAt":NOW+60,"client":"extension","method":method,"params":[params]})).unwrap()
        };
        let point = p256::SecretKey::from_slice(&[7; 32])
            .unwrap()
            .public_key()
            .to_encoded_point(false);
        let point = format!("0x{}", hex::encode(point.as_bytes()));
        for (method, params, label, field) in [
            (
                "anon_exportViewingKey",
                json!({"account":wallet.private_address(),"recipientPublicKey":point}),
                "Encrypted viewing access",
                "ciphertext",
            ),
            (
                "anon_authorizeSignIn",
                json!({"account":wallet.address(),"devicePublicKey":point,"timestampMs":NOW*1000}),
                "Encrypted sign-in approval",
                "walletSignature",
            ),
        ] {
            let pair = Pairing::new(NOW).unwrap();
            let secret = *pair.key;
            let data = protect(&pair, &envelope(method, params), context);
            let (reviewed, key) = pair.open(&wallet, &data, NOW).unwrap();
            assert_eq!(reviewed.protected_reply_label(), Some(label));
            let hash = reviewed.request_hash().to_owned();
            let reply = key.approve(reviewed, &wallet, NOW).unwrap();
            // Only the holder of the code can read the reply, and only for this request.
            let text = std::str::from_utf8(&reply).unwrap();
            let (nonce, body) = text
                .strip_prefix("anon-reply-v1.")
                .unwrap()
                .split_once('.')
                .unwrap();
            let mut iv = [0u8; 12];
            hex::decode_to_slice(nonce, &mut iv).unwrap();
            let clear = Aes256Gcm::new((&secret).into())
                .decrypt(
                    (&iv).into(),
                    Payload {
                        msg: &BASE64URL_NOPAD.decode(body.as_bytes()).unwrap(),
                        aad: format!("anon-transfer/v1/reply/{hash}").as_bytes(),
                    },
                )
                .unwrap();
            let opened: serde_json::Value = serde_json::from_slice(&clear).unwrap();
            assert_eq!(opened["method"], method);
            assert_eq!(opened["requestHash"], hash);
            assert!(opened["result"][field].is_string());
        }
        // Any other method is refused, and the attempt still uses up the code.
        let pair = Pairing::new(NOW).unwrap();
        let data = protect(
            &pair,
            &envelope(
                "anon_signMessage",
                json!({"account":wallet.address(),"message":"hello"}),
            ),
            context,
        );
        assert!(pair.open(&wallet, &data, NOW).is_err());
    }

    #[test]
    fn protected_key_only_answers_the_live_review() {
        let wallet = fixture();
        let clear = request(&wallet, 1);
        for case in 0..3 {
            let pair = Pairing::new(NOW).unwrap();
            let data = protect(&pair, &clear, b"anon-transfer/v1/request");
            let (reviewed, key) = pair.open(&wallet, &data, NOW).unwrap();
            match case {
                0 => assert!(key.approve(reviewed, &wallet, NOW + 120).is_err()),
                1 => assert!(key
                    .approve(
                        review(&wallet, &request(&wallet, 2), NOW).unwrap(),
                        &wallet,
                        NOW
                    )
                    .is_err()),
                _ => assert!(key
                    .approve(reviewed, &wallet, NOW)
                    .unwrap()
                    .starts_with(b"anon-reply-v1.")),
            }
        }
    }
}
