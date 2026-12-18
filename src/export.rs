//! Encrypt an explicitly approved viewing-key export to the one requesting
//! app. The user must compare the request hash over an independent channel.
use crate::Result;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use p256::{ecdh::diffie_hellman, elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    account: String,
    recipient_public_key: String,
}
pub(crate) struct Recipient(PublicKey);

impl Recipient {
    pub(crate) fn parse(p: &Value, account: &str) -> Result<Self> {
        let req = Request::deserialize(p)
            .map_err(|_| "Viewing export requires an account and recipient encryption key.")?;
        if req.account != account {
            return Err("Private account mismatch.");
        }
        let err = "Invalid recipient encryption key.";
        let bytes = hex::decode(req.recipient_public_key.strip_prefix("0x04").ok_or(err)?)
            .map_err(|_| err)?;
        if bytes.len() != 64 {
            return Err(err);
        }
        Ok(Self(
            PublicKey::from_sec1_bytes(&[&[4u8], bytes.as_slice()].concat()).map_err(|_| err)?,
        ))
    }

    pub(crate) fn public_key(&self) -> String {
        format!(
            "0x{}",
            hex::encode(self.0.to_encoded_point(false).as_bytes())
        )
    }
    pub(crate) fn seal(self, viewing_key: Zeroizing<String>, hash: &str) -> Result<Value> {
        let err = "Unable to encrypt viewing data.";
        let mut entropy = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(entropy.as_mut()).map_err(|_| err)?;
        let key = SecretKey::from_slice(&*entropy).map_err(|_| err)?;
        let shared = diffie_hellman(key.to_nonzero_scalar(), self.0.as_affine());
        let mut aes = Zeroizing::new([0u8; 32]);
        let context = hash.as_bytes();
        hkdf::Hkdf::<Sha256>::new(Some(context), shared.raw_secret_bytes())
            .expand(b"anon-desktop/viewing-key/v1", aes.as_mut())
            .map_err(|_| err)?;
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).map_err(|_| err)?;
        let encrypted = Aes256Gcm::new((&*aes).into())
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: viewing_key.as_bytes(),
                    aad: context,
                },
            )
            .map_err(|_| err)?;
        let public = key.public_key().to_encoded_point(false);
        Ok(
            json!({"ephemeralPublicKey":hex::encode(public.as_bytes()),"nonce":hex::encode(nonce),
            "ciphertext":hex::encode(encrypted)}),
        )
    }
}
