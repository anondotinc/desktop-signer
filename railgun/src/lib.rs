//! The RAILGUN V2 boundary. Untrusted JSON can only produce a review. Signing
//! consumes that exact review and derives the commitments and hash locally.
#![forbid(unsafe_code)]

pub mod display;
mod gateway;
mod keys;
mod notes;
mod review;
mod schedule;
mod swaps;

use ark_bn254::Fr;
use ark_ff::PrimeField;
use curve25519_dalek::edwards::EdwardsPoint;
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub use gateway::gateway_hash;
use keys::{be, poseidon};
use review::Payment;
pub use review::{shield_npk, unshield_commitment, Review};

impl Review {
    /// Clamp the file deadline to a swap or scheduled payment deadline.
    pub fn valid_until(&self) -> Option<u64> {
        self.payments
            .iter()
            .filter_map(|p| {
                if let Some(order) = p.swap.as_ref() {
                    return order["order"]["validUntil"].as_u64();
                }
                p.schedule.as_ref()?["executeBefore"]
                    .as_u64()
                    .filter(|&v| v != 0)
            })
            .min()
    }
}

type Result<T> = std::result::Result<T, &'static str>;

pub struct Wallet {
    spending: Zeroizing<[u8; 32]>,
    viewing: Zeroizing<[u8; 32]>,
    public: [Fr; 2],
    owner: Recipient,
}

#[derive(Clone, Copy)]
struct Recipient {
    master: Fr,
    viewing: EdwardsPoint,
}

impl Wallet {
    /// Derive Anon software-wallet keys using the BIP39 seed, with the account
    /// index in the final hardened path component used by the RAILGUN engine.
    pub fn from_seed(seed: &[u8; 64], account_index: u32) -> Result<Self> {
        let spending = keys::derive(seed, 44, account_index)?;
        let viewing = keys::derive(seed, 420, account_index)?;
        let public = keys::spending_public(&spending)?;
        let nullifier = Zeroizing::new(poseidon(&[Fr::from_be_bytes_mod_order(&*viewing)])?);
        let master = poseidon(&[public[0], public[1], *nullifier])?;
        let owner = Recipient {
            master,
            viewing: EdwardsPoint::mul_base_clamped(keys::viewing_head(&viewing)),
        };
        Ok(Self {
            spending,
            viewing,
            public,
            owner,
        })
    }

    pub fn address(&self) -> String {
        self.owner.address()
    }

    /// Explicit export only. This string conveys continuing access to history.
    pub fn viewing_key(&self) -> Result<String> {
        // RAILGUN AbstractWallet.generateShareableViewingKey serializes two
        // 64-character hex strings (vpriv, spub) using MessagePack.
        let mut packed = Zeroizing::new(Vec::with_capacity(144));
        packed.extend_from_slice(b"\x82\xa5vpriv\xd9\x40");
        packed.extend_from_slice(Zeroizing::new(hex::encode(self.viewing.as_slice())).as_bytes());
        packed.extend_from_slice(b"\xa4spub\xd9\x40");
        packed.extend_from_slice(hex::encode(keys::pack(self.public)).as_bytes());
        Ok(hex::encode(&*packed))
    }

    /// Expects the single parameter object of anon_signPrivate. There is no
    /// acceptance path for provisional hashes, ciphertexts or caller UI copy.
    pub fn review(&self, params: &Value) -> Result<Review> {
        review::parse(self, params)
    }

    /// The host calls this once after displaying *all* review lines and
    /// obtaining local consent. All results are returned together or discarded.
    pub fn sign(&self, review: Review) -> Result<Value> {
        if review.owner != self.address() {
            return Err("The reviewed account changed. Review again.");
        }
        let signatures = review
            .payments
            .iter()
            .map(|payment| self.sign_payment(payment))
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({ "signatures": signatures }))
    }

    fn sign_payment(&self, payment: &Payment) -> Result<Value> {
        let mut commitments = Vec::new();
        let mut ciphertexts = Vec::new();
        let mut outputs = Vec::new();
        for output in &payment.outputs {
            let built = notes::build(self, output, &payment.wallet_source)?;
            commitments.push(built.commitment);
            if let Some(ciphertext) = built.ciphertext {
                ciphertexts.push(ciphertext);
            }
            outputs.push(json!({
                "kind": output.destination.kind(),
                "response": hex0x(&built.response)
            }));
        }
        let mut inputs = vec![payment.root, notes::bound_hash(payment, &ciphertexts)];
        inputs.extend(&payment.nullifiers);
        inputs.extend(&commitments);
        let message = poseidon(&inputs)?;
        let (r8, s) = keys::sign(&self.spending, self.public, message)?;
        let mut result = json!({
            "R8": [hex0x(&be(r8[0])), hex0x(&be(r8[1]))],
            "S": hex0x(&s),
            "clearSign": { "msgHash": hex0x(&be(message)), "outputs": outputs }
        });
        if payment.bundle_account.is_some() {
            result["clearSign"]["feeInfo"] = crate::review::fee_info(
                payment,
                &commitments,
                notes::bound_digest(payment, &ciphertexts),
            )?;
        }
        Ok(result)
    }
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

#[cfg(test)]
mod tests;
