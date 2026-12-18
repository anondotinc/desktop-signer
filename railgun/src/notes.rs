//! Recreate v2 commitments and the ABI preimage from signer-generated notes.
//! Only a verified SwapAdapt output may pin its order-committed note random.
use aes::Aes256;
use aes_gcm::{
    aead::{consts::U16, AeadInPlace},
    AesGcm, KeyInit,
};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use ctr::cipher::{KeyIvInit, StreamCipher};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak256;
use zeroize::Zeroizing;

use crate::{
    keys::{be, poseidon, viewing_head},
    review::{Destination, Output, Payment},
    Result, Wallet,
};

pub(super) struct Built {
    pub commitment: Fr,
    pub response: Vec<u8>,
    pub ciphertext: Option<Ciphertext>,
}

pub(super) struct Ciphertext {
    blocks: [u8; 128],
    sender: [u8; 32],
    receiver: [u8; 32],
    annotation: Vec<u8>,
}

fn entropy<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| "OS entropy unavailable.")?;
    Ok(bytes)
}

fn blind(random: [u8; 16], sender_random: [u8; 15]) -> Result<Scalar> {
    let mut bytes = [0u8; 32];
    bytes[16..].copy_from_slice(&random);
    for (slot, part) in bytes[17..].iter_mut().zip(sender_random) {
        *slot ^= part;
    }
    // The engine interprets the SHA-512 digest as big endian.
    let mut wide = <[u8; 64]>::from(Sha512::digest(bytes));
    wide.reverse();
    let scalar = Scalar::from_bytes_mod_order_wide(&wide);
    if scalar == Scalar::ZERO {
        return Err("Invalid blinding scalar.");
    }
    Ok(scalar)
}

pub(super) fn build(wallet: &Wallet, output: &Output, source: &[u8; 15]) -> Result<Built> {
    let token = Fr::from_be_bytes_mod_order(&output.token);
    let value = Fr::from(output.value);
    let recipient = match &output.destination {
        Destination::Unshield(address) => {
            let commitment = poseidon(&[Fr::from_be_bytes_mod_order(address), token, value])?;
            return Ok(Built {
                commitment,
                response: be(commitment).to_vec(),
                ciphertext: None,
            });
        }
        Destination::Change => &wallet.owner,
        Destination::Transfer(to, _)
        | Destination::Broadcaster(to)
        | Destination::Npk(to, _, _) => to,
    };
    let random = match output.destination {
        Destination::Npk(_, _, random) => random,
        _ => entropy::<16>()?,
    };
    let mut master = be(recipient.master);
    let sender_random = if recipient.viewing == wallet.owner.viewing {
        for (byte, mask) in master.iter_mut().zip(be(wallet.owner.master)) {
            *byte ^= mask;
        }
        [0; 15]
    } else {
        let bytes = entropy::<15>()?;
        if bytes == [0; 15] {
            return Err("Invalid sender randomness.");
        }
        bytes
    };
    let scalar = blind(random, sender_random)?;
    let sender = (wallet.owner.viewing * scalar).compress().to_bytes();
    let blinded = recipient.viewing * scalar;
    let receiver = blinded.compress().to_bytes();
    let shared_point = Zeroizing::new(
        blinded
            .mul_clamped(viewing_head(&wallet.viewing))
            .compress()
            .to_bytes(),
    );
    let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(shared_point.as_slice())));
    // The RAILGUN V2 wire format uses a 16-byte GCM IV and a 16-byte tag.
    let iv = entropy::<16>()?;
    let mut blocks = [0u8; 128];
    blocks[..16].copy_from_slice(&iv);
    blocks[32..64].copy_from_slice(&master);
    blocks[64..96].copy_from_slice(&output.token);
    blocks[96..112].copy_from_slice(&random);
    blocks[112..].copy_from_slice(&output.value.to_be_bytes());
    let cipher = AesGcm::<Aes256, U16>::new((&*key).into());
    let tag = cipher
        .encrypt_in_place_detached((&iv).into(), &[], &mut blocks[32..])
        .map_err(|_| "Unable to encrypt output.")?;
    blocks[16..32].copy_from_slice(&tag);

    // Connector OUT_* reply: random, Blind1, Blind2, IV || tag || encrypted
    // data, senderRandom, and (transfer only) the annotation IV.
    let mut response = Vec::with_capacity(239);
    response.extend_from_slice(&random);
    response.extend_from_slice(&sender);
    response.extend_from_slice(&receiver);
    response.extend_from_slice(&blocks);
    response.extend_from_slice(&sender_random);
    let mut annotation = Vec::new();
    if matches!(
        output.destination,
        Destination::Transfer(..) | Destination::Npk(..)
    ) {
        let ann_iv = entropy::<16>()?;
        response.extend_from_slice(&ann_iv);
        annotation.resize(62, 0);
        annotation[..16].copy_from_slice(&ann_iv);
        // Transfer type 0, sender random, 15 zero bytes, wallet source.
        annotation[17..32].copy_from_slice(&sender_random);
        annotation[47..].copy_from_slice(source);
        ctr::Ctr128BE::<Aes256>::new((&*wallet.viewing).into(), (&ann_iv).into())
            .apply_keystream(&mut annotation[16..]);
    }
    let note_key = poseidon(&[recipient.master, Fr::from_be_bytes_mod_order(&random)])?;
    let commitment = poseidon(&[note_key, token, value])?;
    Ok(Built {
        commitment,
        response,
        ciphertext: Some(Ciphertext {
            blocks,
            sender,
            receiver,
            annotation,
        }),
    })
}

fn word(dest: &mut Vec<u8>, n: u64) {
    dest.extend_from_slice(&[0; 24]);
    dest.extend_from_slice(&n.to_be_bytes());
}

fn abi_tuple(ciphertext: &Ciphertext) -> Vec<u8> {
    // tuple(bytes32[4],bytes32,bytes32,bytes,bytes): annotation and empty memo.
    let mut tuple = Vec::new();
    tuple.extend_from_slice(&ciphertext.blocks);
    tuple.extend_from_slice(&ciphertext.sender);
    tuple.extend_from_slice(&ciphertext.receiver);
    let len = ciphertext.annotation.len() as u64;
    let padded = len.div_ceil(32) * 32;
    word(&mut tuple, 8 * 32);
    word(&mut tuple, 9 * 32 + padded);
    word(&mut tuple, len);
    tuple.extend_from_slice(&ciphertext.annotation);
    tuple.resize(9 * 32 + padded as usize, 0);
    word(&mut tuple, 0);
    tuple
}

pub(super) fn bound_hash(payment: &Payment, ciphertexts: &[Ciphertext]) -> Fr {
    Fr::from_be_bytes_mod_order(&bound_digest(payment, ciphertexts))
}

pub(super) fn bound_digest(payment: &Payment, ciphertexts: &[Ciphertext]) -> [u8; 32] {
    // abi.encode(BoundParams): the dynamic tuple starts after its own offset.
    let mut abi = Vec::new();
    for field in [
        32,
        payment.tree as u64,
        payment.min_gas_price,
        payment.unshield as u64,
        payment.chain,
    ] {
        word(&mut abi, field);
    }
    abi.extend_from_slice(&[0; 12]);
    abi.extend_from_slice(&payment.adapt_contract);
    abi.extend_from_slice(&payment.adapt_params);
    word(&mut abi, 7 * 32);
    word(&mut abi, ciphertexts.len() as u64);
    // Array offsets are relative to the first word after the array length.
    let mut body = Vec::new();
    for ciphertext in ciphertexts {
        word(&mut abi, (32 * ciphertexts.len() + body.len()) as u64);
        body.extend(abi_tuple(ciphertext));
    }
    abi.extend(body);
    Keccak256::digest(abi).into()
}

impl Wallet {
    /// Confirm the encrypted RAILGUN shield random is recoverable by this
    /// account and opens the exact note key used by the request.
    pub fn verify_shield(
        &self,
        shield_key: &[u8; 32],
        bundle: &[u8; 96],
        expected_npk: &[u8; 32],
    ) -> Result<()> {
        use curve25519_dalek::{edwards::CompressedEdwardsY, traits::IsIdentity};
        const INVALID: &str = "Shield ciphertext does not open to this account.";
        let point = CompressedEdwardsY(*shield_key)
            .decompress()
            .ok_or(INVALID)?;
        if point.compress().as_bytes() != shield_key
            || point.is_identity()
            || !point.is_torsion_free()
        {
            return Err(INVALID);
        }
        let shared = Zeroizing::new(
            point
                .mul_clamped(viewing_head(&self.viewing))
                .compress()
                .to_bytes(),
        );
        let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(shared.as_slice())));
        let cipher = AesGcm::<Aes256, U16>::new((&*key).into());
        let mut random = Zeroizing::new(<[u8; 16]>::try_from(&bundle[32..48]).unwrap());
        cipher
            .decrypt_in_place_detached(
                (&bundle[..16]).into(),
                &[],
                random.as_mut_slice(),
                (&bundle[16..32]).into(),
            )
            .map_err(|_| INVALID)?;
        let actual = be(poseidon(&[
            self.owner.master,
            Fr::from_be_bytes_mod_order(random.as_slice()),
        ])?);
        if &actual != expected_npk {
            return Err(INVALID);
        }
        Ok(())
    }
}
