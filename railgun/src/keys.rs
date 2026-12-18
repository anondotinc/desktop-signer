//! Account derivation and circomlib EdDSA-Poseidon over Baby Jubjub.
use ark_bn254::Fr;
use ark_ec::{
    twisted_edwards::{Affine, MontCurveConfig, TECurveConfig},
    CurveConfig, CurveGroup,
};
use ark_ff::{BigInteger, Fp256, MontBackend, MontConfig, MontFp, PrimeField, Zero};
use blake512_hash::Blake512;
use hmac::{Hmac, Mac};
use light_poseidon::{Poseidon, PoseidonHasher};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::Result;

pub fn derive(seed: &[u8; 64], prefix: u32, index: u32) -> Result<Zeroizing<[u8; 32]>> {
    const HARDENED: u32 = 1 << 31;
    if index >= HARDENED {
        return Err("RAILGUN account index out of range.");
    }
    // RAILGUN uses the left half directly as each child key.
    let mut mac =
        Hmac::<Sha512>::new_from_slice(b"babyjubjub seed").map_err(|_| "Invalid seed.")?;
    mac.update(seed);
    let mut node = Zeroizing::new(<[u8; 64]>::from(mac.finalize().into_bytes()));
    for part in [prefix, 1984, 0, 0, index] {
        let mut mac =
            Hmac::<Sha512>::new_from_slice(&node[32..]).map_err(|_| "Invalid chain code.")?;
        mac.update(&[0]);
        mac.update(&node[..32]);
        mac.update(&(part | HARDENED).to_be_bytes());
        *node = mac.finalize().into_bytes().into();
    }
    let mut result = Zeroizing::new([0; 32]);
    result.copy_from_slice(&node[..32]);
    Ok(result)
}

pub fn viewing_head(key: &[u8; 32]) -> [u8; 32] {
    let hash = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(key)));
    let mut head = [0; 32];
    head.copy_from_slice(&hash[..32]);
    head
}

pub fn poseidon(inputs: &[Fr]) -> Result<Fr> {
    Poseidon::<Fr>::new_circom(inputs.len())
        .and_then(|mut h| h.hash(inputs))
        .map_err(|_| "Unsupported Poseidon input count.")
}

pub fn be(element: Fr) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(&element.into_bigint().to_bytes_be());
    out
}

pub fn pack([x, y]: [Fr; 2]) -> [u8; 32] {
    let mut result = be(y);
    result.reverse();
    // circomlib uses the sign of x in the centered field representation.
    if x > -x {
        result[31] |= 0x80;
    }
    result
}

fn expand(key: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    // circomlib uses the original BLAKE-512 in both EdDSA steps.
    let mut hash = Zeroizing::new(<[u8; 64]>::from(Blake512::digest(key)));
    hash[0] &= 248;
    hash[31] &= 127;
    hash[31] |= 64;
    hash
}

// circomlib's Baby Jubjub configuration with Base8 as generator. The
// subgroup order is the full curve order divided by the cofactor 8.
// arkworks performs field arithmetic and point multiplication.
#[derive(MontConfig)]
#[modulus = "2736030358979909402780800718157159386076813972158567259200215660948447373041"]
#[generator = "31"]
struct ScalarConfig;
type Scalar = Fp256<MontBackend<ScalarConfig, 4>>;

struct BabyJub;
impl CurveConfig for BabyJub {
    type BaseField = Fr;
    type ScalarField = Scalar;
    const COFACTOR: &'static [u64] = &[8];
    const COFACTOR_INV: Scalar =
        MontFp!("2394026564107420727433200628387514462817212225638746351800188703329891451411");
}
impl MontCurveConfig for BabyJub {
    const COEFF_A: Fr = MontFp!("168698");
    const COEFF_B: Fr = MontFp!("1");
    type TECurveConfig = Self;
}
impl TECurveConfig for BabyJub {
    const COEFF_A: Fr = MontFp!("168700");
    const COEFF_D: Fr = MontFp!("168696");
    const GENERATOR: Affine<Self> = Affine::new_unchecked(
        MontFp!("5299619240641551281634865583518297030282874472190772894086521144482721001553"),
        MontFp!("16950150798460657717958625567821834550301663161624707787222815936182638968203"),
    );
    type MontCurveConfig = Self;
}
fn mul_base(scalar: &Scalar) -> Result<[Fr; 2]> {
    let base = BabyJub::GENERATOR;
    if scalar.is_zero() || !base.is_on_curve() || !base.is_in_correct_subgroup_assuming_on_curve() {
        return Err("Invalid Baby Jubjub point.");
    }
    let point = (base * *scalar).into_affine();
    Ok([point.x, point.y])
}

// Before releasing a signature, check the circomlib verification equation.
// The spending public key uses the clamped scalar divided by 8, hence the
// cofactor on the public-key term. Both points were generated locally.
fn verify_generated(public: [Fr; 2], r8: [Fr; 2], s: Scalar, message: Fr) -> Result<()> {
    let a = Affine::<BabyJub>::new_unchecked(public[0], public[1]);
    let r = Affine::<BabyJub>::new_unchecked(r8[0], r8[1]);
    let challenge = poseidon(&[r.x, r.y, a.x, a.y, message])?;
    let factor = Scalar::from_be_bytes_mod_order(&be(challenge)) * Scalar::from(8u8);
    if !a.is_on_curve()
        || !r.is_on_curve()
        || a.is_zero()
        || r.is_zero()
        || (BabyJub::GENERATOR * s) != (a * factor + r)
    {
        return Err("Signature self-check failed.");
    }
    Ok(())
}

pub fn spending_public(key: &[u8; 32]) -> Result<[Fr; 2]> {
    let hash = expand(key);
    // The low three bits are zero, hence division equals right shift.
    let scalar = Zeroizing::new(Scalar::from_le_bytes_mod_order(&hash[..32]) / Scalar::from(8u8));
    mul_base(&scalar)
}

pub fn sign(key: &[u8; 32], public: [Fr; 2], message: Fr) -> Result<([Fr; 2], [u8; 32])> {
    let hash = expand(key);
    let secret = Zeroizing::new(Scalar::from_le_bytes_mod_order(&hash[..32]));
    let mut nonce_input = Zeroizing::new([0u8; 64]);
    nonce_input[..32].copy_from_slice(&hash[32..]);
    nonce_input[32..].copy_from_slice(&message.into_bigint().to_bytes_le());
    let mut nonce_bytes = Blake512::digest(nonce_input.as_slice());
    let nonce = Zeroizing::new(Scalar::from_le_bytes_mod_order(&nonce_bytes));
    nonce_bytes[..].zeroize();
    let r8 = mul_base(&nonce)?;
    let challenge = poseidon(&[r8[0], r8[1], public[0], public[1], message])?;
    let s = *nonce + Scalar::from_be_bytes_mod_order(&be(challenge)) * *secret;
    verify_generated(public, r8, s, message)?;
    let mut bytes = [0; 32];
    bytes.copy_from_slice(&s.into_bigint().to_bytes_be());
    Ok((r8, bytes))
}
