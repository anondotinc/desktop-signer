//! Clear-sign main and device account RelayAdapt7702 operations.
//! Distinguish an authorization, a reusable EIP-712 bundle signature and
//! an outer EVM transaction. No caller-supplied hash or friendly label is used.
mod abi;
mod auth;
mod fee;
pub(crate) use auth::AuthList;
pub(crate) use fee::seal_receipts;

use crate::{device::DeviceSpec, evm, shields::Shield, vault::Wallet, Result};
use anon_railgun::display::{checksum, network, valid_case, Section};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use ruint::aliases::U256;
use serde::Deserialize;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

type Address = [u8; 20];
const MAX_CALLS: usize = 8;
const MAX_DATA: usize = 8192;
const MULTICALL: [u8; 4] = [0x7a, 0x0d, 0xc2, 0xa5];
const EXECUTE: [u8; 4] = [0x3e, 0x12, 0xcc, 0x2e];

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}
fn fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    let mut out = [0; N];
    hex::decode_to_slice(s.strip_prefix("0x").ok_or("Expected 0x hex.")?, &mut out)
        .map_err(|_| "Incorrect hex value or length.")?;
    Ok(out)
}
fn bytes(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.strip_prefix("0x").ok_or("Expected 0x hex.")?)
        .map_err(|_| "Malformed bundle bytes.")
}
fn address(s: &str) -> Result<Address> {
    let a = fixed(s)?;
    if !valid_case(s, &a) {
        return Err("Invalid address checksum.");
    }
    Ok(a)
}
fn network_name(chain: u64) -> String {
    format!("{} · Chain {chain}", network(chain))
}

// Device roles on a nested authorization or bundle can differ from the
// sender. Avoid reusing its labels, key network or derivation path.
fn show_device(card: &mut Section, spec: DeviceSpec, chain: u64) {
    card.rows.extend([
        (
            "Authority",
            format!("{} · Index {}", spec.label(), spec.index),
        ),
        ("Authority purpose", spec.purpose_name().into()),
        ("Authority key network", network_name(spec.chain_id.into())),
    ]);
    card.details.push(("Authority path", spec.path()));
    if u64::from(spec.chain_id) != chain {
        card.notices.push(
            "The authority's key network differs from the execution network. Check both networks.",
        );
    }
}

// Production delegates. Sepolia is a device-only
// testnet entry. Never accept Hardhat or firmware debug deployments.
fn deployment(chain: u64, device: bool) -> Result<Address> {
    fixed(match chain {
        11155111 if device => "0x05ae73c5925d843864ae6f261f3175de2ebcd963",
        1 => "0x05ae73c5925d843864ae6f261f3175de2ebcd963",
        56 | 137 | 42161 => "0x48cf4b897f64d81212c1423d78a05e828d0ce19d",
        8453 => "0xacbc3de27e7d9750a7f26b2ecce9c89c24cc8691",
        _ => return Err("No trusted delegation on this network."),
    })
}
fn proxy(chain: u64) -> Result<Address> {
    fixed(match chain {
        1 | 42161 => "0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9",
        56 => "0x590162bf4b50f6576a459b75309ee21d92178a10",
        137 => "0x19b620929f97b7b990801496c3b361ca5def8c71",
        8453 => "0x0047d1f97674614189e80566575fb615788acf25",
        11155111 => "0xecfcf3b4ec647c4ca6d49108b311b7a7c9543fea",
        _ => return Err("Unsupported RelayAdapt7702 network."),
    })
}
fn check_signature(wallet: &Wallet, preimage: &[u8], sig: &[u8], parity: u8) -> Result<()> {
    let err = "Signature does not match this authority and request.";
    let sig = Signature::from_slice(sig).map_err(|_| err)?;
    if parity > 1 || sig.normalize_s().is_some() {
        return Err(err);
    }
    let public = VerifyingKey::recover_from_digest(
        Keccak256::new_with_prefix(preimage),
        &sig,
        RecoveryId::from_byte(parity).ok_or(err)?,
    )
    .map_err(|_| err)?;
    if &public != wallet.evm.verifying_key() {
        return Err(err);
    }
    Ok(())
}

pub(crate) enum Approval {
    Authorization(auth::Authorization),
    Bundle(Vec<u8>),
}
impl Approval {
    pub(crate) fn sign(self, key: &SigningKey) -> Result<Value> {
        match self {
            Self::Authorization(a) => a.sign(key),
            Self::Bundle(preimage) => {
                let (sig, v) = evm::sign(key, &preimage)?;
                let mut out = sig.to_vec();
                out.push(v + 27);
                Ok(json!({"signature":hex0x(&out)}))
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Wire {
    account: String,
    chain_id: u64,
    kind: String,
    nonce: String,
    require_success: bool,
    calls: Vec<Value>,
    fee_call: Option<usize>,
    min_gas_limit: Option<String>,
    fee_proof: Option<String>,
    fee_receipt: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCall {
    to: String,
    data: String,
    value: String,
    shield: Option<Value>,
}
struct Call {
    to: Address,
    data: Vec<u8>,
    value: U256,
    shield: Option<Shield>,
}
impl Call {
    fn from_json(v: Value) -> Result<Self> {
        if !v.is_object() {
            return Err("Expected a bundle call object.");
        }
        let w = WireCall::deserialize(v).map_err(|_| "Malformed bundle call.")?;
        Ok(Self {
            to: address(&w.to)?,
            data: bytes(&w.data)?,
            value: evm::decimal(&w.value)?,
            shield: w.shield.as_ref().map(Shield::parse).transpose()?,
        })
    }
}
struct Execute {
    min_gas: U256,
    proof: Vec<u8>,
    receipt: Value,
}
struct Bundle {
    chain: u64,
    require: bool,
    nonce: U256,
    calls: Vec<Call>,
    fee_call: Option<usize>,
    execute: Option<Execute>,
}

impl Bundle {
    fn from_json(wallet: &Wallet, p: &Value) -> Result<Self> {
        let w = Wire::deserialize(p).map_err(|_| "Invalid RelayAdapt7702 bundle fields.")?;
        if !wallet.matches_address(&w.account) {
            return Err("Wrong bundle account.");
        }
        if !(1..=MAX_CALLS).contains(&w.calls.len()) {
            return Err("Expected one to eight bundle calls.");
        }
        let execute = match (w.kind.as_str(), w.min_gas_limit, w.fee_proof, w.fee_receipt) {
            ("multicall", None, None, None) => None,
            ("execute", Some(gas), Some(proof), Some(receipt)) => Some(Execute {
                min_gas: evm::decimal(&gas)?,
                proof: bytes(&proof)?,
                receipt,
            }),
            _ => return Err("Expected a multicall or execute with one approved private fee."),
        };
        Ok(Self {
            chain: w.chain_id,
            require: w.require_success,
            nonce: evm::decimal(&w.nonce)?,
            calls: w
                .calls
                .into_iter()
                .map(Call::from_json)
                .collect::<Result<_>>()?,
            fee_call: w.fee_call,
            execute,
        })
    }

    fn review(
        &self,
        wallet: &Wallet,
        outer_auth: Option<&AuthList>,
    ) -> Result<(Vec<u8>, Vec<Section>)> {
        let outer = outer_auth.is_some();
        let account = address(&wallet.address())?;
        let default = deployment(self.chain, wallet.device().is_some())?;
        let expected = match outer_auth {
            Some(list) => list
                .bundle_delegate(&account, self.execute.is_some())?
                .unwrap_or(default),
            None => default,
        };
        // The wallet and device use a nonce of
        // at least 2^128 for estimates on dedicated device accounts.
        // These signatures are never accepted for transaction submission here.
        let estimate = self.nonce > U256::from(u128::MAX);
        if estimate && (wallet.device().is_none() || outer) {
            return Err("Estimate nonces are only supported for device bundle signatures.");
        }
        if self
            .fee_call
            .is_some_and(|i| i >= self.calls.len() || self.execute.is_some())
        {
            return Err("Invalid bundle fee position.");
        }
        let mut summary = Section {
            title: if self.execute.is_some() {
                "Execute with private fee"
            } else {
                "Multicall"
            },
            rows: vec![
                ("Contract", "Railgun RelayAdapt7702".into()),
                ("Expected delegate", checksum(&expected)),
                ("Bundle nonce", self.nonce.to_string()),
                ("Calls", self.calls.len().to_string()),
                (
                    "If a call fails",
                    if self.require {
                        "Revert the bundle".into()
                    } else {
                        "Other calls still run".into()
                    },
                ),
            ],
            ..Default::default()
        };
        if self.chain == 11155111 {
            summary.notices.push("Sepolia test network. Check the Ledger test deployment independently. The SDK registry lists another address.");
        }
        if !outer {
            summary.rows.insert(0, ("Account", checksum(&account)));
            summary
                .rows
                .insert(1, ("Network", network_name(self.chain)));
        }
        if !self.require {
            summary
                .notices
                .push("A failed step can leave other transfers or approvals in effect.");
        }
        if let Some(exec) = &self.execute {
            fee::validate(wallet, self.chain, exec, &mut summary)?;
        }
        if estimate {
            summary.title = if self.execute.is_some() {
                "Execute gas estimate"
            } else {
                "Multicall gas estimate"
            };
            summary.notices.push("This high nonce matches the SDK’s gas estimate format. If the account nonce matches, the signature can authorize all reviewed calls.");
            summary.caution = Some("I understand this estimate creates a real signature for the displayed calls and nonce.");
        } else if !outer {
            summary.notices.push("Anyone can submit this bundle while its nonce remains valid. The file deadline does not revoke the signature.");
        }
        summary.notices.push("Verify the delegate independently. Current account code and nonce are unavailable offline.");
        let mut children = Vec::with_capacity(self.calls.len());
        let mut total = U256::ZERO;
        for (i, call) in self.calls.iter().enumerate() {
            if call.data.len() > MAX_DATA
                || call.to == [0; 20]
                || call.to == proxy(self.chain)?
                || call.to == account
            {
                return Err("Unsupported call size, zero target, proxy call or recursive bundle.");
            }
            total = total
                .checked_add(call.value)
                .ok_or("Bundle native amount overflow.")?;
            let mut card = evm::review_leaf(
                self.chain,
                &call.to,
                call.value,
                &call.data,
                call.shield.as_ref(),
                wallet.private.as_deref(),
            )?;
            card.rows
                .insert(0, ("Call", format!("{} of {}", i + 1, self.calls.len())));
            if self.fee_call == Some(i) {
                if !(call.data.is_empty()
                    || call.data.len() == 68 && call.data.starts_with(&[0xa9, 0x05, 0x9c, 0xbb]))
                {
                    return Err("A claimed fee must be a direct transfer.");
                }
                card.notices.push("The requester calls this a network fee. Check the recipient and amount independently.");
            }
            card.details.push(("Call target", checksum(&call.to)));
            card.details
                .push(("Call value", format!("{} wei", call.value)));
            children.push(card);
        }
        if !total.is_zero() {
            summary.rows.push((
                "Native value in calls",
                evm::units(total, 18, evm::native_symbol(self.chain)?),
            ));
        }
        let preimage = abi::preimage(self, &account);
        summary
            .details
            .push(("EIP-712 domain", "RelayAdapt7702 · Version 1".into()));
        summary
            .details
            .push(("Bundle digest", hex0x(&Keccak256::digest(&preimage))));
        children.insert(0, summary);
        Ok((preimage, children))
    }
}

pub(crate) fn review(wallet: &Wallet, method: &str, p: &Value) -> Result<(Approval, Vec<Section>)> {
    match method {
        "anon_signAuthorization" => auth::review(wallet, p),
        "anon_signBundle" => {
            let (preimage, cards) = Bundle::from_json(wallet, p)?.review(wallet, None)?;
            Ok((Approval::Bundle(preimage), cards))
        }
        _ => Err("Unsupported signing method."),
    }
}

/// Recover the bundle signature against the actual destination. A device
/// account can sponsor another local device account, but cannot supply a
/// trusted label, override the address or skip reviewing any child call.
pub(crate) fn review_call(
    wallet: &Wallet,
    chain: u64,
    to: &Address,
    value: U256,
    data: &[u8],
    auth: &AuthList,
    params: &Value,
) -> Option<Result<Vec<Section>>> {
    let extras = params.get("bundle");
    let related = params.get("related");
    if related.is_none()
        && !auth.is_empty()
        && data.is_empty()
        && value.is_zero()
        && wallet.matches_address(&checksum(to))
        && extras.is_none()
    {
        return Some(Ok(vec![Section {
            title: "Update account code",
            rows: vec![
                ("To", checksum(to)),
                ("Native value", "0 wei".into()),
                ("Calldata", "Empty".into()),
            ],
            ..Default::default()
        }]));
    }
    let is_multicall = data.starts_with(&MULTICALL);
    if !is_multicall && !data.starts_with(&EXECUTE) {
        return extras
            .or(related)
            .map(|_| Err("Unexpected bundle information."));
    }
    Some((|| {
        let sibling = if let Some(raw) = related {
            if wallet.device().is_none() || wallet.matches_address(&checksum(to)) {
                return Err("A related bundle requires a distinct local device account.");
            }
            Some(wallet.device_account(DeviceSpec::try_from(raw.clone())?)?)
        } else {
            None
        };
        let target = sibling.as_ref().unwrap_or(wallet);
        if !target.matches_address(&checksum(to)) || !value.is_zero() {
            return Err("Expected a zero-value bundle for an active local authority.");
        }
        let (bundle, sig) = abi::decode(chain, is_multicall, &data[4..], extras)?;
        let (preimage, mut cards) = bundle.review(target, Some(auth))?;
        check_signature(
            target,
            &preimage,
            &sig[..64],
            sig[64]
                .checked_sub(27)
                .ok_or("Malformed bundle recovery byte.")?,
        )?;
        if let Some(spec) = sibling.as_ref().and_then(Wallet::device) {
            let card = cards.first_mut().ok_or("Missing bundle review.")?;
            card.title = if is_multicall {
                "Sponsored multicall"
            } else {
                "Sponsored execute"
            };
            card.rows.insert(0, ("Bundle account", checksum(to)));
            show_device(card, spec, chain);
            card.notices.push("The sender pays gas. The calls spend from the bundle account. This transaction publicly links both accounts.");
        }
        Ok(cards)
    })())
}
