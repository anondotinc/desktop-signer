//! Fixed Ledger 7702 subtree. The derivation chain selects a key and may
//! differ from the chain where that key authorizes an operation.
use crate::Result;
use bip32::{ChildNumber, DerivationPath, XPrv};
use k256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PREFIX: &str = "m/44'/60'/1984'/7702'";
const INVALID: &str = "Invalid stealth or gas account. Check the purpose, chain and index.";

/// Stable purpose identifiers for scoped device accounts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u32)]
pub(crate) enum Purpose {
    Atomic = 0,
    NonAtomic = 1,
    Position = 2,
    Deposit = 3,
    Gas = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "Value")]
pub(crate) struct DeviceSpec {
    pub(crate) purpose: Purpose,
    pub(crate) chain_id: u32,
    pub(crate) index: u32,
}

impl TryFrom<Value> for DeviceSpec {
    type Error = crate::Error;

    fn try_from(raw: Value) -> Result<Self> {
        // serde also accepts positional arrays for structs and singleton
        // objects for enum variants. The wire protocol accepts neither.
        if raw.as_object().is_none_or(|fields| fields.len() != 3) || !raw["purpose"].is_string() {
            return Err(INVALID);
        }
        let word = |field: &str| {
            raw[field]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(INVALID)
        };
        let spec = Self {
            purpose: Purpose::deserialize(&raw["purpose"]).map_err(|_| INVALID)?,
            chain_id: word("chainId")?,
            index: word("index")?,
        };
        spec.suffix()?;
        Ok(spec)
    }
}

impl DeviceSpec {
    pub(crate) fn role(self) -> anon_railgun::display::AccountRole {
        use anon_railgun::display::AccountRole;
        match self.purpose {
            Purpose::Gas => AccountRole::Gas,
            _ => AccountRole::Stealth,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self.purpose {
            Purpose::Gas => "Gas account",
            _ => "Stealth account",
        }
    }

    pub(crate) fn purpose_name(self) -> &'static str {
        match self.purpose {
            Purpose::Atomic => "atomic",
            Purpose::NonAtomic => "non-atomic",
            Purpose::Position => "position",
            Purpose::Deposit => "deposit",
            Purpose::Gas => "gas",
        }
    }

    pub(crate) fn path(self) -> String {
        format!(
            "{PREFIX}/{}'/{}'/{}'",
            self.purpose as u32, self.chain_id, self.index
        )
    }

    fn suffix(self) -> Result<[ChildNumber; 3]> {
        // The hardware forces the high bit. Reject aliases before hardening
        // so every accepted slot has a unique displayed chain and index.
        if self.chain_id == 0 {
            return Err(INVALID);
        }
        let hardened = |word| ChildNumber::new(word, true).map_err(|_| INVALID);
        Ok([
            hardened(self.purpose as u32)?,
            hardened(self.chain_id)?,
            hardened(self.index)?,
        ])
    }

    pub(crate) fn key(self, prefix: &XPrv) -> Result<SigningKey> {
        let [purpose, chain, index] = self.suffix()?;
        let leaf = prefix
            .derive_child(purpose)
            .and_then(|p| p.derive_child(chain))
            .and_then(|p| p.derive_child(index))
            .map_err(|_| "Cannot derive this stealth or gas account.")?;
        Ok(leaf.private_key().clone())
    }
}

pub(crate) fn prefix(seed: &[u8; 64]) -> Result<XPrv> {
    let path: DerivationPath = PREFIX.parse().map_err(|_| INVALID)?;
    XPrv::derive_from_path(seed, &path).map_err(|_| "Cannot derive the device account prefix.")
}
